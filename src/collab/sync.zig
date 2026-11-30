//! Durable local journals + immutable staged bundles let interrupted sync resume.
const std = @import("std");
const p = @import("../p2p/protocol.zig");
const adapter = @import("../p2p/repo_adapter.zig");
const keys = @import("../p2p/cli.zig");
const client = @import("../p2p/client.zig");
const host = @import("../p2p/host.zig");
const objects = @import("../p2p/objects.zig");
const db_mod = @import("../storage/repo_db.zig");
const cli = @import("cli.zig");
const sm = @import("store.zig");
const t = @import("types.zig");
const Link = @import("link.zig").Link;
const chunk_size = @import("transfers.zig").chunk_size;
const A = std.mem.Allocator;
pub const Pending = struct {
    id: []const u8,
    address: []const u8,
    branch: []const u8,
    base: []const u8,
    head: []const u8,
    device: []const u8,
    hash: []const u8,
    size: u64,
    creating: bool,
    download: bool,
    seed: bool,
    known: []const []const u8 = &.{},
    proposal: []const u8 = "",
};
fn updateMatchingPeerHeads(a: A, db: *db_mod.RepoDb, project: p.Hash, branch: []const u8, cid: u32) !void {
    const peer_prefix = "local.peer.";
    const PeerMeta = struct { link: []const u8 = "" };
    var matched_names: std.ArrayList([]u8) = .empty;
    defer {
        for (matched_names.items) |n| a.free(n);
        matched_names.deinit(a);
    }
    for (db.configs.items) |cfg| {
        if (!std.mem.startsWith(u8, cfg.name, peer_prefix)) continue;
        const parsed = std.json.parseFromSlice(PeerMeta, a, cfg.path, .{ .ignore_unknown_fields = true }) catch continue;
        defer parsed.deinit();
        const peer_link = Link.parse(parsed.value.link) catch continue;
        if (p.eql(peer_link.project, project)) {
            try matched_names.append(a, try a.dupe(u8, cfg.name[peer_prefix.len..]));
        }
    }
    for (matched_names.items) |pname| {
        try db.setRemoteTrackingHead(pname, branch, cid);
    }
}

fn derived(id: []const u8, action: []const u8, offset: u64) [16]u8 {
    var h = std.crypto.hash.Blake3.init(.{});
    h.update(id);
    h.update(action);
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, offset, .little);
    h.update(&bytes);
    var out: p.Hash = undefined;
    h.final(&out);
    return out[0..16].*;
}
pub fn pendingCommand(a: A, io: std.Io, path: []const u8, args: []const []const u8, out: *std.Io.Writer) !void {
    if (args.len != 1 and (args.len < 4 or !std.mem.eql(u8, args[1], "cancel"))) return error.InvalidPeerArguments;
    var local_only = false;
    var local_network = false;
    if (args.len > 4) for (args[4..]) |arg| {
        if (std.mem.eql(u8, arg, "--local-only")) local_only = true else if (std.mem.eql(u8, arg, "--local")) local_network = true else return error.InvalidPeerArguments;
    };
    const entries = blk: {
        const lock = try host.lockRepository(a, io, path);
        defer lock.close(io);
        var db = try db_mod.RepoDb.loadFromFile(a, io, path);
        defer db.deinit();
        var list: std.ArrayList(struct { key: []const u8, pending: Pending }) = .empty;
        for (db.configs.items) |cfg| if (std.mem.startsWith(u8, cfg.name, "local.pending.")) {
            try list.append(a, .{ .key = try a.dupe(u8, cfg.name), .pending = try std.json.parseFromSliceLeaky(Pending, a, cfg.path, .{ .allocate = .alloc_always }) });
        };
        break :blk try list.toOwnedSlice(a);
    };
    if (args.len == 1) {
        try out.print("{s}\n", .{try sm.json(a, entries)});
        return;
    }
    for (entries) |entry| if (std.mem.eql(u8, entry.pending.id, args[2])) {
        const cert = try keys.readDevice(a, io, args[3]);
        if (!p.eql(cert.certificate.device, try p.parseHash(entry.pending.device))) return error.PermissionDenied;
        if (!local_only) {
            const caller: cli.Caller = .{ .a = a, .io = io, .path = path, .address = entry.pending.address, .credentials = cert, .local_network = local_network };
            _ = try caller.result(.{ .action = .transfer_cancel, .id = entry.pending.id }, derived(entry.pending.id, "cancel", 0), t.Transfer);
        }
        const lock = try host.lockRepository(a, io, path);
        defer lock.close(io);
        var db = try db_mod.RepoDb.loadFromFile(a, io, path);
        defer db.deinit();
        _ = db.unsetConfig(entry.key);
        try db.saveToFile(io, path);
        std.Io.Dir.cwd().deleteFile(io, try std.fmt.allocPrint(a, "{s}.pending-{s}", .{ path, entry.key["local.pending.".len..] })) catch {};
        try out.writeAll("Cancelled pending sync.\n");
        return;
    };
    return error.PendingTransferNotFound;
}
pub fn execute(a: A, io: std.Io, path: []const u8, args: []const []const u8, out: *std.Io.Writer) !void {
    return executeCertified(a, io, path, args, out, null);
}
pub fn executeCertified(a: A, io: std.Io, path: []const u8, args: []const []const u8, out: *std.Io.Writer, supplied: ?@import("../p2p/identity.zig").Credentials) !void {
    const upload = std.mem.eql(u8, args[0], "sync-publish");
    const seed = std.mem.eql(u8, args[0], "seed");
    const n: usize = if (upload) 6 else 4;
    if (args.len < n) return error.InvalidPeerArguments;
    var local_network = false;
    var proposal: []const u8 = "";
    var json = false;
    var arg: usize = n;
    while (arg < args.len) : (arg += 1) {
        if (std.mem.eql(u8, args[arg], "--local")) local_network = true else if (std.mem.eql(u8, args[arg], "--json")) json = true else if (!upload and !seed and std.mem.eql(u8, args[arg], "--proposal") and arg + 1 < args.len) {
            arg += 1;
            proposal = args[arg];
            if (!t.validId(proposal)) return error.InvalidCollaborationId;
        } else return error.InvalidPeerArguments;
    }
    const credentials = supplied orelse try keys.readDevice(a, io, args[if (upload) 4 else if (seed) 2 else 3]);
    const link: Link = if (std.mem.eql(u8, args[1], "local")) blk_local: {
        const lock = try host.lockRepository(a, io, path);
        defer lock.close(io);
        var db = try db_mod.RepoDb.loadFromFile(a, io, path);
        defer db.deinit();
        break :blk_local .{ .project = try adapter.projectId(&db), .endpoint = @splat(0) };
    } else try Link.parse(args[1]);
    const branch = if (seed) "project" else args[2];
    if (!p.validBranch(branch)) return error.InvalidBranch;
    var session_seed: p.Hash = undefined;
    try io.randomSecure(&session_seed);
    defer @memset(&session_seed, 0);
    var net_session: ?client.Session = if (!std.mem.eql(u8, args[1], "local"))
        try client.Session.open(io, session_seed, local_network)
    else
        null;
    defer if (net_session) |*s| s.deinit();
    const session_ptr: ?*client.Session = if (net_session) |*s| s else null;
    const caller: cli.Caller = .{ .a = a, .io = io, .path = path, .address = args[1], .credentials = credentials, .local_network = local_network, .json = json, .session = session_ptr };
    const device = try p.hex(a, &credentials.certificate.device);
    const pending_scope = try p.hex(a, &p.hash(try std.fmt.allocPrint(a, "{s}:{s}:{s}:{s}:{s}:{s}", .{ args[1], branch, device, if (upload) args[5] else "download", if (seed) args[3] else "", proposal })));
    const key = try std.fmt.allocPrint(a, "local.pending.{s}", .{pending_scope});
    const file_path = try std.fmt.allocPrint(a, "{s}.pending-{s}", .{ path, pending_scope });
    const Ref = struct { name: []const u8, head: []const u8 };
    // No repository lock is held during negotiation.
    const remote_refs = if (upload) try caller.result(.{ .action = .branches }, null, []Ref) else &.{};
    var pending: Pending = blk: {
        const lock = try host.lockRepository(a, io, path);
        defer lock.close(io);
        var db = try db_mod.RepoDb.loadFromFile(a, io, path);
        defer db.deinit();
        if (db.getConfig(key)) |v| break :blk try std.json.parseFromSliceLeaky(Pending, a, v, .{ .allocate = .alloc_always });
        var id: [16]u8 = undefined;
        if (upload) id = (try cli.requestId(args[5])) orelse return error.MutationRequiresRequestId else try io.randomSecure(&id);
        var v: Pending = .{ .id = try p.hex(a, &id), .address = args[1], .branch = branch, .device = device, .base = "", .head = "", .hash = "", .size = 0, .creating = false, .download = !upload, .seed = seed };
        v.proposal = proposal;
        var known: std.ArrayList([]const u8) = .empty;
        if (upload) {
            for (remote_refs[0..@min(256, remote_refs.len)]) |ref| try known.append(a, ref.head);
        } else if (!seed) {
            const hashes = try db.computeAllCommitStructuralHashes(a);
            for (db.branches.items[0..@min(256, db.branches.items.len)]) |b| try known.append(a, try p.hex(a, &hashes[b.head_commit]));
        }
        v.known = try known.toOwnedSlice(a);
        if (upload) {
            const bid = db.findBranchByName(branch) orelse return error.BranchNotFound;
            const cid = db.branches.items[bid].head_commit;
            const bytes = try objects.exportMissing(a, &db, cid, v.known);
            v.hash = try p.hex(a, &p.hash(bytes));
            v.size = bytes.len;
            v.head = try p.hex(a, &try objects.headHash(a, &db, cid));
            v.creating = std.mem.eql(u8, args[3], "-");
            v.base = if (v.creating) try p.hex(a, &@as(p.Hash, @splat(0))) else args[3];
            _ = try p.parseHash(v.base);
            const file = try std.Io.Dir.cwd().createFile(io, file_path, .{ .permissions = .fromMode(0o600) });
            defer file.close(io);
            try file.writeStreamingAll(io, bytes);
            try file.sync(io);
        }
        // Publish the exact original bytes before any network exchange.
        try db.setConfig(key, try sm.json(a, v));
        try db.saveToFile(io, path);
        break :blk v;
    };
    const begin: t.Command = .{ .action = if (upload) .transfer_begin else if (seed) .snapshot_begin else .download_begin, .id = pending.id, .target = pending.branch, .base = pending.base, .head = pending.head, .hash = pending.hash, .size = pending.size, .creating = pending.creating, .known = pending.known, .name = pending.proposal };
    _ = try caller.result(begin, derived(pending.id, "begin", 0), t.Transfer);
    var transfer = try caller.result(.{ .action = .transfer_status, .id = pending.id }, null, t.Transfer);
    if (upload) {
        if (!std.mem.eql(u8, transfer.hash, pending.hash) or transfer.size != pending.size) return error.TransferCollision;
        if (!transfer.finished) {
            const file = try std.Io.Dir.cwd().openFile(io, file_path, .{});
            defer file.close(io);
            const all = try std.Io.Dir.cwd().readFileAlloc(io, file_path, a, .limited(objects.max_bundle + 1));
            if (all.len != pending.size or !p.eql(p.hash(all), try p.parseHash(pending.hash))) return error.CorruptPendingTransfer;
            var chunk_arena = std.heap.ArenaAllocator.init(a);
            defer chunk_arena.deinit();
            var offset = transfer.offset;
            while (offset < pending.size) {
                defer _ = chunk_arena.reset(.{ .retain_with_limit = 512 * 1024 });
                const ca = chunk_arena.allocator();
                const chunk_caller: cli.Caller = .{ .a = ca, .io = io, .path = path, .address = args[1], .credentials = credentials, .local_network = local_network, .json = json, .session = session_ptr };
                const bytes = all[@intCast(offset)..][0..@intCast(@min(chunk_size, pending.size - offset))];
                const Progress = struct { offset: u64, size: u64 };
                const progress = try chunk_caller.result(.{ .action = .transfer_chunk, .id = pending.id, .offset = offset, .data = try p.hex(ca, bytes), .hash = try p.hex(ca, &p.hash(bytes)) }, derived(pending.id, "chunk", offset), Progress);
                if (progress.offset <= offset or progress.offset > pending.size) return error.InvalidTransferProgress;
                offset = progress.offset;
            }
        }
    } else {
        if (transfer.size == 0 or transfer.size > objects.max_bundle) return error.InvalidTransferSize;
        _ = try p.parseHash(transfer.hash);
        if (transfer.proposed.len != 0) _ = try p.parseHash(transfer.proposed);
        const hash_changed = pending.hash.len != 0 and !std.mem.eql(u8, pending.hash, transfer.hash);
        pending.hash = transfer.hash;
        pending.size = transfer.size;
        pending.head = transfer.proposed;
        {
            const lock = try host.lockRepository(a, io, path);
            defer lock.close(io);
            var db = try db_mod.RepoDb.loadFromFile(a, io, path);
            defer db.deinit();
            try db.setConfig(key, try sm.json(a, pending));
            try db.saveToFile(io, path);
        }
        const file = std.Io.Dir.cwd().openFile(io, file_path, .{ .mode = .read_write }) catch |err| switch (err) {
            error.FileNotFound => try std.Io.Dir.cwd().createFile(io, file_path, .{ .read = true, .permissions = .fromMode(0o600) }),
            else => return err,
        };
        defer file.close(io);
        if (hash_changed) try file.setLength(io, 0);
        const stat = try file.stat(io);
        if (stat.size > transfer.size) return error.CorruptPendingTransfer;
        var chunk_arena = std.heap.ArenaAllocator.init(a);
        defer chunk_arena.deinit();
        var offset = if (stat.size == transfer.size) stat.size else stat.size - stat.size % chunk_size;
        while (offset < transfer.size) {
            defer _ = chunk_arena.reset(.{ .retain_with_limit = 512 * 1024 });
            const ca = chunk_arena.allocator();
            const chunk_caller: cli.Caller = .{ .a = ca, .io = io, .path = path, .address = args[1], .credentials = credentials, .local_network = local_network, .json = json, .session = session_ptr };
            const Chunk = struct { offset: u64, data: []const u8, hash: []const u8, size: u64 };
            const chunk = try chunk_caller.result(.{ .action = .download_chunk, .id = pending.id, .offset = offset }, null, Chunk);
            const bytes = try p.unhex(ca, chunk.data);
            if (chunk.offset != offset or chunk.size != transfer.size or bytes.len != @min(chunk_size, transfer.size - offset) or !p.eql(p.hash(bytes), try p.parseHash(chunk.hash))) return error.HashMismatch;
            try file.writePositionalAll(io, bytes, offset);
            try file.sync(io);
            offset += bytes.len;
        }
    }
    if (!upload) {
        const bytes = try std.Io.Dir.cwd().readFileAlloc(io, file_path, a, .limited(objects.max_bundle + 1));
        if (bytes.len != transfer.size or !p.eql(p.hash(bytes), try p.parseHash(transfer.hash))) return error.HashMismatch;
        if (seed) {
            // Explicit administrative seed export; pin the expected project before installation.
            var db = try db_mod.RepoDb.deserializeFromBytes(a, bytes);
            defer db.deinit();
            if (!p.eql(try adapter.projectId(&db), link.project) or db.getConfig("p2p.readonly") == null) return error.InvalidSeedSnapshot;
            _ = try db.verifyIntegrity();
            const installed = blk: {
                const installed_path = try std.fmt.allocPrint(a, "{s}/.vcs/db.vcs", .{args[3]});
                var previous = db_mod.RepoDb.loadFromFile(a, io, installed_path) catch |err| switch (err) {
                    error.FileNotFound => break :blk false,
                    else => return err,
                };
                defer previous.deinit();
                if (!std.mem.eql(u8, previous.getConfig("local.install.hash") orelse "", transfer.hash)) return error.SeedDirectoryAlreadyExists;
                _ = try previous.verifyIntegrity();
                break :blk true;
            };
            if (!installed) try @import("recovery.zig").install(a, io, bytes, args[3], false);
        } else {
            const lock = try host.lockRepository(a, io, path);
            defer lock.close(io);
            var db = try db_mod.RepoDb.loadFromFile(a, io, path);
            defer db.deinit();
            var bundle = try objects.decodeWithBase(a, bytes, &db);
            defer bundle.db.deinit();
            if (!p.eql(bundle.head_hash, try p.parseHash(transfer.proposed))) return error.HashMismatch;
            const cid = try objects.importInto(a, &db, &bundle);
            const tracked_branch = if (pending.proposal.len != 0) try std.fmt.allocPrint(a, "reviews/{s}", .{pending.proposal}) else branch;
            const tracking = try std.fmt.allocPrint(a, "peers/{s}/{s}", .{ try p.hex(a, &link.project), tracked_branch });
            const old = if (db.findBranchByName(tracking)) |b| db.branches.items[b].head_commit else null;
            if (!try db.compareAndSwapBranchHead(tracking, old, cid)) return error.StaleHead;
            if (pending.proposal.len == 0) {
                try updateMatchingPeerHeads(a, &db, link.project, branch, cid);
            }
            try db.saveToFile(io, path);
        }
    }
    transfer = try caller.result(.{ .action = .transfer_finish, .id = pending.id }, derived(pending.id, "finish", 0), t.Transfer);
    const lock = try host.lockRepository(a, io, path);
    defer lock.close(io);
    var db = try db_mod.RepoDb.loadFromFile(a, io, path);
    defer db.deinit();
    _ = db.unsetConfig(key);
    if (upload and pending.proposal.len == 0) {
        var pub_cid_opt: ?u32 = null;
        if (p.parseHash(pending.head)) |target_hash| {
            const hashes = try db.computeAllCommitStructuralHashes(a);
            defer a.free(hashes);
            for (hashes, 0..) |h, i| {
                if (p.eql(h, target_hash)) {
                    pub_cid_opt = @intCast(i);
                    break;
                }
            }
        } else |_| {}
        if (pub_cid_opt == null) {
            if (db.findBranchByName(branch)) |b_id| {
                pub_cid_opt = db.branches.items[b_id].head_commit;
            }
        }
        if (pub_cid_opt) |pub_cid| {
            try updateMatchingPeerHeads(a, &db, link.project, branch, pub_cid);
            const proj_hex = try p.hex(a, &link.project);
            defer a.free(proj_hex);
            const tracking = try std.fmt.allocPrint(a, "peers/{s}/{s}", .{ proj_hex, branch });
            defer a.free(tracking);
            if (db.findBranchByName(tracking)) |t_bid| {
                db.branches.items[t_bid].head_commit = pub_cid;
            }
        }
    }
    try db.saveToFile(io, path);
    std.Io.Dir.cwd().deleteFile(io, file_path) catch {};
    if (json) try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, .{ .ok = true, .operation = if (upload) "publish" else if (seed) "seed" else "fetch", .head = transfer.proposed, .bytes = transfer.size, .checkout_preserved = true }, .{})}) else try out.print("{s}: {s} ({d} bytes); checkout preserved\n", .{ if (upload) "Published" else if (seed) "Seed created" else "Fetched", transfer.proposed, transfer.size });
}
