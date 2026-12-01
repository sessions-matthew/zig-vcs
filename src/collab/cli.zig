//! Human and agent entry points share one bounded, typed JSON command API.
const std = @import("std");
const p = @import("../p2p/protocol.zig");
const identity = @import("../p2p/identity.zig");
const keys = @import("../p2p/cli.zig");
const adapter = @import("../p2p/repo_adapter.zig");
const client = @import("../p2p/client.zig");
const host = @import("../p2p/host.zig");
const db_mod = @import("../storage/repo_db.zig");
const materializer = @import("../worktree/materializer.zig");
const sm = @import("store.zig");
const t = @import("types.zig");
const Link = @import("link.zig").Link;
const A = std.mem.Allocator;
const defaults_mod = @import("../p2p/defaults.zig");
const local_mod = @import("../p2p/local.zig");

pub fn mapRemoteError(err_opt: ?[]const u8) anyerror {
    const code = err_opt orelse return error.CollaborationRejected;
    const Map = [_]struct { k: []const u8, e: anyerror }{
        .{ .k = "PermissionDenied", .e = error.PermissionDenied },
        .{ .k = "ApprovalsRequired", .e = error.ApprovalsRequired },
        .{ .k = "VerificationRequired", .e = error.VerificationRequired },
        .{ .k = "ChangesRequested", .e = error.ChangesRequested },
        .{ .k = "ProposalNotPrepared", .e = error.ProposalNotPrepared },
        .{ .k = "AuthorCannotApprove", .e = error.AuthorCannotApprove },
        .{ .k = "UntrustedVerifier", .e = error.UntrustedVerifier },
        .{ .k = "UntrustedReviewer", .e = error.UntrustedReviewer },
        .{ .k = "AuthorityFenced", .e = error.AuthorityFenced },
        .{ .k = "ReadOnlyReplica", .e = error.ReadOnlyReplica },
        .{ .k = "ProtectedBranch", .e = error.ProtectedBranch },
        .{ .k = "DirectWriteBlocked", .e = error.ProtectedBranch },
        .{ .k = "StaleHead", .e = error.StaleHead },
        .{ .k = "StaleVersion", .e = error.StaleVersion },
        .{ .k = "TransferAlreadyExists", .e = error.TransferAlreadyExists },
        .{ .k = "ProposalNotFound", .e = error.ProposalNotFound },
        .{ .k = "JoinNotFound", .e = error.JoinNotFound },
        .{ .k = "InviteNotFound", .e = error.InviteNotFound },
        .{ .k = "TaskNotFound", .e = error.TaskNotFound },
        .{ .k = "InvalidGrant", .e = error.InvalidGrant },
        .{ .k = "InvalidInvite", .e = error.InvalidInvite },
    };
    for (Map) |entry| if (std.mem.eql(u8, code, entry.k)) return entry.e;
    return error.CollaborationRejected;
}

pub const Caller = struct {
    a: A,
    io: std.Io,
    path: []const u8,
    address: []const u8,
    credentials: identity.Credentials,
    local_network: bool,
    json: bool = false,
    session: ?*client.Session = null,
    pub fn call(self: Caller, cmd: t.Command, id: ?[16]u8) ![]u8 {
        const payload = try sm.json(self.a, cmd);
        defer self.a.free(payload);
        return self.raw(payload, id);
    }
    pub fn raw(self: Caller, json: []const u8, id: ?[16]u8) ![]u8 {
        var request: p.Request = .{ .project = undefined, .id = undefined, .operation = .rpc, .branch = "project", .expected = @splat(0), .proposed = @splat(0), .payload = json };
        if (id) |v| request.id = v else try self.io.randomSecure(&request.id);
        if (std.mem.eql(u8, self.address, "local")) {
            const lock = try host.lockRepository(self.a, self.io, self.path);
            defer lock.close(self.io);
            var db = try db_mod.RepoDb.loadFromFile(self.a, self.io, self.path);
            defer db.deinit();
            request.project = try adapter.projectId(&db);
            var nonce: p.Hash = undefined;
            try self.io.randomSecure(&nonce);
            const proof = try identity.Proof.create(self.credentials, @splat(0), nonce, try request.digest(self.a));
            var repo: adapter.Adapter = .{ .db = &db, .io = self.io, .path = self.path };
            return repo.repository().rpc(self.a, proof, request, db_mod.currentUnixTimestampSec());
        }
        const link = try Link.parse(self.address);
        request.project = link.project;
        var seed: p.Hash = undefined;
        try self.io.randomSecure(&seed);
        defer @memset(&seed, 0);
        const response = try client.exchangePinnedWithSession(self.a, self.io, seed, self.session, if (link.address.len != 0) link.address else try p.hex(self.a, &link.endpoint), self.local_network, self.credentials, request, link.endpoint);
        defer self.a.free(response);
        return self.a.dupe(u8, response[1..]);
    }
    pub fn result(self: Caller, cmd: t.Command, id: ?[16]u8, comptime T: type) !T {
        const bytes = try self.call(cmd, id);
        const Reply = struct { ok: bool, result: ?T = null, err: ?[]const u8 = null };
        const reply = try std.json.parseFromSliceLeaky(Reply, self.a, bytes, .{ .allocate = .alloc_always, .ignore_unknown_fields = true });
        if (!reply.ok) {
            return mapRemoteError(reply.err);
        }
        return reply.result orelse return error.InvalidCollaborationResponse;
    }
};
pub fn requestId(text: []const u8) !?[16]u8 {
    if (std.mem.eql(u8, text, "-")) return null;
    if (text.len != 32) return error.InvalidRequestId;
    for (text) |ch| {
        if (!((ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f'))) return error.InvalidRequestId;
    }
    var id: [16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&id, text);
    return id;
}
fn knownCommand(cmd: []const u8) bool {
    for ([_][]const u8{ "call", "poll", "link", "grant-token", "review", "sync-fetch", "sync-publish", "seed", "pending", "transfer-gc", "backup", "restore", "recover", "activate-handover", "fork", "identity-backup", "identity-restore", "device-renew", "owner-rotate" }) |name|
        if (std.mem.eql(u8, name, cmd)) return true;
    return false;
}
pub fn execute(backing: A, io: std.Io, workspace: []const u8, args: []const []const u8, out: *std.Io.Writer) !bool {
    return executeWithColor(backing, io, workspace, args, out, false);
}
pub fn executeWithColor(backing: A, io: std.Io, workspace: []const u8, args: []const []const u8, out: *std.Io.Writer, use_color: bool) !bool {
    if (!knownCommand(args[0])) return false;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    const cmd = args[0];
    if (std.mem.eql(u8, cmd, "identity-backup") or std.mem.eql(u8, cmd, "identity-restore") or std.mem.eql(u8, cmd, "device-renew")) {
        try @import("recovery.zig").identityCommand(a, io, args, out);
        return true;
    }
    if (std.mem.eql(u8, cmd, "restore")) {
        try @import("recovery.zig").restore(a, io, args, out);
        return true;
    }
    var ctx = try materializer.resolveWorkspaceContext(a, io, workspace);
    defer ctx.deinit(a);
    if (std.mem.eql(u8, cmd, "pending")) {
        try @import("sync.zig").pendingCommandWithColor(a, io, ctx.db_path, args, out, use_color);
        return true;
    }
    if (std.mem.eql(u8, cmd, "call") or std.mem.eql(u8, cmd, "poll")) {
        const polling = std.mem.eql(u8, cmd, "poll");
        // Short ergonomic form: `peer call '<json>' [--peer <p>] [--device <d>] [--local]`
        if (!polling and args.len >= 2 and (args[1].len > 0 and args[1][0] == '{')) {
            const raw_json = args[1];
            var peer_opt: ?[]const u8 = null;
            var dev_opt: ?[]const u8 = null;
            var local_network = false;
            var req_id_opt: ?[16]u8 = null;
            var i: usize = 2;
            while (i < args.len) : (i += 1) {
                const arg = args[i];
                if (std.mem.eql(u8, arg, "--local")) {
                    local_network = true;
                } else if (std.mem.eql(u8, arg, "--peer") and i + 1 < args.len) {
                    i += 1;
                    peer_opt = args[i];
                } else if (std.mem.eql(u8, arg, "--device") and i + 1 < args.len) {
                    i += 1;
                    dev_opt = args[i];
                } else if (std.mem.eql(u8, arg, "--request-id") and i + 1 < args.len) {
                    i += 1;
                    req_id_opt = try requestId(args[i]);
                } else return error.InvalidPeerArguments;
            }
            const resolved = try resolveShortPeerAndCreds(a, io, ctx.db_path, peer_opt, dev_opt);
            const caller: Caller = .{ .a = a, .io = io, .path = ctx.db_path, .address = resolved.address, .credentials = resolved.creds, .local_network = local_network };
            const command = try std.json.parseFromSliceLeaky(t.Command, a, raw_json, .{});
            var auto_id: [16]u8 = undefined;
            const id: ?[16]u8 = if (req_id_opt) |rid| rid else if (t.mutation(command.action)) blk_id: {
                try io.randomSecure(&auto_id);
                break :blk_id auto_id;
            } else null;
            const response = try caller.raw(raw_json, id);
            try out.print("{s}\n", .{response});
            const Envelope = struct { ok: bool, err: ?[]const u8 = null };
            const env = std.json.parseFromSliceLeaky(Envelope, a, response, .{ .ignore_unknown_fields = true }) catch return error.InvalidCollaborationResponse;
            if (!env.ok) {
                try out.flush();
                return mapRemoteError(env.err);
            }
            return true;
        }
        const n: usize = if (polling) 4 else 5;
        if (args.len != n and !(args.len == n + 1 and std.mem.eql(u8, args[n], "--local"))) return error.InvalidPeerArguments;
        const caller: Caller = .{ .a = a, .io = io, .path = ctx.db_path, .address = args[1], .credentials = try keys.readDevice(a, io, args[2]), .local_network = args.len == n + 1 };
        if (polling) try poll(caller, args[3], out) else {
            const command = try std.json.parseFromSliceLeaky(t.Command, a, args[4], .{});
            const id = try requestId(args[3]);
            if (id == null and t.mutation(command.action)) return error.MutationRequiresRequestId;
            const response = try caller.raw(args[4], id);
            try out.print("{s}\n", .{response});
            const Envelope = struct { ok: bool, err: ?[]const u8 = null };
            const env = std.json.parseFromSliceLeaky(Envelope, a, response, .{ .ignore_unknown_fields = true }) catch return error.InvalidCollaborationResponse;
            if (!env.ok) {
                try out.flush();
                return mapRemoteError(env.err);
            }
        }
        return true;
    }
    if (std.mem.eql(u8, cmd, "sync-fetch") or std.mem.eql(u8, cmd, "sync-publish") or std.mem.eql(u8, cmd, "seed")) {
        try @import("sync.zig").execute(a, io, ctx.db_path, args, out);
        return true;
    }
    const lock = try host.lockRepository(a, io, ctx.db_path);
    defer lock.close(io);
    var db = try db_mod.RepoDb.loadFromFile(a, io, ctx.db_path);
    defer db.deinit();
    if (std.mem.eql(u8, cmd, "link")) {
        if (args.len != 2 and args.len != 3) return error.InvalidPeerArguments;
        try out.print("{s}\n", .{try (Link{ .project = try adapter.projectId(&db), .endpoint = try p.parseHash(args[1]), .invite = if (args.len == 3) args[2] else "" }).format(a)});
    } else if (std.mem.eql(u8, cmd, "grant-token")) {
        const now = db_mod.currentUnixTimestampSec();
        const short_form = args.len >= 4 and (if (p.parseHash(args[1])) |_| true else |_| false) and std.meta.stringToEnum(@import("../p2p/policy.zig").Role, args[2]) != null;
        if (short_form) {
            if (args.len != 4 and args.len != 5) return error.InvalidPeerArguments;
            const home = try defaults_mod.rootPath(a);
            const owner = try (defaults_mod.Defaults{ .root = home }).user(a, io);
            if (!p.eql(owner.public_key.toBytes(), try adapter.ownerId(&db))) return error.NotProjectOwner;
            const expires = if (args.len == 5) try keys.parseExpiryOrDuration(args[4], now) else now + 90 * 86400;
            var grant: @import("../p2p/policy.zig").Grant = .{ .project = try adapter.projectId(&db), .user = try p.parseHash(args[1]), .role = std.meta.stringToEnum(@import("../p2p/policy.zig").Role, args[2]) orelse return error.InvalidRole, .branch = args[3], .expires = expires };
            if (grant.expires <= now) return error.ExpiredGrant;
            try grant.sign(a, owner);
            try out.print("{s}\n", .{try p.hex(a, try grant.encode(a))});
        } else {
            if (args.len != 5 and args.len != 6) return error.InvalidPeerArguments;
            const owner = try keys.readKey(a, io, args[1]);
            if (!p.eql(owner.public_key.toBytes(), try adapter.ownerId(&db))) return error.NotProjectOwner;
            const expires = if (args.len == 6) try keys.parseExpiryOrDuration(args[5], now) else now + 90 * 86400;
            var grant: @import("../p2p/policy.zig").Grant = .{ .project = try adapter.projectId(&db), .user = try p.parseHash(args[2]), .role = std.meta.stringToEnum(@import("../p2p/policy.zig").Role, args[3]) orelse return error.InvalidRole, .branch = args[4], .expires = expires };
            if (grant.expires <= now) return error.ExpiredGrant;
            try grant.sign(a, owner);
            try out.print("{s}\n", .{try p.hex(a, try grant.encode(a))});
        }
    } else if (std.mem.eql(u8, cmd, "review")) {
        if (args.len != 3) return error.InvalidPeerArguments;
        const s: sm.Store = .{ .db = &db, .allocator = a };
        const proposal = if (t.validId(args[1])) try s.get(t.Proposal, "proposal", args[1]) else null;
        const hash = if (proposal) |v| if (v.candidate.len != 0) v.candidate else v.head else args[1];
        const hashes = try db.computeAllCommitStructuralHashes(a);
        var cid: ?u32 = null;
        for (hashes, 0..) |h, i| if (p.eql(h, try p.parseHash(hash))) {
            cid = @intCast(i);
            break;
        };
        if (cid == null) return error.UnknownCommit;
        // Reserve a new directory: reviewing never overwrites an existing checkout.
        try std.Io.Dir.cwd().createDir(io, args[2], .default_dir);
        errdefer std.Io.Dir.cwd().deleteTree(io, args[2]) catch {};
        const directory = try std.Io.Dir.cwd().realPathFileAlloc(io, args[2], a);
        const branch = try std.fmt.allocPrint(a, "reviews/{s}", .{hash});
        if (db.findBranchByName(branch) == null) _ = try db.compareAndSwapBranchHead(branch, null, cid.?);
        const name = try std.fmt.allocPrint(a, "review-{d}", .{db.worktrees.items.len});
        const wt = try materializer.createLinkedWorktreeOnDisk(a, io, &db, ctx.db_path, name, directory, branch);
        try db.saveToFile(io, ctx.db_path);
        try out.print("Review worktree {d}: {s} at {s}\n", .{ wt, directory, hash });
    } else if (std.mem.eql(u8, cmd, "transfer-gc")) {
        if (args.len != 1) return error.InvalidPeerArguments;
        try @import("recovery.zig").transferGc(a, io, &db, ctx.db_path, out);
    } else try @import("recovery.zig").repositoryCommand(a, io, &db, ctx.db_path, args, out);
    return true;
}

fn resolveShortPeerAndCreds(
    a: A,
    io: std.Io,
    db_path: []const u8,
    peer_opt: ?[]const u8,
    dev_opt: ?[]const u8,
) !struct { address: []const u8, creds: identity.Credentials } {
    var db = try db_mod.RepoDb.loadFromFileLazy(a, io, db_path);
    defer db.deinit();

    var address: []const u8 = "local";
    var pinned_dev: ?[]const u8 = null;
    if (peer_opt) |peer_arg| {
        if (std.mem.startsWith(u8, peer_arg, "zigvcs://") or std.mem.eql(u8, peer_arg, "local")) {
            address = peer_arg;
        } else {
            const peer = try local_mod.resolve(a, &db, peer_arg);
            address = peer.link;
            pinned_dev = peer.device_file;
        }
    } else if (local_mod.defaultPeerName(&db)) |def_name| {
        const peer = try local_mod.resolve(a, &db, def_name);
        address = peer.link;
        pinned_dev = peer.device_file;
    } else if (db.getConfig("p2p.project") != null) {
        address = "local";
    } else return error.UnknownNamedPeer;

    const creds = if (dev_opt) |df|
        try keys.readDevice(a, io, df)
    else if (pinned_dev) |pf|
        try keys.readDevice(a, io, pf)
    else blk_dev: {
        const home = try defaults_mod.rootPath(a);
        const df = try (defaults_mod.Defaults{ .root = home }).deviceFile(a, io);
        break :blk_dev try keys.readDevice(a, io, df);
    };
    return .{ .address = address, .creds = creds };
}

fn poll(caller: Caller, name: []const u8, out: *std.Io.Writer) !void {
    if (!t.validId(name)) return error.InvalidCursorName;
    const scope = try p.hex(caller.a, &p.hash(try std.fmt.allocPrint(caller.a, "{s}:{s}:{s}", .{ caller.address, try p.hex(caller.a, &caller.credentials.certificate.device), name })));
    const key = try std.fmt.allocPrint(caller.a, "local.cursor.{s}", .{scope});
    const cursor = blk: {
        const lock = try host.lockRepository(caller.a, caller.io, caller.path);
        defer lock.close(caller.io);
        var db = try db_mod.RepoDb.loadFromFile(caller.a, caller.io, caller.path);
        defer db.deinit();
        break :blk try std.fmt.parseInt(u64, db.getConfig(key) orelse "0", 10);
    };
    const Page = struct { events: []t.Event, cursor: u64, latest: u64 };
    const page = try caller.result(.{ .action = .events, .cursor = cursor, .limit = 100 }, null, Page);
    for (page.events) |event| {
        const project = if (event.proof.len != 0) try sm.verifyEvidence(caller.a, event) else try sm.verifyRotation(caller.a, event);
        if (!std.mem.eql(u8, caller.address, "local") and !p.eql(project, (try Link.parse(caller.address)).project)) return error.WrongProject;
    }
    try out.print("{s}\n", .{try sm.json(caller.a, page)});
    try out.flush();
    // At-least-once delivery: output first, persist cursor second; consumers deduplicate sequence IDs.
    const lock = try host.lockRepository(caller.a, caller.io, caller.path);
    defer lock.close(caller.io);
    var db = try db_mod.RepoDb.loadFromFile(caller.a, caller.io, caller.path);
    defer db.deinit();
    const current = try std.fmt.parseInt(u64, db.getConfig(key) orelse "0", 10);
    if (current < page.cursor) {
        try db.setConfig(key, try std.fmt.allocPrint(caller.a, "{d}", .{page.cursor}));
        try db.saveToFile(caller.io, caller.path);
    }
}
