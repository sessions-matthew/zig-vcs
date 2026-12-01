//! Repository-local peer names and read-only effective context/status.
const std = @import("std");
const p = @import("protocol.zig");
const db_mod = @import("../storage/repo_db.zig");
const keys = @import("cli.zig");
const identity = @import("identity.zig");
const defaults_mod = @import("defaults.zig");
const materializer = @import("../worktree/materializer.zig");
const host = @import("host.zig");
const adapter = @import("repo_adapter.zig");
const objects = @import("objects.zig");
const collab = @import("../collab/cli.zig");
const sync = @import("../collab/sync.zig");
const control = @import("../server/control.zig");
const Link = @import("../collab/link.zig").Link;
const A = std.mem.Allocator;
const prefix = "local.peer.";
pub const Peer = struct { link: []const u8, device_file: []const u8, user: []const u8, device: []const u8, branch: []const u8, mirrors: []const []const u8 = &.{} };
fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
fn valid(name: []const u8) bool {
    return @import("../server/registry.zig").validName(name) and !eq(name, "local");
}
fn key(a: A, name: []const u8) ![]u8 {
    if (!valid(name)) return error.InvalidPeerName;
    return std.fmt.allocPrint(a, "{s}{s}", .{ prefix, name });
}
pub fn hasPeer(a: A, db: *const db_mod.RepoDb, name: []const u8) bool {
    const cfg_key = key(a, name) catch return false;
    defer a.free(cfg_key);
    return db.getConfig(cfg_key) != null;
}

pub fn defaultPeerName(db: *const db_mod.RepoDb) ?[]const u8 {
    var single: ?[]const u8 = null;
    var count: usize = 0;
    for (db.configs.items) |cfg| {
        if (!std.mem.startsWith(u8, cfg.name, prefix)) continue;
        const pname = cfg.name[prefix.len..];
        if (eq(pname, "origin")) return "origin";
        single = pname;
        count += 1;
    }
    return if (count == 1) single else null;
}

pub fn resolve(a: A, db: *const db_mod.RepoDb, name: []const u8) !Peer {
    const text = db.getConfig(try key(a, name)) orelse return error.UnknownNamedPeer;
    const value = try std.json.parseFromSliceLeaky(Peer, a, text, .{ .allocate = .alloc_always });
    _ = try Link.parse(value.link);
    if (!p.validBranch(value.branch) or !std.fs.path.isAbsolute(value.device_file)) return error.InvalidPeerConfiguration;
    return value;
}
pub fn credentials(a: A, io: std.Io, peer: Peer) !identity.Credentials {
    const value = try keys.readDevice(a, io, peer.device_file);
    if (!p.eql(value.certificate.user, try p.parseHash(peer.user)) or !p.eql(value.certificate.device, try p.parseHash(peer.device))) return error.PeerCredentialChanged;
    return value;
}
fn writeCol(out: *std.Io.Writer, color: []const u8, text: []const u8, reset: []const u8, width: usize) !void {
    try out.print("{s}{s}{s}", .{ color, text, if (color.len != 0) reset else "" });
    const pad = if (width > text.len) width - text.len else 0;
    try out.splatByteAll(' ', pad + 2);
}

fn printValue(a: A, out: *std.Io.Writer, value: anytype, json: bool, use_color: bool) !void {
    if (json) return out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, value, .{})});
    const object = try std.json.parseFromSliceLeaky(std.json.Value, a, try std.json.Stringify.valueAlloc(a, value, .{}), .{});
    const c_key = if (use_color) "\x1b[2m" else "";
    const c_dim = if (use_color) "\x1b[2m" else "";
    const c_green = if (use_color) "\x1b[32m" else "";
    const c_red = if (use_color) "\x1b[31m" else "";
    const c_cyan = if (use_color) "\x1b[36m" else "";
    const c_rst = if (use_color) "\x1b[0m" else "";
    var it = object.object.iterator();
    while (it.next()) |field| {
        const k = field.key_ptr.*;
        try out.print("  {s}{s}:{s}", .{ c_key, k, c_rst });
        const pad = if (k.len < 20) 20 - k.len else 1;
        try out.splatByteAll(' ', pad);
        switch (field.value_ptr.*) {
            .null => try out.print("{s}(none){s}\n", .{ c_dim, c_rst }),
            .bool => |b| try out.print("{s}{any}{s}\n", .{ if (b) c_green else c_dim, b, c_rst }),
            .integer => |iv| {
                if (std.mem.eql(u8, k, "device_expires")) {
                    if (iv <= 0) {
                        try out.print("{s}(none){s}\n", .{ c_dim, c_rst });
                    } else {
                        var dbuf: [25]u8 = undefined;
                        const dstr = db_mod.formatTimestampWithOffsetBuf(iv, 0, &dbuf);
                        try out.print("{s}\n", .{dstr});
                    }
                } else {
                    try out.print("{d}\n", .{iv});
                }
            },
            .string => |s| {
                if (std.mem.eql(u8, k, "link") and s.len > 64) {
                    var lbuf: [96]u8 = undefined;
                    const compact = control.formatCompactLink(s, &lbuf);
                    try out.print("{s}{s}{s}\n", .{ c_dim, compact, c_rst });
                } else if (std.mem.eql(u8, s, "valid")) {
                    try out.print("{s}{s}{s}\n", .{ c_green, s, c_rst });
                } else if (std.mem.eql(u8, s, "missing or expired")) {
                    try out.print("{s}{s}{s}\n", .{ c_red, s, c_rst });
                } else if (std.mem.eql(u8, k, "branch")) {
                    try out.print("{s}{s}{s}\n", .{ c_cyan, s, c_rst });
                } else if (std.mem.eql(u8, k, "source") or std.mem.eql(u8, k, "remote_access")) {
                    try out.print("{s}{s}{s}\n", .{ c_dim, s, c_rst });
                } else {
                    try out.print("{s}\n", .{s});
                }
            },
            else => try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, field.value_ptr.*, .{})}),
        }
    }
}
pub fn execute(backing: A, io: std.Io, workspace: []const u8, raw: []const []const u8, out: *std.Io.Writer, home: []const u8) !bool {
    return executeWithColor(backing, io, workspace, raw, out, home, false);
}
pub fn executeWithColor(backing: A, io: std.Io, workspace: []const u8, raw: []const []const u8, out: *std.Io.Writer, home: []const u8, use_color: bool) !bool {
    const cmd = raw[0];
    if (!eq(cmd, "add") and !eq(cmd, "remove") and !eq(cmd, "list") and !eq(cmd, "status") and !eq(cmd, "config")) return false;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    var args: std.ArrayList([]const u8) = .empty;
    var json = false;
    var local_network = false;
    for (raw) |arg| {
        if (eq(arg, "--json")) json = true else if (eq(arg, "--local")) local_network = true else try args.append(a, arg);
    }
    var ctx = materializer.resolveWorkspaceContext(a, io, workspace) catch |err| {
        if ((eq(cmd, "status") or eq(cmd, "config")) and err == error.FileNotFound) {
            try @import("../server/cli.zig").executeInDirectoryWithColor(a, io, workspace, raw, out, home, use_color);
            return true;
        }
        return err;
    };
    defer ctx.deinit(a);
    const mutation = eq(cmd, "add") or eq(cmd, "remove");
    var lock: ?std.Io.File = null;
    defer if (lock) |file| file.close(io);
    if (mutation) lock = try host.lockRepository(a, io, ctx.db_path);
    var db = try db_mod.RepoDb.loadFromFile(a, io, ctx.db_path);
    var db_alive = true;
    defer if (db_alive) db.deinit();
    if (eq(cmd, "add")) {
        if (args.items.len < 2 or args.items.len > 5) return error.InvalidPeerArguments;
        const peer_name = args.items[1];
        const config_key = try key(a, peer_name);
        if (db.getConfig(config_key) != null) return error.PeerAlreadyExists;
        const cur_branch = try a.dupe(u8, db.branches.items[db.worktrees.items[ctx.wt_id].branch_id].name);

        const is_raw_link = args.items.len >= 3 and std.mem.startsWith(u8, args.items[2], "zigvcs://");
        if (!is_raw_link) {
            if (args.items.len > 4) return error.InvalidPeerArguments;
            const branch = if (args.items.len == 4) args.items[3] else cur_branch;
            if (!p.validBranch(branch)) return error.InvalidBranch;

            var server_name: []const u8 = peer_name;
            var repo_name: []const u8 = "";
            if (args.items.len == 2) {
                repo_name = try control.defaultRepoNameFromWorkspace(a, io, ctx.worktree_dir);
            } else if (control.parseServerRepoSpec(args.items[2])) |spec| {
                server_name = spec.server;
                repo_name = spec.repo;
            } else {
                repo_name = args.items[2];
            }

            db_alive = false;
            db.deinit();
            if (lock) |file| {
                file.close(io);
                lock = null;
            }

            const ensured = try control.ensureRemoteRepoForPush(a, io, home, server_name, repo_name, branch, local_network, null);
            const cert = try keys.readDevice(a, io, ensured.server.device_file);
            const value: Peer = .{
                .link = ensured.link,
                .device_file = ensured.server.device_file,
                .user = try p.hex(a, &cert.certificate.user),
                .device = try p.hex(a, &cert.certificate.device),
                .branch = branch,
                .mirrors = ensured.mirrors,
            };

            lock = try host.lockRepository(a, io, ctx.db_path);
            db = try db_mod.RepoDb.loadFromFile(a, io, ctx.db_path);
            db_alive = true;
            if (db.getConfig(config_key) != null) return error.PeerAlreadyExists;
            try db.setConfig(config_key, try std.json.Stringify.valueAlloc(a, value, .{}));
            try db.saveToFile(io, ctx.db_path);
            if (json) {
                try printValue(a, out, .{ .ok = true, .name = peer_name, .server = ensured.server.name, .repository = repo_name, .created = ensured.created }, true, use_color);
            } else {
                try out.print("Added peer '{s}' -> {s}/{s} (branch '{s}').\n", .{ peer_name, ensured.server.name, repo_name, branch });
            }
            return true;
        }

        if (args.items.len < 3 or args.items.len > 5) return error.InvalidPeerArguments;
        _ = try Link.parse(args.items[2]);
        const device_path = if (args.items.len >= 4) try std.Io.Dir.cwd().realPathFileAlloc(io, args.items[3], a) else try (defaults_mod.Defaults{ .root = home }).deviceFile(a, io);
        try keys.ensureOutsideCheckout(a, io, device_path);
        const cert = try keys.readDevice(a, io, device_path);
        const branch = if (args.items.len == 5) args.items[4] else cur_branch;
        if (!p.validBranch(branch)) return error.InvalidBranch;
        const value: Peer = .{ .link = args.items[2], .device_file = device_path, .user = try p.hex(a, &cert.certificate.user), .device = try p.hex(a, &cert.certificate.device), .branch = branch };
        try db.setConfig(config_key, try std.json.Stringify.valueAlloc(a, value, .{}));
        try db.saveToFile(io, ctx.db_path);
        if (json) try printValue(a, out, .{ .ok = true, .name = peer_name }, true, use_color) else try out.print("Added peer '{s}' for branch '{s}'.\n", .{ peer_name, branch });
    } else if (eq(cmd, "remove")) {
        if (args.items.len != 2) return error.InvalidPeerArguments;
        const peer = try resolve(a, &db, args.items[1]);
        for (db.configs.items) |cfg| if (std.mem.startsWith(u8, cfg.name, "local.pending.")) {
            const pending = try std.json.parseFromSliceLeaky(sync.Pending, a, cfg.path, .{});
            if (eq(pending.address, peer.link)) return error.PendingPeerTransfer;
        };
        _ = db.unsetConfig(try key(a, args.items[1]));
        db.removeRemoteTrackingHeads(args.items[1]);
        try db.saveToFile(io, ctx.db_path);
        if (json) try printValue(a, out, .{ .ok = true }, true, use_color) else try out.print("Removed local connection '{s}'; remote access grants are unchanged.\n", .{args.items[1]});
    } else if (eq(cmd, "list")) {
        if (args.items.len != 1) return error.InvalidPeerArguments;
        var peers: std.ArrayList(struct { name: []const u8, connection: Peer }) = .empty;
        for (db.configs.items) |cfg| if (std.mem.startsWith(u8, cfg.name, prefix)) try peers.append(a, .{ .name = cfg.name[prefix.len..], .connection = try resolve(a, &db, cfg.name[prefix.len..]) });
        if (json) try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, peers.items, .{})}) else {
            const c_bold = if (use_color) "\x1b[1m" else "";
            const c_name = if (use_color) "\x1b[1;36m" else "";
            const c_br = if (use_color) "\x1b[36m" else "";
            const c_head = if (use_color) "\x1b[33m" else "";
            const c_srv = if (use_color) "\x1b[32m" else "";
            const c_dim = if (use_color) "\x1b[2m" else "";
            const c_rst = if (use_color) "\x1b[0m" else "";

            const servers = control.listServers(a, io, home) catch &.{};
            try out.print("{s}NAME                BRANCH              HEAD    SERVER          PROJECT       ENDPOINT{s}\n", .{ c_bold, c_rst });
            for (peers.items) |entry| {
                const link = try Link.parse(entry.connection.link);
                const proj_hex = std.fmt.bytesToHex(link.project, .lower);
                const ep_hex = std.fmt.bytesToHex(link.endpoint, .lower);
                const ref_spec = try std.fmt.allocPrint(a, "{s}/{s}", .{ entry.name, entry.connection.branch });
                const head_cid: ?db_mod.CommitId = db.resolveRemoteTrackingCommit(ref_spec) orelse if (db.resolveBranchOrPeerRef(ref_spec)) |bid| db.branches.items[bid].head_commit else null;
                const head_str = if (head_cid) |cid| try std.fmt.allocPrint(a, "c{d}", .{cid}) else "-";

                var paired_alias: ?[]const u8 = null;
                for (servers) |s| {
                    if (eq(s.endpoint, &ep_hex)) {
                        paired_alias = s.name;
                        break;
                    }
                }
                const srv_label = paired_alias orelse "-";

                try writeCol(out, c_name, entry.name, c_rst, 18);
                try writeCol(out, c_br, entry.connection.branch, c_rst, 18);
                try writeCol(out, if (head_cid != null) c_head else c_dim, head_str, c_rst, 6);
                try writeCol(out, if (paired_alias != null) c_srv else c_dim, srv_label, c_rst, 14);
                try writeCol(out, c_dim, proj_hex[0..12], c_rst, 12);
                try out.print("{s}{s}{s}\n", .{ c_dim, ep_hex[0..12], c_rst });
            }
            if (peers.items.len == 0) try out.print("{s}No named peers. Run 'zig_vcs push <server>' or 'zig_vcs peer add <server> [repo]'.{s}\n", .{ c_dim, c_rst });
        }
    } else if (eq(cmd, "config")) {
        if (args.items.len > 2) return error.InvalidPeerArguments;
        if (args.items.len == 2) {
            const value = try resolve(a, &db, args.items[1]);
            try printValue(a, out, .{ .name = args.items[1], .link = value.link, .branch = value.branch, .mirrors = value.mirrors, .device_file = value.device_file, .user = value.user, .device = value.device, .source = "repository-local named peer" }, json, use_color);
        } else try printValue(a, out, .{ .repository = ctx.db_path, .repository_source = "current worktree", .user_key = try std.fs.path.join(a, &.{ home, "user.key" }), .user_key_source = "user defaults", .device_key = try std.fs.path.join(a, &.{ home, "device.key" }), .device_key_source = "user defaults", .precedence = "explicit command arguments > repository connection > user defaults", .server_source = "explicit or discovered server directory; no global fallback" }, json, use_color);
    } else {
        if (args.items.len != 1) return error.InvalidPeerArguments;
        var pending: usize = 0;
        var peers: usize = 0;
        for (db.configs.items) |cfg| {
            if (std.mem.startsWith(u8, cfg.name, prefix)) peers += 1;
            if (std.mem.startsWith(u8, cfg.name, "local.pending.")) pending += 1;
        }
        const project = if (db.getConfig("p2p.project")) |v| v else "not initialized";
        var endpoint: ?[]const u8 = null;
        if (!eq(project, "not initialized")) {
            const path = try std.fmt.allocPrint(a, "{s}/endpoints/{s}.key", .{ home, project });
            const key_pair = keys.readKey(a, io, path) catch |err| switch (err) {
                error.FileNotFound => null,
                else => return err,
            };
            if (key_pair) |value| endpoint = try p.hex(a, &value.public_key.toBytes());
        }
        const device_path = try std.fs.path.join(a, &.{ home, "device.key" });
        const cert = keys.readDevice(a, io, device_path) catch |err| switch (err) {
            error.FileNotFound, error.ExpiredDevice => null,
            else => return err,
        };
        var can_fetch = false;
        var can_publish = false;
        const active_branch = db.branches.items[db.worktrees.items[ctx.wt_id].branch_id].name;
        if (cert) |value| {
            if (!eq(project, "not initialized")) {
                var boundary: adapter.Adapter = .{ .db = &db, .io = io };
                const policy = try boundary.repository().getPolicy(a);
                var request: p.Request = .{ .project = try p.parseHash(project), .id = @splat(0), .operation = .fetch, .branch = active_branch, .expected = @splat(0), .proposed = @splat(0) };
                can_fetch = policy.allowed(value.certificate, request, db_mod.currentUnixTimestampSec());
                request.operation = .publish;
                can_publish = policy.allowed(value.certificate, request, db_mod.currentUnixTimestampSec());
            }
        }
        try printValue(a, out, .{ .repository = ctx.db_path, .worktree = ctx.worktree_dir, .branch = db.branches.items[db.worktrees.items[ctx.wt_id].branch_id].name, .project = project, .owner = db.getConfig("p2p.owner"), .endpoint = endpoint, .running = try @import("../server/context.zig").lockHeld(a, io, try std.fmt.allocPrint(a, "{s}.host", .{ctx.db_path})), .device = if (cert) |v| try p.hex(a, &v.certificate.device) else null, .device_expires = if (cert) |v| v.certificate.expires else @as(i64, 0), .named_peers = peers, .pending_transfers = pending, .networking = @import("p2p_options").iroh, .device_status = if (cert != null) "valid" else "missing or expired", .can_fetch_local = can_fetch, .can_publish_local = can_publish, .remote_access = "not queried; remote signed grants remain authoritative" }, json, use_color);
    }
    return true;
}

pub fn upsertPeerAndRefreshPending(
    backing: A,
    io: std.Io,
    workspace: []const u8,
    peer_name: []const u8,
    new_link: []const u8,
    device_file: []const u8,
    branch: []const u8,
) !void {
    return upsertPeerWithMirrorsAndRefreshPending(backing, io, workspace, peer_name, new_link, device_file, branch, null);
}

pub fn upsertPeerWithMirrorsAndRefreshPending(
    backing: A,
    io: std.Io,
    workspace: []const u8,
    peer_name: []const u8,
    new_link: []const u8,
    device_file: []const u8,
    branch: []const u8,
    mirrors_opt: ?[]const []const u8,
) !void {
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    const config_key = try key(a, peer_name);
    const new_parsed = try Link.parse(new_link);
    const device_path = try std.Io.Dir.cwd().realPathFileAlloc(io, device_file, a);
    try keys.ensureOutsideCheckout(a, io, device_path);
    const cert = try keys.readDevice(a, io, device_path);
    if (!p.validBranch(branch)) return error.InvalidBranch;

    var ctx = try materializer.resolveWorkspaceContext(a, io, workspace);
    defer ctx.deinit(a);
    const lock = try host.lockRepository(a, io, ctx.db_path);
    defer lock.close(io);
    var db = try db_mod.RepoDb.loadFromFile(a, io, ctx.db_path);
    defer db.deinit();

    const PendingUpdate = struct {
        old_key: []const u8,
        old_scope: []const u8,
        new_key: ?[]const u8,
        new_scope: ?[]const u8,
        new_json: ?[]const u8,
        drop_noop: bool,
    };
    var updates: std.ArrayList(PendingUpdate) = .empty;
    for (db.configs.items) |cfg| {
        if (!std.mem.startsWith(u8, cfg.name, "local.pending.")) continue;
        var pending = std.json.parseFromSliceLeaky(sync.Pending, a, cfg.path, .{ .allocate = .alloc_always }) catch continue;
        const old_parsed = Link.parse(pending.address) catch continue;
        if (!p.eql(old_parsed.project, new_parsed.project) or !p.eql(old_parsed.endpoint, new_parsed.endpoint)) continue;
        const old_scope = cfg.name["local.pending.".len..];
        if (!pending.creating and std.mem.eql(u8, pending.base, pending.head)) {
            try updates.append(a, .{
                .old_key = try a.dupe(u8, cfg.name),
                .old_scope = try a.dupe(u8, old_scope),
                .new_key = null,
                .new_scope = null,
                .new_json = null,
                .drop_noop = true,
            });
            continue;
        }
        if (pending.seed or eq(pending.address, new_link)) continue;
        pending.address = new_link;
        const new_scope = try p.hex(a, &p.hash(try std.fmt.allocPrint(
            a,
            "{s}:{s}:{s}:{s}:{s}:{s}",
            .{ new_link, pending.branch, pending.device, if (!pending.download) pending.id else "download", "", pending.proposal },
        )));
        try updates.append(a, .{
            .old_key = try a.dupe(u8, cfg.name),
            .old_scope = try a.dupe(u8, old_scope),
            .new_key = try std.fmt.allocPrint(a, "local.pending.{s}", .{new_scope}),
            .new_scope = new_scope,
            .new_json = try std.json.Stringify.valueAlloc(a, pending, .{}),
            .drop_noop = false,
        });
    }
    for (updates.items) |u| {
        const old_file = try std.fmt.allocPrint(a, "{s}.pending-{s}", .{ ctx.db_path, u.old_scope });
        if (u.drop_noop) {
            _ = db.unsetConfig(u.old_key);
            std.Io.Dir.cwd().deleteFile(io, old_file) catch {};
        } else if (u.new_key) |nk| {
            const new_file = try std.fmt.allocPrint(a, "{s}.pending-{s}", .{ ctx.db_path, u.new_scope.? });
            std.Io.Dir.rename(std.Io.Dir.cwd(), old_file, std.Io.Dir.cwd(), new_file, io) catch {};
            _ = db.unsetConfig(u.old_key);
            try db.setConfig(nk, u.new_json.?);
        }
    }

    var eff_mirrors_list: std.ArrayList([]const u8) = .empty;
    if (mirrors_opt) |supplied_mirrors| {
        for (supplied_mirrors) |m_url| {
            const m_parsed = Link.parse(m_url) catch continue;
            if (!p.eql(m_parsed.project, new_parsed.project) or m_parsed.invite.len != 0) continue;
            try eff_mirrors_list.append(a, try a.dupe(u8, m_url));
        }
    } else if (resolve(a, &db, peer_name)) |prev_peer| {
        if (Link.parse(prev_peer.link)) |prev_parsed| {
            if (p.eql(prev_parsed.project, new_parsed.project)) {
                for (prev_peer.mirrors) |m_url| {
                    try eff_mirrors_list.append(a, try a.dupe(u8, m_url));
                }
            }
        } else |_| {}
    } else |_| {}

    const value: Peer = .{
        .link = new_link,
        .device_file = device_path,
        .user = try p.hex(a, &cert.certificate.user),
        .device = try p.hex(a, &cert.certificate.device),
        .branch = branch,
        .mirrors = eff_mirrors_list.items,
    };
    try db.setConfig(config_key, try std.json.Stringify.valueAlloc(a, value, .{}));
    try db.saveToFile(io, ctx.db_path);
}

pub fn renamePeerInWorkspace(
    backing: A,
    io: std.Io,
    workspace: []const u8,
    old_name: []const u8,
    new_name: []const u8,
    expected_endpoint_hex: []const u8,
) !bool {
    if (eq(old_name, new_name)) return false;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    const old_key = try key(a, old_name);
    const new_key = try key(a, new_name);
    var ctx = materializer.resolveWorkspaceContext(a, io, workspace) catch return false;
    defer ctx.deinit(a);
    const lock = host.lockRepository(a, io, ctx.db_path) catch return false;
    defer lock.close(io);
    var db = db_mod.RepoDb.loadFromFile(a, io, ctx.db_path) catch return false;
    defer db.deinit();
    const raw = db.getConfig(old_key) orelse return false;
    if (db.getConfig(new_key) != null) return false;
    const peer = resolve(a, &db, old_name) catch return false;
    const link = Link.parse(peer.link) catch return false;
    const ep_hex = try p.hex(a, &link.endpoint);
    if (!eq(ep_hex, expected_endpoint_hex)) return false;
    const saved = try a.dupe(u8, raw);
    _ = db.unsetConfig(old_key);
    try db.setConfig(new_key, saved);
    try db.renameRemoteTrackingHeads(old_name, new_name);
    try db.saveToFile(io, ctx.db_path);
    return true;
}

/// Names select saved, pinned connections. Publication defaults never force-replace history.
pub fn syncNamed(backing: A, io: std.Io, workspace: []const u8, args: []const []const u8, out: *std.Io.Writer) !bool {
    const is_pull = eq(args[0], "pull");
    const is_fetch = eq(args[0], "fetch");
    const upload = eq(args[0], "publish");
    if (!is_fetch and !upload and !is_pull) return false;
    if (args.len < 2) return error.InvalidPeerArguments;
    if (!valid(args[1])) return error.InvalidPeerName;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    var ctx = try materializer.resolveWorkspaceContext(a, io, workspace);
    defer ctx.deinit(a);
    const peer = blk: {
        var db = try db_mod.RepoDb.loadFromFile(a, io, ctx.db_path);
        defer db.deinit();
        if (db.getConfig(try key(a, args[1])) == null) {
            return error.UnknownNamedPeer;
        }
        break :blk try resolve(a, &db, args[1]);
    };
    var positional: std.ArrayList([]const u8) = .empty;
    var local_network = false;
    var json = false;
    var from_branch: ?[]const u8 = null;
    var prefer_endpoint: ?[]const u8 = null;
    {
        var ai: usize = 2;
        while (ai < args.len) : (ai += 1) {
            const arg = args[ai];
            if (eq(arg, "--local")) {
                local_network = true;
            } else if (eq(arg, "--json")) {
                json = true;
            } else if (!upload and eq(arg, "--prefer-endpoint") and ai + 1 < args.len) {
                ai += 1;
                prefer_endpoint = args[ai];
            } else if (!upload and std.mem.startsWith(u8, arg, "--prefer-endpoint=")) {
                prefer_endpoint = arg["--prefer-endpoint=".len..];
            } else if (upload and eq(arg, "--from-branch") and ai + 1 < args.len) {
                ai += 1;
                from_branch = args[ai];
                if (!p.validBranch(from_branch.?)) return error.InvalidBranch;
            } else if (upload and std.mem.startsWith(u8, arg, "--from-branch=")) {
                from_branch = arg["--from-branch=".len..];
                if (!p.validBranch(from_branch.?)) return error.InvalidBranch;
            } else if (std.mem.startsWith(u8, arg, "--")) {
                return error.InvalidPeerArguments;
            } else {
                try positional.append(a, arg);
            }
        }
    }
    if (positional.items.len > 2) return error.InvalidPeerArguments;
    const branch = if (positional.items.len > 0) positional.items[0] else peer.branch;
    if (!p.validBranch(branch)) return error.InvalidBranch;
    const device_path = if (positional.items.len > 1) positional.items[1] else peer.device_file;
    const cert = if (positional.items.len > 1) try keys.readDevice(a, io, device_path) else try credentials(a, io, peer);
    if (upload) {
        var translated: std.ArrayList([]const u8) = .empty;
        try translated.appendSlice(a, &.{ "sync-publish", peer.link, branch });
        var id: []const u8 = "";
        var expected: []const u8 = "-";
        {
            var db = try db_mod.RepoDb.loadFromFile(a, io, ctx.db_path);
            defer db.deinit();
            for (db.configs.items) |cfg| if (std.mem.startsWith(u8, cfg.name, "local.pending.")) {
                const pending = try std.json.parseFromSliceLeaky(sync.Pending, a, cfg.path, .{ .allocate = .alloc_always });
                if (!pending.download and !pending.seed and (pending.creating or !eq(pending.base, pending.head)) and eq(pending.address, peer.link) and eq(pending.branch, branch) and eq(pending.device, try p.hex(a, &cert.certificate.device))) {
                    id = pending.id;
                    expected = if (pending.creating) "-" else pending.base;
                    break;
                }
            };
        }
        if (id.len == 0) {
            const caller: collab.Caller = .{ .a = a, .io = io, .path = ctx.db_path, .address = peer.link, .credentials = cert, .local_network = local_network, .json = json };
            const refs = try caller.result(.{ .action = .branches }, null, []struct { name: []const u8, head: []const u8 });
            for (refs) |ref| if (eq(ref.name, branch)) {
                expected = ref.head;
                break;
            };
            if (!eq(expected, "-") and !p.eql(try p.parseHash(expected), @splat(0))) {
                const obs_res = blk_obs: {
                    var db = try db_mod.RepoDb.loadFromFile(a, io, ctx.db_path);
                    defer db.deinit();
                    const local_branch = from_branch orelse branch;
                    const target = db.findBranchByName(local_branch) orelse return error.BranchNotFound;
                    const hashes = try db.computeAllCommitStructuralHashes(a);
                    var remote: ?u32 = null;
                    for (hashes, 0..) |hash, i| if (p.eql(hash, try p.parseHash(expected))) {
                        remote = @intCast(i);
                        break;
                    };
                    const head_cid = db.branches.items[target].head_commit;
                    const up_to_date = if (remote != null) p.eql(hashes[head_cid], try p.parseHash(expected)) else false;
                    const ancestor_ok = if (remote) |rem_cid| db.isCommitAncestor(rem_cid, head_cid) else false;
                    var needs_record = false;
                    if (remote) |rem_cid| {
                        const tracking_spec = try std.fmt.allocPrint(a, "{s}/{s}", .{ args[1], branch });
                        const already = db.resolveRemoteTrackingCommit(tracking_spec);
                        needs_record = (already == null or already.? != rem_cid);
                    }
                    break :blk_obs .{
                        .remote = remote,
                        .ancestor_ok = ancestor_ok,
                        .up_to_date = up_to_date,
                        .needs_record = needs_record,
                    };
                };
                if (obs_res.needs_record) {
                    const lock_obs = try host.lockRepository(a, io, ctx.db_path);
                    defer lock_obs.close(io);
                    var db_obs = try db_mod.RepoDb.loadFromFile(a, io, ctx.db_path);
                    defer db_obs.deinit();
                    try db_obs.setRemoteTrackingHead(args[1], branch, obs_res.remote.?);
                    try db_obs.saveToFile(io, ctx.db_path);
                }
                if (obs_res.remote == null or !obs_res.ancestor_ok) return error.PeerFetchRequired;
                if (obs_res.up_to_date) {
                    @import("../ui/progress.zig").clearCurrent();
                    if (json) {
                        try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, .{ .ok = true, .operation = "publish", .head = expected, .bytes = @as(u64, 0), .up_to_date = true, .checkout_preserved = true }, .{})});
                    } else {
                        try out.print("Everything up-to-date on '{s}' (branch '{s}').\n", .{ args[1], branch });
                    }
                    return true;
                }
            }
            var nonce: [16]u8 = undefined;
            try io.randomSecure(&nonce);
            id = try p.hex(a, &nonce);
        }
        try translated.appendSlice(a, &.{ expected, device_path, id });
        if (local_network) try translated.append(a, "--local");
        if (json) try translated.append(a, "--json");
        if (from_branch) |fb| try translated.appendSlice(a, &.{ "--from-branch", fb });
        try sync.executeCertified(a, io, ctx.db_path, translated.items, out, cert);
        return true;
    }

    const primary_link = try Link.parse(peer.link);
    var base_pool: std.ArrayList([]const u8) = .empty;
    const appendCandidate = struct {
        fn add(alloc: A, list: *std.ArrayList([]const u8), expected_proj: p.Hash, cand: []const u8, allow_invite: bool) !void {
            const parsed_c = Link.parse(cand) catch return;
            if (!p.eql(parsed_c.project, expected_proj)) return;
            if (!allow_invite and parsed_c.invite.len != 0) return;
            for (list.items) |existing| if (eq(existing, cand)) return;
            try list.append(alloc, cand);
        }
    }.add;
    try appendCandidate(a, &base_pool, primary_link.project, peer.link, true);
    for (peer.mirrors) |m_url| try appendCandidate(a, &base_pool, primary_link.project, m_url, false);

    var candidates: std.ArrayList([]const u8) = .empty;
    if (prefer_endpoint) |pref| {
        try appendCandidate(a, &candidates, primary_link.project, pref, eq(pref, peer.link));
        for (base_pool.items) |c_url| try appendCandidate(a, &candidates, primary_link.project, c_url, eq(c_url, peer.link));
    } else if (base_pool.items.len > 1) {
        var rbuf: [8]u8 = undefined;
        io.randomSecure(&rbuf) catch @memset(&rbuf, 0);
        const start: usize = @intCast(std.mem.readInt(u64, &rbuf, .little) % base_pool.items.len);
        for (0..base_pool.items.len) |offset| {
            try candidates.append(a, base_pool.items[(start + offset) % base_pool.items.len]);
        }
    } else {
        try candidates.appendSlice(a, base_pool.items);
    }

    var fetched_aw: std.Io.Writer.Allocating = .init(a);
    var downloaded = false;
    var saw_up_to_date = false;
    var last_err: ?anyerror = null;
    for (candidates.items) |cand_url| {
        var attempt_args: std.ArrayList([]const u8) = .empty;
        try attempt_args.appendSlice(a, &.{ "sync-fetch", cand_url, branch, device_path });
        if (local_network) try attempt_args.append(a, "--local");
        if (json and !is_pull) try attempt_args.append(a, "--json");
        if (!eq(cand_url, peer.link)) try attempt_args.append(a, "--reject-stale");

        fetched_aw = .init(a);
        const attempt_out: *std.Io.Writer = if (is_pull or candidates.items.len > 1) &fetched_aw.writer else out;
        if (sync.executeCertified(a, io, ctx.db_path, attempt_args.items, attempt_out, cert)) {
            downloaded = true;
            if (!is_pull and candidates.items.len > 1) {
                try out.writeAll(fetched_aw.written());
            }
            break;
        } else |err| {
            if (err == error.MirrorUpToDate) {
                saw_up_to_date = true;
                continue;
            }
            const recoverable = (err == error.StaleMirror or
                err == error.RepositoryBusy or
                err == error.RepositoryBusyOrUnregistered or
                err == error.RepositoryUnavailable or
                err == error.BranchNotFound or
                err == error.PermissionDenied or
                err == error.RemoteRejectedRequest or
                err == error.TransportFailure or
                err == error.TransportTimeout or
                err == error.TransportReadFailure or
                err == error.ConnectionRefused or
                err == error.InvalidCollaborationResponse);
            if (recoverable and candidates.items.len > 1) {
                last_err = err;
                continue;
            }
            @import("../ui/progress.zig").clearCurrent();
            return err;
        }
    }

    if (!downloaded) {
        if (!saw_up_to_date) {
            @import("../ui/progress.zig").clearCurrent();
            return last_err orelse error.TransportFailure;
        }
        if (!is_pull) {
            @import("../ui/progress.zig").clearCurrent();
            if (json) {
                try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, .{ .ok = true, .operation = "fetch", .up_to_date = true, .bytes = @as(u64, 0), .checkout_preserved = true }, .{})});
            } else {
                try out.print("Fetched: already up-to-date on '{s}' (branch '{s}')\n", .{ args[1], branch });
            }
            return true;
        }
    }

    if (is_pull) {
        const tracking = try std.fmt.allocPrint(a, "peers/{s}/{s}", .{ try p.hex(a, &primary_link.project), branch });

        const lock = try host.lockRepository(a, io, ctx.db_path);
        defer lock.close(io);
        var db = try db_mod.RepoDb.loadFromFile(a, io, ctx.db_path);
        defer db.deinit();
        _ = try materializer.syncWorktreeFromDisk(a, io, &db, ctx.wt_id, ctx.worktree_dir);
        const author = try db.resolveCommitAuthorAlloc(a, null);
        const msg = try std.fmt.allocPrint(a, "Pull {s}/{s}", .{ args[1], branch });
        const cid = try db.mergeBranch(ctx.wt_id, tracking, author, msg);
        try materializer.materializeWorktreeToDir(a, io, &db, ctx.wt_id, ctx.worktree_dir);
        try db.saveToFile(io, ctx.db_path);
        @import("../ui/progress.zig").clearCurrent();
        if (json) {
            try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, .{ .ok = true, .operation = "pull", .peer = args[1], .branch = branch, .commit = cid }, .{})});
        } else {
            try out.print("Pulled {s}/{s} -> commit c{d}\n", .{ args[1], branch, cid });
        }
        return true;
    }
    return true;
}
