//! Local server administration is authorized by access to the owner-only registry.
//! Repository administrators have no remote access to these operations.
const std = @import("std");
const Registry = @import("registry.zig").Registry;
const validName = @import("registry.zig").validName;
const p = @import("../p2p/protocol.zig");
const keys = @import("../p2p/cli.zig");
const adapter = @import("../p2p/repo_adapter.zig");
const db_mod = @import("../storage/repo_db.zig");
const host = @import("../p2p/host.zig");
const A = std.mem.Allocator;
const defaults_mod = @import("../p2p/defaults.zig");
const help = @import("../p2p/help.zig");
const control = @import("control.zig");
const policy_mod = @import("../p2p/policy.zig");
pub const databasePath = @import("context.zig").databasePath;
const context = @import("context.zig");

fn resolveStateArg(a: A, workspace: []const u8, arg: []const u8) ![]const u8 {
    if (std.fs.path.isAbsolute(arg) or std.mem.eql(u8, workspace, ".")) return arg;
    return try std.fs.path.join(a, &.{ workspace, arg });
}
fn directory(a: A, io: std.Io, path: []const u8) ![:0]u8 {
    return defaults_mod.privateDirectory(a, io, path);
}
fn isHash(text: []const u8) bool {
    _ = p.parseHash(text) catch return false;
    return true;
}
fn normalize(a: A, io: std.Io, workspace: []const u8, input: []const []const u8, defaults: defaults_mod.Defaults) ![]const []const u8 {
    if (input.len == 0) return error.InvalidPeerArguments;
    var args: std.ArrayList([]const u8) = .empty;

    try args.append(a, input[0]);
    if (std.mem.eql(u8, input[0], "init")) {
        var unclaimed = false;
        var pos: std.ArrayList([]const u8) = .empty;
        for (input[1..]) |arg| {
            if (std.mem.eql(u8, arg, "--unclaimed")) {
                unclaimed = true;
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else {
                try pos.append(a, arg);
            }
        }
        if (pos.items.len > 3) return error.InvalidPeerArguments;
        const selected = if (pos.items.len > 0) try resolveStateArg(a, workspace, pos.items[0]) else workspace;
        try args.append(a, selected);
        try args.append(a, if (pos.items.len > 1) try resolveStateArg(a, workspace, pos.items[1]) else try std.fs.path.join(a, &.{ selected, "repositories" }));
        const owner = if (unclaimed)
            try p.hex(a, &@as(p.Hash, @splat(0)))
        else if (pos.items.len > 2)
            pos.items[2]
        else blk: {
            const user = try defaults.user(a, io);
            break :blk try p.hex(a, &user.public_key.toBytes());
        };
        try args.append(a, owner);
    } else if (std.mem.eql(u8, input[0], "serve")) {
        var i: usize = 1;
        const selected = if (i < input.len and !std.mem.startsWith(u8, input[i], "--")) blk: {
            i += 1;
            break :blk try context.select(a, io, workspace, input[i - 1]);
        } else try context.select(a, io, workspace, null);
        try args.append(a, selected);
        // Resolve an omitted endpoint key only after the registry exists.
        try args.append(a, if (i < input.len and !std.mem.startsWith(u8, input[i], "--")) blk: {
            i += 1;
            break :blk input[i - 1];
        } else "");
        try args.appendSlice(a, input[i..]);
    } else if (std.mem.eql(u8, input[0], "recover") or std.mem.eql(u8, input[0], "status") or std.mem.eql(u8, input[0], "config")) {
        if (input.len > 2) return error.InvalidPeerArguments;
        try args.append(a, if (input.len == 2) try context.select(a, io, workspace, input[1]) else try context.select(a, io, workspace, null));
    } else if (std.mem.eql(u8, input[0], "service")) {
        if (input.len < 2 or input.len > 3) return error.InvalidPeerArguments;
        try args.append(a, try context.select(a, io, workspace, if (input.len == 3) input[2] else null));
        try args.append(a, input[1]);
    } else if (std.mem.eql(u8, input[0], "events")) {
        if (input.len > 3) return error.InvalidPeerArguments;
        if (input.len == 2 and (std.fmt.parseInt(i64, input[1], 10) catch null) != null) {
            try args.append(a, try context.select(a, io, workspace, null));
            try args.append(a, input[1]);
        } else {
            try args.append(a, try context.select(a, io, workspace, if (input.len > 1) input[1] else null));
            if (input.len == 3) try args.append(a, input[2]);
        }
    } else if (std.mem.eql(u8, input[0], "repo")) {
        if (input.len < 2) return error.InvalidPeerArguments;
        const cmd = input[1];
        try args.append(a, cmd);
        const short_len: usize = if (std.mem.eql(u8, cmd, "list")) 2 else if (std.mem.eql(u8, cmd, "register") or std.mem.eql(u8, cmd, "limit")) 4 else 3;
        const short_owner = std.mem.eql(u8, cmd, "create") and input.len == 4 and isHash(input[3]);
        if (input.len == short_len or short_owner) {
            try args.append(a, try context.select(a, io, workspace, null));
            try args.appendSlice(a, input[2..]);
        } else {
            if (input.len < 3) return error.InvalidPeerArguments;
            try args.append(a, try context.select(a, io, workspace, input[2]));
            try args.appendSlice(a, input[3..]);
        }
    } else return error.InvalidPeerArguments;
    return args.toOwnedSlice(a);
}
fn initialize(a: A, io: std.Io, state_arg: []const u8, root_arg: []const u8, owner: p.Hash) ![]u8 {
    const zero: p.Hash = @splat(0);
    if (!p.eql(owner, zero)) {
        _ = try @import("../p2p/identity.zig").Ed25519.PublicKey.fromBytes(owner);
    }
    const state = try directory(a, io, state_arg);
    const existing = databasePath(a, io, state) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    if (existing) |file| {
        a.free(file);
        return error.ServerAlreadyInitialized;
    }
    _ = try (defaults_mod.Defaults{ .root = "" }).managerEndpoint(a, io, state);
    const root = try directory(a, io, root_arg);
    const path = try std.fs.path.join(a, &.{ state, "manager.sqlite" });
    var id: p.Hash = undefined;
    try io.randomSecure(&id);
    try Registry.init(a, io, path, root, id, owner);
    return path;
}
fn emit(a: A, out: *std.Io.Writer, value: anytype, json: bool) !void {
    if (json) {
        try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, value, .{})});
    } else {
        const object = try std.json.parseFromSliceLeaky(std.json.Value, a, try std.json.Stringify.valueAlloc(a, value, .{}), .{});
        var it = object.object.iterator();
        while (it.next()) |field| {
            try out.print("  {s}: ", .{field.key_ptr.*});
            if (field.value_ptr.* == .string) try out.print("{s}\n", .{field.value_ptr.string}) else try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, field.value_ptr.*, .{})});
        }
    }
}
pub fn execute(backing: A, io: std.Io, args: []const []const u8, out: *std.Io.Writer) !void {
    if (try help.handle(out, args, &.{"server"})) return;
    const root = try defaults_mod.rootPath(backing);
    defer backing.free(root);
    return executeInDirectory(backing, io, ".", args, out, root);
}
pub fn executeWithHome(backing: A, io: std.Io, input: []const []const u8, out: *std.Io.Writer, home: []const u8) !void {
    return executeInDirectory(backing, io, ".", input, out, home);
}
fn executeRemote(
    a: A,
    io: std.Io,
    srv: control.SavedServer,
    input: []const []const u8,
    local_network: bool,
    json: bool,
    use_color: bool,
    out: *std.Io.Writer,
    home: []const u8,
) !void {
    const endpoint = try p.parseHash(srv.endpoint);
    const creds = try keys.readDevice(a, io, srv.device_file);
    const addr = srv.targetAddress();

    if (std.mem.eql(u8, input[0], "status") or std.mem.eql(u8, input[0], "config")) {
        const StatusRes = struct {
            server: []const u8,
            owner: []const u8,
            endpoint: []const u8,
            address: []const u8 = "",
            repository_root: []const u8,
            running: bool,
            repositories: usize,
        };
        const st = try control.callServerResult(a, io, addr, endpoint, creds, .{ .action = "server_status" }, local_network, StatusRes);
        const effective_addr = if (st.address.len != 0) st.address else srv.address;
        if (st.address.len != 0 and !std.mem.eql(u8, srv.address, st.address)) {
            control.saveServer(a, io, home, .{
                .name = srv.name,
                .server = srv.server,
                .endpoint = srv.endpoint,
                .address = st.address,
                .device_file = srv.device_file,
                .user = srv.user,
            }) catch {};
        }
        try emit(a, out, .{
            .server_alias = srv.name,
            .server_name = try control.serverPetnameAlloc(a, endpoint),
            .server = st.server,
            .owner = st.owner,
            .endpoint = st.endpoint,
            .address = effective_addr,
            .repository_root = st.repository_root,
            .running = st.running,
            .repositories = st.repositories,
            .configuration_source = "remote paired server",
        }, json);
        return;
    }

    if (!std.mem.eql(u8, input[0], "repo") or input.len < 2) return error.InvalidPeerArguments;
    const cmd = input[1];
    if (std.mem.eql(u8, cmd, "list")) {
        if (input.len != 2) return error.InvalidPeerArguments;
        const Item = struct { project: []const u8, name: []const u8, enabled: bool, active: u32, max_active: u32 };
        const ListRes = struct { items: []Item };
        const res = try control.callServerResult(a, io, addr, endpoint, creds, .{ .action = "repo_list" }, local_network, ListRes);
        if (json) {
            try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, res.items, .{})});
        } else {
            if (use_color) {
                try out.writeAll("\x1b[1mNAME                    STATE      REQUESTS  PROJECT\x1b[0m\n");
            } else {
                try out.writeAll("NAME                    STATE      REQUESTS  PROJECT\n");
            }
            for (res.items) |entry| {
                try out.writeAll(entry.name);
                try out.splatByteAll(' ', 24 - @min(23, entry.name.len));
                const st_txt = if (entry.enabled) "enabled " else "disabled";
                const st_c = if (!use_color) "" else if (entry.enabled) "\x1b[32m" else "\x1b[33m";
                const st_r = if (use_color) "\x1b[0m" else "";
                try out.print("{s}{s}{s}  {d}/{d}       {s}\n", .{ st_c, st_txt, st_r, entry.active, entry.max_active, entry.project[0..@min(12, entry.project.len)] });
            }
            if (res.items.len == 0) try out.writeAll("No repositories registered.\n");
        }
        return;
    }
    if (std.mem.eql(u8, cmd, "create")) {
        if (input.len != 3) return error.InvalidPeerArguments;
        const repo_name = input[2];
        const owner_kp = try (defaults_mod.Defaults{ .root = home }).user(a, io);
        var proj_bytes: p.Hash = undefined;
        try io.randomSecure(&proj_bytes);
        var grant_hex: []const u8 = "";
        if (p.eql(owner_kp.public_key.toBytes(), creds.certificate.user)) {
            var g: policy_mod.Grant = .{
                .project = proj_bytes,
                .user = owner_kp.public_key.toBytes(),
                .role = .maintainer,
                .branch = "main",
                .expires = db_mod.currentUnixTimestampSec() + 10 * 365 * 86400,
            };
            try g.sign(a, owner_kp);
            grant_hex = try p.hex(a, try g.encode(a));
        }
        const CreateRes = struct { project: []const u8, name: []const u8, link: []const u8 };
        const res = try control.callServerResult(a, io, addr, endpoint, creds, .{
            .action = "repo_create",
            .name = repo_name,
            .project = try p.hex(a, &proj_bytes),
            .grant = grant_hex,
        }, local_network, CreateRes);
        try emit(a, out, res, json);
        return;
    }
    if (std.mem.eql(u8, cmd, "inspect")) {
        if (input.len != 3) return error.InvalidPeerArguments;
        const raw = try control.callServerRaw(a, io, addr, endpoint, creds, .{ .action = "repo_inspect", .name = input[2] }, local_network);
        const Env = struct { ok: bool, result: ?std.json.Value = null, err: ?[]const u8 = null };
        const parsed = try std.json.parseFromSliceLeaky(Env, a, raw, .{ .ignore_unknown_fields = true });
        if (!parsed.ok) return control.mapControlError(parsed.err);
        if (parsed.result) |val| try emit(a, out, val, json) else return error.InvalidServerResponse;
        return;
    }
    if (std.mem.eql(u8, cmd, "limit")) {
        if (input.len != 4) return error.InvalidPeerArguments;
        const lim = try std.fmt.parseInt(u32, input[3], 10);
        const Ack = struct { ok: bool = true };
        _ = try control.callServerResult(a, io, addr, endpoint, creds, .{ .action = "repo_limit", .name = input[2], .limit = lim }, local_network, Ack);
        if (json) try emit(a, out, .{ .ok = true }, true) else try out.print("Set request limit for {s} to {d}.\n", .{ input[2], lim });
        return;
    }
    if (std.mem.eql(u8, cmd, "enable") or std.mem.eql(u8, cmd, "disable") or std.mem.eql(u8, cmd, "unregister")) {
        if (input.len != 3) return error.InvalidPeerArguments;
        const action = try std.fmt.allocPrint(a, "repo_{s}", .{cmd});
        const Ack = struct { ok: bool = true };
        _ = try control.callServerResult(a, io, addr, endpoint, creds, .{ .action = action, .name = input[2] }, local_network, Ack);
        if (json) try emit(a, out, .{ .ok = true }, true) else try out.print("{s}: {s}\n", .{ cmd, input[2] });
        return;
    }
    return error.InvalidPeerArguments;
}

pub fn executeInDirectory(backing: A, io: std.Io, workspace: []const u8, raw: []const []const u8, out: *std.Io.Writer, home: []const u8) !void {
    return executeInDirectoryWithColor(backing, io, workspace, raw, out, home, false);
}

pub fn executeInDirectoryWithColor(backing: A, io: std.Io, workspace: []const u8, raw: []const []const u8, out: *std.Io.Writer, home: []const u8, use_color: bool) !void {
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    if (try help.handle(out, raw, &.{"server"})) return;
    var filtered: std.ArrayList([]const u8) = .empty;
    var json = false;
    var server_alias_opt: ?[]const u8 = null;
    var local_hint = false;
    var ri: usize = 0;
    while (ri < raw.len) : (ri += 1) {
        const arg = raw[ri];
        if (std.mem.eql(u8, arg, "--json")) {
            json = true;
        } else if ((std.mem.eql(u8, arg, "--server") or std.mem.eql(u8, arg, "-S")) and ri + 1 < raw.len) {
            ri += 1;
            server_alias_opt = raw[ri];
        } else if (std.mem.startsWith(u8, arg, "--server=")) {
            server_alias_opt = arg["--server=".len..];
        } else {
            if (std.mem.eql(u8, arg, "--local")) local_hint = true;
            try filtered.append(a, arg);
        }
    }
    const input = filtered.items;
    if (input.len == 0) return error.InvalidPeerArguments;
    const defaults: defaults_mod.Defaults = .{ .root = home };

    if (std.mem.eql(u8, input[0], "up")) {
        var state_arg: []const u8 = workspace;
        var has_state = false;
        var local = false;
        var once = false;
        var no_token = false;
        for (input[1..]) |arg| {
            if (std.mem.eql(u8, arg, "--local")) {
                local = true;
            } else if (std.mem.eql(u8, arg, "--once")) {
                once = true;
            } else if (std.mem.eql(u8, arg, "--no-token")) {
                no_token = true;
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (!has_state) {
                state_arg = try resolveStateArg(a, workspace, arg);
                has_state = true;
            } else return error.InvalidPeerArguments;
        }
        if (comptime !@import("p2p_options").iroh) return error.IrohDisabled;
        const reg_path = databasePath(a, io, state_arg) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => try initialize(a, io, state_arg, try std.fs.path.join(a, &.{ state_arg, "repositories" }), @splat(0)),
            else => return err,
        };
        const state_dir = std.fs.path.dirname(reg_path).?;
        var pair_tok: ?[]u8 = null;
        {
            const registry = try Registry.open(a, reg_path);
            defer registry.close();
            const meta = try registry.meta(a);
            defer meta.deinit(a);
            if (!Registry.isClaimed(meta) and !no_token) {
                var tok_bytes: [16]u8 = undefined;
                try io.randomSecure(&tok_bytes);
                const tok_hex = try p.hex(a, &tok_bytes);
                try registry.createPairToken(tok_hex, db_mod.currentUnixTimestampSec() + 900);
                pair_tok = tok_hex;
            }
        }
        const key = try keys.readKey(a, io, try std.fs.path.join(a, &.{ state_dir, "endpoint.key" }));
        if (!json) try out.print("Server directory: {s}\n", .{state_dir});
        try host.serveManagerWithPairing(a, io, reg_path, key.secret_key.seed(), local, once, out, json, pair_tok);
        return;
    }

    if (std.mem.eql(u8, input[0], "pair")) {
        var link_arg: ?[]const u8 = null;
        var explicit_alias: ?[]const u8 = null;
        var label: []const u8 = "workstation";
        var dev_opt: ?[]const u8 = null;
        var wait_mode = false;
        var local_net = false;
        var i: usize = 1;
        while (i < input.len) : (i += 1) {
            const arg = input[i];
            if (std.mem.eql(u8, arg, "--local")) {
                local_net = true;
            } else if (std.mem.eql(u8, arg, "--wait")) {
                wait_mode = true;
            } else if (std.mem.eql(u8, arg, "--name") and i + 1 < input.len) {
                i += 1;
                explicit_alias = input[i];
            } else if (std.mem.startsWith(u8, arg, "--name=")) {
                explicit_alias = arg["--name=".len..];
            } else if (std.mem.eql(u8, arg, "--label") and i + 1 < input.len) {
                i += 1;
                label = input[i];
            } else if (std.mem.startsWith(u8, arg, "--label=")) {
                label = arg["--label=".len..];
            } else if (std.mem.eql(u8, arg, "--device") and i + 1 < input.len) {
                i += 1;
                dev_opt = input[i];
            } else if (std.mem.startsWith(u8, arg, "--device=")) {
                dev_opt = arg["--device=".len..];
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (link_arg == null) {
                link_arg = arg;
            } else return error.InvalidPeerArguments;
        }
        const link_str = link_arg orelse return error.InvalidPeerArguments;
        const slink = try control.ServerLink.parse(link_str);
        const alias = explicit_alias orelse try control.serverPetnameAlloc(a, slink.endpoint);
        if (!validName(alias)) return error.InvalidPeerName;
        const dev_path = if (dev_opt) |d| try std.Io.Dir.cwd().realPathFileAlloc(io, d, a) else try defaults.deviceFile(a, io);
        const creds = try keys.readDevice(a, io, dev_path);
        const target_addr = if (slink.address.len != 0) slink.address else try p.hex(a, &slink.endpoint);
        const user_hex = try p.hex(a, &creds.certificate.user);
        const endpoint_hex = try p.hex(a, &slink.endpoint);

        if (slink.token.len != 0) {
            const ClaimRes = struct { claimed: bool = true, server: []const u8, endpoint: []const u8, address: []const u8 = "" };
            const res = try control.callServerResult(a, io, target_addr, slink.endpoint, creds, .{
                .action = "pair_claim",
                .token = slink.token,
                .label = label,
            }, local_net, ClaimRes);
            try control.saveServer(a, io, home, .{
                .name = alias,
                .server = res.server,
                .endpoint = res.endpoint,
                .address = if (slink.address.len != 0) slink.address else res.address,
                .device_file = dev_path,
                .user = user_hex,
            });
            try emit(a, out, .{ .paired = true, .name = alias, .server = res.server, .endpoint = res.endpoint, .user = user_hex }, json);
            return;
        }

        var req_hasher = std.crypto.hash.Blake3.init(.{});
        req_hasher.update("zig-vcs-pair-req-v1");
        req_hasher.update(&slink.endpoint);
        req_hasher.update(&creds.certificate.user);
        var req_digest: [32]u8 = undefined;
        req_hasher.final(&req_digest);
        const req_id = try std.fmt.allocPrint(a, "pair-{s}", .{std.fmt.bytesToHex(req_digest[0..4], .lower)});
        const PairRes = struct { id: []const u8, status: []const u8, sas: []const u8, server: []const u8, endpoint: []const u8, address: []const u8 = "" };
        var res = try control.callServerResult(a, io, target_addr, slink.endpoint, creds, .{
            .action = "pair_request",
            .id = req_id,
            .label = label,
        }, local_net, PairRes);

        if (wait_mode and std.mem.eql(u8, res.status, "pending")) {
            for (0..400) |_| {
                io.sleep(.fromMilliseconds(150), .awake) catch {};
                res = try control.callServerResult(a, io, target_addr, slink.endpoint, creds, .{
                    .action = "pair_status",
                    .id = req_id,
                }, local_net, PairRes);
                if (!std.mem.eql(u8, res.status, "pending")) break;
            }
        }
        if (std.mem.eql(u8, res.status, "rejected")) return error.PairingRejected;
        if (std.mem.eql(u8, res.status, "approved")) {
            try control.saveServer(a, io, home, .{
                .name = alias,
                .server = res.server,
                .endpoint = endpoint_hex,
                .address = if (slink.address.len != 0) slink.address else res.address,
                .device_file = dev_path,
                .user = user_hex,
            });
            try emit(a, out, .{ .paired = true, .name = alias, .server = res.server, .endpoint = endpoint_hex, .user = user_hex }, json);
        } else {
            if (json) {
                try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, res, .{})});
            } else {
                try out.print("Pairing request '{s}' submitted (status: pending)\n  SAS code : {s}\n  On server: zig_vcs server approve {s}\n", .{ res.id, res.sas, res.id });
            }
        }
        return;
    }

    if (std.mem.eql(u8, input[0], "pairs") or std.mem.eql(u8, input[0], "pair-list")) {
        if (input.len > 2) return error.InvalidPeerArguments;
        const selected = try context.select(a, io, workspace, if (input.len == 2) try resolveStateArg(a, workspace, input[1]) else null);
        const registry = try Registry.open(a, try databasePath(a, io, selected));
        defer registry.close();
        const rows = try registry.listPairRequests(a);
        if (json) {
            const JsonRow = struct { id: []const u8, status: []const u8, sas: []const u8, label: []const u8, user: []const u8, at: i64 };
            var jrows: std.ArrayList(JsonRow) = .empty;
            for (rows) |r| try jrows.append(a, .{ .id = r.id, .status = r.status, .sas = r.sas, .label = r.label, .user = try p.hex(a, &r.user), .at = r.at });
            try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, jrows.items, .{})});
        } else {
            if (use_color) {
                try out.writeAll("\x1b[1mID              STATUS    SAS        LABEL             USER\x1b[0m\n");
            } else {
                try out.writeAll("ID              STATUS    SAS        LABEL             USER\n");
            }
            for (rows) |r| {
                const uhex = try p.hex(a, &r.user);
                const st_c = if (!use_color) "" else if (std.mem.eql(u8, r.status, "approved")) "\x1b[32m" else if (std.mem.eql(u8, r.status, "rejected")) "\x1b[31m" else "\x1b[33m";
                const c_rst = if (use_color) "\x1b[0m" else "";
                const sas_c = if (use_color) "\x1b[1;36m" else "";
                try out.print("{s: <14}  {s}{s}{s}", .{ r.id, st_c, r.status, c_rst });
                try out.splatByteAll(' ', 8 - @min(8, r.status.len));
                try out.print("  {s}{s}{s}", .{ sas_c, r.sas, c_rst });
                try out.splatByteAll(' ', 9 - @min(9, r.sas.len));
                try out.print("  {s: <16}  {s}\n", .{ r.label, uhex[0..12] });
            }
            if (rows.len == 0) try out.writeAll("No pairing requests.\n");
        }
        return;
    }

    if (std.mem.eql(u8, input[0], "approve")) {
        if (input.len > 3) return error.InvalidPeerArguments;
        var selected: []const u8 = undefined;
        var id_opt: ?[]const u8 = null;
        if (input.len == 1) {
            selected = try context.select(a, io, workspace, null);
        } else if (input.len == 2) {
            const probe = try resolveStateArg(a, workspace, input[1]);
            if (context.select(a, io, workspace, probe)) |found| {
                selected = found;
            } else |_| {
                selected = try context.select(a, io, workspace, null);
                id_opt = input[1];
            }
        } else {
            selected = try context.select(a, io, workspace, try resolveStateArg(a, workspace, input[1]));
            id_opt = input[2];
        }
        const registry = try Registry.open(a, try databasePath(a, io, selected));
        defer registry.close();
        const approved = try registry.approvePairRequest(a, id_opt);
        const uhex = try p.hex(a, &approved.user);
        try emit(a, out, .{ .ok = true, .id = approved.id, .status = approved.status, .sas = approved.sas, .user = uhex }, json);
        return;
    }

    if (std.mem.eql(u8, input[0], "reject")) {
        if (input.len != 2 and input.len != 3) return error.InvalidPeerArguments;
        const selected = try context.select(a, io, workspace, if (input.len == 3) try resolveStateArg(a, workspace, input[1]) else null);
        const req_id = if (input.len == 3) input[2] else input[1];
        const registry = try Registry.open(a, try databasePath(a, io, selected));
        defer registry.close();
        try registry.rejectPairRequest(req_id);
        try emit(a, out, .{ .ok = true, .id = req_id, .status = "rejected" }, json);
        return;
    }

    if (std.mem.eql(u8, input[0], "paired")) {
        if (input.len != 1) return error.InvalidPeerArguments;
        const list = try control.listServers(a, io, home);
        if (json) {
            try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, list, .{})});
        } else {
            if (use_color) {
                try out.writeAll("\x1b[1mNAME            USER          ENDPOINT      ADDRESS\x1b[0m\n");
            } else {
                try out.writeAll("NAME            USER          ENDPOINT      ADDRESS\n");
            }
            for (list) |s| {
                const name_c = if (use_color) "\x1b[1;36m" else "";
                const c_rst = if (use_color) "\x1b[0m" else "";
                try out.print("{s}{s}{s}", .{ name_c, s.name, c_rst });
                try out.splatByteAll(' ', 14 - @min(14, s.name.len));
                try out.print("  {s}  {s}  {s}\n", .{ s.user[0..@min(12, s.user.len)], s.endpoint[0..@min(12, s.endpoint.len)], if (s.address.len != 0) s.address else "(discovery)" });
            }
            if (list.len == 0) try out.writeAll("No paired servers.\n");
        }
        return;
    }

    if (std.mem.eql(u8, input[0], "unpair")) {
        if (input.len > 2) return error.InvalidPeerArguments;
        const alias: []const u8 = if (input.len == 2)
            input[1]
        else blk_def: {
            const srv = try control.loadServer(a, io, home, null);
            break :blk_def srv.name;
        };
        var removed = try control.removeServer(a, io, home, alias);
        if (!removed and input.len == 2) {
            if (control.loadServer(a, io, home, alias)) |srv| {
                removed = try control.removeServer(a, io, home, srv.name);
            } else |_| {}
        }
        try emit(a, out, .{ .ok = removed, .name = alias }, json);
        return;
    }

    if (std.mem.eql(u8, input[0], "rename")) {
        if (input.len < 2 or input.len > 3) return error.InvalidPeerArguments;
        const old_alias = input[1];
        const new_alias_opt: ?[]const u8 = if (input.len == 3) input[2] else null;
        const updated = try control.renameServer(a, io, home, old_alias, new_alias_opt);
        _ = @import("../p2p/local.zig").renamePeerInWorkspace(a, io, workspace, old_alias, updated.name, updated.endpoint) catch false;
        if (json) {
            try emit(a, out, .{ .ok = true, .old_name = old_alias, .name = updated.name, .endpoint = updated.endpoint }, true);
        } else {
            try out.print("Renamed paired server '{s}' -> '{s}'.\n", .{ old_alias, updated.name });
        }
        return;
    }

    if (std.mem.eql(u8, input[0], "service") and input.len >= 2 and std.mem.eql(u8, input[1], "install")) {
        var state_opt: ?[]const u8 = null;
        var fmt_opt: ?[]const u8 = null;
        var out_dir_opt: ?[]const u8 = null;
        var start_flag = false;
        var i: usize = 2;
        while (i < input.len) : (i += 1) {
            const arg = input[i];
            if (std.mem.eql(u8, arg, "--start")) {
                start_flag = true;
            } else if (std.mem.eql(u8, arg, "--format") and i + 1 < input.len) {
                i += 1;
                fmt_opt = input[i];
            } else if (std.mem.startsWith(u8, arg, "--format=")) {
                fmt_opt = arg["--format=".len..];
            } else if (std.mem.eql(u8, arg, "--out-dir") and i + 1 < input.len) {
                i += 1;
                out_dir_opt = try resolveStateArg(a, workspace, input[i]);
            } else if (std.mem.startsWith(u8, arg, "--out-dir=")) {
                out_dir_opt = try resolveStateArg(a, workspace, arg["--out-dir=".len..]);
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (state_opt == null) {
                state_opt = try resolveStateArg(a, workspace, arg);
            } else return error.InvalidPeerArguments;
        }
        const selected = try context.select(a, io, workspace, state_opt);
        const registry = try Registry.open(a, try databasePath(a, io, selected));
        defer registry.close();
        const executable = try std.process.executablePathAlloc(io, a);
        const inst = try @import("service.zig").install(a, io, executable, selected, fmt_opt, out_dir_opt, start_flag, home);
        try emit(a, out, inst, json);
        return;
    }

    // Remote fallback or explicit `--server` routing for `status` and `repo`
    if (server_alias_opt != null) {
        const clean_args = blk_clean: {
            var tmp_args: std.ArrayList([]const u8) = .empty;
            for (input) |arg| if (!std.mem.eql(u8, arg, "--local")) try tmp_args.append(a, arg);
            break :blk_clean tmp_args.items;
        };
        const srv = try control.loadServer(a, io, home, server_alias_opt);
        try executeRemote(a, io, srv, clean_args, local_hint, json, use_color, out, home);
        return;
    }

    const args = normalize(a, io, workspace, input, defaults) catch |err| {
        if (err == error.ServerNotInitialized and (std.mem.eql(u8, input[0], "status") or std.mem.eql(u8, input[0], "repo"))) {
            const clean_args = blk_clean: {
                var tmp_args: std.ArrayList([]const u8) = .empty;
                for (input) |arg| if (!std.mem.eql(u8, arg, "--local")) try tmp_args.append(a, arg);
                break :blk_clean tmp_args.items;
            };
            if (control.loadServer(a, io, home, null)) |srv| {
                try executeRemote(a, io, srv, clean_args, local_hint, json, use_color, out, home);
                return;
            } else |_| {}
        }
        return err;
    };
    if (std.mem.eql(u8, args[0], "init")) {
        if (args.len != 4) return error.InvalidPeerArguments;
        const path = try initialize(a, io, args[1], args[2], try p.parseHash(args[3]));
        const registry = try Registry.open(a, path);
        defer registry.close();
        const meta = try registry.meta(a);
        try emit(a, out, .{ .server = try p.hex(a, &meta.id), .registry = path, .root = meta.root }, json);
        return;
    }
    if (std.mem.eql(u8, args[0], "serve")) {
        if (args.len < 3) return error.InvalidPeerArguments;
        var local = false;
        var once = false;
        for (args[3..]) |arg| {
            if (std.mem.eql(u8, arg, "--local")) local = true else if (std.mem.eql(u8, arg, "--once")) once = true else return error.InvalidPeerArguments;
        }
        if (comptime !@import("p2p_options").iroh) return error.IrohDisabled;
        const path = try databasePath(a, io, args[1]);
        const key = try keys.readKey(a, io, if (args[2].len != 0) args[2] else try std.fs.path.join(a, &.{ args[1], "endpoint.key" }));
        if (!json) try out.print("Server directory: {s}\n", .{std.fs.path.dirname(path).?});
        try host.serveManagerOutput(a, io, path, key.secret_key.seed(), local, once, out, json);
        return;
    }
    if (std.mem.eql(u8, args[0], "service")) {
        if (json) return error.InvalidPeerArguments;
        const registry = try Registry.open(a, try databasePath(a, io, args[1]));
        defer registry.close();
        const executable = try std.process.executablePathAlloc(io, a);
        try @import("service.zig").render(out, args[2], executable, args[1]);
        return;
    }
    if (std.mem.eql(u8, args[0], "status") or std.mem.eql(u8, args[0], "config")) {
        const path = try databasePath(a, io, args[1]);
        const registry = try Registry.open(a, path);
        defer registry.close();
        const meta = try registry.meta(a);
        const entries = try registry.list(a);
        const endpoint = keys.readKey(a, io, try std.fs.path.join(a, &.{ args[1], "endpoint.key" })) catch |err| switch (err) {
            error.FileNotFound => null,
            else => return err,
        };
        try emit(a, out, .{ .directory = args[1], .repository_root = meta.root, .server = try p.hex(a, &meta.id), .owner = try p.hex(a, &meta.default_owner), .endpoint = if (endpoint) |key| try p.hex(a, &key.public_key.toBytes()) else null, .server_name = if (endpoint) |key| try control.serverPetnameAlloc(a, key.public_key.toBytes()) else null, .running = try context.lockHeld(a, io, path), .repositories = entries.len, .configuration_source = if (input.len > 1) "explicit directory" else "current directory", .networking = @import("p2p_options").iroh }, json);
        return;
    }
    if (std.mem.eql(u8, args[0], "recover")) {
        if (args.len != 2) return error.InvalidPeerArguments;
        const path = try databasePath(a, io, args[1]);
        const lock = try host.lockRepository(a, io, path);
        defer lock.close(io);
        const registry = try Registry.open(a, path);
        defer registry.close();
        try registry.recover();
        if (json) try emit(a, out, .{ .ok = true }, true) else try out.writeAll("Cleared abandoned request admissions; repository state preserved.\n");
        return;
    }
    if (std.mem.eql(u8, args[0], "events")) {
        if (args.len != 2 and args.len != 3) return error.InvalidPeerArguments;
        const registry = try Registry.open(a, try databasePath(a, io, args[1]));
        defer registry.close();
        const events = try registry.events(a, if (args.len == 3) try std.fmt.parseInt(i64, args[2], 10) else 0, 100);
        if (json) try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, events, .{})}) else for (events) |event| try out.print("{d}  {s}  {s}  {s}\n", .{ event.sequence, event.action, event.project, event.detail });
        return;
    }
    if (!std.mem.eql(u8, args[0], "repo") or args.len < 3) return error.InvalidPeerArguments;
    const cmd = args[1];
    const registry = try Registry.open(a, try databasePath(a, io, args[2]));
    defer registry.close();
    if (std.mem.eql(u8, cmd, "list")) {
        if (args.len != 3) return error.InvalidPeerArguments;
        const entries = try registry.list(a);
        if (json) {
            var values: std.ArrayList(struct { project: []const u8, name: []const u8, path: []const u8, enabled: bool, active: u32, max_active: u32 }) = .empty;
            for (entries) |entry| try values.append(a, .{ .project = try p.hex(a, &entry.project), .name = entry.name, .path = entry.path, .enabled = entry.enabled, .active = entry.active, .max_active = entry.max_active });
            try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, values.items, .{})});
        } else {
            if (use_color) {
                try out.writeAll("\x1b[1mNAME                    STATE      REQUESTS  PATH\x1b[0m\n");
            } else {
                try out.writeAll("NAME                    STATE      REQUESTS  PATH\n");
            }
            for (entries) |entry| {
                try out.writeAll(entry.name);
                try out.splatByteAll(' ', 24 - @min(23, entry.name.len));
                const st_txt = if (entry.enabled) "enabled " else "disabled";
                const st_c = if (!use_color) "" else if (entry.enabled) "\x1b[32m" else "\x1b[33m";
                const st_r = if (use_color) "\x1b[0m" else "";
                try out.print("{s}{s}{s}  {d}/{d}       {s}\n", .{ st_c, st_txt, st_r, entry.active, entry.max_active, entry.path });
            }
            if (entries.len == 0) try out.writeAll("No repositories registered.\n");
        }
        return;
    }
    if (std.mem.eql(u8, cmd, "create")) {
        if (args.len != 4 and args.len != 5) return error.InvalidPeerArguments;
        if (!validName(args[3])) return error.InvalidRepositoryRegistration;
        const meta = try registry.meta(a);
        const owner = if (args.len == 5) try p.parseHash(args[4]) else meta.default_owner;
        _ = try @import("../p2p/identity.zig").Ed25519.PublicKey.fromBytes(owner);
        const destination = try std.fs.path.join(a, &.{ meta.root, args[3] });
        try std.Io.Dir.cwd().createDir(io, destination, .fromMode(0o700));
        var registered = false;
        errdefer if (!registered) std.Io.Dir.cwd().deleteTree(io, destination) catch {};
        const vcs = try std.fs.path.join(a, &.{ destination, ".vcs" });
        try std.Io.Dir.cwd().createDir(io, vcs, .fromMode(0o700));
        const path = try std.fs.path.join(a, &.{ vcs, "db.vcs" });
        var db = try db_mod.RepoDb.initNew(a, destination);
        defer db.deinit();
        var project: p.Hash = undefined;
        try io.randomSecure(&project);
        try adapter.initialize(&db, project, owner);
        if (home.len != 0) {
            const user_key_path = try std.fs.path.join(a, &.{ home, "user.key" });
            if (keys.readKey(a, io, user_key_path)) |owner_kp| {
                if (p.eql(owner_kp.public_key.toBytes(), owner)) {
                    try adapter.grant(&db, owner_kp, owner, .maintainer, "main", db_mod.currentUnixTimestampSec() + 10 * 365 * 86400);
                }
            } else |_| {}
        }
        try db.saveToFile(io, path);
        try registry.register(project, args[3], path);
        registered = true;
        try emit(a, out, .{ .project = try p.hex(a, &project), .name = args[3], .path = path }, json);
        return;
    }
    if (std.mem.eql(u8, cmd, "register")) {
        if (args.len != 5 or !validName(args[3])) return error.InvalidPeerArguments;
        const path = try std.Io.Dir.cwd().realPathFileAlloc(io, try std.fs.path.join(a, &.{ args[4], ".vcs", "db.vcs" }), a);
        const lock = try host.lockRepository(a, io, path);
        defer lock.close(io);
        var db = try db_mod.RepoDb.loadFromFile(a, io, path);
        defer db.deinit();
        _ = try db.verifyIntegrity();
        if (db.getConfig("p2p.restored_pending") != null) return error.RestoredSecurityPolicyRequiresRecovery;
        const project = try adapter.projectId(&db);
        try registry.register(project, args[3], path);
        try emit(a, out, .{ .project = try p.hex(a, &project), .name = args[3], .path = path }, json);
        return;
    }
    if (args.len < 4) return error.InvalidPeerArguments;
    const project = try registry.resolveProject(args[3]);
    if (std.mem.eql(u8, cmd, "inspect")) {
        if (args.len != 4) return error.InvalidPeerArguments;
        const entry = try registry.lookup(a, project);
        const lock = try host.lockRepository(a, io, entry.path);
        defer lock.close(io);
        var db = try db_mod.RepoDb.loadFromFile(a, io, entry.path);
        defer db.deinit();
        if (!p.eql(try adapter.projectId(&db), project)) return error.RegisteredProjectChanged;
        try emit(a, out, .{ .project = try p.hex(a, &project), .name = entry.name, .enabled = entry.enabled, .active = entry.active, .max_active = entry.max_active, .health = try db.verifyIntegrity(), .owner = try p.hex(a, &try adapter.ownerId(&db)) }, json);
    } else if (std.mem.eql(u8, cmd, "limit")) {
        if (args.len != 5) return error.InvalidPeerArguments;
        try registry.setLimit(project, try std.fmt.parseInt(u32, args[4], 10));
        if (json) try emit(a, out, .{ .ok = true }, true) else try out.print("Set request limit for {s} to {s}.\n", .{ args[3], args[4] });
    } else {
        if (args.len != 4) return error.InvalidPeerArguments;
        if (std.mem.eql(u8, cmd, "enable")) try registry.setEnabled(project, true) else if (std.mem.eql(u8, cmd, "disable")) try registry.setEnabled(project, false) else if (std.mem.eql(u8, cmd, "unregister")) try registry.unregister(project) else return error.InvalidPeerArguments;
        if (json) try emit(a, out, .{ .ok = true }, true) else try out.print("{s}: {s}\n", .{ cmd, args[3] });
    }
}
