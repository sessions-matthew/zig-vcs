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
        if (std.mem.eql(u8, cmd, "visibility")) {
            const third_is_vis = input.len == 4 and (std.mem.eql(u8, input[3], "public") or std.mem.eql(u8, input[3], "private"));
            if (input.len == 3 or third_is_vis) {
                try args.append(a, try context.select(a, io, workspace, null));
                try args.appendSlice(a, input[2..]);
            } else {
                if (input.len < 4) return error.InvalidPeerArguments;
                try args.append(a, try context.select(a, io, workspace, input[2]));
                try args.appendSlice(a, input[3..]);
            }
            return args.toOwnedSlice(a);
        }
        if (std.mem.eql(u8, cmd, "mirror") or std.mem.eql(u8, cmd, "mirrors")) {
            if (input.len < 3) return error.InvalidPeerArguments;
            const first_tok = input[2];
            const is_sub_verb = std.mem.eql(u8, first_tok, "list") or std.mem.eql(u8, first_tok, "add") or std.mem.eql(u8, first_tok, "remove") or std.mem.eql(u8, first_tok, "rm");
            const first_is_dir = !is_sub_verb and blk_dir: {
                const candidate = try resolveStateArg(a, workspace, first_tok);
                if (databasePath(a, io, candidate)) |_| break :blk_dir true else |_| break :blk_dir false;
            };
            if (first_is_dir) {
                try args.append(a, try context.select(a, io, workspace, first_tok));
                try args.appendSlice(a, input[3..]);
            } else {
                try args.append(a, try context.select(a, io, workspace, null));
                try args.appendSlice(a, input[2..]);
            }
            return args.toOwnedSlice(a);
        }
        var non_flag_count: usize = 0;
        for (input[2..]) |it| if (!std.mem.startsWith(u8, it, "--")) {
            non_flag_count += 1;
        };
        const short_len: usize = if (std.mem.eql(u8, cmd, "list")) 2 else if (std.mem.eql(u8, cmd, "register") or std.mem.eql(u8, cmd, "limit")) 4 else 3;
        const short_owner = std.mem.eql(u8, cmd, "create") and non_flag_count == 2 and input.len >= 4 and isHash(input[3]);
        if ((std.mem.eql(u8, cmd, "create") and non_flag_count == 1) or input.len == short_len or short_owner) {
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
    return emitWithColor(a, out, value, json, false);
}
fn emitWithColor(a: A, out: *std.Io.Writer, value: anytype, json: bool, use_color: bool) !void {
    if (json) {
        try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, value, .{})});
        return;
    }
    const object = try std.json.parseFromSliceLeaky(std.json.Value, a, try std.json.Stringify.valueAlloc(a, value, .{}), .{});
    const c_dim = if (use_color) "\x1b[2m" else "";
    const c_green = if (use_color) "\x1b[32m" else "";
    const c_yellow = if (use_color) "\x1b[33m" else "";
    const c_red = if (use_color) "\x1b[31m" else "";
    const c_cyan = if (use_color) "\x1b[1;36m" else "";
    const c_rst = if (use_color) "\x1b[0m" else "";
    var it = object.object.iterator();
    while (it.next()) |field| {
        const k = field.key_ptr.*;
        try out.print("  {s}{s}:{s}", .{ c_dim, k, c_rst });
        const pad = if (k.len < 21) 21 - k.len else 1;
        try out.splatByteAll(' ', pad);
        switch (field.value_ptr.*) {
            .null => try out.print("{s}(none){s}\n", .{ c_dim, c_rst }),
            .bool => |b| try out.print("{s}{any}{s}\n", .{ if (b) c_green else c_yellow, b, c_rst }),
            .string => |s| {
                if (std.mem.eql(u8, k, "address") and std.mem.startsWith(u8, s, "endpoint") and s.len > 28) {
                    var abuf: [64]u8 = undefined;
                    try out.print("{s}{s}{s}\n", .{ c_dim, control.formatCompactAddress(s, &abuf), c_rst });
                } else if (std.mem.eql(u8, s, "ok") or std.mem.eql(u8, s, "approved") or std.mem.eql(u8, s, "enabled")) {
                    try out.print("{s}{s}{s}\n", .{ c_green, s, c_rst });
                } else if (std.mem.eql(u8, s, "rejected")) {
                    try out.print("{s}{s}{s}\n", .{ c_red, s, c_rst });
                } else if (std.mem.eql(u8, k, "server_alias") or std.mem.eql(u8, k, "server_name") or std.mem.eql(u8, k, "name")) {
                    try out.print("{s}{s}{s}\n", .{ c_cyan, s, c_rst });
                } else if (std.mem.eql(u8, k, "configuration_source")) {
                    try out.print("{s}{s}{s}\n", .{ c_dim, s, c_rst });
                } else {
                    try out.print("{s}\n", .{s});
                }
            },
            else => try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, field.value_ptr.*, .{})}),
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
                .role = srv.role,
            }) catch {};
        }
        try emitWithColor(a, out, .{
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
        }, json, use_color);
        return;
    }

    if (std.mem.eql(u8, input[0], "upgrade")) {
        var bin_opt: ?[]const u8 = null;
        var force = false;
        var restart = true;
        var with_libs = false;
        for (input[1..]) |arg| {
            if (std.mem.eql(u8, arg, "--force") or std.mem.eql(u8, arg, "-f")) {
                force = true;
            } else if (std.mem.eql(u8, arg, "--no-restart")) {
                restart = false;
            } else if (std.mem.eql(u8, arg, "--with-libs")) {
                with_libs = true;
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (bin_opt == null) {
                bin_opt = arg;
            } else return error.InvalidPeerArguments;
        }
        try @import("upgrade.zig").executeClientUpgrade(a, io, srv, home, bin_opt, force, restart, with_libs, local_network, json, use_color, out);
        return;
    }

    if (std.mem.eql(u8, input[0], "invite")) {
        var label_opt: ?[]const u8 = null;
        var i: usize = 1;
        while (i < input.len) : (i += 1) {
            const arg = input[i];
            if (std.mem.eql(u8, arg, "--label") and i + 1 < input.len) {
                i += 1;
                label_opt = input[i];
            } else if (std.mem.startsWith(u8, arg, "--label=")) {
                label_opt = arg["--label=".len..];
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else return error.InvalidPeerArguments;
        }
        const InviteRes = struct {
            token: []const u8,
            link: []const u8,
            expires: i64,
            server: []const u8,
            endpoint: []const u8,
        };
        const res = try control.callServerResult(a, io, addr, endpoint, creds, .{
            .action = "pair_token_create",
            .label = label_opt orelse "",
        }, local_network, InviteRes);
        if (json) {
            try emit(a, out, res, true);
        } else {
            const c_bold = if (use_color) "\x1b[1m" else "";
            const c_cyan = if (use_color) "\x1b[1;36m" else "";
            const c_dim = if (use_color) "\x1b[2m" else "";
            const c_rst = if (use_color) "\x1b[0m" else "";
            try out.print("{s}15-minute invite created for server '{s}{s}{s}{s}':{s}\n", .{ c_bold, c_cyan, srv.name, c_rst, c_bold, c_rst });
            try out.print("  {s}Run on your other machine:{s}\n", .{ c_dim, c_rst });
            if (label_opt) |lbl| {
                try out.print("    zig_vcs auth login '{s}' --label {s}\n", .{ res.link, lbl });
            } else {
                try out.print("    zig_vcs auth login '{s}'\n", .{res.link});
            }
        }
        return;
    }

    if (std.mem.eql(u8, input[0], "keys")) {
        const sub = if (input.len >= 2) input[1] else "list";
        if (std.mem.eql(u8, sub, "list")) {
            if (input.len > 2) return error.InvalidPeerArguments;
            const KeyItem = struct { user: []const u8, label: []const u8, added_at: i64, is_primary: bool };
            const ListRes = struct { items: []KeyItem };
            const res = try control.callServerResult(a, io, addr, endpoint, creds, .{ .action = "server_keys_list" }, local_network, ListRes);
            if (json) {
                try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, res.items, .{})});
            } else {
                const c_bold = if (use_color) "\x1b[1m" else "";
                const c_green = if (use_color) "\x1b[32m" else "";
                const c_dim = if (use_color) "\x1b[2m" else "";
                const c_rst = if (use_color) "\x1b[0m" else "";
                try out.print("{s}USER              ROLE      LABEL             KEY{s}\n", .{ c_bold, c_rst });
                for (res.items) |it| {
                    const role = if (it.is_primary) "primary " else "co-owner";
                    const rc = if (!use_color) "" else if (it.is_primary) c_green else "";
                    try out.print("{s}{s}..{s}  {s}{s}{s}  {s: <16}  {s}\n", .{
                        c_dim,
                        it.user[0..@min(12, it.user.len)],
                        c_rst,
                        rc,
                        role,
                        c_rst,
                        it.label,
                        it.user,
                    });
                }
                if (res.items.len == 0) try out.print("{s}No authorized server keys.{s}\n", .{ c_dim, c_rst });
            }
            return;
        }
        if (std.mem.eql(u8, sub, "add")) {
            if (input.len != 3 and input.len != 4) return error.InvalidPeerArguments;
            const label = if (input.len == 4) input[3] else "workstation";
            const AddRes = struct { ok: bool = true, user: []const u8, label: []const u8 };
            const res = try control.callServerResult(a, io, addr, endpoint, creds, .{
                .action = "server_key_add",
                .user = input[2],
                .label = label,
            }, local_network, AddRes);
            if (json) {
                try emit(a, out, res, true);
            } else {
                try out.print("Authorized server owner key {s} ({s}).\n", .{ res.user[0..@min(12, res.user.len)], res.label });
            }
            return;
        }
        if (std.mem.eql(u8, sub, "revoke")) {
            if (input.len != 3) return error.InvalidPeerArguments;
            const RevRes = struct { ok: bool = true, revoked: []const u8 };
            const res = try control.callServerResult(a, io, addr, endpoint, creds, .{
                .action = "server_key_revoke",
                .id = input[2],
            }, local_network, RevRes);
            if (json) {
                try emit(a, out, res, true);
            } else {
                try out.print("Revoked server owner key {s} across server and repositories.\n", .{res.revoked[0..@min(12, res.revoked.len)]});
            }
            return;
        }
        return error.InvalidPeerArguments;
    }

    if (std.mem.eql(u8, input[0], "access")) {
        const parsed = try parseAccessCmd(input[1..]);
        switch (parsed.sub) {
            .list => {
                const ListRes = struct { items: []control.AccessRow };
                const res = try control.callServerResult(a, io, addr, endpoint, creds, .{
                    .action = "access_list",
                    .name = parsed.repo orelse "",
                }, local_network, ListRes);
                try printAccessList(a, out, res.items, json, use_color);
            },
            .grant => {
                const exp_val: i64 = if (parsed.expires_str) |es| try keys.parseExpiryOrDuration(es, db_mod.currentUnixTimestampSec()) else 0;
                const GrantRes = struct { ok: bool = true, user: []const u8, role: []const u8, scope: []const u8, label: []const u8 = "", expires: i64 = 0 };
                const res = try control.callServerResult(a, io, addr, endpoint, creds, .{
                    .action = "access_grant",
                    .user = parsed.arg1.?,
                    .role = parsed.arg2.?,
                    .scope = parsed.repo orelse "*",
                    .label = parsed.label orelse "",
                    .expires = exp_val,
                }, local_network, GrantRes);
                if (json) {
                    try emit(a, out, res, true);
                } else {
                    try out.print("Granted {s} access ({s}) on {s}.\n", .{ res.role, res.user[0..@min(12, res.user.len)], if (std.mem.eql(u8, res.scope, "*")) "server (*)" else res.scope });
                }
            },
            .invite => {
                const exp_val: i64 = if (parsed.expires_str) |es| try keys.parseExpiryOrDuration(es, db_mod.currentUnixTimestampSec()) else 0;
                const res = try control.callServerResult(a, io, addr, endpoint, creds, .{
                    .action = "access_invite",
                    .role = parsed.arg1.?,
                    .scope = parsed.repo orelse "*",
                    .label = parsed.label orelse "",
                    .expires = exp_val,
                }, local_network, control.InviteInfo);
                try printAccessInvite(a, out, res, srv.name, json, use_color);
            },
            .revoke => {
                const RevRes = struct { ok: bool = true, revoked: []const u8, scope: []const u8 };
                const res = try control.callServerResult(a, io, addr, endpoint, creds, .{
                    .action = "access_revoke",
                    .id = parsed.arg1.?,
                    .scope = parsed.repo orelse "*",
                }, local_network, RevRes);
                if (json) {
                    try emit(a, out, res, true);
                } else {
                    try out.print("Revoked access for {s} on {s}.\n", .{ res.revoked[0..@min(12, res.revoked.len)], if (std.mem.eql(u8, res.scope, "*")) "server (*)" else res.scope });
                }
            },
        }
        return;
    }

    if (!std.mem.eql(u8, input[0], "repo") or input.len < 2) return error.InvalidPeerArguments;
    const cmd = input[1];
    if (std.mem.eql(u8, cmd, "list")) {
        if (input.len != 2) return error.InvalidPeerArguments;
        const Item = struct { project: []const u8, name: []const u8, visibility: []const u8 = "private", enabled: bool, active: u32, max_active: u32, mirrors: u32 = 0 };
        const ListRes = struct { items: []Item };
        const res = try control.callServerResult(a, io, addr, endpoint, creds, .{ .action = "repo_list" }, local_network, ListRes);
        if (json) {
            try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, res.items, .{})});
        } else {
            if (use_color) {
                try out.writeAll("\x1b[1mNAME                    VISIBILITY  STATE      REQUESTS  PROJECT\x1b[0m\n");
            } else {
                try out.writeAll("NAME                    VISIBILITY  STATE      REQUESTS  PROJECT\n");
            }
            for (res.items) |entry| {
                try out.writeAll(entry.name);
                try out.splatByteAll(' ', 24 - @min(23, entry.name.len));
                const vis_c = if (!use_color) "" else if (std.mem.eql(u8, entry.visibility, "public")) "\x1b[36m" else "\x1b[2m";
                const st_txt = if (entry.enabled) "enabled " else "disabled";
                const st_c = if (!use_color) "" else if (entry.enabled) "\x1b[32m" else "\x1b[33m";
                const st_r = if (use_color) "\x1b[0m" else "";
                const dim_c = if (use_color) "\x1b[2m" else "";
                if (entry.mirrors > 0) {
                    try out.print("{s}{s: <10}{s}  {s}{s}{s}  {d}/{d}       {s} {s}(+{d} mirror{s}){s}\n", .{ vis_c, entry.visibility, st_r, st_c, st_txt, st_r, entry.active, entry.max_active, entry.project[0..@min(12, entry.project.len)], dim_c, entry.mirrors, if (entry.mirrors == 1) "" else "s", st_r });
                } else {
                    try out.print("{s}{s: <10}{s}  {s}{s}{s}  {d}/{d}       {s}\n", .{ vis_c, entry.visibility, st_r, st_c, st_txt, st_r, entry.active, entry.max_active, entry.project[0..@min(12, entry.project.len)] });
                }
            }
            if (res.items.len == 0) try out.writeAll("No repositories registered.\n");
        }
        return;
    }
    if (std.mem.eql(u8, cmd, "create")) {
        var repo_name_opt: ?[]const u8 = null;
        var vis_str: []const u8 = "private";
        for (input[2..]) |arg| {
            if (std.mem.eql(u8, arg, "--public")) {
                vis_str = "public";
            } else if (std.mem.eql(u8, arg, "--private")) {
                vis_str = "private";
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (repo_name_opt == null) {
                repo_name_opt = arg;
            } else return error.InvalidPeerArguments;
        }
        const repo_name = repo_name_opt orelse return error.InvalidPeerArguments;
        const defs: defaults_mod.Defaults = .{ .root = home };
        var proj_bytes: p.Hash = undefined;
        try io.randomSecure(&proj_bytes);
        var grant_hex: []const u8 = "";
        if (defs.hasUserKey(a, io)) {
            const owner_kp = try defs.user(a, io);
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
        }
        const CreateRes = struct { project: []const u8, name: []const u8, visibility: []const u8 = "private", link: []const u8 };
        const res = try control.callServerResult(a, io, addr, endpoint, creds, .{
            .action = "repo_create",
            .name = repo_name,
            .project = try p.hex(a, &proj_bytes),
            .grant = grant_hex,
            .branch = if (grant_hex.len == 0) "main" else "",
            .visibility = vis_str,
        }, local_network, CreateRes);
        try emit(a, out, res, json);
        return;
    }
    if (std.mem.eql(u8, cmd, "visibility")) {
        if (input.len != 3 and input.len != 4) return error.InvalidPeerArguments;
        const VisRes = struct { ok: bool = true, name: []const u8, visibility: []const u8 };
        const res = try control.callServerResult(a, io, addr, endpoint, creds, .{
            .action = "repo_visibility",
            .name = input[2],
            .visibility = if (input.len == 4) input[3] else "",
        }, local_network, VisRes);
        if (json) {
            try emit(a, out, res, true);
        } else {
            try out.print("Repository '{s}' visibility: {s}\n", .{ res.name, res.visibility });
        }
        return;
    }
    if (std.mem.eql(u8, cmd, "mirror") or std.mem.eql(u8, cmd, "mirrors")) {
        const parsed = try parseMirrorCmd(input[2..]);
        switch (parsed.sub) {
            .list => {
                const ListRes = struct { project: []const u8 = "", name: []const u8 = "", items: []MirrorViewRow };
                const res = try control.callServerResult(a, io, addr, endpoint, creds, .{
                    .action = "repo_mirror_list",
                    .name = parsed.repo,
                }, local_network, ListRes);
                try printMirrorList(a, out, parsed.repo, res.items, json, use_color);
            },
            .add => {
                var resolved_url: []const u8 = parsed.target;
                if (!std.mem.startsWith(u8, parsed.target, "zigvcs://") and
                    !std.mem.startsWith(u8, parsed.target, "zigvcs-server://") and
                    parsed.target.len != 64 and
                    home.len != 0)
                {
                    var m_srv: []const u8 = parsed.target;
                    var m_repo: []const u8 = parsed.repo;
                    if (control.parseServerRepoSpec(parsed.target)) |spec| {
                        m_srv = spec.server;
                        m_repo = spec.repo;
                    } else if (!validName(parsed.target)) {
                        return error.InvalidMirrorUrl;
                    }
                    const PrimInsp = struct { project: []const u8, visibility: []const u8 = "private" };
                    const p_insp = try control.callServerResult(a, io, addr, endpoint, creds, .{
                        .action = "repo_inspect",
                        .name = parsed.repo,
                    }, local_network, PrimInsp);
                    const proj_hash = try p.parseHash(p_insp.project);
                    resolved_url = try control.ensureMirrorRepoOnPairedServer(a, io, home, m_srv, m_repo, proj_hash, p_insp.visibility, local_network);
                }
                const AddRes = struct { ok: bool = true, name: []const u8, url: []const u8, weight: u32 = 1 };
                const res = try control.callServerResult(a, io, addr, endpoint, creds, .{
                    .action = "repo_mirror_add",
                    .name = parsed.repo,
                    .url = resolved_url,
                    .weight = parsed.weight,
                }, local_network, AddRes);
                if (json) {
                    try emit(a, out, res, true);
                } else {
                    try out.print("Added mirror for '{s}' (weight {d}): {s}\n", .{ res.name, res.weight, res.url });
                }
            },
            .remove => {
                const RemRes = struct { ok: bool = true, name: []const u8, removed: []const u8 };
                const res = try control.callServerResult(a, io, addr, endpoint, creds, .{
                    .action = "repo_mirror_remove",
                    .name = parsed.repo,
                    .url = parsed.target,
                }, local_network, RemRes);
                if (json) {
                    try emit(a, out, res, true);
                } else {
                    try out.print("Removed mirror from '{s}': {s}\n", .{ res.name, res.removed });
                }
            },
        }
        return;
    }
    if (std.mem.eql(u8, cmd, "inspect")) {
        if (input.len != 3) return error.InvalidPeerArguments;
        const raw = try control.callServerRaw(a, io, addr, endpoint, creds, .{ .action = "repo_inspect", .name = input[2] }, local_network);
        const Env = struct { ok: bool, result: ?std.json.Value = null, err: ?[]const u8 = null };
        const parsed = try std.json.parseFromSliceLeaky(Env, a, raw, .{ .ignore_unknown_fields = true });
        if (!parsed.ok) return control.mapControlError(parsed.err);
        if (parsed.result) |val| try emitWithColor(a, out, val, json, use_color) else return error.InvalidServerResponse;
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
    if (try help.handleWithColor(out, raw, &.{"server"}, use_color)) return;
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

    if (std.mem.eql(u8, input[0], "connect")) {
        var link_arg: ?[]const u8 = null;
        var explicit_alias: ?[]const u8 = null;
        var dev_opt: ?[]const u8 = null;
        var local_net = false;
        var i: usize = 1;
        while (i < input.len) : (i += 1) {
            const arg = input[i];
            if (std.mem.eql(u8, arg, "--local")) {
                local_net = true;
            } else if ((std.mem.eql(u8, arg, "--name") or std.mem.eql(u8, arg, "-n")) and i + 1 < input.len) {
                i += 1;
                explicit_alias = input[i];
            } else if (std.mem.startsWith(u8, arg, "--name=")) {
                explicit_alias = arg["--name=".len..];
            } else if ((std.mem.eql(u8, arg, "--device") or std.mem.eql(u8, arg, "-d")) and i + 1 < input.len) {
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
        if (slink.token.len != 0) return error.InvalidServerLink;
        const alias = explicit_alias orelse try control.serverPetnameAlloc(a, slink.endpoint);
        if (!validName(alias)) return error.InvalidPeerName;
        const dev_path = if (dev_opt) |d| try std.Io.Dir.cwd().realPathFileAlloc(io, d, a) else try defaults.deviceFile(a, io);
        const creds = try keys.readDevice(a, io, dev_path);
        const target_addr = if (slink.address.len != 0) slink.address else try p.hex(a, &slink.endpoint);
        const user_hex = try p.hex(a, &creds.certificate.user);

        const ConnRes = struct { connected: bool = true, server: []const u8, endpoint: []const u8, address: []const u8 = "", role: []const u8 = "guest", scope: []const u8 = "*" };
        const res = try control.callServerResult(a, io, target_addr, slink.endpoint, creds, .{
            .action = "server_connect",
            .token = slink.invite,
        }, local_net, ConnRes);
        try control.saveServer(a, io, home, .{
            .name = alias,
            .server = res.server,
            .endpoint = res.endpoint,
            .address = if (slink.address.len != 0) slink.address else res.address,
            .device_file = dev_path,
            .user = user_hex,
            .role = res.role,
        });
        if (json) {
            try emit(a, out, .{ .connected = true, .name = alias, .role = res.role, .scope = res.scope, .server = res.server, .endpoint = res.endpoint, .user = user_hex }, true);
        } else {
            const c_bold = if (use_color) "\x1b[1m" else "";
            const c_cyan = if (use_color) "\x1b[1;36m" else "";
            const c_green = if (use_color) "\x1b[32m" else "";
            const c_dim = if (use_color) "\x1b[2m" else "";
            const c_rst = if (use_color) "\x1b[0m" else "";
            try out.print("{s}Connected to server '{s}{s}{s}{s}'{s} ({s}role:{s} {s}{s}{s}, {s}scope:{s} {s})\n", .{
                c_bold, c_cyan, alias, c_rst, c_bold, c_rst,
                c_dim,  c_rst,  c_green, res.role, c_rst,
                c_dim,  c_rst,  if (std.mem.eql(u8, res.scope, "*")) "server" else res.scope,
            });
            try out.print("  {s}Browse repositories:{s}  zig_vcs server repo list --server {s}\n", .{ c_dim, c_rst, alias });
            if (!std.mem.eql(u8, res.scope, "*")) {
                try out.print("  {s}Clone repository:{s}     zig_vcs clone {s}/{s}\n", .{ c_dim, c_rst, alias, res.scope });
            } else if (slink.repo.len != 0) {
                try out.print("  {s}Clone repository:{s}     zig_vcs clone {s}/{s}\n", .{ c_dim, c_rst, alias, slink.repo });
            }
        }
        return;
    }

    if (std.mem.eql(u8, input[0], "link")) {
        var state_arg_opt: ?[]const u8 = null;
        for (input[1..]) |arg| {
            if (std.mem.eql(u8, arg, "--local")) {
                // accepted flag
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (state_arg_opt == null) {
                state_arg_opt = try resolveStateArg(a, workspace, arg);
            } else return error.InvalidPeerArguments;
        }
        if (context.select(a, io, workspace, state_arg_opt)) |selected| {
            const reg_path = try databasePath(a, io, selected);
            const registry = try Registry.open(a, reg_path);
            defer registry.close();
            const ep_key = try keys.readKey(a, io, try std.fs.path.join(a, &.{ selected, "endpoint.key" }));
            const link_str = try (control.ServerLink{ .endpoint = ep_key.public_key.toBytes() }).format(a);
            const sname = try control.serverPetnameAlloc(a, ep_key.public_key.toBytes());
            if (json) {
                try emit(a, out, .{ .name = sname, .endpoint = try p.hex(a, &ep_key.public_key.toBytes()), .link = link_str }, true);
            } else {
                try out.print("{s}\n", .{link_str});
            }
            return;
        } else |err| {
            if (err == error.ServerNotInitialized and state_arg_opt == null) {
                const srv = try control.loadServer(a, io, home, server_alias_opt);
                const ep = try p.parseHash(srv.endpoint);
                const link_str = try (control.ServerLink{ .endpoint = ep, .address = srv.address }).format(a);
                if (json) {
                    try emit(a, out, .{ .name = srv.name, .endpoint = srv.endpoint, .link = link_str }, true);
                } else {
                    try out.print("{s}\n", .{link_str});
                }
                return;
            }
            return err;
        }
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
            try emitWithColor(a, out, .{ .paired = true, .name = alias, .label = label, .server = res.server, .endpoint = res.endpoint, .user = user_hex }, json, use_color);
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
            try emitWithColor(a, out, .{ .paired = true, .name = alias, .label = label, .server = res.server, .endpoint = endpoint_hex, .user = user_hex }, json, use_color);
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
            const c_dim = if (use_color) "\x1b[2m" else "";
            const c_rst = if (use_color) "\x1b[0m" else "";
            if (use_color) {
                try out.writeAll("\x1b[1mNAME            ROLE         USER          ENDPOINT      ADDRESS\x1b[0m\n");
            } else {
                try out.writeAll("NAME            ROLE         USER          ENDPOINT      ADDRESS\n");
            }
            for (list) |s| {
                const name_c = if (use_color) "\x1b[1;36m" else "";
                const role_txt = if (s.role.len != 0) s.role else "owner";
                const role_c = if (!use_color) "" else if (std.mem.eql(u8, role_txt, "owner")) "\x1b[32m" else "\x1b[33m";
                var abuf: [64]u8 = undefined;
                const addr_txt = control.formatCompactAddress(s.address, &abuf);
                try out.print("{s}{s}{s}", .{ name_c, s.name, c_rst });
                try out.splatByteAll(' ', 14 - @min(14, s.name.len));
                try out.print("  {s}{s: <11}{s}  {s}{s}  {s}  {s}{s}\n", .{ role_c, role_txt, c_rst, c_dim, s.user[0..@min(12, s.user.len)], s.endpoint[0..@min(12, s.endpoint.len)], addr_txt, c_rst });
            }
            if (list.len == 0) try out.print("{s}No paired servers.{s}\n", .{ c_dim, c_rst });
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

    // Remote fallback or explicit `--server` routing for `status`, `config`, `repo`, `invite`, `keys`, and `upgrade`
    if (server_alias_opt != null or std.mem.eql(u8, input[0], "upgrade")) {
        const clean_args = blk_clean: {
            var tmp_args: std.ArrayList([]const u8) = .empty;
            for (input) |arg| if (!std.mem.eql(u8, arg, "--local")) try tmp_args.append(a, arg);
            break :blk_clean tmp_args.items;
        };
        const srv = try control.loadServer(a, io, home, server_alias_opt);
        try executeRemote(a, io, srv, clean_args, local_hint, json, use_color, out, home);
        return;
    }

    if (std.mem.eql(u8, input[0], "invite")) {
        var label_opt: ?[]const u8 = null;
        var state_arg_opt: ?[]const u8 = null;
        var i: usize = 1;
        while (i < input.len) : (i += 1) {
            const arg = input[i];
            if (std.mem.eql(u8, arg, "--local")) {
                // accepted flag
            } else if (std.mem.eql(u8, arg, "--label") and i + 1 < input.len) {
                i += 1;
                label_opt = input[i];
            } else if (std.mem.startsWith(u8, arg, "--label=")) {
                label_opt = arg["--label=".len..];
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (state_arg_opt == null) {
                state_arg_opt = try resolveStateArg(a, workspace, arg);
            } else return error.InvalidPeerArguments;
        }
        if (context.select(a, io, workspace, state_arg_opt)) |selected| {
            const reg_path = try databasePath(a, io, selected);
            const registry = try Registry.open(a, reg_path);
            defer registry.close();
            const meta = try registry.meta(a);
            var tok_bytes: [16]u8 = undefined;
            try io.randomSecure(&tok_bytes);
            const tok_hex = try p.hex(a, &tok_bytes);
            const expires = db_mod.currentUnixTimestampSec() + 900;
            try registry.createPairToken(tok_hex, expires);
            const ep_key = try keys.readKey(a, io, try std.fs.path.join(a, &.{ selected, "endpoint.key" }));
            const link = try (control.ServerLink{ .endpoint = ep_key.public_key.toBytes(), .token = tok_hex }).format(a);
            if (json) {
                try emit(a, out, .{
                    .token = tok_hex,
                    .link = link,
                    .expires = expires,
                    .server = try p.hex(a, &meta.id),
                    .endpoint = try p.hex(a, &ep_key.public_key.toBytes()),
                }, true);
            } else {
                try out.writeAll("Created 15-minute enrollment link for local server:\n  Run on your other machine:\n");
                if (label_opt) |lbl| {
                    try out.print("    zig_vcs auth login '{s}' --label {s}\n", .{ link, lbl });
                } else {
                    try out.print("    zig_vcs auth login '{s}'\n", .{link});
                }
            }
            return;
        } else |err| {
            if (err == error.ServerNotInitialized and state_arg_opt == null) {
                const srv = try control.loadServer(a, io, home, null);
                const clean_args = blk_clean: {
                    var tmp_args: std.ArrayList([]const u8) = .empty;
                    for (input) |arg| if (!std.mem.eql(u8, arg, "--local")) try tmp_args.append(a, arg);
                    break :blk_clean tmp_args.items;
                };
                try executeRemote(a, io, srv, clean_args, local_hint, json, use_color, out, home);
                return;
            }
            return err;
        }
    }

    if (std.mem.eql(u8, input[0], "access")) {
        const parsed = try parseAccessCmd(input[1..]);
        if (parsed.explicit_dir) |ed| {
            const reg_path = try databasePath(a, io, try resolveStateArg(a, workspace, ed));
            const registry = try Registry.open(a, reg_path);
            defer registry.close();
            try executeAccessLocal(a, io, std.fs.path.dirname(reg_path).?, registry, parsed, json, use_color, out);
            return;
        }
        if (context.select(a, io, workspace, null)) |selected| {
            const registry = try Registry.open(a, try databasePath(a, io, selected));
            defer registry.close();
            try executeAccessLocal(a, io, selected, registry, parsed, json, use_color, out);
            return;
        } else |err| {
            if (err == error.ServerNotInitialized) {
                const srv = try control.loadServer(a, io, home, server_alias_opt);
                const clean_args = blk_clean: {
                    var tmp_args: std.ArrayList([]const u8) = .empty;
                    for (input) |arg| if (!std.mem.eql(u8, arg, "--local")) try tmp_args.append(a, arg);
                    break :blk_clean tmp_args.items;
                };
                try executeRemote(a, io, srv, clean_args, local_hint, json, use_color, out, home);
                return;
            }
            return err;
        }
    }

    if (std.mem.eql(u8, input[0], "keys")) {
        var filtered_keys: std.ArrayList([]const u8) = .empty;
        for (input) |arg| if (!std.mem.eql(u8, arg, "--local")) try filtered_keys.append(a, arg);
        const kargs = filtered_keys.items;
        const first_is_sub = kargs.len < 2 or std.mem.eql(u8, kargs[1], "list") or std.mem.eql(u8, kargs[1], "add") or std.mem.eql(u8, kargs[1], "revoke");
        const explicit_dir: ?[]const u8 = if (!first_is_sub) try resolveStateArg(a, workspace, kargs[1]) else null;
        if (context.select(a, io, workspace, explicit_dir)) |selected| {
            const sub_idx: usize = if (explicit_dir != null) 2 else 1;
            const sub = if (sub_idx < kargs.len) kargs[sub_idx] else "list";
            const registry = try Registry.open(a, try databasePath(a, io, selected));
            defer registry.close();
            if (std.mem.eql(u8, sub, "list")) {
                if (kargs.len > sub_idx + 1) return error.InvalidPeerArguments;
                const klist = try registry.listServerKeys(a);
                if (json) {
                    const KeyItem = struct { user: []const u8, label: []const u8, added_at: i64, is_primary: bool };
                    var rows: std.ArrayList(KeyItem) = .empty;
                    for (klist) |k| try rows.append(a, .{
                        .user = try p.hex(a, &k.user),
                        .label = k.label,
                        .added_at = k.added_at,
                        .is_primary = k.is_primary,
                    });
                    try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, rows.items, .{})});
                } else {
                    const c_bold = if (use_color) "\x1b[1m" else "";
                    const c_green = if (use_color) "\x1b[32m" else "";
                    const c_dim = if (use_color) "\x1b[2m" else "";
                    const c_rst = if (use_color) "\x1b[0m" else "";
                    try out.print("{s}USER              ROLE      LABEL             KEY{s}\n", .{ c_bold, c_rst });
                    for (klist) |k| {
                        const u_hex = try p.hex(a, &k.user);
                        const role = if (k.is_primary) "primary " else "co-owner";
                        const rc = if (!use_color) "" else if (k.is_primary) c_green else "";
                        try out.print("{s}{s}..{s}  {s}{s}{s}  {s: <16}  {s}\n", .{ c_dim, u_hex[0..12], c_rst, rc, role, c_rst, k.label, u_hex });
                    }
                    if (klist.len == 0) try out.print("{s}No authorized server keys.{s}\n", .{ c_dim, c_rst });
                }
                return;
            } else if (std.mem.eql(u8, sub, "add")) {
                if (kargs.len != sub_idx + 2 and kargs.len != sub_idx + 3) return error.InvalidPeerArguments;
                const u = p.parseHash(kargs[sub_idx + 1]) catch return error.InvalidPublicKey;
                const lbl = if (kargs.len == sub_idx + 3) kargs[sub_idx + 2] else "workstation";
                try control.addServerKeyAndPropagate(a, io, registry, u, lbl, db_mod.currentUnixTimestampSec());
                const u_hex = try p.hex(a, &u);
                if (json) {
                    try emit(a, out, .{ .ok = true, .user = u_hex, .label = lbl }, true);
                } else {
                    try out.print("Authorized server owner key {s} ({s}).\n", .{ u_hex[0..12], lbl });
                }
                return;
            } else if (std.mem.eql(u8, sub, "revoke")) {
                if (kargs.len != sub_idx + 2) return error.InvalidPeerArguments;
                const rev = try control.revokeServerKeyAndPropagate(a, io, registry, kargs[sub_idx + 1]);
                const rev_hex = try p.hex(a, &rev);
                if (json) {
                    try emit(a, out, .{ .ok = true, .revoked = rev_hex }, true);
                } else {
                    try out.print("Revoked server owner key {s} across server and repositories.\n", .{rev_hex[0..12]});
                }
                return;
            } else return error.InvalidPeerArguments;
        } else |err| {
            if (err == error.ServerNotInitialized and explicit_dir == null) {
                const srv = try control.loadServer(a, io, home, null);
                try executeRemote(a, io, srv, kargs, local_hint, json, use_color, out, home);
                return;
            }
            return err;
        }
    }

    const args = normalize(a, io, workspace, input, defaults) catch |err| {
        if (err == error.ServerNotInitialized and (std.mem.eql(u8, input[0], "status") or std.mem.eql(u8, input[0], "config") or std.mem.eql(u8, input[0], "repo"))) {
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
        try emitWithColor(a, out, .{ .directory = args[1], .repository_root = meta.root, .server = try p.hex(a, &meta.id), .owner = try p.hex(a, &meta.default_owner), .endpoint = if (endpoint) |key| try p.hex(a, &key.public_key.toBytes()) else null, .server_name = if (endpoint) |key| try control.serverPetnameAlloc(a, key.public_key.toBytes()) else null, .running = try context.lockHeld(a, io, path), .repositories = entries.len, .configuration_source = if (input.len > 1) "explicit directory" else "current directory", .networking = @import("p2p_options").iroh }, json, use_color);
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
        if (json) {
            try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, events, .{})});
        } else {
            const c_bold = if (use_color) "\x1b[1m" else "";
            const c_seq = if (use_color) "\x1b[33m" else "";
            const c_act = if (use_color) "\x1b[36m" else "";
            const c_dim = if (use_color) "\x1b[2m" else "";
            const c_rst = if (use_color) "\x1b[0m" else "";
            if (events.len == 0) {
                try out.print("{s}No server events.{s}\n", .{ c_dim, c_rst });
                return;
            }
            try out.print("{s}SEQ     ACTION                  PROJECT       DETAIL{s}\n", .{ c_bold, c_rst });
            for (events) |event| {
                var sbuf: [24]u8 = undefined;
                const seq_s = std.fmt.bufPrint(&sbuf, "{d}", .{event.sequence}) catch "0";
                try out.print("{s}{s}{s}", .{ c_seq, seq_s, c_rst });
                try out.splatByteAll(' ', 6 - @min(6, seq_s.len) + 2);
                try out.print("{s}{s}{s}", .{ c_act, event.action, c_rst });
                try out.splatByteAll(' ', 22 - @min(22, event.action.len) + 2);
                const proj_short = if (event.project.len > 12) event.project[0..12] else event.project;
                try out.print("{s}{s: <12}{s}  {s}\n", .{ c_dim, proj_short, c_rst, event.detail });
            }
        }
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
            var values: std.ArrayList(struct { project: []const u8, name: []const u8, visibility: []const u8, path: []const u8, enabled: bool, active: u32, max_active: u32 }) = .empty;
            for (entries) |entry| try values.append(a, .{ .project = try p.hex(a, &entry.project), .name = entry.name, .visibility = if (entry.is_public) "public" else "private", .path = entry.path, .enabled = entry.enabled, .active = entry.active, .max_active = entry.max_active });
            try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, values.items, .{})});
        } else {
            if (use_color) {
                try out.writeAll("\x1b[1mNAME                    VISIBILITY  STATE      REQUESTS  PATH\x1b[0m\n");
            } else {
                try out.writeAll("NAME                    VISIBILITY  STATE      REQUESTS  PATH\n");
            }
            for (entries) |entry| {
                try out.writeAll(entry.name);
                try out.splatByteAll(' ', 24 - @min(23, entry.name.len));
                const vis = if (entry.is_public) "public" else "private";
                const vis_c = if (!use_color) "" else if (entry.is_public) "\x1b[36m" else "\x1b[2m";
                const st_txt = if (entry.enabled) "enabled " else "disabled";
                const st_c = if (!use_color) "" else if (entry.enabled) "\x1b[32m" else "\x1b[33m";
                const st_r = if (use_color) "\x1b[0m" else "";
                try out.print("{s}{s: <10}{s}  {s}{s}{s}  {d}/{d}       {s}\n", .{ vis_c, vis, st_r, st_c, st_txt, st_r, entry.active, entry.max_active, entry.path });
            }
            if (entries.len == 0) try out.writeAll("No repositories registered.\n");
        }
        return;
    }
    if (std.mem.eql(u8, cmd, "create")) {
        var pos_create: std.ArrayList([]const u8) = .empty;
        var is_pub = false;
        for (args[3..]) |ca| {
            if (std.mem.eql(u8, ca, "--public")) {
                is_pub = true;
            } else if (std.mem.eql(u8, ca, "--private")) {
                is_pub = false;
            } else if (std.mem.startsWith(u8, ca, "-")) {
                return error.UnknownFlag;
            } else {
                try pos_create.append(a, ca);
            }
        }
        if (pos_create.items.len != 1 and pos_create.items.len != 2) return error.InvalidPeerArguments;
        if (!validName(pos_create.items[0])) return error.InvalidRepositoryRegistration;
        const meta = try registry.meta(a);
        const owner = if (pos_create.items.len == 2) try p.parseHash(pos_create.items[1]) else meta.default_owner;
        _ = try @import("../p2p/identity.zig").Ed25519.PublicKey.fromBytes(owner);
        const destination = try std.fs.path.join(a, &.{ meta.root, pos_create.items[0] });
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
        if (is_pub) try db.setConfig("p2p.visibility", "public");
        if (home.len != 0) {
            const user_key_path = try std.fs.path.join(a, &.{ home, "user.key" });
            if (keys.readKey(a, io, user_key_path)) |owner_kp| {
                if (p.eql(owner_kp.public_key.toBytes(), owner)) {
                    try adapter.grant(&db, owner_kp, owner, .maintainer, "main", db_mod.currentUnixTimestampSec() + 10 * 365 * 86400);
                }
            } else |_| {}
        }
        try db.saveToFile(io, path);
        try registry.registerWithVisibility(project, pos_create.items[0], path, is_pub);
        registered = true;
        try emit(a, out, .{ .project = try p.hex(a, &project), .name = pos_create.items[0], .path = path }, json);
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
    if (std.mem.eql(u8, cmd, "visibility")) {
        if (args.len != 4 and args.len != 5) return error.InvalidPeerArguments;
        const vis = try control.setRepoVisibility(a, io, registry, args[3], if (args.len == 5) args[4] else null);
        if (json) {
            try emit(a, out, .{ .ok = true, .name = args[3], .visibility = vis }, true);
        } else {
            try out.print("Repository '{s}' visibility: {s}\n", .{ args[3], vis });
        }
        return;
    }
    if (std.mem.eql(u8, cmd, "mirror") or std.mem.eql(u8, cmd, "mirrors")) {
        if (args.len < 4) return error.InvalidPeerArguments;
        const parsed = try parseMirrorCmd(args[3..]);
        const project = try registry.resolveProject(parsed.repo);
        const entry = try registry.lookup(a, project);
        defer entry.deinit(a);
        switch (parsed.sub) {
            .list => {
                const mlist = try registry.listMirrors(a, project);
                defer {
                    for (mlist) |m| m.deinit(a);
                    a.free(mlist);
                }
                const link_mod = @import("../collab/link.zig");
                var rows: std.ArrayList(MirrorViewRow) = .empty;
                for (mlist) |m| {
                    const ep_hex: []const u8 = if (link_mod.Link.parse(m.url)) |lnk|
                        try p.hex(a, &lnk.endpoint)
                    else |_|
                        "";
                    try rows.append(a, .{ .url = m.url, .endpoint = ep_hex, .weight = m.weight, .added_at = m.added_at });
                }
                try printMirrorList(a, out, parsed.repo, rows.items, json, use_color);
            },
            .add => {
                const ep_path = try std.fs.path.join(a, &.{ args[2], "endpoint.key" });
                const self_ep_opt: ?p.Hash = if (keys.readKey(a, io, ep_path)) |kp| kp.public_key.toBytes() else |_| null;
                const norm = try control.normalizeMirrorUrlAlloc(a, project, self_ep_opt, parsed.target);
                const now = db_mod.currentUnixTimestampSec();
                try registry.addMirror(project, norm, parsed.weight, now);
                if (json) {
                    try emit(a, out, .{ .ok = true, .name = parsed.repo, .url = norm, .weight = parsed.weight }, true);
                } else {
                    try out.print("Added mirror for '{s}' (weight {d}): {s}\n", .{ parsed.repo, parsed.weight, norm });
                }
            },
            .remove => {
                const removed = try registry.removeMirror(a, project, parsed.target);
                if (json) {
                    try emit(a, out, .{ .ok = true, .name = parsed.repo, .removed = removed }, true);
                } else {
                    try out.print("Removed mirror from '{s}': {s}\n", .{ parsed.repo, removed });
                }
            },
        }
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
        const mlist = try registry.listMirrors(a, project);
        defer {
            for (mlist) |m| m.deinit(a);
            a.free(mlist);
        }
        var mirror_urls: std.ArrayList([]const u8) = .empty;
        for (mlist) |m| try mirror_urls.append(a, m.url);
        try emitWithColor(a, out, .{ .project = try p.hex(a, &project), .name = entry.name, .visibility = if (entry.is_public) "public" else "private", .enabled = entry.enabled, .active = entry.active, .max_active = entry.max_active, .health = try db.verifyIntegrity(), .owner = try p.hex(a, &try adapter.ownerId(&db)), .mirrors = mirror_urls.items }, json, use_color);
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

const ParsedAccessCmd = struct {
    sub: enum { list, grant, invite, revoke },
    repo: ?[]const u8 = null,
    label: ?[]const u8 = null,
    expires_str: ?[]const u8 = null,
    explicit_dir: ?[]const u8 = null,
    arg1: ?[]const u8 = null,
    arg2: ?[]const u8 = null,
};

fn parseAccessCmd(raw: []const []const u8) !ParsedAccessCmd {
    var out: ParsedAccessCmd = .{ .sub = .list };
    var pos: [4][]const u8 = undefined;
    var plen: usize = 0;
    var i: usize = 0;
    while (i < raw.len) : (i += 1) {
        const arg = raw[i];
        if (std.mem.eql(u8, arg, "--local")) {
            continue;
        } else if (std.mem.eql(u8, arg, "--repo") and i + 1 < raw.len) {
            i += 1;
            out.repo = raw[i];
        } else if (std.mem.startsWith(u8, arg, "--repo=")) {
            out.repo = arg["--repo=".len..];
        } else if (std.mem.eql(u8, arg, "--label") and i + 1 < raw.len) {
            i += 1;
            out.label = raw[i];
        } else if (std.mem.startsWith(u8, arg, "--label=")) {
            out.label = arg["--label=".len..];
        } else if (std.mem.eql(u8, arg, "--expires") and i + 1 < raw.len) {
            i += 1;
            out.expires_str = raw[i];
        } else if (std.mem.startsWith(u8, arg, "--expires=")) {
            out.expires_str = arg["--expires=".len..];
        } else if (std.mem.eql(u8, arg, "--dir") and i + 1 < raw.len) {
            i += 1;
            out.explicit_dir = raw[i];
        } else if (std.mem.startsWith(u8, arg, "-")) {
            return error.UnknownFlag;
        } else {
            if (plen >= pos.len) return error.InvalidPeerArguments;
            pos[plen] = arg;
            plen += 1;
        }
    }
    if (plen == 0) return out;
    const sub_s = pos[0];
    if (std.mem.eql(u8, sub_s, "list")) {
        if (plen != 1) return error.InvalidPeerArguments;
        out.sub = .list;
    } else if (std.mem.eql(u8, sub_s, "grant")) {
        if (plen != 3) return error.InvalidPeerArguments;
        out.sub = .grant;
        out.arg1 = pos[1];
        out.arg2 = pos[2];
    } else if (std.mem.eql(u8, sub_s, "invite")) {
        if (plen != 2) return error.InvalidPeerArguments;
        out.sub = .invite;
        out.arg1 = pos[1];
    } else if (std.mem.eql(u8, sub_s, "revoke")) {
        if (plen != 2) return error.InvalidPeerArguments;
        out.sub = .revoke;
        out.arg1 = pos[1];
    } else {
        return error.InvalidPeerArguments;
    }
    return out;
}

fn printAccessList(a: A, out: *std.Io.Writer, items: []const control.AccessRow, json: bool, use_color: bool) !void {
    if (json) {
        try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, items, .{})});
        return;
    }
    const c_bold = if (use_color) "\x1b[1m" else "";
    const c_dim = if (use_color) "\x1b[2m" else "";
    const c_cyan = if (use_color) "\x1b[36m" else "";
    const c_red = if (use_color) "\x1b[31m" else "";
    const c_rst = if (use_color) "\x1b[0m" else "";
    if (items.len == 0) {
        try out.print("{s}No collaborator access entries.{s}\n", .{ c_dim, c_rst });
        return;
    }
    try out.print("{s}USER            ROLE          SCOPE               LABEL             STATE{s}\n", .{ c_bold, c_rst });
    for (items) |it| {
        const u_short = it.user[0..@min(12, it.user.len)];
        const scope_lbl = if (std.mem.eql(u8, it.scope, "*")) "server (*)" else it.scope;
        const st_lbl = if (it.revoked) "revoked" else "active";
        const st_c = if (!use_color) "" else if (it.revoked) c_red else "";
        try out.print("{s}{s}..{s}  {s}{s: <12}{s}  {s: <18}  {s: <16}  {s}{s}{s}\n", .{
            c_dim,     u_short, c_rst,
            c_cyan,    it.role, c_rst,
            scope_lbl, it.label, st_c,
            st_lbl,    c_rst,
        });
    }
}

fn printAccessInvite(a: A, out: *std.Io.Writer, inv: control.InviteInfo, srv_name: []const u8, json: bool, use_color: bool) !void {
    if (json) {
        try emit(a, out, inv, true);
        return;
    }
    const c_bold = if (use_color) "\x1b[1m" else "";
    const c_cyan = if (use_color) "\x1b[1;36m" else "";
    const c_dim = if (use_color) "\x1b[2m" else "";
    const c_rst = if (use_color) "\x1b[0m" else "";
    const scope_desc = if (std.mem.eql(u8, inv.scope, "*")) "server (*)" else inv.scope;
    try out.print("{s}Created 15-minute '{s}{s}{s}{s}' invite for '{s}' ({s}):{s}\n", .{ c_bold, c_cyan, inv.role, c_rst, c_bold, srv_name, scope_desc, c_rst });
    if (!std.mem.eql(u8, inv.scope, "*")) {
        try out.print("  {s}Clone directly:{s}   zig_vcs clone '{s}'\n", .{ c_dim, c_rst, inv.link });
    }
    try out.print("  {s}Connect server:{s}   zig_vcs server connect '{s}'\n", .{ c_dim, c_rst, inv.link });
}

fn executeAccessLocal(
    a: A,
    io: std.Io,
    selected: []const u8,
    registry: Registry,
    parsed: ParsedAccessCmd,
    json: bool,
    use_color: bool,
    out: *std.Io.Writer,
) !void {
    const now = db_mod.currentUnixTimestampSec();
    switch (parsed.sub) {
        .list => {
            const rows = try control.listAccessEntries(a, io, registry, parsed.repo);
            try printAccessList(a, out, rows, json, use_color);
        },
        .grant => {
            const target_user = p.parseHash(parsed.arg1.?) catch return error.InvalidPublicKey;
            const exp_val: i64 = if (parsed.expires_str) |es| try keys.parseExpiryOrDuration(es, now) else 0;
            try control.grantAccess(a, io, registry, parsed.repo, target_user, parsed.arg2.?, parsed.label orelse "", now, exp_val);
            const u_hex = try p.hex(a, &target_user);
            const scope_str = parsed.repo orelse "*";
            if (json) {
                try emit(a, out, .{ .ok = true, .user = u_hex, .role = parsed.arg2.?, .scope = scope_str, .label = parsed.label orelse "", .expires = exp_val }, true);
            } else {
                try out.print("Granted {s} access ({s}) on {s}.\n", .{ parsed.arg2.?, u_hex[0..12], if (std.mem.eql(u8, scope_str, "*")) "server (*)" else scope_str });
            }
        },
        .invite => {
            const ep_key = try keys.readKey(a, io, try std.fs.path.join(a, &.{ selected, "endpoint.key" }));
            const exp_val: i64 = if (parsed.expires_str) |es| try keys.parseExpiryOrDuration(es, now) else 0;
            const inv = try control.createAccessInvite(a, io, registry, ep_key.public_key.toBytes(), "", parsed.repo, parsed.arg1.?, parsed.label orelse "", now, exp_val);
            const sname = try control.serverPetnameAlloc(a, ep_key.public_key.toBytes());
            try printAccessInvite(a, out, inv, sname, json, use_color);
        },
        .revoke => {
            const revoked = try control.revokeAccess(a, io, registry, parsed.repo, parsed.arg1.?);
            const rev_hex = try p.hex(a, &revoked);
            const scope_str = parsed.repo orelse "*";
            if (json) {
                try emit(a, out, .{ .ok = true, .revoked = rev_hex, .scope = scope_str }, true);
            } else {
                try out.print("Revoked access for {s} on {s}.\n", .{ rev_hex[0..12], if (std.mem.eql(u8, scope_str, "*")) "server (*)" else scope_str });
            }
        },
    }
}

const MirrorViewRow = struct {
    url: []const u8,
    endpoint: []const u8 = "",
    weight: u32 = 1,
    added_at: i64 = 0,
};

const ParsedMirrorCmd = struct {
    sub: enum { list, add, remove },
    repo: []const u8,
    target: []const u8 = "",
    weight: u32 = 1,
};

fn parseMirrorCmd(raw: []const []const u8) !ParsedMirrorCmd {
    var pos: [4][]const u8 = undefined;
    var plen: usize = 0;
    var weight: u32 = 1;
    var i: usize = 0;
    while (i < raw.len) : (i += 1) {
        const arg = raw[i];
        if (std.mem.eql(u8, arg, "--local")) {
            continue;
        } else if ((std.mem.eql(u8, arg, "--weight") or std.mem.eql(u8, arg, "-w")) and i + 1 < raw.len) {
            i += 1;
            weight = std.fmt.parseInt(u32, raw[i], 10) catch return error.InvalidMirrorWeight;
            if (weight < 1 or weight > 100) return error.InvalidMirrorWeight;
        } else if (std.mem.startsWith(u8, arg, "--weight=")) {
            weight = std.fmt.parseInt(u32, arg["--weight=".len..], 10) catch return error.InvalidMirrorWeight;
            if (weight < 1 or weight > 100) return error.InvalidMirrorWeight;
        } else if (std.mem.startsWith(u8, arg, "-")) {
            return error.UnknownFlag;
        } else {
            if (plen >= pos.len) return error.InvalidPeerArguments;
            pos[plen] = arg;
            plen += 1;
        }
    }
    if (plen == 0) return error.InvalidPeerArguments;
    if (std.mem.eql(u8, pos[0], "list")) {
        if (plen != 2) return error.InvalidPeerArguments;
        return .{ .sub = .list, .repo = pos[1], .weight = weight };
    }
    if (std.mem.eql(u8, pos[0], "add")) {
        if (plen != 3) return error.InvalidPeerArguments;
        return .{ .sub = .add, .repo = pos[1], .target = pos[2], .weight = weight };
    }
    if (std.mem.eql(u8, pos[0], "remove") or std.mem.eql(u8, pos[0], "rm")) {
        if (plen != 3) return error.InvalidPeerArguments;
        return .{ .sub = .remove, .repo = pos[1], .target = pos[2], .weight = weight };
    }
    if (plen == 1) {
        return .{ .sub = .list, .repo = pos[0], .weight = weight };
    }
    return error.InvalidPeerArguments;
}

fn printMirrorList(a: A, out: *std.Io.Writer, repo: []const u8, items: []const MirrorViewRow, json: bool, use_color: bool) !void {
    if (json) {
        try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, items, .{})});
        return;
    }
    const c_bold = if (use_color) "\x1b[1m" else "";
    const c_cyan = if (use_color) "\x1b[36m" else "";
    const c_dim = if (use_color) "\x1b[2m" else "";
    const c_rst = if (use_color) "\x1b[0m" else "";
    if (items.len == 0) {
        try out.print("{s}No mirrors configured for '{s}'.{s}\n", .{ c_dim, repo, c_rst });
        return;
    }
    try out.print("{s}WEIGHT  ENDPOINT        MIRROR URL{s}\n", .{ c_bold, c_rst });
    for (items) |it| {
        const ep_short = it.endpoint[0..@min(12, it.endpoint.len)];
        try out.print("{s}{d: <6}{s}  {s}{s: <14}{s}  {s}\n", .{ c_cyan, it.weight, c_rst, c_dim, ep_short, c_rst, it.url });
    }
}
