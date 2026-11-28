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
pub const databasePath = @import("context.zig").databasePath;
const context = @import("context.zig");
fn directory(a: A, io: std.Io, path: []const u8) ![]u8 {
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
        if (input.len > 4) return error.InvalidPeerArguments;
        const selected = if (input.len > 1) input[1] else workspace;
        try args.append(a, selected);
        try args.append(a, if (input.len > 2) input[2] else try std.fs.path.join(a, &.{ selected, "repositories" }));
        const owner = if (input.len > 3) input[3] else blk: {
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
    _ = try @import("../p2p/identity.zig").Ed25519.PublicKey.fromBytes(owner);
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
pub fn executeInDirectory(backing: A, io: std.Io, workspace: []const u8, raw: []const []const u8, out: *std.Io.Writer, home: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    if (try help.handle(out, raw, &.{"server"})) return;
    var filtered: std.ArrayList([]const u8) = .empty;
    var json = false;
    for (raw) |arg| {
        if (std.mem.eql(u8, arg, "--json")) json = true else try filtered.append(a, arg);
    }
    const input = filtered.items;
    const defaults: defaults_mod.Defaults = .{ .root = home };
    const args = try normalize(a, io, workspace, input, defaults);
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
        try emit(a, out, .{ .directory = args[1], .repository_root = meta.root, .server = try p.hex(a, &meta.id), .owner = try p.hex(a, &meta.default_owner), .endpoint = if (endpoint) |key| try p.hex(a, &key.public_key.toBytes()) else null, .running = try context.lockHeld(a, io, path), .repositories = entries.len, .configuration_source = if (input.len > 1) "explicit directory" else "current directory", .networking = @import("p2p_options").iroh }, json);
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
            try out.writeAll("NAME                    STATE      REQUESTS  PATH\n");
            for (entries) |entry| {
                try out.writeAll(entry.name);
                try out.splatByteAll(' ', 24 - @min(23, entry.name.len));
                try out.print("{s}  {d}/{d}       {s}\n", .{ if (entry.enabled) "enabled " else "disabled", entry.active, entry.max_active, entry.path });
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
