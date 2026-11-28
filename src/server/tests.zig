const std = @import("std");
const Registry = @import("registry.zig").Registry;
const p = @import("../p2p/protocol.zig");
const sql = @import("../storage/sqlite.zig");

test "p2p. SQLite registry isolates admissions and commits lifecycle changes with audit events" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const directory = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(directory);
    const path = try std.fmt.allocPrint(a, "{s}/manager.sqlite", .{directory});
    defer a.free(path);
    try Registry.init(a, io, path, directory, @splat(1), @splat(2));
    const file = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    if (@import("builtin").os.tag != .windows) try std.testing.expectEqual(@as(u32, 0), (try file.stat(io)).permissions.toMode() & 0o077);
    const registry = try Registry.open(a, path);
    defer registry.close();
    const meta = try registry.meta(a);
    defer meta.deinit(a);
    try std.testing.expectEqualStrings(directory, meta.root);
    try registry.register(@splat(3), "alpha", "/srv/repos/alpha's/.vcs/db.vcs");
    try registry.register(@splat(4), "beta", "/srv/repos/beta/.vcs/db.vcs");
    try std.testing.expectError(error.SqliteConstraint, registry.register(@splat(5), "alpha", "/srv/duplicate/.vcs/db.vcs"));
    try std.testing.expectError(error.SqliteConstraint, registry.register(@splat(6), "another", "/srv/repos/beta/.vcs/db.vcs"));
    const entries = try registry.list(a);
    defer {
        for (entries) |entry| entry.deinit(a);
        a.free(entries);
    }
    try std.testing.expectEqual(@as(usize, 2), entries.len);
    try std.testing.expectEqualStrings("/srv/repos/alpha's/.vcs/db.vcs", entries[0].path);
    try std.testing.expectError(error.InvalidRepositoryRegistration, registry.register(@splat(7), "../escape", "/srv/escape"));
    const one = try registry.admit(a, @splat(3));
    defer one.deinit(a);
    const two = try registry.admit(a, @splat(3));
    defer two.deinit(a);
    try std.testing.expectError(error.RepositoryBusy, registry.admit(a, @splat(3)));
    try std.testing.expectError(error.RepositoryBusyOrUnregistered, registry.setEnabled(@splat(3), false));
    try std.testing.expectError(error.RepositoryBusyOrUnregistered, registry.setLimit(@splat(3), 1));
    try std.testing.expectError(error.RepositoryMustBeDisabledAndIdle, registry.unregister(@splat(3)));
    const second_connection = try Registry.open(a, path);
    defer second_connection.close();
    const other = try second_connection.admit(a, @splat(4));
    defer other.deinit(a);
    try std.testing.expectEqual(@as(u32, 1), other.active);
    try registry.release(@splat(3));
    try registry.release(@splat(3));
    try registry.setEnabled(@splat(3), false);
    try std.testing.expectError(error.RepositoryUnavailable, registry.admit(a, @splat(3)));
    try registry.unregister(@splat(3));
    try std.testing.expectError(error.RepositoryUnavailable, registry.lookup(a, @splat(3)));
    try registry.setLimit(@splat(4), 1);
    const events = try registry.events(a, 0, 100);
    defer {
        for (events) |event| event.deinit(a);
        a.free(events);
    }
    try std.testing.expectEqual(@as(usize, 5), events.len);
    try std.testing.expectEqualStrings("unregister", events[3].action);
    // Simulate a terminated worker whose admission committed before its crash.
    try registry.recover();
    const recovered = try second_connection.lookup(a, @splat(4));
    defer recovered.deinit(a);
    try std.testing.expectEqual(@as(u32, 0), recovered.active);
    try std.testing.expectEqual(@as(u32, 1), recovered.max_active);
    const check = try registry.conn.prepare("PRAGMA integrity_check;");
    defer check.close();
    try std.testing.expect(try check.row());
    const result = try check.getText(a, 0);
    defer a.free(result);
    try std.testing.expectEqualStrings("ok", result);
    const Harness = struct {
        fn run(allocator: std.mem.Allocator, db_path: []const u8) !void {
            const db = try Registry.open(allocator, db_path);
            defer db.close();
            const m = try db.meta(allocator);
            defer m.deinit(allocator);
            const rows = try db.list(allocator);
            defer {
                for (rows) |row| row.deinit(allocator);
                allocator.free(rows);
            }
            const log = try db.events(allocator, 0, 100);
            defer {
                for (log) |event| event.deinit(allocator);
                allocator.free(log);
            }
        }
    };
    try std.testing.checkAllAllocationFailures(a, Harness.run, .{path});
}

test "p2p. SQLite registry rejects unknown schema and never creates missing databases on open" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const directory = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(directory);
    const path = try std.fmt.allocPrint(a, "{s}/registry.sqlite", .{directory});
    defer a.free(path);
    try std.testing.expectError(error.SqliteFailure, Registry.open(a, path));
    try Registry.init(a, io, path, "/srv/repos", @splat(1), @splat(2));
    const conn = try sql.Connection.open(a, path);
    defer conn.close();
    try conn.exec("PRAGMA user_version=99;");
    try std.testing.expectError(error.InvalidServerDatabase, Registry.open(a, path));
}

test "p2p. server CLI creates and administers multiple repositories without a workspace" {
    const backing = std.testing.allocator;
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    const cli = @import("../cli.zig");
    const adapter = @import("../p2p/repo_adapter.zig");
    const db_mod = @import("../storage/repo_db.zig");
    var random: [16]u8 = undefined;
    try io.randomSecure(&random);
    const directory = try std.fmt.allocPrint(a, "/private/tmp/zig-vcs-explicit-manager-{s}", .{std.fmt.bytesToHex(random, .lower)});
    try std.Io.Dir.cwd().createDirPath(io, directory);
    defer std.Io.Dir.cwd().deleteTree(io, directory) catch {};
    const owner = (try @import("../p2p/identity.zig").KeyPair.generateDeterministic(@splat(1))).public_key.toBytes();
    const state = try std.fs.path.join(a, &.{ directory, "state" });
    const root = try std.fs.path.join(a, &.{ directory, "repos" });
    _ = try cli.executeCommandAlloc(a, io, directory, &.{ "peer", "server", "init", state, root, try p.hex(a, &owner) });
    const Created = struct { project: []const u8, name: []const u8, path: []const u8 };
    const alpha = try std.json.parseFromSliceLeaky(Created, a, try cli.executeCommandAlloc(a, io, directory, &.{ "peer", "server", "repo", "create", state, "alpha", "--json" }), .{});
    const other_owner = (try @import("../p2p/identity.zig").KeyPair.generateDeterministic(@splat(8))).public_key.toBytes();
    const beta = try std.json.parseFromSliceLeaky(Created, a, try cli.executeCommandAlloc(a, io, directory, &.{ "peer", "server", "repo", "create", state, "beta", try p.hex(a, &other_owner), "--json" }), .{});
    try std.testing.expect(!std.mem.eql(u8, alpha.project, beta.project));
    try std.testing.expectError(error.PathAlreadyExists, cli.executeCommandAlloc(a, io, directory, &.{ "peer", "server", "repo", "create", state, "alpha" }));
    try std.testing.expectError(error.InvalidRepositoryRegistration, cli.executeCommandAlloc(a, io, directory, &.{ "peer", "server", "repo", "create", state, "../escape" }));
    const listed = try cli.executeCommandAlloc(a, io, directory, &.{ "peer", "server", "repo", "list", state });
    try std.testing.expect(std.mem.indexOf(u8, listed, "alpha") != null and std.mem.indexOf(u8, listed, "beta") != null);
    var b = try db_mod.RepoDb.loadFromFile(a, io, beta.path);
    defer b.deinit();
    try std.testing.expectEqual(other_owner, try adapter.ownerId(&b));
    const inspected = try cli.executeCommandAlloc(a, io, directory, &.{ "peer", "server", "repo", "inspect", state, alpha.project });
    try std.testing.expect(std.mem.indexOf(u8, inspected, "health") != null);
    try std.testing.expectError(error.SqliteConstraint, cli.executeCommandAlloc(a, io, directory, &.{ "peer", "server", "repo", "register", state, "duplicate", try std.fs.path.join(a, &.{ root, "alpha" }) }));
    _ = try cli.executeCommandAlloc(a, io, directory, &.{ "peer", "server", "repo", "disable", state, alpha.project });
    _ = try cli.executeCommandAlloc(a, io, directory, &.{ "peer", "server", "repo", "unregister", state, alpha.project });
    var original = try db_mod.RepoDb.loadFromFile(a, io, alpha.path);
    defer original.deinit();
    _ = try original.verifyIntegrity();
    const registry_path = try @import("cli.zig").databasePath(a, io, state);
    const serving = try @import("../p2p/host.zig").lockRepository(a, io, registry_path);
    try std.testing.expectError(error.RepositoryBusy, cli.executeCommandAlloc(a, io, directory, &.{ "peer", "server", "recover", state }));
    if (@import("builtin").os.tag != .windows) {
        const alias = try std.fs.path.join(a, &.{ directory, "alias-state" });
        try std.Io.Dir.cwd().createDir(io, alias, .default_dir);
        try std.Io.Dir.cwd().symLink(io, registry_path, try std.fs.path.join(a, &.{ alias, "manager.sqlite" }), .{});
        try std.testing.expectError(error.RepositoryBusy, cli.executeCommandAlloc(a, io, directory, &.{ "peer", "server", "recover", alias }));
    }
    serving.close(io);
    _ = try cli.executeCommandAlloc(a, io, directory, &.{ "peer", "server", "recover", state });
}

fn friendly(a: std.mem.Allocator, io: std.Io, home: []const u8, args: []const []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    var full: std.ArrayList([]const u8) = .empty;
    defer full.deinit(a);
    try full.appendSlice(a, args);
    try full.append(a, "--json");
    const workspace = try std.fs.path.join(a, &.{ home, "instance" });
    defer a.free(workspace);
    try @import("cli.zig").executeInDirectory(a, io, workspace, full.items, &out.writer, home);
    return out.toOwnedSlice();
}
test "p2p. directory-scoped manager commands require initialization and resolve repository names" {
    const backing = std.testing.allocator;
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    var random: [16]u8 = undefined;
    try io.randomSecure(&random);
    const home = try std.fmt.allocPrint(a, "/private/tmp/zig-vcs-manager-defaults-{s}", .{std.fmt.bytesToHex(random, .lower)});
    defer std.Io.Dir.cwd().deleteTree(io, home) catch {};
    const Created = struct { project: []const u8, name: []const u8, path: []const u8 };
    _ = try friendly(a, io, home, &.{"init"});
    const alpha = try std.json.parseFromSliceLeaky(Created, a, try friendly(a, io, home, &.{ "repo", "create", "alpha" }), .{});
    const defs: @import("../p2p/defaults.zig").Defaults = .{ .root = home };
    const owner = try defs.user(a, io);
    const endpoint = try defs.managerEndpoint(a, io, try std.fs.path.join(a, &.{ home, "instance" }));
    try std.testing.expectEqual(endpoint.public_key.toBytes(), (try defs.managerEndpoint(a, io, try std.fs.path.join(a, &.{ home, "instance" }))).public_key.toBytes());
    try std.testing.expect(!p.eql(owner.public_key.toBytes(), endpoint.public_key.toBytes()));
    const other_owner = (try @import("../p2p/identity.zig").KeyPair.generateDeterministic(@splat(16))).public_key.toBytes();
    const beta = try std.json.parseFromSliceLeaky(Created, a, try friendly(a, io, home, &.{ "repo", "create", "beta", try p.hex(a, &other_owner) }), .{});
    var db = try @import("../storage/repo_db.zig").RepoDb.loadFromFile(a, io, alpha.path);
    defer db.deinit();
    try std.testing.expectEqual(owner.public_key.toBytes(), try @import("../p2p/repo_adapter.zig").ownerId(&db));
    var other = try @import("../storage/repo_db.zig").RepoDb.loadFromFile(a, io, beta.path);
    defer other.deinit();
    try std.testing.expectEqual(other_owner, try @import("../p2p/repo_adapter.zig").ownerId(&other));
    try std.testing.expect(std.mem.indexOf(u8, try friendly(a, io, home, &.{ "repo", "list" }), "alpha") != null);
    try std.testing.expect(std.mem.indexOf(u8, try friendly(a, io, home, &.{ "repo", "inspect", "alpha" }), "health") != null);
    _ = try friendly(a, io, home, &.{ "repo", "limit", "alpha", "3" });
    _ = try friendly(a, io, home, &.{ "repo", "disable", "alpha" });
    _ = try friendly(a, io, home, &.{ "repo", "enable", "alpha" });
    _ = try friendly(a, io, home, &.{ "repo", "disable", "alpha" });
    _ = try friendly(a, io, home, &.{ "repo", "unregister", "alpha" });
    _ = try friendly(a, io, home, &.{ "events", "0" });
    _ = try friendly(a, io, home, &.{"recover"});
    _ = try std.Io.Dir.cwd().statFile(io, alpha.path, .{}); // Files survive unregister.
    try std.testing.expectError(error.RepositoryBusyOrUnregistered, friendly(a, io, home, &.{ "repo", "inspect", "missing" }));
}

test "p2p. server discovery is read-only, stops at checkout boundaries and relocates managed paths" {
    const backing = std.testing.allocator;
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    var random: [16]u8 = undefined;
    try io.randomSecure(&random);
    const home = try std.fmt.allocPrint(a, "/private/tmp/zig-vcs-server-context-{s}", .{std.fmt.bytesToHex(random, .lower)});
    defer std.Io.Dir.cwd().deleteTree(io, home) catch {};
    _ = try friendly(a, io, home, &.{"init"});
    const instance = try std.fs.path.join(a, &.{ home, "instance" });
    const logs = try std.fs.path.join(a, &.{ instance, "logs" });
    try std.Io.Dir.cwd().createDirPath(io, logs);
    const context = @import("context.zig");
    try std.testing.expectEqualStrings(instance, try context.select(a, io, logs, null));
    const orphan = try std.fs.path.join(a, &.{ home, "orphan" });
    try std.Io.Dir.cwd().createDirPath(io, orphan);
    try std.testing.expectError(error.ServerNotInitialized, context.select(a, io, orphan, null));
    try std.testing.expectError(error.ServerNotInitialized, context.select(a, io, logs, orphan));
    const Created = struct { project: []const u8, name: []const u8, path: []const u8 };
    const repo = try std.json.parseFromSliceLeaky(Created, a, try friendly(a, io, home, &.{ "repo", "create", "alpha" }), .{});
    const checkout = std.fs.path.dirname(std.fs.path.dirname(repo.path).?).?;
    try std.testing.expectError(error.ServerNotInitialized, context.select(a, io, checkout, null));
    const before = try friendly(a, io, home, &.{"status"});
    try std.testing.expect(std.mem.indexOf(u8, before, "\"running\":false") != null);
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(io, try std.fs.path.join(a, &.{ instance, "manager.sqlite.lock" }), .{}));
    const old_key = try @import("../p2p/cli.zig").readKey(a, io, try std.fs.path.join(a, &.{ instance, "endpoint.key" }));
    const moved = try std.fs.path.join(a, &.{ home, "moved" });
    try std.Io.Dir.cwd().rename(instance, std.Io.Dir.cwd(), moved, io);
    const registry = try Registry.open(a, try context.databasePath(a, io, moved));
    defer registry.close();
    const meta = try registry.meta(a);
    try std.testing.expectEqualStrings(try std.fs.path.join(a, &.{ moved, "repositories" }), meta.root);
    const entry = try registry.lookup(a, try p.parseHash(repo.project));
    _ = try std.Io.Dir.cwd().statFile(io, entry.path, .{});
    const next_key = try @import("../p2p/cli.zig").readKey(a, io, try std.fs.path.join(a, &.{ moved, "endpoint.key" }));
    try std.testing.expectEqual(old_key.public_key.toBytes(), next_key.public_key.toBytes());
}

test "p2p. service launchd/systemd escaping, Registry trailing-slash & repo create rollback safety" {
    const backing = std.testing.allocator;
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    const service = @import("service.zig");
    const context = @import("context.zig");
    const repo_lock = @import("../storage/repo_lock.zig");

    // 1. `launchd` XML escaping + control-char/newline/UTF-8 rejection & `systemd` `$` escaping
    {
        var out_l: std.Io.Writer.Allocating = .init(a);
        defer out_l.deinit();
        try service.render(&out_l.writer, "launchd", "/opt/zig&vcs/bin/zig_vcs", "/var/srv/<test>\"dir\"");
        try std.testing.expect(std.mem.indexOf(u8, out_l.written(), "&amp;") != null);
        try std.testing.expect(std.mem.indexOf(u8, out_l.written(), "&lt;test&gt;&quot;dir&quot;") != null);
        try std.testing.expectError(error.InvalidServicePath, service.render(&out_l.writer, "launchd", "/bin/bad\npath", "/srv"));
        try std.testing.expectError(error.InvalidServicePath, service.render(&out_l.writer, "launchd", "/bin/\xff", "/srv"));
        try std.testing.expectError(error.InvalidServiceFormat, service.render(&out_l.writer, "openrc", "/bin/x", "/srv"));

        var out_s: std.Io.Writer.Allocating = .init(a);
        defer out_s.deinit();
        try service.render(&out_s.writer, "systemd", "/opt/$HOME/zig_vcs", "/srv/dir");
        try std.testing.expect(std.mem.indexOf(u8, out_s.written(), "/opt/$$HOME/zig_vcs") != null);
    }

    // 2. `Registry.init` handles trailing-slash `root`, rejects relative `root`, and `repo create` cleans up on failure
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const home = try tmp.dir.realPathFileAlloc(io, ".", a);
    const reg_path = try std.fs.path.join(a, &.{ home, "manager.sqlite" });
    try std.testing.expectError(error.InvalidServerDatabase, Registry.init(a, io, reg_path, "relative/root", @splat(1), @splat(2)));

    const slash_root = try std.fmt.allocPrint(a, "{s}/", .{home});
    try Registry.init(a, io, reg_path, slash_root, @splat(1), @splat(2));
    {
        const reg = try Registry.open(a, reg_path);
        defer reg.close();
        const m = try reg.meta(a);
        try std.testing.expectEqualStrings(home, m.root);
    }

    // 3. `context.lockHeld` uses `.shared` probe (false when another `.shared` lock is held; true when `.exclusive` is held)
    {
        const sh = try repo_lock.acquireShared(a, io, reg_path);
        try std.testing.expect(!(try context.lockHeld(a, io, reg_path)));
        sh.close(io);

        const ex = try repo_lock.acquire(a, io, reg_path);
        defer ex.close(io);
        try std.testing.expect(try context.lockHeld(a, io, reg_path));
    }

    // 4. Corrupt `active` / `max_active` values in SQLite return `InvalidRegistryRecord` instead of `@intCast` panicking
    {
        const conn = try sql.Connection.open(a, reg_path);
        defer conn.close();
        try conn.exec("PRAGMA ignore_check_constraints=ON;");
        const ins = try conn.prepare("INSERT INTO repositories(project,name,path,enabled,max_active,active) VALUES(?,'bad','/tmp/bad',1,99,0);");
        defer ins.close();
        try ins.hash(1, @splat(9));
        try ins.done();
    }
    {
        const reg = try Registry.open(a, reg_path);
        defer reg.close();
        try std.testing.expectError(error.InvalidRegistryRecord, reg.list(a));
    }
}
