//! Network workers never hold repository locks while receiving/sending bytes.
const std = @import("std");
const options = @import("p2p_options");
const p = @import("protocol.zig");
const session = @import("session.zig");
const adapter_mod = @import("repo_adapter.zig");
const db_mod = @import("../storage/repo_db.zig");
const transport = if (options.iroh) @import("transport/iroh.zig") else struct {};
const lifecycle = @import("lifecycle.zig");
const Registry = @import("../server/registry.zig").Registry;

pub const lockRepository = @import("../storage/repo_lock.zig").acquire;

pub fn serve(a: std.mem.Allocator, io: std.Io, db_path: []const u8, seed: [32]u8, local_only: bool, once: bool, stdout: *std.Io.Writer) !void {
    return serveOutput(a, io, db_path, seed, local_only, once, stdout, false);
}
pub fn serveOutput(a: std.mem.Allocator, io: std.Io, db_path: []const u8, seed: [32]u8, local_only: bool, once: bool, stdout: *std.Io.Writer, json: bool) !void {
    const lock_path = try std.fmt.allocPrint(a, "{s}.host", .{db_path});
    defer a.free(lock_path);
    const lock = try lockRepository(a, io, lock_path);
    defer lock.close(io);
    return serveConfigured(a, io, .{ .db_path = db_path, .json = json }, seed, local_only, once, stdout);
}
pub fn serveManager(a: std.mem.Allocator, io: std.Io, registry_path: []const u8, seed: [32]u8, local_only: bool, once: bool, stdout: *std.Io.Writer) !void {
    return serveManagerOutput(a, io, registry_path, seed, local_only, once, stdout, false);
}
pub fn serveManagerOutput(a: std.mem.Allocator, io: std.Io, registry_path: []const u8, seed: [32]u8, local_only: bool, once: bool, stdout: *std.Io.Writer, json: bool) !void {
    if (comptime !options.iroh) return error.IrohDisabled;
    const lock = try lockRepository(a, io, registry_path);
    defer lock.close(io);
    const registry = try Registry.open(a, registry_path);
    defer registry.close();
    try registry.recover();
    return serveConfigured(a, io, .{ .registry_path = registry_path, .json = json }, seed, local_only, once, stdout);
}
const Config = struct { db_path: ?[]const u8 = null, registry_path: ?[]const u8 = null, json: bool = false };
fn serveConfigured(a: std.mem.Allocator, io: std.Io, config: Config, seed: [32]u8, local_only: bool, once: bool, stdout: *std.Io.Writer) !void {
    if (comptime !options.iroh) return error.IrohDisabled else {
        var guard: ?lifecycle.Guard = if (!once) try lifecycle.Guard.install() else null;
        defer if (guard) |*value| value.deinit();
        var endpoint = try transport.Endpoint.bind(io, seed, local_only);
        defer endpoint.deinit();
        const address = try endpoint.addressText(a);
        defer a.free(address);
        var addr = try endpoint.address();
        defer addr.deinit();
        const project = if (config.db_path) |db_path| blk: {
            const lock = try lockRepository(a, io, db_path);
            defer lock.close(io);
            var db = try db_mod.RepoDb.loadFromFile(a, io, db_path);
            defer db.deinit();
            if (db.getConfig("p2p.restored_pending") != null) return error.RestoredSecurityPolicyRequiresRecovery;
            break :blk try adapter_mod.projectId(&db);
        } else @as(p.Hash, @splat(0));
        if (guard != null and lifecycle.stopping.load(.acquire)) return;
        if (config.json) {
            const ready_json = try std.json.Stringify.valueAlloc(a, .{ .event = "ready", .endpoint = std.fmt.bytesToHex(addr.id(), .lower), .address = address, .repository = config.db_path, .registry = config.registry_path }, .{});
            defer a.free(ready_json);
            try stdout.print("{s}\n", .{ready_json});
        } else try stdout.print("Peer address: {s}\nEndpoint: {s}\n", .{ address, std.fmt.bytesToHex(addr.id(), .lower) });
        if (config.registry_path) |path| {
            const registry = try Registry.open(a, path);
            defer registry.close();
            const entries = try registry.list(a);
            defer {
                for (entries) |entry| entry.deinit(a);
                a.free(entries);
            }
            for (entries) |entry| if (entry.enabled) {
                const link = try (@import("../collab/link.zig").Link{ .project = entry.project, .endpoint = addr.id(), .address = if (local_only) address else "" }).format(a);
                defer a.free(link);
                if (config.json) {
                    const repo_json = try std.json.Stringify.valueAlloc(a, .{ .event = "repository", .name = entry.name, .link = link }, .{});
                    defer a.free(repo_json);
                    try stdout.print("{s}\n", .{repo_json});
                } else try stdout.print("{s}: {s}\n", .{ entry.name, link });
            };
        } else {
            const project_link = try (@import("../collab/link.zig").Link{ .project = project, .endpoint = addr.id(), .address = if (local_only) address else "" }).format(a);
            defer a.free(project_link);
            if (config.json) {
                const proj_json = try std.json.Stringify.valueAlloc(a, .{ .event = "project", .project = std.fmt.bytesToHex(project, .lower), .link = project_link }, .{});
                defer a.free(proj_json);
                try stdout.print("{s}\n", .{proj_json});
            } else try stdout.print("Project: {s}\nProject link: {s}\n", .{ std.fmt.bytesToHex(project, .lower), project_link });
        }
        try stdout.flush();
        var context: Context = .{ .endpoint = &endpoint, .endpoint_id = addr.id(), .project = project, .db_path = config.db_path orelse "", .registry_path = config.registry_path, .io = io, .started = db_mod.currentUnixTimestampSec() };
        if (once) {
            var connection = try endpoint.accept();
            defer connection.deinit();
            try context.handle(&connection);
        } else {
            // A bounded pool keeps C blocking calls off the repository writer. Requests
            // and frames are bounded; each connection carries just one request.
            var workers: [4]std.Thread = undefined;
            var count: usize = 0;
            for (&workers) |*worker| {
                worker.* = std.Thread.spawn(.{}, Context.run, .{&context}) catch break;
                count += 1;
            }
            if (count == 0) return error.ThreadStartFailed;
            for (workers[0..count]) |worker| worker.join();
            if (config.json) try stdout.writeAll("{\"event\":\"stopped\"}\n") else try stdout.writeAll("Stopped serving; active requests drained.\n");
            try stdout.flush();
        }
    }
}

const Context = if (options.iroh) struct {
    endpoint: *transport.Endpoint,
    endpoint_id: p.Hash,
    project: p.Hash,
    db_path: []const u8,
    registry_path: ?[]const u8 = null,
    io: std.Io,
    active: std.atomic.Value(u64) = .init(0),
    requests: std.atomic.Value(u64) = .init(0),
    failures: std.atomic.Value(u64) = .init(0),
    started: i64 = 0,
    fn run(self: *@This()) void {
        while (!lifecycle.stopping.load(.acquire)) {
            var connection = self.endpoint.acceptTimeout(250) catch continue;
            defer connection.deinit();
            self.handle(&connection) catch |err| std.log.warn("peer request: {s}", .{@errorName(err)});
        }
    }
    fn handle(self: *@This(), connection: *transport.Connection) !void {
        _ = self.active.fetchAdd(1, .monotonic);
        defer _ = self.active.fetchSub(1, .monotonic);
        _ = self.requests.fetchAdd(1, .monotonic);
        errdefer _ = self.failures.fetchAdd(1, .monotonic);
        var arena: std.heap.ArenaAllocator = .init(std.heap.smp_allocator);
        defer arena.deinit();
        const a = arena.allocator();
        var channel = try connection.accept();
        defer channel.deinit();
        const stream = channel.stream();
        const opener = try p.Opener.decode(try stream.receive(a));
        // Echo the requested ID without consulting the registry. Proof of device
        // possession is required before any project lookup or repository access.
        const challenge: session.Challenge = .{ .project = opener.project, .endpoint = self.endpoint_id, .nonce = try connection.channelBinding() };
        try stream.send(&challenge.encode());
        const envelope = try stream.receive(a);
        const now = db_mod.currentUnixTimestampSec();
        const verified = try session.verify(challenge, envelope, now);
        var route: ?@import("../server/registry.zig").Entry = null;
        defer if (route) |entry| {
            if (self.registry_path) |rpath| {
                var released = false;
                var attempt: usize = 0;
                while (attempt < 5 and !released) : (attempt += 1) {
                    if (Registry.open(a, rpath)) |reg| {
                        defer reg.close();
                        if (reg.release(entry.project)) |_| {
                            released = true;
                        } else |err| {
                            if (err != error.RepositoryBusy) break;
                        }
                    } else |_| {}
                    if (!released) self.io.sleep(.fromMilliseconds(10), .awake) catch {};
                }
                if (!released) std.log.warn("server admission release failed after retries", .{});
            }
            entry.deinit(a);
        };
        const response = blk: {
            const db_path = if (self.registry_path) |path| routed: {
                const reg = try Registry.open(a, path);
                defer reg.close();
                route = reg.admit(a, verified.request.project) catch |err| switch (err) {
                    error.RepositoryUnavailable => break :blk try a.dupe(u8, &.{@backingInt(p.Status.denied)}),
                    error.RepositoryBusy => break :blk try a.dupe(u8, &.{@backingInt(p.Status.repository_busy)}),
                    else => return err,
                };
                break :routed route.?.path;
            } else if (p.eql(verified.request.project, self.project)) self.db_path else break :blk try a.dupe(u8, &.{@backingInt(p.Status.denied)});
            const lock = blk_lock: {
                const repo_lock = @import("../storage/repo_lock.zig");
                var attempt: usize = 0;
                while (true) : (attempt += 1) {
                    const res = if (verified.request.operation == .fetch)
                        repo_lock.acquireShared(a, self.io, db_path)
                    else
                        repo_lock.acquire(a, self.io, db_path);
                    if (res) |lk| break :blk_lock lk else |err| {
                        if (err != error.RepositoryBusy or attempt >= 50) {
                            if (err == error.RepositoryBusy) break :blk try a.dupe(u8, &.{@backingInt(p.Status.repository_busy)});
                            return err;
                        }
                        self.io.sleep(.fromMilliseconds(10), .awake) catch {};
                    }
                }
            };
            defer lock.close(self.io);
            var db = try db_mod.RepoDb.loadFromFile(a, self.io, db_path);
            defer db.deinit();
            if (!p.eql(try adapter_mod.projectId(&db), verified.request.project) or db.getConfig("p2p.restored_pending") != null) break :blk try a.dupe(u8, &.{@backingInt(p.Status.denied)});
            const runtime = if (route) |entry| try @import("../collab/store.zig").json(a, .{ .active = entry.active, .limit = entry.max_active }) else try @import("../collab/store.zig").json(a, .{ .active = self.active.load(.monotonic), .requests = self.requests.load(.monotonic), .failures = self.failures.load(.monotonic), .workers = 4, .started = self.started });
            var adapter: adapter_mod.Adapter = .{ .db = &db, .io = self.io, .path = db_path, .runtime = runtime };
            break :blk session.dispatch(a, adapter.repository(), verified, now) catch |err| {
                std.log.warn("peer transaction: {s}", .{@errorName(err)});
                break :blk try a.dupe(u8, &.{@backingInt(p.Status.invalid_request)});
            };
        };
        try stream.send(response);
        // Wait for an application acknowledgment before closing QUIC, so buffered
        // responses are not lost by an immediate connection close.
        const ack = try stream.receive(a);
        if (!std.mem.eql(u8, ack, "OK")) return error.InvalidMessage;
    }
} else struct {};

test "Iroh localhost: signed publication, retry, fetch and persistent host state" {
    if (comptime !options.iroh) return error.SkipZigTest else {
        const a = std.testing.allocator;
        const io = std.testing.io;
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const directory = try tmp.dir.realPathFileAlloc(io, ".", a);
        defer a.free(directory);
        const path = try std.fmt.allocPrint(a, "{s}/db.vcs", .{directory});
        defer a.free(path);
        const identity = @import("identity.zig");
        const client = @import("client.zig");
        const objects = @import("objects.zig");
        const user = try identity.KeyPair.generateDeterministic(@splat(1));
        const device = try identity.KeyPair.generateDeterministic(@splat(2));
        const credentials: identity.Credentials = .{ .key = device, .certificate = try identity.Certificate.issue(user, device.public_key.toBytes(), std.math.maxInt(i64)) };
        var db = try db_mod.RepoDb.initNew(a, ".");
        defer db.deinit();
        try adapter_mod.initialize(&db, @splat(3), user.public_key.toBytes());
        try adapter_mod.grant(&db, user, user.public_key.toBytes(), .maintainer, "main", std.math.maxInt(i64));
        try db.saveToFile(io, path);
        var remote = try db_mod.RepoDb.initNew(a, ".");
        defer remote.deinit();
        try remote.editFile(0, "hello.txt", "peer to peer");
        const head = try remote.commitWorktree(0, "peer", "network proposal");
        const payload = try objects.exportHead(a, &remote, head);
        defer a.free(payload);
        var endpoint = try transport.Endpoint.bind(io, @splat(8), true);
        defer endpoint.deinit();
        var address = try endpoint.address();
        defer address.deinit();
        const text = try endpoint.addressText(a);
        defer a.free(text);
        var context: Context = .{ .endpoint = &endpoint, .endpoint_id = address.id(), .project = @splat(3), .db_path = path, .io = io };
        const Worker = struct {
            fn run(ctx: *Context, result: *?anyerror, done: *std.atomic.Value(bool)) void {
                while (!done.load(.acquire)) {
                    var connection = ctx.endpoint.acceptTimeout(250) catch |err| {
                        if (err == error.TransportTimeout) continue;
                        result.* = err;
                        return;
                    };
                    defer connection.deinit();
                    ctx.handle(&connection) catch |err| {
                        std.log.warn("test host: {s}", .{@errorName(err)});
                        result.* = err;
                        return;
                    };
                }
            }
        };
        var server_error: ?anyerror = null;
        var done: std.atomic.Value(bool) = .init(false);
        const worker = try std.Thread.spawn(.{}, Worker.run, .{ &context, &server_error, &done });
        var joined = false;
        defer if (!joined) {
            done.store(true, .release);
            worker.join();
        };
        var arena: std.heap.ArenaAllocator = .init(a);
        defer arena.deinit();
        const request: p.Request = .{ .project = @splat(3), .id = @splat(4), .operation = .publish, .branch = "main", .expected = @splat(0), .proposed = remote.computeCommitStructuralHash(head), .payload = payload };
        _ = try client.exchange(arena.allocator(), io, @splat(9), text, true, credentials, request);
        _ = try client.exchange(arena.allocator(), io, @splat(10), text, true, credentials, request);
        var fetch_request = request;
        fetch_request.operation = .fetch;
        fetch_request.payload = &.{};
        const response = try client.exchange(arena.allocator(), io, @splat(11), text, true, credentials, fetch_request);
        var imported = try objects.decode(a, response[1..]);
        defer imported.db.deinit();
        try std.testing.expect(p.eql(imported.db.computeCommitStructuralHash(imported.head), request.proposed));
        var stored = try db_mod.RepoDb.loadFromFile(a, io, path);
        defer stored.deinit();
        try std.testing.expectEqual(@as(usize, 1), stored.oplog.items.len);
        try std.testing.expect(p.eql(stored.computeCommitStructuralHash(stored.branches.items[0].head_commit), request.proposed));
        // Exercise the actual CLI argument parser, credential loader and tracking ref.
        const cli = @import("../cli.zig");
        const client_ws = try std.fmt.allocPrint(a, "{s}/client", .{directory});
        defer a.free(client_ws);
        var nonce: [16]u8 = undefined;
        try io.randomSecure(&nonce);
        const device_path = try std.fmt.allocPrint(a, "/private/tmp/zig-vcs-network-{s}.device", .{std.fmt.bytesToHex(nonce, .lower)});
        defer a.free(device_path);
        defer std.Io.Dir.cwd().deleteFile(io, device_path) catch {};
        try std.Io.Dir.cwd().createDirPath(io, client_ws);
        const permissions: std.Io.File.Permissions = if (@import("builtin").os.tag == .windows) .default_file else .fromMode(0o600);
        const file = try std.Io.Dir.cwd().createFile(io, device_path, .{ .exclusive = true, .permissions = permissions });
        var device_bytes: [168]u8 = undefined;
        device_bytes[0..32].* = device.secret_key.seed();
        device_bytes[32..168].* = credentials.certificate.encode();
        try file.writeStreamingAll(io, &device_bytes);
        file.close(io);
        @memset(&device_bytes, 0);
        const initialized = try cli.executeCommandAlloc(a, io, client_ws, &.{"init"});
        defer a.free(initialized);
        const ca = arena.allocator();
        const project_hex = std.fmt.bytesToHex(request.project, .lower);
        const link = try (@import("../collab/link.zig").Link{ .project = request.project, .endpoint = address.id(), .address = text }).format(ca);
        const added = try cli.executeCommandAlloc(a, io, client_ws, &.{ "peer", "add", "origin", link, device_path });
        defer a.free(added);
        const fetched = try cli.executeCommandAlloc(a, io, client_ws, &.{ "peer", "fetch", "origin", "--local", "--json" });
        defer a.free(fetched);
        try std.testing.expect(std.mem.indexOf(u8, fetched, "\"ok\":true") != null);
        const tracking = try std.fmt.allocPrint(a, "peers/{s}/main", .{project_hex});
        defer a.free(tracking);
        const merged = try cli.executeCommandAlloc(a, io, client_ws, &.{ "merge", tracking });
        defer a.free(merged);
        const published = try cli.executeCommandAlloc(a, io, client_ws, &.{ "peer", "publish", "origin", "--local", "--json" });
        defer a.free(published);
        try std.testing.expect(std.mem.indexOf(u8, published, "\"ok\":true") != null);
        const caller: @import("../collab/cli.zig").Caller = .{ .a = ca, .io = io, .path = path, .address = link, .credentials = credentials, .local_network = true };
        const command: @import("../collab/types.zig").Command = .{ .action = .task_create, .id = "network-task", .title = "Review the network feature" };
        const first = try caller.call(command, @splat(12));
        try std.testing.expectEqualStrings(first, try caller.call(command, @splat(12)));
        const page = try caller.call(.{ .action = .events }, null);
        try std.testing.expect(std.mem.indexOf(u8, page, "network-task") != null);
        const sessions = try caller.call(.{ .action = .sessions }, null);
        try std.testing.expect(std.mem.indexOf(u8, sessions, "requests") != null);
        const sync_fetched = try cli.executeCommandAlloc(a, io, client_ws, &.{ "peer", "sync-fetch", link, "main", device_path, "--local" });
        defer a.free(sync_fetched);
        try std.testing.expect(std.mem.indexOf(u8, sync_fetched, "Fetched") != null);
        var published_db = try db_mod.RepoDb.loadFromFile(a, io, path);
        defer published_db.deinit();
        const published_head = published_db.computeCommitStructuralHash(published_db.branches.items[0].head_commit);
        const expected = std.fmt.bytesToHex(published_head, .lower);
        const sync_published = try cli.executeCommandAlloc(a, io, client_ws, &.{ "peer", "sync-publish", link, "main", &expected, device_path, "aabbccddeeff001122334455667788aa", "--local" });
        defer a.free(sync_published);
        try std.testing.expect(std.mem.indexOf(u8, sync_published, "Published") != null);
        var final_db = try db_mod.RepoDb.loadFromFile(a, io, path);
        defer final_db.deinit();
        try std.testing.expect(p.eql(final_db.computeCommitStructuralHash(final_db.branches.items[0].head_commit), published_head));
        try std.testing.expectEqual(@as(usize, 3), final_db.oplog.items.len);
        try (@import("../collab/store.zig").Store{ .db = &final_db, .allocator = ca }).verifyEvents();
        done.store(true, .release);
        worker.join();
        joined = true;
        if (server_error) |err| return err;
    }
}

test "p2p. Iroh manager routes two repositories without sharing permissions or content" {
    if (comptime !options.iroh) return error.SkipZigTest else {
        const backing = std.testing.allocator;
        const io = std.testing.io;
        var arena = std.heap.ArenaAllocator.init(backing);
        defer arena.deinit();
        const a = arena.allocator();
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const root = try tmp.dir.realPathFileAlloc(io, ".", a);
        const registry_path = try std.fs.path.join(a, &.{ root, "manager.sqlite" });
        const paths = [_][]const u8{ try std.fs.path.join(a, &.{ root, "alpha.vcs" }), try std.fs.path.join(a, &.{ root, "beta.vcs" }) };
        const identity = @import("identity.zig");
        const client = @import("client.zig");
        const alice = try identity.KeyPair.generateDeterministic(@splat(1));
        const bob = try identity.KeyPair.generateDeterministic(@splat(8));
        const device_a = try identity.KeyPair.generateDeterministic(@splat(2));
        const device_b = try identity.KeyPair.generateDeterministic(@splat(9));
        const ca: identity.Credentials = .{ .key = device_a, .certificate = try identity.Certificate.issue(alice, device_a.public_key.toBytes(), std.math.maxInt(i64)) };
        const cb: identity.Credentials = .{ .key = device_b, .certificate = try identity.Certificate.issue(bob, device_b.public_key.toBytes(), std.math.maxInt(i64)) };
        var alpha = try db_mod.RepoDb.initNew(a, root);
        defer alpha.deinit();
        var beta = try db_mod.RepoDb.initNew(a, root);
        defer beta.deinit();
        try adapter_mod.initialize(&alpha, @splat(3), alice.public_key.toBytes());
        try adapter_mod.initialize(&beta, @splat(4), bob.public_key.toBytes());
        try alpha.editFile(0, "alpha.txt", "Alice's project");
        _ = try alpha.commitWorktree(0, "Alice", "alpha");
        try beta.editFile(0, "beta.txt", "Bob's private project");
        _ = try beta.commitWorktree(0, "Bob", "beta");
        try alpha.saveToFile(io, paths[0]);
        try beta.saveToFile(io, paths[1]);
        try Registry.init(a, io, registry_path, root, @splat(88), alice.public_key.toBytes());
        const serving = try lockRepository(a, io, registry_path);
        defer serving.close(io);
        const registry = try Registry.open(a, registry_path);
        defer registry.close();
        try registry.recover();
        try registry.register(@splat(3), "alpha", paths[0]);
        try registry.register(@splat(4), "beta", paths[1]);
        var endpoint = try transport.Endpoint.bind(io, @splat(10), true);
        defer endpoint.deinit();
        var address = try endpoint.address();
        defer address.deinit();
        const text = try endpoint.addressText(a);
        var context: Context = .{ .endpoint = &endpoint, .endpoint_id = address.id(), .project = @splat(0), .db_path = "", .registry_path = registry_path, .io = io };
        const Worker = struct {
            fn run(ctx: *Context, result: *?anyerror) void {
                for (0..13) |_| {
                    var connection = ctx.endpoint.accept() catch |err| {
                        result.* = err;
                        return;
                    };
                    defer connection.deinit();
                    ctx.handle(&connection) catch |err| {
                        result.* = err;
                        return;
                    };
                }
            }
        };
        var failure: ?anyerror = null;
        const worker = try std.Thread.spawn(.{}, Worker.run, .{ &context, &failure });
        var joined = false;
        defer if (!joined) worker.join();
        var request: p.Request = .{ .project = @splat(3), .id = @splat(12), .operation = .fetch, .branch = "main", .expected = @splat(0), .proposed = @splat(0) };
        const a_response = try client.exchange(a, io, @splat(40), text, true, ca, request);
        try std.testing.expect(std.mem.indexOf(u8, a_response, "Alice's project") != null);
        try std.testing.expect(std.mem.indexOf(u8, a_response, "Bob's private project") == null);
        request.project = @splat(4);
        try std.testing.expectError(error.PermissionDenied, client.exchange(a, io, @splat(41), text, true, ca, request));
        const b_response = try client.exchange(a, io, @splat(42), text, true, cb, request);
        try std.testing.expect(std.mem.indexOf(u8, b_response, "Bob's private project") != null);
        request.project = @splat(3);
        try std.testing.expectError(error.PermissionDenied, client.exchange(a, io, @splat(43), text, true, cb, request));
        request.project = @splat(99);
        try std.testing.expectError(error.PermissionDenied, client.exchange(a, io, @splat(44), text, true, ca, request));
        request.project = @splat(3);
        request.operation = .rpc;
        request.payload = "{\"action\":\"server_repo_disable\"}";
        const denied_admin = try client.exchange(a, io, @splat(45), text, true, ca, request);
        try std.testing.expect(std.mem.indexOf(u8, denied_admin, "\"ok\":false") != null);
        request.operation = .fetch;
        request.payload = "";
        try registry.setEnabled(@splat(3), false);
        try std.testing.expectError(error.PermissionDenied, client.exchange(a, io, @splat(46), text, true, ca, request));
        request.project = @splat(4);
        _ = try client.exchange(a, io, @splat(47), text, true, cb, request);
        try registry.setEnabled(@splat(3), true);
        request.project = @splat(3);
        _ = try client.exchange(a, io, @splat(48), text, true, ca, request);
        const held_a = try registry.admit(a, @splat(3));
        const held_b = try registry.admit(a, @splat(3));
        defer held_a.deinit(a);
        defer held_b.deinit(a);
        try std.testing.expectError(error.RepositoryBusy, client.exchange(a, io, @splat(49), text, true, ca, request));
        request.project = @splat(4);
        _ = try client.exchange(a, io, @splat(50), text, true, cb, request);
        try registry.release(@splat(3));
        try registry.release(@splat(3));
        // Even local file replacement cannot route another project's contents under alpha's ID.
        try std.testing.expectError(error.RepositoryIdentityMismatch, beta.saveToFile(io, paths[0]));
        const original = try std.Io.Dir.cwd().readFileAlloc(io, paths[0], a, .limited(64 * 1024 * 1024));
        const replacement = try std.Io.Dir.cwd().readFileAlloc(io, paths[1], a, .limited(64 * 1024 * 1024));
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = paths[0], .data = replacement });
        request.project = @splat(3);
        try std.testing.expectError(error.PermissionDenied, client.exchange(a, io, @splat(51), text, true, ca, request));
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = paths[0], .data = original });
        _ = try client.exchange(a, io, @splat(52), text, true, ca, request);
        worker.join();
        joined = true;
        if (failure) |err| return err;
        const rows = try registry.list(a);
        for (rows) |row| try std.testing.expectEqual(@as(u32, 0), row.active);
    }
}
