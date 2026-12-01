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
    return serveManagerWithPairing(a, io, registry_path, seed, local_only, once, stdout, json, null);
}
pub fn serveManagerWithPairing(a: std.mem.Allocator, io: std.Io, registry_path: []const u8, seed: [32]u8, local_only: bool, once: bool, stdout: *std.Io.Writer, json: bool, pair_token: ?[]const u8) !void {
    if (comptime !options.iroh) return error.IrohDisabled;
    const lock = try lockRepository(a, io, registry_path);
    defer lock.close(io);
    const registry = try Registry.open(a, registry_path);
    defer registry.close();
    try registry.recover();
    return serveConfigured(a, io, .{ .registry_path = registry_path, .json = json, .pair_token = pair_token }, seed, local_only, once, stdout);
}
pub fn serveManagerUntil(
    a: std.mem.Allocator,
    io: std.Io,
    registry_path: []const u8,
    seed: [32]u8,
    local_only: bool,
    stdout: *std.Io.Writer,
    json: bool,
    pair_token: ?[]const u8,
    stop_flag: *std.atomic.Value(bool),
) !void {
    if (comptime !options.iroh) return error.IrohDisabled;
    const lock = try lockRepository(a, io, registry_path);
    defer lock.close(io);
    const registry = try Registry.open(a, registry_path);
    defer registry.close();
    try registry.recover();
    return serveConfigured(a, io, .{ .registry_path = registry_path, .json = json, .pair_token = pair_token, .stop_flag = stop_flag }, seed, local_only, false, stdout);
}
const Config = struct { db_path: ?[]const u8 = null, registry_path: ?[]const u8 = null, json: bool = false, pair_token: ?[]const u8 = null, stop_flag: ?*std.atomic.Value(bool) = null };
fn serveConfigured(a: std.mem.Allocator, io: std.Io, config: Config, seed: [32]u8, local_only: bool, once: bool, stdout: *std.Io.Writer) !void {
    if (comptime !options.iroh) return error.IrohDisabled else {
        var guard: ?lifecycle.Guard = if (!once and config.stop_flag == null) try lifecycle.Guard.install() else null;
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
        if (config.stop_flag) |sf| if (sf.load(.acquire)) return;
        const server_name = if (config.registry_path != null)
            try (@import("../server/control.zig")).serverPetnameAlloc(a, addr.id())
        else
            null;
        defer if (server_name) |sn| a.free(sn);
        if (config.json) {
            const ready_json = try std.json.Stringify.valueAlloc(a, .{ .event = "ready", .endpoint = std.fmt.bytesToHex(addr.id(), .lower), .server_name = server_name, .address = address, .repository = config.db_path, .registry = config.registry_path }, .{});
            defer a.free(ready_json);
            try stdout.print("{s}\n", .{ready_json});
        } else {
            try stdout.print("Peer address: {s}\nEndpoint: {s}\n", .{ address, std.fmt.bytesToHex(addr.id(), .lower) });
            if (server_name) |sn| try stdout.print("Server name: {s}\n", .{sn});
        }
        if (config.registry_path) |path| {
            const registry = try Registry.open(a, path);
            defer registry.close();
            const meta = try registry.meta(a);
            defer meta.deinit(a);
            const entries = try registry.list(a);
            defer {
                for (entries) |entry| entry.deinit(a);
                a.free(entries);
            }
            if (!Registry.isClaimed(meta)) {
                const control = @import("../server/control.zig");
                const pair_link = try (control.ServerLink{ .endpoint = addr.id(), .address = if (local_only) address else "" }).format(a);
                defer a.free(pair_link);
                const tok_link: ?[]u8 = if (config.pair_token) |tok|
                    try (control.ServerLink{ .endpoint = addr.id(), .token = tok, .address = if (local_only) address else "" }).format(a)
                else
                    null;
                defer if (tok_link) |tl| a.free(tl);
                if (config.json) {
                    const pair_json = try std.json.Stringify.valueAlloc(a, .{ .event = "pairing", .endpoint = std.fmt.bytesToHex(addr.id(), .lower), .server_name = server_name.?, .pair_link = pair_link, .token_link = tok_link }, .{});
                    defer a.free(pair_json);
                    try stdout.print("{s}\n", .{pair_json});
                } else {
                    try stdout.print("\nServer '{s}' is UNCLAIMED. Pair from your workstation:\n", .{server_name.?});
                    if (tok_link) |tl| {
                        try stdout.print("  1-step claim (token valid 15m):\n    zig_vcs server pair \"{s}\"{s}\n", .{ tl, if (local_only) " --local" else "" });
                    }
                    try stdout.print("  Request + approve (SAS verified):\n    zig_vcs server pair \"{s}\"{s}\n    zig_vcs server approve\n\n  Then push any repository with:\n    zig_vcs push {s}\n\n", .{ pair_link, if (local_only) " --local" else "", server_name.? });
                }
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
        var context: Context = .{ .endpoint = &endpoint, .endpoint_id = addr.id(), .project = project, .db_path = config.db_path orelse "", .registry_path = config.registry_path, .address_text = address, .io = io, .started = db_mod.currentUnixTimestampSec(), .stop_flag = config.stop_flag };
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
            const is_restarting = lifecycle.restarting.load(.acquire);
            if (is_restarting) {
                if (config.json) try stdout.writeAll("{\"event\":\"restarting\"}\n") else try stdout.writeAll("Restarting into upgraded binary...\n");
            } else {
                if (config.json) try stdout.writeAll("{\"event\":\"stopped\"}\n") else try stdout.writeAll("Stopped serving; active requests drained.\n");
            }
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
    address_text: []const u8 = "",
    io: std.Io,
    active: std.atomic.Value(u64) = .init(0),
    requests: std.atomic.Value(u64) = .init(0),
    failures: std.atomic.Value(u64) = .init(0),
    started: i64 = 0,
    io_timeout_ms: u64 = 15000,
    stop_flag: ?*std.atomic.Value(bool) = null,
    fn run(self: *@This()) void {
        while (!(if (self.stop_flag) |sf| sf.load(.acquire) else lifecycle.stopping.load(.acquire))) {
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
        var channel = try connection.acceptTimeout(self.io_timeout_ms);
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
        const response = blk: {
            // Release multi-tenant admission immediately when repository execution ends,
            // BEFORE streaming `response` or waiting on the remote peer's `"OK"` ack.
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
            var server_role_opt: ?@import("../server/registry.zig").ServerRole = null;
            const db_path = if (self.registry_path) |path| routed: {
                if (p.eql(verified.request.project, @splat(0))) {
                    if (verified.request.operation != .rpc) break :blk try a.dupe(u8, &.{@backingInt(p.Status.invalid_request)});
                    break :blk @import("../server/control.zig").dispatch(a, self.io, path, self.endpoint_id, self.address_text, verified, now) catch |err| {
                        std.log.warn("server control: {s}", .{@errorName(err)});
                        break :blk try a.dupe(u8, &.{@backingInt(p.Status.invalid_request)});
                    };
                }
                const reg = try Registry.open(a, path);
                defer reg.close();
                server_role_opt = try reg.lookupServerRole(verified.proof.certificate.user, now);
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
            var adapter: adapter_mod.Adapter = .{
                .db = &db,
                .io = self.io,
                .path = db_path,
                .runtime = runtime,
                .force_public = if (route) |entry| entry.is_public else false,
                .server_role = if (server_role_opt) |sr| sr.role else null,
                .server_role_user = verified.proof.certificate.user,
                .server_role_expires = if (server_role_opt) |sr| sr.expires else std.math.maxInt(i64),
            };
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


test "p2p. Iroh MITM relay & cross-connection envelope replay rejected by TLS exporter channel binding" {
    if (comptime !options.iroh) return error.SkipZigTest else {
        const a = std.testing.allocator;
        const io = std.testing.io;
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const root = try tmp.dir.realPathFileAlloc(io, ".", a);
        defer a.free(root);
        const db_path = try std.fmt.allocPrint(a, "{s}/target.vcs", .{root});
        defer a.free(db_path);
        const out_path = try std.fmt.allocPrint(a, "{s}/serve.json", .{root});
        defer a.free(out_path);

        const identity = @import("identity.zig");
        const client = @import("client.zig");
        const objects = @import("objects.zig");
        const owner = try identity.KeyPair.generateDeterministic(@splat(0x21));
        const device = try identity.KeyPair.generateDeterministic(@splat(0x22));
        const creds: identity.Credentials = .{
            .key = device,
            .certificate = try identity.Certificate.issue(owner, device.public_key.toBytes(), std.math.maxInt(i64)),
        };

        var db = try db_mod.RepoDb.initNew(a, root);
        defer db.deinit();
        try db.editFile(0, "secret.txt", "top-secret-payload");
        const initial_head = try db.commitWorktree(0, "owner", "init");
        try adapter_mod.initialize(&db, @splat(0x33), owner.public_key.toBytes());
        try db.saveToFile(io, db_path);

        // 1. Exercise production `serveOutput(..., once = true, json = true)` for legitimate baseline
        {
            const ServeOnce = struct {
                fn run(alloc: std.mem.Allocator, io_h: std.Io, p_db: []const u8, p_out: []const u8, err_out: *?anyerror) void {
                    var f = std.Io.Dir.cwd().createFile(io_h, p_out, .{}) catch |e| {
                        err_out.* = e;
                        return;
                    };
                    defer f.close(io_h);
                    var wbuf: [4096]u8 = undefined;
                    var fw = f.writer(io_h, &wbuf);
                    serveOutput(alloc, io_h, p_db, @splat(0x44), true, true, &fw.interface, true) catch |e| {
                        err_out.* = e;
                        return;
                    };
                    fw.interface.flush() catch {};
                }
            };
            var serve_err: ?anyerror = null;
            const th = try std.Thread.spawn(.{}, ServeOnce.run, .{ a, io, db_path, out_path, &serve_err });
            var host_addr_text: ?[]u8 = null;
            defer if (host_addr_text) |t| a.free(t);
            for (0..200) |_| {
                if (std.Io.Dir.cwd().readFileAlloc(io, out_path, a, .limited(65536))) |bytes| {
                    defer a.free(bytes);
                    if (std.mem.indexOf(u8, bytes, "\"event\":\"project\"") != null) {
                        var lines = std.mem.splitScalar(u8, bytes, '\n');
                        if (lines.next()) |first_line| {
                            const Ready = struct { address: []const u8 };
                            const parsed = try std.json.parseFromSlice(Ready, a, first_line, .{ .ignore_unknown_fields = true });
                            defer parsed.deinit();
                            host_addr_text = try a.dupe(u8, parsed.value.address);
                            break;
                        }
                    }
                } else |_| {}
                io.sleep(.fromMilliseconds(15), .awake) catch {};
            }
            try std.testing.expect(host_addr_text != null);
            const req_ok: p.Request = .{ .project = @splat(0x33), .id = @splat(0x01), .operation = .fetch, .branch = "main", .expected = @splat(0), .proposed = @splat(0) };
            const resp = try client.exchange(a, io, @splat(0x45), host_addr_text.?, true, creds, req_ok);
            defer a.free(resp);
            try std.testing.expect(std.mem.indexOf(u8, resp, "top-secret-payload") != null);
            th.join();
            if (serve_err) |e| return e;
        }

        // 2. Live QUIC MITM Relay + Cross-Connection Signed Envelope Replay Attack
        var real_ep = try transport.Endpoint.bind(io, @splat(0x46), true);
        defer real_ep.deinit();
        var real_addr = try real_ep.address();
        defer real_addr.deinit();
        const real_text = try real_ep.addressText(a);
        defer a.free(real_text);

        var ctx: Context = .{ .endpoint = &real_ep, .endpoint_id = real_addr.id(), .project = @splat(0x33), .db_path = db_path, .io = io, .io_timeout_ms = 500 };
        var stop_host: std.atomic.Value(bool) = .init(false);
        const HostWorker = struct {
            fn run(c_ptr: *Context, stop: *std.atomic.Value(bool)) void {
                while (!stop.load(.acquire)) {
                    var conn = c_ptr.endpoint.acceptTimeout(100) catch continue;
                    defer conn.deinit();
                    c_ptr.handle(&conn) catch {};
                }
            }
        };
        const host_th = try std.Thread.spawn(.{}, HostWorker.run, .{ &ctx, &stop_host });
        defer {
            stop_host.store(true, .release);
            host_th.join();
        }

        // 2a. MITM Relay: victim dials `mitm_ep`; `mitm_ep` forwards `Opener` to `real_ep` and relays `real_ep`'s challenge back.
        // Victim's `client.exchange` MUST abort with `error.InvalidChannelBinding`!
        var mitm_ep = try transport.Endpoint.bind(io, @splat(0x47), true);
        defer mitm_ep.deinit();
        const mitm_text = try mitm_ep.addressText(a);
        defer a.free(mitm_text);

        const MitmRelay = struct {
            fn run(alloc: std.mem.Allocator, m_ep: *transport.Endpoint, target_text: []const u8, io_h: std.Io) void {
                var victim_conn = m_ep.acceptTimeout(10000) catch return;
                defer victim_conn.deinit();
                var victim_ch = victim_conn.acceptTimeout(5000) catch return;
                defer victim_ch.deinit();
                const v_stream = victim_ch.stream();
                const opener_bytes = v_stream.receive(alloc) catch return;
                defer alloc.free(opener_bytes);

                var up_ep = transport.Endpoint.bind(io_h, @splat(0x48), true) catch return;
                defer up_ep.deinit();
                var t_addr = transport.Address.parse(alloc, target_text) catch return;
                defer t_addr.deinit();
                var up_conn = up_ep.connect(t_addr) catch return;
                defer up_conn.deinit();
                var up_ch = up_conn.open() catch return;
                defer up_ch.deinit();
                const u_stream = up_ch.stream();
                u_stream.send(opener_bytes) catch return;
                const real_hello = u_stream.receive(alloc) catch return;
                defer alloc.free(real_hello);
                // Relay `real_ep`'s challenge (or even rewrite `.endpoint` to `mitm_ep`'s ID while keeping `.nonce`)
                var forged_challenge = session.Challenge.decode(real_hello) catch return;
                var m_addr = m_ep.address() catch return;
                defer m_addr.deinit();
                forged_challenge.endpoint = m_addr.id();
                v_stream.send(&forged_challenge.encode()) catch return;
                if (v_stream.receive(alloc)) |unexp| alloc.free(unexp) else |_| {}
            }
        };
        const mitm_th = try std.Thread.spawn(.{}, MitmRelay.run, .{ a, &mitm_ep, real_text, io });
        const victim_req: p.Request = .{ .project = @splat(0x33), .id = @splat(0x02), .operation = .fetch, .branch = "main", .expected = @splat(0), .proposed = @splat(0) };
        try std.testing.expectError(error.InvalidChannelBinding, client.exchange(a, io, @splat(0x49), mitm_text, true, creds, victim_req));
        mitm_th.join();

        // 2b. Cross-connection signed envelope replay: sign a valid publish envelope on `conn_a`, then replay it on `conn_b`!
        var atk_repo = try db_mod.RepoDb.initNew(a, ".");
        defer atk_repo.deinit();
        try atk_repo.editFile(0, "pwn.txt", "replayed");
        const atk_head = try atk_repo.commitWorktree(0, "atk", "replay");
        const atk_bundle = try objects.exportHead(a, &atk_repo, atk_head);
        defer a.free(atk_bundle);
        const pub_req: p.Request = .{
            .project = @splat(0x33),
            .id = @splat(0x03),
            .operation = .publish,
            .create_branch = true,
            .branch = "replayed-branch",
            .expected = @splat(0),
            .proposed = atk_repo.computeCommitStructuralHash(atk_head),
            .payload = atk_bundle,
        };

        var parsed_real = try transport.Address.parse(a, real_text);
        defer parsed_real.deinit();
        var client_ep = try transport.Endpoint.bind(io, @splat(0x4a), true);
        defer client_ep.deinit();

        const stolen_envelope = blk_steal: {
            var conn_a = try client_ep.connect(parsed_real);
            defer conn_a.deinit();
            var ch_a = try conn_a.open();
            defer ch_a.deinit();
            const st_a = ch_a.stream();
            try st_a.send(&(p.Opener{ .project = pub_req.project }).encode());
            const hello_a = try st_a.receive(a);
            defer a.free(hello_a);
            const chal_a = try session.Challenge.decode(hello_a);
            break :blk_steal try session.envelope(a, chal_a, creds, pub_req);
        };
        defer a.free(stolen_envelope);

        {
            var conn_b = try client_ep.connect(parsed_real);
            defer conn_b.deinit();
            var ch_b = try conn_b.open();
            defer ch_b.deinit();
            const st_b = ch_b.stream();
            try st_b.send(&(p.Opener{ .project = pub_req.project }).encode());
            const hello_b = try st_b.receive(a);
            defer a.free(hello_b);
            // Replay `stolen_envelope` (signed for `conn_a`'s TLS exporter nonce) onto `conn_b`!
            try st_b.send(stolen_envelope);
            if (st_b.receive(a)) |unexpected| {
                defer a.free(unexpected);
                return error.TestExpectedReplayRejection;
            } else |_| {}
        }

        // Verify repository was NEVER mutated by the cross-connection replay!
        var check_db = try db_mod.RepoDb.loadFromFile(a, io, db_path);
        defer check_db.deinit();
        try std.testing.expect(check_db.findBranchByName("replayed-branch") == null);
        try std.testing.expectEqual(initial_head, check_db.branches.items[0].head_commit);
    }
}

test "p2p. Iroh Slowloris half-open streams & post-response missing-OK slot starvation defense" {
    if (comptime !options.iroh) return error.SkipZigTest else {
        const a = std.testing.allocator;
        const io = std.testing.io;
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const root = try tmp.dir.realPathFileAlloc(io, ".", a);
        defer a.free(root);
        const registry_path = try std.fmt.allocPrint(a, "{s}/manager.sqlite", .{root});
        defer a.free(registry_path);
        const repo_path = try std.fmt.allocPrint(a, "{s}/alpha.vcs", .{root});
        defer a.free(repo_path);

        const identity = @import("identity.zig");
        const client = @import("client.zig");
        const owner = try identity.KeyPair.generateDeterministic(@splat(0x51));
        const reader = try identity.KeyPair.generateDeterministic(@splat(0x52));
        const dev_owner = try identity.KeyPair.generateDeterministic(@splat(0x53));
        const dev_reader = try identity.KeyPair.generateDeterministic(@splat(0x54));
        const owner_creds: identity.Credentials = .{ .key = dev_owner, .certificate = try identity.Certificate.issue(owner, dev_owner.public_key.toBytes(), std.math.maxInt(i64)) };
        const reader_creds: identity.Credentials = .{ .key = dev_reader, .certificate = try identity.Certificate.issue(reader, dev_reader.public_key.toBytes(), std.math.maxInt(i64)) };

        var db = try db_mod.RepoDb.initNew(a, root);
        defer db.deinit();
        try db.editFile(0, "readme.md", "resilient against slowloris");
        _ = try db.commitWorktree(0, "owner", "c1");
        try adapter_mod.initialize(&db, @splat(0x61), owner.public_key.toBytes());
        try adapter_mod.grant(&db, owner, reader.public_key.toBytes(), .reader, "main", std.math.maxInt(i64));
        try db.saveToFile(io, repo_path);

        try Registry.init(a, io, registry_path, root, @splat(0x62), owner.public_key.toBytes());
        {
            const reg = try Registry.open(a, registry_path);
            defer reg.close();
            try reg.register(@splat(0x61), "alpha", repo_path);
            try reg.setLimit(@splat(0x61), 2); // Only 2 concurrent repository admissions allowed!
        }

        var endpoint = try transport.Endpoint.bind(io, @splat(0x63), true);
        defer endpoint.deinit();
        var ep_addr = try endpoint.address();
        defer ep_addr.deinit();
        const addr_text = try endpoint.addressText(a);
        defer a.free(addr_text);

        var context: Context = .{
            .endpoint = &endpoint,
            .endpoint_id = ep_addr.id(),
            .project = @splat(0),
            .db_path = "",
            .registry_path = registry_path,
            .io = io,
            .io_timeout_ms = 350,
        };
        var stop: std.atomic.Value(bool) = .init(false);
        const PoolWorker = struct {
            fn run(c_ptr: *Context, stop_flag: *std.atomic.Value(bool)) void {
                while (!stop_flag.load(.acquire)) {
                    var conn = c_ptr.endpoint.acceptTimeout(100) catch continue;
                    defer conn.deinit();
                    c_ptr.handle(&conn) catch {};
                }
            }
        };
        var workers: [8]std.Thread = undefined;
        for (&workers) |*w| w.* = try std.Thread.spawn(.{}, PoolWorker.run, .{ &context, &stop });
        defer {
            stop.store(true, .release);
            for (workers) |w| w.join();
        }

        var target_addr = try transport.Address.parse(a, addr_text);
        defer target_addr.deinit();
        var atk_ep = try transport.Endpoint.bind(io, @splat(0x64), true);
        defer atk_ep.deinit();

        // 1. Half-open QUIC connection that NEVER opens a bidirectional stream
        var half_open_no_bi = try atk_ep.connect(target_addr);
        defer half_open_no_bi.deinit();

        // 2. Half-open stream that sends Opener, reads Challenge, and stalls without sending Envelope
        var half_open_conn = try atk_ep.connect(target_addr);
        defer half_open_conn.deinit();
        var half_open_ch = try half_open_conn.open();
        defer half_open_ch.deinit();
        try half_open_ch.stream().send(&(p.Opener{ .project = @splat(0x61) }).encode());
        const ignored_hello = try half_open_ch.stream().receive(a);
        defer a.free(ignored_hello);

        // 3. Post-response missing-"OK" Slowloris attack:
        //    Open 2 authenticated reader streams (matching `max_active = 2`!), receive full fetch responses,
        //    and intentionally REFUSE to send `"OK"` while keeping both streams open!
        var slow_ep_1 = try transport.Endpoint.bind(io, @splat(0x65), true);
        defer slow_ep_1.deinit();
        var slow_ep_2 = try transport.Endpoint.bind(io, @splat(0x66), true);
        defer slow_ep_2.deinit();

        const openSlowReader = struct {
            fn start(alloc: std.mem.Allocator, ep: *transport.Endpoint, addr: transport.Address, creds: identity.Credentials, req_id: [16]u8) !struct { conn: transport.Connection, ch: transport.Channel } {
                var conn = try ep.connect(addr);
                errdefer conn.deinit();
                var ch = try conn.open();
                errdefer ch.deinit();
                const st = ch.stream();
                const req: p.Request = .{ .project = @splat(0x61), .id = req_id, .operation = .fetch, .branch = "main", .expected = @splat(0), .proposed = @splat(0) };
                try st.send(&(p.Opener{ .project = req.project }).encode());
                const hello = try st.receive(alloc);
                defer alloc.free(hello);
                const chal = try session.Challenge.decode(hello);
                const env = try session.envelope(alloc, chal, creds, req);
                defer alloc.free(env);
                try st.send(env);
                const resp = try st.receive(alloc);
                defer alloc.free(resp);
                try std.testing.expect(resp.len > 1 and resp[0] == @backingInt(p.Status.accepted));
                // Intentionally DO NOT send "OK"! Keep `conn` and `ch` alive!
                return .{ .conn = conn, .ch = ch };
            }
        }.start;

        var slow1 = try openSlowReader(a, &slow_ep_1, target_addr, reader_creds, @splat(0x71));
        defer {
            slow1.ch.deinit();
            slow1.conn.deinit();
        }
        var slow2 = try openSlowReader(a, &slow_ep_2, target_addr, reader_creds, @splat(0x72));
        defer {
            slow2.ch.deinit();
            slow2.conn.deinit();
        }

        // Wait for the 2 half-open connections (350ms timeout) to clear at least 1 worker, while `slow1` & `slow2`
        // (or right away on the remaining workers): legitimate owner MUST NOT hit `error.RepositoryBusy`!
        io.sleep(.fromMilliseconds(400), .awake) catch {};
        var slow3 = try openSlowReader(a, &slow_ep_1, target_addr, reader_creds, @splat(0x73));
        defer {
            slow3.ch.deinit();
            slow3.conn.deinit();
        }
        var slow4 = try openSlowReader(a, &slow_ep_2, target_addr, reader_creds, @splat(0x74));
        defer {
            slow4.ch.deinit();
            slow4.conn.deinit();
        }

        // Both `slow3` and `slow4` are actively parked inside `handle()` waiting for `"OK"` RIGHT NOW (`max_active == 2`)!
        // Because `route` was released BEFORE `stream.send(response)` / `stream.receive(a)`, owner succeeds immediately!
        const owner_req: p.Request = .{ .project = @splat(0x61), .id = @splat(0x75), .operation = .fetch, .branch = "main", .expected = @splat(0), .proposed = @splat(0) };
        const owner_resp = try client.exchange(a, io, @splat(0x67), addr_text, true, owner_creds, owner_req);
        defer a.free(owner_resp);
        try std.testing.expect(std.mem.indexOf(u8, owner_resp, "resilient against slowloris") != null);

        // Verify all registry admissions cleanly returned to 0!
        const reg = try Registry.open(a, registry_path);
        defer reg.close();
        const entries = try reg.list(a);
        defer {
            for (entries) |e| e.deinit(a);
            a.free(entries);
        }
        try std.testing.expectEqual(@as(u32, 0), entries[0].active);
    }
}

test "p2p. Iroh 4-worker serveManager concurrent contention & SIGINT lifecycle drain" {
    if (comptime !options.iroh) return error.SkipZigTest else {
        const a = std.testing.allocator;
        const io = std.testing.io;
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const root = try tmp.dir.realPathFileAlloc(io, ".", a);
        defer a.free(root);
        const registry_path = try std.fmt.allocPrint(a, "{s}/manager.sqlite", .{root});
        defer a.free(registry_path);
        const repo_path = try std.fmt.allocPrint(a, "{s}/shared.vcs", .{root});
        defer a.free(repo_path);
        const log_path = try std.fmt.allocPrint(a, "{s}/manager.log", .{root});
        defer a.free(log_path);

        const identity = @import("identity.zig");
        const client = @import("client.zig");
        const owner = try identity.KeyPair.generateDeterministic(@splat(0x81));
        const dev = try identity.KeyPair.generateDeterministic(@splat(0x82));
        const creds: identity.Credentials = .{ .key = dev, .certificate = try identity.Certificate.issue(owner, dev.public_key.toBytes(), std.math.maxInt(i64)) };

        var db = try db_mod.RepoDb.initNew(a, root);
        defer db.deinit();
        try db.editFile(0, "main.zig", "pub fn main() void {}\n");
        _ = try db.commitWorktree(0, "owner", "init");
        try adapter_mod.initialize(&db, @splat(0x83), owner.public_key.toBytes());
        try db.saveToFile(io, repo_path);

        try Registry.init(a, io, registry_path, root, @splat(0x84), owner.public_key.toBytes());
        {
            const reg = try Registry.open(a, registry_path);
            defer reg.close();
            try reg.register(@splat(0x83), "shared", repo_path);
            try reg.setLimit(@splat(0x83), 4);
        }

        // Launch the real production `serveManager` (`once = false` -> 4 worker threads + `lifecycle.Guard`)!
        const ManagerRunner = struct {
            fn run(alloc: std.mem.Allocator, io_h: std.Io, reg_p: []const u8, log_p: []const u8, err_out: *?anyerror) void {
                var f = std.Io.Dir.cwd().createFile(io_h, log_p, .{}) catch |e| {
                    err_out.* = e;
                    return;
                };
                defer f.close(io_h);
                var wbuf: [4096]u8 = undefined;
                var fw = f.writer(io_h, &wbuf);
                serveManager(alloc, io_h, reg_p, @splat(0x85), true, false, &fw.interface) catch |e| {
                    err_out.* = e;
                    return;
                };
                fw.interface.flush() catch {};
            }
        };
        var mgr_err: ?anyerror = null;
        const mgr_th = try std.Thread.spawn(.{}, ManagerRunner.run, .{ a, io, registry_path, log_path, &mgr_err });
        var stopped = false;
        defer if (!stopped) {
            lifecycle.stopping.store(true, .release);
            mgr_th.join();
        };

        var addr_text: ?[]u8 = null;
        defer if (addr_text) |t| a.free(t);
        for (0..200) |_| {
            if (std.Io.Dir.cwd().readFileAlloc(io, log_path, a, .limited(65536))) |bytes| {
                defer a.free(bytes);
                if (std.mem.indexOf(u8, bytes, "shared: zigvcs://") != null) {
                    var lines = std.mem.splitScalar(u8, bytes, '\n');
                    if (lines.next()) |line0| {
                        if (std.mem.startsWith(u8, line0, "Peer address: ")) {
                            addr_text = try a.dupe(u8, std.mem.trim(u8, line0["Peer address: ".len..], " \r\t"));
                            break;
                        }
                    }
                }
            } else |_| {}
            io.sleep(.fromMilliseconds(15), .awake) catch {};
        }
        try std.testing.expect(addr_text != null);

        // Verify `lifecycle.Guard` rejects a second simultaneous host in the same process!
        if (@import("builtin").os.tag != .windows and @import("builtin").os.tag != .wasi) {
            try std.testing.expectError(error.PeerHostAlreadyRunning, lifecycle.Guard.install());
        }

        // Hammer the 4-worker pool from 6 concurrent client threads mixing `.fetch` (shared lock) and `.rpc` (`task_create` exclusive lock)!
        const ClientHammer = struct {
            fn run(idx: u8, io_h: std.Io, target: []const u8, cr: identity.Credentials, err_slot: *?anyerror) void {
                var arena_inst = std.heap.ArenaAllocator.init(std.heap.smp_allocator);
                defer arena_inst.deinit();
                const ca = arena_inst.allocator();

                for (0..3) |iter| {
                    var req_id: [16]u8 = @splat(idx + 1);
                    req_id[1] = @intCast(iter);
                    const is_write = ((idx + iter) % 2 == 0);
                    const payload = if (is_write)
                        (std.fmt.allocPrint(ca, "{{\"action\":\"task_create\",\"id\":\"t-{d}-{d}\",\"title\":\"load-{d}\"}}", .{ idx, iter, iter }) catch |e| {
                            err_slot.* = e;
                            return;
                        })
                    else
                        "";
                    const req: p.Request = .{
                        .project = @splat(0x83),
                        .id = req_id,
                        .operation = if (is_write) .rpc else .fetch,
                        .branch = if (is_write) "project" else "main",
                        .expected = @splat(0),
                        .proposed = @splat(0),
                        .payload = payload,
                    };
                    var seed: [32]u8 = @splat(0x90 + idx);
                    seed[0] = @intCast(iter);
                    var attempt: usize = 0;
                    while (true) : (attempt += 1) {
                        if (client.exchange(ca, io_h, seed, target, true, cr, req)) |resp| {
                            if (is_write and std.mem.indexOf(u8, resp, "\"ok\":true") == null) {
                                err_slot.* = error.UnexpectedRpcFailure;
                                return;
                            }
                            break;
                        } else |err| {
                            if (err == error.RepositoryBusy and attempt < 8) {
                                io_h.sleep(.fromMilliseconds(20), .awake) catch {};
                                continue;
                            }
                            err_slot.* = err;
                            return;
                        }
                    }
                }
            }
        };

        var client_errs: [6]?anyerror = @splat(null);
        var client_threads: [6]std.Thread = undefined;
        for (0..6) |i| {
            client_threads[i] = try std.Thread.spawn(.{}, ClientHammer.run, .{ @as(u8, @intCast(i)), io, addr_text.?, creds, &client_errs[i] });
        }
        for (client_threads) |th| th.join();
        for (client_errs) |ce| if (ce) |e| return e;

        // Trigger the actual `SIGINT` signal handler installed by `lifecycle.Guard` and verify clean drain!
        if (@import("builtin").os.tag != .windows and @import("builtin").os.tag != .wasi) {
            _ = std.c.raise(.INT);
        } else {
            lifecycle.stopping.store(true, .release);
        }
        mgr_th.join();
        stopped = true;
        if (mgr_err) |e| return e;

        const final_log = try std.Io.Dir.cwd().readFileAlloc(io, log_path, a, .limited(65536));
        defer a.free(final_log);
        try std.testing.expect(std.mem.indexOf(u8, final_log, "Stopped serving; active requests drained.") != null);

        const reg = try Registry.open(a, registry_path);
        defer reg.close();
        const entries = try reg.list(a);
        defer {
            for (entries) |e| e.deinit(a);
            a.free(entries);
        }
        try std.testing.expectEqual(@as(u32, 0), entries[0].active);

        var final_db = try db_mod.RepoDb.loadFromFile(a, io, repo_path);
        defer final_db.deinit();
        _ = try final_db.verifyIntegrity();
        var ev_arena = std.heap.ArenaAllocator.init(a);
        defer ev_arena.deinit();
        try (@import("../collab/store.zig").Store{ .db = &final_db, .allocator = ev_arena.allocator() }).verifyEvents();
    }
}
