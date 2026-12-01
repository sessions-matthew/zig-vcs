const std = @import("std");
const p = @import("../p2p/protocol.zig");
const identity = @import("../p2p/identity.zig");
const adapter = @import("../p2p/repo_adapter.zig");
const objects = @import("../p2p/objects.zig");
const db_mod = @import("../storage/repo_db.zig");
const sm = @import("store.zig");
const t = @import("types.zig");
const A = std.mem.Allocator;
fn user(seed: u8) !identity.KeyPair {
    return identity.KeyPair.generateDeterministic(@splat(seed));
}
fn credentials(seed: u8) !identity.Credentials {
    const key = try user(seed + 20);
    return .{ .key = key, .certificate = try identity.Certificate.issue(try user(seed), key.public_key.toBytes(), std.math.maxInt(i64)) };
}
const Driver = struct {
    a: A,
    db: *db_mod.RepoDb,
    serial: u64 = 1,
    path: ?[]const u8 = null,
    pub fn request(self: *Driver, command: t.Command) !p.Request {
        const id = self.serial;
        self.serial += 1;
        var bytes: [16]u8 = @splat(0);
        std.mem.writeInt(u64, bytes[0..8], id, .little);
        return .{ .project = try adapter.projectId(self.db), .id = bytes, .operation = .rpc, .branch = "project", .expected = @splat(0), .proposed = @splat(0), .payload = try sm.json(self.a, command) };
    }
    pub fn send(self: *Driver, cert: identity.Credentials, request_value: p.Request) ![]u8 {
        const proof = try identity.Proof.create(cert, @splat(7), @splat(9), try request_value.digest(self.a));
        var repo: adapter.Adapter = .{ .db = self.db, .io = std.testing.io, .path = self.path };
        return repo.repository().rpc(self.a, proof, request_value, db_mod.currentUnixTimestampSec());
    }
    pub fn call(self: *Driver, cert: identity.Credentials, command: t.Command) ![]u8 {
        return self.send(cert, try self.request(command));
    }
    pub fn ok(self: *Driver, cert: identity.Credentials, command: t.Command, comptime T: type) !T {
        const bytes = try self.call(cert, command);
        const Reply = struct { ok: bool, result: ?T = null, err: ?[]const u8 = null };
        const value = try std.json.parseFromSliceLeaky(Reply, self.a, bytes, .{ .allocate = .alloc_always });
        if (!value.ok) {
            std.debug.print("unexpected RPC error: {s}\n", .{bytes});
            return error.UnexpectedCollaborationFailure;
        }
        return value.result orelse return error.MissingResult;
    }
    pub fn accepted(self: *Driver, cert: identity.Credentials, command: t.Command) !void {
        _ = try self.ok(cert, command, std.json.Value);
    }
    pub fn denied(self: *Driver, cert: identity.Credentials, command: t.Command, expected: []const u8) !void {
        const before = try self.db.serializeToBytes(self.a);
        const bytes = try self.call(cert, command);
        const Reply = struct { ok: bool, err: []const u8 };
        const value = try std.json.parseFromSliceLeaky(Reply, self.a, bytes, .{});
        try std.testing.expect(!value.ok);
        try std.testing.expectEqualStrings(expected, value.err);
        try std.testing.expectEqualSlices(u8, before, try self.db.serializeToBytes(self.a));
    }
};
fn setup(db: *db_mod.RepoDb) !void {
    const owner = try user(1);
    try adapter.initialize(db, @splat(3), owner.public_key.toBytes());
    for ([_]u8{ 1, 2 }) |u| try adapter.grant(db, owner, (try user(u)).public_key.toBytes(), .maintainer, if (u == 1) "main" else "proposals/fix", std.math.maxInt(i64));
    for ([_]u8{ 2, 3, 4 }) |u| try adapter.grant(db, owner, (try user(u)).public_key.toBytes(), .reader, "main", std.math.maxInt(i64));
}
fn proposalHead(a: A, db: *db_mod.RepoDb) ![]const u8 {
    var source = try db_mod.RepoDb.initNew(a, ".");
    defer source.deinit();
    try source.editFile(0, "feature.txt", "shared proposal\n");
    const cid = try source.commitWorktree(0, "author", "feature");
    var bundle = try objects.decode(a, try objects.exportHead(a, &source, cid));
    defer bundle.db.deinit();
    const imported = try objects.importInto(a, db, &bundle);
    _ = try db.compareAndSwapBranchHead("proposals/fix", null, imported);
    return p.hex(a, &bundle.head_hash);
}

test "p2p. request and audit decoders enforce the current protocol version" {
    const a = std.testing.allocator;
    const cert = try credentials(1);
    const request: p.Request = .{ .project = @splat(3), .id = @splat(4), .operation = .publish, .branch = "main", .expected = @splat(0), .proposed = @splat(5), .payload = "publication" };
    const proof = try identity.Proof.create(cert, @splat(6), @splat(7), try request.digest(a));
    const wire = try request.encode(a);
    defer a.free(wire);
    _ = try p.Request.decode(wire);
    for ([_]u16{ p.version - 1, p.version + 1 }) |unsupported| {
        std.mem.writeInt(u16, wire[4..6], unsupported, .little);
        try std.testing.expectError(error.UnsupportedVersion, p.Request.decode(wire));
    }
    const audit = @import("../p2p/audit.zig");
    const bytes = try audit.Record.encode(a, db_mod.currentUnixTimestampSec(), proof, request);
    defer a.free(bytes);
    const record = try audit.Record.decode(bytes);
    try record.verify();
    const offset = @intFromPtr(record.commitment.ptr) - @intFromPtr(bytes.ptr);
    std.mem.writeInt(u16, bytes[offset + 4 ..][0..2], p.version + 1, .little);
    try std.testing.expectError(error.UnsupportedVersion, audit.Record.decode(bytes));
}

test "p2p. signatures and cached results bind the user certificate, not just a device key" {
    const backing = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    var db = try db_mod.RepoDb.initNew(backing, ".");
    defer db.deinit();
    try setup(&db);
    const owner = try credentials(1);
    const other: identity.Credentials = .{ .key = owner.key, .certificate = try identity.Certificate.issue(try user(5), owner.certificate.device, std.math.maxInt(i64)) };
    const digest: p.Hash = @splat(8);
    var proof = try identity.Proof.create(owner, @splat(6), @splat(7), digest);
    proof.certificate = other.certificate;
    try std.testing.expectError(error.SignatureVerificationFailed, proof.verify(digest, db_mod.currentUnixTimestampSec()));
    var d: Driver = .{ .a = a, .db = &db };
    const request = try d.request(.{ .action = .task_create, .id = "one-principal", .title = "Only the original actor" });
    const accepted = try d.send(owner, request);
    try std.testing.expect(std.mem.indexOf(u8, accepted, "\"ok\":true") != null);
    const denied = try d.send(other, request);
    try std.testing.expect(std.mem.indexOf(u8, denied, "PermissionDenied") != null);
    try std.testing.expectEqualStrings(accepted, try d.send(owner, request));
}

test "p2p. collaboration integrates only reviewed verified candidates; undo never replays receipts" {
    const backing = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    var db = try db_mod.RepoDb.initNew(backing, ".");
    defer db.deinit();
    try setup(&db);
    const head = try proposalHead(a, &db);
    const owner = try credentials(1);
    const author = try credentials(2);
    const reviewer = try credentials(3);
    const runner = try credentials(4);
    var d: Driver = .{ .a = a, .db = &db };
    const rules: t.ProjectPolicy = .{ .approvals = 1, .required_checks = &.{"tests"}, .trusted_verifiers = &.{try p.hex(a, &(try user(4)).public_key.toBytes())}, .protected_branches = &.{"main"} };
    _ = try d.ok(owner, .{ .action = .policy_set, .policy = rules }, t.ProjectPolicy);
    try d.denied(author, .{ .action = .policy_set, .policy = rules }, "PermissionDenied");
    var proposal = try d.ok(author, .{ .action = .proposal_create, .id = "fix", .source = "proposals/fix", .title = "Feature", .head = head }, t.Proposal);
    try d.denied(author, .{ .action = .proposal_approve, .id = "fix", .head = head, .expected_version = proposal.version }, "AuthorCannotApprove");
    try d.denied(owner, .{ .action = .proposal_merge, .id = "fix", .expected_version = proposal.version }, "ProposalNotPrepared");
    proposal = try d.ok(owner, .{ .action = .proposal_prepare, .id = "fix", .expected_version = proposal.version }, t.Proposal);
    try d.denied(owner, .{ .action = .proposal_merge, .id = "fix", .expected_version = proposal.version }, "ApprovalsRequired");
    try d.accepted(reviewer, .{ .action = .proposal_approve, .id = "fix", .head = head, .expected_version = proposal.version });
    try d.denied(owner, .{ .action = .proposal_merge, .id = "fix", .expected_version = proposal.version }, "VerificationRequired");
    try d.denied(reviewer, .{ .action = .proposal_check, .id = "fix", .head = proposal.candidate, .name = "tests", .passed = true, .environment = "test-image@sha256:example", .command = "zig build test" }, "UntrustedVerifier");
    try d.accepted(runner, .{ .action = .proposal_check, .id = "fix", .head = proposal.candidate, .name = "tests", .passed = true, .environment = "test-image@sha256:example", .command = "zig build test" });
    try d.accepted(runner, .{ .action = .proposal_check, .id = "fix", .head = proposal.candidate, .name = "tests", .passed = false, .environment = "test-image@sha256:example", .command = "zig build test" });
    try d.denied(owner, .{ .action = .proposal_merge, .id = "fix", .expected_version = proposal.version }, "VerificationRequired");
    try d.accepted(runner, .{ .action = .proposal_check, .id = "fix", .head = proposal.candidate, .name = "tests", .passed = true, .environment = "test-image@sha256:example", .command = "zig build test" });
    try d.accepted(reviewer, .{ .action = .proposal_request_changes, .id = "fix", .head = head, .expected_version = proposal.version });
    try d.denied(owner, .{ .action = .proposal_merge, .id = "fix", .expected_version = proposal.version }, "ChangesRequested");
    try d.accepted(reviewer, .{ .action = .proposal_approve, .id = "fix", .head = head, .expected_version = proposal.version });
    try db.editFile(0, "private.txt", "unsaved local work");
    _ = try db.addWorktree("other", "/tmp/zig-vcs-other", "main");
    try db.editFile(1, "other.txt", "other private work");
    const worktrees = try sm.json(a, db.worktrees.items);
    const drafts = try sm.json(a, db.drafts.items);
    const merge = try d.request(.{ .action = .proposal_merge, .id = "fix", .expected_version = proposal.version });
    const response = try d.send(owner, merge);
    try std.testing.expect(std.mem.indexOf(u8, response, "\"merged\"") != null);
    try std.testing.expectEqualStrings(worktrees, try sm.json(a, db.worktrees.items));
    try std.testing.expectEqualStrings(drafts, try sm.json(a, db.drafts.items));
    try std.testing.expect(db.branches.items[db.findBranchByName("main").?].head_commit != 0);
    const store: sm.Store = .{ .db = &db, .allocator = a };
    try store.verifyEvents();
    const cursor = try store.sequence();
    try std.testing.expect(try db.undo());
    try std.testing.expectEqual(@as(u32, 0), db.branches.items[db.findBranchByName("main").?].head_commit);
    try std.testing.expectEqualStrings(response, try d.send(owner, merge));
    try std.testing.expectEqual(@as(u32, 0), db.branches.items[db.findBranchByName("main").?].head_commit);
    try std.testing.expectEqual(cursor, try store.sequence());
    var collision = merge;
    collision.payload = try sm.json(a, t.Command{ .action = .task_create, .id = "bad", .title = "collision" });
    try std.testing.expect(std.mem.indexOf(u8, try d.send(owner, collision), "RequestIdCollision") != null);
    _ = try db.verifyIntegrity();
}

test "p2p. review revocation stale targets and failing checks invalidate integration" {
    const backing = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    var db = try db_mod.RepoDb.initNew(backing, ".");
    defer db.deinit();
    try setup(&db);
    const head = try proposalHead(a, &db);
    const owner = try credentials(1);
    const reviewer = try credentials(3);
    var d: Driver = .{ .a = a, .db = &db };
    var value = try d.ok(try credentials(2), .{ .action = .proposal_create, .id = "r", .title = "R", .source = "proposals/fix" }, t.Proposal);
    value = try d.ok(owner, .{ .action = .proposal_prepare, .id = "r", .expected_version = value.version }, t.Proposal);
    try d.accepted(reviewer, .{ .action = .proposal_approve, .id = "r", .head = head, .expected_version = value.version });
    try d.accepted(owner, .{ .action = .revoke, .user = try p.hex(a, &reviewer.certificate.device), .device = true });
    try d.denied(owner, .{ .action = .proposal_merge, .id = "r", .expected_version = value.version }, "ApprovalsRequired");
    try d.denied(reviewer, .{ .action = .proposal_comment, .id = "r", .text = "revoked" }, "PermissionDenied");
    _ = try db.compareAndSwapBranchHead("main", 0, db.branches.items[db.findBranchByName("proposals/fix").?].head_commit);
    try d.denied(owner, .{ .action = .proposal_merge, .id = "r", .expected_version = value.version }, "StaleHead");
    try (sm.Store{ .db = &db, .allocator = a }).verifyEvents();
}

test "p2p. recipient-bound invitations, remote administration and event cursors preserve boundaries" {
    const backing = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    var db = try db_mod.RepoDb.initNew(backing, ".");
    defer db.deinit();
    try setup(&db);
    var d: Driver = .{ .a = a, .db = &db };
    const owner = try credentials(1);
    const outsider = try credentials(5);
    var grant: @import("../p2p/policy.zig").Grant = .{ .project = @splat(3), .user = outsider.certificate.user, .role = .reader, .branch = "main", .expires = std.math.maxInt(i64) };
    try grant.sign(a, try user(1));
    const token = try p.hex(a, try grant.encode(a));
    _ = try d.ok(owner, .{ .action = .invite_create, .id = "invite", .grant = token }, t.Invite);
    try d.denied(try credentials(6), .{ .action = .invite_redeem, .id = "invite" }, "InvalidInvite");
    try d.denied(outsider, .{ .action = .members }, "PermissionDenied");
    try d.accepted(outsider, .{ .action = .invite_redeem, .id = "invite" });
    try d.denied(outsider, .{ .action = .invite_redeem, .id = "invite" }, "InvalidInvite");
    try d.denied(outsider, .{ .action = .revoke, .user = try p.hex(a, &owner.certificate.user) }, "PermissionDenied");
    _ = try d.ok(outsider, .{ .action = .task_create, .id = "work", .title = "Review feature", .user = try p.hex(a, &outsider.certificate.user), .text = "context" }, t.Task);
    try d.denied(outsider, .{ .action = .task_update, .id = "work", .expected_version = 0, .title = "stale" }, "StaleVersion");
    const task = try d.ok(outsider, .{ .action = .task_handoff, .id = "work", .expected_version = 1, .user = try p.hex(a, &owner.certificate.user), .text = "Tests pass; inspect the candidate." }, t.Task);
    try std.testing.expectEqual(@as(u64, 2), task.version);
    const Page = struct { events: []t.Event, cursor: u64, latest: u64 };
    const page = try d.ok(outsider, .{ .action = .events, .limit = 1 }, Page);
    try std.testing.expectEqual(@as(usize, 1), page.events.len);
    try std.testing.expect(!page.events[0].admin_only);
    const next = try d.ok(outsider, .{ .action = .events, .cursor = page.cursor, .limit = 100 }, Page);
    for (next.events) |event| {
        try std.testing.expect(!event.admin_only);
        try std.testing.expect(event.sequence > page.cursor);
    }
    try std.testing.expectEqual(next.latest, next.cursor);
    const serialized = try db.serializeToBytes(a);
    var reloaded = try db_mod.RepoDb.deserializeFromBytes(backing, serialized);
    defer reloaded.deinit();
    try (sm.Store{ .db = &reloaded, .allocator = a }).verifyEvents();
    const event_key = "collab.event.00000000000000000001";
    const original = try a.dupe(u8, reloaded.getConfig(event_key).?);
    const corrupted = try a.dupe(u8, original);
    const at = std.mem.indexOf(u8, corrupted, "\"actor\":\"").? + 9;
    corrupted[at] = if (corrupted[at] == 'f') 'e' else 'f';
    try reloaded.setConfig(event_key, corrupted);
    try std.testing.expectError(error.InvalidEventChain, (sm.Store{ .db = &reloaded, .allocator = a }).verifyEvents());
}

test "p2p. incremental bundles require trusted prerequisites and omit acknowledged history" {
    const a = std.testing.allocator;
    var source = try db_mod.RepoDb.initNew(a, ".");
    defer source.deinit();
    try source.editFile(0, "large", "first history");
    const first = try source.commitWorktree(0, "user", "first");
    const saved = try source.serializeToBytes(a);
    defer a.free(saved);
    var receiver = try db_mod.RepoDb.deserializeFromBytes(a, saved);
    defer receiver.deinit();
    try source.editFile(0, "small", "second");
    const second = try source.commitWorktree(0, "user", "second");
    const hash = try objects.headHash(a, &source, first);
    const text = try p.hex(a, &hash);
    defer a.free(text);
    const missing = try objects.exportMissing(a, &source, second, &.{text});
    defer a.free(missing);
    const full = try objects.exportHead(a, &source, second);
    defer a.free(full);
    try std.testing.expect(missing.len < full.len);
    try std.testing.expectError(error.MissingPrerequisite, objects.decode(a, missing));
    var decoded = try objects.decodeWithBase(a, missing, &receiver);
    defer decoded.db.deinit();
    const cid = try objects.importInto(a, &receiver, &decoded);
    try std.testing.expectEqual(try objects.headHash(a, &source, second), try objects.headHash(a, &receiver, cid));
    _ = try receiver.verifyIntegrity();
    const Harness = struct {
        fn run(allocator: A, data: []const u8, baseline: []const u8) !void {
            // Each allocation-failure run needs fresh lazy storage caches.
            var base = try db_mod.RepoDb.deserializeFromBytes(allocator, baseline);
            defer base.deinit();
            var bundle = try objects.decodeWithBase(allocator, data, &base);
            defer bundle.db.deinit();
            var selected = try objects.selectHeads(allocator, &base, &.{ 0, 1 });
            defer selected.deinit();
        }
    };
    const baseline = try receiver.serializeToBytes(a);
    defer a.free(baseline);
    try std.testing.checkAllAllocationFailures(a, Harness.run, .{ missing, baseline });
}

test "p2p. identical native commit identities export once and preserve existing metadata" {
    const a = std.testing.allocator;
    var db = try db_mod.RepoDb.initNew(a, ".");
    defer db.deinit();
    try db.editFile(0, "same", "content");
    const tree = db.worktrees.items[0].working_tree_id;
    const one = try db.appendCommitWithTimestampAndTz(0, null, tree, "user", "same", 10, 0);
    const two = try db.appendCommitWithTimestampAndTz(0, null, tree, "user", "same", 20, 0);
    try std.testing.expectEqual(try objects.headHash(a, &db, one), try objects.headHash(a, &db, two));
    const merge = try db.appendCommitWithTimestampAndTz(one, two, tree, "user", "merge", 30, 0);
    const bytes = try objects.exportHead(a, &db, merge);
    defer a.free(bytes);
    var bundle = try objects.decode(a, bytes);
    defer bundle.db.deinit();
    try std.testing.expectEqual(@as(usize, 3), bundle.db.commits.items.len);
    const before = db.commits.items.len;
    _ = try objects.importInto(a, &db, &bundle);
    try std.testing.expectEqual(before, db.commits.items.len);
    try std.testing.expectEqual(@as(i64, 10), db.commits.items[one].timestamp_sec);
    try std.testing.expectEqual(@as(i64, 20), db.commits.items[two].timestamp_sec);
}

test "p2p. staged chunks survive reload, reject collisions and publish once without checkout changes" {
    const backing = std.testing.allocator;
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const directory = try tmp.dir.realPathFileAlloc(io, ".", a);
    const path = try std.fmt.allocPrint(a, "{s}/db.vcs", .{directory});
    var db = try db_mod.RepoDb.initNew(backing, ".");
    defer db.deinit();
    try setup(&db);
    var remote = try db_mod.RepoDb.initNew(a, ".");
    defer remote.deinit();
    const content = try a.alloc(u8, 145000);
    @memset(content, 'x');
    try remote.editFile(0, "large.txt", content);
    const cid = try remote.commitWorktree(0, "peer", "large bundle");
    const bytes = try objects.exportMissing(a, &remote, cid, &.{});
    const hash = try p.hex(a, &p.hash(bytes));
    const head = try p.hex(a, &try objects.headHash(a, &remote, cid));
    const zero = try p.hex(a, &@as(p.Hash, @splat(0)));
    const owner = try credentials(1);
    var d: Driver = .{ .a = a, .db = &db, .path = path };
    _ = try d.ok(owner, .{ .action = .transfer_begin, .id = "upload", .head = head, .hash = hash, .base = zero, .size = bytes.len }, t.Transfer);
    try d.denied(try credentials(2), .{ .action = .transfer_status, .id = "upload" }, "PermissionDenied");
    const chunk = bytes[0..65536];
    const first = try d.request(.{ .action = .transfer_chunk, .id = "upload", .data = try p.hex(a, chunk), .hash = try p.hex(a, &p.hash(chunk)) });
    const acknowledged = try d.send(owner, first);
    const original = try db.serializeToBytes(a);
    var reload = try db_mod.RepoDb.loadFromFile(backing, io, path);
    db.deinit();
    db = reload;
    reload = undefined;
    try std.testing.expectEqualStrings(acknowledged, try d.send(owner, first));
    try std.testing.expectEqualSlices(u8, original, try db.serializeToBytes(a));
    try d.denied(owner, .{ .action = .transfer_chunk, .id = "upload", .offset = 1, .data = "00", .hash = try p.hex(a, &p.hash(&.{0})) }, "ChunkCollision");
    try d.denied(owner, .{ .action = .transfer_finish, .id = "upload" }, "IncompleteTransfer");
    var offset: usize = chunk.len;
    while (offset < bytes.len) {
        const next = bytes[offset..@min(bytes.len, offset + 65536)];
        try d.accepted(owner, .{ .action = .transfer_chunk, .id = "upload", .offset = offset, .data = try p.hex(a, next), .hash = try p.hex(a, &p.hash(next)) });
        offset += next.len;
    }
    try db.editFile(0, "private", "still dirty");
    const worktrees = try sm.json(a, db.worktrees.items);
    const finished = try d.ok(owner, .{ .action = .transfer_finish, .id = "upload" }, t.Transfer);
    try std.testing.expect(finished.finished);
    try std.testing.expectEqualStrings(worktrees, try sm.json(a, db.worktrees.items));
    const current = db.branches.items[db.findBranchByName("main").?].head_commit;
    try std.testing.expectEqualStrings(head, try p.hex(a, &try objects.headHash(a, &db, current)));
    try std.testing.expectEqualSlices(u8, content, db.getBlob(p.hash(content)).?);
    const ops = db.oplog.items.len;
    _ = try d.ok(owner, .{ .action = .transfer_finish, .id = "upload" }, t.Transfer);
    try std.testing.expectEqual(ops, db.oplog.items.len);
    try adapter.revoke(&db, try user(1), owner.certificate.device, true);
    try d.denied(owner, .{ .action = .download_begin, .id = "denied" }, "PermissionDenied");
    _ = try db.verifyIntegrity();
    try (sm.Store{ .db = &db, .allocator = a }).verifyEvents();
}

test "p2p. protected heads cannot bypass proposals via direct or staged publication" {
    const backing = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    var db = try db_mod.RepoDb.initNew(backing, ".");
    defer db.deinit();
    try setup(&db);
    const owner = try credentials(1);
    var d: Driver = .{ .a = a, .db = &db };
    _ = try d.ok(owner, .{ .action = .policy_set, .policy = .{ .protected_branches = &.{"main"} } }, t.ProjectPolicy);
    var request = try d.request(.{ .action = .status });
    request.operation = .publish;
    request.branch = "main";
    request.payload = try objects.exportHead(a, &db, 0);
    const proof = try identity.Proof.create(owner, @splat(0), @splat(1), try request.digest(a));
    var repo: adapter.Adapter = .{ .db = &db, .io = std.testing.io };
    try std.testing.expectEqual(p.Status.denied, try repo.repository().publish(a, proof, request, db_mod.currentUnixTimestampSec()));
    const transfer: t.Transfer = .{ .id = "blocked", .user = try p.hex(a, &owner.certificate.user), .device = try p.hex(a, &owner.certificate.device), .branch = "main", .hash = "", .expected = "", .proposed = "", .size = 0, .offset = 0, .expires = std.math.maxInt(i64), .creating = false };
    try (sm.Store{ .db = &db, .allocator = a }).put("transfer", "blocked", transfer);
    try d.denied(owner, .{ .action = .transfer_finish, .id = "blocked" }, "ProposalRequired");
}

test "p2p. review queue retains stale entries and never merges first-class conflicts" {
    const backing = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    var db = try db_mod.RepoDb.initNew(backing, ".");
    defer db.deinit();
    try setup(&db);
    try db.editFile(0, "both", "ours");
    _ = try db.commitWorktree(0, "owner", "ours");
    var remote = try db_mod.RepoDb.initNew(a, ".");
    defer remote.deinit();
    try remote.editFile(0, "both", "theirs");
    const cid = try remote.commitWorktree(0, "peer", "theirs");
    var bundle = try objects.decode(a, try objects.exportHead(a, &remote, cid));
    defer bundle.db.deinit();
    _ = try db.compareAndSwapBranchHead("proposals/fix", null, try objects.importInto(a, &db, &bundle));
    const owner = try credentials(1);
    var d: Driver = .{ .a = a, .db = &db };
    var proposal = try d.ok(try credentials(2), .{ .action = .proposal_create, .id = "conflict", .title = "Conflicting work", .source = "proposals/fix" }, t.Proposal);
    proposal = try d.ok(owner, .{ .action = .proposal_prepare, .id = "conflict", .expected_version = proposal.version }, t.Proposal);
    try std.testing.expect(proposal.conflicted);
    try d.accepted(owner, .{ .action = .queue_add, .id = "conflict", .expected_version = proposal.version });
    try d.denied(owner, .{ .action = .queue_run }, "ProposalNotPrepared");
    const queue = try d.ok(owner, .{ .action = .queue_list }, []t.QueueEntry);
    try std.testing.expectEqual(@as(usize, 1), queue.len);
    _ = try db.verifyIntegrity();
}

test "p2p. seed snapshots omit unpublished drafts and enforce read-only leases" {
    const backing = std.testing.allocator;
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const directory = try tmp.dir.realPathFileAlloc(io, ".", a);
    const path = try std.fmt.allocPrint(a, "{s}/db.vcs", .{directory});
    var db = try db_mod.RepoDb.initNew(backing, ".");
    defer db.deinit();
    try setup(&db);
    _ = try proposalHead(a, &db);
    try db.editFile(0, "secret", "never-published-secret");
    const owner = try credentials(1);
    var d: Driver = .{ .a = a, .db = &db, .path = path };
    const snapshot = try d.ok(owner, .{ .action = .snapshot_begin, .id = "seed" }, t.Transfer);
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, try std.fmt.allocPrint(a, "{s}.transfer-{s}-{s}-{s}", .{ path, snapshot.device, snapshot.id, snapshot.hash }), a, .limited(objects.max_bundle + 1));
    try std.testing.expect(std.mem.indexOf(u8, bytes, "never-published-secret") == null);
    var replica = try db_mod.RepoDb.deserializeFromBytes(backing, bytes);
    defer replica.deinit();
    try std.testing.expect(replica.getBlob(p.hash("never-published-secret")) == null);
    try std.testing.expectEqual(@as(usize, 0), replica.drafts.items.len);
    try std.testing.expect(!replica.worktrees.items[0].is_dirty);
    try std.testing.expect(replica.getConfig("p2p.readonly") != null);
    var repo: adapter.Adapter = .{ .db = &replica, .io = io };
    const policy = try repo.repository().getPolicy(a);
    const now = db_mod.currentUnixTimestampSec();
    const request: p.Request = .{ .project = @splat(3), .id = @splat(0), .operation = .fetch, .branch = "main", .expected = @splat(0), .proposed = @splat(0) };
    try std.testing.expect(policy.allowed(owner.certificate, request, now));
    try std.testing.expect(!policy.allowed(owner.certificate, request, now + 86401));
    var reader: Driver = .{ .a = a, .db = &replica };
    try reader.denied(owner, .{ .action = .task_create, .id = "bad", .title = "cannot write" }, "ReadOnlyReplica");
    try reader.denied(owner, .{ .action = .transfer_begin, .id = "bad" }, "ReadOnlyReplica");
    _ = try replica.verifyIntegrity();
    try (sm.Store{ .db = &replica, .allocator = a }).verifyEvents();
}

test "p2p. knowing a private or orphan commit hash cannot authorize a transfer prerequisite" {
    const backing = std.testing.allocator;
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fmt.allocPrint(a, "{s}/db.vcs", .{try tmp.dir.realPathFileAlloc(io, ".", a)});
    var db = try db_mod.RepoDb.initNew(backing, ".");
    defer db.deinit();
    try setup(&db);
    try db.editFile(0, "private", "must stay private");
    const private = try db.commitWorktree(0, "owner", "private history");
    _ = try db.compareAndSwapBranchHead("secret", null, private);
    _ = try db.compareAndSwapBranchHead("main", private, 0);
    const hash = try p.hex(a, &try objects.headHash(a, &db, private));
    // The attacker sends no commit/tree/blob bytes, just the victim's known hash.
    const bytes = try objects.exportMissing(a, &db, private, &.{hash});
    const author = try credentials(2);
    var d: Driver = .{ .a = a, .db = &db, .path = path };
    _ = try d.ok(author, .{ .action = .transfer_begin, .id = "steal", .target = "proposals/fix", .creating = true, .base = try p.hex(a, &@as(p.Hash, @splat(0))), .head = hash, .hash = try p.hex(a, &p.hash(bytes)), .size = bytes.len }, t.Transfer);
    try d.accepted(author, .{ .action = .transfer_chunk, .id = "steal", .data = try p.hex(a, bytes), .hash = try p.hex(a, &p.hash(bytes)) });
    try d.denied(author, .{ .action = .transfer_finish, .id = "steal" }, "MissingPrerequisite");
    try std.testing.expect(db.findBranchByName("proposals/fix") == null);
    const exported = try objects.exportHead(a, &db, 0);
    try std.testing.expect(std.mem.indexOf(u8, exported, "must stay private") == null);
    _ = try d.ok(author, .{ .action = .transfer_cancel, .id = "steal" }, t.Transfer);
    try d.denied(author, .{ .action = .transfer_finish, .id = "steal" }, "TransferCancelled");
    try std.testing.expect(db.findBranchByName("proposals/fix") == null);
}

test "p2p. CLI commands persist events, isolate review, verify recovery and rotate ownership" {
    const backing = std.testing.allocator;
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    const cli = @import("../cli.zig");
    const keys = @import("../p2p/cli.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const directory = try tmp.dir.realPathFileAlloc(io, ".", a);
    const ws = try std.fmt.allocPrint(a, "{s}/repo", .{directory});
    try std.Io.Dir.cwd().createDirPath(io, ws);
    var nonce: [16]u8 = undefined;
    try io.randomSecure(&nonce);
    const custody = try std.fmt.allocPrint(a, "/tmp/zig-vcs-collab-keys-{s}", .{std.fmt.bytesToHex(nonce, .lower)});
    try std.Io.Dir.cwd().createDirPath(io, custody);
    defer std.Io.Dir.cwd().deleteTree(io, custody) catch {};
    const owner_path = try std.fmt.allocPrint(a, "{s}/owner", .{custody});
    try keys.writePrivate(a, io, owner_path, &@as([32]u8, @splat(1)));
    const next_path = try std.fmt.allocPrint(a, "{s}/next", .{custody});
    try keys.writePrivate(a, io, next_path, &@as([32]u8, @splat(8)));
    const device_path = try std.fmt.allocPrint(a, "{s}/device", .{custody});
    const expires = try std.fmt.allocPrint(a, "{d}", .{db_mod.currentUnixTimestampSec() + 3600});
    _ = try cli.executeCommandAlloc(a, io, ws, &.{"init"});
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "init", owner_path });
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "grant", owner_path, try p.hex(a, &(try user(1)).public_key.toBytes()), "maintainer", "main", expires });
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "device", owner_path, device_path, expires });
    const request_id = "00112233445566778899aabbccddeeff";
    const command = "{\"action\":\"task_create\",\"id\":\"job\",\"title\":\"Review\"}";
    try std.testing.expectError(error.MutationRequiresRequestId, cli.executeCommandAlloc(a, io, ws, &.{ "peer", "call", "local", device_path, "-", command }));
    const first = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "call", "local", device_path, request_id, command });
    const again = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "call", "local", device_path, request_id, command });
    try std.testing.expectEqualStrings(first, again);
    const page = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "poll", "local", device_path, "inbox" });
    try std.testing.expect(std.mem.indexOf(u8, page, "job") != null);
    const empty = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "poll", "local", device_path, "inbox" });
    try std.testing.expect(std.mem.indexOf(u8, empty, "\"events\":[]") != null);
    const db_path = try std.fmt.allocPrint(a, "{s}/.vcs/db.vcs", .{ws});
    const head = blk: {
        var db = try db_mod.RepoDb.loadFromFile(a, io, db_path);
        defer db.deinit();
        try db.editFile(0, "checked.txt", "review content");
        const cid = try db.commitWorktree(0, "owner", "content");
        try db.editFile(0, "draft.txt", "private draft");
        try db.saveToFile(io, db_path);
        break :blk try p.hex(a, &try objects.headHash(a, &db, cid));
    };
    const review_dir = try std.fmt.allocPrint(a, "{s}/review", .{directory});
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "review", head, review_dir });
    const reviewed = try std.Io.Dir.cwd().readFileAlloc(io, try std.fmt.allocPrint(a, "{s}/checked.txt", .{review_dir}), a, .limited(100));
    try std.testing.expectEqualStrings("review content", reviewed);
    try std.testing.expectError(error.PathAlreadyExists, cli.executeCommandAlloc(a, io, ws, &.{ "peer", "review", head, review_dir }));
    const backup_path = try std.fmt.allocPrint(a, "{s}/repository.backup", .{custody});
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "backup", backup_path });
    const restored_dir = try std.fmt.allocPrint(a, "{s}/restored", .{directory});
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "restore", backup_path, restored_dir });
    const restored_path = try std.fmt.allocPrint(a, "{s}/.vcs/db.vcs", .{restored_dir});
    {
        var restored = try db_mod.RepoDb.loadFromFile(a, io, restored_path);
        defer restored.deinit();
        try std.testing.expect(restored.getConfig("p2p.restored_pending") != null);
        try std.testing.expect(restored.worktrees.items[0].is_dirty);
        for (restored.worktrees.items) |wt| try std.testing.expect(std.mem.startsWith(u8, wt.fs_path, restored_dir));
        for (restored.oplog.items) |entry| for (entry.worktrees.items) |wt| try std.testing.expect(std.mem.startsWith(u8, wt.fs_path, restored_dir));
        var repo: adapter.Adapter = .{ .db = &restored, .io = io };
        try std.testing.expectEqual(@as(i64, 0), (try repo.repository().getPolicy(a)).fresh_until);
    }
    _ = try cli.executeCommandAlloc(a, io, restored_dir, &.{ "peer", "recover", owner_path, "--security-current" });
    _ = try cli.executeCommandAlloc(a, io, restored_dir, &.{ "peer", "owner-rotate", owner_path, next_path });
    {
        var rotated = try db_mod.RepoDb.loadFromFile(a, io, restored_path);
        defer rotated.deinit();
        try std.testing.expectEqual((try user(8)).public_key.toBytes(), try adapter.ownerId(&rotated));
        try std.testing.expect(rotated.getConfig("p2p.readonly") == null);
        var policy_adapter: adapter.Adapter = .{ .db = &rotated, .io = io };
        try std.testing.expectEqual(@as(usize, 1), (try policy_adapter.repository().getPolicy(a)).grants.len);
        try (sm.Store{ .db = &rotated, .allocator = a }).verifyEvents();
        _ = try rotated.verifyIntegrity();
    }
    const password_path = try std.fmt.allocPrint(a, "{s}/passphrase", .{custody});
    try keys.writePrivate(a, io, password_path, "a long recovery passphrase");
    const encrypted_path = try std.fmt.allocPrint(a, "{s}/identity.backup", .{custody});
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "identity-backup", owner_path, password_path, encrypted_path });
    const recovered_key = try std.fmt.allocPrint(a, "{s}/restored-key", .{custody});
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "identity-restore", encrypted_path, password_path, recovered_key });
    try std.testing.expectEqual((try user(1)).public_key.toBytes(), (try keys.readKey(a, io, recovered_key)).public_key.toBytes());
    const renewed = try std.fmt.allocPrint(a, "{s}/renewed-device", .{custody});
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "device-renew", owner_path, device_path, renewed, try std.fmt.allocPrint(a, "{d}", .{db_mod.currentUnixTimestampSec() + 7200}) });
    try std.testing.expectEqual((try keys.readDevice(a, io, device_path)).certificate.device, (try keys.readDevice(a, io, renewed)).certificate.device);
    const encrypted = try keys.readPrivate(a, io, encrypted_path);
    encrypted[80] ^= 1;
    try std.testing.expectError(error.AuthenticationFailed, @import("recovery.zig").unseal(a, io, encrypted, "a long recovery passphrase"));
    const forked_dir = try std.fmt.allocPrint(a, "{s}/forked", .{directory});
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "fork", next_path, forked_dir });
    var forked = try db_mod.RepoDb.loadFromFile(a, io, try std.fmt.allocPrint(a, "{s}/.vcs/db.vcs", .{forked_dir}));
    defer forked.deinit();
    var source = try db_mod.RepoDb.loadFromFile(a, io, db_path);
    defer source.deinit();
    try std.testing.expect(!p.eql(try adapter.projectId(&source), try adapter.projectId(&forked)));
    try std.testing.expectEqual(try adapter.ownerId(&source), (try user(1)).public_key.toBytes());
    try std.testing.expectEqual((try user(8)).public_key.toBytes(), try adapter.ownerId(&forked));
    try std.testing.expectEqual(source.commits.items.len, forked.commits.items.len);
    try std.testing.expectEqual(@as(usize, 0), forked.drafts.items.len);
    const fenced_response = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "call", "local", device_path, "00112233445566778899aabbccddee00", "{\"action\":\"handover_fence\"}" });
    const Fenced = struct { ok: bool, result: struct { token: []const u8, fenced: bool } };
    const fenced = try std.json.parseFromSliceLeaky(Fenced, a, fenced_response, .{});
    try std.testing.expect(fenced.ok and fenced.result.fenced);
    const handover_backup = try std.fmt.allocPrint(a, "{s}/handover.backup", .{custody});
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "backup", handover_backup });
    const handover_dir = try std.fmt.allocPrint(a, "{s}/handover", .{directory});
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "restore", handover_backup, handover_dir });
    try std.testing.expectError(error.HandoverActivationRequired, cli.executeCommandAlloc(a, io, handover_dir, &.{ "peer", "recover", owner_path, "--security-current" }));
    try std.testing.expectError(error.WrongHandoverFence, cli.executeCommandAlloc(a, io, handover_dir, &.{ "peer", "activate-handover", owner_path, "wrong", "--security-current" }));
    _ = try cli.executeCommandAlloc(a, io, handover_dir, &.{ "peer", "activate-handover", owner_path, fenced.result.token, "--security-current" });
    var old = try db_mod.RepoDb.loadFromFile(a, io, db_path);
    defer old.deinit();
    try std.testing.expect(old.getConfig("p2p.fenced") != null);
    var old_driver: Driver = .{ .a = a, .db = &old };
    try old_driver.denied(try credentials(1), .{ .action = .task_create, .id = "blocked", .title = "blocked" }, "AuthorityFenced");
}

test "p2p. offline sync-publish, sync-fetch, seed, pending, transfer-gc, join_reject & seed-role write isolation" {
    const backing = std.testing.allocator;
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    const cli = @import("../cli.zig");
    const keys = @import("../p2p/cli.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    const ws = try std.fmt.allocPrint(a, "{s}/ws", .{root});
    var nonce: [16]u8 = undefined;
    try io.randomSecure(&nonce);
    const keys_dir = try std.fmt.allocPrint(a, "/tmp/zig-vcs-collab-sync-{s}", .{std.fmt.bytesToHex(nonce, .lower)});
    try std.Io.Dir.cwd().createDirPath(io, ws);
    try std.Io.Dir.cwd().createDirPath(io, keys_dir);
    defer std.Io.Dir.cwd().deleteTree(io, keys_dir) catch {};

    _ = try cli.executeCommandAlloc(a, io, ws, &.{"init"});
    const f_src = try std.Io.Dir.cwd().createFile(io, try std.fmt.allocPrint(a, "{s}/app.zig", .{ws}), .{});
    try f_src.writeStreamingAll(io, "pub const x = 42;\n");
    f_src.close(io);
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "commit", "-m", "initial" });

    const owner_kp = try user(1);
    const seed_kp = try user(9);
    const joiner_kp = try user(10);
    const owner_key_path = try std.fmt.allocPrint(a, "{s}/owner.key", .{keys_dir});
    const seed_key_path = try std.fmt.allocPrint(a, "{s}/seed.key", .{keys_dir});
    const joiner_key_path = try std.fmt.allocPrint(a, "{s}/joiner.key", .{keys_dir});
    const owner_dev_path = try std.fmt.allocPrint(a, "{s}/owner.dev", .{keys_dir});
    const seed_dev_path = try std.fmt.allocPrint(a, "{s}/seed.dev", .{keys_dir});
    const joiner_dev_path = try std.fmt.allocPrint(a, "{s}/joiner.dev", .{keys_dir});
    const expires = try std.fmt.allocPrint(a, "{d}", .{db_mod.currentUnixTimestampSec() + 7200});

    try keys.writePrivate(a, io, owner_key_path, &@as([32]u8, @splat(1)));
    try keys.writePrivate(a, io, seed_key_path, &@as([32]u8, @splat(9)));
    try keys.writePrivate(a, io, joiner_key_path, &@as([32]u8, @splat(10)));
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "device", owner_key_path, owner_dev_path, expires });
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "device", seed_key_path, seed_dev_path, expires });
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "device", joiner_key_path, joiner_dev_path, expires });

    const db_path = try std.fmt.allocPrint(a, "{s}/.vcs/db.vcs", .{ws});
    const project_id: p.Hash = @splat(0x42);
    const main_head_hex = blk_init_collab: {
        var db = try db_mod.RepoDb.loadFromFile(a, io, db_path);
        defer db.deinit();
        try adapter.initialize(&db, project_id, owner_kp.public_key.toBytes());
        // Coexisting `.admin` and `.seed` grants on `"project"` must not clobber each other!
        try adapter.grant(&db, owner_kp, seed_kp.public_key.toBytes(), .seed, "project", std.math.maxInt(i64));
        try adapter.grant(&db, owner_kp, owner_kp.public_key.toBytes(), .admin, "project", std.math.maxInt(i64));
        try adapter.grant(&db, owner_kp, owner_kp.public_key.toBytes(), .seed, "project", std.math.maxInt(i64));
        try adapter.grant(&db, owner_kp, owner_kp.public_key.toBytes(), .reader, "main", std.math.maxInt(i64));
        try adapter.grant(&db, owner_kp, owner_kp.public_key.toBytes(), .maintainer, "main", std.math.maxInt(i64));
        const bid = db.findBranchByName("main").?;
        const h_hex = try p.hex(a, &try objects.headHash(a, &db, db.branches.items[bid].head_commit));
        try db.saveToFile(io, db_path);
        break :blk_init_collab h_hex;
    };

    // 1. `.seed` role can read `status`, but CANNOT mutate collaboration state (`task_create`)
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "call", "local", seed_dev_path, "-", "{\"action\":\"status\"}" });
    try std.testing.expectError(
        error.PermissionDenied,
        cli.executeCommandAlloc(a, io, ws, &.{ "peer", "call", "local", seed_dev_path, "11111111111111111111111111111111", "{\"action\":\"task_create\",\"id\":\"t1\",\"title\":\"nope\",\"target\":\"main\"}" }),
    );

    // 2. `join_request` -> `join_list` -> `join_reject` -> re-request -> `join_approve`, plus `peer_set` & `directory`
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "call", "local", joiner_dev_path, "22222222222222222222222222222222", "{\"action\":\"join_request\",\"id\":\"j1\",\"target\":\"main\",\"text\":\"hi\"}" });
    const jlist = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "call", "local", owner_dev_path, "-", "{\"action\":\"join_list\"}" });
    try std.testing.expect(std.mem.indexOf(u8, jlist, "\"j1\"") != null);
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "call", "local", owner_dev_path, "33333333333333333333333333333333", "{\"action\":\"join_reject\",\"id\":\"j1\"}" });
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "call", "local", joiner_dev_path, "44444444444444444444444444444444", "{\"action\":\"join_request\",\"id\":\"j2\",\"target\":\"main\",\"text\":\"retry\"}" });
    var join_grant: @import("../p2p/policy.zig").Grant = .{ .project = project_id, .user = joiner_kp.public_key.toBytes(), .role = .reader, .branch = "main", .expires = std.math.maxInt(i64) };
    try join_grant.sign(a, owner_kp);
    const join_grant_hex = try p.hex(a, try join_grant.encode(a));
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "call", "local", owner_dev_path, "55555555555555555555555555555555", try std.fmt.allocPrint(a, "{{\"action\":\"join_approve\",\"id\":\"j2\",\"grant\":\"{s}\"}}", .{join_grant_hex}) });

    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "call", "local", owner_dev_path, "66666666666666666666666666666666", "{\"action\":\"peer_set\",\"id\":\"mirror1\",\"head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"text\":\"eu-west\",\"expected_version\":0}" });
    const dir_out = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "call", "local", owner_dev_path, "-", "{\"action\":\"directory\"}" });
    try std.testing.expect(std.mem.indexOf(u8, dir_out, "mirror1") != null);

    // 3. Offline `pending`, `seed`, `sync-fetch`, `sync-publish`, and `transfer-gc` against `"local"`!
    const pend_empty = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "pending" });
    try std.testing.expect(std.mem.indexOf(u8, pend_empty, "No pending transfers.") != null);
    const pend_json = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "pending", "--json" });
    try std.testing.expectEqualStrings("[]\n", pend_json);

    const seed_dir = try std.fmt.allocPrint(a, "{s}/seed_replica", .{keys_dir});
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "seed", "local", owner_dev_path, seed_dir });
    // `owner-rotate` on a read-only seed replica MUST be rejected!
    try std.testing.expectError(error.ReadOnlyReplica, cli.executeCommandAlloc(a, io, seed_dir, &.{ "peer", "owner-rotate", owner_key_path, owner_key_path }));

    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "sync-fetch", "local", "main", owner_dev_path });
    _ = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "sync-publish", "local", "main", main_head_hex, owner_dev_path, "77777777777777777777777777777777" });
    const gc_out = try cli.executeCommandAlloc(a, io, ws, &.{ "peer", "transfer-gc" });
    try std.testing.expect(std.mem.indexOf(u8, gc_out, "Removed ") != null);
}
