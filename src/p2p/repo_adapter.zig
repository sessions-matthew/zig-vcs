//! P2P repository boundary. Domain commands live in collab; writes use private candidates.
const std = @import("std");
const db_mod = @import("../storage/repo_db.zig");
const p = @import("protocol.zig");
const identity = @import("identity.zig");
const policy_mod = @import("policy.zig");
const objects = @import("objects.zig");
const audit_mod = @import("audit.zig");
const Repository = @import("repository.zig").Repository;
const A = std.mem.Allocator;

pub fn hex(a: A, bytes: []const u8) ![]u8 {
    const out = try a.alloc(u8, bytes.len * 2);
    const alphabet = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = alphabet[b >> 4];
        out[i * 2 + 1] = alphabet[b & 15];
    }
    return out;
}
pub fn unhex(a: A, bytes: []const u8) ![]u8 {
    return p.unhex(a, bytes);
}
pub fn parseHash(text: []const u8) !p.Hash {
    return p.parseHash(text);
}
fn setBytes(db: *db_mod.RepoDb, key: []const u8, bytes: []const u8) !void {
    const value = try hex(db.allocator, bytes);
    defer db.allocator.free(value);
    try db.setConfig(key, value);
}
pub fn initialize(db: *db_mod.RepoDb, project: p.Hash, owner: p.Hash) !void {
    if (db.getConfig("p2p.project") != null) return error.ProjectAlreadyInitialized;
    try setBytes(db, "p2p.project", &project);
    try setBytes(db, "p2p.owner", &owner);
}
pub fn projectId(db: *const db_mod.RepoDb) !p.Hash {
    return parseHash(db.getConfig("p2p.project") orelse return error.ProjectNotInitialized);
}
pub fn ownerId(db: *const db_mod.RepoDb) !p.Hash {
    return parseHash(db.getConfig("p2p.owner") orelse return error.ProjectNotInitialized);
}
pub fn isOwnerKey(db: *const db_mod.RepoDb, user: p.Hash) !bool {
    const u_hex = try hex(db.allocator, &user);
    defer db.allocator.free(u_hex);
    const rev_key = try std.fmt.allocPrint(db.allocator, "p2p.revoke.user.{s}", .{u_hex});
    defer db.allocator.free(rev_key);
    if (db.getConfig(rev_key) != null) return false;
    if (p.eql(try ownerId(db), user)) return true;
    const ok_key = try std.fmt.allocPrint(db.allocator, "p2p.owner_key.{s}", .{u_hex});
    defer db.allocator.free(ok_key);
    return db.getConfig(ok_key) != null;
}
pub fn grant(db: *db_mod.RepoDb, owner: identity.KeyPair, user: p.Hash, role: policy_mod.Role, branch: []const u8, expires: i64) !void {
    if (!(try isOwnerKey(db, owner.public_key.toBytes()))) return error.NotProjectOwner;
    var g: policy_mod.Grant = .{ .project = try projectId(db), .user = user, .role = role, .branch = branch, .expires = expires };
    try g.sign(db.allocator, owner);
    const bytes = try g.encode(db.allocator);
    defer db.allocator.free(bytes);
    const u = try hex(db.allocator, &user);
    defer db.allocator.free(u);
    const key = try std.fmt.allocPrint(db.allocator, "p2p.grant.{s}.{s}.{s}", .{ u, @tagName(role), branch });
    defer db.allocator.free(key);
    try setBytes(db, key, bytes);
}
/// Local owner administration; signed policy grants remain authoritative. Revocations
/// are monotone local records, deliberately absent from oplog snapshots.
pub fn revoke(db: *db_mod.RepoDb, owner: identity.KeyPair, subject: p.Hash, device: bool) !void {
    if (!(try isOwnerKey(db, owner.public_key.toBytes()))) return error.NotProjectOwner;
    if (!device and p.eql(try ownerId(db), subject)) return error.CannotRevokeOwner;
    const subject_hex = try hex(db.allocator, &subject);
    defer db.allocator.free(subject_hex);
    const key = try std.fmt.allocPrint(db.allocator, "p2p.revoke.{s}.{s}", .{ if (device) "device" else "user", subject_hex });
    defer db.allocator.free(key);
    try db.setConfig(key, "1");
    if (!device) {
        const ok_key = try std.fmt.allocPrint(db.allocator, "p2p.owner_key.{s}", .{subject_hex});
        defer db.allocator.free(ok_key);
        _ = db.unsetConfig(ok_key);
    }
}

pub const StoredAccess = struct {
    role: []const u8,
    branch: []const u8 = "project",
    label: []const u8 = "",
    expires: i64 = 0,
};

pub const Adapter = struct {
    db: *db_mod.RepoDb,
    io: std.Io,
    path: ?[]const u8 = null,
    runtime: []const u8 = "{}",
    force_public: bool = false,
    server_role: ?policy_mod.Role = null,
    server_role_user: p.Hash = @splat(0),
    server_role_expires: i64 = std.math.maxInt(i64),
    pub fn repository(self: *Adapter) Repository {
        return .{ .context = self, .vtable = &.{ .policy = loadPolicy, .fetch = fetch, .publish = publish, .rpc = rpc } };
    }
    fn parseRoleName(name: []const u8) ?policy_mod.Role {
        if (std.mem.eql(u8, name, "reader")) return .reader;
        if (std.mem.eql(u8, name, "contributor")) return .contributor;
        if (std.mem.eql(u8, name, "maintainer")) return .maintainer;
        return null;
    }
    fn loadPolicy(ctx: *anyopaque, a: A) !policy_mod.Policy {
        const self: *Adapter = @ptrCast(@alignCast(ctx));
        var grants: std.ArrayList(policy_mod.Grant) = .empty;
        var raw_owner_keys: std.ArrayList(p.Hash) = .empty;
        var owner_keys: std.ArrayList(p.Hash) = .empty;
        var revoked_users: std.ArrayList(p.Hash) = .empty;
        var revoked_devices: std.ArrayList(p.Hash) = .empty;
        // `a` is a request-scoped arena: all decoded grant storage has that lifetime.
        const project = try projectId(self.db);
        const owner = try ownerId(self.db);
        const public_read = self.force_public or std.mem.eql(u8, self.db.getConfig("p2p.visibility") orelse "private", "public");
        for (self.db.configs.items) |cfg| {
            if (std.mem.startsWith(u8, cfg.name, "p2p.revoke.user.")) {
                try revoked_users.append(a, try parseHash(cfg.name[16..]));
            } else if (std.mem.startsWith(u8, cfg.name, "p2p.revoke.device.")) {
                try revoked_devices.append(a, try parseHash(cfg.name[18..]));
            } else if (std.mem.startsWith(u8, cfg.name, "p2p.owner_key.")) {
                try raw_owner_keys.append(a, try parseHash(cfg.name["p2p.owner_key.".len..]));
            }
        }
        for (raw_owner_keys.items) |ok| {
            var is_rev = false;
            for (revoked_users.items) |ru| if (p.eql(ru, ok)) {
                is_rev = true;
                break;
            };
            if (!is_rev) try owner_keys.append(a, ok);
        }
        const fresh_until = if (self.db.getConfig("p2p.restored_pending") != null) @as(i64, 0) else if (self.db.getConfig("p2p.fresh_until")) |v| try std.fmt.parseInt(i64, v, 10) else std.math.maxInt(i64);
        const prelim: policy_mod.Policy = .{
            .project = project,
            .owner = owner,
            .fresh_until = fresh_until,
            .grants = &.{},
            .owner_keys = owner_keys.items,
            .revoked_users = revoked_users.items,
            .revoked_devices = revoked_devices.items,
            .public_read = public_read,
        };
        for (self.db.configs.items) |cfg| {
            if (std.mem.startsWith(u8, cfg.name, "p2p.grant.")) {
                const bytes = try unhex(a, cfg.path);
                const g = try policy_mod.Grant.decode(bytes);
                if (!p.eql(g.project, project)) return error.InvalidGrant;
                if (prelim.verifyGrant(a, g)) |_| {
                    try grants.append(a, g);
                } else |_| {
                    var was_revoked_signer = false;
                    for (revoked_users.items) |ru| {
                        if (g.verify(a, ru)) |_| {
                            was_revoked_signer = true;
                            break;
                        } else |_| {}
                    }
                    if (!was_revoked_signer) return error.SignatureVerificationFailed;
                }
            } else if (std.mem.startsWith(u8, cfg.name, "p2p.server_grant.")) {
                const rest = cfg.name["p2p.server_grant.".len..];
                if (rest.len > 65 and rest[64] == '.') {
                    const u = try parseHash(rest[0..64]);
                    const br = rest[65..];
                    if (prelim.isOwner(u) and p.validBranch(br)) {
                        try grants.append(a, .{
                            .project = project,
                            .user = u,
                            .role = .maintainer,
                            .branch = br,
                            .expires = std.math.maxInt(i64),
                        });
                    }
                }
            } else if (std.mem.startsWith(u8, cfg.name, "p2p.access.")) {
                const u = parseHash(cfg.name["p2p.access.".len..]) catch continue;
                var is_rev = false;
                for (revoked_users.items) |ru| if (p.eql(ru, u)) {
                    is_rev = true;
                    break;
                };
                if (is_rev) continue;
                const parsed = std.json.parseFromSliceLeaky(StoredAccess, a, cfg.path, .{ .ignore_unknown_fields = true }) catch continue;
                const role_enum = parseRoleName(parsed.role) orelse continue;
                const br = if (parsed.branch.len != 0) parsed.branch else "project";
                if (!p.validBranch(br)) continue;
                const eff_exp: i64 = if (parsed.expires <= 0) std.math.maxInt(i64) else parsed.expires;
                try grants.append(a, .{
                    .project = project,
                    .user = u,
                    .role = role_enum,
                    .branch = try a.dupe(u8, br),
                    .expires = eff_exp,
                });
            }
        }
        if (self.server_role) |srole| {
            var is_rev = false;
            for (revoked_users.items) |ru| if (p.eql(ru, self.server_role_user)) {
                is_rev = true;
                break;
            };
            if (!is_rev) {
                const eff_exp: i64 = if (self.server_role_expires <= 0) std.math.maxInt(i64) else self.server_role_expires;
                try grants.append(a, .{
                    .project = project,
                    .user = self.server_role_user,
                    .role = srole,
                    .branch = "project",
                    .expires = eff_exp,
                });
            }
        }
        return .{
            .project = project,
            .owner = owner,
            .fresh_until = fresh_until,
            .grants = try grants.toOwnedSlice(a),
            .owner_keys = try owner_keys.toOwnedSlice(a),
            .revoked_users = try revoked_users.toOwnedSlice(a),
            .revoked_devices = try revoked_devices.toOwnedSlice(a),
            .public_read = public_read,
        };
    }
    fn fetch(ctx: *anyopaque, a: A, branch: []const u8) ![]u8 {
        const self: *Adapter = @ptrCast(@alignCast(ctx));
        const bid = self.db.findBranchByName(branch) orelse return error.BranchNotFound;
        return objects.exportHead(a, self.db, self.db.branches.items[bid].head_commit);
    }
    fn publish(ctx: *anyopaque, a: A, proof: identity.Proof, request: p.Request, now: i64) !p.Status {
        if (request.operation != .publish) return error.InvalidMessage;
        const self: *Adapter = @ptrCast(@alignCast(ctx));
        const cert = proof.certificate;
        if (!p.eql(try projectId(self.db), request.project)) return .denied;
        const device = try hex(a, &cert.device);
        const user = try hex(a, &cert.user);
        const id = try hex(a, &request.id);
        const receipt_key = try std.fmt.allocPrint(a, "p2p.receipt.{s}.{s}.{s}", .{ user, device, id });
        const digest = try request.digest(a);
        try proof.verify(digest, now);
        const digest_hex = try hex(a, &digest);
        if (self.db.getConfig(receipt_key)) |receipt|
            return if (std.mem.eql(u8, receipt, digest_hex)) .accepted else .request_id_collision;
        const current_policy = try loadPolicy(ctx, a);
        if (self.db.getConfig("p2p.readonly") != null) return .denied;
        if (self.db.getConfig("p2p.fenced") != null) return .denied;
        if (!current_policy.allowed(cert, request, now)) return .denied;
        @import("../collab/store.zig").requireDirectWrite(a, self.db, request.branch) catch return .denied;
        var receipt_count: usize = 0;
        for (self.db.configs.items) |cfg| if (std.mem.startsWith(u8, cfg.name, "p2p.receipt.")) {
            receipt_count += 1;
        };
        if (receipt_count >= p.max_objects) return error.ReceiptCapacityExceeded;
        const bid = self.db.findBranchByName(request.branch);
        const existing: ?u32 = if (bid) |b| self.db.branches.items[b].head_commit else null;
        if ((request.create_branch and existing != null) or (!request.create_branch and existing == null)) return .stale_head;
        const existing_hash = if (existing) |cid| try objects.headHash(a, self.db, cid) else @as(p.Hash, @splat(0));
        if (!p.eql(existing_hash, request.expected)) return .stale_head;
        var batch = try objects.decode(a, request.payload);
        defer batch.db.deinit();
        if (!p.eql(batch.head_hash, request.proposed)) return .unknown_commit;
        // Clone only trusted local state; decoding untrusted data is confined to objects.zig.
        const snapshot = try self.db.serializeToBytes(a);
        var candidate = try db_mod.RepoDb.deserializeFromBytes(self.db.allocator, snapshot);
        candidate.inheritSqliteOrigin(self.db);
        errdefer candidate.deinit();
        const target = try objects.importInto(a, &candidate, &batch);
        const publication_time = if (self.path != null) db_mod.currentUnixTimestampSec() else now;
        if (!current_policy.allowed(cert, request, publication_time)) {
            candidate.deinit();
            return .denied;
        }
        if (!try candidate.compareAndSwapBranchHead(request.branch, existing, target)) return error.ConcurrentUpdate;
        try candidate.setConfig(receipt_key, digest_hex);
        const audit = try audit_mod.Record.encode(a, publication_time, proof, request);
        const audit_key = try std.fmt.allocPrint(a, "p2p.audit.{s}.{s}.{s}", .{ user, device, id });
        try setBytes(&candidate, audit_key, audit);
        if (self.path) |path| try candidate.saveToFile(self.io, path);
        self.db.deinit();
        self.db.* = candidate;
        return .accepted;
    }
    fn rpc(ctx: *anyopaque, a: A, proof: identity.Proof, request: p.Request, now: i64) ![]u8 {
        if (request.operation != .rpc) return error.InvalidMessage;
        const self: *Adapter = @ptrCast(@alignCast(ctx));
        const collab = @import("../collab/root.zig");
        const digest = try request.digest(a);
        try proof.verify(digest, now);
        if (!p.eql(try projectId(self.db), request.project)) return error.WrongProject;
        if (request.payload.len > 256 * 1024) return error.FrameTooLarge;
        const command = std.json.parseFromSliceLeaky(collab.types.Command, a, request.payload, .{ .allocate = .alloc_always }) catch |err|
            return collab.store.json(a, .{ .ok = false, .err = @errorName(err) });
        const device = try hex(a, &proof.certificate.device);
        const user = try hex(a, &proof.certificate.user);
        const id = try hex(a, &request.id);
        const key = try std.fmt.allocPrint(a, "collab.receipt.{s}.{s}.{s}", .{ user, device, id });
        const digest_hex = try hex(a, &digest);
        const Receipt = struct { digest: []const u8, response: []const u8 };
        if (self.db.getConfig(key)) |bytes| {
            const old = try std.json.parseFromSliceLeaky(Receipt, a, bytes, .{});
            if (!std.mem.eql(u8, old.digest, digest_hex)) return collab.store.json(a, .{ .ok = false, .err = "RequestIdCollision" });
            return a.dupe(u8, old.response);
        }
        var count: usize = 0;
        for (self.db.configs.items) |cfg| if (std.mem.startsWith(u8, cfg.name, "collab.receipt.")) {
            count += 1;
        };
        const current_policy = try loadPolicy(ctx, a);
        const is_admin = current_policy.admin(proof.certificate, now);
        if (count >= p.max_objects and collab.types.durableReceipt(command.action) and !is_admin) return error.ReceiptCapacityExceeded;
        if (!collab.types.mutation(command.action)) {
            const result = collab.service.execute(.{ .db = self.db, .allocator = a, .io = self.io, .path = self.path, .policy = current_policy, .proof = proof, .request = request, .now = now, .runtime = self.runtime }, command) catch |err|
                return collab.store.json(a, .{ .ok = false, .err = @errorName(err) });
            return collab.store.json(a, .{ .ok = true, .result = try std.json.parseFromSliceLeaky(std.json.Value, a, result, .{}) });
        }
        // Execute on a private copy: every domain error discards all mutations.
        const snapshot = try self.db.serializeToBytes(a);
        var candidate = try db_mod.RepoDb.deserializeFromBytes(self.db.allocator, snapshot);
        candidate.inheritSqliteOrigin(self.db);
        var transferred = false;
        defer if (!transferred) candidate.deinit();
        const result = collab.service.execute(.{ .db = &candidate, .allocator = a, .io = self.io, .path = self.path, .policy = current_policy, .proof = proof, .request = request, .now = now, .runtime = self.runtime }, command) catch |err|
            return collab.store.json(a, .{ .ok = false, .err = @errorName(err) });
        const response = try collab.store.json(a, .{ .ok = true, .result = try std.json.parseFromSliceLeaky(std.json.Value, a, result, .{}) });
        if (collab.types.mutation(command.action)) {
            var metadata_bytes: usize = 0;
            for (candidate.configs.items) |cfg| if (std.mem.startsWith(u8, cfg.name, "collab.")) {
                metadata_bytes += cfg.path.len;
            };
            if (metadata_bytes > 32 * 1024 * 1024 and !is_admin)
                return collab.store.json(a, .{ .ok = false, .err = "CollaborationCapacityExceeded" });
            if (collab.types.durableReceipt(command.action)) {
                try candidate.setConfig(key, try collab.store.json(a, Receipt{ .digest = digest_hex, .response = response }));
                const evidence = try audit_mod.Record.encode(a, now, proof, request);
                try setBytes(&candidate, try std.fmt.allocPrint(a, "p2p.audit.{s}.{s}.{s}", .{ user, device, id }), evidence);
            }
            if (self.path) |path| try candidate.saveToFile(self.io, path);
            self.db.deinit();
            self.db.* = candidate;
            transferred = true;
        }
        return response;
    }
};

test "host CAS, receipts, revocation and undo preserve dirty work and survive reload" {
    const a = std.testing.allocator;
    var db = try db_mod.RepoDb.initNew(a, ".");
    defer db.deinit();
    try db.editFile(0, "local.txt", "unsaved local work");
    const working = db.worktrees.items[0].working_tree_id;
    const owner = try identity.KeyPair.generateDeterministic(@splat(1));
    const device = try identity.KeyPair.generateDeterministic(@splat(2));
    const cert = try identity.Certificate.issue(owner, device.public_key.toBytes(), 100);
    try initialize(&db, @splat(3), owner.public_key.toBytes());
    try grant(&db, owner, cert.user, .maintainer, "main", 100);
    var remote = try db_mod.RepoDb.initNew(a, ".");
    defer remote.deinit();
    try remote.editFile(0, "remote.txt", "remote change");
    const cid = try remote.commitWorktree(0, "peer", "proposal");
    const bytes = try objects.exportHead(a, &remote, cid);
    defer a.free(bytes);
    var request: p.Request = .{ .project = @splat(3), .id = @splat(4), .operation = .publish, .branch = "main", .expected = @splat(0), .proposed = remote.computeCommitStructuralHash(cid), .payload = bytes };
    var arena: std.heap.ArenaAllocator = .init(a);
    defer arena.deinit();
    var adapter: Adapter = .{ .db = &db, .io = std.testing.io };
    var proof = try identity.Proof.create(.{ .key = device, .certificate = cert }, @splat(7), @splat(8), try request.digest(a));
    try std.testing.expectEqual(p.Status.accepted, try adapter.repository().publish(arena.allocator(), proof, request, 50));
    const count = db.oplog.items.len;
    var audit_count: usize = 0;
    for (db.configs.items) |cfg| if (std.mem.startsWith(u8, cfg.name, "p2p.audit.")) {
        const record = try unhex(arena.allocator(), cfg.path);
        try (try audit_mod.Record.decode(record)).verify();
        audit_count += 1;
    };
    try std.testing.expectEqual(@as(usize, 1), audit_count);
    try std.testing.expectEqual(working, db.worktrees.items[0].working_tree_id);
    try std.testing.expect(db.worktrees.items[0].is_dirty);
    const stored = try db.serializeToBytes(a);
    defer a.free(stored);
    var reloaded = try db_mod.RepoDb.deserializeFromBytes(a, stored);
    defer reloaded.deinit();
    adapter.db = &reloaded;
    try revoke(&reloaded, owner, cert.device, true);
    try std.testing.expectEqual(p.Status.accepted, try adapter.repository().publish(arena.allocator(), proof, request, 50));
    try std.testing.expectEqual(count, reloaded.oplog.items.len);
    _ = try reloaded.undo();
    try std.testing.expectEqual(p.Status.accepted, try adapter.repository().publish(arena.allocator(), proof, request, 50));
    try std.testing.expectEqual(@as(u32, 0), reloaded.branches.items[0].head_commit);
    request.id = @splat(9);
    proof = try identity.Proof.create(.{ .key = device, .certificate = cert }, @splat(7), @splat(8), try request.digest(a));
    try std.testing.expectEqual(p.Status.denied, try adapter.repository().publish(arena.allocator(), proof, request, 50));
}

test "malicious payloads, stale publications and request ID collisions cannot change repository state" {
    const a = std.testing.allocator;
    var db = try db_mod.RepoDb.initNew(a, ".");
    defer db.deinit();
    const owner = try identity.KeyPair.generateDeterministic(@splat(1));
    const device = try identity.KeyPair.generateDeterministic(@splat(2));
    const credentials: identity.Credentials = .{ .key = device, .certificate = try identity.Certificate.issue(owner, device.public_key.toBytes(), 100) };
    try initialize(&db, @splat(3), owner.public_key.toBytes());
    try grant(&db, owner, credentials.certificate.user, .maintainer, "main", 100);
    try grant(&db, owner, credentials.certificate.user, .contributor, "proposals/bob", 100);
    var remote = try db_mod.RepoDb.initNew(a, ".");
    defer remote.deinit();
    try remote.editFile(0, "public.txt", "content");
    const cid = try remote.commitWorktree(0, "peer", "change");
    const payload = try objects.exportHead(a, &remote, cid);
    defer a.free(payload);
    var r: p.Request = .{ .project = @splat(3), .id = @splat(4), .operation = .publish, .branch = "main", .expected = @splat(0), .proposed = remote.computeCommitStructuralHash(cid), .payload = payload };
    var arena: std.heap.ArenaAllocator = .init(a);
    defer arena.deinit();
    var adapter: Adapter = .{ .db = &db, .io = std.testing.io };
    const before = try db.serializeToBytes(a);
    defer a.free(before);
    payload[payload.len - 1] ^= 1;
    var proof = try identity.Proof.create(credentials, @splat(7), @splat(8), try r.digest(a));
    try std.testing.expectError(error.HashMismatch, adapter.repository().publish(arena.allocator(), proof, r, 50));
    const after = try db.serializeToBytes(a);
    defer a.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
    payload[payload.len - 1] ^= 1;
    r.create_branch = true;
    proof = try identity.Proof.create(credentials, @splat(7), @splat(8), try r.digest(a));
    try std.testing.expectEqual(p.Status.stale_head, try adapter.repository().publish(arena.allocator(), proof, r, 50));
    r.branch = "proposals/bob";
    r.create_branch = false;
    proof = try identity.Proof.create(credentials, @splat(7), @splat(8), try r.digest(a));
    try std.testing.expectEqual(p.Status.stale_head, try adapter.repository().publish(arena.allocator(), proof, r, 50));
    r.create_branch = true;
    proof = try identity.Proof.create(credentials, @splat(7), @splat(8), try r.digest(a));
    try std.testing.expectEqual(p.Status.accepted, try adapter.repository().publish(arena.allocator(), proof, r, 50));
    r.proposed = @splat(9);
    proof = try identity.Proof.create(credentials, @splat(7), @splat(8), try r.digest(a));
    try std.testing.expectEqual(p.Status.request_id_collision, try adapter.repository().publish(arena.allocator(), proof, r, 50));
    try std.testing.expectEqual(@as(usize, 1), db.oplog.items.len);
}
