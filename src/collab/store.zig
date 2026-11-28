//! Dedicated typed records and a hash-chained event journal, committed in the VCS DB.
//! The config table is the physical key/value backend; code undo never rewinds it.
const std = @import("std");
const RepoDb = @import("../storage/repo_db.zig").RepoDb;
const p = @import("../p2p/protocol.zig");
const t = @import("types.zig");
pub const Store = struct {
    db: *RepoDb,
    allocator: std.mem.Allocator,
    pub fn key(self: Store, kind: []const u8, id: []const u8) ![]u8 {
        if (!t.validId(id)) return error.InvalidCollaborationId;
        return std.fmt.allocPrint(self.allocator, "collab.{s}.{s}", .{ kind, id });
    }
    pub fn get(self: Store, comptime T: type, kind: []const u8, id: []const u8) !?T {
        const k = try self.key(kind, id);
        defer self.allocator.free(k);
        const bytes = self.db.getConfig(k) orelse return null;
        return try std.json.parseFromSliceLeaky(T, self.allocator, bytes, .{ .allocate = .alloc_always });
    }
    pub fn put(self: Store, kind: []const u8, id: []const u8, value: anytype) !void {
        const k = try self.key(kind, id);
        defer self.allocator.free(k);
        const bytes = try json(self.allocator, value);
        defer self.allocator.free(bytes);
        try self.db.setConfig(k, bytes);
    }
    pub fn list(self: Store, comptime T: type, kind: []const u8) ![]T {
        const prefix = try std.fmt.allocPrint(self.allocator, "collab.{s}.", .{kind});
        defer self.allocator.free(prefix);
        var records: std.ArrayList(T) = .empty;
        for (self.db.configs.items) |cfg| if (std.mem.startsWith(u8, cfg.name, prefix)) {
            try records.append(self.allocator, try std.json.parseFromSliceLeaky(T, self.allocator, cfg.path, .{ .allocate = .alloc_always }));
        };
        return records.toOwnedSlice(self.allocator);
    }
    pub fn Page(comptime T: type) type {
        return struct { items: []T, cursor: u64, latest: u64 };
    }
    /// Stable ordinal cursor within one record kind; unrelated local config deletion
    /// cannot skip records. Domain records are updated in place and never removed.
    pub fn page(self: Store, comptime T: type, kind: []const u8, cursor: u64, limit: u32) !Page(T) {
        const prefix = try std.fmt.allocPrint(self.allocator, "collab.{s}.", .{kind});
        defer self.allocator.free(prefix);
        var items: std.ArrayList(T) = .empty;
        var ordinal: u64 = 0;
        var next = cursor;
        for (self.db.configs.items) |cfg| if (std.mem.startsWith(u8, cfg.name, prefix)) {
            if (ordinal >= cursor and items.items.len < limit) {
                try items.append(self.allocator, try std.json.parseFromSliceLeaky(T, self.allocator, cfg.path, .{ .allocate = .alloc_always }));
                next = ordinal + 1;
            }
            ordinal += 1;
        };
        if (cursor > ordinal) return error.InvalidCursor;
        return .{ .items = try items.toOwnedSlice(self.allocator), .cursor = next, .latest = ordinal };
    }
    pub fn sequence(self: Store) !u64 {
        return std.fmt.parseInt(u64, self.db.getConfig("collab.sequence") orelse "0", 10);
    }
    pub fn append(self: Store, actor: []const u8, device: []const u8, now: i64, action: t.Action, entity: []const u8, branch: []const u8, admin_only: bool, body: []const u8, request: []const u8) !t.Event {
        return self.appendEvidence(actor, device, now, action, entity, branch, admin_only, body, request, "", "", "");
    }
    pub fn appendEvidence(self: Store, actor: []const u8, device: []const u8, now: i64, action: t.Action, entity: []const u8, branch: []const u8, admin_only: bool, body: []const u8, request: []const u8, command: []const u8, commitment: []const u8, proof: []const u8) !t.Event {
        const n = try std.math.add(u64, try self.sequence(), 1);
        if (n > 100000) return error.EventCapacityExceeded;
        var event: t.Event = .{ .sequence = n, .previous = try self.allocator.dupe(u8, self.db.getConfig("collab.tip") orelse ""), .actor = actor, .device = device, .at = now, .action = action, .entity = entity, .branch = branch, .admin_only = admin_only, .body = body, .request = request, .command = command, .commitment = commitment, .proof = proof };
        const unsigned = try json(self.allocator, event);
        defer self.allocator.free(unsigned);
        event.hash = try p.hex(self.allocator, &p.hash(unsigned));
        const id = try std.fmt.allocPrint(self.allocator, "{d:0>20}", .{n});
        defer self.allocator.free(id);
        const key_name = try self.key("event", id);
        defer self.allocator.free(key_name);
        if (self.db.getConfig(key_name) != null) return error.EventAlreadyExists;
        try self.put("event", id, event);
        try self.db.setConfig("collab.sequence", try std.fmt.allocPrint(self.allocator, "{d}", .{n}));
        try self.db.setConfig("collab.tip", event.hash);
        return event;
    }
    pub fn verifyEvents(self: Store) !void {
        var previous: []const u8 = "";
        const count = try self.sequence();
        var n: u64 = 1;
        while (n <= count) : (n += 1) {
            const id = try std.fmt.allocPrint(self.allocator, "{d:0>20}", .{n});
            var event = (try self.get(t.Event, "event", id)) orelse return error.MissingEvent;
            if (event.sequence != n or !std.mem.eql(u8, event.previous, previous)) return error.InvalidEventChain;
            const claimed = event.hash;
            event.hash = "";
            const bytes = try json(self.allocator, event);
            if (!p.eql(try p.parseHash(claimed), p.hash(bytes))) return error.InvalidEventChain;
            const project = if (event.proof.len != 0) try verifyEvidence(self.allocator, event) else try verifyRotation(self.allocator, event);
            if (!p.eql(project, try p.parseHash(self.db.getConfig("p2p.project") orelse return error.ProjectNotInitialized))) return error.InvalidEventEvidence;
            previous = claimed;
        }
        if (!std.mem.eql(u8, previous, self.db.getConfig("collab.tip") orelse "")) return error.InvalidEventChain;
        var event_cfg_count: u64 = 0;
        for (self.db.configs.items) |cfg| {
            if (std.mem.startsWith(u8, cfg.name, "collab.event.")) event_cfg_count += 1;
        }
        if (event_cfg_count != count) return error.InvalidEventChain;
    }
};
pub fn verifyEvidence(a: std.mem.Allocator, event: t.Event) !p.Hash {
    const bytes = try p.unhex(a, event.proof);
    defer a.free(bytes);
    var decoder: p.Decoder = .{ .data = bytes };
    const identity = @import("../p2p/identity.zig");
    const proof: identity.Proof = .{ .certificate = identity.Certificate.decode(try decoder.array(identity.Certificate.encoded_length)), .signature = try decoder.array(64), .endpoint = try decoder.array(32), .nonce = try decoder.array(32) };
    try decoder.end();
    const commitment = try p.unhex(a, event.commitment);
    defer a.free(commitment);
    const request = try p.Request.decode(commitment);
    if (request.operation != .rpc or request.payload.len != 32 or !p.eql(request.payload[0..32].*, p.hash(event.command))) return error.InvalidEventEvidence;
    const digest = p.commitmentDigest(commitment);
    if (!p.eql(digest, try p.parseHash(event.request)) or !p.eql(proof.certificate.user, try p.parseHash(event.actor)) or !p.eql(proof.certificate.device, try p.parseHash(event.device))) return error.InvalidEventEvidence;
    const command = try std.json.parseFromSlice(t.Command, a, event.command, .{});
    defer command.deinit();
    if (command.value.action != event.action) return error.InvalidEventEvidence;
    try proof.verify(digest, event.at);
    return request.project;
}
pub fn verifyRotation(a: std.mem.Allocator, event: t.Event) !p.Hash {
    if (event.action != .owner_rotate or event.device.len != 0) return error.InvalidEventEvidence;
    const Record = struct { message: []const u8, old_signature: [64]u8, new_signature: [64]u8 };
    const record = try std.json.parseFromSlice(Record, a, event.body, .{});
    defer record.deinit();
    const value = record.value;
    var fields = std.mem.splitScalar(u8, value.message, ':');
    if (!std.mem.eql(u8, fields.next() orelse "", "ZVCROT01")) return error.InvalidEventEvidence;
    const project = try p.parseHash(fields.next() orelse "");
    const old = try p.parseHash(fields.next() orelse "");
    const next = try p.parseHash(fields.next() orelse "");
    const sequence = try std.fmt.parseInt(u64, fields.next() orelse "", 10);
    if (fields.next() != null or sequence != event.sequence or !p.eql(old, try p.parseHash(event.actor)) or !p.eql(p.hash(value.message), try p.parseHash(event.request))) return error.InvalidEventEvidence;
    const Ed = @import("../p2p/identity.zig").Ed25519;
    try Ed.Signature.fromBytes(value.old_signature).verifyStrict(value.message, try Ed.PublicKey.fromBytes(old));
    try Ed.Signature.fromBytes(value.new_signature).verifyStrict(value.message, try Ed.PublicKey.fromBytes(next));
    return project;
}
pub fn json(a: std.mem.Allocator, value: anytype) ![]u8 {
    return std.json.Stringify.valueAlloc(a, value, .{});
}
pub fn requireDirectWrite(a: std.mem.Allocator, db: *RepoDb, branch: []const u8) !void {
    const s: Store = .{ .db = db, .allocator = a };
    const policy = (try s.get(t.ProjectPolicy, "policy", "project")) orelse return;
    for (policy.protected_branches) |name| if (std.mem.eql(u8, name, branch)) return error.ProposalRequired;
}
