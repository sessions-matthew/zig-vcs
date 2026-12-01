//! Signed project membership. No Iroh, filesystem or RepoDb dependency.
const std = @import("std");
const p = @import("protocol.zig");
const identity = @import("identity.zig");
pub const Role = enum(u8) { reader, contributor, maintainer, admin, seed };
pub const Grant = struct {
    project: p.Hash,
    user: p.Hash,
    role: Role,
    branch: []const u8,
    expires: i64,
    signature: [64]u8 = undefined,
    pub fn message(self: Grant, a: std.mem.Allocator) ![]u8 {
        if (!p.validBranch(self.branch)) return error.InvalidBranch;
        var e: p.Encoder = .{ .allocator = a };
        errdefer e.deinit();
        try e.fixed("ZVCGRT01");
        try e.fixed(&self.project);
        try e.fixed(&self.user);
        try e.int(u8, @backingInt(self.role));
        try e.bytes(self.branch);
        try e.int(i64, self.expires);
        return e.owned();
    }
    pub fn sign(self: *Grant, a: std.mem.Allocator, owner: identity.KeyPair) !void {
        const bytes = try self.message(a);
        defer a.free(bytes);
        self.signature = (try owner.sign(bytes, null)).toBytes();
    }
    pub fn verify(self: Grant, a: std.mem.Allocator, owner: p.Hash) !void {
        const bytes = try self.message(a);
        defer a.free(bytes);
        try identity.Ed25519.Signature.fromBytes(self.signature).verifyStrict(bytes, try identity.Ed25519.PublicKey.fromBytes(owner));
    }
    pub fn encode(self: Grant, a: std.mem.Allocator) ![]u8 {
        var e: p.Encoder = .{ .allocator = a };
        errdefer e.deinit();
        const bytes = try self.message(a);
        defer a.free(bytes);
        try e.fixed(bytes);
        try e.fixed(&self.signature);
        return e.owned();
    }
    pub fn decode(bytes: []const u8) !Grant {
        var d: p.Decoder = .{ .data = bytes };
        if (!std.mem.eql(u8, try d.fixed(8), "ZVCGRT01")) return error.InvalidGrant;
        const project = try d.array(32);
        const user = try d.array(32);
        const role = std.enums.fromInt(Role, try d.int(u8)) orelse return error.InvalidGrant;
        const branch = try d.bytes(p.max_branch);
        const expires = try d.int(i64);
        const signature = try d.array(64);
        try d.end();
        if (!p.validBranch(branch)) return error.InvalidBranch;
        return .{ .project = project, .user = user, .role = role, .branch = branch, .expires = expires, .signature = signature };
    }
};

pub const Policy = struct {
    project: p.Hash,
    owner: p.Hash,
    fresh_until: i64,
    grants: []const Grant,
    owner_keys: []const p.Hash = &.{},
    revoked_users: []const p.Hash = &.{},
    revoked_devices: []const p.Hash = &.{},
    public_read: bool = false,
    pub fn isOwner(self: Policy, u: p.Hash) bool {
        for (self.revoked_users) |ru| if (p.eql(ru, u)) return false;
        if (p.eql(u, self.owner)) return true;
        for (self.owner_keys) |ok| if (p.eql(ok, u)) return true;
        return false;
    }
    pub fn verifyGrant(self: Policy, a: std.mem.Allocator, g: Grant) !void {
        if (g.verify(a, self.owner)) |_| return else |_| {}
        for (self.owner_keys) |ok| {
            var revoked = false;
            for (self.revoked_users) |ru| if (p.eql(ru, ok)) {
                revoked = true;
                break;
            };
            if (revoked) continue;
            if (g.verify(a, ok)) |_| return else |_| {}
        }
        return error.SignatureVerificationFailed;
    }
    pub fn live(self: Policy, cert: identity.Certificate, now: i64) bool {
        if (now > self.fresh_until or now > cert.expires) return false;
        for (self.revoked_users) |u| if (p.eql(u, cert.user)) return false;
        for (self.revoked_devices) |d| if (p.eql(d, cert.device)) return false;
        return true;
    }
    pub fn admin(self: Policy, cert: identity.Certificate, now: i64) bool {
        if (!self.live(cert, now)) return false;
        if (self.isOwner(cert.user)) return true;
        for (self.grants) |g| if (p.eql(g.project, self.project) and p.eql(g.user, cert.user) and g.role == .admin and std.mem.eql(u8, g.branch, "project") and now <= g.expires) return true;
        return false;
    }
    pub fn member(self: Policy, cert: identity.Certificate, now: i64) bool {
        if (!self.live(cert, now)) return false;
        if (self.public_read) return true;
        if (self.admin(cert, now)) return true;
        for (self.grants) |g| if (p.eql(g.project, self.project) and p.eql(g.user, cert.user) and now <= g.expires) return true;
        return false;
    }
    pub fn allowed(self: Policy, cert: identity.Certificate, request: p.Request, now: i64) bool {
        if (!p.eql(self.project, request.project) or !self.live(cert, now)) return false;
        if (self.public_read and request.operation == .fetch) return true;
        if (self.admin(cert, now) and request.operation == .fetch) return true;
        for (self.grants) |g| {
            if (request.operation == .fetch and g.role == .seed and std.mem.eql(u8, g.branch, "project") and p.eql(g.user, cert.user) and p.eql(g.project, self.project) and now <= g.expires) return true;
            if (!p.eql(g.project, self.project) or !p.eql(g.user, cert.user) or now > g.expires) continue;
            const branch_matches = std.mem.eql(u8, g.branch, "project") or std.mem.eql(u8, g.branch, request.branch);
            if (!branch_matches) continue;
            if (request.operation == .fetch and g.role != .seed) return true;
            if (request.operation == .publish) {
                if (g.role == .maintainer) return true;
                if (g.role == .contributor and std.mem.startsWith(u8, request.branch, "proposals/")) return true;
            }
        }
        return false;
    }
};

test "signed roles enforce repository, branch, expiry and revocation boundaries" {
    const a = std.testing.allocator;
    const owner = try identity.KeyPair.generateDeterministic(@splat(1));
    const device = try identity.KeyPair.generateDeterministic(@splat(2));
    const cert = try identity.Certificate.issue(owner, device.public_key.toBytes(), 100);
    var grants = [_]Grant{
        .{ .project = @splat(3), .user = cert.user, .role = .reader, .branch = "main", .expires = 90 },
        .{ .project = @splat(3), .user = cert.user, .role = .contributor, .branch = "proposals/bob", .expires = 90 },
    };
    for (&grants) |*g| {
        try g.sign(a, owner);
        try g.verify(a, owner.public_key.toBytes());
    }
    var pol: Policy = .{ .project = @splat(3), .owner = owner.public_key.toBytes(), .fresh_until = 80, .grants = &grants };
    var r: p.Request = .{ .project = @splat(3), .id = @splat(4), .operation = .fetch, .branch = "main", .expected = @splat(0), .proposed = @splat(0) };
    try std.testing.expect(pol.allowed(cert, r, 50));
    r.operation = .publish;
    try std.testing.expect(!pol.allowed(cert, r, 50));
    r.branch = "proposals/bob";
    try std.testing.expect(pol.allowed(cert, r, 50));
    r.branch = "proposals/alice";
    try std.testing.expect(!pol.allowed(cert, r, 50));
    r.branch = "proposals/bob";
    r.project = @splat(9);
    try std.testing.expect(!pol.allowed(cert, r, 50));
    r.project = @splat(3);
    try std.testing.expect(!pol.allowed(cert, r, 81));
    pol.fresh_until = 200;
    try std.testing.expect(!pol.allowed(cert, r, 91));
    pol.revoked_devices = &.{cert.device};
    try std.testing.expect(!pol.allowed(cert, r, 50));
    pol.revoked_devices = &.{};
    pol.revoked_users = &.{cert.user};
    try std.testing.expect(!pol.allowed(cert, r, 50));
    grants[0].role = .maintainer;
    try std.testing.expectError(error.SignatureVerificationFailed, grants[0].verify(a, owner.public_key.toBytes()));
}
