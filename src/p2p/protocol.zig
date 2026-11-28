//! Bounded, canonical wire format. This module has no repository or transport dependency.
const std = @import("std");
pub const Hash = [32]u8;
pub const version: u16 = 3;
pub const alpn = "zig-vcs/p2p/3";
pub const max_frame = 16 * 1024 * 1024;
pub const max_branch = 128;
pub const max_objects = 10000;
pub const Operation = enum(u8) { fetch = 1, publish = 2, rpc = 3 };
pub const Status = enum(u8) { accepted, denied, stale_head, unknown_commit, request_id_collision, invalid_request, repository_busy };
pub const Opener = struct {
    project: Hash,
    pub fn encode(self: Opener) [40]u8 {
        var bytes: [40]u8 = undefined;
        bytes[0..8].* = "ZVCOPEN3".*;
        bytes[8..40].* = self.project;
        return bytes;
    }
    pub fn decode(bytes: []const u8) !Opener {
        if (bytes.len != 40 or !std.mem.eql(u8, bytes[0..8], "ZVCOPEN3")) return error.InvalidMessage;
        return .{ .project = bytes[8..40].* };
    }
};

pub const Encoder = struct {
    allocator: std.mem.Allocator,
    limit: usize = max_frame,
    data: std.ArrayList(u8) = .empty,
    pub fn deinit(self: *Encoder) void {
        self.data.deinit(self.allocator);
    }
    pub fn fixed(self: *Encoder, value: []const u8) !void {
        if (value.len > self.limit -| self.data.items.len) return error.FrameTooLarge;
        try self.data.appendSlice(self.allocator, value);
    }
    pub fn int(self: *Encoder, comptime T: type, value: T) !void {
        var buf: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &buf, value, .little);
        try self.fixed(&buf);
    }
    pub fn bytes(self: *Encoder, value: []const u8) !void {
        if (value.len > self.limit) return error.FrameTooLarge;
        try self.int(u32, @intCast(value.len));
        try self.fixed(value);
    }
    pub fn owned(self: *Encoder) ![]u8 {
        return self.data.toOwnedSlice(self.allocator);
    }
};

pub const Decoder = struct {
    data: []const u8,
    pos: usize = 0,
    pub fn fixed(self: *Decoder, n: usize) ![]const u8 {
        if (n > self.data.len -| self.pos) return error.TruncatedMessage;
        const result = self.data[self.pos..][0..n];
        self.pos += n;
        return result;
    }
    pub fn array(self: *Decoder, comptime n: usize) ![n]u8 {
        return (try self.fixed(n))[0..n].*;
    }
    pub fn int(self: *Decoder, comptime T: type) !T {
        return std.mem.readInt(T, (try self.fixed(@sizeOf(T)))[0..@sizeOf(T)], .little);
    }
    pub fn bytes(self: *Decoder, limit: usize) ![]const u8 {
        const n = try self.int(u32);
        if (n > limit) return error.FrameTooLarge;
        return self.fixed(n);
    }
    pub fn end(self: Decoder) !void {
        if (self.pos != self.data.len) return error.TrailingData;
    }
};

pub fn validBranch(branch: []const u8) bool {
    if (branch.len == 0 or branch.len > max_branch) return false;
    for (branch) |b| if (!(std.ascii.isAlphanumeric(b) or b == '/' or b == '-' or b == '_' or b == '.')) return false;
    return !std.mem.containsAtLeast(u8, branch, 1, "..") and branch[0] != '/' and branch[branch.len - 1] != '/';
}

pub const Request = struct {
    project: Hash,
    id: [16]u8,
    operation: Operation,
    create_branch: bool = false,
    branch: []const u8,
    expected: Hash,
    proposed: Hash,
    payload: []const u8 = &.{},
    pub fn encode(self: Request, allocator: std.mem.Allocator) ![]u8 {
        if (!validBranch(self.branch)) return error.InvalidBranch;
        var e: Encoder = .{ .allocator = allocator };
        errdefer e.deinit();
        try e.fixed("ZVCP");
        try e.int(u16, version);
        try e.fixed(&self.project);
        try e.fixed(&self.id);
        try e.int(u8, @backingInt(self.operation));
        try e.int(u8, @intFromBool(self.create_branch));
        try e.bytes(self.branch);
        try e.fixed(&self.expected);
        try e.fixed(&self.proposed);
        try e.bytes(self.payload);
        return e.owned();
    }
    pub fn decode(data: []const u8) !Request {
        if (data.len > max_frame) return error.FrameTooLarge;
        var d: Decoder = .{ .data = data };
        if (!std.mem.eql(u8, try d.fixed(4), "ZVCP")) return error.InvalidMessage;
        if (try d.int(u16) != version) return error.UnsupportedVersion;
        const project = try d.array(32);
        const id = try d.array(16);
        const operation = std.enums.fromInt(Operation, try d.int(u8)) orelse return error.InvalidMessage;
        const creation = try d.int(u8);
        if (creation > 1) return error.InvalidMessage;
        const branch = try d.bytes(max_branch);
        if (!validBranch(branch)) return error.InvalidBranch;
        const expected = try d.array(32);
        const proposed = try d.array(32);
        const payload = try d.bytes(max_frame);
        try d.end();
        if (operation == .fetch and payload.len != 0) return error.InvalidMessage;
        return .{ .project = project, .id = id, .operation = operation, .create_branch = creation == 1, .branch = branch, .expected = expected, .proposed = proposed, .payload = payload };
    }
    pub fn digest(self: Request, allocator: std.mem.Allocator) !Hash {
        const bytes = try self.commitment(allocator);
        defer allocator.free(bytes);
        return commitmentDigest(bytes);
    }
    /// Small signed commitment: metadata plus payload hash, suitable for durable audit.
    pub fn commitment(self: Request, allocator: std.mem.Allocator) ![]u8 {
        const payload_hash = hash(self.payload);
        var summary = self;
        summary.payload = &payload_hash;
        return summary.encode(allocator);
    }
};

pub fn commitmentDigest(bytes: []const u8) Hash {
    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update("ZVCCOM01");
    hasher.update(bytes);
    var out: Hash = undefined;
    hasher.final(&out);
    return out;
}

pub fn hash(bytes: []const u8) Hash {
    var out: Hash = undefined;
    std.crypto.hash.Blake3.hash(bytes, &out, .{});
    return out;
}
pub fn eql(a: Hash, b: Hash) bool {
    return std.mem.eql(u8, &a, &b);
}

pub fn hex(a: std.mem.Allocator, bytes: []const u8) ![]u8 {
    const out = try a.alloc(u8, bytes.len * 2);
    const alphabet = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = alphabet[b >> 4];
        out[i * 2 + 1] = alphabet[b & 15];
    }
    return out;
}
fn isLowerHex(bytes: []const u8) bool {
    for (bytes) |ch| {
        if (!((ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f'))) return false;
    }
    return true;
}
pub fn unhex(a: std.mem.Allocator, bytes: []const u8) ![]u8 {
    if (bytes.len % 2 != 0 or !isLowerHex(bytes)) return error.InvalidHex;
    const out = try a.alloc(u8, bytes.len / 2);
    errdefer a.free(out);
    _ = try std.fmt.hexToBytes(out, bytes);
    return out;
}
pub fn parseHash(bytes: []const u8) !Hash {
    if (bytes.len != 64 or !isLowerHex(bytes)) return error.InvalidHex;
    var out: Hash = undefined;
    _ = try std.fmt.hexToBytes(&out, bytes);
    return out;
}

test "wire decoding rejects every truncation, trailing data, oversized lengths and versions" {
    const a = std.testing.allocator;
    const request: Request = .{ .project = @splat(1), .id = @splat(2), .operation = .publish, .branch = "main", .expected = @splat(3), .proposed = @splat(4) };
    const encoded = try request.encode(a);
    defer a.free(encoded);
    for (0..encoded.len) |n| try std.testing.expectError(error.TruncatedMessage, Request.decode(encoded[0..n]));
    const decoded = try Request.decode(encoded);
    try std.testing.expectEqualDeep(request, decoded);
    const extra = try std.mem.concat(a, u8, &.{ encoded, "x" });
    defer a.free(extra);
    try std.testing.expectError(error.TrailingData, Request.decode(extra));
    encoded[4] = 99;
    try std.testing.expectError(error.UnsupportedVersion, Request.decode(encoded));
    var d: Decoder = .{ .data = &.{ 255, 255, 255, 255 } };
    try std.testing.expectError(error.FrameTooLarge, d.bytes(128));
}
