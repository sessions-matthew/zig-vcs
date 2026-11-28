//! Portable signed publication evidence, retained independently of ordinary undo.
const std = @import("std");
const p = @import("protocol.zig");
const identity = @import("identity.zig");
pub const Record = struct {
    accepted_at: i64,
    proof: identity.Proof,
    commitment: []const u8,
    pub fn encode(a: std.mem.Allocator, now: i64, proof: identity.Proof, request: p.Request) ![]u8 {
        var e: p.Encoder = .{ .allocator = a };
        errdefer e.deinit();
        try e.fixed("ZVCAUD01");
        try e.int(i64, now);
        try proof.encode(&e);
        const summary = try request.commitment(a);
        defer a.free(summary);
        try e.bytes(summary);
        return e.owned();
    }
    pub fn decode(bytes: []const u8) !Record {
        var d: p.Decoder = .{ .data = bytes };
        if (!std.mem.eql(u8, try d.fixed(8), "ZVCAUD01")) return error.InvalidAudit;
        const now = try d.int(i64);
        const cert = identity.Certificate.decode(try d.array(identity.Certificate.encoded_length));
        const sig = try d.array(64);
        const endpoint = try d.array(32);
        const nonce = try d.array(32);
        const summary = try d.bytes(1024);
        try d.end();
        const request = try p.Request.decode(summary);
        if ((request.operation != .publish and request.operation != .rpc) or request.payload.len != 32) return error.InvalidAudit;
        return .{ .accepted_at = now, .proof = .{ .certificate = cert, .signature = sig, .endpoint = endpoint, .nonce = nonce }, .commitment = summary };
    }
    pub fn verify(self: Record) !void {
        try self.proof.verify(p.commitmentDigest(self.commitment), self.accepted_at);
    }
};
