//! One authenticated request per fresh challenge, with no repository access before proof.
const std = @import("std");
const p = @import("protocol.zig");
const identity = @import("identity.zig");
const Repository = @import("repository.zig").Repository;
pub const Challenge = struct {
    project: p.Hash,
    endpoint: p.Hash,
    nonce: p.Hash,
    pub fn encode(self: Challenge) [104]u8 {
        var out: [104]u8 = undefined;
        out[0..8].* = "ZVCHLO01".*;
        out[8..40].* = self.project;
        out[40..72].* = self.endpoint;
        out[72..104].* = self.nonce;
        return out;
    }
    pub fn decode(bytes: []const u8) !Challenge {
        if (bytes.len != 104 or !std.mem.eql(u8, bytes[0..8], "ZVCHLO01")) return error.InvalidChallenge;
        return .{ .project = bytes[8..40].*, .endpoint = bytes[40..72].*, .nonce = bytes[72..104].* };
    }
};
pub fn envelope(a: std.mem.Allocator, challenge: Challenge, credentials: identity.Credentials, request: p.Request) ![]u8 {
    if (!p.eql(challenge.project, request.project)) return error.WrongProject;
    const bytes = try request.encode(a);
    defer a.free(bytes);
    const signature = try identity.signCertifiedRequest(credentials, challenge.endpoint, challenge.nonce, try request.digest(a));
    var e: p.Encoder = .{ .allocator = a };
    errdefer e.deinit();
    try e.fixed(&credentials.certificate.encode());
    try e.fixed(&signature);
    try e.fixed(bytes);
    return e.owned();
}
pub const Verified = struct { proof: identity.Proof, request: p.Request };
pub fn verify(challenge: Challenge, bytes: []const u8, now: i64) !Verified {
    if (bytes.len > p.max_frame) return error.FrameTooLarge;
    var d: p.Decoder = .{ .data = bytes };
    const cert = identity.Certificate.decode(try d.array(identity.Certificate.encoded_length));
    const signature = try d.array(64);
    const request_bytes = try d.fixed(bytes.len - d.pos);
    const request = try p.Request.decode(request_bytes);
    // The commitment is bounded to metadata and a payload hash; no repository is touched.
    var buffer: [1024]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buffer);
    const proof: identity.Proof = .{ .certificate = cert, .signature = signature, .endpoint = challenge.endpoint, .nonce = challenge.nonce };
    try proof.verify(try request.digest(fba.allocator()), now);
    if (!p.eql(request.project, challenge.project)) return error.WrongProject;
    return .{ .proof = proof, .request = request };
}
pub fn dispatch(a: std.mem.Allocator, repo: Repository, verified: Verified, now: i64) ![]u8 {
    const request = verified.request;
    var status: p.Status = .accepted;
    var payload: []const u8 = &.{};
    if (request.operation == .fetch) {
        const policy = try repo.getPolicy(a);
        if (!policy.allowed(verified.proof.certificate, request, now)) status = .denied else payload = try repo.fetch(a, request.branch);
    } else if (request.operation == .rpc) {
        payload = try repo.rpc(a, verified.proof, request, now);
    } else status = try repo.publish(a, verified.proof, request, now);
    var e: p.Encoder = .{ .allocator = a };
    errdefer e.deinit();
    try e.int(u8, @backingInt(status));
    try e.fixed(payload);
    return e.owned();
}
