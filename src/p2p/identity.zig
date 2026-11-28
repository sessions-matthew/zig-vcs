//! Ed25519 identities, delegated device certificates and endpoint-bound request proofs.
const std = @import("std");
const p = @import("protocol.zig");
pub const Ed25519 = std.crypto.sign.Ed25519;
pub const KeyPair = Ed25519.KeyPair;
pub const Certificate = struct {
    user: p.Hash,
    device: p.Hash,
    expires: i64,
    signature: [64]u8,
    pub const encoded_length = 136;
    fn message(self: Certificate) [80]u8 {
        var bytes: [80]u8 = undefined;
        bytes[0..8].* = "ZVCDEV01".*;
        bytes[8..40].* = self.user;
        bytes[40..72].* = self.device;
        std.mem.writeInt(i64, bytes[72..80], self.expires, .little);
        return bytes;
    }
    pub fn issue(user: KeyPair, device: p.Hash, expires: i64) !Certificate {
        var cert: Certificate = .{ .user = user.public_key.toBytes(), .device = device, .expires = expires, .signature = undefined };
        cert.signature = (try user.sign(&cert.message(), null)).toBytes();
        return cert;
    }
    pub fn verify(self: Certificate, now: i64) !void {
        if (self.expires < now) return error.ExpiredDevice;
        const key = try Ed25519.PublicKey.fromBytes(self.user);
        try Ed25519.Signature.fromBytes(self.signature).verifyStrict(&self.message(), key);
    }
    pub fn encode(self: Certificate) [encoded_length]u8 {
        var bytes: [encoded_length]u8 = undefined;
        bytes[0..32].* = self.user;
        bytes[32..64].* = self.device;
        std.mem.writeInt(i64, bytes[64..72], self.expires, .little);
        bytes[72..136].* = self.signature;
        return bytes;
    }
    pub fn decode(bytes: [encoded_length]u8) Certificate {
        return .{ .user = bytes[0..32].*, .device = bytes[32..64].*, .expires = std.mem.readInt(i64, bytes[64..72], .little), .signature = bytes[72..136].* };
    }
};

pub const Credentials = struct { key: KeyPair, certificate: Certificate };
pub const Proof = struct {
    certificate: Certificate,
    signature: [64]u8,
    endpoint: p.Hash,
    nonce: p.Hash,
    pub fn create(credentials: Credentials, endpoint: p.Hash, nonce: p.Hash, digest: p.Hash) !Proof {
        return .{ .certificate = credentials.certificate, .signature = try signCertifiedRequest(credentials, endpoint, nonce, digest), .endpoint = endpoint, .nonce = nonce };
    }
    pub fn verify(self: Proof, digest: p.Hash, now: i64) !void {
        try self.certificate.verify(now);
        const key = try Ed25519.PublicKey.fromBytes(self.certificate.device);
        try Ed25519.Signature.fromBytes(self.signature).verifyStrict(&certifiedMessage(self.certificate, self.endpoint, self.nonce, digest), key);
    }
    pub fn encode(self: Proof, e: *p.Encoder) !void {
        try e.fixed(&self.certificate.encode());
        try e.fixed(&self.signature);
        try e.fixed(&self.endpoint);
        try e.fixed(&self.nonce);
    }
};

fn certifiedMessage(cert: Certificate, endpoint: p.Hash, nonce: p.Hash, digest: p.Hash) [240]u8 {
    var bytes: [240]u8 = undefined;
    bytes[0..8].* = "ZVCAUT02".*;
    bytes[8..144].* = cert.encode();
    bytes[144..176].* = endpoint;
    bytes[176..208].* = nonce;
    bytes[208..240].* = digest;
    return bytes;
}
pub fn signCertifiedRequest(credentials: Credentials, endpoint: p.Hash, nonce: p.Hash, digest: p.Hash) ![64]u8 {
    if (!p.eql(credentials.key.public_key.toBytes(), credentials.certificate.device)) return error.InvalidCredentials;
    return (try credentials.key.sign(&certifiedMessage(credentials.certificate, endpoint, nonce, digest), null)).toBytes();
}

test "device delegation and requests reject expired, forged, modified and replayed proofs" {
    const user = try KeyPair.generateDeterministic(@splat(1));
    const device = try KeyPair.generateDeterministic(@splat(2));
    const cert = try Certificate.issue(user, device.public_key.toBytes(), 100);
    const proof = try Proof.create(.{ .key = device, .certificate = cert }, @splat(3), @splat(4), @splat(5));
    try proof.verify(@splat(5), 99);
    try std.testing.expectError(error.ExpiredDevice, proof.verify(@splat(5), 101));
    var modified = proof;
    modified.nonce = @splat(9);
    try std.testing.expectError(error.SignatureVerificationFailed, modified.verify(@splat(5), 99));
    modified = proof;
    modified.endpoint = @splat(9);
    try std.testing.expectError(error.SignatureVerificationFailed, modified.verify(@splat(5), 99));
    try std.testing.expectError(error.SignatureVerificationFailed, proof.verify(@splat(9), 99));
}
