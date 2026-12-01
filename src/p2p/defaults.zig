//! User-owned defaults. Secrets remain outside every repository checkout.
const std = @import("std");
const identity = @import("identity.zig");
const keys = @import("cli.zig");
const A = std.mem.Allocator;
fn environment(name: [:0]const u8) ?[]const u8 {
    const value = std.c.getenv(name) orelse return null;
    const text = std.mem.span(value);
    return if (text.len != 0) text else null;
}
pub fn rootPath(a: A) ![]u8 {
    const path = if (environment("ZIG_VCS_HOME")) |configured|
        try a.dupe(u8, configured)
    else if (environment("XDG_CONFIG_HOME")) |config|
        try std.fs.path.join(a, &.{ config, "zig-vcs" })
    else
        try std.fs.path.join(a, &.{ environment("HOME") orelse return error.HomeDirectoryNotFound, ".config", "zig-vcs" });
    errdefer a.free(path);
    if (!std.fs.path.isAbsolute(path)) return error.InvalidPeerHome;
    return path;
}
pub fn privateDirectory(a: A, io: std.Io, path: []const u8) ![:0]u8 {
    _ = try std.Io.Dir.cwd().createDirPathStatus(io, path, .fromMode(0o700));
    return std.Io.Dir.cwd().realPathFileAlloc(io, path, a);
}
pub const Defaults = struct {
    root: []const u8,
    pub fn hasUserKey(self: Defaults, a: A, io: std.Io) bool {
        const path = std.fs.path.join(a, &.{ self.root, "user.key" }) catch return false;
        defer a.free(path);
        const f = std.Io.Dir.cwd().openFile(io, path, .{}) catch return false;
        f.close(io);
        return true;
    }
    pub fn user(self: Defaults, a: A, io: std.Io) !identity.KeyPair {
        const directory = try privateDirectory(a, io, self.root);
        defer a.free(directory);
        const path = try std.fs.path.join(a, &.{ directory, "user.key" });
        defer a.free(path);
        return ensureKey(a, io, path);
    }
    pub fn deviceFile(self: Defaults, a: A, io: std.Io) ![]u8 {
        const path = try std.fs.path.join(a, &.{ self.root, "device.key" });
        errdefer a.free(path);
        const existing = keys.readDevice(a, io, path) catch |err| switch (err) {
            error.FileNotFound => null,
            else => return err,
        };
        if (existing) |value| {
            if (self.hasUserKey(a, io)) {
                const user_key = try self.user(a, io);
                if (!@import("protocol.zig").eql(value.certificate.user, user_key.public_key.toBytes())) return error.PeerCredentialChanged;
            }
            return path;
        }
        const user_key = try self.user(a, io);
        var seed: [32]u8 = undefined;
        defer @memset(&seed, 0);
        try io.randomSecure(&seed);
        const device = try identity.KeyPair.generateDeterministic(seed);
        const certificate = try identity.Certificate.issue(user_key, device.public_key.toBytes(), @import("../storage/repo_db.zig").currentUnixTimestampSec() + 365 * 24 * 60 * 60);
        var bytes: [168]u8 = undefined;
        defer @memset(&bytes, 0);
        bytes[0..32].* = seed;
        bytes[32..].* = certificate.encode();
        try keys.writePrivate(a, io, path, &bytes);
        return path;
    }
    pub fn peerEndpoint(self: Defaults, a: A, io: std.Io, project: [32]u8) !identity.KeyPair {
        const path = try std.fs.path.join(a, &.{ self.root, "endpoints" });
        defer a.free(path);
        const directory = try privateDirectory(a, io, path);
        defer a.free(directory);
        const key_path = try std.fmt.allocPrint(a, "{s}/{s}.key", .{ directory, std.fmt.bytesToHex(project, .lower) });
        defer a.free(key_path);
        return ensureKey(a, io, key_path);
    }
    pub fn managerEndpoint(_: Defaults, a: A, io: std.Io, state: []const u8) !identity.KeyPair {
        const path = try std.fs.path.join(a, &.{ state, "endpoint.key" });
        defer a.free(path);
        return ensureKey(a, io, path);
    }
};
pub fn ensureKey(a: A, io: std.Io, path: []const u8) !identity.KeyPair {
    return keys.readKey(a, io, path) catch |err| switch (err) {
        error.FileNotFound => blk: {
            var seed: [32]u8 = undefined;
            defer @memset(&seed, 0);
            try io.randomSecure(&seed);
            keys.writePrivate(a, io, path, &seed) catch |write_err| switch (write_err) {
                error.PathAlreadyExists => {}, // Another startup won; use its identity.
                else => return write_err,
            };
            break :blk try keys.readKey(a, io, path);
        },
        else => return err, // Never replace an existing invalid or insecure key.
    };
}
