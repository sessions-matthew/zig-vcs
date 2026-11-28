//! A durable locator identifies a project and a persistent endpoint, never a bearer grant.
const std = @import("std");
const p = @import("../p2p/protocol.zig");
const t = @import("types.zig");
pub const Link = struct {
    project: p.Hash,
    endpoint: p.Hash,
    invite: []const u8 = "",
    address: []const u8 = "",
    pub fn parse(text: []const u8) !Link {
        const prefix = "zigvcs://";
        if (!std.mem.startsWith(u8, text, prefix)) return error.InvalidProjectLink;
        const rest = text[prefix.len..];
        if (rest.len < 129 or rest[64] != '/') return error.InvalidProjectLink;
        const project = try p.parseHash(rest[0..64]);
        const endpoint = try p.parseHash(rest[65..129]);
        var value: Link = .{ .project = project, .endpoint = endpoint };
        if (rest.len == 129) return value;
        if (rest[129] != '?' or rest.len > 4096) return error.InvalidProjectLink;
        var query = std.mem.splitScalar(u8, rest[130..], '&');
        while (query.next()) |part| {
            if (std.mem.startsWith(u8, part, "invite=") and value.invite.len == 0) {
                value.invite = part[7..];
                if (!t.validId(value.invite)) return error.InvalidProjectLink;
            } else if (std.mem.startsWith(u8, part, "addr=") and value.address.len == 0) {
                value.address = part[5..];
                if (!validAddress(value.address)) return error.InvalidProjectLink;
            } else return error.InvalidProjectLink;
        }
        return value;
    }
    pub fn format(self: Link, a: std.mem.Allocator) ![]u8 {
        if (self.invite.len != 0 and !t.validId(self.invite)) return error.InvalidProjectLink;
        if (self.address.len != 0 and !validAddress(self.address)) return error.InvalidProjectLink;
        return std.fmt.allocPrint(a, "zigvcs://{s}/{s}{s}{s}{s}{s}", .{ std.fmt.bytesToHex(self.project, .lower), std.fmt.bytesToHex(self.endpoint, .lower), if (self.invite.len != 0) "?invite=" else "", self.invite, if (self.address.len == 0) "" else if (self.invite.len == 0) "?addr=" else "&addr=", self.address });
    }
};
fn validAddress(address: []const u8) bool {
    if (address.len == 0 or address.len > 2048) return false;
    for (address) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
    return true;
}
test "p2p. durable links validate project, endpoint and invitation boundaries" {
    const a = std.testing.allocator;
    const text = try (Link{ .project = @splat(1), .endpoint = @splat(2), .invite = "bob" }).format(a);
    defer a.free(text);
    const value = try Link.parse(text);
    try std.testing.expectEqual(@as(p.Hash, @splat(1)), value.project);
    try std.testing.expectEqualStrings("bob", value.invite);
    try std.testing.expectError(error.InvalidProjectLink, Link.parse("zigvcs://x"));
    try std.testing.expectError(error.InvalidProjectLink, Link.parse("https://example.test"));
}
