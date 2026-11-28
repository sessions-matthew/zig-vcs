//! Blocking byte-stream boundary. Worker ownership stays outside repository transactions.
const std = @import("std");
const p = @import("../protocol.zig");
pub const Stream = struct {
    context: *anyopaque,
    read_fn: *const fn (*anyopaque, []u8) anyerror!usize,
    write_fn: *const fn (*anyopaque, []const u8) anyerror!void,
    pub fn readExact(self: Stream, bytes: []u8) !void {
        var pos: usize = 0;
        while (pos < bytes.len) {
            const n = try self.read_fn(self.context, bytes[pos..]);
            if (n == 0 or n > bytes.len - pos) return error.TruncatedMessage;
            pos += n;
        }
    }
    pub fn send(self: Stream, bytes: []const u8) !void {
        if (bytes.len > p.max_frame) return error.FrameTooLarge;
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(bytes.len), .little);
        try self.write_fn(self.context, &len);
        try self.write_fn(self.context, bytes);
    }
    pub fn receive(self: Stream, a: std.mem.Allocator) ![]u8 {
        var len: [4]u8 = undefined;
        try self.readExact(&len);
        const n = std.mem.readInt(u32, &len, .little);
        if (n > p.max_frame) return error.FrameTooLarge;
        const bytes = try a.alloc(u8, n);
        errdefer a.free(bytes);
        try self.readExact(bytes);
        return bytes;
    }
};
