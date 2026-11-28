const std = @import("std");
const transport = @import("transport.zig");
pub const Memory = struct {
    allocator: std.mem.Allocator,
    input: []const u8,
    pos: usize = 0,
    chunk: usize = 3,
    output: std.ArrayList(u8) = .empty,
    pub fn deinit(self: *Memory) void {
        self.output.deinit(self.allocator);
    }
    pub fn stream(self: *Memory) transport.Stream {
        return .{ .context = self, .read_fn = read, .write_fn = write };
    }
    fn read(ctx: *anyopaque, buf: []u8) !usize {
        const self: *Memory = @ptrCast(@alignCast(ctx));
        const n = @min(buf.len, self.chunk, self.input.len - self.pos);
        @memcpy(buf[0..n], self.input[self.pos..][0..n]);
        self.pos += n;
        return n;
    }
    fn write(ctx: *anyopaque, bytes: []const u8) !void {
        const self: *Memory = @ptrCast(@alignCast(ctx));
        try self.output.appendSlice(self.allocator, bytes);
    }
};
test "framing handles partial reads and rejects over-limit frames before allocation" {
    const a = std.testing.allocator;
    var sender: Memory = .{ .allocator = a, .input = &.{} };
    defer sender.deinit();
    try sender.stream().send("a request split across reads");
    var receiver: Memory = .{ .allocator = a, .input = sender.output.items };
    defer receiver.deinit();
    const bytes = try receiver.stream().receive(a);
    defer a.free(bytes);
    try std.testing.expectEqualStrings("a request split across reads", bytes);
    receiver.input = &.{ 255, 255, 255, 255 };
    receiver.pos = 0;
    try std.testing.expectError(error.FrameTooLarge, receiver.stream().receive(a));
}
