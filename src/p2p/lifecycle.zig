//! Signal handlers only set a lock-free flag; workers drain before resources close.
const std = @import("std");
const builtin = @import("builtin");
pub var stopping: std.atomic.Value(bool) = .init(false);
var active: std.atomic.Value(bool) = .init(false);
fn interrupt(_: std.posix.SIG) callconv(.c) void {
    stopping.store(true, .monotonic);
}
pub const Guard = if (builtin.os.tag == .windows or builtin.os.tag == .wasi) struct {
    pub fn install() !@This() {
        stopping.store(false, .release);
        return .{};
    }
    pub fn deinit(_: *@This()) void {}
} else struct {
    old_int: std.posix.Sigaction,
    old_term: std.posix.Sigaction,
    pub fn install() !@This() {
        if (active.cmpxchgStrong(false, true, .acq_rel, .acquire) != null) return error.PeerHostAlreadyRunning;
        stopping.store(false, .release);
        const action: std.posix.Sigaction = .{ .handler = .{ .handler = interrupt }, .mask = std.posix.sigemptyset(), .flags = 0 };
        var self: @This() = undefined;
        std.posix.sigaction(.INT, &action, &self.old_int);
        std.posix.sigaction(.TERM, &action, &self.old_term);
        return self;
    }
    pub fn deinit(self: *@This()) void {
        std.posix.sigaction(.INT, &self.old_int, null);
        std.posix.sigaction(.TERM, &self.old_term, null);
        active.store(false, .release);
    }
};
