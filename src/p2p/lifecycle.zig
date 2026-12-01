//! Signal handlers only set a lock-free flag; workers drain before resources close.
const std = @import("std");
const builtin = @import("builtin");
pub var stopping: std.atomic.Value(bool) = .init(false);
pub var restarting: std.atomic.Value(bool) = .init(false);
var restart_exe_buf: [4096]u8 = undefined;
var restart_exe_len: std.atomic.Value(usize) = .init(0);
var active: std.atomic.Value(bool) = .init(false);

pub fn requestRestart(exe_path: []const u8) void {
    const n = @min(exe_path.len, restart_exe_buf.len);
    @memcpy(restart_exe_buf[0..n], exe_path[0..n]);
    restart_exe_len.store(n, .release);
    restarting.store(true, .release);
    stopping.store(true, .release);
}

pub fn consumeRestartExe() ?[]const u8 {
    if (!restarting.swap(false, .acq_rel)) return null;
    const n = restart_exe_len.load(.acquire);
    if (n == 0 or n > restart_exe_buf.len) return null;
    return restart_exe_buf[0..n];
}

fn interrupt(_: std.posix.SIG) callconv(.c) void {
    stopping.store(true, .monotonic);
}
pub const Guard = if (builtin.os.tag == .windows or builtin.os.tag == .wasi) struct {
    pub fn install() !@This() {
        stopping.store(false, .release);
        restarting.store(false, .release);
        restart_exe_len.store(0, .release);
        return .{};
    }
    pub fn deinit(_: *@This()) void {}
} else struct {
    old_int: std.posix.Sigaction,
    old_term: std.posix.Sigaction,
    pub fn install() !@This() {
        if (active.cmpxchgStrong(false, true, .acq_rel, .acquire) != null) return error.PeerHostAlreadyRunning;
        stopping.store(false, .release);
        restarting.store(false, .release);
        restart_exe_len.store(0, .release);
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
