//! Flicker-free terminal progress bar & stage spinner for multi-stage and chunked transfers.
const std = @import("std");
const Io = std.Io;

pub const Choice = enum { auto, always, never };
pub const Unit = enum { bytes, items };

pub fn parseChoiceFlag(arg: []const u8) ?Choice {
    if (std.mem.eql(u8, arg, "--progress") or std.mem.eql(u8, arg, "--progress=always")) return .always;
    if (std.mem.eql(u8, arg, "--no-progress") or std.mem.eql(u8, arg, "--progress=never")) return .never;
    if (std.mem.eql(u8, arg, "--progress=auto")) return .auto;
    return null;
}

pub fn isDumbTerm() bool {
    if (std.c.getenv("TERM")) |term| {
        return std.mem.eql(u8, std.mem.span(term), "dumb");
    }
    return false;
}

pub fn nowNs(io: Io) u64 {
    const ts = Io.Clock.awake.now(io);
    return @intCast(@max(0, ts.nanoseconds));
}

pub fn formatBytesBuf(bytes: u64, buf: *[32]u8) []const u8 {
    if (bytes < 1024) {
        return std.fmt.bufPrint(buf, "{d} B", .{bytes}) catch "-";
    }
    if (bytes < 1024 * 1024) {
        return std.fmt.bufPrint(buf, "{d:.1} KiB", .{@as(f64, @floatFromInt(bytes)) / 1024.0}) catch "-";
    }
    if (bytes < 1024 * 1024 * 1024) {
        return std.fmt.bufPrint(buf, "{d:.2} MiB", .{@as(f64, @floatFromInt(bytes)) / (1024.0 * 1024.0)}) catch "-";
    }
    return std.fmt.bufPrint(buf, "{d:.2} GiB", .{@as(f64, @floatFromInt(bytes)) / (1024.0 * 1024.0 * 1024.0)}) catch "-";
}

fn utf8Truncate(text: []const u8, max_cols: usize) struct { slice: []const u8, truncated: bool } {
    if (max_cols == 0 or text.len == 0) return .{ .slice = "", .truncated = text.len > 0 };
    var cols: usize = 0;
    var i: usize = 0;
    while (i < text.len) {
        const cp_len = std.unicode.utf8ByteSequenceLength(text[i]) catch 1;
        const step = if (i + cp_len <= text.len) cp_len else 1;
        if (cols + 1 > max_cols) {
            return .{ .slice = text[0..i], .truncated = true };
        }
        cols += 1;
        i += step;
    }
    return .{ .slice = text, .truncated = false };
}

fn writeTruncatedLabel(w: *Io.Writer, label: []const u8, max_cols: usize) !void {
    if (max_cols == 0 or label.len == 0) return;
    const full = utf8Truncate(label, max_cols);
    if (!full.truncated) {
        try w.writeAll(full.slice);
        return;
    }
    if (max_cols <= 2) {
        try w.writeAll(full.slice);
        return;
    }
    const body = utf8Truncate(label, max_cols - 2);
    try w.writeAll(body.slice);
    try w.writeAll("..");
}

pub fn renderStageToWriter(
    w: *Io.Writer,
    frame_idx: usize,
    label: []const u8,
    elapsed_ns: u64,
    use_color: bool,
) !void {
    try w.writeAll("\r\x1b[2K");
    const frames = [_][]const u8{ "⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏" };
    var prefix_cols: usize = 0;
    if (use_color) {
        try w.print("\x1b[1;36m{s}\x1b[0m ", .{frames[frame_idx % frames.len]});
        prefix_cols = 2;
    } else {
        try w.writeAll("[*] ");
        prefix_cols = 4;
    }

    var suffix_buf: [24]u8 = undefined;
    var suffix: []const u8 = "";
    if (elapsed_ns >= 1_000_000_000) {
        const secs = @as(f64, @floatFromInt(elapsed_ns)) / 1_000_000_000.0;
        suffix = std.fmt.bufPrint(&suffix_buf, " ({d:.1}s)", .{secs}) catch "";
    }

    const avail = 78 -| (prefix_cols + suffix.len);
    try writeTruncatedLabel(w, label, avail);
    if (suffix.len > 0) {
        if (use_color) {
            try w.print("\x1b[2m{s}\x1b[0m", .{suffix});
        } else {
            try w.writeAll(suffix);
        }
    }
}

pub fn renderBarToWriter(
    w: *Io.Writer,
    unit: Unit,
    item_noun: []const u8,
    label: []const u8,
    done: u64,
    total: u64,
    rate_bytes_done: u64,
    elapsed_ns: u64,
    use_color: bool,
) !void {
    try w.writeAll("\r\x1b[2K");

    const clamped: u64 = if (total > 0) @min(done, total) else 0;
    const pct: u64 = if (total > 0) (clamped * 100) / total else 100;
    const bar_width: usize = 20;
    const filled: usize = if (total > 0) @intCast((clamped * bar_width) / total) else bar_width;
    const empty: usize = bar_width - filled;

    if (use_color) {
        try w.writeAll("[\x1b[36m");
        for (0..filled) |_| try w.writeAll("█");
        try w.writeAll("\x1b[2m");
        for (0..empty) |_| try w.writeAll("░");
        try w.writeAll("\x1b[0m]");
        try w.print(" \x1b[1m{d: >3}%\x1b[0m", .{pct});
    } else {
        try w.writeByte('[');
        try w.splatByteAll('=', filled);
        try w.splatByteAll('-', empty);
        try w.writeByte(']');
        try w.print(" {d: >3}%", .{pct});
    }

    // 22 chars bar + 5 chars (" 100%") = 27 visible cols so far
    var used_cols: usize = 27;

    var metric_buf: [80]u8 = undefined;
    var metric: []const u8 = "";
    switch (unit) {
        .bytes => {
            var done_buf: [32]u8 = undefined;
            var total_buf: [32]u8 = undefined;
            const done_s = formatBytesBuf(clamped, &done_buf);
            const total_s = formatBytesBuf(total, &total_buf);
            if (elapsed_ns >= 20_000_000 and rate_bytes_done > 0) {
                const bps_f = (@as(f64, @floatFromInt(rate_bytes_done)) * 1_000_000_000.0) / @as(f64, @floatFromInt(elapsed_ns));
                const bps: u64 = @intFromFloat(@max(1.0, @min(bps_f, @as(f64, @floatFromInt(std.math.maxInt(u64))))));
                var rate_buf: [32]u8 = undefined;
                const rate_s = formatBytesBuf(bps, &rate_buf);
                metric = std.fmt.bufPrint(&metric_buf, "  {s} / {s} ({s}/s)", .{ done_s, total_s, rate_s }) catch "";
            } else {
                metric = std.fmt.bufPrint(&metric_buf, "  {s} / {s}", .{ done_s, total_s }) catch "";
            }
        },
        .items => {
            metric = std.fmt.bufPrint(&metric_buf, "  {d}/{d} {s}", .{ clamped, total, item_noun }) catch "";
        },
    }

    if (metric.len > 0) {
        try w.writeAll(metric);
        used_cols += metric.len;
    }

    const rem = 78 -| used_cols;
    if (label.len > 0 and rem > 4) {
        try w.writeAll("  ");
        if (use_color) try w.writeAll("\x1b[2m");
        try writeTruncatedLabel(w, label, rem - 2);
        if (use_color) try w.writeAll("\x1b[0m");
    }
}

pub const Progress = struct {
    writer: ?*Io.Writer = null,
    io: Io,
    use_color: bool = false,
    forced: bool = false,
    throttle_ns: u64 = 35_000_000,
    phase_start_ns: u64 = 0,
    last_draw_ns: u64 = 0,
    base_done: u64 = 0,
    frame_idx: usize = 0,
    has_drawn: bool = false,

    pub fn stage(self: *Progress, label: []const u8) void {
        const w = self.writer orelse return;
        const now = nowNs(self.io);
        self.phase_start_ns = now;
        self.base_done = 0;
        self.last_draw_ns = now;
        renderStageToWriter(w, self.frame_idx, label, 0, self.use_color) catch return;
        w.flush() catch return;
        self.frame_idx +%= 1;
        self.has_drawn = true;
    }

    pub fn stageThrottled(self: *Progress, label: []const u8) void {
        const w = self.writer orelse return;
        const now = nowNs(self.io);
        if (self.has_drawn and self.throttle_ns > 0 and (now -| self.last_draw_ns) < self.throttle_ns) {
            return;
        }
        if (self.phase_start_ns == 0) self.phase_start_ns = now;
        const elapsed = now -| self.phase_start_ns;
        self.last_draw_ns = now;
        renderStageToWriter(w, self.frame_idx, label, elapsed, self.use_color) catch return;
        w.flush() catch return;
        self.frame_idx +%= 1;
        self.has_drawn = true;
    }

    pub fn beginTransfer(self: *Progress, initial_done: u64) void {
        if (self.writer == null) return;
        self.phase_start_ns = nowNs(self.io);
        self.base_done = initial_done;
        self.last_draw_ns = 0;
    }

    pub fn updateBytes(self: *Progress, label: []const u8, done: u64, total: u64) void {
        const w = self.writer orelse return;
        const now = nowNs(self.io);
        const is_edge = (done == self.base_done) or (done >= total);
        if (!is_edge and self.has_drawn and self.throttle_ns > 0 and (now -| self.last_draw_ns) < self.throttle_ns) {
            return;
        }
        if (self.phase_start_ns == 0) self.phase_start_ns = now;
        const elapsed = now -| self.phase_start_ns;
        const rate_bytes = done -| self.base_done;
        self.last_draw_ns = now;
        renderBarToWriter(w, .bytes, "B", label, done, total, rate_bytes, elapsed, self.use_color) catch return;
        w.flush() catch return;
        self.has_drawn = true;
    }

    pub fn updateItems(self: *Progress, label: []const u8, item_noun: []const u8, done: usize, total: usize, min_items_for_auto: usize) void {
        const w = self.writer orelse return;
        const now = nowNs(self.io);
        if (self.phase_start_ns == 0) self.phase_start_ns = now;
        const elapsed = now -| self.phase_start_ns;
        if (!self.forced and total < min_items_for_auto and elapsed < 40_000_000) {
            return;
        }
        const is_edge = (done >= total);
        if (!is_edge and self.has_drawn and self.throttle_ns > 0 and (now -| self.last_draw_ns) < self.throttle_ns) {
            return;
        }
        self.last_draw_ns = now;
        renderBarToWriter(w, .items, item_noun, label, @intCast(done), @intCast(total), 0, elapsed, self.use_color) catch return;
        w.flush() catch return;
        self.has_drawn = true;
    }

    pub fn clear(self: *Progress) void {
        const w = self.writer orelse return;
        if (!self.has_drawn) return;
        w.writeAll("\r\x1b[2K") catch {};
        w.flush() catch {};
        self.has_drawn = false;
    }
};

threadlocal var tls_current: ?*Progress = null;

pub const Scope = struct {
    prev: ?*Progress,
    prog: *Progress,

    pub fn end(self: Scope) void {
        self.prog.clear();
        tls_current = self.prev;
    }
};

pub fn pushScope(prog: *Progress) Scope {
    const prev = tls_current;
    tls_current = prog;
    return .{ .prev = prev, .prog = prog };
}

pub fn current() ?*Progress {
    return tls_current;
}

pub fn reportStage(label: []const u8) void {
    if (tls_current) |p| p.stage(label);
}

pub fn reportStageThrottled(label: []const u8) void {
    if (tls_current) |p| p.stageThrottled(label);
}

pub fn reportBeginTransfer(initial_done: u64) void {
    if (tls_current) |p| p.beginTransfer(initial_done);
}

pub fn reportBytes(label: []const u8, done: u64, total: u64) void {
    if (tls_current) |p| p.updateBytes(label, done, total);
}

pub fn reportItems(label: []const u8, item_noun: []const u8, done: usize, total: usize, min_items_for_auto: usize) void {
    if (tls_current) |p| p.updateItems(label, item_noun, done, total, min_items_for_auto);
}

pub fn clearCurrent() void {
    if (tls_current) |p| p.clear();
}
