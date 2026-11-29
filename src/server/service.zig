//! Emit and optionally install reviewable systemd/launchd service definitions.
const std = @import("std");
const builtin = @import("builtin");
fn systemdPath(out: *std.Io.Writer, value: []const u8) !void {
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidServicePath;
    try out.writeByte('"');
    for (value) |byte| switch (byte) {
        '\n', '\r', 0 => return error.InvalidServicePath,
        '%' => try out.writeAll("%%"),
        '$' => try out.writeAll("$$"),
        '"', '\\' => {
            try out.writeByte('\\');
            try out.writeByte(byte);
        },
        else => try out.writeByte(byte),
    };
    try out.writeByte('"');
}
fn xml(out: *std.Io.Writer, value: []const u8) !void {
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidServicePath;
    for (value) |byte| switch (byte) {
        '&' => try out.writeAll("&amp;"),
        '<' => try out.writeAll("&lt;"),
        '>' => try out.writeAll("&gt;"),
        '"' => try out.writeAll("&quot;"),
        0...31, 127 => return error.InvalidServicePath,
        else => try out.writeByte(byte),
    };
}
pub fn render(out: *std.Io.Writer, format: []const u8, executable: []const u8, directory: []const u8) !void {
    if (std.mem.eql(u8, format, "systemd")) {
        try out.writeAll("[Unit]\nDescription=zig-vcs peer repository server\n\n[Service]\nType=simple\nWorkingDirectory=");
        try systemdPath(out, directory);
        try out.writeAll("\nExecStart=");
        try systemdPath(out, executable);
        try out.writeAll(" peer server serve\nRestart=on-failure\nKillSignal=SIGTERM\nTimeoutStopSec=90\nUMask=0077\nNoNewPrivileges=true\n\n[Install]\nWantedBy=default.target\n");
    } else if (std.mem.eql(u8, format, "launchd")) {
        try out.writeAll("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>dev.zig-vcs.peer-server-");
        try out.print("{x}</string>\n<key>ProgramArguments</key><array><string>", .{std.hash.Wyhash.hash(0, directory)});
        try xml(out, executable);
        try out.writeAll("</string><string>peer</string><string>server</string><string>serve</string></array>\n<key>WorkingDirectory</key><string>");
        try xml(out, directory);
        try out.writeAll("</string>\n<key>StandardOutPath</key><string>");
        try xml(out, directory);
        try out.writeAll("/server.log</string>\n<key>StandardErrorPath</key><string>");
        try xml(out, directory);
        try out.writeAll("/server.err.log</string>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n<key>Umask</key><integer>63</integer>\n</dict></plist>\n");
    } else return error.InvalidServiceFormat;
}

pub const InstallResult = struct {
    format: []const u8,
    path: []const u8,
    started: bool,
};

fn envStr(name: [:0]const u8) ?[]const u8 {
    const val = std.c.getenv(name) orelse return null;
    const s = std.mem.span(val);
    return if (s.len != 0) s else null;
}

pub fn install(
    a: std.mem.Allocator,
    io: std.Io,
    executable: []const u8,
    directory: []const u8,
    format_opt: ?[]const u8,
    out_dir_opt: ?[]const u8,
    start: bool,
    home: []const u8,
) !InstallResult {
    const format: []const u8 = format_opt orelse if (builtin.os.tag == .macos) "launchd" else "systemd";
    const is_launchd = std.mem.eql(u8, format, "launchd");
    const is_systemd = std.mem.eql(u8, format, "systemd");
    if (!is_launchd and !is_systemd) return error.InvalidServiceFormat;

    var rendered = std.Io.Writer.Allocating.init(a);
    defer rendered.deinit();
    try render(&rendered.writer, format, executable, directory);

    const out_dir: []u8 = if (out_dir_opt) |d|
        try a.dupe(u8, d)
    else if (is_launchd) blk_l: {
        if (envStr("HOME")) |h| break :blk_l try std.fs.path.join(a, &.{ h, "Library", "LaunchAgents" });
        break :blk_l try std.fs.path.join(a, &.{ home, "LaunchAgents" });
    } else blk_s: {
        if (envStr("XDG_CONFIG_HOME")) |xdg| break :blk_s try std.fs.path.join(a, &.{ xdg, "systemd", "user" });
        if (envStr("HOME")) |h| break :blk_s try std.fs.path.join(a, &.{ h, ".config", "systemd", "user" });
        break :blk_s try std.fs.path.join(a, &.{ home, "systemd", "user" });
    };
    defer a.free(out_dir);

    try std.Io.Dir.cwd().createDirPath(io, out_dir);
    const id_hash = std.hash.Wyhash.hash(0, directory);
    const filename = if (is_launchd)
        try std.fmt.allocPrint(a, "dev.zig-vcs.peer-server-{x}.plist", .{id_hash})
    else
        try std.fmt.allocPrint(a, "zig-vcs-server-{x}.service", .{id_hash});
    defer a.free(filename);

    const unit_path = try std.fs.path.join(a, &.{ out_dir, filename });
    errdefer a.free(unit_path);

    std.Io.Dir.cwd().deleteFile(io, unit_path) catch {};
    const file = try std.Io.Dir.cwd().createFile(io, unit_path, .{ .exclusive = true, .permissions = .fromMode(0o644) });
    defer file.close(io);
    try file.writeStreamingAll(io, rendered.written());
    try file.sync(io);

    if (start) {
        if (is_launchd) {
            const unl = try std.process.run(a, io, .{ .argv = &.{ "launchctl", "unload", unit_path } });
            a.free(unl.stdout);
            a.free(unl.stderr);
            const ld = try std.process.run(a, io, .{ .argv = &.{ "launchctl", "load", "-w", unit_path } });
            defer a.free(ld.stdout);
            defer a.free(ld.stderr);
            if (ld.term != .exited or ld.term.exited != 0) return error.ServiceManagerFailed;
        } else {
            const dr = try std.process.run(a, io, .{ .argv = &.{ "systemctl", "--user", "daemon-reload" } });
            defer a.free(dr.stdout);
            defer a.free(dr.stderr);
            if (dr.term != .exited or dr.term.exited != 0) return error.ServiceManagerFailed;
            const en = try std.process.run(a, io, .{ .argv = &.{ "systemctl", "--user", "enable", "--now", filename } });
            defer a.free(en.stdout);
            defer a.free(en.stderr);
            if (en.term != .exited or en.term.exited != 0) return error.ServiceManagerFailed;
        }
    }

    return .{ .format = format, .path = unit_path, .started = start };
}
test "p2p. service definitions escape paths and select an explicit working directory" {
    const a = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try render(&out.writer, "systemd", "/bin/my vcs", "/srv/a%b");
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "WorkingDirectory=\"/srv/a%%b\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "ExecStart=\"/bin/my vcs\" peer server serve") != null);
}
