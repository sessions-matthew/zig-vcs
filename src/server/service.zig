//! Emit reviewable service definitions; installation stays with the operator.
const std = @import("std");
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
        try out.writeAll("</string>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n<key>Umask</key><integer>63</integer>\n</dict></plist>\n");
    } else return error.InvalidServiceFormat;
}
test "p2p. service definitions escape paths and select an explicit working directory" {
    const a = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try render(&out.writer, "systemd", "/bin/my vcs", "/srv/a%b");
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "WorkingDirectory=\"/srv/a%%b\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "ExecStart=\"/bin/my vcs\" peer server serve") != null);
}
