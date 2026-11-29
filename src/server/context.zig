//! Server selection is directory-scoped. Discovery never crosses a VCS checkout.
const std = @import("std");
const A = std.mem.Allocator;
pub fn databasePath(a: A, io: std.Io, state: []const u8) ![:0]u8 {
    const directory = try std.Io.Dir.cwd().realPathFileAlloc(io, state, a);
    defer a.free(directory);
    const candidate = try std.fs.path.join(a, &.{ directory, "manager.sqlite" });
    defer a.free(candidate);
    return std.Io.Dir.cwd().realPathFileAlloc(io, candidate, a);
}
fn exists(io: std.Io, path: []const u8) !bool {
    const file = std.Io.Dir.cwd().openFile(io, path, .{}) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return false,
        else => return err,
    };
    file.close(io);
    return true;
}
pub fn select(a: A, io: std.Io, workspace: []const u8, explicit: ?[]const u8) ![]u8 {
    if (explicit) |given| {
        const path = databasePath(a, io, given) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => return error.ServerNotInitialized,
            else => return err,
        };
        defer a.free(path);
        return a.dupe(u8, std.fs.path.dirname(path).?);
    }
    const start = try std.Io.Dir.cwd().realPathFileAlloc(io, workspace, a);
    defer a.free(start);
    var directory: []const u8 = start;
    while (true) {
        const candidate = try std.fs.path.join(a, &.{ directory, "manager.sqlite" });
        defer a.free(candidate);
        if (try exists(io, candidate)) {
            const path = try databasePath(a, io, directory);
            defer a.free(path);
            return a.dupe(u8, std.fs.path.dirname(path).?);
        }
        for ([_][]const u8{ ".vcs/db.vcs", ".vcs-link" }) |marker| {
            const boundary = try std.fs.path.join(a, &.{ directory, marker });
            defer a.free(boundary);
            if (try exists(io, boundary)) return error.ServerNotInitialized;
        }
        directory = std.fs.path.dirname(directory) orelse return error.ServerNotInitialized;
    }
}
pub fn lockHeld(a: A, io: std.Io, path: []const u8) !bool {
    const filename = try std.fmt.allocPrint(a, "{s}.lock", .{path});
    defer a.free(filename);
    const file = std.Io.Dir.cwd().openFile(io, filename, .{ .mode = .read_only }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    defer file.close(io);
    return !try file.tryLock(io, .shared);
}
