//! Cooperative repository ownership across CLI processes and hosting workers.
const std = @import("std");
pub fn acquire(a: std.mem.Allocator, io: std.Io, db_path: []const u8) !std.Io.File {
    const path = try std.fmt.allocPrint(a, "{s}.lock", .{db_path});
    defer a.free(path);
    const file = try std.Io.Dir.cwd().createFile(io, path, .{ .truncate = false, .read = true, .permissions = .fromMode(0o600) });
    errdefer file.close(io);
    if (!try file.tryLock(io, .exclusive)) return error.RepositoryBusy;
    return file;
}

pub fn acquireShared(a: std.mem.Allocator, io: std.Io, db_path: []const u8) !std.Io.File {
    const path = try std.fmt.allocPrint(a, "{s}.lock", .{db_path});
    defer a.free(path);
    const file = std.Io.Dir.cwd().createFile(io, path, .{ .truncate = false, .read = true, .permissions = .fromMode(0o600) }) catch |err| switch (err) {
        error.AccessDenied, error.ReadOnlyFileSystem => std.Io.Dir.cwd().openFile(io, path, .{ .mode = .read_only }) catch |open_err| switch (open_err) {
            error.FileNotFound => try std.Io.Dir.cwd().openFile(io, db_path, .{ .mode = .read_only }),
            else => return open_err,
        },
        else => return err,
    };
    errdefer file.close(io);
    if (!try file.tryLock(io, .shared)) return error.RepositoryBusy;
    return file;
}

