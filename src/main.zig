const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const zig_vcs = @import("zig_vcs");

pub fn main(init: std.process.Init) !void {
    const gpa = if (builtin.mode == .debug)
        init.gpa
    else if (builtin.link_libc)
        std.heap.c_allocator
    else
        std.heap.smp_allocator;
    const io = init.io;

    var stdout_buffer: [4096]u8 = undefined;
    var stdout_file_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const stdout = &stdout_file_writer.interface;

    var args_iter = try std.process.Args.Iterator.initAllocator(init.minimal.args, gpa);
    defer args_iter.deinit();
    _ = args_iter.next(); // skip program name

    var args_list: std.ArrayList([]const u8) = .empty;
    defer args_list.deinit(gpa);
    while (args_iter.next()) |arg| {
        try args_list.append(gpa, arg);
    }

    const is_tty = Io.File.stdout().isTty(io) catch false;
    const stderr_is_tty = Io.File.stderr().isTty(io) catch false;
    zig_vcs.cli.executeCommandInDirInteractive(gpa, io, ".", args_list.items, stdout, is_tty, stderr_is_tty) catch |err| {
        var stderr_buffer: [4096]u8 = undefined;
        var stderr_file_writer: Io.File.Writer = .init(.stderr(), io, &stderr_buffer);
        zig_vcs.cli.printCliErrorWithTty(gpa, err, args_list.items, &stderr_file_writer.interface, stderr_is_tty);
        std.process.exit(1);
    };
    stdout.flush() catch {};
    if (comptime std.process.can_replace) {
        if (zig_vcs.p2p.lifecycle.consumeRestartExe()) |new_exe| {
            var rep_argv: std.ArrayList([]const u8) = .empty;
            defer rep_argv.deinit(gpa);
            try rep_argv.append(gpa, new_exe);
            for (args_list.items) |arg| {
                if (!std.mem.eql(u8, arg, "--once")) try rep_argv.append(gpa, arg);
            }
            const rep_err = std.process.replace(io, .{ .argv = rep_argv.items });
            var eb: [1024]u8 = undefined;
            var ew: Io.File.Writer = .init(.stderr(), io, &eb);
            ew.interface.print("error: Failed to re-exec upgraded server '{s}': {s}\n", .{ new_exe, @errorName(rep_err) }) catch {};
            ew.interface.flush() catch {};
            std.process.exit(1);
        }
    }
}
