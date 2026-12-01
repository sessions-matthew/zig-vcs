//! CLI Command Dispatcher & Output Formatter (`zig_vcs <subcommand> [args...]`).
//!
//! Exposes a pure, workspace-parameterized entry point (`executeCommandInDir`) so that both
//! the native CLI (`src/main.zig`) and the Exhaustive CLI End-to-End Test Matrix
//! (`src/testing/cli_e2e_tests.zig`) execute the exact same argument parser, disk syncer,
//! materializer, and single-file `.vcs/db.vcs` storage paths under `std.testing.allocator`.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const repo_db = @import("storage/repo_db.zig");
const sqlite_repo = @import("storage/sqlite_repo.zig");
const materializer = @import("worktree/materializer.zig");
const git_interop = @import("interop/git_interop.zig");
const peer_cli = @import("p2p/cli.zig");
const peer_local = @import("p2p/local.zig");
const peer_defaults = @import("p2p/defaults.zig");
const auth_cli = @import("p2p/auth_cli.zig");
const collab_cli = @import("collab/cli.zig");
const collab_link = @import("collab/link.zig");
const collab_types = @import("collab/types.zig");
const human_cli = @import("collab/human_cli.zig");
const server_cli = @import("server/cli.zig");
const server_control = @import("server/control.zig");
const server_registry = @import("server/registry.zig");
const repo_lock = @import("storage/repo_lock.zig");
const progress = @import("ui/progress.zig");

const SliceArgIter = struct {
    args: []const []const u8,
    idx: usize = 0,

    pub fn next(self: *SliceArgIter) ?[]const u8 {
        if (self.idx >= self.args.len) return null;
        const out = self.args[self.idx];
        self.idx += 1;
        return out;
    }
};

pub fn resolveCommandAlias(cmd: []const u8) []const u8 {
    if (std.mem.eql(u8, cmd, "st")) return "status";
    if (std.mem.eql(u8, cmd, "co") or std.mem.eql(u8, cmd, "checkout")) return "switch";
    if (std.mem.eql(u8, cmd, "ci")) return "commit";
    if (std.mem.eql(u8, cmd, "br")) return "branch";
    if (std.mem.eql(u8, cmd, "cp")) return "cherry-pick";
    if (std.mem.eql(u8, cmd, "wt")) return "worktree";
    if (std.mem.eql(u8, cmd, "up")) return "pull";
    if (std.mem.eql(u8, cmd, "cfg")) return "config";
    return cmd;
}

/// Execute a CLI command with `args` (where `args[0]` is the subcommand, e.g. `"init"`, `"status"`, etc.)
/// rooted at `workspace_dir` (`"."` when invoked from `main`), returning the captured stdout text.
pub fn executeCommandAlloc(
    gpa: Allocator,
    io: Io,
    workspace_dir: []const u8,
    args: []const []const u8,
) ![]u8 {
    var aw: Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    try executeCommandInDir(gpa, io, workspace_dir, args, &aw.writer);
    return aw.toOwnedSlice();
}

pub fn executeCommandAllocWithHome(
    gpa: Allocator,
    io: Io,
    workspace_dir: []const u8,
    args: []const []const u8,
    home: []const u8,
) ![]u8 {
    var aw: Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    try executeCommandInDirImpl(gpa, io, workspace_dir, args, &aw.writer, false, home, false, null);
    return aw.toOwnedSlice();
}

pub fn executeCommandAllocWithProgress(
    gpa: Allocator,
    io: Io,
    workspace_dir: []const u8,
    args: []const []const u8,
    home_opt: ?[]const u8,
    progress_out: *Io.Writer,
) ![]u8 {
    var aw: Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    try executeCommandInDirImpl(gpa, io, workspace_dir, args, &aw.writer, false, home_opt, false, progress_out);
    return aw.toOwnedSlice();
}

/// Execute a CLI command with `args` rooted at `workspace_dir`, streaming output to `stdout`.
pub fn executeCommandInDir(
    gpa: Allocator,
    io: Io,
    workspace_dir: []const u8,
    args: []const []const u8,
    stdout: *Io.Writer,
) !void {
    return executeCommandInDirWithTty(gpa, io, workspace_dir, args, stdout, false);
}

pub fn executeCommandInDirWithTty(
    gpa: Allocator,
    io: Io,
    workspace_dir: []const u8,
    args: []const []const u8,
    stdout: *Io.Writer,
    is_tty: bool,
) !void {
    return executeCommandInDirImpl(gpa, io, workspace_dir, args, stdout, is_tty, null, false, null);
}

pub fn executeCommandInDirInteractive(
    gpa: Allocator,
    io: Io,
    workspace_dir: []const u8,
    args: []const []const u8,
    stdout: *Io.Writer,
    is_tty: bool,
    stderr_is_tty: bool,
) !void {
    return executeCommandInDirImpl(gpa, io, workspace_dir, args, stdout, is_tty, null, stderr_is_tty, null);
}

fn isValueTakingFlag(arg: []const u8) bool {
    return std.mem.eql(u8, arg, "-m") or
        std.mem.eql(u8, arg, "--message") or
        std.mem.eql(u8, arg, "--author") or
        std.mem.eql(u8, arg, "-t") or
        std.mem.eql(u8, arg, "--title") or
        std.mem.eql(u8, arg, "--body") or
        std.mem.eql(u8, arg, "--prefix");
}

fn readWorkspaceColorUiAlloc(gpa: Allocator, io: Io, workspace_dir: []const u8) ?[]u8 {
    var ctx = materializer.resolveWorkspaceContext(gpa, io, workspace_dir) catch return null;
    defer ctx.deinit(gpa);
    var db = repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path) catch return null;
    defer db.deinit();
    const val = db.getConfig("color.ui") orelse return null;
    return gpa.dupe(u8, val) catch null;
}

fn executeCommandInDirImpl(
    gpa: Allocator,
    io: Io,
    workspace_dir: []const u8,
    raw_args: []const []const u8,
    stdout: *Io.Writer,
    is_tty: bool,
    home_opt: ?[]const u8,
    stderr_is_tty: bool,
    progress_writer_opt: ?*Io.Writer,
) !void {
    var filtered_args: std.ArrayList([]const u8) = .empty;
    defer filtered_args.deinit(gpa);
    var global_color_opt: ?bool = null;
    var global_progress_choice: progress.Choice = .auto;
    var has_json_flag = false;
    {
        var after_dd = false;
        var skip_next_val = false;
        for (raw_args) |arg| {
            if (after_dd or skip_next_val) {
                try filtered_args.append(gpa, arg);
                skip_next_val = false;
                continue;
            }
            if (std.mem.eql(u8, arg, "--")) {
                after_dd = true;
                try filtered_args.append(gpa, arg);
                continue;
            }
            if (parseColorChoice(arg)) |choice| {
                global_color_opt = switch (choice) {
                    .always => true,
                    .never => false,
                    .auto => null,
                };
                continue;
            }
            if (progress.parseChoiceFlag(arg)) |pchoice| {
                global_progress_choice = pchoice;
                continue;
            }
            if (std.mem.eql(u8, arg, "--json")) {
                has_json_flag = true;
            }
            try filtered_args.append(gpa, arg);
            skip_next_val = isValueTakingFlag(arg);
        }
    }
    const args = filtered_args.items;

    const progress_enabled: bool = switch (global_progress_choice) {
        .never => false,
        .always => true,
        .auto => !has_json_flag and stderr_is_tty and !progress.isDumbTerm(),
    };
    var stderr_prog_buf: [2048]u8 = undefined;
    var stderr_prog_fw: Io.File.Writer = .init(.stderr(), io, &stderr_prog_buf);
    const prog_color = resolveUseColorRaw(global_color_opt, null, if (progress_writer_opt != null) false else stderr_is_tty);
    var prog: progress.Progress = .{
        .writer = if (!progress_enabled) null else (progress_writer_opt orelse &stderr_prog_fw.interface),
        .io = io,
        .use_color = prog_color,
        .forced = (global_progress_choice == .always),
        .throttle_ns = if (progress_writer_opt != null) 0 else 35_000_000,
        .phase_start_ns = progress.nowNs(io),
    };
    const prog_scope = progress.pushScope(&prog);
    defer prog_scope.end();

    var args_iter = SliceArgIter{ .args = args };
    const subcmd_opt = args_iter.next();
    if (subcmd_opt == null) {
        try printRootOverview(gpa, io, workspace_dir, null, global_color_opt, is_tty, stdout);
        try stdout.flush();
        return;
    }
    const raw_subcmd = subcmd_opt.?;
    const subcmd = resolveCommandAlias(raw_subcmd);
    if (std.mem.eql(u8, subcmd, "peer")) {
        const repo_color_ui = readWorkspaceColorUiAlloc(gpa, io, workspace_dir);
        defer if (repo_color_ui) |v| gpa.free(v);
        const peer_color = resolveUseColorRaw(global_color_opt, repo_color_ui, is_tty);
        if (home_opt) |h| {
            try peer_cli.executeWithHomeAndColor(gpa, io, workspace_dir, args[1..], stdout, h, peer_color);
        } else {
            try peer_cli.executeWithColor(gpa, io, workspace_dir, args[1..], stdout, peer_color);
        }
        try stdout.flush();
        return;
    }
    if (std.mem.eql(u8, subcmd, "server")) {
        const home = if (home_opt) |h| h else try peer_defaults.rootPath(gpa);
        defer if (home_opt == null) gpa.free(home);
        const srv_color = resolveUseColorRaw(global_color_opt, null, is_tty);
        try server_cli.executeInDirectoryWithColor(gpa, io, workspace_dir, args[1..], stdout, home, srv_color);
        try stdout.flush();
        return;
    }
    if (std.mem.eql(u8, subcmd, "auth")) {
        const home = if (home_opt) |h| h else try peer_defaults.rootPath(gpa);
        defer if (home_opt == null) gpa.free(home);
        const auth_color = resolveUseColorRaw(global_color_opt, null, is_tty);
        try auth_cli.executeWithHomeAndColor(gpa, io, workspace_dir, args[1..], stdout, home, auth_color);
        try stdout.flush();
        return;
    }
    if (human_cli.handlesCommand(subcmd)) {
        const home = if (home_opt) |h| h else try peer_defaults.rootPath(gpa);
        defer if (home_opt == null) gpa.free(home);
        const repo_color_ui = readWorkspaceColorUiAlloc(gpa, io, workspace_dir);
        defer if (repo_color_ui) |v| gpa.free(v);
        const hc_color = resolveUseColorRaw(global_color_opt, repo_color_ui, is_tty);
        try human_cli.executeWithHomeAndColor(gpa, io, workspace_dir, args, stdout, home, hc_color);
        try stdout.flush();
        return;
    }

    if ((std.mem.eql(u8, subcmd, "help") or std.mem.eql(u8, subcmd, "--help") or std.mem.eql(u8, subcmd, "-h")) and args.len >= 2 and (std.mem.eql(u8, args[1], "peer") or std.mem.eql(u8, args[1], "server") or std.mem.eql(u8, args[1], "auth"))) {
        const repo_color_ui = readWorkspaceColorUiAlloc(gpa, io, workspace_dir);
        defer if (repo_color_ui) |v| gpa.free(v);
        const help_color = resolveUseColorRaw(global_color_opt, repo_color_ui, is_tty);
        if (std.mem.eql(u8, args[1], "server")) {
            try peer_cli.help.printWithColor(stdout, args[1..], help_color);
        } else if (std.mem.eql(u8, args[1], "auth")) {
            const topic: ?[]const u8 = if (args.len >= 3) args[2] else null;
            try auth_cli.printHelpWithColor(stdout, topic, help_color);
        } else {
            try peer_cli.help.printWithColor(stdout, args[2..], help_color);
        }
        try stdout.flush();
        return;
    }

    // Local commands cooperate with the hosting service's per-repository lock:
    // pure read-only commands acquire `.shared` so concurrent readers never block one another,
    // while mutating commands acquire `.exclusive`.
    var repository_lock: ?Io.File = null;
    defer if (repository_lock) |file| file.close(io);
    if (!std.mem.eql(u8, subcmd, "init") and !std.mem.eql(u8, subcmd, "clone") and !std.mem.eql(u8, subcmd, "help")) {
        if (materializer.resolveWorkspaceContext(gpa, io, workspace_dir)) |resolved| {
            var ctx_for_lock = resolved;
            defer ctx_for_lock.deinit(gpa);
            if (Io.Dir.cwd().openFile(io, ctx_for_lock.db_path, .{})) |existing| {
                existing.close(io);
                repository_lock = if (isPureReadOnlyCommand(subcmd, args[1..]))
                    try repo_lock.acquireShared(gpa, io, ctx_for_lock.db_path)
                else
                    try repo_lock.acquire(gpa, io, ctx_for_lock.db_path);
            } else |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            }
        } else |_| {}
    }

    // Check if `<subcmd> --help` or `<subcmd> -h` was passed for any subcommand
    for (args[1..]) |a| {
        if (std.mem.eql(u8, a, "--help") or std.mem.eql(u8, a, "-h")) {
            try printCommandHelp(gpa, io, workspace_dir, subcmd, global_color_opt, is_tty, stdout);
            try stdout.flush();
            return;
        }
    }

    if (std.mem.eql(u8, subcmd, "help") or std.mem.eql(u8, subcmd, "--help") or std.mem.eql(u8, subcmd, "-h")) {
        const repo_color_ui = readWorkspaceColorUiAlloc(gpa, io, workspace_dir);
        defer if (repo_color_ui) |v| gpa.free(v);
        const help_color = resolveUseColorRaw(global_color_opt, repo_color_ui, is_tty);
        if (args_iter.next()) |raw_topic| {
            const topic = resolveCommandAlias(raw_topic);
            if (std.mem.eql(u8, topic, "advanced") or std.mem.eql(u8, topic, "plumbing")) {
                try printAdvancedOverview(stdout, false, help_color);
            } else if (std.mem.eql(u8, topic, "--all") or std.mem.eql(u8, topic, "-a") or std.mem.eql(u8, topic, "all")) {
                try printRootOverview(gpa, io, workspace_dir, null, global_color_opt, is_tty, stdout);
                try stdout.writeByte('\n');
                try printAdvancedOverview(stdout, true, help_color);
            } else {
                try printCommandHelp(gpa, io, workspace_dir, topic, global_color_opt, is_tty, stdout);
            }
        } else {
            try printRootOverview(gpa, io, workspace_dir, null, global_color_opt, is_tty, stdout);
        }
        try stdout.flush();
        return;
    } else if (std.mem.eql(u8, subcmd, "--help-all") or std.mem.eql(u8, subcmd, "help-all")) {
        const repo_color_ui = readWorkspaceColorUiAlloc(gpa, io, workspace_dir);
        defer if (repo_color_ui) |v| gpa.free(v);
        const help_color = resolveUseColorRaw(global_color_opt, repo_color_ui, is_tty);
        try printRootOverview(gpa, io, workspace_dir, null, global_color_opt, is_tty, stdout);
        try stdout.writeByte('\n');
        try printAdvancedOverview(stdout, true, help_color);
        try stdout.flush();
        return;
    } else if (std.mem.eql(u8, subcmd, "version") or std.mem.eql(u8, subcmd, "--version") or std.mem.eql(u8, subcmd, "-v")) {
        try stdout.writeAll("zig_vcs 0.2.0 (Zig 0.17 | SQLite WAL + ZDL1 Delta | Iroh P2P | Lean 4 & TLA+ Verified)\n");
        try stdout.flush();
        return;
    } else if (std.mem.eql(u8, subcmd, "init")) {
        const vcs_dir = if (std.mem.eql(u8, workspace_dir, "."))
            try gpa.dupe(u8, ".vcs")
        else
            try std.fmt.allocPrint(gpa, "{s}/.vcs", .{workspace_dir});
        defer gpa.free(vcs_dir);

        const db_path = if (std.mem.eql(u8, workspace_dir, "."))
            try gpa.dupe(u8, ".vcs/db.vcs")
        else
            try std.fmt.allocPrint(gpa, "{s}/.vcs/db.vcs", .{workspace_dir});
        defer gpa.free(db_path);

        try Io.Dir.cwd().createDirPath(io, vcs_dir);
        const init_lock = try repo_lock.acquire(gpa, io, db_path);
        defer init_lock.close(io);
        var db = try repo_db.RepoDb.initNew(gpa, workspace_dir);
        defer db.deinit();
        _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, 0, workspace_dir);
        try db.saveToFile(io, db_path);
        try stdout.print("Initialized single-file repository at {s} (branch: main, worktree: main-wt)\n", .{db_path});
    } else if (std.mem.eql(u8, subcmd, "status")) {
        var json_mode = false;
        var short_mode = false;
        var verbose_mode = false;
        var color_opt: ?bool = global_color_opt;
        var after_dashdash = false;
        while (args_iter.next()) |arg| {
            if (!after_dashdash and std.mem.eql(u8, arg, "--")) {
                after_dashdash = true;
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--json")) {
                json_mode = true;
            } else if (!after_dashdash and (std.mem.eql(u8, arg, "-s") or std.mem.eql(u8, arg, "--short"))) {
                short_mode = true;
            } else if (!after_dashdash and (std.mem.eql(u8, arg, "-v") or std.mem.eql(u8, arg, "--verbose"))) {
                verbose_mode = true;
            } else if (!after_dashdash and parseColorFlag(arg) != null) {
                color_opt = parseColorFlag(arg);
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else {
                return error.InvalidArguments;
            }
        }
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
        defer db.deinit();
        const sync_stats = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        if (!sync_stats.tree_changed and sync_stats.stat_cache_mutated) {
            try db.saveToFile(io, ctx.db_path);
        }
        const use_color = resolveUseColor(&db, color_opt, is_tty);
        if (json_mode) {
            const json_txt = try db.formatStatusJson(gpa, ctx.wt_id);
            defer gpa.free(json_txt);
            try stdout.writeAll(json_txt);
        } else if (short_mode) {
            const short_txt = try db.formatStatusShort(gpa, ctx.wt_id);
            defer gpa.free(short_txt);
            if (use_color) {
                try writeColorizedShortStatus(short_txt, stdout);
            } else {
                try stdout.writeAll(short_txt);
            }
        } else {
            try printStatus(&db, ctx.wt_id, sync_stats, verbose_mode, use_color, stdout);
        }
    } else if (std.mem.eql(u8, subcmd, "switch")) {
        const target = args_iter.next() orelse return error.MissingBranchName;
        if (std.mem.startsWith(u8, target, "-")) return error.UnknownFlag;
        if (args_iter.next()) |extra| {
            if (std.mem.startsWith(u8, extra, "-")) return error.UnknownFlag;
            return error.InvalidArguments;
        }
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();
        _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        _ = try db.switchBranch(ctx.wt_id, target);
        try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        try db.saveToFile(io, ctx.db_path);
        try stdout.print("Switched worktree wt{d} to branch '{s}' (dirty state auto-shelved/restored)\n", .{ ctx.wt_id, target });
    } else if (std.mem.eql(u8, subcmd, "commit")) {
        var msg_opt: ?[]const u8 = null;
        var flag_msg = false;
        var author_opt: ?[]const u8 = null;
        var positional_args: std.ArrayList([]const u8) = .empty;
        defer positional_args.deinit(gpa);
        var after_dashdash = false;

        while (args_iter.next()) |arg| {
            if (!after_dashdash and std.mem.eql(u8, arg, "--")) {
                after_dashdash = true;
            } else if (!after_dashdash and (std.mem.eql(u8, arg, "-m") or std.mem.eql(u8, arg, "--message"))) {
                msg_opt = args_iter.next() orelse return error.MissingCommitMessage;
                flag_msg = true;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "--message=")) {
                msg_opt = arg["--message=".len..];
                flag_msg = true;
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--author")) {
                author_opt = args_iter.next() orelse return error.MissingAuthor;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "--author=")) {
                author_opt = arg["--author=".len..];
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else {
                try positional_args.append(gpa, arg);
            }
        }

        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);

        var owned_editor_msg: ?[]u8 = null;
        defer if (owned_editor_msg) |m| gpa.free(m);

        const msg: []const u8 = if (flag_msg) blk_flag: {
            const raw_m = msg_opt orelse return error.MissingCommitMessage;
            const trimmed_m = std.mem.trim(u8, raw_m, " \r\n\t");
            if (trimmed_m.len == 0) return error.EmptyCommitMessage;
            break :blk_flag raw_m;
        } else if (positional_args.items.len > 0) blk_pos: {
            break :blk_pos positional_args.items[0];
        } else if (is_tty and (Io.File.stdin().isTty(io) catch false)) blk_ed: {
            const vcs_dir = std.fs.path.dirname(ctx.db_path) orelse ".vcs";
            owned_editor_msg = try readCommitMessageFromEditor(gpa, io, vcs_dir);
            break :blk_ed owned_editor_msg.?;
        } else {
            return error.MissingCommitMessage;
        };

        const path_filters: []const []const u8 = if (flag_msg)
            positional_args.items
        else if (positional_args.items.len > 1)
            positional_args.items[1..]
        else
            &.{};

        var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();
        _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        const author = try db.resolveCommitAuthorAlloc(gpa, author_opt);
        defer gpa.free(author);
        const cid = try db.commitWorktreePaths(ctx.wt_id, author, msg, path_filters);
        try db.saveToFile(io, ctx.db_path);
        try stdout.print("Created commit c{d}: {s}\n", .{ cid, msg });
    } else if (std.mem.eql(u8, subcmd, "squash")) {
        var flag_msg_opt: ?[]const u8 = null;
        var pos_args: std.ArrayList([]const u8) = .empty;
        defer pos_args.deinit(gpa);
        var after_dashdash = false;
        while (args_iter.next()) |arg| {
            if (!after_dashdash and std.mem.eql(u8, arg, "--")) {
                after_dashdash = true;
            } else if (!after_dashdash and (std.mem.eql(u8, arg, "-m") or std.mem.eql(u8, arg, "--message"))) {
                flag_msg_opt = args_iter.next() orelse return error.MissingCommitMessage;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "--message=")) {
                flag_msg_opt = arg["--message=".len..];
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else {
                try pos_args.append(gpa, arg);
            }
        }
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();
        _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        var target_cid_opt: ?repo_db.CommitId = null;
        var new_msg_opt: ?[]const u8 = flag_msg_opt;
        if (pos_args.items.len > 0) {
            const a1 = pos_args.items[0];
            if (db.resolveRevision(ctx.wt_id, a1)) |resolved_cid| {
                target_cid_opt = resolved_cid;
                if (new_msg_opt == null and pos_args.items.len > 1) {
                    new_msg_opt = pos_args.items[1];
                }
            } else |_| {
                if (new_msg_opt == null) new_msg_opt = a1;
            }
        }
        const new_cid = try db.squashCommit(ctx.wt_id, target_cid_opt, new_msg_opt);
        try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        try db.saveToFile(io, ctx.db_path);
        try stdout.print("Squashed commit into parent (with descendant auto-rebase) -> commit c{d}\n", .{new_cid});
    } else if (std.mem.eql(u8, subcmd, "fsck")) {
        var json_mode = false;
        while (args_iter.next()) |arg| {
            if (std.mem.eql(u8, arg, "--json")) json_mode = true else if (std.mem.startsWith(u8, arg, "-")) return error.UnknownFlag;
        }
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
        defer db.deinit();
        const report = try db.verifyIntegrity();
        if (json_mode) {
            try stdout.print(
                "{{\"status\":\"ok\",\"blobs\":{d},\"trees\":{d},\"commits\":{d},\"branches\":{d},\"worktrees\":{d},\"oplog\":{d}}}\n",
                .{
                    report.blobs_verified,
                    report.trees_verified,
                    report.commits_verified,
                    report.branches_verified,
                    report.worktrees_verified,
                    report.oplog_verified,
                },
            );
        } else {
            const pal = Palette.init(resolveUseColor(&db, global_color_opt, is_tty));
            try stdout.print(
                "{s}fsck ok:{s} blobs={d} (BLAKE3+INV-5), trees={d} (Z[A_bot] sum=1), commits={d} (DAG acyclic), branches={d}, worktrees={d}, oplog={d}\n",
                .{
                    pal.bold_green,
                    pal.reset,
                    report.blobs_verified,
                    report.trees_verified,
                    report.commits_verified,
                    report.branches_verified,
                    report.worktrees_verified,
                    report.oplog_verified,
                },
            );
        }
    } else if (std.mem.eql(u8, subcmd, "merge")) {
        var src_branches: std.ArrayList([]const u8) = .empty;
        defer src_branches.deinit(gpa);
        var merge_msg_opt: ?[]const u8 = null;
        var author_opt: ?[]const u8 = null;
        var after_dashdash = false;
        while (args_iter.next()) |arg| {
            if (!after_dashdash and std.mem.eql(u8, arg, "--")) {
                after_dashdash = true;
            } else if (!after_dashdash and (std.mem.eql(u8, arg, "-m") or std.mem.eql(u8, arg, "--message"))) {
                merge_msg_opt = args_iter.next() orelse return error.MissingCommitMessage;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "--message=")) {
                merge_msg_opt = arg["--message=".len..];
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--author")) {
                author_opt = args_iter.next() orelse return error.MissingAuthor;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "--author=")) {
                author_opt = arg["--author=".len..];
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else {
                try src_branches.append(gpa, arg);
            }
        }
        if (src_branches.items.len == 0) return error.MissingSourceBranch;
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();
        _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        const author = try db.resolveCommitAuthorAlloc(gpa, author_opt);
        defer gpa.free(author);
        const cid = try db.mergeMultipleBranches(
            ctx.wt_id,
            src_branches.items,
            author,
            merge_msg_opt orelse "Algebraic B+C-A merge",
        );
        try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        try db.saveToFile(io, ctx.db_path);
        const has_conf = db.treeHasConflicts(db.worktrees.items[ctx.wt_id].working_tree_id);
        try stdout.print("Merged {d} branch(es) -> commit c{d} (conflicts={any})\n", .{ src_branches.items.len, cid, has_conf });
    } else if (std.mem.eql(u8, subcmd, "amend")) {
        var flag_msg_opt: ?[]const u8 = null;
        var pos_args: std.ArrayList([]const u8) = .empty;
        defer pos_args.deinit(gpa);
        var after_dashdash = false;
        while (args_iter.next()) |arg| {
            if (!after_dashdash and std.mem.eql(u8, arg, "--")) {
                after_dashdash = true;
            } else if (!after_dashdash and (std.mem.eql(u8, arg, "-m") or std.mem.eql(u8, arg, "--message"))) {
                flag_msg_opt = args_iter.next() orelse return error.MissingCommitMessage;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "--message=")) {
                flag_msg_opt = arg["--message=".len..];
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else {
                try pos_args.append(gpa, arg);
            }
        }
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();
        _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        var target_cid_opt: ?repo_db.CommitId = null;
        var new_msg_opt: ?[]const u8 = flag_msg_opt;
        if (pos_args.items.len > 0) {
            const a1 = pos_args.items[0];
            if (db.resolveRevision(ctx.wt_id, a1)) |resolved_cid| {
                target_cid_opt = resolved_cid;
                if (new_msg_opt == null and pos_args.items.len > 1) {
                    new_msg_opt = pos_args.items[1];
                }
            } else |_| {
                if (new_msg_opt == null) new_msg_opt = a1;
            }
        }
        const new_cid = try db.amendCommit(ctx.wt_id, target_cid_opt, new_msg_opt);
        try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        try db.saveToFile(io, ctx.db_path);
        try stdout.print("Amended commit (with descendant auto-rebase) -> commit c{d}\n", .{new_cid});
    } else if (std.mem.eql(u8, subcmd, "blame")) {
        const path = args_iter.next() orelse return error.MissingFilePath;
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
        defer db.deinit();
        const cid = if (args_iter.next()) |rev_arg|
            try db.resolveRevision(ctx.wt_id, rev_arg)
        else
            db.branches.items[db.worktrees.items[ctx.wt_id].branch_id].head_commit;
        const blame_out = try db.blameFile(gpa, cid, path);
        defer gpa.free(blame_out);
        if (resolveUseColor(&db, global_color_opt, is_tty)) {
            try writeColorizedCommitPrefixLines(blame_out, stdout);
        } else {
            try stdout.writeAll(blame_out);
        }
    } else if (std.mem.eql(u8, subcmd, "rebase")) {
        const br = args_iter.next() orelse return error.MissingBranchName;
        const onto = args_iter.next() orelse return error.MissingOntoBranch;
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();
        _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        const cid = try db.rebaseCommitOnto(br, onto);
        try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        try db.saveToFile(io, ctx.db_path);
        try stdout.print("Rebased '{s}' onto '{s}' -> commit c{d}\n", .{ br, onto, cid });
    } else if (std.mem.eql(u8, subcmd, "resolve")) {
        const path = args_iter.next() orelse return error.MissingFilePath;
        const arg2 = args_iter.next() orelse return error.MissingContent;
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();
        _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        if (std.mem.eql(u8, arg2, "--ours")) {
            try db.resolveFileWithStrategy(ctx.wt_id, path, .ours);
        } else if (std.mem.eql(u8, arg2, "--theirs")) {
            try db.resolveFileWithStrategy(ctx.wt_id, path, .theirs);
        } else if (std.mem.eql(u8, arg2, "--base")) {
            try db.resolveFileWithStrategy(ctx.wt_id, path, .base);
        } else {
            try db.resolveFile(ctx.wt_id, path, arg2);
        }
        try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        try db.saveToFile(io, ctx.db_path);
        try stdout.print("Resolved conflict on '{s}' to clean basis term\n", .{path});
    } else if (std.mem.eql(u8, subcmd, "restore")) {
        const path = args_iter.next() orelse return error.MissingFilePath;
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();
        _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        const rev_cid: ?repo_db.CommitId = if (args_iter.next()) |rev_arg|
            try db.resolveRevision(ctx.wt_id, rev_arg)
        else
            null;
        const count = try db.restorePathFromRevision(ctx.wt_id, path, rev_cid);
        try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        try db.saveToFile(io, ctx.db_path);
        try stdout.print("Restored {d} path(s) matching '{s}'\n", .{ count, path });
    } else if (std.mem.eql(u8, subcmd, "cherry-pick")) {
        var rev_opt: ?[]const u8 = null;
        var msg_opt: ?[]const u8 = null;
        var author_opt: ?[]const u8 = null;
        var after_dashdash = false;
        while (args_iter.next()) |arg| {
            if (!after_dashdash and std.mem.eql(u8, arg, "--")) {
                after_dashdash = true;
            } else if (!after_dashdash and (std.mem.eql(u8, arg, "-m") or std.mem.eql(u8, arg, "--message"))) {
                msg_opt = args_iter.next() orelse return error.MissingCommitMessage;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "--message=")) {
                msg_opt = arg["--message=".len..];
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--author")) {
                author_opt = args_iter.next() orelse return error.MissingAuthor;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "--author=")) {
                author_opt = arg["--author=".len..];
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (rev_opt == null) {
                rev_opt = arg;
            } else if (msg_opt == null) {
                msg_opt = arg;
            }
        }
        const rev_arg = rev_opt orelse return error.MissingCommitId;
        const msg = msg_opt orelse "Algebraic cherry-pick";
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();
        _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        const author = try db.resolveCommitAuthorAlloc(gpa, author_opt);
        defer gpa.free(author);
        if (std.mem.indexOf(u8, rev_arg, "..")) |dot_idx| {
            const lhs = rev_arg[0..dot_idx];
            const rhs = rev_arg[dot_idx + 2 ..];
            const base_cid = try db.resolveRevision(ctx.wt_id, lhs);
            const tip_cid = try db.resolveRevision(ctx.wt_id, rhs);
            const new_cid = try db.cherryPickCommitRange(ctx.wt_id, base_cid, tip_cid, author, msg);
            try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Cherry-picked range c{d}..c{d} -> created commit c{d}\n", .{ base_cid, tip_cid, new_cid });
        } else {
            const target_cid = try db.resolveRevision(ctx.wt_id, rev_arg);
            const new_cid = try db.cherryPickCommit(ctx.wt_id, target_cid, author, msg);
            try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Cherry-picked commit c{d} -> created commit c{d}\n", .{ target_cid, new_cid });
        }
    } else if (std.mem.eql(u8, subcmd, "backout")) {
        var rev_opt: ?[]const u8 = null;
        var msg_opt: ?[]const u8 = null;
        var author_opt: ?[]const u8 = null;
        var after_dashdash = false;
        while (args_iter.next()) |arg| {
            if (!after_dashdash and std.mem.eql(u8, arg, "--")) {
                after_dashdash = true;
            } else if (!after_dashdash and (std.mem.eql(u8, arg, "-m") or std.mem.eql(u8, arg, "--message"))) {
                msg_opt = args_iter.next() orelse return error.MissingCommitMessage;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "--message=")) {
                msg_opt = arg["--message=".len..];
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--author")) {
                author_opt = args_iter.next() orelse return error.MissingAuthor;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "--author=")) {
                author_opt = arg["--author=".len..];
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (rev_opt == null) {
                rev_opt = arg;
            } else if (msg_opt == null) {
                msg_opt = arg;
            }
        }
        const rev_arg = rev_opt orelse return error.MissingCommitId;
        const msg = msg_opt orelse "Algebraic backout";
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();
        _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        const author = try db.resolveCommitAuthorAlloc(gpa, author_opt);
        defer gpa.free(author);
        if (std.mem.indexOf(u8, rev_arg, "..")) |dot_idx| {
            const lhs = rev_arg[0..dot_idx];
            const rhs = rev_arg[dot_idx + 2 ..];
            const base_cid = try db.resolveRevision(ctx.wt_id, lhs);
            const tip_cid = try db.resolveRevision(ctx.wt_id, rhs);
            const new_cid = try db.backoutCommitRange(ctx.wt_id, base_cid, tip_cid, author, msg);
            try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Backed out range c{d}..c{d} -> created commit c{d}\n", .{ base_cid, tip_cid, new_cid });
        } else {
            const target_cid = try db.resolveRevision(ctx.wt_id, rev_arg);
            const new_cid = try db.backoutCommit(ctx.wt_id, target_cid, author, msg);
            try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Backed out commit c{d} -> created commit c{d}\n", .{ target_cid, new_cid });
        }
    } else if (std.mem.eql(u8, subcmd, "tag")) {
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
        defer db.deinit();

        if (args_iter.next()) |arg1| {
            if (std.mem.eql(u8, arg1, "-d") or std.mem.eql(u8, arg1, "delete")) {
                const tag_name = args_iter.next() orelse return error.MissingTagName;
                if (try db.deleteTag(tag_name)) {
                    try db.saveToFile(io, ctx.db_path);
                    try stdout.print("Deleted tag '{s}'\n", .{tag_name});
                } else {
                    return error.TagNotFound;
                }
            } else {
                const target_cid = if (args_iter.next()) |rev_arg|
                    try db.resolveRevision(ctx.wt_id, rev_arg)
                else
                    db.branches.items[db.worktrees.items[ctx.wt_id].branch_id].head_commit;
                try db.createTag(arg1, target_cid);
                try db.saveToFile(io, ctx.db_path);
                try stdout.print("Tagged commit c{d} as '{s}'\n", .{ target_cid, arg1 });
            }
        } else {
            const pal = Palette.init(resolveUseColor(&db, global_color_opt, is_tty));
            for (db.tags.items) |t| {
                var sum_buf: [60]u8 = undefined;
                const summary = if (t.target_commit < db.commits.items.len)
                    formatCommitSummaryBuf(db.commits.items[t.target_commit].message, &sum_buf)
                else
                    "";
                if (summary.len > 0) {
                    try stdout.print("{s}{s}{s}\t{s}c{d}{s}  {s}{s}{s}\n", .{ pal.bold_yellow, t.name, pal.reset, pal.yellow, t.target_commit, pal.reset, pal.dim, summary, pal.reset });
                } else {
                    try stdout.print("{s}{s}{s}\t{s}c{d}{s}\n", .{ pal.bold_yellow, t.name, pal.reset, pal.yellow, t.target_commit, pal.reset });
                }
            }
        }
    } else if (std.mem.eql(u8, subcmd, "bisect")) {
        const good_rev = args_iter.next() orelse return error.MissingGoodRevision;
        const bad_rev = args_iter.next() orelse return error.MissingBadRevision;
        const path = args_iter.next() orelse return error.MissingFilePath;
        const needle = args_iter.next() orelse return error.MissingSearchNeedle;
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
        defer db.deinit();
        const good_cid = try db.resolveRevision(ctx.wt_id, good_rev);
        const bad_cid = try db.resolveRevision(ctx.wt_id, bad_rev);
        const culprit_cid = try db.bisectCommitRange(gpa, good_cid, bad_cid, path, needle);
        const rec = db.commits.items[culprit_cid];
        try stdout.print("c{d} is the first bad commit ({s}: \"{s}\")\n", .{ culprit_cid, rec.author, rec.message });
    } else if (std.mem.eql(u8, subcmd, "search")) {
        const needle = args_iter.next() orelse return error.MissingSearchNeedle;
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
        defer db.deinit();
        const results = try db.searchHistory(gpa, needle);
        defer gpa.free(results);
        if (resolveUseColor(&db, global_color_opt, is_tty)) {
            try writeColorizedCommitPrefixLines(results, stdout);
        } else {
            try stdout.writeAll(results);
        }
    } else if (std.mem.eql(u8, subcmd, "gc")) {
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        const stats = try sqlite_repo.compact(gpa, io, ctx.db_path);
        const before_mib = @as(f64, @floatFromInt(stats.before_bytes)) / (1024.0 * 1024.0);
        const after_mib = @as(f64, @floatFromInt(stats.after_bytes)) / (1024.0 * 1024.0);
        try stdout.print(
            "Compacted {s}: {d:.2} MiB -> {d:.2} MiB (blobs_repacked={d}, trees_repacked={d}); history and undo records preserved.\n",
            .{ ctx.db_path, before_mib, after_mib, stats.blobs_repacked, stats.trees_repacked },
        );
    } else if (std.mem.eql(u8, subcmd, "log")) {
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
        defer db.deinit();
        maybeBootstrapGitCacheTracking(gpa, io, ctx.db_path, &repository_lock, &db);
        const active_branch = db.branches.items[db.worktrees.items[ctx.wt_id].branch_id].name;
        var base_cid: ?repo_db.CommitId = null;
        var start_cid: ?repo_db.CommitId = db.branches.items[db.worktrees.items[ctx.wt_id].branch_id].head_commit;
        var max_count: ?usize = null;
        var include_stat = false;
        var json_mode = false;
        var oneline_mode = false;
        var color_opt: ?bool = global_color_opt;
        var path_filter: ?[]const u8 = null;
        var after_dashdash = false;
        while (args_iter.next()) |arg| {
            if (after_dashdash) {
                path_filter = arg;
            } else if (std.mem.eql(u8, arg, "--")) {
                after_dashdash = true;
            } else if (std.mem.eql(u8, arg, "--all") or std.mem.eql(u8, arg, "-a")) {
                start_cid = null;
            } else if (std.mem.eql(u8, arg, "--stat")) {
                include_stat = true;
            } else if (std.mem.eql(u8, arg, "--json")) {
                json_mode = true;
            } else if (std.mem.eql(u8, arg, "--oneline")) {
                oneline_mode = true;
            } else if (parseColorFlag(arg)) |cval| {
                color_opt = cval;
            } else if (std.mem.eql(u8, arg, "-n")) {
                const n_str = args_iter.next() orelse return error.MissingCount;
                max_count = try std.fmt.parseInt(usize, n_str, 10);
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (std.mem.indexOf(u8, arg, "..")) |dot_idx| {
                const lhs = arg[0..dot_idx];
                const rhs = arg[dot_idx + 2 ..];
                base_cid = if (lhs.len > 0) try db.resolveRevision(ctx.wt_id, lhs) else null;
                start_cid = if (rhs.len > 0) try db.resolveRevision(ctx.wt_id, rhs) else null;
            } else if (db.resolveRevision(ctx.wt_id, arg)) |resolved_cid| {
                start_cid = resolved_cid;
            } else |_| {
                path_filter = arg;
            }
        }
        const log_text = if (json_mode)
            try db.formatCommitLogJsonRange(gpa, base_cid, start_cid, max_count, path_filter)
        else if (oneline_mode)
            try db.formatCommitLogOneline(gpa, base_cid, start_cid, max_count, path_filter)
        else
            try db.formatCommitLogRange(gpa, base_cid, start_cid, max_count, include_stat, path_filter);
        defer gpa.free(log_text);
        if (!json_mode and resolveUseColor(&db, color_opt, is_tty)) {
            try writeColorizedCommitLog(&db, active_branch, log_text, stdout);
        } else {
            try stdout.writeAll(log_text);
        }
    } else if (std.mem.eql(u8, subcmd, "diff")) {
        var diff_args: std.ArrayList([]const u8) = .empty;
        defer diff_args.deinit(gpa);
        var has_explicit_range = false;
        while (args_iter.next()) |arg| {
            if (std.mem.indexOf(u8, arg, "..") != null) has_explicit_range = true;
            try diff_args.append(gpa, arg);
        }

        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
        defer db.deinit();
        if (!has_explicit_range) {
            _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        }
        const wt = db.worktrees.items[ctx.wt_id];
        const head_cid = db.branches.items[wt.branch_id].head_commit;
        var base_tid = db.commits.items[head_cid].root_tree_id;
        var target_tid = wt.working_tree_id;
        var path_filter: ?[]const u8 = null;
        var stat_only = false;
        var color_opt: ?bool = global_color_opt;
        var after_dashdash = false;
        for (diff_args.items) |arg| {
            if (after_dashdash) {
                path_filter = arg;
            } else if (std.mem.eql(u8, arg, "--")) {
                after_dashdash = true;
            } else if (std.mem.eql(u8, arg, "--stat")) {
                stat_only = true;
            } else if (parseColorFlag(arg)) |cval| {
                color_opt = cval;
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (std.mem.indexOf(u8, arg, "..")) |dot_idx| {
                const lhs = arg[0..dot_idx];
                const rhs = arg[dot_idx + 2 ..];
                const lhs_cid = if (lhs.len > 0) try db.resolveRevision(ctx.wt_id, lhs) else head_cid;
                const rhs_cid = if (rhs.len > 0) try db.resolveRevision(ctx.wt_id, rhs) else head_cid;
                base_tid = db.commits.items[lhs_cid].root_tree_id;
                target_tid = db.commits.items[rhs_cid].root_tree_id;
            } else if (db.resolveRevision(ctx.wt_id, arg)) |resolved_cid| {
                base_tid = db.commits.items[resolved_cid].root_tree_id;
            } else |_| {
                path_filter = arg;
            }
        }

        const diff_text = if (stat_only)
            try db.formatDiffStat(gpa, base_tid, target_tid)
        else
            try db.diffTreesUnifiedFiltered(gpa, base_tid, target_tid, path_filter);
        defer gpa.free(diff_text);
        if (resolveUseColor(&db, color_opt, is_tty)) {
            if (stat_only) {
                try writeColorizedDiffStat(diff_text, stdout);
            } else {
                try writeColorizedUnifiedDiff(diff_text, stdout);
            }
        } else {
            try stdout.writeAll(diff_text);
        }
    } else if (std.mem.eql(u8, subcmd, "draft")) {
        const draft_action = args_iter.next() orelse "list";
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        const draft_read_only = std.mem.eql(u8, draft_action, "list") or
            std.mem.eql(u8, draft_action, "--json") or
            std.mem.eql(u8, draft_action, "show");
        var db = if (draft_read_only)
            try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path)
        else
            try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();

        if (std.mem.eql(u8, draft_action, "list") or std.mem.eql(u8, draft_action, "--json")) {
            var json_mode = std.mem.eql(u8, draft_action, "--json");
            if (!json_mode) {
                if (args_iter.next()) |next_arg| {
                    if (std.mem.eql(u8, next_arg, "--json")) json_mode = true;
                }
            }
            const out_txt = if (json_mode)
                try db.formatDraftsJson(gpa)
            else
                try db.formatDraftsList(gpa);
            defer gpa.free(out_txt);
            if (!json_mode and resolveUseColor(&db, global_color_opt, is_tty)) {
                try writeColorizedDraftList(out_txt, stdout);
            } else {
                try stdout.writeAll(out_txt);
            }
        } else if (std.mem.eql(u8, draft_action, "show")) {
            const br_name = args_iter.next() orelse db.branches.items[db.worktrees.items[ctx.wt_id].branch_id].name;
            const diff_txt = try db.showBranchDraftDiff(gpa, ctx.wt_id, br_name);
            defer gpa.free(diff_txt);
            if (resolveUseColor(&db, global_color_opt, is_tty)) {
                try writeColorizedUnifiedDiff(diff_txt, stdout);
            } else {
                try stdout.writeAll(diff_txt);
            }
        } else if (std.mem.eql(u8, draft_action, "apply")) {
            const br_name = args_iter.next() orelse return error.MissingBranchName;
            _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
            _ = try db.applyBranchDraft(ctx.wt_id, br_name);
            try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Algebraically applied draft from branch '{s}' onto worktree wt{d}\n", .{ br_name, ctx.wt_id });
        } else if (std.mem.eql(u8, draft_action, "drop")) {
            const br_name = args_iter.next() orelse return error.MissingBranchName;
            if (try db.dropBranchDraft(ctx.wt_id, br_name)) {
                try db.saveToFile(io, ctx.db_path);
                try stdout.print("Dropped shelved draft for branch '{s}' (recoverable via undo)\n", .{br_name});
            } else {
                try stdout.print("No shelved draft found for branch '{s}'\n", .{br_name});
            }
        } else {
            return error.UnknownDraftAction;
        }
    } else if (std.mem.eql(u8, subcmd, "worktree")) {
        const wt_action = args_iter.next() orelse "list";
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        const wt_read_only = std.mem.eql(u8, wt_action, "list") or std.mem.eql(u8, wt_action, "--json");
        var db = if (wt_read_only)
            try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path)
        else
            try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();

        if (std.mem.eql(u8, wt_action, "list") or std.mem.eql(u8, wt_action, "--json")) {
            var json_mode = std.mem.eql(u8, wt_action, "--json");
            if (!json_mode) {
                if (args_iter.next()) |next_arg| {
                    if (std.mem.eql(u8, next_arg, "--json")) json_mode = true;
                }
            }
            if (json_mode) {
                const json_txt = try db.formatWorktreesJson(gpa);
                defer gpa.free(json_txt);
                try stdout.writeAll(json_txt);
            } else {
                const pal = Palette.init(resolveUseColor(&db, global_color_opt, is_tty));
                try stdout.print("{s}  ID    NAME              BRANCH              STATE    STATUS   PATH{s}\n", .{ pal.bold, pal.reset });
                for (db.worktrees.items) |wt| {
                    const br = db.branches.items[wt.branch_id];
                    const is_cur_wt = (wt.id == ctx.wt_id);
                    const mark_c = if (is_cur_wt) pal.bold_green else "";
                    const mark = if (is_cur_wt) "* " else "  ";
                    var id_buf: [16]u8 = undefined;
                    const id_txt = std.fmt.bufPrint(&id_buf, "wt{d}", .{wt.id}) catch "wt?";
                    const state_txt = if (wt.is_dirty) "dirty" else "clean";
                    const state_c = if (wt.is_dirty) pal.bold_yellow else pal.green;
                    const status_txt = if (wt.is_open) "open" else "closed";
                    const status_c = if (wt.is_open) pal.green else pal.dim;

                    try stdout.print("{s}{s}{s}", .{ mark_c, mark, if (is_cur_wt) pal.reset else "" });
                    try writeAlignedCol(stdout, pal.cyan, id_txt, pal.reset, 4);
                    try writeAlignedCol(stdout, pal.bold, wt.name, pal.reset, 16);
                    try writeAlignedCol(stdout, pal.bold_cyan, br.name, pal.reset, 18);
                    try writeAlignedCol(stdout, state_c, state_txt, pal.reset, 7);
                    try writeAlignedCol(stdout, status_c, status_txt, pal.reset, 7);
                    try stdout.print("{s}{s}{s}\n", .{ pal.dim, wt.fs_path, pal.reset });
                }
            }
        } else if (std.mem.eql(u8, wt_action, "add")) {
            const name = args_iter.next() orelse return error.MissingWorktreeName;
            const fs_path = args_iter.next() orelse return error.MissingWorktreePath;
            const br_name = args_iter.next() orelse name;
            const new_wt_id = try materializer.createLinkedWorktreeOnDisk(
                gpa,
                io,
                &db,
                ctx.db_path,
                name,
                fs_path,
                br_name,
            );
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Created linked worktree wt{d} ('{s}') at {s} on branch '{s}'\n", .{
                new_wt_id,
                name,
                fs_path,
                br_name,
            });
        } else if (std.mem.eql(u8, wt_action, "close")) {
            const name = args_iter.next() orelse return error.MissingWorktreeName;
            const wid = db.findWorktreeByName(name) orelse return error.WorktreeNotFound;
            _ = materializer.syncWorktreeFromDisk(gpa, io, &db, wid, db.worktrees.items[wid].fs_path) catch {};
            try db.closeWorktree(wid);
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Closed worktree wt{d} ('{s}') (uncommitted drafts preserved in single DB)\n", .{ wid, name });
        } else if (std.mem.eql(u8, wt_action, "reopen")) {
            const name = args_iter.next() orelse return error.MissingWorktreeName;
            const wid = db.findWorktreeByName(name) orelse return error.WorktreeNotFound;
            try db.reopenWorktree(wid);
            try materializer.materializeWorktreeToDir(gpa, io, &db, wid, db.worktrees.items[wid].fs_path);
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Reopened worktree wt{d} ('{s}')\n", .{ wid, name });
        } else {
            return error.UnknownWorktreeAction;
        }
    } else if (std.mem.eql(u8, subcmd, "undo")) {
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();
        if (try db.undo()) {
            try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Undid last operation via single-DB oplog.\n", .{});
        } else {
            try stdout.print("Oplog is empty; nothing to undo.\n", .{});
        }
    } else if (std.mem.eql(u8, subcmd, "redo")) {
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();
        if (try db.redo()) {
            try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Redid operation via single-DB redo stack.\n", .{});
        } else {
            try stdout.print("Redo stack is empty; nothing to redo.\n", .{});
        }
    } else if (std.mem.eql(u8, subcmd, "oplog")) {
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
        defer db.deinit();

        var json_mode = false;
        var max_count: ?usize = null;
        var restore_idx_opt: ?usize = null;
        while (args_iter.next()) |arg| {
            if (std.mem.eql(u8, arg, "--json")) {
                json_mode = true;
            } else if (std.mem.eql(u8, arg, "-n")) {
                const n_str = args_iter.next() orelse return error.MissingCount;
                max_count = try std.fmt.parseInt(usize, n_str, 10);
            } else if (std.mem.eql(u8, arg, "restore")) {
                const idx_str = args_iter.next() orelse return error.MissingOplogIndex;
                restore_idx_opt = try std.fmt.parseInt(usize, idx_str, 10);
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else {
                return error.InvalidArguments;
            }
        }

        if (restore_idx_opt) |r_idx| {
            try db.restoreOplogAtIndex(r_idx);
            try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Restored repository state from oplog[{d}] (recoverable via undo).\n", .{r_idx});
        } else if (json_mode) {
            const json_txt = try db.formatOplogJson(gpa, max_count);
            defer gpa.free(json_txt);
            try stdout.writeAll(json_txt);
        } else {
            const pal = Palette.init(resolveUseColor(&db, global_color_opt, is_tty));
            try stdout.print("{s}Single-DB Oplog ({d} entries):{s}\n", .{ pal.bold, db.oplog.items.len, pal.reset });
            var emitted: usize = 0;
            var idx = db.oplog.items.len;
            while (idx > 0) {
                idx -= 1;
                if (max_count) |limit| {
                    if (emitted >= limit) break;
                }
                emitted += 1;
                const op = db.oplog.items[idx];
                try stdout.print("  {s}[{d}]{s} {s}\n", .{ pal.yellow, idx, pal.reset, op.command_desc });
            }
        }
    } else if (std.mem.eql(u8, subcmd, "archive")) {
        const out_path = args_iter.next() orelse return error.MissingOutputPath;
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
        defer db.deinit();

        var rev_cid = db.branches.items[db.worktrees.items[ctx.wt_id].branch_id].head_commit;
        var prefix: []const u8 = "";
        while (args_iter.next()) |arg| {
            if (std.mem.eql(u8, arg, "--prefix")) {
                prefix = args_iter.next() orelse return error.MissingPrefix;
            } else if (std.mem.startsWith(u8, arg, "--prefix=")) {
                prefix = arg["--prefix=".len..];
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else {
                rev_cid = try db.resolveRevision(ctx.wt_id, arg);
            }
        }

        const f = try Io.Dir.cwd().createFile(io, out_path, .{});
        defer f.close(io);
        const buf = try gpa.alloc(u8, 64 * 1024);
        defer gpa.free(buf);
        var w: Io.File.Writer = .init(f, io, buf);
        const written_bytes = try db.exportRevisionTarToWriter(gpa, rev_cid, prefix, &w.interface);
        try w.interface.flush();
        try stdout.print("Exported POSIX tar archive for c{d} ({d} bytes) to {s}\n", .{ rev_cid, written_bytes, out_path });
    } else if (std.mem.eql(u8, subcmd, "git-export")) {
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
        defer db.deinit();
        const stream = try git_interop.emitFastExportStream(gpa, &db);
        defer gpa.free(stream);
        if (args_iter.next()) |out_path| {
            const f = try Io.Dir.cwd().createFile(io, out_path, .{});
            defer f.close(io);
            var buf: [4096]u8 = undefined;
            var w: Io.File.Writer = .init(f, io, &buf);
            try w.interface.writeAll(stream);
            try w.interface.flush();
            try stdout.print("Exported git fast-import stream ({d} bytes) to {s}\n", .{ stream.len, out_path });
        } else {
            try stdout.writeAll(stream);
        }
    } else if (std.mem.eql(u8, subcmd, "git-import")) {
        const in_path = args_iter.next() orelse return error.MissingFastExportFile;
        const in_file = try Io.Dir.cwd().openFile(io, in_path, .{});
        defer in_file.close(io);
        const rbuf = try gpa.alloc(u8, 256 * 1024);
        defer gpa.free(rbuf);
        var file_reader: Io.File.Reader = .init(in_file, io, rbuf);

        const vcs_dir = if (std.mem.eql(u8, workspace_dir, "."))
            try gpa.dupe(u8, ".vcs")
        else
            try std.fmt.allocPrint(gpa, "{s}/.vcs", .{workspace_dir});
        defer gpa.free(vcs_dir);

        const db_path = if (std.mem.eql(u8, workspace_dir, "."))
            try gpa.dupe(u8, ".vcs/db.vcs")
        else
            try std.fmt.allocPrint(gpa, "{s}/.vcs/db.vcs", .{workspace_dir});
        defer gpa.free(db_path);

        var loaded_existing = true;
        var db = repo_db.RepoDb.loadFromFile(gpa, io, db_path) catch |err| switch (err) {
            error.FileNotFound => blk: {
                loaded_existing = false;
                try Io.Dir.cwd().createDirPath(io, vcs_dir);
                break :blk try repo_db.RepoDb.initNew(gpa, workspace_dir);
            },
            else => return err,
        };
        defer db.deinit();

        try Io.Dir.cwd().createDirPath(io, vcs_dir);
        if (repository_lock == null) {
            repository_lock = try repo_lock.acquire(gpa, io, db_path);
        }
        if (loaded_existing) try db.recordImportOplog();
        try sqlite_repo.beginImportSpool(&db, io, vcs_dir);
        progress.reportStage("Importing fast-export stream...");
        git_interop.importFastExportReader(gpa, &db, &file_reader.interface) catch |err| {
            if (err == error.ReadFailed) {
                if (file_reader.err) |io_err| return io_err;
            }
            return err;
        };
        try materializer.materializeWorktreeToDir(gpa, io, &db, 0, workspace_dir);
        progress.reportStage("Saving repository database...");
        try db.saveToFile(io, db_path);
        progress.clearCurrent();
        try stdout.print("Imported git fast-export stream from {s} (commits={d}, branches={d})\n", .{
            in_path,
            db.commits.items.len,
            db.branches.items.len,
        });
    } else if (std.mem.eql(u8, subcmd, "clone")) {
        var local_network = false;
        var explicit_device: ?[]const u8 = null;
        var pos_args: std.ArrayList([]const u8) = .empty;
        defer pos_args.deinit(gpa);
        var after_dashdash = false;
        while (args_iter.next()) |arg| {
            if (!after_dashdash and std.mem.eql(u8, arg, "--")) {
                after_dashdash = true;
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--local")) {
                local_network = true;
            } else if (!after_dashdash and (std.mem.eql(u8, arg, "--device") or std.mem.eql(u8, arg, "-d"))) {
                explicit_device = args_iter.next() orelse return error.InvalidPeerArguments;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "--device=")) {
                explicit_device = arg["--device=".len..];
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else {
                try pos_args.append(gpa, arg);
            }
        }
        if (pos_args.items.len == 0) return error.MissingRemotePath;
        const src_arg = pos_args.items[0];
        if (pos_args.items.len > 2) return error.InvalidPeerArguments;

        const clone_home = if (home_opt) |h| h else try peer_defaults.rootPath(gpa);
        defer if (home_opt == null) gpa.free(clone_home);

        var paired_inspect_opt: ?server_control.RemoteRepoInspect = null;
        defer if (paired_inspect_opt) |pi| pi.deinit(gpa);
        var paired_clone_link: ?[]const u8 = null;
        var paired_clone_dev: ?[]u8 = null;
        defer if (paired_clone_dev) |d| gpa.free(d);
        var paired_clone_repo: ?[]const u8 = null;
        var owned_clone_repo: ?[]u8 = null;
        defer if (owned_clone_repo) |r| gpa.free(r);

        if (std.mem.startsWith(u8, src_arg, "zigvcs-server://")) {
            var conn_arena = std.heap.ArenaAllocator.init(gpa);
            defer conn_arena.deinit();
            const ca = conn_arena.allocator();
            const p2p_proto = @import("p2p/protocol.zig");
            const slink = try server_control.ServerLink.parse(src_arg);
            if (slink.token.len != 0) return error.InvalidServerLink;
            if (slink.repo.len == 0) return error.MissingRemoteRepositoryName;
            progress.reportStage("Connecting & redeeming repository access...");
            const dev_path = if (explicit_device) |ep|
                try ca.dupe(u8, ep)
            else
                try (peer_defaults.Defaults{ .root = clone_home }).deviceFile(ca, io);
            const creds = try peer_cli.readDevice(ca, io, dev_path);
            const ep_hex = std.fmt.bytesToHex(slink.endpoint, .lower);
            const target_addr = if (slink.address.len != 0) slink.address else &ep_hex;
            const ConnRes = struct { connected: bool = true, server: []const u8, endpoint: []const u8, address: []const u8 = "", role: []const u8 = "guest", scope: []const u8 = "*" };
            const conn_res = try server_control.callServerResult(ca, io, target_addr, slink.endpoint, creds, .{
                .action = "server_connect",
                .token = slink.invite,
            }, local_network, ConnRes);
            const existing_srvs = try server_control.listServers(ca, io, clone_home);
            var alias_buf: ?[]const u8 = null;
            var existing_owner = false;
            for (existing_srvs) |s| {
                if (std.mem.eql(u8, s.endpoint, &ep_hex)) {
                    alias_buf = s.name;
                    existing_owner = s.isOwnerProfile();
                    break;
                }
            }
            if (alias_buf == null) {
                alias_buf = try server_control.serverPetnameAlloc(ca, slink.endpoint);
            }
            if (!existing_owner) {
                const user_hex = try p2p_proto.hex(ca, &creds.certificate.user);
                try server_control.saveServer(ca, io, clone_home, .{
                    .name = alias_buf.?,
                    .server = conn_res.server,
                    .endpoint = conn_res.endpoint,
                    .address = if (slink.address.len != 0) slink.address else conn_res.address,
                    .device_file = dev_path,
                    .user = user_hex,
                    .role = conn_res.role,
                });
            }
            progress.reportStage("Resolving remote repository...");
            paired_inspect_opt = try server_control.inspectRemoteRepoForClone(gpa, io, clone_home, alias_buf.?, slink.repo, local_network);
            paired_clone_link = paired_inspect_opt.?.link;
            paired_clone_dev = try gpa.dupe(u8, dev_path);
            owned_clone_repo = try gpa.dupe(u8, slink.repo);
            paired_clone_repo = owned_clone_repo;
        } else if (!std.mem.startsWith(u8, src_arg, "zigvcs://") and
            !git_interop.isGitRemote(gpa, io, src_arg) and
            !remotePathExists(gpa, io, src_arg))
        {
            if (server_control.parseServerRepoSpec(src_arg)) |spec| {
                if (server_control.loadServer(gpa, io, clone_home, spec.server)) |srv_chk| {
                    srv_chk.deinit(gpa);
                    progress.reportStage("Resolving remote repository...");
                    paired_inspect_opt = try server_control.inspectRemoteRepoForClone(gpa, io, clone_home, spec.server, spec.repo, local_network);
                    paired_clone_link = paired_inspect_opt.?.link;
                    paired_clone_dev = try gpa.dupe(u8, paired_inspect_opt.?.server.device_file);
                    paired_clone_repo = spec.repo;
                } else |_| {}
            }
        }

        if (std.mem.startsWith(u8, src_arg, "zigvcs://") or paired_clone_link != null) {
            const eff_link = paired_clone_link orelse src_arg;
            const link = try collab_link.Link.parse(eff_link);
            const proj_hex = std.fmt.bytesToHex(link.project, .lower);
            const inferred_dir = if (paired_clone_repo) |rname|
                try gpa.dupe(u8, rname)
            else
                try std.fmt.allocPrint(gpa, "repo-{s}", .{proj_hex[0..8]});
            defer gpa.free(inferred_dir);
            const dst_dir_raw = if (pos_args.items.len > 1) pos_args.items[1] else inferred_dir;
            const trimmed_dst = std.mem.trimEnd(u8, dst_dir_raw, "/");
            const dst_dir = if (trimmed_dst.len == 0 or std.mem.eql(u8, trimmed_dst, "."))
                workspace_dir
            else if (std.fs.path.isAbsolute(trimmed_dst) or std.mem.eql(u8, workspace_dir, "."))
                trimmed_dst
            else
                try std.fs.path.join(gpa, &.{ workspace_dir, trimmed_dst });
            defer if (!std.mem.eql(u8, dst_dir, workspace_dir) and !std.mem.eql(u8, dst_dir, trimmed_dst)) gpa.free(dst_dir);

            const dst_vcs_dir = try std.fmt.allocPrint(gpa, "{s}/.vcs", .{dst_dir});
            defer gpa.free(dst_vcs_dir);
            const dst_db_path = try std.fmt.allocPrint(gpa, "{s}/.vcs/db.vcs", .{dst_dir});
            defer gpa.free(dst_db_path);

            try Io.Dir.cwd().createDirPath(io, dst_vcs_dir);
            {
                const init_lock = try repo_lock.acquire(gpa, io, dst_db_path);
                defer init_lock.close(io);
                var init_db = try repo_db.RepoDb.initNew(gpa, dst_dir);
                defer init_db.deinit();
                try init_db.saveToFile(io, dst_db_path);
            }

            const dev_path = if (explicit_device) |ep|
                try gpa.dupe(u8, ep)
            else if (paired_clone_dev) |pd|
                try gpa.dupe(u8, pd)
            else
                try (peer_defaults.Defaults{ .root = clone_home }).deviceFile(gpa, io);
            defer gpa.free(dev_path);

            var discard_buf: [256]u8 = undefined;
            var discard = Io.Writer.fixed(&discard_buf);
            try peer_cli.executeWithHome(gpa, io, dst_dir, &.{ "add", "origin", eff_link, dev_path, "main" }, &discard, clone_home);
            if (paired_inspect_opt) |pi| {
                if (pi.mirrors.len > 0) {
                    try peer_local.upsertPeerWithMirrorsAndRefreshPending(gpa, io, dst_dir, "origin", eff_link, dev_path, "main", pi.mirrors);
                }
            }

            if (link.invite.len > 0) {
                progress.reportStage("Redeeming repository invite...");
                var redeem_arena = std.heap.ArenaAllocator.init(gpa);
                defer redeem_arena.deinit();
                const ra = redeem_arena.allocator();
                const creds = try peer_cli.readDevice(ra, io, dev_path);
                var req_id: [16]u8 = undefined;
                try io.randomSecure(&req_id);
                const caller: collab_cli.Caller = .{
                    .a = ra,
                    .io = io,
                    .path = dst_db_path,
                    .address = eff_link,
                    .credentials = creds,
                    .local_network = local_network,
                    .json = true,
                };
                const redeem_resp = try caller.call(.{ .action = .invite_redeem, .id = link.invite }, req_id);
                const Env = struct { ok: bool, err: ?[]const u8 = null };
                const env = std.json.parseFromSliceLeaky(Env, ra, redeem_resp, .{ .ignore_unknown_fields = true }) catch return error.InvalidCollaborationResponse;
                if (!env.ok) return collab_cli.mapRemoteError(env.err);
            }

            var sync_args: std.ArrayList([]const u8) = .empty;
            defer sync_args.deinit(gpa);
            try sync_args.appendSlice(gpa, &.{ "fetch", "origin", "main" });
            if (local_network) try sync_args.append(gpa, "--local");
            if (paired_inspect_opt) |pi| {
                if (pi.read_endpoints.len > 0) {
                    try sync_args.appendSlice(gpa, &.{ "--prefer-endpoint", pi.read_endpoints[0] });
                }
            }
            var fetch_aw: Io.Writer.Allocating = .init(gpa);
            defer fetch_aw.deinit();
            progress.reportStage("Connecting to peer...");
            _ = try peer_local.syncNamed(gpa, io, dst_dir, sync_args.items, &fetch_aw.writer);

            const fin_lock = try repo_lock.acquire(gpa, io, dst_db_path);
            defer fin_lock.close(io);
            var cloned_db = try repo_db.RepoDb.loadFromFile(gpa, io, dst_db_path);
            defer cloned_db.deinit();

            const tracking = try std.fmt.allocPrint(gpa, "peers/{s}/main", .{proj_hex});
            defer gpa.free(tracking);
            if (cloned_db.findBranchByName(tracking)) |t_bid| {
                const fetched_cid = cloned_db.branches.items[t_bid].head_commit;
                const main_bid = cloned_db.findBranchByName("main").?;
                cloned_db.branches.items[main_bid].head_commit = fetched_cid;
                cloned_db.worktrees.items[0].branch_id = main_bid;
                cloned_db.worktrees.items[0].working_tree_id = cloned_db.commits.items[fetched_cid].root_tree_id;
                cloned_db.worktrees.items[0].is_dirty = false;
                try cloned_db.setRemoteTrackingHead("origin", "main", fetched_cid);
                try materializer.materializeWorktreeToDir(gpa, io, &cloned_db, 0, dst_dir);
                progress.reportStage("Saving repository database...");
                try cloned_db.saveToFile(io, dst_db_path);
            }
            progress.clearCurrent();
            try stdout.print("Cloned zigvcs:// project {s} into {s} (origin, branch: main, commits={d})\n", .{
                proj_hex[0..12],
                dst_dir,
                cloned_db.commits.items.len,
            });
            try stdout.flush();
            return;
        }

        const dst_dir_raw = if (pos_args.items.len > 1) pos_args.items[1] else git_interop.inferCloneDirName(src_arg);
        const trimmed_dst = std.mem.trimEnd(u8, dst_dir_raw, "/");
        const dst_dir = if (trimmed_dst.len == 0 or std.mem.eql(u8, trimmed_dst, "."))
            workspace_dir
        else
            trimmed_dst;

        const dst_vcs_dir = try std.fmt.allocPrint(gpa, "{s}/.vcs", .{dst_dir});
        defer gpa.free(dst_vcs_dir);
        const dst_db_path = try std.fmt.allocPrint(gpa, "{s}/.vcs/db.vcs", .{dst_dir});
        defer gpa.free(dst_db_path);

        try Io.Dir.cwd().createDirPath(io, dst_vcs_dir);
        const clone_lock = try repo_lock.acquire(gpa, io, dst_db_path);
        defer clone_lock.close(io);

        var cloned_db = if (git_interop.isGitRemote(gpa, io, src_arg))
            try git_interop.loadRepoDbFromGitRemote(gpa, io, dst_vcs_dir, src_arg)
        else blk: {
            const src_db_path = try resolveRemoteDbPath(gpa, io, src_arg);
            defer gpa.free(src_db_path);
            const src_lock = repo_lock.acquireShared(gpa, io, src_db_path) catch |err| switch (err) {
                error.FileNotFound => return error.InvalidRepositoryDatabase,
                else => return err,
            };
            defer src_lock.close(io);
            progress.reportStage("Copying repository database...");
            try sqlite_repo.copyRepository(gpa, io, src_db_path, dst_db_path);
            break :blk try sqlite_repo.loadForClone(gpa, dst_db_path);
        };
        defer cloned_db.deinit();

        try cloned_db.prepareAsFreshClone(dst_dir, src_arg);
        try materializer.materializeWorktreeToDir(gpa, io, &cloned_db, 0, dst_dir);
        progress.reportStage("Saving repository database...");
        try cloned_db.saveToFile(io, dst_db_path);
        progress.clearCurrent();
        try stdout.print("Cloned {s} into {s} (origin='{s}', commits={d}, branches={d})\n", .{
            src_arg,
            dst_dir,
            src_arg,
            cloned_db.commits.items.len,
            cloned_db.branches.items.len,
        });
    } else if (std.mem.eql(u8, subcmd, "remote")) {
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        const action = args_iter.next() orelse "list";
        if (std.mem.eql(u8, action, "list") or std.mem.eql(u8, action, "-v")) {
            var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
            defer db.deinit();
            const use_color = resolveUseColor(&db, global_color_opt, is_tty);
            const pal = Palette.init(use_color);
            const active_br = db.branches.items[db.worktrees.items[ctx.wt_id].branch_id].name;
            for (db.remotes.items) |r| {
                const r_spec = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ r.name, active_br });
                defer gpa.free(r_spec);
                const r_cid_opt = db.resolveRemoteTrackingCommit(r_spec);
                try writeAlignedCol(stdout, pal.bold_cyan, r.name, pal.reset, 16);
                if (r_cid_opt) |rcid| {
                    try stdout.print("{s}{s}{s} {s}[{s}: c{d}]{s}\n", .{ pal.dim, r.path, pal.reset, pal.yellow, active_br, rcid, pal.reset });
                } else {
                    try stdout.print("{s}{s}{s}\n", .{ pal.dim, r.path, pal.reset });
                }
            }
            var peer_arena = std.heap.ArenaAllocator.init(gpa);
            defer peer_arena.deinit();
            for (db.configs.items) |cfg| {
                if (!std.mem.startsWith(u8, cfg.name, "local.peer.")) continue;
                const pname = cfg.name["local.peer.".len..];
                if (peer_local.resolve(peer_arena.allocator(), &db, pname)) |peer_val| {
                    var lbuf: [96]u8 = undefined;
                    const compact_link = server_control.formatCompactLink(peer_val.link, &lbuf);
                    const p_spec = try std.fmt.allocPrint(peer_arena.allocator(), "{s}/{s}", .{ pname, peer_val.branch });
                    const p_cid_opt: ?repo_db.CommitId = db.resolveRemoteTrackingCommit(p_spec) orelse if (db.resolveBranchOrPeerRef(p_spec)) |bid| db.branches.items[bid].head_commit else null;
                    try writeAlignedCol(stdout, pal.bold_cyan, pname, pal.reset, 16);
                    if (p_cid_opt) |pcid| {
                        try stdout.print("{s}{s}{s} {s}(peer, branch: {s}){s} {s}[c{d}]{s}", .{ pal.dim, compact_link, pal.reset, pal.cyan, peer_val.branch, pal.reset, pal.yellow, pcid, pal.reset });
                    } else {
                        try stdout.print("{s}{s}{s} {s}(peer, branch: {s}){s}", .{ pal.dim, compact_link, pal.reset, pal.cyan, peer_val.branch, pal.reset });
                    }
                    if (peer_val.mirrors.len > 0) {
                        try stdout.print(" {s}(+{d} mirror{s}){s}", .{ pal.dim, peer_val.mirrors.len, if (peer_val.mirrors.len == 1) "" else "s", pal.reset });
                    }
                    try stdout.writeByte('\n');
                } else |_| {}
            }
        } else if (std.mem.eql(u8, action, "add") or std.mem.eql(u8, action, "set-url")) {
            const name = args_iter.next() orelse return error.MissingRemoteName;
            const path = args_iter.next() orelse return error.MissingRemotePath;
            const effective_home = if (home_opt) |h| h else try peer_defaults.rootPath(gpa);
            defer if (home_opt == null) gpa.free(effective_home);
            const is_paired_spec = if (server_control.parseServerRepoSpec(path)) |spec| blk_sp: {
                if (server_control.loadServer(gpa, io, effective_home, spec.server)) |srv_chk| {
                    srv_chk.deinit(gpa);
                    break :blk_sp true;
                } else |_| break :blk_sp false;
            } else false;
            if (std.mem.startsWith(u8, path, "zigvcs://") or is_paired_spec) {
                if (std.mem.eql(u8, action, "set-url")) {
                    var db_chk = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
                    const existed = peer_local.hasPeer(gpa, &db_chk, name);
                    db_chk.deinit();
                    if (repository_lock) |lf| {
                        lf.close(io);
                        repository_lock = null;
                    }
                    if (existed) {
                        var dev_buf: [256]u8 = undefined;
                        var dw = Io.Writer.fixed(&dev_buf);
                        try peer_cli.executeWithHome(gpa, io, workspace_dir, &.{ "remove", name }, &dw, effective_home);
                    }
                } else {
                    if (repository_lock) |lf| {
                        lf.close(io);
                        repository_lock = null;
                    }
                }
                var add_args: std.ArrayList([]const u8) = .empty;
                defer add_args.deinit(gpa);
                try add_args.appendSlice(gpa, &.{ "add", name, path });
                if (args_iter.next()) |opt1| try add_args.append(gpa, opt1);
                if (args_iter.next()) |opt2| try add_args.append(gpa, opt2);
                try peer_cli.executeWithHome(gpa, io, workspace_dir, add_args.items, stdout, effective_home);
                try stdout.flush();
                return;
            }
            var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
            defer db.deinit();
            try db.setRemote(name, path);
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Configured remote '{s}' -> '{s}'\n", .{ name, path });
        } else if (std.mem.eql(u8, action, "remove") or std.mem.eql(u8, action, "rm")) {
            const name = args_iter.next() orelse return error.MissingRemoteName;
            var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
            const is_peer = peer_local.hasPeer(gpa, &db, name);
            if (is_peer) {
                db.deinit();
                if (repository_lock) |lf| {
                    lf.close(io);
                    repository_lock = null;
                }
                try peer_cli.execute(gpa, io, workspace_dir, &.{ "remove", name }, stdout);
                try stdout.flush();
                return;
            }
            defer db.deinit();
            if (try db.removeRemote(name)) {
                try db.saveToFile(io, ctx.db_path);
                try stdout.print("Removed remote '{s}'\n", .{name});
            } else {
                return error.RemoteNotFound;
            }
        } else {
            return error.UnknownRemoteAction;
        }
    } else if (std.mem.eql(u8, subcmd, "fetch")) {
        var pos_args: std.ArrayList([]const u8) = .empty;
        defer pos_args.deinit(gpa);
        var local_network = false;
        var json_mode = false;
        var after_dashdash = false;
        while (args_iter.next()) |arg| {
            if (!after_dashdash and std.mem.eql(u8, arg, "--")) {
                after_dashdash = true;
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--local")) {
                local_network = true;
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--json")) {
                json_mode = true;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else {
                try pos_args.append(gpa, arg);
            }
        }

        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        {
            const effective_home = if (home_opt) |h| h else try peer_defaults.rootPath(gpa);
            defer if (home_opt == null) gpa.free(effective_home);
            var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
            if (try resolveP2pSyncInvocation(gpa, io, &db, ctx.wt_id, "fetch", pos_args.items, local_network, json_mode, effective_home)) |p2p_args| {
                defer {
                    for (p2p_args.items) |it| gpa.free(it);
                    gpa.free(p2p_args.items);
                }
                db.deinit();
                if (repository_lock) |lf| {
                    lf.close(io);
                    repository_lock = null;
                }
                if (p2p_args.is_direct_link) {
                    const sync_mod = @import("collab/sync.zig");
                    try sync_mod.execute(gpa, io, ctx.db_path, p2p_args.items, stdout);
                } else {
                    _ = try peer_local.syncNamed(gpa, io, workspace_dir, p2p_args.items, stdout);
                }
                try stdout.flush();
                return;
            }
            defer db.deinit();

            const vcs_dir = std.fs.path.dirname(ctx.db_path) orelse ".vcs";
            const target = resolveSyncRemoteAndBranch(gpa, io, &db, ctx.wt_id, pos_args.items);
            const resolved_remote = db.resolveRemoteOrPath(target.remote_arg);
            const is_git_remote = git_interop.isGitRemote(gpa, io, resolved_remote);

            var remote_db = try loadRemoteRepoDb(gpa, io, vcs_dir, resolved_remote, is_git_remote);
            defer remote_db.deinit();

            const fetched_cid = try db.fetchFromRemote(&remote_db, target.branch_name);
            if (db.findRemotePath(target.remote_arg) != null) {
                try db.recordRemoteTrackingFromSnap(target.remote_arg, &remote_db);
            }
            try db.saveToFile(io, ctx.db_path);
            progress.clearCurrent();
            try stdout.print("Fetched '{s}' from {s} -> local commit c{d}\n", .{ target.branch_name, target.remote_arg, fetched_cid });
        }
    } else if (std.mem.eql(u8, subcmd, "pull")) {
        var pos_args: std.ArrayList([]const u8) = .empty;
        defer pos_args.deinit(gpa);
        var local_network = false;
        var json_mode = false;
        var after_dashdash = false;
        while (args_iter.next()) |arg| {
            if (!after_dashdash and std.mem.eql(u8, arg, "--")) {
                after_dashdash = true;
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--local")) {
                local_network = true;
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--json")) {
                json_mode = true;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else {
                try pos_args.append(gpa, arg);
            }
        }

        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        {
            const effective_home = if (home_opt) |h| h else try peer_defaults.rootPath(gpa);
            defer if (home_opt == null) gpa.free(effective_home);
            var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
            if (try resolveP2pSyncInvocation(gpa, io, &db, ctx.wt_id, "pull", pos_args.items, local_network, json_mode, effective_home)) |p2p_args| {
                defer {
                    for (p2p_args.items) |it| gpa.free(it);
                    gpa.free(p2p_args.items);
                }
                db.deinit();
                if (repository_lock) |lf| {
                    lf.close(io);
                    repository_lock = null;
                }
                if (p2p_args.is_direct_link) {
                    const sync_mod = @import("collab/sync.zig");
                    var fw = Io.Writer.Allocating.init(gpa);
                    defer fw.deinit();
                    try sync_mod.execute(gpa, io, ctx.db_path, p2p_args.items, &fw.writer);
                    const link = try collab_link.Link.parse(p2p_args.items[1]);
                    const tracking = try std.fmt.allocPrint(gpa, "peers/{s}/{s}", .{ std.fmt.bytesToHex(link.project, .lower), p2p_args.items[2] });
                    defer gpa.free(tracking);
                    const lock_w = try repo_lock.acquire(gpa, io, ctx.db_path);
                    defer lock_w.close(io);
                    var db_m = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
                    defer db_m.deinit();
                    _ = try materializer.syncWorktreeFromDisk(gpa, io, &db_m, ctx.wt_id, ctx.worktree_dir);
                    const author_m = try db_m.resolveCommitAuthorAlloc(gpa, null);
                    defer gpa.free(author_m);
                    const pulled_m = try db_m.mergeBranch(ctx.wt_id, tracking, author_m, "Pull zigvcs:// peer");
                    try materializer.materializeWorktreeToDir(gpa, io, &db_m, ctx.wt_id, ctx.worktree_dir);
                    try db_m.saveToFile(io, ctx.db_path);
                    progress.clearCurrent();
                    try stdout.print("Pulled '{s}' -> commit c{d}\n", .{ p2p_args.items[2], pulled_m });
                } else {
                    _ = try peer_local.syncNamed(gpa, io, workspace_dir, p2p_args.items, stdout);
                }
                try stdout.flush();
                return;
            }
            defer db.deinit();
            _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);

            const vcs_dir = std.fs.path.dirname(ctx.db_path) orelse ".vcs";
            const target = resolveSyncRemoteAndBranch(gpa, io, &db, ctx.wt_id, pos_args.items);
            const resolved_remote = db.resolveRemoteOrPath(target.remote_arg);
            const is_git_remote = git_interop.isGitRemote(gpa, io, resolved_remote);

            var remote_db = try loadRemoteRepoDb(gpa, io, vcs_dir, resolved_remote, is_git_remote);
            defer remote_db.deinit();

            const author = try db.resolveCommitAuthorAlloc(gpa, null);
            defer gpa.free(author);
            const pulled_cid = try db.pullFromRemote(ctx.wt_id, &remote_db, target.branch_name, author);
            if (db.findRemotePath(target.remote_arg) != null) {
                try db.recordRemoteTrackingFromSnap(target.remote_arg, &remote_db);
            }
            try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
            try db.saveToFile(io, ctx.db_path);
            progress.clearCurrent();
            try stdout.print("Pulled '{s}' from {s} -> commit c{d}\n", .{ target.branch_name, target.remote_arg, pulled_cid });
        }
    } else if (std.mem.eql(u8, subcmd, "push")) {
        var force = false;
        var local_network = false;
        var json_mode = false;
        var create_repo = false;
        var push_mirrors = false;
        var push_visibility: ?[]const u8 = null;
        var server_opt: ?[]const u8 = null;
        var repo_name_opt: ?[]const u8 = null;
        var pos_args: std.ArrayList([]const u8) = .empty;
        defer pos_args.deinit(gpa);
        var after_dashdash = false;
        while (args_iter.next()) |arg| {
            if (!after_dashdash and std.mem.eql(u8, arg, "--")) {
                after_dashdash = true;
            } else if (!after_dashdash and (std.mem.eql(u8, arg, "--force") or std.mem.eql(u8, arg, "-f"))) {
                force = true;
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--local")) {
                local_network = true;
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--json")) {
                json_mode = true;
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--create")) {
                create_repo = true;
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--mirrors")) {
                push_mirrors = true;
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--public")) {
                push_visibility = "public";
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--private")) {
                push_visibility = "private";
            } else if (!after_dashdash and (std.mem.eql(u8, arg, "--server") or std.mem.eql(u8, arg, "-S"))) {
                server_opt = args_iter.next() orelse return error.InvalidPeerArguments;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "--server=")) {
                server_opt = arg["--server=".len..];
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--repo")) {
                repo_name_opt = args_iter.next() orelse return error.InvalidPeerArguments;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "--repo=")) {
                repo_name_opt = arg["--repo=".len..];
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else {
                try pos_args.append(gpa, arg);
            }
        }

        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        {
            const effective_home = if (home_opt) |h| h else try peer_defaults.rootPath(gpa);
            defer if (home_opt == null) gpa.free(effective_home);

            var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
            if (try resolveP2pSyncInvocation(gpa, io, &db, ctx.wt_id, "publish", pos_args.items, local_network, json_mode, effective_home)) |p2p_args| {
                defer {
                    for (p2p_args.items) |it| gpa.free(it);
                    gpa.free(p2p_args.items);
                }
                var saved_peer_link: ?[]u8 = null;
                defer if (saved_peer_link) |v| gpa.free(v);
                var saved_peer_branch: ?[]u8 = null;
                defer if (saved_peer_branch) |v| gpa.free(v);
                var target_branch_buf: ?[]u8 = null;
                defer if (target_branch_buf) |v| gpa.free(v);

                if (!p2p_args.is_direct_link and p2p_args.items.len >= 2) {
                    var p_arena = std.heap.ArenaAllocator.init(gpa);
                    defer p_arena.deinit();
                    if (peer_local.resolve(p_arena.allocator(), &db, p2p_args.items[1])) |pv| {
                        saved_peer_link = try gpa.dupe(u8, pv.link);
                        saved_peer_branch = try gpa.dupe(u8, pv.branch);
                        const explicit_br = if (p2p_args.items.len >= 3 and !std.mem.startsWith(u8, p2p_args.items[2], "-"))
                            p2p_args.items[2]
                        else
                            pv.branch;
                        target_branch_buf = try gpa.dupe(u8, explicit_br);
                    } else |_| {}
                }

                db.deinit();
                if (force) return error.PeerForcePushUnsupported;
                if (p2p_args.is_direct_link) return error.UnknownNamedPeer;
                if (repository_lock) |lf| {
                    lf.close(io);
                    repository_lock = null;
                }
                var retried_heal = false;
                while (true) {
                    _ = peer_local.syncNamed(gpa, io, workspace_dir, p2p_args.items, stdout) catch |sync_err| {
                        const recoverable = (sync_err == error.PermissionDenied or sync_err == error.TransportReadFailure or sync_err == error.TransportFailure or sync_err == error.TransportTimeout);
                        if (!retried_heal and recoverable and saved_peer_link != null and saved_peer_branch != null and target_branch_buf != null) {
                            if (healPairedPeerForPush(gpa, io, workspace_dir, effective_home, p2p_args.items[1], target_branch_buf.?, saved_peer_link.?, saved_peer_branch.?, local_network, sync_err == error.PermissionDenied)) |healed| {
                                if (healed) {
                                    retried_heal = true;
                                    continue;
                                }
                            } else |_| {}
                        }
                        return sync_err;
                    };
                    break;
                }
                if (push_mirrors) {
                    try syncBranchToPeerMirrors(gpa, io, workspace_dir, ctx.db_path, effective_home, p2p_args.items[1], target_branch_buf orelse "main", local_network, json_mode, stdout);
                }
                try stdout.flush();
                return;
            }

            // Positional paired server detection (`vcs push air`, `vcs push air/repo`, `vcs push server`)
            var explicit_positional_server = false;
            var owned_server_opt: ?[]u8 = null;
            defer if (owned_server_opt) |s| gpa.free(s);
            if (server_opt == null and pos_args.items.len >= 1 and db.findRemotePath(pos_args.items[0]) == null and !remotePathExists(gpa, io, pos_args.items[0])) {
                const arg0 = pos_args.items[0];
                if (server_control.parseServerRepoSpec(arg0)) |spec| {
                    if (server_control.loadServer(gpa, io, effective_home, spec.server)) |srv_chk| {
                        srv_chk.deinit(gpa);
                        owned_server_opt = try gpa.dupe(u8, spec.server);
                        server_opt = owned_server_opt;
                        if (repo_name_opt == null) repo_name_opt = spec.repo;
                        _ = pos_args.orderedRemove(0);
                        explicit_positional_server = true;
                    } else |_| {}
                } else if (std.mem.eql(u8, arg0, "server") and db.findBranchByName("server") == null) {
                    if (server_control.loadServer(gpa, io, effective_home, null)) |srv_chk| {
                        owned_server_opt = try gpa.dupe(u8, srv_chk.name);
                        srv_chk.deinit(gpa);
                        server_opt = owned_server_opt;
                        _ = pos_args.orderedRemove(0);
                        explicit_positional_server = true;
                    } else |_| {}
                } else if (server_registry.validName(arg0)) {
                    if (server_control.loadServer(gpa, io, effective_home, arg0)) |srv_chk| {
                        owned_server_opt = try gpa.dupe(u8, arg0);
                        srv_chk.deinit(gpa);
                        server_opt = owned_server_opt;
                        _ = pos_args.orderedRemove(0);
                        explicit_positional_server = true;
                    } else |_| {}
                }
            }

            // Paired-server auto-create & publish (`--create`, `--server`, positional server, or zero-arg default fallback when no remotes/peers exist)
            const fallback_zero_arg = (pos_args.items.len == 0 and db.remotes.items.len == 0 and peer_local.defaultPeerName(&db) == null);
            const maybe_paired: ?server_control.SavedServer = if (create_repo or server_opt != null or fallback_zero_arg)
                (server_control.loadServer(gpa, io, effective_home, server_opt) catch |err| blk_srv: {
                    if (create_repo or server_opt != null) {
                        db.deinit();
                        return err;
                    }
                    break :blk_srv null;
                })
            else
                null;

            if (maybe_paired) |paired_srv| {
                defer paired_srv.deinit(gpa);
                if (force) {
                    db.deinit();
                    return error.PeerForcePushUnsupported;
                }
                const cur_branch = try gpa.dupe(u8, db.branches.items[db.worktrees.items[ctx.wt_id].branch_id].name);
                defer gpa.free(cur_branch);

                var push_branch: []const u8 = cur_branch;
                var repo_name: []const u8 = repo_name_opt orelse "";
                if (pos_args.items.len >= 2) {
                    if (repo_name.len == 0) repo_name = pos_args.items[0];
                    push_branch = pos_args.items[1];
                } else if (pos_args.items.len == 1) {
                    if (db.findBranchByName(pos_args.items[0]) != null) {
                        push_branch = pos_args.items[0];
                    } else if (repo_name.len == 0) {
                        repo_name = pos_args.items[0];
                    } else {
                        push_branch = pos_args.items[0];
                    }
                }

                var owned_default_repo: ?[]u8 = null;
                defer if (owned_default_repo) |r| gpa.free(r);
                if (repo_name.len == 0) {
                    owned_default_repo = try server_control.defaultRepoNameFromWorkspace(gpa, io, ctx.worktree_dir);
                    repo_name = owned_default_repo.?;
                }

                const git_origin_exists = db.findRemotePath("origin") != null;
                const peer_name: []const u8 = if (!std.mem.eql(u8, paired_srv.name, "default") and (explicit_positional_server or git_origin_exists))
                    paired_srv.name
                else
                    "origin";
                const had_peer = peer_local.hasPeer(gpa, &db, peer_name);
                db.deinit();
                if (repository_lock) |lf| {
                    lf.close(io);
                    repository_lock = null;
                }

                var sc_arena = std.heap.ArenaAllocator.init(gpa);
                defer sc_arena.deinit();
                const sa = sc_arena.allocator();
                progress.reportStage("Preparing remote repository...");
                const ensured = try server_control.ensureRemoteRepoForPush(sa, io, effective_home, server_opt, repo_name, push_branch, local_network, push_visibility);
                try peer_local.upsertPeerWithMirrorsAndRefreshPending(gpa, io, workspace_dir, peer_name, ensured.link, ensured.server.device_file, push_branch, ensured.mirrors);

                var pub_args: std.ArrayList([]const u8) = .empty;
                defer pub_args.deinit(gpa);
                try pub_args.appendSlice(gpa, &.{ "publish", peer_name, push_branch });
                if (local_network) try pub_args.append(gpa, "--local");
                if (json_mode) try pub_args.append(gpa, "--json");
                _ = try peer_local.syncNamed(gpa, io, workspace_dir, pub_args.items, stdout);
                if (ensured.created and !json_mode) {
                    try stdout.print("Created repository '{s}' on paired server '{s}' and configured '{s}'.\n", .{ repo_name, ensured.server.name, peer_name });
                } else if (!had_peer and !json_mode) {
                    try stdout.print("Configured peer '{s}' -> {s}/{s}.\n", .{ peer_name, ensured.server.name, repo_name });
                }
                if (push_mirrors) {
                    try syncBranchToPeerMirrors(gpa, io, workspace_dir, ctx.db_path, effective_home, peer_name, push_branch, local_network, json_mode, stdout);
                }
                try stdout.flush();
                return;
            }
            defer db.deinit();

            const vcs_dir = std.fs.path.dirname(ctx.db_path) orelse ".vcs";
            const target = resolveSyncRemoteAndBranch(gpa, io, &db, ctx.wt_id, pos_args.items);
            const resolved_remote = db.resolveRemoteOrPath(target.remote_arg);
            const is_git_remote = git_interop.isGitRemote(gpa, io, resolved_remote);

            var remote_lock: ?Io.File = null;
            defer if (remote_lock) |file| file.close(io);
            if (!is_git_remote) {
                const path = try resolveRemoteDbPath(gpa, io, resolved_remote);
                defer gpa.free(path);
                const remote_file = Io.Dir.cwd().openFile(io, path, .{}) catch |err| switch (err) {
                    error.FileNotFound => return error.RemoteNotFound,
                    else => return err,
                };
                remote_file.close(io);
                remote_lock = try repo_lock.acquire(gpa, io, path);
            }
            var remote_db = try loadRemoteRepoDb(gpa, io, vcs_dir, resolved_remote, is_git_remote);
            defer remote_db.deinit();

            const pushed_cid = try db.pushToRemote(&remote_db, target.branch_name, force);
            if (is_git_remote) {
                try git_interop.exportRepoDbToGitRemote(gpa, io, vcs_dir, &remote_db, resolved_remote, target.branch_name, force);
            } else {
                const remote_db_path = try resolveRemoteDbPath(gpa, io, resolved_remote);
                defer gpa.free(remote_db_path);
                try remote_db.saveToFile(io, remote_db_path);
            }
            if (db.findRemotePath(target.remote_arg) != null) {
                try db.recordRemoteTrackingFromSnap(target.remote_arg, &remote_db);
                try db.saveToFile(io, ctx.db_path);
            }
            progress.clearCurrent();
            try stdout.print("Pushed '{s}' to {s} -> remote commit c{d}\n", .{ target.branch_name, target.remote_arg, pushed_cid });
        }
    } else if (std.mem.eql(u8, subcmd, "branch")) {
        var action: ?enum { list, rename, delete } = null;
        var json_mode = false;
        var show_all = false;
        var show_internal = false;
        var pos_args: std.ArrayList([]const u8) = .empty;
        defer pos_args.deinit(gpa);
        var after_dashdash = false;

        while (args_iter.next()) |arg| {
            if (!after_dashdash and std.mem.eql(u8, arg, "--")) {
                after_dashdash = true;
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--json")) {
                json_mode = true;
            } else if (!after_dashdash and (std.mem.eql(u8, arg, "-a") or std.mem.eql(u8, arg, "--all"))) {
                show_all = true;
            } else if (!after_dashdash and std.mem.eql(u8, arg, "--internal")) {
                show_internal = true;
            } else if (!after_dashdash and (std.mem.eql(u8, arg, "-l") or std.mem.eql(u8, arg, "--list") or (action == null and pos_args.items.len == 0 and std.mem.eql(u8, arg, "list")))) {
                action = .list;
            } else if (!after_dashdash and (std.mem.eql(u8, arg, "-m") or (action == null and pos_args.items.len == 0 and std.mem.eql(u8, arg, "rename")))) {
                action = .rename;
            } else if (!after_dashdash and (std.mem.eql(u8, arg, "-d") or (action == null and pos_args.items.len == 0 and std.mem.eql(u8, arg, "delete")))) {
                action = .delete;
            } else if (!after_dashdash and std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else {
                try pos_args.append(gpa, arg);
            }
        }

        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
        defer db.deinit();

        if (action == .rename) {
            if (pos_args.items.len < 2) return error.MissingBranchName;
            const old_name = pos_args.items[0];
            const new_name = pos_args.items[1];
            try db.renameBranch(old_name, new_name);
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Renamed branch '{s}' -> '{s}'\n", .{ old_name, new_name });
        } else if (action == .delete) {
            if (pos_args.items.len < 1) return error.MissingBranchName;
            const name = pos_args.items[0];
            try db.deleteBranch(name);
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Deleted branch '{s}'\n", .{name});
        } else if (action == null and pos_args.items.len > 0) {
            const cur_head = db.branches.items[db.worktrees.items[ctx.wt_id].branch_id].head_commit;
            _ = try db.createBranch(pos_args.items[0], cur_head);
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Created branch '{s}' at c{d}\n", .{ pos_args.items[0], cur_head });
        } else if (json_mode) {
            if (show_all) maybeBootstrapGitCacheTracking(gpa, io, ctx.db_path, &repository_lock, &db);
            const json_txt = try db.formatBranchesJson(gpa, ctx.wt_id);
            defer gpa.free(json_txt);
            try stdout.writeAll(json_txt);
        } else {
            if (show_all and !show_internal) {
                maybeBootstrapGitCacheTracking(gpa, io, ctx.db_path, &repository_lock, &db);
            }
            try printBranchList(gpa, &db, ctx.wt_id, show_all, show_internal, resolveUseColor(&db, global_color_opt, is_tty), stdout);
        }
    } else if (std.mem.eql(u8, subcmd, "show")) {
        var spec: []const u8 = "HEAD";
        var has_spec = false;
        var include_stat = false;
        var path_filter: ?[]const u8 = null;
        var after_dashdash = false;
        var color_opt: ?bool = global_color_opt;
        while (args_iter.next()) |arg| {
            if (after_dashdash) {
                path_filter = arg;
            } else if (std.mem.eql(u8, arg, "--")) {
                after_dashdash = true;
            } else if (std.mem.eql(u8, arg, "--stat")) {
                include_stat = true;
            } else if (parseColorFlag(arg)) |cval| {
                color_opt = cval;
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (!has_spec) {
                spec = arg;
                has_spec = true;
            } else {
                path_filter = arg;
            }
        }
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
        defer db.deinit();
        const active_branch = db.branches.items[db.worktrees.items[ctx.wt_id].branch_id].name;
        const out = try db.showRevisionWithOptions(gpa, ctx.wt_id, spec, include_stat, path_filter);
        defer gpa.free(out);
        if (std.mem.indexOfScalar(u8, spec, ':') == null and resolveUseColor(&db, color_opt, is_tty)) {
            try writeColorizedShowOutput(&db, active_branch, out, stdout);
        } else {
            try stdout.writeAll(out);
        }
    } else if (std.mem.eql(u8, subcmd, "config")) {
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path);
        defer db.deinit();

        var show_all = false;
        var pos_args: std.ArrayList([]const u8) = .empty;
        defer pos_args.deinit(gpa);
        var unset_mode = false;
        var list_mode = false;
        while (args_iter.next()) |arg| {
            if (std.mem.eql(u8, arg, "--all") or std.mem.eql(u8, arg, "-a")) {
                show_all = true;
            } else if (std.mem.eql(u8, arg, "--unset")) {
                unset_mode = true;
            } else if (std.mem.eql(u8, arg, "--list") or std.mem.eql(u8, arg, "-l")) {
                list_mode = true;
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else {
                try pos_args.append(gpa, arg);
            }
        }

        const first_opt: ?[]const u8 = if (unset_mode)
            "unset"
        else if (list_mode)
            "list"
        else if (pos_args.items.len > 0)
            pos_args.items[0]
        else
            null;
        const extra_start: usize = if (!unset_mode and !list_mode and pos_args.items.len > 0) 1 else 0;

        if (first_opt == null or std.mem.eql(u8, first_opt.?, "list") or std.mem.eql(u8, first_opt.?, "-l") or std.mem.eql(u8, first_opt.?, "--list")) {
            const pal = Palette.init(resolveUseColor(&db, global_color_opt, is_tty));
            for (db.configs.items) |cfg| {
                if (!show_all and (std.mem.startsWith(u8, cfg.name, "p2p.") or std.mem.startsWith(u8, cfg.name, "collab.") or std.mem.startsWith(u8, cfg.name, "local."))) continue;
                try stdout.print("{s}{s}{s}{s}={s}{s}\n", .{ pal.cyan, cfg.name, pal.reset, pal.dim, pal.reset, cfg.path });
            }
        } else if (std.mem.eql(u8, first_opt.?, "get")) {
            const key = if (pos_args.items.len > extra_start) pos_args.items[extra_start] else return error.MissingConfigKey;
            const val = db.getConfig(key) orelse return error.ConfigKeyNotFound;
            try stdout.print("{s}\n", .{val});
        } else if (std.mem.eql(u8, first_opt.?, "set")) {
            const key = if (pos_args.items.len > extra_start) pos_args.items[extra_start] else return error.MissingConfigKey;
            const val = if (pos_args.items.len > extra_start + 1) pos_args.items[extra_start + 1] else return error.MissingConfigValue;
            try db.setConfig(key, val);
            try db.saveToFile(io, ctx.db_path);
            try stdout.print("Configured {s}={s}\n", .{ key, val });
        } else if (std.mem.eql(u8, first_opt.?, "--unset") or std.mem.eql(u8, first_opt.?, "unset")) {
            const key = if (pos_args.items.len > extra_start) pos_args.items[extra_start] else return error.MissingConfigKey;
            if (db.unsetConfig(key)) {
                try db.saveToFile(io, ctx.db_path);
                try stdout.print("Unset {s}\n", .{key});
            } else {
                return error.ConfigKeyNotFound;
            }
        } else {
            const key = first_opt.?;
            if (pos_args.items.len > extra_start) {
                const val = pos_args.items[extra_start];
                try db.setConfig(key, val);
                try db.saveToFile(io, ctx.db_path);
                try stdout.print("Configured {s}={s}\n", .{ key, val });
            } else {
                const val = db.getConfig(key) orelse return error.ConfigKeyNotFound;
                try stdout.print("{s}\n", .{val});
            }
        }
    } else if (std.mem.eql(u8, subcmd, "mv")) {
        const src_path = args_iter.next() orelse return error.MissingFilePath;
        const dst_path = args_iter.next() orelse return error.MissingFilePath;
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();
        _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        try db.moveFile(ctx.wt_id, src_path, dst_path);
        try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        try db.saveToFile(io, ctx.db_path);
        try stdout.print("Moved '{s}' -> '{s}'\n", .{ src_path, dst_path });
    } else if (std.mem.eql(u8, subcmd, "rm")) {
        const path = args_iter.next() orelse return error.MissingFilePath;
        var ctx = try materializer.resolveWorkspaceContext(gpa, io, workspace_dir);
        defer ctx.deinit(gpa);
        var db = try repo_db.RepoDb.loadFromFile(gpa, io, ctx.db_path);
        defer db.deinit();
        _ = try materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        try db.deleteFile(ctx.wt_id, path);
        try materializer.materializeWorktreeToDir(gpa, io, &db, ctx.wt_id, ctx.worktree_dir);
        try db.saveToFile(io, ctx.db_path);
        try stdout.print("Removed '{s}'\n", .{path});
    } else {
        return error.UnknownCommand;
    }

    try stdout.flush();
}

fn isPureReadOnlyCommand(subcmd: []const u8, tail_args: []const []const u8) bool {
    for (tail_args) |a| {
        if (std.mem.eql(u8, a, "--help") or std.mem.eql(u8, a, "-h")) return true;
    }
    if (std.mem.eql(u8, subcmd, "log") or
        std.mem.eql(u8, subcmd, "show") or
        std.mem.eql(u8, subcmd, "blame") or
        std.mem.eql(u8, subcmd, "bisect") or
        std.mem.eql(u8, subcmd, "search") or
        std.mem.eql(u8, subcmd, "fsck") or
        std.mem.eql(u8, subcmd, "archive") or
        std.mem.eql(u8, subcmd, "git-export") or
        std.mem.eql(u8, subcmd, "diff") or
        std.mem.eql(u8, subcmd, "version") or
        std.mem.eql(u8, subcmd, "--version") or
        std.mem.eql(u8, subcmd, "-v") or
        std.mem.eql(u8, subcmd, "--help-all") or
        std.mem.eql(u8, subcmd, "help-all"))
    {
        return true;
    }
    if (std.mem.eql(u8, subcmd, "oplog")) {
        for (tail_args) |a| {
            if (std.mem.eql(u8, a, "restore")) return false;
        }
        return true;
    }
    if (std.mem.eql(u8, subcmd, "worktree")) {
        if (tail_args.len == 0) return true;
        return std.mem.eql(u8, tail_args[0], "list") or std.mem.eql(u8, tail_args[0], "--json");
    }
    if (std.mem.eql(u8, subcmd, "draft")) {
        if (tail_args.len == 0) return true;
        return std.mem.eql(u8, tail_args[0], "list") or
            std.mem.eql(u8, tail_args[0], "--json") or
            std.mem.eql(u8, tail_args[0], "show");
    }
    if (std.mem.eql(u8, subcmd, "branch")) {
        if (tail_args.len == 0) return true;
        for (tail_args) |a| {
            if (std.mem.eql(u8, a, "-m") or std.mem.eql(u8, a, "rename") or std.mem.eql(u8, a, "-d") or std.mem.eql(u8, a, "delete")) return false;
            if (!std.mem.eql(u8, a, "list") and !std.mem.eql(u8, a, "-l") and !std.mem.eql(u8, a, "--list") and
                !std.mem.eql(u8, a, "-a") and !std.mem.eql(u8, a, "--all") and !std.mem.eql(u8, a, "--internal") and !std.mem.eql(u8, a, "--json"))
            {
                return false;
            }
        }
        return true;
    }
    if (std.mem.eql(u8, subcmd, "tag")) {
        return tail_args.len == 0;
    }
    if (std.mem.eql(u8, subcmd, "remote")) {
        if (tail_args.len == 0) return true;
        return std.mem.eql(u8, tail_args[0], "list") or std.mem.eql(u8, tail_args[0], "-v");
    }
    if (std.mem.eql(u8, subcmd, "config")) {
        if (tail_args.len == 0) return true;
        var seen_positional = false;
        for (tail_args) |a| {
            if (std.mem.eql(u8, a, "set") or std.mem.eql(u8, a, "unset") or std.mem.eql(u8, a, "--unset")) return false;
            if (std.mem.eql(u8, a, "list") or std.mem.eql(u8, a, "-l") or std.mem.eql(u8, a, "--list") or
                std.mem.eql(u8, a, "--all") or std.mem.eql(u8, a, "-a") or std.mem.eql(u8, a, "get")) continue;
            if (seen_positional) return false;
            seen_positional = true;
        }
        return true;
    }
    return false;
}

fn resolveRemoteDbPath(gpa: Allocator, io: Io, raw_path: []const u8) ![]u8 {
    const cand = try std.fmt.allocPrint(gpa, "{s}/.vcs/db.vcs", .{raw_path});
    if (Io.Dir.cwd().statFile(io, cand, .{})) |_| {
        return cand;
    } else |_| {
        gpa.free(cand);
        return gpa.dupe(u8, raw_path);
    }
}

fn remotePathExists(gpa: Allocator, io: Io, raw_path: []const u8) bool {
    if (git_interop.isGitRemote(gpa, io, raw_path)) return true;
    const cand = std.fmt.allocPrint(gpa, "{s}/.vcs/db.vcs", .{raw_path}) catch return false;
    defer gpa.free(cand);
    if (Io.Dir.cwd().statFile(io, cand, .{})) |_| {
        return true;
    } else |_| {}
    if (Io.Dir.cwd().statFile(io, raw_path, .{})) |_| {
        return true;
    } else |_| {}
    return false;
}

const SyncTarget = struct {
    remote_arg: []const u8,
    branch_name: []const u8,
};

const P2pSyncInvocation = struct {
    items: [][]const u8,
    is_direct_link: bool,
};

fn healPairedPeerForPush(
    gpa: Allocator,
    io: Io,
    workspace_dir: []const u8,
    effective_home: []const u8,
    peer_name: []const u8,
    target_branch: []const u8,
    peer_link_text: []const u8,
    peer_default_branch: []const u8,
    local_network: bool,
    ensure_grant: bool,
) !bool {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const parsed_link = collab_link.Link.parse(peer_link_text) catch return false;
    const ep_hex = std.fmt.bytesToHex(parsed_link.endpoint, .lower);
    const proj_hex = std.fmt.bytesToHex(parsed_link.project, .lower);

    const servers = server_control.listServers(a, io, effective_home) catch return false;
    var matched_srv: ?server_control.SavedServer = null;
    for (servers) |srv| {
        if (std.mem.eql(u8, srv.endpoint, &ep_hex)) {
            matched_srv = srv;
            break;
        }
    }
    const srv = matched_srv orelse return false;
    if (ensure_grant and !srv.isOwnerProfile()) return false;
    const p2p_proto = @import("p2p/protocol.zig");
    const creds = peer_cli.readDevice(a, io, srv.device_file) catch return false;
    const endpoint = p2p_proto.parseHash(srv.endpoint) catch return false;
    const ListRes = struct {
        items: []struct { project: []const u8, name: []const u8, enabled: bool = true, active: u32 = 0, max_active: u32 = 2 },
    };
    const listed = server_control.callServerResult(a, io, srv.targetAddress(), endpoint, creds, .{ .action = "repo_list" }, local_network, ListRes) catch return false;
    var matched_repo: ?[]const u8 = null;
    for (listed.items) |it| {
        if (std.mem.eql(u8, it.project, &proj_hex)) {
            matched_repo = it.name;
            break;
        }
    }
    const repo_name = matched_repo orelse return false;
    const ensured = server_control.ensureRemoteRepoForPush(a, io, effective_home, srv.name, repo_name, target_branch, local_network, null) catch return false;
    const link_changed = !std.mem.eql(u8, ensured.link, peer_link_text);
    if (link_changed or !ensure_grant) {
        peer_local.upsertPeerWithMirrorsAndRefreshPending(a, io, workspace_dir, peer_name, ensured.link, ensured.server.device_file, peer_default_branch, ensured.mirrors) catch return false;
    }
    return ensure_grant or link_changed;
}

fn syncBranchToPeerMirrors(
    gpa: Allocator,
    io: Io,
    workspace_dir: []const u8,
    db_path: []const u8,
    effective_home: []const u8,
    peer_name: []const u8,
    branch_name: []const u8,
    local_network: bool,
    json_mode: bool,
    stdout: *Io.Writer,
) !void {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const p2p_proto = @import("p2p/protocol.zig");
    const sync_mod = @import("collab/sync.zig");

    var peer_val = blk_p: {
        var db = try repo_db.RepoDb.loadFromFileLazy(a, io, db_path);
        defer db.deinit();
        break :blk_p try peer_local.resolve(a, &db, peer_name);
    };
    const primary_link = try collab_link.Link.parse(peer_val.link);
    const primary_ep_hex = std.fmt.bytesToHex(primary_link.endpoint, .lower);
    const proj_hex = std.fmt.bytesToHex(primary_link.project, .lower);

    // Refresh authoritative mirror URLs from the paired primary server if known locally.
    const servers = server_control.listServers(a, io, effective_home) catch &.{};
    for (servers) |srv| {
        if (!std.mem.eql(u8, srv.endpoint, &primary_ep_hex)) continue;
        const creds = peer_cli.readDevice(a, io, srv.device_file) catch break;
        const endpoint = p2p_proto.parseHash(srv.endpoint) catch break;
        const ListRes = struct {
            items: []struct { project: []const u8, name: []const u8 },
        };
        const listed = server_control.callServerResult(a, io, srv.targetAddress(), endpoint, creds, .{ .action = "repo_list" }, local_network, ListRes) catch break;
        var matched_repo: ?[]const u8 = null;
        for (listed.items) |it| {
            if (std.mem.eql(u8, it.project, &proj_hex)) {
                matched_repo = it.name;
                break;
            }
        }
        if (matched_repo) |rname| {
            if (server_control.ensureRemoteRepoForPush(a, io, effective_home, srv.name, rname, branch_name, local_network, null)) |ensured| {
                peer_local.upsertPeerWithMirrorsAndRefreshPending(a, io, workspace_dir, peer_name, ensured.link, ensured.server.device_file, peer_val.branch, ensured.mirrors) catch {};
                peer_val.link = ensured.link;
                peer_val.mirrors = ensured.mirrors;
            } else |_| {}
        }
        break;
    }

    if (peer_val.mirrors.len == 0) return;

    const local_head_hex: []const u8 = blk_lh: {
        var db = try repo_db.RepoDb.loadFromFileLazy(a, io, db_path);
        defer db.deinit();
        const bid = db.findBranchByName(branch_name) orelse return error.BranchNotFound;
        const hashes = try db.computeAllCommitStructuralHashes(a);
        break :blk_lh try p2p_proto.hex(a, &hashes[db.branches.items[bid].head_commit]);
    };

    var synced: usize = 0;
    for (peer_val.mirrors) |mirror_url| {
        const m_link = collab_link.Link.parse(mirror_url) catch continue;
        if (!p2p_proto.eql(m_link.project, primary_link.project) or m_link.invite.len != 0) continue;
        const m_ep_hex = std.fmt.bytesToHex(m_link.endpoint, .lower);

        var eff_url: []const u8 = mirror_url;
        var eff_dev: []const u8 = peer_val.device_file;
        for (servers) |msrv| {
            if (!std.mem.eql(u8, msrv.endpoint, &m_ep_hex)) continue;
            eff_dev = msrv.device_file;
            if (!msrv.isOwnerProfile()) break;
            const mcreds = peer_cli.readDevice(a, io, msrv.device_file) catch break;
            const mend = p2p_proto.parseHash(msrv.endpoint) catch break;
            const ListRes = struct {
                items: []struct { project: []const u8, name: []const u8 },
            };
            const ml = server_control.callServerResult(a, io, msrv.targetAddress(), mend, mcreds, .{ .action = "repo_list" }, local_network, ListRes) catch break;
            for (ml.items) |it| {
                if (std.mem.eql(u8, it.project, &proj_hex)) {
                    if (server_control.ensureRemoteRepoForPush(a, io, effective_home, msrv.name, it.name, branch_name, local_network, null)) |ens_m| {
                        eff_url = ens_m.link;
                        eff_dev = ens_m.server.device_file;
                    } else |_| {}
                    break;
                }
            }
            break;
        }

        const m_creds = try peer_cli.readDevice(a, io, eff_dev);
        const m_caller: collab_cli.Caller = .{
            .a = a,
            .io = io,
            .path = db_path,
            .address = eff_url,
            .credentials = m_creds,
            .local_network = local_network,
            .json = true,
        };
        var expected_hex: []const u8 = "-";
        const refs = try m_caller.result(.{ .action = .branches }, null, []struct { name: []const u8, head: []const u8 });
        for (refs) |ref| {
            if (std.mem.eql(u8, ref.name, branch_name)) {
                expected_hex = ref.head;
                break;
            }
        }
        if (std.mem.eql(u8, expected_hex, local_head_hex)) {
            synced += 1;
            continue;
        }

        var req_id: [16]u8 = undefined;
        try io.randomSecure(&req_id);
        const req_hex = try p2p_proto.hex(a, &req_id);
        var sync_args: std.ArrayList([]const u8) = .empty;
        try sync_args.appendSlice(a, &.{ "sync-publish", eff_url, branch_name, expected_hex, eff_dev, req_hex });
        if (local_network) try sync_args.append(a, "--local");
        var discard_aw: Io.Writer.Allocating = .init(a);
        try sync_mod.executeCertified(a, io, db_path, sync_args.items, &discard_aw.writer, m_creds);
        synced += 1;
    }

    if (!json_mode and synced > 0) {
        try stdout.print("Synced '{s}' to {d} mirror(s).\n", .{ branch_name, synced });
    }
}

fn resolveP2pSyncInvocation(
    gpa: Allocator,
    io: Io,
    db: *const repo_db.RepoDb,
    wt_id: repo_db.WorktreeId,
    verb: []const u8,
    pos_args: []const []const u8,
    local_network: bool,
    json_mode: bool,
    effective_home: []const u8,
) !?P2pSyncInvocation {
    const cur_branch = db.branches.items[db.worktrees.items[wt_id].branch_id].name;

    if (pos_args.len > 0 and std.mem.startsWith(u8, pos_args[0], "zigvcs://")) {
        const branch = if (pos_args.len > 1) pos_args[1] else cur_branch;
        var list: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (list.items) |it| gpa.free(it);
            list.deinit(gpa);
        }
        try list.append(gpa, try gpa.dupe(u8, if (std.mem.eql(u8, verb, "publish")) "sync-publish" else "sync-fetch"));
        try list.append(gpa, try gpa.dupe(u8, pos_args[0]));
        try list.append(gpa, try gpa.dupe(u8, branch));
        const dev_file = try (peer_defaults.Defaults{ .root = effective_home }).deviceFile(gpa, io);
        try list.append(gpa, dev_file);
        if (local_network) try list.append(gpa, try gpa.dupe(u8, "--local"));
        return .{ .items = try list.toOwnedSlice(gpa), .is_direct_link = true };
    }

    var selected_peer: ?[]const u8 = null;
    var selected_branch: []const u8 = cur_branch;
    if (pos_args.len == 0) {
        if (db.remotes.items.len == 0) {
            selected_peer = peer_local.defaultPeerName(db);
        } else if (peer_local.hasPeer(gpa, db, "origin") and db.findRemotePath("origin") == null) {
            selected_peer = "origin";
        }
    } else if (pos_args.len == 1) {
        if (peer_local.hasPeer(gpa, db, pos_args[0])) {
            selected_peer = pos_args[0];
        } else if (db.findRemotePath(pos_args[0]) == null) {
            if (db.findBranchByName(pos_args[0]) != null and db.remotes.items.len == 0) {
                selected_peer = peer_local.defaultPeerName(db);
                selected_branch = pos_args[0];
            }
        }
    } else {
        if (peer_local.hasPeer(gpa, db, pos_args[0])) {
            selected_peer = pos_args[0];
            selected_branch = pos_args[1];
        }
    }

    const peer_name = selected_peer orelse return null;
    var p_arena = std.heap.ArenaAllocator.init(gpa);
    defer p_arena.deinit();
    const saved_peer_branch = if (peer_local.resolve(p_arena.allocator(), db, peer_name)) |pv| pv.branch else |_| cur_branch;
    var list: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (list.items) |it| gpa.free(it);
        list.deinit(gpa);
    }
    try list.append(gpa, try gpa.dupe(u8, verb));
    try list.append(gpa, try gpa.dupe(u8, peer_name));
    if (pos_args.len >= 2 or !std.mem.eql(u8, selected_branch, cur_branch) or !std.mem.eql(u8, selected_branch, saved_peer_branch)) {
        try list.append(gpa, try gpa.dupe(u8, selected_branch));
    }
    if (local_network) try list.append(gpa, try gpa.dupe(u8, "--local"));
    if (json_mode) try list.append(gpa, try gpa.dupe(u8, "--json"));
    return .{ .items = try list.toOwnedSlice(gpa), .is_direct_link = false };
}

fn resolveSyncRemoteAndBranch(
    gpa: Allocator,
    io: Io,
    db: *const repo_db.RepoDb,
    wt_id: repo_db.WorktreeId,
    pos_args: []const []const u8,
) SyncTarget {
    const cur_branch = db.branches.items[db.worktrees.items[wt_id].branch_id].name;
    const default_remote: []const u8 = if (db.findRemotePath("origin") != null)
        "origin"
    else if (db.remotes.items.len == 1)
        db.remotes.items[0].name
    else
        "origin";

    if (pos_args.len == 0) {
        return .{ .remote_arg = default_remote, .branch_name = cur_branch };
    }
    if (pos_args.len >= 2) {
        return .{ .remote_arg = pos_args[0], .branch_name = pos_args[1] };
    }
    const arg0 = pos_args[0];
    if (db.findRemotePath(arg0) != null or remotePathExists(gpa, io, arg0)) {
        return .{ .remote_arg = arg0, .branch_name = cur_branch };
    }
    if (db.findBranchByName(arg0) != null and db.remotes.items.len > 0) {
        return .{ .remote_arg = default_remote, .branch_name = arg0 };
    }
    return .{ .remote_arg = arg0, .branch_name = cur_branch };
}

fn loadRemoteRepoDb(
    gpa: Allocator,
    io: Io,
    vcs_dir: []const u8,
    resolved_remote: []const u8,
    is_git_remote: bool,
) !repo_db.RepoDb {
    if (is_git_remote) {
        return git_interop.loadRepoDbFromGitRemote(gpa, io, vcs_dir, resolved_remote);
    }
    const remote_db_path = try resolveRemoteDbPath(gpa, io, resolved_remote);
    defer gpa.free(remote_db_path);
    return repo_db.RepoDb.loadFromFile(gpa, io, remote_db_path) catch |err| switch (err) {
        error.FileNotFound => return error.RemoteNotFound,
        else => return err,
    };
}

const TreeDiffCounts = struct {
    added: usize = 0,
    modified: usize = 0,
    deleted: usize = 0,
    conflicted: usize = 0,
    unchanged: usize = 0,

    pub fn totalChanged(self: TreeDiffCounts) usize {
        return self.added + self.modified + self.deleted + self.conflicted;
    }
};

fn computeTreeDiffCounts(
    head_tree: repo_db.TreeManifest,
    work_tree: repo_db.TreeManifest,
) TreeDiffCounts {
    var counts: TreeDiffCounts = .{};
    const head_items = head_tree.entries.items;
    const work_items = work_tree.entries.items;

    var ih: usize = 0;
    var iw: usize = 0;
    while (ih < head_items.len or iw < work_items.len) {
        const ord: std.math.Order = if (ih < head_items.len and iw < work_items.len)
            std.mem.order(u8, head_items[ih].path, work_items[iw].path)
        else if (ih < head_items.len)
            .lt
        else
            .gt;

        switch (ord) {
            .lt => {
                counts.deleted += 1;
                ih += 1;
            },
            .gt => {
                if (work_items[iw].sum.isConflicted()) {
                    counts.conflicted += 1;
                } else {
                    counts.added += 1;
                }
                iw += 1;
            },
            .eq => {
                const he = head_items[ih];
                const we = work_items[iw];
                if (we.sum.isConflicted()) {
                    counts.conflicted += 1;
                } else if (he.mode != we.mode or !he.sum.eql(we.sum)) {
                    counts.modified += 1;
                } else {
                    counts.unchanged += 1;
                }
                ih += 1;
                iw += 1;
            },
        }
    }
    return counts;
}

fn formatModeSuffix(mode: repo_db.FileMode) []const u8 {
    return switch (mode) {
        .regular => "",
        .executable => " (executable)",
        .symlink => " (symlink)",
    };
}

fn writeRemoteSyncSummary(
    db: *const repo_db.RepoDb,
    local_cid: repo_db.CommitId,
    remote_name: []const u8,
    branch_name: []const u8,
    remote_cid_opt: ?repo_db.CommitId,
    pal: Palette,
    writer: *Io.Writer,
) !void {
    const rcid = remote_cid_opt orelse return;
    if (rcid == local_cid) {
        try writer.print(" {s}(up to date @ c{d}){s}", .{ pal.green, rcid, pal.reset });
    } else if (db.isCommitAncestor(rcid, local_cid)) {
        try writer.print(" {s}(ahead of {s}/{s} @ c{d}){s}", .{ pal.yellow, remote_name, branch_name, rcid, pal.reset });
    } else if (db.isCommitAncestor(local_cid, rcid)) {
        try writer.print(" {s}(behind {s}/{s} @ c{d}){s}", .{ pal.yellow, remote_name, branch_name, rcid, pal.reset });
    } else {
        try writer.print(" {s}(diverged from {s}/{s} @ c{d}){s}", .{ pal.yellow, remote_name, branch_name, rcid, pal.reset });
    }
}

fn printStatus(
    db: *const repo_db.RepoDb,
    active_wt_id: repo_db.WorktreeId,
    stats: materializer.SyncStats,
    verbose_mode: bool,
    use_color: bool,
    writer: *Io.Writer,
) !void {
    const wt = db.worktrees.items[active_wt_id];
    const br = db.branches.items[wt.branch_id];
    const head_commit = db.commits.items[br.head_commit];
    const head_tree = (try db.getTree(head_commit.root_tree_id)).*;
    const work_tree = (try db.getTree(wt.working_tree_id)).*;

    const pal = Palette.init(use_color);

    // 1. Active Branch, Worktree & HEAD Header
    try writer.print("On branch {s}{s}{s} (worktree '{s}{s}{s}')\n", .{
        pal.bold_cyan,
        br.name,
        pal.reset,
        pal.cyan,
        wt.name,
        pal.reset,
    });
    if (verbose_mode) try writer.print("Path: {s}{s}{s}\n", .{ pal.dim, wt.fs_path, pal.reset });
    try writer.print("HEAD: {s}c{d}{s} {s}({s}){s} \"{s}\"", .{
        pal.bold_yellow,
        head_commit.id,
        pal.reset,
        pal.dim,
        head_commit.author,
        pal.reset,
        head_commit.message,
    });
    var has_tag = false;
    for (db.tags.items) |t| {
        if (t.target_commit == head_commit.id) {
            if (!has_tag) {
                try writer.writeAll(" [tags: ");
                has_tag = true;
            } else {
                try writer.writeAll(", ");
            }
            try writer.print("{s}{s}{s}", .{ pal.bold_yellow, t.name, pal.reset });
        }
    }
    if (has_tag) try writer.writeAll("]");
    try writer.writeByte('\n');

    if (db.remotes.items.len > 0) {
        const r0 = db.remotes.items[0];
        var spec_buf: [256]u8 = undefined;
        const rcid_opt = if (std.fmt.bufPrint(&spec_buf, "{s}/{s}", .{ r0.name, br.name })) |r_spec|
            db.resolveRemoteTrackingCommit(r_spec)
        else |_|
            null;
        if (verbose_mode) {
            try writer.print("Remote: {s}{s}{s} -> {s}{s}{s}", .{ pal.cyan, r0.name, pal.reset, pal.dim, r0.path, pal.reset });
        } else {
            try writer.print("Remote: {s}{s}{s}", .{ pal.cyan, r0.name, pal.reset });
        }
        try writeRemoteSyncSummary(db, head_commit.id, r0.name, br.name, rcid_opt, pal, writer);
        try writer.writeByte('\n');
    }
    var peer_idx: usize = 0;
    for (db.configs.items) |cfg| {
        if (!std.mem.startsWith(u8, cfg.name, "local.peer.")) continue;
        const pname = cfg.name["local.peer.".len..];
        const PeerMeta = struct { branch: []const u8 = "" };
        const parsed = std.json.parseFromSlice(PeerMeta, db.allocator, cfg.path, .{ .ignore_unknown_fields = true }) catch continue;
        defer parsed.deinit();
        const pbranch = if (parsed.value.branch.len != 0) parsed.value.branch else br.name;
        var pspec_buf: [256]u8 = undefined;
        const pcid_opt: ?repo_db.CommitId = if (std.fmt.bufPrint(&pspec_buf, "{s}/{s}", .{ pname, pbranch })) |pspec|
            (db.resolveRemoteTrackingCommit(pspec) orelse if (db.resolveBranchOrPeerRef(pspec)) |bid| db.branches.items[bid].head_commit else null)
        else |_|
            null;
        if (peer_idx == 0) {
            try writer.writeAll("Peer:   ");
        } else {
            try writer.writeAll(", ");
        }
        peer_idx += 1;
        try writer.print("{s}{s}{s} {s}[{s}]{s}", .{ pal.cyan, pname, pal.reset, pal.dim, pbranch, pal.reset });
        try writeRemoteSyncSummary(db, head_commit.id, pname, pbranch, pcid_opt, pal, writer);
    }
    if (peer_idx > 0) try writer.writeByte('\n');

    const counts = computeTreeDiffCounts(head_tree, work_tree);

    // 2. Unresolved Algebraic Conflicts (`B + C - A`)
    if (counts.conflicted > 0) {
        try writer.print("\n{s}Conflicts ({d} files):{s}\n", .{ pal.bold_red, counts.conflicted, pal.reset });
        try writer.print("{s}  Resolve: zig_vcs resolve <path> <--ours|--theirs|--base>\n  Or edit conflict markers on disk and commit.{s}\n", .{ pal.dim, pal.reset });
        for (work_tree.entries.items) |we| {
            if (we.sum.isConflicted()) {
                try writer.print("    {s}conflicted: {s}{s} {s}({d} algebraic terms){s}\n", .{
                    pal.bold_red,
                    we.path,
                    pal.reset,
                    pal.yellow,
                    we.sum.terms.items.len,
                    pal.reset,
                });
            }
        }
    }

    // 3. Added / Modified / Deleted Working Tree Changes vs HEAD
    const non_conflict_changes = counts.added + counts.modified + counts.deleted;
    if (non_conflict_changes > 0) {
        try writer.print("\n{s}Changes ({d} {s}):{s}\n", .{ pal.bold, non_conflict_changes, if (non_conflict_changes == 1) "file" else "files", pal.reset });
        try writer.print("{s}  Inspect: zig_vcs diff\n  Commit:  zig_vcs commit -m \"<msg>\" [paths...]\n  Discard: zig_vcs restore <path>{s}\n", .{ pal.dim, pal.reset });

        const head_items = head_tree.entries.items;
        const work_items = work_tree.entries.items;
        var ih: usize = 0;
        var iw: usize = 0;
        while (ih < head_items.len or iw < work_items.len) {
            const ord: std.math.Order = if (ih < head_items.len and iw < work_items.len)
                std.mem.order(u8, head_items[ih].path, work_items[iw].path)
            else if (ih < head_items.len)
                .lt
            else
                .gt;

            switch (ord) {
                .lt => {
                    try writer.print("    {s}deleted:    {s}{s}\n", .{ pal.red, head_items[ih].path, pal.reset });
                    ih += 1;
                },
                .gt => {
                    const we = work_items[iw];
                    if (!we.sum.isConflicted()) {
                        try writer.print("    {s}added:      {s}{s}{s}\n", .{ pal.green, we.path, formatModeSuffix(we.mode), pal.reset });
                    }
                    iw += 1;
                },
                .eq => {
                    const he = head_items[ih];
                    const we = work_items[iw];
                    if (!we.sum.isConflicted() and (he.mode != we.mode or !he.sum.eql(we.sum))) {
                        if (he.mode != we.mode) {
                            try writer.print("    {s}modified:   {s}{s}{s}\n", .{ pal.yellow, we.path, formatModeSuffix(we.mode), pal.reset });
                        } else {
                            try writer.print("    {s}modified:   {s}{s}\n", .{ pal.yellow, we.path, pal.reset });
                        }
                    }
                    ih += 1;
                    iw += 1;
                },
            }
        }
    }

    if (counts.totalChanged() == 0) {
        try writer.print("\n{s}Working tree clean{s} {s}({d} tracked file(s) match HEAD c{d}).{s}\n", .{
            pal.bold_green,
            pal.reset,
            pal.dim,
            work_tree.entries.items.len,
            head_commit.id,
            pal.reset,
        });
    } else {
        try writer.print("\n{s}Summary:{s} {d} changed (", .{ pal.bold, pal.reset, counts.totalChanged() });
        var first = true;
        const SummaryPart = struct { field: []const u8, color: []const u8 };
        for ([_]SummaryPart{
            .{ .field = "added", .color = pal.green },
            .{ .field = "modified", .color = pal.yellow },
            .{ .field = "deleted", .color = pal.red },
            .{ .field = "conflicted", .color = pal.bold_red },
        }) |part| {
            const count = if (std.mem.eql(u8, part.field, "added"))
                counts.added
            else if (std.mem.eql(u8, part.field, "modified"))
                counts.modified
            else if (std.mem.eql(u8, part.field, "deleted"))
                counts.deleted
            else
                counts.conflicted;
            if (count > 0) {
                if (!first) try writer.writeAll(", ");
                try writer.print("{s}{d} {s}{s}", .{ part.color, count, part.field, pal.reset });
                first = false;
            }
        }
        try writer.writeAll(")\n");
        if (verbose_mode) try writer.print("{s}Unchanged: {d} tracked files{s}\n", .{ pal.dim, counts.unchanged, pal.reset });
    }

    // 4. Shelved Branch Drafts (Pillar 1)
    if (db.drafts.items.len > 0) {
        try writer.print("\n{s}Shelved Branch Drafts:{s}\n", .{ pal.bold_magenta, pal.reset });
        for (db.drafts.items) |d| {
            const d_br = db.branches.items[d.branch_id];
            const d_head_tree = (try db.getTree(db.commits.items[d_br.head_commit].root_tree_id)).*;
            const d_work_tree = (try db.getTree(d.tree_id)).*;
            const d_counts = computeTreeDiffCounts(d_head_tree, d_work_tree);
            try writer.print(
                "    branch '{s}{s}{s}' ({s}wt{d}{s}): {s}{d} uncommitted file change(s){s} shelved (base {s}c{d}{s})\n",
                .{
                    pal.bold_cyan,
                    d_br.name,
                    pal.reset,
                    pal.cyan,
                    d.worktree_id,
                    pal.reset,
                    pal.yellow,
                    d_counts.totalChanged(),
                    pal.reset,
                    pal.yellow,
                    d_br.head_commit,
                    pal.reset,
                },
            );
        }
        try writer.print("{s}  Resume:  zig_vcs switch <branch>\n  Inspect: zig_vcs draft show <branch>\n  Apply:   zig_vcs draft apply <branch>{s}\n", .{ pal.dim, pal.reset });
    }

    // 5. Other Linked Worktrees
    if (db.worktrees.items.len > 1) {
        try writer.print("\n{s}Linked Worktrees:{s}\n", .{ pal.bold, pal.reset });
        for (db.worktrees.items) |other_wt| {
            const obr = db.branches.items[other_wt.branch_id];
            const active_marker = if (other_wt.id == active_wt_id) "*" else " ";
            const marker_color = if (other_wt.id == active_wt_id) pal.bold_green else "";
            const state_str = if (!other_wt.is_open) "closed" else if (other_wt.is_dirty) "dirty" else "clean";
            const state_color = if (!other_wt.is_open) pal.dim else if (other_wt.is_dirty) pal.yellow else pal.green;
            try writer.print("  {s}{s}{s} {s}wt{d}{s} ({s}): branch '{s}{s}{s}' @ {s}c{d}{s} [{s}{s}{s}] -> {s}\n", .{
                marker_color,
                active_marker,
                if (other_wt.id == active_wt_id) pal.reset else "",
                pal.cyan,
                other_wt.id,
                pal.reset,
                other_wt.name,
                pal.bold_cyan,
                obr.name,
                pal.reset,
                pal.yellow,
                obr.head_commit,
                pal.reset,
                state_color,
                state_str,
                pal.reset,
                other_wt.fs_path,
            });
        }
    }

    // 6. Recent Oplog Undo Hint
    if (verbose_mode and db.oplog.items.len > 0) {
        const last_idx = db.oplog.items.len - 1;
        const last_op = db.oplog.items[last_idx];
        try writer.print("\nLast operation: {s}[{d}]{s} {s} {s}(run \"zig_vcs undo\" to revert){s}\n", .{
            pal.yellow,
            last_idx,
            pal.reset,
            last_op.command_desc,
            pal.dim,
            pal.reset,
        });
    }

    // 7. Optional Verbose Storage & Scan Diagnostics (`status -v` / `--verbose`)
    if (verbose_mode) {
        try writer.print(
            "\n{s}=== Single-File Repository Diagnostics (commits={d}, trees={d}, blobs={d}, oplog={d}) ==={s}\n",
            .{
                pal.bold_cyan,
                db.commits.items.len,
                db.trees.items.len,
                db.blobs.items.len,
                db.oplog.items.len,
                pal.reset,
            },
        );
        try writer.print(
            "{s}  Scan Stats: stat_cache_hits={d}, files_hashed={d}, files_deleted={d}, conflicts_resolved={d}{s}\n",
            .{
                pal.dim,
                stats.stat_cache_hits,
                stats.files_hashed,
                stats.files_deleted,
                stats.conflicts_resolved,
                pal.reset,
            },
        );
    }
}

fn printRootOverview(
    gpa: Allocator,
    io: Io,
    workspace_dir: []const u8,
    unknown_cmd: ?[]const u8,
    color_opt: ?bool,
    is_tty: bool,
    writer: *Io.Writer,
) !void {
    var pal = Palette.init(resolveUseColorRaw(color_opt, null, is_tty));

    if (unknown_cmd) |uk| {
        if (!std.mem.eql(u8, uk, "help") and !std.mem.eql(u8, uk, "--help") and !std.mem.eql(u8, uk, "-h")) {
            if (suggestClosestCommand(uk)) |suggestion| {
                try writer.print("{s}Unknown command '{s}'. Did you mean '{s}'?{s}\n\n", .{ pal.bold_red, uk, suggestion, pal.reset });
            } else {
                try writer.print("{s}Unknown command '{s}'.{s}\n\n", .{ pal.bold_red, uk, pal.reset });
            }
        }
    }

    var workspace_banner_buf: Io.Writer.Allocating = .init(gpa);
    defer workspace_banner_buf.deinit();
    const bw = &workspace_banner_buf.writer;
    var has_workspace_banner = false;

    // If invoked inside an initialized workspace, show a live summary banner (refining color.ui from DB)
    if (materializer.resolveWorkspaceContext(gpa, io, workspace_dir)) |ctx_val| {
        var ctx = ctx_val;
        defer ctx.deinit(gpa);
        const db_exists = if (Io.Dir.cwd().openFile(io, ctx.db_path, .{ .mode = .read_only })) |ef| blk_ex: {
            ef.close(io);
            break :blk_ex true;
        } else |_| false;

        if (db_exists) {
            const ov_lock = repo_lock.acquireShared(gpa, io, ctx.db_path) catch null;
            defer if (ov_lock) |lf| lf.close(io);
            if (repo_db.RepoDb.loadFromFileLazy(gpa, io, ctx.db_path)) |db_val| {
                var db = db_val;
                defer db.deinit();
                pal = Palette.init(resolveUseColor(&db, color_opt, is_tty));
                _ = materializer.syncWorktreeFromDisk(gpa, io, &db, ctx.wt_id, ctx.worktree_dir) catch {};
                const wt = db.worktrees.items[ctx.wt_id];
                const br = db.branches.items[wt.branch_id];
                const head_c = db.commits.items[br.head_commit];
                const head_tree = (try db.getTree(head_c.root_tree_id)).*;
                const work_tree = (try db.getTree(wt.working_tree_id)).*;
                const counts = computeTreeDiffCounts(head_tree, work_tree);
                try bw.print(
                    "\n{s}Active Workspace:{s}\n  Repository : {s} {s}({d} commits, {d} branches, {d} worktrees){s}\n  Branch     : {s}{s}{s} @ {s}c{d}{s} \"{s}\" (worktree '{s}{s}{s}')\n",
                    .{
                        pal.bold,
                        pal.reset,
                        ctx.db_path,
                        pal.dim,
                        db.commits.items.len,
                        db.branches.items.len,
                        db.worktrees.items.len,
                        pal.reset,
                        pal.bold_cyan,
                        br.name,
                        pal.reset,
                        pal.bold_yellow,
                        head_c.id,
                        pal.reset,
                        head_c.message,
                        pal.cyan,
                        wt.name,
                        pal.reset,
                    },
                );
                if (counts.totalChanged() == 0) {
                    try bw.print("  Status     : {s}Clean{s} ({d} tracked files, {d} shelved drafts)\n", .{
                        pal.bold_green,
                        pal.reset,
                        work_tree.entries.items.len,
                        db.drafts.items.len,
                    });
                } else {
                    try bw.print(
                        "  Status     : {s}{d} uncommitted change(s){s} ({s}{d} added{s}, {s}{d} modified{s}, {s}{d} deleted{s}, {s}{d} conflicted{s}), {d} shelved draft(s)\n",
                        .{
                            pal.bold_yellow,
                            counts.totalChanged(),
                            pal.reset,
                            pal.green,
                            counts.added,
                            pal.reset,
                            pal.yellow,
                            counts.modified,
                            pal.reset,
                            pal.red,
                            counts.deleted,
                            pal.reset,
                            pal.bold_red,
                            counts.conflicted,
                            pal.reset,
                            db.drafts.items.len,
                        },
                    );
                }
                has_workspace_banner = true;
            } else |_| {}
        }
    } else |_| {}

    try writer.print(
        "{s}zig_vcs{s} — Formally Verified, Single-File, Multi-Worktree Version Control System\n",
        .{ pal.bold_cyan, pal.reset },
    );
    if (has_workspace_banner) {
        try writer.writeAll(workspace_banner_buf.written());
    } else {
        try writer.writeAll(
            \\
            \\Workspace: Not inside an initialized repository (run 'zig_vcs init' or 'zig_vcs clone <src> <dst>').
            \\
        );
    }

    try writer.print(
        "\n{s}Usage:{s} zig_vcs <command> [args...]\n\n{s}Everyday Commands:{s}\n  {s}Start & Sync:{s}\n",
        .{ pal.bold, pal.reset, pal.bold, pal.reset, pal.cyan, pal.reset },
    );
    try writer.writeAll(
        \\    init                             Initialize single-file repository (.vcs/db.vcs)
        \\    clone <src_repo|zigvcs://> [dst] Clone local, Git, or zigvcs:// peer repo into <dst>
        \\    pull [remote|peer] [branch]      Fetch & merge from local, Git, or zigvcs:// peer
        \\    push [remote|peer] [branch] [-f] Publish branch commits to remote or zigvcs:// peer
        \\    pr / task / join / invite        Review proposals, tasks & onboarding via saved peer
        \\    auth <status|invite|login|...>   Manage machine keys, delegation & encrypted export
        \\    server <up|pair|repo|keys|...>   Bootstrap a VPS server, pair owner & host repos
        \\    peer <command>                   Manage keys, grants, hosting & single-repo peers
        \\
    );
    try writer.print("  {s}Working Tree (Auto-Tracked — No 'git add' Staging Area):{s}\n", .{ pal.cyan, pal.reset });
    try writer.writeAll(
        \\    status [-s|--short] [--json]     Show working tree changes vs HEAD, conflicts & drafts
        \\    diff [--stat] [rev|A..B] [path]  Show unified diff (@@ -l,c +l,c @@) or diffstat
        \\    commit -m "<msg>" [paths...]     Commit working tree changes (or launch $EDITOR on TTY)
        \\    restore <path> [rev]             Restore file or directory prefix from HEAD or <rev>
        \\
    );
    try writer.print("  {s}Branches & Merging:{s}\n", .{ pal.cyan, pal.reset });
    try writer.writeAll(
        \\    switch <branch>                  Switch branch (dirty state is auto-shelved & restored)
        \\    branch [-a] [list|-m|-d|<name>]  List local (or -a tracking) branches, rename, or delete
        \\    merge <b1> [b2 ...]              Merge branches or <peer>/<branch> via B + C - A algebra
        \\
    );
    try writer.print("  {s}History & Instant Undo:{s}\n", .{ pal.cyan, pal.reset });
    try writer.writeAll(
        \\    log [-n N] [--stat] [--oneline]  Inspect commit history DAG
        \\    undo                             Revert last operation via the repository oplog
        \\    config [list [--all]|get|set]    Get/set config (color.ui, user.name, user.email)
        \\
    );
    try writer.print("{s}Further Help:{s}\n", .{ pal.bold, pal.reset });
    try writer.writeAll(
        \\  zig_vcs help advanced              Show advanced history rewriting, worktrees, drafts & plumbing
        \\  zig_vcs help --all                 Show all everyday and advanced commands on one page
        \\  zig_vcs help <command>             Show detailed flags, examples & guarantees for a command
        \\
    );
}

fn printAdvancedOverview(writer: *Io.Writer, appended_to_root: bool, use_color: bool) !void {
    const pal = Palette.init(use_color);
    if (!appended_to_root) {
        try writer.print(
            "{s}zig_vcs{s} — Advanced, Multi-Worktree, History Rewriting & Maintenance Commands\n\n{s}Usage:{s} zig_vcs <command> [args...]\n\n",
            .{ pal.bold_cyan, pal.reset, pal.bold, pal.reset },
        );
    } else {
        try writer.print("{s}Advanced & Plumbing Commands:{s}\n", .{ pal.bold, pal.reset });
    }

    try writer.print("  {s}1. Algebraic Conflict Resolution & History Rewriting (Pillar 2 — B + C - A):{s}\n", .{ pal.cyan, pal.reset });
    try writer.writeAll(
        \\    resolve <path> <--ours|--theirs|--base|content> Collapse conflicted PathSum to clean basis term
        \\    rebase <branch> <onto>             Rebase branch or multi-commit chain onto target branch
        \\    amend [rev] ["<msg>"]              Amend commit & automatically cascade-rebase all descendants
        \\    squash [rev] ["<msg>"]             Squash commit into parent & cascade-rebase all descendants
        \\    cherry-pick <rev|A..B> ["<msg>"]   Algebraically forward-port a single commit or range (A..B)
        \\    backout <rev|A..B> ["<msg>"]       Algebraically revert a single commit or range (A..B)
        \\
    );
    try writer.print("\n  {s}2. Multi-Worktree Isolation, Shelved Drafts & File Operations (Pillar 1):{s}\n", .{ pal.cyan, pal.reset });
    try writer.writeAll(
        \\    worktree <list|add|close|reopen>   Manage isolated worktrees sharing the single .vcs/db.vcs
        \\    draft [list|show|apply|drop] [br]  Inspect, algebraically apply (B+C-A), or drop shelved drafts
        \\    mv <src> <dst>                     Move/rename tracked file on disk and in working tree
        \\    rm <path>                          Remove tracked file from working tree and disk
        \\
    );
    try writer.print("\n  {s}3. Code Provenance, Search, Tags & Remotes:{s}\n", .{ pal.cyan, pal.reset });
    try writer.writeAll(
        \\    show [rev[:path]] [--stat]         Show commit summary + diff/--stat, or exact file at <rev>:<path>
        \\    blame <path> [rev]                 Line-by-line commit provenance & conflict-aware blame
        \\    search <needle>                    Pickaxe search across all historical commits & blobs
        \\    bisect <good> <bad> <path> <str>   Zero-checkout O(log N) binary search for commit introducing <str>
        \\    tag [name] [rev] | -d <name>       List, create/update, or delete transactional tags
        \\    remote [list|-v|add|set-url|rm]    Manage named remote repositories (default: origin)
        \\    fetch [remote] [branch]            Fetch missing commits, trees & blobs from remote without merging
        \\
    );
    try writer.print("\n  {s}4. Transactional Oplog, Database Maintenance & Interoperability (Pillar 3):{s}\n", .{ pal.cyan, pal.reset });
    try writer.writeAll(
        \\    redo                               Re-apply last undone operation from persistent redo stack
        \\    oplog [-n N] [--json] | restore N  Inspect operation log or jump directly to oplog[N]
        \\    fsck [--json]                      Verify BLAKE3 hashes, DAG acyclicity & Z[A_bot] sum=1 invariants
        \\    gc                                 Checkpoint and VACUUM SQLite, preserving history
        \\    archive <out.tar> [rev] [--prefix] Export revision to deterministic POSIX ustar .tar archive
        \\    git-export [file] / git-import <f> Bi-directional git fast-export / fast-import stream bridge
        \\
    );
    try writer.print("\n{s}Tip: Run 'zig_vcs help <command>' or 'zig_vcs <command> --help' for detailed usage and examples.{s}\n", .{ pal.dim, pal.reset });
}

fn printCommandHelp(
    gpa: Allocator,
    io: Io,
    workspace_dir: []const u8,
    topic: []const u8,
    color_opt: ?bool,
    is_tty: bool,
    writer: *Io.Writer,
) !void {
    const repo_color_ui = readWorkspaceColorUiAlloc(gpa, io, workspace_dir);
    defer if (repo_color_ui) |v| gpa.free(v);
    const use_color = resolveUseColorRaw(color_opt, repo_color_ui, is_tty);
    if (std.mem.eql(u8, topic, "peer")) {
        try peer_cli.help.printWithColor(writer, &.{}, use_color);
    } else if (std.mem.eql(u8, topic, "server")) {
        try peer_cli.help.printWithColor(writer, &.{"server"}, use_color);
    } else if (std.mem.eql(u8, topic, "auth")) {
        try auth_cli.printHelpWithColor(writer, null, use_color);
    } else if (human_cli.handlesCommand(topic)) {
        try human_cli.printHelpWithColor(writer, topic, use_color);
    } else if (std.mem.eql(u8, topic, "status")) {
        try writer.writeAll(
            \\Usage: zig_vcs status [-s|--short] [--json] [-v|--verbose]
            \\
            \\Auto-scans the active worktree directory (using mtime/size stat_cache + .vcsignore/.gitignore)
            \\and displays uncommitted changes relative to HEAD, unresolved algebraic conflicts (B + C - A),
            \\and shelved per-branch drafts.
            \\
            \\Flags:
            \\  -s, --short     Compact 1-line-per-changed-file output (A/M/D/U)
            \\  --json          Machine-readable JSON output
            \\  -v, --verbose   Include internal single-DB object counts and stat_cache scan diagnostics
            \\
            \\Examples:
            \\  zig_vcs status
            \\  zig_vcs status -s
            \\  zig_vcs status --json
            \\
        );
    } else if (std.mem.eql(u8, topic, "init")) {
        try writer.writeAll(
            \\Usage: zig_vcs init
            \\
            \\Initializes a new single-file repository at .vcs/db.vcs on branch 'main' (worktree 'main-wt')
            \\and automatically scans existing files in the workspace.
            \\
        );
    } else if (std.mem.eql(u8, topic, "switch")) {
        try writer.writeAll(
            \\Usage: zig_vcs switch <branch>
            \\
            \\Switches the active worktree to <branch> (creating the branch at HEAD if it does not exist).
            \\Guarantee (INV-4): Any uncommitted changes on the current branch are automatically shelved
            \\into the single-DB drafts table and restored when switching back.
            \\
        );
    } else if (std.mem.eql(u8, topic, "branch")) {
        try writer.writeAll(
            \\Usage: zig_vcs branch [list | --json | <new_name> | -m <old> <new> | -d <name>]
            \\
            \\Lists, creates, renames (-m / rename), or deletes (-d / delete) branches in the single DB.
            \\
        );
    } else if (std.mem.eql(u8, topic, "commit")) {
        try writer.writeAll(
            \\Usage: zig_vcs commit ["<message>"] [path_prefix...]
            \\
            \\Auto-scans the active worktree and records a new commit on the current branch without requiring
            \\a separate 'git add' staging step. If path prefixes are provided, only matching paths are committed
            \\while remaining dirty files stay in the working tree.
            \\
        );
    } else if (std.mem.eql(u8, topic, "amend")) {
        try writer.writeAll(
            \\Usage: zig_vcs amend [rev] ["<new_message>"]
            \\
            \\Amends HEAD (or any historical commit <rev>) with current working tree changes and/or a new message,
            \\automatically cascade-rebasing all descendant commits and branches via B + C - A algebra.
            \\
        );
    } else if (std.mem.eql(u8, topic, "squash")) {
        try writer.writeAll(
            \\Usage: zig_vcs squash [rev] ["<new_message>"]
            \\
            \\Squashes HEAD (or commit <rev>) into its parent commit and automatically cascade-rebases
            \\all descendant commits and branches.
            \\
        );
    } else if (std.mem.eql(u8, topic, "merge")) {
        try writer.writeAll(
            \\Usage: zig_vcs merge <branch1> [branch2 ...]
            \\
            \\Merges one or more branches into the active worktree using B + C - A merge algebra in Z[A_bot]
            \\and Pierce (2007) unique-anchor sub-file diff3. Never halts mid-merge and never writes conflict
            \\markers into db.blobs (INV-5).
            \\
        );
    } else if (std.mem.eql(u8, topic, "resolve")) {
        try writer.writeAll(
            \\Usage: zig_vcs resolve <path> <--ours | --theirs | --base | "<custom_content>">
            \\
            \\Resolves an algebraic conflict on <path> by collapsing its PathSum to a single clean basis term.
            \\
        );
    } else if (std.mem.eql(u8, topic, "rebase")) {
        try writer.writeAll(
            \\Usage: zig_vcs rebase <branch> <onto_branch>
            \\
            \\Rebases the commit chain on <branch> onto <onto_branch> using B + C - A algebra, preserving
            \\individual step deltas and cancelling resolved conflicts automatically.
            \\
        );
    } else if (std.mem.eql(u8, topic, "cherry-pick")) {
        try writer.writeAll(
            \\Usage: zig_vcs cherry-pick <rev | A..B> ["<message>"]
            \\
            \\Algebraically forward-ports a single commit <rev> or a telescoping range <A..B> (HEAD + T_B - T_A)
            \\onto the active branch.
            \\
        );
    } else if (std.mem.eql(u8, topic, "backout")) {
        try writer.writeAll(
            \\Usage: zig_vcs backout <rev | A..B> ["<message>"]
            \\
            \\Algebraically reverts the changes introduced by commit <rev> or range <A..B> (HEAD + T_A - T_B).
            \\
        );
    } else if (std.mem.eql(u8, topic, "restore")) {
        try writer.writeAll(
            \\Usage: zig_vcs restore <path_prefix> [rev]
            \\
            \\Restores files matching <path_prefix> in the active working tree from HEAD (or from <rev>).
            \\
        );
    } else if (std.mem.eql(u8, topic, "show")) {
        try writer.writeAll(
            \\Usage: zig_vcs show [rev | rev:path]
            \\
            \\Displays commit metadata and unified diff for <rev> (default: HEAD), or outputs the exact
            \\blob content of <path> at <rev> when invoked as 'zig_vcs show <rev>:<path>'.
            \\
        );
    } else if (std.mem.eql(u8, topic, "mv")) {
        try writer.writeAll(
            \\Usage: zig_vcs mv <src_path> <dst_path>
            \\
            \\Moves/renames a tracked file in the working tree and on disk within a single oplog transaction.
            \\
        );
    } else if (std.mem.eql(u8, topic, "rm")) {
        try writer.writeAll(
            \\Usage: zig_vcs rm <path>
            \\
            \\Removes a tracked file from the working tree and unlinks it from disk (recoverable via 'undo').
            \\
        );
    } else if (std.mem.eql(u8, topic, "blame")) {
        try writer.writeAll(
            \\Usage: zig_vcs blame <path> [rev]
            \\
            \\Annotates each line of <path> at <rev> (default: HEAD) with the originating commit ID and author.
            \\
        );
    } else if (std.mem.eql(u8, topic, "tag")) {
        try writer.writeAll(
            \\Usage: zig_vcs tag [name [rev] | -d <name> | delete <name>]
            \\
            \\Lists all tags, creates/updates a tag pointing to <rev> (default: HEAD), or deletes a tag (-d).
            \\
        );
    } else if (std.mem.eql(u8, topic, "bisect")) {
        try writer.writeAll(
            \\Usage: zig_vcs bisect <good_rev> <bad_rev> <path> <needle>
            \\
            \\Performs a zero-checkout O(log N) binary search across the commit DAG between <good_rev> and
            \\<bad_rev> to find the first commit where <path> contains <needle>.
            \\
        );
    } else if (std.mem.eql(u8, topic, "search")) {
        try writer.writeAll(
            \\Usage: zig_vcs search <needle>
            \\
            \\Scans all commits in the single-file database to report commits and paths matching <needle>.
            \\
        );
    } else if (std.mem.eql(u8, topic, "log")) {
        try writer.writeAll(
            \\Usage: zig_vcs log [-n <limit>] [--stat] [--oneline] [--json] [rev|A..B] [-- <path_prefix>]
            \\
            \\Displays the commit history DAG with optional revision range filtering (A..B), path prefix filtering,
            \\diffstat summaries (--stat), compact 1-line output (--oneline), or JSON (--json).
            \\
        );
    } else if (std.mem.eql(u8, topic, "diff")) {
        try writer.writeAll(
            \\Usage: zig_vcs diff [--stat] [rev|A..B] [path_prefix]
            \\
            \\Displays unified diffs (@@ -l,c +l,c @@) or diffstat (--stat) between HEAD and the working tree,
            \\between <rev> and the working tree, or across a commit range <A..B>.
            \\
        );
    } else if (std.mem.eql(u8, topic, "draft")) {
        try writer.writeAll(
            \\Usage: zig_vcs draft [list|show|apply|drop] [--json] [branch]
            \\
            \\Inspects, algebraically applies (B + C - A), or drops uncommitted drafts shelved during
            \\branch switches or worktree closures.
            \\
        );
    } else if (std.mem.eql(u8, topic, "worktree")) {
        try writer.writeAll(
            \\Usage: zig_vcs worktree [list | --json | add <name> <path> [branch] | close <name> | reopen <name>]
            \\
            \\Manages multiple isolated worktrees on disk backed by the same single-file .vcs/db.vcs database.
            \\
        );
    } else if (std.mem.eql(u8, topic, "undo") or std.mem.eql(u8, topic, "redo")) {
        try writer.writeAll(
            \\Usage: zig_vcs undo | zig_vcs redo
            \\
            \\Atomically reverts ('undo') or re-applies ('redo') the last repository state transition
            \\using the persistent single-DB oplog and redo stack (INV-6).
            \\
        );
    } else if (std.mem.eql(u8, topic, "oplog")) {
        try writer.writeAll(
            \\Usage: zig_vcs oplog [-n <limit>] [--json] | zig_vcs oplog restore <index>
            \\
            \\Lists transactional operation log snapshots or restores repository state directly to oplog[<index>].
            \\
        );
    } else if (std.mem.eql(u8, topic, "fsck")) {
        try writer.writeAll(
            \\Usage: zig_vcs fsck [--json]
            \\
            \\Verifies BLAKE3 hashes on artifacts and SQLite records, commit DAG acyclicity (INV-2),
            \\and Z[A_bot] free abelian group conservation (INV-5).
            \\
        );
    } else if (std.mem.eql(u8, topic, "gc")) {
        try writer.writeAll(
            \\Usage: zig_vcs gc
            \\
            \\Checkpoints SQLite WAL and runs VACUUM, preserving all history, drafts, and undo records.
            \\
        );
    } else if (std.mem.eql(u8, topic, "clone")) {
        try writer.writeAll(
            \\Usage: zig_vcs clone <src_repo|server/repo|zigvcs-server://|zigvcs://> [dst_dir] [--progress|--no-progress]
            \\
            \\Clones a paired/connected server repository (<server>/<repo>), invite link (zigvcs-server://),
            \\zigvcs:// peer link, local .vcs repository, or native .git repository into <dst_dir>.
            \\
        );
    } else if (std.mem.eql(u8, topic, "remote")) {
        try writer.writeAll(
            \\Usage: zig_vcs remote [list | -v | add <name> <url|server/repo> | set-url <name> <url> | rm <name>]
            \\
            \\Lists, adds, updates, or removes named remotes and P2P peer connections.
            \\
        );
    } else if (std.mem.eql(u8, topic, "fetch") or std.mem.eql(u8, topic, "pull") or std.mem.eql(u8, topic, "push")) {
        try writer.writeAll(
            \\Usage:
            \\  zig_vcs fetch [remote|peer] [branch] [--progress|--no-progress]
            \\  zig_vcs pull  [remote|peer] [branch] [--progress|--no-progress]
            \\  zig_vcs push  [remote|server|server/repo] [branch] [--repo <name>] [--public|--private] [--mirrors] [--force|-f] [--progress|--no-progress]
            \\
            \\Synchronizes commits, trees, and blobs with a paired server (<server> or <server>/<repo>),
            \\saved P2P peer, local .vcs repository, or native .git remote.
            \\
        );
    } else if (std.mem.eql(u8, topic, "archive")) {
        try writer.writeAll(
            \\Usage: zig_vcs archive <output.tar> [rev] [--prefix <dir> | --prefix=<dir>]
            \\
            \\Exports any revision (default: HEAD) directly from .vcs/db.vcs into a deterministic POSIX ustar
            \\.tar archive without touching the working tree.
            \\
        );
    } else if (std.mem.eql(u8, topic, "git-export") or std.mem.eql(u8, topic, "git-import")) {
        try writer.writeAll(
            \\Usage:
            \\  zig_vcs git-export [output_stream_file]
            \\  zig_vcs git-import <input_stream_file>
            \\
            \\Exports or imports repository history using the standard Git fast-export / fast-import stream format.
            \\
        );
    } else if (std.mem.eql(u8, topic, "config")) {
        try writer.writeAll(
            \\Usage: zig_vcs config [list | -l | get <key> | set <key> <value> | --unset <key> | <key> [value]]
            \\
            \\Reads or updates repository-scoped configuration stored transactionally inside .vcs/db.vcs.
            \\Common keys:
            \\  user.name     Default author name for commits, merges, cherry-picks, and backouts
            \\  user.email    Default author email (formatted as "Name <email>" when combined with user.name)
            \\  color.ui      Default ANSI color mode ("always", "true", "never", "false", or "auto")
            \\
        );
    } else {
        try printRootOverview(gpa, io, workspace_dir, topic, color_opt, is_tty, writer);
    }
}

pub const Palette = struct {
    bold: []const u8 = "",
    dim: []const u8 = "",
    red: []const u8 = "",
    bold_red: []const u8 = "",
    green: []const u8 = "",
    bold_green: []const u8 = "",
    yellow: []const u8 = "",
    bold_yellow: []const u8 = "",
    magenta: []const u8 = "",
    bold_magenta: []const u8 = "",
    cyan: []const u8 = "",
    bold_cyan: []const u8 = "",
    reset: []const u8 = "",

    pub fn init(enabled: bool) Palette {
        if (!enabled) return .{};
        return .{
            .bold = "\x1b[1m",
            .dim = "\x1b[2m",
            .red = "\x1b[31m",
            .bold_red = "\x1b[1;31m",
            .green = "\x1b[32m",
            .bold_green = "\x1b[1;32m",
            .yellow = "\x1b[33m",
            .bold_yellow = "\x1b[1;33m",
            .magenta = "\x1b[35m",
            .bold_magenta = "\x1b[1;35m",
            .cyan = "\x1b[36m",
            .bold_cyan = "\x1b[1;36m",
            .reset = "\x1b[0m",
        };
    }
};

pub const ColorChoice = enum { always, never, auto };

pub fn parseColorChoice(arg: []const u8) ?ColorChoice {
    if (std.mem.eql(u8, arg, "--color") or
        std.mem.eql(u8, arg, "--color=always") or
        std.mem.eql(u8, arg, "--color=true") or
        std.mem.eql(u8, arg, "--color=1"))
    {
        return .always;
    }
    if (std.mem.eql(u8, arg, "--no-color") or
        std.mem.eql(u8, arg, "--color=never") or
        std.mem.eql(u8, arg, "--color=false") or
        std.mem.eql(u8, arg, "--color=0"))
    {
        return .never;
    }
    if (std.mem.eql(u8, arg, "--color=auto")) {
        return .auto;
    }
    return null;
}

pub fn parseColorFlag(arg: []const u8) ?bool {
    const choice = parseColorChoice(arg) orelse return null;
    return switch (choice) {
        .always => true,
        .never => false,
        .auto => null,
    };
}

pub fn resolveUseColorRaw(cli_flag: ?bool, cfg_color_ui: ?[]const u8, is_tty: bool) bool {
    if (cli_flag) |val| return val;
    if (cfg_color_ui) |cfg_val| {
        if (std.mem.eql(u8, cfg_val, "always") or std.mem.eql(u8, cfg_val, "true") or std.mem.eql(u8, cfg_val, "1")) {
            return true;
        }
        if (std.mem.eql(u8, cfg_val, "never") or std.mem.eql(u8, cfg_val, "false") or std.mem.eql(u8, cfg_val, "0")) {
            return false;
        }
    }
    if (std.c.getenv("NO_COLOR")) |nc| {
        if (std.mem.span(nc).len > 0) return false;
    }
    inline for (.{ "CLICOLOR_FORCE", "FORCE_COLOR" }) |force_var| {
        if (std.c.getenv(force_var)) |fv| {
            const val = std.mem.span(fv);
            if (val.len > 0 and !std.mem.eql(u8, val, "0") and !std.mem.eql(u8, val, "false")) return true;
        }
    }
    if (std.c.getenv("TERM")) |term| {
        if (std.mem.eql(u8, std.mem.span(term), "dumb")) return false;
    }
    if (std.c.getenv("CLICOLOR")) |cl| {
        if (std.mem.eql(u8, std.mem.span(cl), "0")) return false;
    }
    return is_tty;
}

pub fn resolveUseColor(db: *const repo_db.RepoDb, cli_flag: ?bool, is_tty: bool) bool {
    return resolveUseColorRaw(cli_flag, db.getConfig("color.ui"), is_tty);
}

fn readCommitMessageFromEditor(gpa: Allocator, io: Io, vcs_dir: []const u8) ![]u8 {
    const editor_z = std.c.getenv("VISUAL") orelse std.c.getenv("EDITOR");
    const editor: []const u8 = if (editor_z) |e| blk_e: {
        const s = std.mem.span(e);
        break :blk_e if (s.len > 0) s else "vi";
    } else "vi";

    const msg_path = try std.fs.path.join(gpa, &.{ vcs_dir, "COMMIT_EDITMSG" });
    defer gpa.free(msg_path);
    const template = "# Please enter the commit message for your changes.\n# Lines starting with '#' will be ignored.\n";
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = msg_path, .data = template });
    defer Io.Dir.cwd().deleteFile(io, msg_path) catch {};

    var child = try std.process.spawn(io, .{
        .argv = &.{ editor, msg_path },
        .stdin = .inherit,
        .stdout = .inherit,
        .stderr = .inherit,
    });
    const term = try child.wait(io);
    switch (term) {
        .exited => |code| if (code != 0) return error.EditorFailed,
        else => return error.EditorFailed,
    }

    const raw = try Io.Dir.cwd().readFileAlloc(io, msg_path, gpa, .limited(1024 * 1024));
    defer gpa.free(raw);
    var cleaned: std.ArrayList(u8) = .empty;
    errdefer cleaned.deinit(gpa);
    var it = std.mem.splitScalar(u8, raw, '\n');
    while (it.next()) |line| {
        if (line.len > 0 and line[0] == '#') continue;
        if (cleaned.items.len > 0) try cleaned.append(gpa, '\n');
        try cleaned.appendSlice(gpa, line);
    }
    const trimmed = std.mem.trim(u8, cleaned.items, " \r\n\t");
    if (trimmed.len == 0) return error.EmptyCommitMessage;
    const out = try gpa.dupe(u8, trimmed);
    cleaned.deinit(gpa);
    return out;
}

fn writeColorizedShortStatus(short_txt: []const u8, writer: *Io.Writer) !void {
    var line_iter = std.mem.splitScalar(u8, short_txt, '\n');
    var first = true;
    while (line_iter.next()) |line| {
        if (!first) try writer.writeByte('\n');
        first = false;
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "A  ")) {
            try writer.print("\x1b[1;32mA\x1b[0m  {s}", .{line[3..]});
        } else if (std.mem.startsWith(u8, line, "M  ")) {
            try writer.print("\x1b[1;33mM\x1b[0m  {s}", .{line[3..]});
        } else if (std.mem.startsWith(u8, line, "D  ")) {
            try writer.print("\x1b[1;31mD\x1b[0m  {s}", .{line[3..]});
        } else if (std.mem.startsWith(u8, line, "U  ")) {
            try writer.print("\x1b[1;31m{s}\x1b[0m", .{line});
        } else {
            try writer.writeAll(line);
        }
    }
}

fn writeColorizedDiffStatLine(line: []const u8, writer: *Io.Writer) !bool {
    const bar_idx = std.mem.indexOf(u8, line, " | ") orelse return false;
    const after_bar = bar_idx + 3;
    var graph_start = line.len;
    for (after_bar..line.len) |idx| {
        if (line[idx] == '+' or line[idx] == '-') {
            graph_start = idx;
            break;
        }
    }
    if (graph_start == line.len) return false;
    try writer.writeAll(line[0..graph_start]);
    var i = graph_start;
    while (i < line.len) {
        const ch = line[i];
        if (ch == '+' or ch == '-') {
            const start = i;
            i += 1;
            while (i < line.len and (line[i] == ch or std.ascii.isDigit(line[i]))) : (i += 1) {}
            const code = if (ch == '+') "\x1b[32m" else "\x1b[31m";
            try writer.print("{s}{s}\x1b[0m", .{ code, line[start..i] });
        } else {
            try writer.writeByte(ch);
            i += 1;
        }
    }
    return true;
}

fn writeColorizedDiffStatSummaryLine(line: []const u8, writer: *Io.Writer) !bool {
    if (std.mem.indexOf(u8, line, " file(s) changed, ") == null) return false;
    var parts = std.mem.splitSequence(u8, line, ", ");
    var idx: usize = 0;
    while (parts.next()) |part| : (idx += 1) {
        if (idx > 0) try writer.writeAll(", ");
        if (idx > 0 and std.mem.indexOf(u8, part, "insertion") != null) {
            try writer.print("\x1b[32m{s}\x1b[0m", .{part});
        } else if (idx > 0 and std.mem.indexOf(u8, part, "deletion") != null) {
            try writer.print("\x1b[31m{s}\x1b[0m", .{part});
        } else {
            try writer.writeAll(part);
        }
    }
    return true;
}

fn writeColorizedDiffStat(stat_text: []const u8, writer: *Io.Writer) !void {
    var line_iter = std.mem.splitScalar(u8, stat_text, '\n');
    var first = true;
    while (line_iter.next()) |line| {
        if (!first) try writer.writeByte('\n');
        first = false;
        if (line.len == 0) continue;
        if (try writeColorizedDiffStatLine(line, writer)) continue;
        if (try writeColorizedDiffStatSummaryLine(line, writer)) continue;
        try writer.writeAll(line);
    }
}

fn writeColorizedCommitPrefixLines(text: []const u8, writer: *Io.Writer) !void {
    var line_iter = std.mem.splitScalar(u8, text, '\n');
    var first = true;
    while (line_iter.next()) |line| {
        if (!first) try writer.writeByte('\n');
        first = false;
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "=== ")) {
            try writer.print("\x1b[1;31m{s}\x1b[0m", .{line});
        } else if (std.mem.startsWith(u8, line, "--- ")) {
            try writer.print("\x1b[1;33m{s}\x1b[0m", .{line});
        } else if (line[0] == 'c' and line.len > 1 and std.ascii.isDigit(line[1])) {
            var end: usize = 1;
            while (end < line.len and std.ascii.isDigit(line[end])) : (end += 1) {}
            try writer.print("\x1b[33m{s}\x1b[0m{s}", .{ line[0..end], line[end..] });
        } else {
            try writer.writeAll(line);
        }
    }
}

fn writeColorizedDraftList(text: []const u8, writer: *Io.Writer) !void {
    var line_iter = std.mem.splitScalar(u8, text, '\n');
    var first = true;
    while (line_iter.next()) |line| {
        if (!first) try writer.writeByte('\n');
        first = false;
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "wt")) {
            if (std.mem.indexOfScalar(u8, line, ' ')) |sp| {
                try writer.print("\x1b[36m{s}\x1b[0m{s}", .{ line[0..sp], line[sp..] });
                continue;
            }
        }
        try writer.writeAll(line);
    }
}

fn writeAlignedCol(writer: *Io.Writer, color: []const u8, text: []const u8, reset: []const u8, width: usize) !void {
    try writer.print("{s}{s}{s}", .{ color, text, if (color.len != 0) reset else "" });
    const pad = if (width > text.len) width - text.len else 0;
    try writer.splatByteAll(' ', pad + 2);
}

fn formatCommitSummaryBuf(msg: []const u8, buf: *[60]u8) []const u8 {
    const first_line = std.mem.sliceTo(msg, '\n');
    const trimmed = std.mem.trim(u8, first_line, " \t\r");
    if (trimmed.len == 0) return "";
    if (trimmed.len <= buf.len) {
        @memcpy(buf[0..trimmed.len], trimmed);
        return buf[0..trimmed.len];
    }
    const n = buf.len - 3;
    @memcpy(buf[0..n], trimmed[0..n]);
    @memcpy(buf[n..][0..3], "...");
    return buf[0 .. n + 3];
}

fn writeColorizedShowOutput(db: *const repo_db.RepoDb, active_branch: []const u8, show_text: []const u8, writer: *Io.Writer) !void {
    var line_iter = std.mem.splitScalar(u8, show_text, '\n');
    var first = true;
    while (line_iter.next()) |line| {
        if (!first) try writer.writeByte('\n');
        first = false;
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "commit ")) {
            var end: usize = "commit ".len;
            while (end < line.len and line[end] != ' ') : (end += 1) {}
            try writeColorizedCommitHeaderDecorations(db, active_branch, line, 0, end, writer);
        } else if (std.mem.startsWith(u8, line, "Author:") or std.mem.startsWith(u8, line, "Date:")) {
            try writer.print("\x1b[2m{s}\x1b[0m", .{line});
        } else if (try writeColorizedDiffStatLine(line, writer)) {
            continue;
        } else if (try writeColorizedDiffStatSummaryLine(line, writer)) {
            continue;
        } else if (std.mem.startsWith(u8, line, "--- ") or std.mem.startsWith(u8, line, "+++ ") or std.mem.startsWith(u8, line, "diff ")) {
            try writer.print("\x1b[1m{s}\x1b[0m", .{line});
        } else if (std.mem.startsWith(u8, line, "@@")) {
            try writer.print("\x1b[36m{s}\x1b[0m", .{line});
        } else if (line[0] == '+') {
            try writer.print("\x1b[32m{s}\x1b[0m", .{line});
        } else if (line[0] == '-') {
            try writer.print("\x1b[31m{s}\x1b[0m", .{line});
        } else {
            try writer.writeAll(line);
        }
    }
}

fn writeColorizedUnifiedDiff(diff_text: []const u8, writer: *Io.Writer) !void {
    var line_iter = std.mem.splitScalar(u8, diff_text, '\n');
    var first = true;
    while (line_iter.next()) |line| {
        if (!first) try writer.writeByte('\n');
        first = false;
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "commit ")) {
            try writer.print("\x1b[1;33m{s}\x1b[0m", .{line});
        } else if (std.mem.startsWith(u8, line, "Author:") or std.mem.startsWith(u8, line, "Date:")) {
            try writer.print("\x1b[2m{s}\x1b[0m", .{line});
        } else if (std.mem.startsWith(u8, line, "--- ") or std.mem.startsWith(u8, line, "+++ ") or std.mem.startsWith(u8, line, "diff ")) {
            try writer.print("\x1b[1m{s}\x1b[0m", .{line});
        } else if (std.mem.startsWith(u8, line, "@@")) {
            try writer.print("\x1b[36m{s}\x1b[0m", .{line});
        } else if (line[0] == '+') {
            try writer.print("\x1b[32m{s}\x1b[0m", .{line});
        } else if (line[0] == '-') {
            try writer.print("\x1b[31m{s}\x1b[0m", .{line});
        } else {
            try writer.writeAll(line);
        }
    }
}

fn maybeBootstrapGitCacheTracking(
    gpa: Allocator,
    io: Io,
    db_path: []const u8,
    repository_lock: *?Io.File,
    db: *repo_db.RepoDb,
) void {
    if (db.findRemotePath("origin") == null) return;
    for (db.configs.items) |cfg| {
        if (std.mem.startsWith(u8, cfg.name, repo_db.RepoDb.REMOTE_HEAD_PREFIX ++ "origin/")) return;
    }

    const vcs_dir = std.fs.path.dirname(db_path) orelse ".vcs";
    const cache_dir = std.fmt.allocPrint(gpa, "{s}/git-remote-cache", .{vcs_dir}) catch return;
    defer gpa.free(cache_dir);
    const cache_head = std.fmt.allocPrint(gpa, "{s}/HEAD", .{cache_dir}) catch return;
    defer gpa.free(cache_head);

    _ = Io.Dir.cwd().statFile(io, cache_head, .{}) catch return;

    var cached_db = git_interop.loadRepoDbFromNativeGit(gpa, io, cache_dir) catch return;
    defer cached_db.deinit();

    db.recordRemoteTrackingFromSnap("origin", &cached_db) catch return;

    const SavedPair = struct { key: []u8, val: []u8 };
    var pairs: std.ArrayList(SavedPair) = .empty;
    defer {
        for (pairs.items) |p_item| {
            gpa.free(p_item.key);
            gpa.free(p_item.val);
        }
        pairs.deinit(gpa);
    }
    for (db.configs.items) |cfg| {
        if (!std.mem.startsWith(u8, cfg.name, repo_db.RepoDb.REMOTE_HEAD_PREFIX ++ "origin/")) continue;
        const k_dup = gpa.dupe(u8, cfg.name) catch return;
        const v_dup = gpa.dupe(u8, cfg.path) catch {
            gpa.free(k_dup);
            return;
        };
        pairs.append(gpa, .{ .key = k_dup, .val = v_dup }) catch {
            gpa.free(k_dup);
            gpa.free(v_dup);
            return;
        };
    }
    if (pairs.items.len == 0) return;

    // Release shared lock cleanly before acquiring exclusive lock to avoid upgrading in-place.
    const was_locked = (repository_lock.* != null);
    if (repository_lock.*) |lf| {
        lf.close(io);
        repository_lock.* = null;
    }
    defer if (was_locked and repository_lock.* == null) {
        repository_lock.* = repo_lock.acquireShared(gpa, io, db_path) catch null;
    };

    const ex_lock = repo_lock.acquire(gpa, io, db_path) catch return;
    defer ex_lock.close(io);

    var db_w = repo_db.RepoDb.loadFromFileLazy(gpa, io, db_path) catch return;
    defer db_w.deinit();
    for (pairs.items) |p_item| {
        db_w.setConfig(p_item.key, p_item.val) catch return;
    }
    db_w.saveToFile(io, db_path) catch {};
}

fn writeColorizedCommitHeaderDecorations(
    db: *const repo_db.RepoDb,
    active_branch: []const u8,
    line: []const u8,
    prefix_start: usize,
    prefix_end: usize,
    writer: *Io.Writer,
) !void {
    if (prefix_start == 2) {
        try writer.writeAll("\x1b[1;32m*\x1b[0m ");
    }
    try writer.print("\x1b[1;33m{s}\x1b[0m", .{line[prefix_start..prefix_end]});
    var rest = line[prefix_end..];
    if (std.mem.startsWith(u8, rest, " (")) {
        if (std.mem.indexOfScalar(u8, rest, ')')) |close_idx| {
            try writer.writeAll(" \x1b[1;36m(\x1b[0m");
            var dec_it = std.mem.splitSequence(u8, rest[2..close_idx], ", ");
            var first_item = true;
            while (dec_it.next()) |item| {
                if (!first_item) try writer.writeAll("\x1b[1;36m, \x1b[0m");
                first_item = false;
                const is_remote_ref = !std.mem.startsWith(u8, item, "tag: ") and
                    db.findBranchByName(item) == null and
                    std.mem.indexOfScalar(u8, item, '/') != null;
                const item_c = if (std.mem.startsWith(u8, item, "tag: "))
                    "\x1b[1;33m"
                else if (std.mem.eql(u8, item, active_branch))
                    "\x1b[1;32m"
                else if (is_remote_ref or std.mem.startsWith(u8, item, "peers/") or std.mem.startsWith(u8, item, "reviews/"))
                    "\x1b[1;31m"
                else
                    "\x1b[1;36m";
                try writer.print("{s}{s}\x1b[0m", .{ item_c, item });
            }
            try writer.writeAll("\x1b[1;36m)\x1b[0m");
            rest = rest[close_idx + 1 ..];
        }
    }
    while (std.mem.startsWith(u8, rest, " [")) {
        const close_br = std.mem.indexOfScalar(u8, rest, ']') orelse break;
        const badge = rest[1 .. close_br + 1];
        const badge_c = if (std.mem.eql(u8, badge, "[CONFLICTED]"))
            "\x1b[1;31m"
        else if (std.mem.startsWith(u8, badge, "[merge:"))
            "\x1b[35m"
        else
            "\x1b[2m";
        try writer.print(" {s}{s}\x1b[0m", .{ badge_c, badge });
        rest = rest[close_br + 1 ..];
    }
    if (rest.len > 0) try writer.writeAll(rest);
}

fn writeColorizedCommitLog(db: *const repo_db.RepoDb, active_branch: []const u8, log_text: []const u8, writer: *Io.Writer) !void {
    var line_iter = std.mem.splitScalar(u8, log_text, '\n');
    var first = true;
    while (line_iter.next()) |line| {
        if (!first) try writer.writeByte('\n');
        first = false;
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "* commit ")) {
            var end: usize = "* commit ".len;
            while (end < line.len and line[end] != ' ') : (end += 1) {}
            try writeColorizedCommitHeaderDecorations(db, active_branch, line, 2, end, writer);
        } else if (std.mem.startsWith(u8, line, "commit ")) {
            var end: usize = "commit ".len;
            while (end < line.len and line[end] != ' ') : (end += 1) {}
            try writeColorizedCommitHeaderDecorations(db, active_branch, line, 0, end, writer);
        } else if (line[0] == 'c' and line.len > 1 and std.ascii.isDigit(line[1])) {
            const sp = std.mem.indexOfScalar(u8, line, ' ') orelse line.len;
            try writeColorizedCommitHeaderDecorations(db, active_branch, line, 0, sp, writer);
        } else if (std.mem.startsWith(u8, line, "| Author:") or std.mem.startsWith(u8, line, "| Date:")) {
            try writer.print("\x1b[36m|\x1b[0m \x1b[2m{s}\x1b[0m", .{line[2..]});
        } else if (std.mem.startsWith(u8, line, "| ")) {
            try writer.print("\x1b[36m|\x1b[0m {s}", .{line[2..]});
        } else if (std.mem.eql(u8, line, "|")) {
            try writer.writeAll("\x1b[36m|\x1b[0m");
        } else if (std.mem.startsWith(u8, line, "Author:") or std.mem.startsWith(u8, line, "Date:")) {
            try writer.print("\x1b[2m{s}\x1b[0m", .{line});
        } else if (try writeColorizedDiffStatLine(line, writer)) {
            continue;
        } else if (try writeColorizedDiffStatSummaryLine(line, writer)) {
            continue;
        } else {
            try writer.writeAll(line);
        }
    }
}

fn containsStringSlice(haystack: []const []const u8, needle: []const u8) bool {
    for (haystack) |item| {
        if (std.mem.eql(u8, item, needle)) return true;
    }
    return false;
}

fn writeBranchListRow(
    db: *const repo_db.RepoDb,
    is_cur: bool,
    name_c: []const u8,
    label: []const u8,
    cid: repo_db.CommitId,
    pal: Palette,
    writer: *Io.Writer,
) !void {
    const mark_c = if (is_cur) pal.bold_green else "";
    const mark = if (is_cur) "* " else "  ";
    try writer.print("{s}{s}{s}", .{ mark_c, mark, if (is_cur) pal.reset else "" });
    try writeAlignedCol(writer, name_c, label, pal.reset, 22);
    var cbuf: [16]u8 = undefined;
    const cid_s = std.fmt.bufPrint(&cbuf, "c{d}", .{cid}) catch "c?";
    try writeAlignedCol(writer, pal.yellow, cid_s, pal.reset, 5);
    var sbuf: [60]u8 = undefined;
    const summary = if (cid < db.commits.items.len)
        formatCommitSummaryBuf(db.commits.items[cid].message, &sbuf)
    else
        "";
    if (summary.len > 0) {
        try writer.print("{s}{s}{s}\n", .{ pal.dim, summary, pal.reset });
    } else {
        try writer.writeByte('\n');
    }
}

fn printBranchList(
    gpa: Allocator,
    db: *const repo_db.RepoDb,
    wt_id: repo_db.WorktreeId,
    show_all: bool,
    show_internal: bool,
    use_color: bool,
    writer: *Io.Writer,
) !void {
    const pal = Palette.init(use_color);
    const cur_br = db.worktrees.items[wt_id].branch_id;
    const LinkMod = @import("collab/link.zig").Link;

    var emitted_remote_refs: std.ArrayList([]u8) = .empty;
    defer {
        for (emitted_remote_refs.items) |s| gpa.free(s);
        emitted_remote_refs.deinit(gpa);
    }

    // 1. Local branches (and internal branches when `--internal` or currently checked out).
    for (db.branches.items) |br| {
        const is_internal = repo_db.RepoDb.isInternalTrackingBranchName(br.name);
        if (is_internal and (br.id != cur_br or (show_all and !show_internal)) and !show_internal) continue;
        const is_cur = (br.id == cur_br);
        const name_c = if (is_cur) pal.bold_green else pal.cyan;
        try writeBranchListRow(db, is_cur, name_c, br.name, br.head_commit, pal, writer);
    }

    if (!show_all or show_internal) return;

    // 2. Recorded remote & peer tracking heads (`local.remote_head.<remote>/<branch>`).
    for (db.configs.items) |cfg| {
        if (!std.mem.startsWith(u8, cfg.name, repo_db.RepoDb.REMOTE_HEAD_PREFIX)) continue;
        const ref_spec = cfg.name[repo_db.RepoDb.REMOTE_HEAD_PREFIX.len..];
        const slash = std.mem.indexOfScalar(u8, ref_spec, '/') orelse continue;
        const rem_name = ref_spec[0..slash];
        const rem_br = ref_spec[slash + 1 ..];
        if (rem_name.len == 0 or rem_br.len == 0) continue;
        if (!db.hasConfiguredRemoteOrPeer(rem_name)) continue;
        const cid = std.fmt.parseInt(repo_db.CommitId, cfg.path, 10) catch continue;
        if (cid >= db.commits.items.len) continue;
        if (!containsStringSlice(emitted_remote_refs.items, ref_spec)) {
            try emitted_remote_refs.append(gpa, try gpa.dupe(u8, ref_spec));
            try writeBranchListRow(db, false, pal.red, ref_spec, cid, pal, writer);
        }
    }

    // 3. Remaining internal `peers/<hex>/<br>` and `reviews/<id>` branches.
    for (db.branches.items) |br| {
        const is_internal = repo_db.RepoDb.isInternalTrackingBranchName(br.name);
        if (!is_internal) continue;
        const is_cur = (br.id == cur_br);
        if (std.mem.startsWith(u8, br.name, "peers/")) {
            const rest = br.name["peers/".len..];
            if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
                const proj_hex = rest[0..slash];
                const rem_br = rest[slash + 1 ..];
                var matched_peer: ?[]const u8 = null;
                for (db.configs.items) |cfg| {
                    if (!std.mem.startsWith(u8, cfg.name, "local.peer.")) continue;
                    const PeerMeta = struct { link: []const u8 = "" };
                    const parsed = std.json.parseFromSlice(PeerMeta, gpa, cfg.path, .{ .ignore_unknown_fields = true }) catch continue;
                    defer parsed.deinit();
                    const link = LinkMod.parse(parsed.value.link) catch continue;
                    const hex = std.fmt.bytesToHex(link.project, .lower);
                    if (std.mem.eql(u8, &hex, proj_hex)) {
                        matched_peer = cfg.name["local.peer.".len..];
                        break;
                    }
                }
                if (matched_peer) |peer_name| {
                    const label = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ peer_name, rem_br });
                    defer gpa.free(label);
                    if (!containsStringSlice(emitted_remote_refs.items, label)) {
                        try emitted_remote_refs.append(gpa, try gpa.dupe(u8, label));
                        const name_c = if (is_cur) pal.bold_green else pal.red;
                        try writeBranchListRow(db, is_cur, name_c, label, br.head_commit, pal, writer);
                    }
                } else {
                    const name_c = if (is_cur) pal.bold_green else pal.red;
                    if (proj_hex.len >= 12) {
                        const label = try std.fmt.allocPrint(gpa, "peers/{s}../{s}", .{ proj_hex[0..12], rem_br });
                        defer gpa.free(label);
                        try writeBranchListRow(db, is_cur, name_c, label, br.head_commit, pal, writer);
                    } else {
                        try writeBranchListRow(db, is_cur, name_c, br.name, br.head_commit, pal, writer);
                    }
                }
                continue;
            }
        } else if (std.mem.startsWith(u8, br.name, "reviews/")) {
            const rest = br.name["reviews/".len..];
            const name_c = if (is_cur) pal.bold_green else pal.magenta;
            if (rest.len > 12) {
                const label = try std.fmt.allocPrint(gpa, "reviews/{s}..", .{rest[0..12]});
                defer gpa.free(label);
                try writeBranchListRow(db, is_cur, name_c, label, br.head_commit, pal, writer);
            } else {
                try writeBranchListRow(db, is_cur, name_c, br.name, br.head_commit, pal, writer);
            }
        }
    }
}

pub fn levenshteinDistance(a: []const u8, b: []const u8) usize {
    if (a.len == 0) return b.len;
    if (b.len == 0) return a.len;
    if (a.len > 32 or b.len > 32) return 99;

    var prev_row: [33]usize = undefined;
    var curr_row: [33]usize = undefined;
    for (0..b.len + 1) |j| {
        prev_row[j] = j;
    }
    for (a, 0..) |ca, i| {
        curr_row[0] = i + 1;
        for (b, 0..) |cb, j| {
            const cost: usize = if (ca == cb) 0 else 1;
            const del = prev_row[j + 1] + 1;
            const ins = curr_row[j] + 1;
            const sub = prev_row[j] + cost;
            curr_row[j + 1] = @min(del, @min(ins, sub));
        }
        for (0..b.len + 1) |j| {
            prev_row[j] = curr_row[j];
        }
    }
    return prev_row[b.len];
}

pub fn suggestClosestCommand(unknown: []const u8) ?[]const u8 {
    const known_commands = [_][]const u8{
        "init",
        "clone",
        "remote",
        "fetch",
        "pull",
        "push",
        "peer",
        "pr",
        "proposal",
        "task",
        "join",
        "invite",
        "status",
        "switch",
        "branch",
        "commit",
        "amend",
        "squash",
        "merge",
        "resolve",
        "rebase",
        "cherry-pick",
        "backout",
        "restore",
        "show",
        "mv",
        "rm",
        "blame",
        "tag",
        "bisect",
        "search",
        "log",
        "diff",
        "draft",
        "fsck",
        "gc",
        "worktree",
        "undo",
        "redo",
        "oplog",
        "archive",
        "config",
        "git-export",
        "git-import",
        "auth",
        "server",
        "peer",
        "pr",
        "task",
        "join",
        "invite",
        "help",
        "version",
    };

    var best_cmd: ?[]const u8 = null;
    var best_dist: usize = 3; // Only suggest when edit distance <= 2
    for (known_commands) |cand| {
        const d = levenshteinDistance(unknown, cand);
        if (d < best_dist) {
            best_dist = d;
            best_cmd = cand;
        }
    }
    return best_cmd;
}

/// Formats any CLI error into a clean, user-friendly diagnostic message with an actionable recovery hint.
pub fn formatCliErrorAlloc(gpa: Allocator, err: anyerror, args: []const []const u8) ![]u8 {
    var json = false;
    if (args.len > 0 and std.mem.eql(u8, args[0], "peer")) for (args) |arg| {
        if (std.mem.eql(u8, arg, "--json")) json = true;
    };
    if (!json) return formatCliErrorHuman(gpa, err, args);
    const message = try formatCliErrorHuman(gpa, err, args);
    defer gpa.free(message);
    const encoded = try std.json.Stringify.valueAlloc(gpa, .{ .ok = false, .code = @errorName(err), .message = std.mem.trimEnd(u8, message, "\n") }, .{});
    defer gpa.free(encoded);
    return std.fmt.allocPrint(gpa, "{s}\n", .{encoded});
}
fn formatCliErrorHuman(gpa: Allocator, err: anyerror, args: []const []const u8) ![]u8 {
    const raw_cmd = if (args.len > 0) args[0] else "";
    const cmd = resolveCommandAlias(raw_cmd);
    var aw: Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    const w = &aw.writer;

    switch (err) {
        error.ServerNotInitialized => try w.writeAll("error: No initialized server directory or paired remote server found.\n  hint: Run 'zig_vcs server up ./server' on the host, or 'zig_vcs server pair <link>' on your workstation.\n"),
        error.ServerAlreadyInitialized => try w.writeAll("error: This directory already contains a server. Use 'zig_vcs server status' or 'zig_vcs server serve'.\n"),
        error.ServerAlreadyClaimed => try w.writeAll("error: This server is already claimed by another owner.\n"),
        error.InvalidPairToken => try w.writeAll("error: Invalid, already-used, or expired pairing token.\n  hint: Use 'zig_vcs server pair <link-without-token>' + 'zig_vcs server approve' on the server.\n"),
        error.PairingRejected => try w.writeAll("error: Server pairing request was rejected on the host.\n"),
        error.PairRequestNotFound => try w.writeAll("error: Pairing request not found (or no pending requests exist).\n  hint: Run 'zig_vcs server pairs' to inspect pending requests.\n"),
        error.AmbiguousPairRequest => try w.writeAll("error: Multiple pending pairing requests exist.\n  hint: Run 'zig_vcs server pairs' and pass the exact ID: 'zig_vcs server approve <id>'.\n"),
        error.NoPairedServer => try w.writeAll("error: No paired server profile found.\n  hint: Pair your workstation with 'zig_vcs server pair <zigvcs-server://...>'.\n"),
        error.AmbiguousPairedServer => try w.writeAll("error: Multiple paired servers exist and none is named 'default'.\n  hint: Pass '--server <alias>' (see 'zig_vcs server paired').\n"),
        error.AmbiguousServerKey => try w.writeAll("error: Multiple authorized server keys match that selector.\n  hint: Run 'zig_vcs server keys' and pass a longer key prefix or exact label.\n"),
        error.ServerKeyNotFound => try w.writeAll("error: Matching authorized server key was not found.\n  hint: Run 'zig_vcs server keys' to list authorized server keys.\n"),
        error.CannotRevokeLastServerKey => try w.writeAll("error: Cannot revoke the last remaining authorized owner key on the server.\n  hint: Add another key with 'zig_vcs server keys add <pubkey>' first.\n"),
        error.InvalidPublicKey => try w.writeAll("error: Invalid Ed25519 public key (expected 64-character lowercase hex).\n"),
        error.NewOwnerRevoked => try w.writeAll("error: Target user key has been revoked on a hosted repository and cannot be re-added.\n"),
        error.InvalidRole => try w.writeAll("error: Invalid collaborator role (expected 'reader', 'contributor', or 'maintainer').\n"),
        error.InvalidVisibility => try w.writeAll("error: Invalid repository visibility (expected 'public' or 'private').\n"),
        error.AccessEntryNotFound => try w.writeAll("error: Matching collaborator access entry was not found.\n  hint: Run 'zig_vcs server access' to list collaborator entries.\n"),
        error.AmbiguousAccessSelector => try w.writeAll("error: Multiple collaborator entries match that selector.\n  hint: Run 'zig_vcs server access' and pass a longer key prefix or exact label.\n"),
        error.CannotRevokeOwner => try w.writeAll("error: Cannot revoke a server or repository owner key via collaborator access.\n  hint: Use 'zig_vcs server keys revoke <sel>' to remove a co-owner key.\n"),
        error.MissingRemoteRepositoryName => try w.writeAll("error: Server link does not identify a specific repository to clone.\n  hint: Run 'zig_vcs server connect <link>' first, then 'zig_vcs clone <server>/<repo>'.\n"),
        error.InvalidMirrorUrl => try w.writeAll("error: Invalid mirror URL (expected a 'zigvcs://' link for the same project or paired '<server>[/<repo>]').\n"),
        error.InvalidMirrorWeight => try w.writeAll("error: Mirror weight must be an integer between 1 and 100.\n"),
        error.MirrorNotFound => try w.writeAll("error: Matching mirror URL or endpoint prefix was not found on this repository.\n  hint: Run 'zig_vcs server repo mirror list <repo>' to inspect configured mirrors.\n"),
        error.AmbiguousMirrorSelector => try w.writeAll("error: Multiple mirrors match that endpoint prefix.\n  hint: Pass the full mirror URL or a longer endpoint prefix.\n"),
        error.SelfMirrorUnsupported => try w.writeAll("error: A server cannot register itself as a mirror of its own repository.\n"),
        error.MirrorCapacityExceeded => try w.writeAll("error: Repository has reached the maximum of 32 configured mirrors.\n"),
        error.StaleMirror => try w.writeAll("error: Mirror is behind the required commit head and no fresher healthy endpoint succeeded.\n  hint: Sync mirrors via 'zig_vcs push --mirrors' or retry when the primary server is reachable.\n"),
        error.PermissionDenied => {
            if (std.mem.eql(u8, cmd, "push") or std.mem.eql(u8, cmd, "pr")) {
                try w.writeAll("error: Permission denied by repository/server access policy.\n  hint: Direct pushes require maintainer/owner access; authorized contributors can open a PR with 'zig_vcs pr create', or ask the server owner to run 'zig_vcs server access grant'.\n");
            } else {
                try w.writeAll("error: Permission denied.\n  hint: Check 'zig_vcs auth status' and your role on the target server or repository.\n");
            }
        },
        error.InvalidAuthToken => try w.writeAll("error: Invalid or malformed authentication bundle/certificate token.\n"),
        error.InvalidBundlePassphrase => try w.writeAll("error: Failed to decrypt identity bundle (incorrect passphrase or corrupted token).\n"),
        error.IdentityNotInitialized => try w.writeAll("error: No local user.key found to export.\n  hint: Run 'zig_vcs auth status' to check your identity mode.\n"),
        error.IdentityAlreadyExists => try w.writeAll("error: A different local user.key already exists on this machine.\n  hint: Pass '--force' to overwrite your existing local identity.\n"),
        error.DeviceAlreadyInitialized => try w.writeAll("error: A local device.key already exists on this machine.\n  hint: Pass '--force' to replace your existing device credential.\n"),
        error.NoPendingDeviceKey => try w.writeAll("error: No pending device key found.\n  hint: Run 'zig_vcs auth device-init' on this machine first.\n"),
        error.DeviceKeyMismatch => try w.writeAll("error: Certificate device public key does not match this machine's pending device key.\n"),
        error.InvalidUpgradeBinary => try w.writeAll("error: Target file is not a supported 64-bit zig_vcs executable (Mach-O, ELF, or PE).\n"),
        error.IncompatibleServerBinary => try w.writeAll("error: Binary OS/architecture does not match the remote server host.\n  hint: Cross-compile for the server's platform and pass its path: 'zig_vcs server upgrade <path>'.\n"),
        error.InvalidUpgradeOffset => try w.writeAll("error: Invalid or out-of-order server upgrade chunk offset.\n"),
        error.UpgradeHashMismatch => try w.writeAll("error: Staged server binary failed BLAKE3 integrity verification.\n"),
        error.MissingRuntimeLibrary => try w.writeAll("error: Remote server is missing libiroh_c_ffi next to the executable (retry with '--with-libs').\n"),
        error.UpgradeSmokeTestFailed => try w.writeAll("error: Staged binary failed 'zig_vcs version' pre-flight check on server; live binary left untouched.\n"),
        error.UnknownNamedPeer => try w.writeAll("error: Unknown named peer. Run 'peer list' or 'peer add <name> <link>'.\n"),
        error.PeerCredentialChanged => try w.writeAll("error: The saved peer's device identity changed. Review the connection before replacing it.\n"),
        error.PeerFetchRequired => try w.writeAll("error: Publication would replace unseen or divergent remote history. Fetch and reconcile before publishing.\n"),
        error.PendingPeerTransfer => try w.writeAll("error: This peer has an unfinished transfer. Resume it or cancel it with 'peer pending cancel' before removing the connection.\n"),
        error.IrohDisabled => try w.writeAll("error: This build does not include peer networking.\n  hint: Run 'sh tools/build-iroh.sh' once, then 'zig build'.\n"),
        error.RepositoryBusy => try w.writeAll("error: Repository is busy with another transaction. Retry; reuse the request ID if publishing.\n"),
        error.StaleRepository => try w.writeAll("error: Repository changed since it was loaded. Reload and retry.\n"),
        error.RepositoryIdentityMismatch => try w.writeAll("error: Refusing to overwrite a different repository database. Use a new destination for a clone or restore.\n"),
        error.InvalidRepositoryDatabase => try w.writeAll("error: Unsupported repository database. Restore a verified current-format backup into a new SQLite destination.\n"),
        error.SqliteConstraint => try w.writeAll("error: Database constraint failed. Check repository identities, names, and paths.\n"),
        error.InvalidServerDatabase => try w.writeAll("error: Not a current server registry. Select a state directory created by 'peer server init'.\n"),
        error.RepositoryBusyOrUnregistered => try w.writeAll("error: Repository has active requests or is not registered. Retry or inspect 'peer server repo list'.\n"),
        error.RepositoryMustBeDisabledAndIdle => try w.writeAll("error: Disable the repository and wait for active requests before unregistering it. Files will be retained.\n"),
        error.InvalidRepositoryLimit => try w.writeAll("error: The per-repository active request limit must be between 1 and 4.\n"),
        error.InvalidPeerArguments, error.UnknownPeerCommand => try peer_cli.help.errorHint(w, if (args.len > 0) args[1..] else &.{}),
        error.StaleHead => try w.writeAll("error: Remote branch changed. Fetch and reconcile before publishing with a new request ID.\n"),
        error.RequestIdCollision => try w.writeAll("error: Request ID already belongs to a different publication. Use a new request ID.\n"),
        error.HomeDirectoryNotFound, error.InvalidPeerHome => try w.writeAll("error: Cannot locate a user settings directory. Set ZIG_VCS_HOME to an absolute directory outside repository checkouts.\n"),
        error.InsecureKeyPermissions => try w.writeAll("error: Private key file must only be accessible to its owner (mode 0600).\n"),
        error.KeyInsideRepository => try w.writeAll("error: Store private keys outside repository checkouts so they cannot be committed or shared.\n"),
        error.FileNotFound => {
            try w.print(
                "error: Not inside an initialized zig_vcs repository (or target file was not found).\n" ++
                    "  hint: Run 'zig_vcs init' to initialize a repository here, or 'zig_vcs clone <src> <dst>'.\n",
                .{},
            );
        },
        error.MissingBranchName => {
            try w.print(
                "error: Missing required <branch> name for 'zig_vcs {s}'.\n" ++
                    "  hint: Run 'zig_vcs branch' to list existing branches or see 'zig_vcs help {s}'.\n",
                .{ cmd, cmd },
            );
        },
        error.MissingOntoBranch => {
            try w.print(
                "error: Missing <onto_branch> target for 'zig_vcs rebase'.\n" ++
                    "  hint: Usage: zig_vcs rebase <branch> <onto_branch>\n",
                .{},
            );
        },
        error.MissingSourceBranch => {
            try w.print(
                "error: Missing source branch name(s) for 'zig_vcs merge'.\n" ++
                    "  hint: Usage: zig_vcs merge <branch1> [branch2 ...]\n",
                .{},
            );
        },
        error.MissingCommitMessage => {
            try w.print(
                "error: Flag '-m' / '--message' requires a commit message argument.\n" ++
                    "  hint: Usage: zig_vcs {s} -m \"<message>\"\n",
                .{cmd},
            );
        },
        error.MissingAuthor => {
            try w.print(
                "error: Flag '--author' requires an author argument.\n" ++
                    "  hint: Usage: zig_vcs {s} --author \"Name <email>\" -m \"<message>\"\n",
                .{cmd},
            );
        },
        error.MissingCommitId => {
            try w.print(
                "error: Missing revision or commit range for 'zig_vcs {s}'.\n" ++
                    "  hint: Usage: zig_vcs {s} <rev|A..B> [-m \"<message>\"]\n",
                .{ cmd, cmd },
            );
        },
        error.MissingFilePath => {
            try w.print(
                "error: Missing required <path> argument for 'zig_vcs {s}'.\n" ++
                    "  hint: See 'zig_vcs help {s}' for usage examples.\n",
                .{ cmd, cmd },
            );
        },
        error.MissingContent => {
            try w.print(
                "error: Missing resolution strategy or replacement content for 'zig_vcs resolve'.\n" ++
                    "  hint: Usage: zig_vcs resolve <path> <--ours | --theirs | --base | \"<content>\">\n",
                .{},
            );
        },
        error.MissingSearchNeedle => {
            try w.print(
                "error: Missing search string <needle> for 'zig_vcs {s}'.\n" ++
                    "  hint: Usage: zig_vcs {s} \"<needle>\"\n",
                .{ cmd, cmd },
            );
        },
        error.MissingConfigKey => {
            try w.print(
                "error: Missing configuration key for 'zig_vcs config'.\n" ++
                    "  hint: Usage: zig_vcs config [list | get <key> | set <key> <value> | --unset <key>]\n",
                .{},
            );
        },
        error.MissingConfigValue => {
            try w.print(
                "error: Missing configuration value for 'zig_vcs config set'.\n" ++
                    "  hint: Usage: zig_vcs config set <key> <value>\n",
                .{},
            );
        },
        error.ConfigKeyNotFound => {
            try w.print(
                "error: Configuration key not found in repository.\n" ++
                    "  hint: Run 'zig_vcs config list' to inspect configured keys.\n",
                .{},
            );
        },
        error.UnresolvedConflictsInTree => {
            try w.print(
                "error: Cannot commit while algebraic conflicts (B + C - A) remain unresolved in the working tree.\n" ++
                    "  hint: Run 'zig_vcs status' to view conflicted files, then resolve via:\n" ++
                    "        zig_vcs resolve <path> <--ours|--theirs|--base> (or edit conflict markers on disk).\n",
                .{},
            );
        },
        error.RevisionNotFound, error.InvalidCommitId => {
            try w.print(
                "error: Revision or commit specifier was not found in the repository.\n" ++
                    "  hint: Use 'zig_vcs log --oneline', 'zig_vcs branch', or 'zig_vcs tag' (or '@', '@-', 'HEAD~1', 'c<N>').\n",
                .{},
            );
        },
        error.BranchNotFound, error.SourceBranchNotFound, error.OntoBranchNotFound => {
            try w.print(
                "error: Specified branch does not exist in the repository.\n" ++
                    "  hint: Run 'zig_vcs branch' to list available branches.\n",
                .{},
            );
        },
        error.BranchAlreadyExists => {
            try w.print(
                "error: Target branch name already exists.\n" ++
                    "  hint: Choose a distinct branch name or switch to it with 'zig_vcs switch <branch>'.\n",
                .{},
            );
        },
        error.CannotDeleteCheckedOutBranch => {
            try w.print(
                "error: Cannot delete a branch that is currently checked out in an open worktree.\n" ++
                    "  hint: Switch to another branch first ('zig_vcs switch main') before deleting.\n",
                .{},
            );
        },
        error.RemoteNotFound => {
            try w.print(
                "error: Remote repository was not found.\n" ++
                    "  hint: Push directly to a paired server via 'zig_vcs push <server>' (see 'zig_vcs server paired'),\n" ++
                    "        or inspect configured remotes/peers via 'zig_vcs peer list' and 'zig_vcs remote -v'.\n",
                .{},
            );
        },
        error.TransportFailure, error.TransportTimeout, error.TransportReadFailure => {
            if (@import("builtin").os.tag == .macos) {
                try w.print(
                    "error: Network connection to peer or server failed ({s}).\n" ++
                        "  hint: Check 'zig_vcs server status', and if macOS prompted for Local Network access,\n" ++
                        "        ensure your terminal is enabled in System Settings > Privacy & Security > Local Network.\n",
                    .{@errorName(err)},
                );
            } else {
                try w.print(
                    "error: Network connection to peer or server failed ({s}).\n" ++
                        "  hint: Check that the remote host is online via 'zig_vcs server status'.\n",
                    .{@errorName(err)},
                );
            }
        },
        error.UnknownCommand => {
            if (args.len > 0) {
                if (suggestClosestCommand(args[0])) |suggestion| {
                    try w.print("error: Unknown command '{s}'. Did you mean '{s}'?\n  hint: Run 'zig_vcs help' to see available commands.\n", .{ args[0], suggestion });
                    return aw.toOwnedSlice();
                }
                try w.print("error: Unknown command '{s}'.\n  hint: Run 'zig_vcs help' to see available commands.\n", .{args[0]});
            } else {
                try w.writeAll("error: Unknown command.\n  hint: Run 'zig_vcs help' to see available commands.\n");
            }
        },
        error.UnknownFlag => {
            try w.print("error: Unrecognized flag passed to 'zig_vcs {s}'.\n  hint: Run 'zig_vcs help {s}' to inspect valid flags (or use '--' before positional arguments).\n", .{ cmd, cmd });
        },
        error.EmptyCommitMessage => {
            try w.writeAll("error: Aborting commit due to empty commit message.\n  hint: Pass -m \"<message>\" or enter a non-empty message.\n");
        },
        error.PeerForcePushUnsupported => {
            try w.writeAll("error: Force-push ('--force') is not supported on P2P/zigvcs:// peers; integrate remote changes or open a proposal instead.\n");
        },
        error.ApprovalsRequired => {
            try w.writeAll("error: Merge blocked: required reviewer approval(s) have not been recorded on the current proposal revision.\n  hint: Run 'zig_vcs pr approve <id>' as an eligible reviewer.\n");
        },
        error.VerificationRequired => {
            try w.writeAll("error: Merge blocked: one or more required CI checks are missing, failed, or expired for the prepared candidate.\n  hint: Run 'zig_vcs pr check <id> <check-name> --pass' from a trusted verifier.\n");
        },
        error.ChangesRequested => {
            try w.writeAll("error: Merge blocked: a reviewer requested changes on this proposal.\n");
        },
        error.ProposalNotPrepared => {
            try w.writeAll("error: Proposal has no clean prepared merge candidate yet.\n  hint: Run 'zig_vcs pr prepare <id>' first.\n");
        },
        error.AuthorCannotApprove => {
            try w.writeAll("error: Project policy disallows self-approval by the proposal author.\n");
        },
        error.UntrustedVerifier, error.UntrustedReviewer => {
            try w.writeAll("error: Current identity is not listed in project trusted verifiers/reviewers.\n");
        },
        error.AuthorityFenced => {
            try w.writeAll("error: Repository primary authority is fenced for handover; write operations are frozen.\n");
        },
        error.ReadOnlyReplica => {
            try w.writeAll("error: Repository is a read-only replica.\n");
        },
        error.ProtectedBranch => {
            try w.writeAll("error: Direct writes to this protected branch are disabled by policy; open a proposal with 'zig_vcs pr create'.\n");
        },
        error.NonFastForwardPush, error.NonFastForwardPushRejected => {
            try w.print(
                "error: Push rejected because remote branch is not a fast-forward ancestor of local branch.\n" ++
                    "  hint: Run 'zig_vcs pull' to algebraically merge remote changes first, or pass '--force'.\n",
                .{},
            );
        },
        else => {
            try w.print(
                "error: Command 'zig_vcs {s}' failed with '{s}'.\n" ++
                    "  hint: Run 'zig_vcs help {s}' for usage details.\n",
                .{ cmd, @errorName(err), cmd },
            );
        },
    }
    return aw.toOwnedSlice();
}

pub fn writeColorizedCliError(msg: []const u8, writer: *Io.Writer) !void {
    if (msg.len > 0 and msg[0] == '{') {
        try writer.writeAll(msg);
        return;
    }
    var line_iter = std.mem.splitScalar(u8, msg, '\n');
    var first = true;
    while (line_iter.next()) |line| {
        if (!first) try writer.writeByte('\n');
        first = false;
        if (std.mem.startsWith(u8, line, "error:")) {
            try writer.print("\x1b[1;31merror:\x1b[0m{s}", .{line["error:".len..]});
        } else if (std.mem.startsWith(u8, line, "  hint:")) {
            try writer.print("  \x1b[1;36mhint:\x1b[0m{s}", .{line["  hint:".len..]});
        } else {
            try writer.writeAll(line);
        }
    }
}

pub fn printCliErrorWithTty(gpa: Allocator, err: anyerror, args: []const []const u8, stderr: *Io.Writer, is_tty: bool) void {
    var cli_color: ?bool = null;
    for (args) |arg| {
        if (parseColorChoice(arg)) |choice| {
            cli_color = switch (choice) {
                .always => true,
                .never => false,
                .auto => null,
            };
        }
    }
    const use_color = resolveUseColorRaw(cli_color, null, is_tty);
    if (formatCliErrorAlloc(gpa, err, args)) |msg| {
        defer gpa.free(msg);
        if (use_color) {
            writeColorizedCliError(msg, stderr) catch {
                stderr.writeAll(msg) catch {};
            };
        } else {
            stderr.writeAll(msg) catch {};
        }
        stderr.flush() catch {};
    } else |_| {
        if (use_color) {
            stderr.print("\x1b[1;31merror:\x1b[0m {s}\n", .{@errorName(err)}) catch {};
        } else {
            stderr.print("error: {s}\n", .{@errorName(err)}) catch {};
        }
        stderr.flush() catch {};
    }
}

pub fn printCliError(gpa: Allocator, err: anyerror, args: []const []const u8, stderr: *Io.Writer) void {
    printCliErrorWithTty(gpa, err, args, stderr, false);
}
