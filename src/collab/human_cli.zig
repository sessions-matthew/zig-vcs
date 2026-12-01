//! Human-friendly CLI subcommands for collaboration: `pr` (`proposal`), `task`, `join`, and `invite`.
//! Resolves default peer connections, device credentials, version numbers, and commit hashes automatically,
//! while keeping `peer call '<JSON>'` untouched for low-level automation.
const std = @import("std");
const builtin = @import("builtin");
const A = std.mem.Allocator;

const p = @import("../p2p/protocol.zig");
const identity = @import("../p2p/identity.zig");
const policy = @import("../p2p/policy.zig");
const keys = @import("../p2p/cli.zig");
const local = @import("../p2p/local.zig");
const defaults_mod = @import("../p2p/defaults.zig");
const adapter = @import("../p2p/repo_adapter.zig");
const db_mod = @import("../storage/repo_db.zig");
const materializer = @import("../worktree/materializer.zig");
const cli = @import("cli.zig");
const t = @import("types.zig");
const Link = @import("link.zig").Link;

pub fn handlesCommand(cmd: []const u8) bool {
    return std.mem.eql(u8, cmd, "pr") or
        std.mem.eql(u8, cmd, "proposal") or
        std.mem.eql(u8, cmd, "task") or
        std.mem.eql(u8, cmd, "join") or
        std.mem.eql(u8, cmd, "invite");
}

const CommonOpts = struct {
    peer: ?[]const u8 = null,
    device: ?[]const u8 = null,
    owner_key: ?[]const u8 = null,
    local_network: bool = false,
    json: bool = false,
    request_id: ?[16]u8 = null,
    help: bool = false,
    color: bool = false,
};

const ResolvedEndpoint = struct {
    db_path: []const u8,
    worktree_id: u32,
    current_branch: []const u8,
    head_message: []const u8,
    project_hex: []const u8,
    address: []const u8,
    creds: identity.Credentials,
    home: []const u8,

    fn caller(self: ResolvedEndpoint, a: A, io: std.Io, opts: CommonOpts) cli.Caller {
        return .{
            .a = a,
            .io = io,
            .path = self.db_path,
            .address = self.address,
            .credentials = self.creds,
            .local_network = opts.local_network,
            .json = opts.json,
        };
    }

    fn ownerKey(self: ResolvedEndpoint, a: A, io: std.Io, opts: CommonOpts) !identity.KeyPair {
        if (opts.owner_key) |path| return keys.readKey(a, io, path);
        return (defaults_mod.Defaults{ .root = self.home }).user(a, io);
    }
};

fn parseCommonAndRest(a: A, raw_args: []const []const u8) !struct { opts: CommonOpts, rest: []const []const u8 } {
    var opts: CommonOpts = .{};
    var rest: std.ArrayList([]const u8) = .empty;
    var i: usize = 0;
    while (i < raw_args.len) : (i += 1) {
        const arg = raw_args[i];
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            opts.help = true;
        } else if (std.mem.eql(u8, arg, "--local")) {
            opts.local_network = true;
        } else if (std.mem.eql(u8, arg, "--json")) {
            opts.json = true;
        } else if (std.mem.eql(u8, arg, "--peer") and i + 1 < raw_args.len) {
            i += 1;
            opts.peer = raw_args[i];
        } else if (std.mem.startsWith(u8, arg, "--peer=")) {
            opts.peer = arg["--peer=".len..];
        } else if (std.mem.eql(u8, arg, "--device") and i + 1 < raw_args.len) {
            i += 1;
            opts.device = raw_args[i];
        } else if (std.mem.startsWith(u8, arg, "--device=")) {
            opts.device = arg["--device=".len..];
        } else if (std.mem.eql(u8, arg, "--owner-key") and i + 1 < raw_args.len) {
            i += 1;
            opts.owner_key = raw_args[i];
        } else if (std.mem.startsWith(u8, arg, "--owner-key=")) {
            opts.owner_key = arg["--owner-key=".len..];
        } else if (std.mem.eql(u8, arg, "--request-id") and i + 1 < raw_args.len) {
            i += 1;
            opts.request_id = try cli.requestId(raw_args[i]);
        } else {
            try rest.append(a, arg);
        }
    }
    return .{ .opts = opts, .rest = try rest.toOwnedSlice(a) };
}

fn resolveEndpoint(a: A, io: std.Io, workspace: []const u8, opts: CommonOpts, home: []const u8) !ResolvedEndpoint {
    const ctx = try materializer.resolveWorkspaceContext(a, io, workspace);
    var db = try db_mod.RepoDb.loadFromFileLazy(a, io, ctx.db_path);
    defer db.deinit();

    const wt = db.worktrees.items[ctx.wt_id];
    const br = db.branches.items[wt.branch_id];
    const head_c = db.commits.items[br.head_commit];

    var address: []const u8 = "local";
    var pinned_dev: ?[]const u8 = null;
    var project_hex: []const u8 = try a.dupe(u8, db.getConfig("p2p.project") orelse "");

    if (opts.peer) |peer_arg| {
        if (std.mem.eql(u8, peer_arg, "local")) {
            address = "local";
        } else if (std.mem.startsWith(u8, peer_arg, "zigvcs://")) {
            address = try a.dupe(u8, peer_arg);
            const parsed = try Link.parse(peer_arg);
            project_hex = try p.hex(a, &parsed.project);
        } else {
            const peer = try local.resolve(a, &db, peer_arg);
            address = try a.dupe(u8, peer.link);
            pinned_dev = try a.dupe(u8, peer.device_file);
            const parsed = try Link.parse(peer.link);
            project_hex = try p.hex(a, &parsed.project);
        }
    } else if (local.defaultPeerName(&db)) |def_name| {
        const peer = try local.resolve(a, &db, def_name);
        address = try a.dupe(u8, peer.link);
        pinned_dev = try a.dupe(u8, peer.device_file);
        const parsed = try Link.parse(peer.link);
        project_hex = try p.hex(a, &parsed.project);
    } else if (db.getConfig("p2p.project") == null) {
        return error.UnknownNamedPeer;
    }

    const creds = if (opts.device) |df|
        try keys.readDevice(a, io, df)
    else if (pinned_dev) |pf|
        try keys.readDevice(a, io, pf)
    else blk_dev: {
        const df = try (defaults_mod.Defaults{ .root = home }).deviceFile(a, io);
        break :blk_dev try keys.readDevice(a, io, df);
    };

    return .{
        .db_path = ctx.db_path,
        .worktree_id = ctx.wt_id,
        .current_branch = try a.dupe(u8, br.name),
        .head_message = try a.dupe(u8, head_c.message),
        .project_hex = project_hex,
        .address = address,
        .creds = creds,
        .home = home,
    };
}

fn reqId(io: std.Io, opts: CommonOpts) ![16]u8 {
    if (opts.request_id) |rid| return rid;
    var id: [16]u8 = undefined;
    try io.randomSecure(&id);
    return id;
}

fn sanitizeSlug(a: A, source_branch: []const u8) ![]const u8 {
    const tail = if (std.mem.lastIndexOfScalar(u8, source_branch, '/')) |idx|
        source_branch[idx + 1 ..]
    else
        source_branch;
    var out: std.ArrayList(u8) = .empty;
    for (tail) |ch| {
        if (std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_') {
            try out.append(a, ch);
        } else if (out.items.len > 0 and out.items[out.items.len - 1] != '-') {
            try out.append(a, '-');
        }
        if (out.items.len >= 48) break;
    }
    if (out.items.len == 0) try out.appendSlice(a, "pr-1");
    return out.toOwnedSlice(a);
}

fn requireId(arg: ?[]const u8) ![]const u8 {
    const id = arg orelse return error.InvalidPeerArguments;
    if (!t.validId(id)) return error.InvalidCollaborationId;
    return id;
}

const Ack = struct { ok: bool = true, cursor: u64 = 0 };

fn printJson(a: A, out: *std.Io.Writer, val: anytype) !void {
    try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, val, .{})});
}

pub fn printHelp(out: *std.Io.Writer, topic: []const u8) !void {
    return printHelpWithColor(out, topic, false);
}

pub fn printHelpWithColor(out: *std.Io.Writer, topic: []const u8, use_color: bool) !void {
    const c_bold = if (use_color) "\x1b[1m" else "";
    const c_cyan = if (use_color) "\x1b[1;36m" else "";
    const c_dim = if (use_color) "\x1b[2m" else "";
    const c_rst = if (use_color) "\x1b[0m" else "";
    if (std.mem.eql(u8, topic, "pr") or std.mem.eql(u8, topic, "proposal")) {
        try out.print(
            \\{s}Usage:{s} zig_vcs {s}pr{s} <subcommand> [args...] [--peer <name>] [--local] [--json]
            \\  {s}(alias: proposal){s}
            \\
            \\{s}Subcommands:{s}
            \\  {s}list{s}                                   List proposals visible to your identity
            \\  {s}show{s} <id>                              Inspect proposal status, branches & candidate
            \\  {s}create{s} [id] [-t "<title>"] [-d "<text>"] [--source <br>] [--target <br>] [--no-push]
            \\                                         Push current branch (unless --no-push) & open proposal
            \\  {s}prepare{s} <id> [--version N]             Build algebraic merge candidate on server
            \\  {s}approve{s} <id> [--version N]             Approve current proposal revision
            \\  {s}request-changes{s} <id> [--version N]     Request changes on current revision
            \\  {s}comment{s} <id> "<text>"                  Post review comment
            \\  {s}check{s} <id> <name> [--pass|--fail] [--cmd "<c>"] [--env "<e>"] [--text "<t>"]
            \\                                         Record CI / verification result (auto-prepares candidate)
            \\  {s}merge{s} <id> [--version N]               Verify approvals/checks & merge to target branch
            \\  {s}review{s} <id> <new-directory>            Materialize isolated review worktree
            \\  {s}close{s} <id> [--version N]               Close an open proposal without merging
            \\
        , .{
            c_bold, c_rst, c_cyan, c_rst,
            c_dim,  c_rst,
            c_bold, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
        });
    } else if (std.mem.eql(u8, topic, "task")) {
        try out.print(
            \\{s}Usage:{s} zig_vcs {s}task{s} <subcommand> [args...] [--peer <name>] [--local] [--json]
            \\
            \\{s}Subcommands:{s}
            \\  {s}list{s}                                   List project tasks
            \\  {s}show{s} <id>                              Show task details
            \\  {s}create{s} <id> "<title>" [-d "<text>"] [--branch <br>]
            \\                                         Create a new collaboration task
            \\  {s}comment{s} <id> "<text>"                  Append a comment to a task
            \\  {s}handoff{s} <id> <assignee-pub-hex> [--version N]
            \\                                         Reassign task to another collaborator
            \\  {s}close{s} <id> [--version N]               Mark task closed
            \\
        , .{
            c_bold, c_rst, c_cyan, c_rst,
            c_bold, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
        });
    } else if (std.mem.eql(u8, topic, "join")) {
        try out.print(
            \\{s}Usage:{s} zig_vcs {s}join{s} <subcommand> [args...] [--peer <name>] [--local] [--json]
            \\
            \\{s}Subcommands:{s}
            \\  {s}list{s}                                   List pending join requests (owner/admin)
            \\  {s}request{s} <branch> ["<text>"] [--id ID]  Request access to collaborate on <branch>
            \\  {s}approve{s} <id> [--role R] [--expires 90d] [--owner-key <path>]
            \\                                         Approve join request and mint signed grant
            \\  {s}reject{s} <id>                            Reject a pending join request
            \\
        , .{
            c_bold, c_rst, c_cyan, c_rst,
            c_bold, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
        });
    } else if (std.mem.eql(u8, topic, "invite")) {
        try out.print(
            \\{s}Usage:{s} zig_vcs {s}invite{s} <subcommand> [args...] [--peer <name>] [--local] [--json]
            \\
            \\{s}Subcommands:{s}
            \\  {s}create{s} <user-pub-hex> <role> <branch> [--expires 90d] [--id ID] [--owner-key <path>]
            \\                                         Create signed invite for a collaborator
            \\  {s}redeem{s} <id>                            Redeem an invite targeted to your user key
            \\
        , .{
            c_bold, c_rst, c_cyan, c_rst,
            c_bold, c_rst,
            c_cyan, c_rst,
            c_cyan, c_rst,
        });
    }
}

pub fn execute(backing: A, io: std.Io, workspace: []const u8, args: []const []const u8, out: *std.Io.Writer) !void {
    const home = try defaults_mod.rootPath(backing);
    defer backing.free(home);
    return executeWithHome(backing, io, workspace, args, out, home);
}

pub fn executeWithHome(backing: A, io: std.Io, workspace: []const u8, args: []const []const u8, out: *std.Io.Writer, home: []const u8) !void {
    return executeWithHomeAndColor(backing, io, workspace, args, out, home, false);
}

pub fn executeWithHomeAndColor(backing: A, io: std.Io, workspace: []const u8, args: []const []const u8, out: *std.Io.Writer, home: []const u8, use_color: bool) !void {
    if (args.len == 0 or !handlesCommand(args[0])) return error.UnknownCommand;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();

    const parsed = try parseCommonAndRest(a, args[1..]);
    var opts = parsed.opts;
    opts.color = use_color;
    const rest = parsed.rest;

    if (opts.help) {
        try printHelpWithColor(out, args[0], opts.color);
        try out.flush();
        return;
    }

    const ep = try resolveEndpoint(a, io, workspace, opts, home);
    const caller = ep.caller(a, io, opts);

    if (std.mem.eql(u8, args[0], "pr") or std.mem.eql(u8, args[0], "proposal")) {
        try handleProposal(a, io, workspace, ep, caller, opts, rest, out);
    } else if (std.mem.eql(u8, args[0], "task")) {
        try handleTask(a, io, caller, opts, rest, out);
    } else if (std.mem.eql(u8, args[0], "join")) {
        try handleJoin(a, io, ep, caller, opts, rest, out);
    } else if (std.mem.eql(u8, args[0], "invite")) {
        try handleInvite(a, io, ep, caller, opts, rest, out);
    }
    try out.flush();
}

fn handleProposal(
    a: A,
    io: std.Io,
    workspace: []const u8,
    ep: ResolvedEndpoint,
    caller: cli.Caller,
    opts: CommonOpts,
    rest: []const []const u8,
    out: *std.Io.Writer,
) !void {
    const sub = if (rest.len == 0) "list" else rest[0];
    const tail = if (rest.len > 1) rest[1..] else &.{};

    if (std.mem.eql(u8, sub, "list")) {
        const Page = struct { items: []t.Proposal, cursor: u64 = 0, latest: u64 = 0 };
        const page = try caller.result(.{ .action = .proposal_list, .limit = 50 }, null, Page);
        if (opts.json) return printJson(a, out, page);
        if (page.items.len == 0) {
            try out.writeAll("No proposals found.\n");
            return;
        }
        if (opts.color) {
            try out.writeAll("\x1b[1mID                STATE    BRANCHES                  VER  CANDIDATE   TITLE\x1b[0m\n");
        } else {
            try out.writeAll("ID                STATE    BRANCHES                  VER  CANDIDATE   TITLE\n");
        }
        for (page.items) |pr| {
            const state_str = @tagName(pr.state);
            const state_color = if (!opts.color) "" else switch (pr.state) {
                .open => "\x1b[32m",
                .merged => "\x1b[35m",
                .closed => "\x1b[31m",
            };
            const c_rst = if (opts.color) "\x1b[0m" else "";
            const cand_str: []const u8 = if (pr.conflicted)
                "conflicted"
            else if (pr.candidate.len >= 8)
                pr.candidate[0..8]
            else
                "-";
            const cand_color = if (opts.color and pr.conflicted) "\x1b[1;31m" else if (opts.color and pr.candidate.len >= 8) "\x1b[36m" else "";
            const branches = try std.fmt.allocPrint(a, "{s}->{s}", .{ pr.source, pr.target });
            try out.print("{s: <16}  {s}{s}{s}", .{ pr.id, state_color, state_str, if (state_color.len != 0) c_rst else "" });
            try out.splatByteAll(' ', 7 - @min(7, state_str.len));
            try out.print("  {s: <24}  v{d: <2}  {s}{s}{s}", .{ branches, pr.version, cand_color, cand_str, if (cand_color.len != 0) c_rst else "" });
            try out.splatByteAll(' ', 10 - @min(10, cand_str.len));
            try out.print("  {s}\n", .{pr.title});
        }
    } else if (std.mem.eql(u8, sub, "show")) {
        const id = try requireId(if (tail.len > 0) tail[0] else null);
        const pr = try caller.result(.{ .action = .proposal_show, .id = id }, null, t.Proposal);
        if (opts.json) return printJson(a, out, pr);
        const state_str = @tagName(pr.state);
        const state_color = if (!opts.color) "" else switch (pr.state) {
            .open => "\x1b[32m",
            .merged => "\x1b[35m",
            .closed => "\x1b[31m",
        };
        const c_rst = if (opts.color) "\x1b[0m" else "";
        const c_bold = if (opts.color) "\x1b[1m" else "";
        const c_dim = if (opts.color) "\x1b[2m" else "";
        const c_cyan = if (opts.color) "\x1b[36m" else "";
        const c_conf = if (!opts.color) "" else if (pr.conflicted) "\x1b[1;31m" else "\x1b[32m";
        const head_short = if (pr.head.len > 12) pr.head[0..12] else if (pr.head.len != 0) pr.head else "(none)";
        const cand_short = if (pr.candidate.len > 12) pr.candidate[0..12] else if (pr.candidate.len != 0) pr.candidate else "(not prepared)";
        const cand_state = if (pr.candidate.len == 0) "" else if (pr.conflicted) " (conflicted)" else " (clean)";
        try out.print(
            "{s}Proposal {s}{s} ({s}{s}{s}, v{d}, rev {d})\n  {s}Title     :{s} {s}\n  {s}Branches  :{s} {s}{s}{s} -> {s}{s}{s}\n  {s}Head      :{s} {s}{s}{s}\n  {s}Candidate :{s} {s}{s}{s}{s}\n",
            .{
                c_bold, pr.id, c_rst, state_color, state_str, if (state_color.len != 0) c_rst else "", pr.version, pr.revision,
                c_dim,  c_rst, pr.title,
                c_dim,  c_rst, c_cyan, pr.source, c_rst, c_cyan, pr.target, c_rst,
                c_dim,  c_rst, c_dim, head_short, c_rst,
                c_dim,  c_rst, cand_short, c_conf, cand_state, c_rst,
            },
        );
    } else if (std.mem.eql(u8, sub, "create")) {
        var id_opt: ?[]const u8 = null;
        var title_opt: ?[]const u8 = null;
        var body: []const u8 = "";
        var source: []const u8 = ep.current_branch;
        var target: []const u8 = "main";
        var no_push = false;
        var i: usize = 0;
        while (i < tail.len) : (i += 1) {
            const arg = tail[i];
            if ((std.mem.eql(u8, arg, "-t") or std.mem.eql(u8, arg, "--title")) and i + 1 < tail.len) {
                i += 1;
                title_opt = tail[i];
            } else if ((std.mem.eql(u8, arg, "-d") or std.mem.eql(u8, arg, "--body")) and i + 1 < tail.len) {
                i += 1;
                body = tail[i];
            } else if ((std.mem.eql(u8, arg, "--source") or std.mem.eql(u8, arg, "-s")) and i + 1 < tail.len) {
                i += 1;
                source = tail[i];
            } else if ((std.mem.eql(u8, arg, "--target") or std.mem.eql(u8, arg, "--base")) and i + 1 < tail.len) {
                i += 1;
                target = tail[i];
            } else if (std.mem.eql(u8, arg, "--no-push")) {
                no_push = true;
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (id_opt == null) {
                id_opt = arg;
            } else return error.InvalidPeerArguments;
        }
        const id = id_opt orelse try sanitizeSlug(a, source);
        if (!t.validId(id)) return error.InvalidCollaborationId;
        const title = title_opt orelse ep.head_message;

        if (!no_push and !std.mem.eql(u8, ep.address, "local")) {
            var db_r = try db_mod.RepoDb.loadFromFileLazy(a, io, ep.db_path);
            const peer_name = opts.peer orelse local.defaultPeerName(&db_r);
            db_r.deinit();
            if (peer_name) |pn| {
                const local_src = source;
                if (std.mem.eql(u8, source, target)) {
                    source = try std.fmt.allocPrint(a, "proposals/{s}", .{id});
                }
                var push_args: std.ArrayList([]const u8) = .empty;
                try push_args.appendSlice(a, &.{ "publish", pn, source });
                if (!std.mem.eql(u8, source, local_src)) {
                    try push_args.appendSlice(a, &.{ "--from-branch", local_src });
                }
                if (opts.local_network) try push_args.append(a, "--local");
                var sink = std.Io.Writer.Allocating.init(a);
                _ = local.syncNamed(a, io, workspace, push_args.items, &sink.writer) catch |push_err| blk_retry: {
                    if ((push_err == error.PermissionDenied or push_err == error.ProtectedBranch) and
                        std.mem.eql(u8, source, local_src) and
                        !std.mem.startsWith(u8, source, "proposals/"))
                    {
                        source = try std.fmt.allocPrint(a, "proposals/{s}", .{id});
                        var retry_args: std.ArrayList([]const u8) = .empty;
                        try retry_args.appendSlice(a, &.{ "publish", pn, source, "--from-branch", local_src });
                        if (opts.local_network) try retry_args.append(a, "--local");
                        break :blk_retry try local.syncNamed(a, io, workspace, retry_args.items, &sink.writer);
                    }
                    return push_err;
                };
            }
        }

        var pr = try caller.result(.{
            .action = .proposal_create,
            .id = id,
            .source = source,
            .target = target,
            .title = title,
            .text = body,
        }, try reqId(io, opts), t.Proposal);

        // Opportunistically prepare merge candidate if caller has write permission on target;
        // contributors without target write access still get their open proposal cleanly!
        var prep_id: [16]u8 = undefined;
        try io.randomSecure(&prep_id);
        if (caller.result(.{ .action = .proposal_prepare, .id = id, .expected_version = pr.version }, prep_id, t.Proposal)) |prepared| {
            pr = prepared;
        } else |_| {}

        if (opts.json) return printJson(a, out, pr);
        try out.print("Opened proposal '{s}' ({s} -> {s}, v{d}, head={s})\n", .{ pr.id, pr.source, pr.target, pr.version, pr.head[0..@min(12, pr.head.len)] });
    } else if (std.mem.eql(u8, sub, "prepare") or std.mem.eql(u8, sub, "merge") or std.mem.eql(u8, sub, "close")) {
        const id = try requireId(if (tail.len > 0) tail[0] else null);
        var ver_opt: ?u64 = null;
        var i: usize = 1;
        while (i < tail.len) : (i += 1) {
            if (std.mem.eql(u8, tail[i], "--version") and i + 1 < tail.len) {
                i += 1;
                ver_opt = try std.fmt.parseInt(u64, tail[i], 10);
            } else if (std.mem.startsWith(u8, tail[i], "-")) return error.UnknownFlag;
        }
        var pr = try caller.result(.{ .action = .proposal_show, .id = id }, null, t.Proposal);
        var version = ver_opt orelse pr.version;

        if (std.mem.eql(u8, sub, "merge") and pr.candidate.len == 0) {
            var pid: [16]u8 = undefined;
            try io.randomSecure(&pid);
            pr = try caller.result(.{ .action = .proposal_prepare, .id = id, .expected_version = version }, pid, t.Proposal);
            version = pr.version;
        }
        if (std.mem.eql(u8, sub, "close")) {
            const ack = try caller.result(.{ .action = .proposal_close, .id = id, .expected_version = version }, try reqId(io, opts), Ack);
            if (opts.json) return printJson(a, out, ack);
            try out.print("Proposal '{s}' -> closed (v{d})\n", .{ id, version + 1 });
        } else {
            const action: t.Action = if (std.mem.eql(u8, sub, "prepare")) .proposal_prepare else .proposal_merge;
            const res = try caller.result(.{ .action = action, .id = id, .expected_version = version }, try reqId(io, opts), t.Proposal);
            if (opts.json) return printJson(a, out, res);
            try out.print("Proposal '{s}' -> {s} (v{d})\n", .{ res.id, @tagName(res.state), res.version });
        }
    } else if (std.mem.eql(u8, sub, "approve") or std.mem.eql(u8, sub, "request-changes")) {
        const id = try requireId(if (tail.len > 0) tail[0] else null);
        var ver_opt: ?u64 = null;
        var head_opt: ?[]const u8 = null;
        var i: usize = 1;
        while (i < tail.len) : (i += 1) {
            if (std.mem.eql(u8, tail[i], "--version") and i + 1 < tail.len) {
                i += 1;
                ver_opt = try std.fmt.parseInt(u64, tail[i], 10);
            } else if (std.mem.eql(u8, tail[i], "--head") and i + 1 < tail.len) {
                i += 1;
                head_opt = tail[i];
            } else if (std.mem.startsWith(u8, tail[i], "-")) return error.UnknownFlag;
        }
        const pr = if (ver_opt == null or head_opt == null)
            try caller.result(.{ .action = .proposal_show, .id = id }, null, t.Proposal)
        else
            null;
        const version = ver_opt orelse pr.?.version;
        const head = head_opt orelse pr.?.head;
        const approve = std.mem.eql(u8, sub, "approve");
        const ack = try caller.result(.{
            .action = if (approve) .proposal_approve else .proposal_request_changes,
            .id = id,
            .head = head,
            .expected_version = version,
        }, try reqId(io, opts), Ack);
        if (opts.json) return printJson(a, out, ack);
        try out.print("{s} proposal '{s}' ({s})\n", .{ if (approve) "Approved" else "Requested changes on", id, head[0..@min(12, head.len)] });
    } else if (std.mem.eql(u8, sub, "comment")) {
        const id = try requireId(if (tail.len > 0) tail[0] else null);
        const text = if (tail.len > 1) tail[1] else return error.EmptyComment;
        const ack = try caller.result(.{ .action = .proposal_comment, .id = id, .text = text }, try reqId(io, opts), Ack);
        if (opts.json) return printJson(a, out, ack);
        try out.print("Commented on proposal '{s}'\n", .{id});
    } else if (std.mem.eql(u8, sub, "check")) {
        const id = try requireId(if (tail.len > 0) tail[0] else null);
        const name = if (tail.len > 1) tail[1] else return error.InvalidPeerArguments;
        var passed = true;
        var cmd_str: []const u8 = "zig_vcs pr check";
        var env_str: []const u8 = @tagName(builtin.os.tag) ++ "-" ++ @tagName(builtin.cpu.arch);
        var text: []const u8 = "";
        var head_opt: ?[]const u8 = null;
        var i: usize = 2;
        while (i < tail.len) : (i += 1) {
            const arg = tail[i];
            if (std.mem.eql(u8, arg, "--pass")) {
                passed = true;
            } else if (std.mem.eql(u8, arg, "--fail")) {
                passed = false;
            } else if (std.mem.eql(u8, arg, "--cmd") and i + 1 < tail.len) {
                i += 1;
                cmd_str = tail[i];
            } else if (std.mem.eql(u8, arg, "--env") and i + 1 < tail.len) {
                i += 1;
                env_str = tail[i];
            } else if (std.mem.eql(u8, arg, "--text") and i + 1 < tail.len) {
                i += 1;
                text = tail[i];
            } else if (std.mem.eql(u8, arg, "--head") and i + 1 < tail.len) {
                i += 1;
                head_opt = tail[i];
            } else if (std.mem.startsWith(u8, arg, "-")) return error.UnknownFlag;
        }
        const cand_head = if (head_opt) |h| h else blk_h: {
            var pr = try caller.result(.{ .action = .proposal_show, .id = id }, null, t.Proposal);
            if (pr.candidate.len == 0) {
                var pid: [16]u8 = undefined;
                try io.randomSecure(&pid);
                pr = try caller.result(.{ .action = .proposal_prepare, .id = id, .expected_version = pr.version }, pid, t.Proposal);
            }
            break :blk_h pr.candidate;
        };
        const ack = try caller.result(.{
            .action = .proposal_check,
            .id = id,
            .name = name,
            .head = cand_head,
            .passed = passed,
            .command = cmd_str,
            .environment = env_str,
            .text = text,
        }, try reqId(io, opts), Ack);
        if (opts.json) return printJson(a, out, ack);
        try out.print("Recorded check '{s}' ({s}) on proposal '{s}' ({s})\n", .{ name, if (passed) "passed" else "failed", id, cand_head[0..@min(12, cand_head.len)] });
    } else if (std.mem.eql(u8, sub, "review")) {
        const id = if (tail.len > 0) tail[0] else return error.InvalidPeerArguments;
        const dir = if (tail.len > 1) tail[1] else return error.InvalidPeerArguments;
        const target_hash: []const u8 = if (p.parseHash(id)) |_|
            id
        else |_| blk_rev: {
            const pr = try caller.result(.{ .action = .proposal_show, .id = id }, null, t.Proposal);
            if (!std.mem.eql(u8, ep.address, "local")) {
                var db_r = try db_mod.RepoDb.loadFromFileLazy(a, io, ep.db_path);
                const peer_name = opts.peer orelse local.defaultPeerName(&db_r);
                db_r.deinit();
                if (peer_name) |pn| {
                    var sink = std.Io.Writer.Allocating.init(a);
                    if (pr.source.len > 0) {
                        var fetch_src: std.ArrayList([]const u8) = .empty;
                        try fetch_src.appendSlice(a, &.{ "fetch", pn, pr.source });
                        if (opts.local_network) try fetch_src.append(a, "--local");
                        _ = local.syncNamed(a, io, workspace, fetch_src.items, &sink.writer) catch {};
                    }
                    if (pr.target.len > 0) {
                        var fetch_dst: std.ArrayList([]const u8) = .empty;
                        try fetch_dst.appendSlice(a, &.{ "fetch", pn, pr.target });
                        if (opts.local_network) try fetch_dst.append(a, "--local");
                        _ = local.syncNamed(a, io, workspace, fetch_dst.items, &sink.writer) catch {};
                    }
                }
            }
            var db_chk = try db_mod.RepoDb.loadFromFileLazy(a, io, ep.db_path);
            defer db_chk.deinit();
            const hashes = try db_chk.computeAllCommitStructuralHashes(a);
            var resolved_hash: []const u8 = pr.head;
            if (pr.candidate.len == 64) {
                if (p.parseHash(pr.candidate)) |cand_bytes| {
                    for (hashes) |h| {
                        if (p.eql(h, cand_bytes)) {
                            resolved_hash = pr.candidate;
                            break;
                        }
                    }
                } else |_| {}
            }
            if (resolved_hash.len == 0) return error.UnknownCommit;
            break :blk_rev resolved_hash;
        };
        _ = try cli.execute(a, io, workspace, &.{ "review", target_hash, dir }, out);
    } else return error.InvalidPeerArguments;
}

fn handleTask(a: A, io: std.Io, caller: cli.Caller, opts: CommonOpts, rest: []const []const u8, out: *std.Io.Writer) !void {
    const sub = if (rest.len == 0) "list" else rest[0];
    const tail = if (rest.len > 1) rest[1..] else &.{};

    if (std.mem.eql(u8, sub, "list")) {
        const Page = struct { items: []t.Task, cursor: u64 = 0, latest: u64 = 0 };
        const page = try caller.result(.{ .action = .task_list, .limit = 50 }, null, Page);
        if (opts.json) return printJson(a, out, page);
        if (page.items.len == 0) {
            try out.writeAll("No tasks found.\n");
            return;
        }
        if (opts.color) {
            try out.writeAll("\x1b[1mID                STATE   VER  BRANCH          TITLE\x1b[0m\n");
        } else {
            try out.writeAll("ID                STATE   VER  BRANCH          TITLE\n");
        }
        for (page.items) |tk| {
            const st_c = if (!opts.color) "" else if (std.mem.eql(u8, tk.state, "open")) "\x1b[33m" else if (std.mem.eql(u8, tk.state, "done") or std.mem.eql(u8, tk.state, "closed")) "\x1b[32m" else "\x1b[36m";
            const c_rst = if (opts.color and st_c.len != 0) "\x1b[0m" else "";
            try out.print("{s: <16}  {s}{s}{s}", .{ tk.id, st_c, tk.state, c_rst });
            try out.splatByteAll(' ', 6 - @min(6, tk.state.len));
            try out.print("  v{d: <2}  {s: <14}  {s}\n", .{ tk.version, tk.branch, tk.title });
        }
    } else if (std.mem.eql(u8, sub, "show")) {
        const id = try requireId(if (tail.len > 0) tail[0] else null);
        const tk = try caller.result(.{ .action = .task_show, .id = id }, null, t.Task);
        if (opts.json) return printJson(a, out, tk);
        const st_c = if (!opts.color) "" else if (std.mem.eql(u8, tk.state, "open")) "\x1b[33m" else if (std.mem.eql(u8, tk.state, "done") or std.mem.eql(u8, tk.state, "closed")) "\x1b[32m" else "\x1b[36m";
        const c_rst = if (opts.color) "\x1b[0m" else "";
        const c_bold = if (opts.color) "\x1b[1m" else "";
        const c_dim = if (opts.color) "\x1b[2m" else "";
        const c_cyan = if (opts.color) "\x1b[36m" else "";
        const assignee_short = if (tk.assignee.len > 12) tk.assignee[0..12] else if (tk.assignee.len != 0) tk.assignee else "(unassigned)";
        try out.print(
            "{s}Task {s}{s} ({s}{s}{s}, v{d})\n  {s}Title    :{s} {s}\n  {s}Branch   :{s} {s}{s}{s}\n  {s}Assignee :{s} {s}{s}{s}\n",
            .{
                c_bold, tk.id, c_rst, st_c, tk.state, if (st_c.len != 0) c_rst else "", tk.version,
                c_dim,  c_rst, tk.title,
                c_dim,  c_rst, c_cyan, tk.branch, c_rst,
                c_dim,  c_rst, c_dim, assignee_short, c_rst,
            },
        );
    } else if (std.mem.eql(u8, sub, "create")) {
        const id = try requireId(if (tail.len > 0) tail[0] else null);
        const title = if (tail.len > 1) tail[1] else return error.InvalidPeerArguments;
        var body: []const u8 = "";
        var branch: []const u8 = "main";
        var i: usize = 2;
        while (i < tail.len) : (i += 1) {
            if ((std.mem.eql(u8, tail[i], "-d") or std.mem.eql(u8, tail[i], "--body")) and i + 1 < tail.len) {
                i += 1;
                body = tail[i];
            } else if (std.mem.eql(u8, tail[i], "--branch") and i + 1 < tail.len) {
                i += 1;
                branch = tail[i];
            } else if (std.mem.startsWith(u8, tail[i], "-")) return error.UnknownFlag;
        }
        const tk = try caller.result(.{ .action = .task_create, .id = id, .title = title, .text = body, .target = branch }, try reqId(io, opts), t.Task);
        if (opts.json) return printJson(a, out, tk);
        try out.print("Created task '{s}' ({s})\n", .{ tk.id, tk.title });
    } else if (std.mem.eql(u8, sub, "comment")) {
        const id = try requireId(if (tail.len > 0) tail[0] else null);
        const text = if (tail.len > 1) tail[1] else return error.InvalidPeerArguments;
        const resp = try caller.call(.{ .action = .task_comment, .id = id, .text = text }, try reqId(io, opts));
        if (opts.json) try out.print("{s}\n", .{resp}) else try out.print("Commented on task '{s}'\n", .{id});
    } else if (std.mem.eql(u8, sub, "handoff") or std.mem.eql(u8, sub, "close")) {
        const id = try requireId(if (tail.len > 0) tail[0] else null);
        const is_handoff = std.mem.eql(u8, sub, "handoff");
        const assignee = if (is_handoff) (if (tail.len > 1) tail[1] else return error.InvalidPeerArguments) else "";
        var ver_opt: ?u64 = null;
        var i: usize = if (is_handoff) 2 else 1;
        while (i < tail.len) : (i += 1) {
            if (std.mem.eql(u8, tail[i], "--version") and i + 1 < tail.len) {
                i += 1;
                ver_opt = try std.fmt.parseInt(u64, tail[i], 10);
            } else if (std.mem.startsWith(u8, tail[i], "-")) return error.UnknownFlag;
        }
        const version = ver_opt orelse (try caller.result(.{ .action = .task_show, .id = id }, null, t.Task)).version;
        const tk = if (is_handoff)
            try caller.result(.{ .action = .task_handoff, .id = id, .user = assignee, .expected_version = version }, try reqId(io, opts), t.Task)
        else
            try caller.result(.{ .action = .task_update, .id = id, .name = "done", .expected_version = version }, try reqId(io, opts), t.Task);
        if (opts.json) return printJson(a, out, tk);
        try out.print("Task '{s}' updated (state={s}, v{d})\n", .{ tk.id, tk.state, tk.version });
    } else return error.InvalidPeerArguments;
}

fn handleJoin(a: A, io: std.Io, ep: ResolvedEndpoint, caller: cli.Caller, opts: CommonOpts, rest: []const []const u8, out: *std.Io.Writer) !void {
    const sub = if (rest.len == 0) "list" else rest[0];
    const tail = if (rest.len > 1) rest[1..] else &.{};

    if (std.mem.eql(u8, sub, "list")) {
        const Page = struct { items: []t.Join, cursor: u64 = 0, latest: u64 = 0 };
        const page = try caller.result(.{ .action = .join_list, .limit = 50 }, null, Page);
        if (opts.json) return printJson(a, out, page);
        if (page.items.len == 0) {
            try out.print("{s}No join requests.{s}\n", .{ if (opts.color) "\x1b[2m" else "", if (opts.color) "\x1b[0m" else "" });
            return;
        }
        const c_bold = if (opts.color) "\x1b[1m" else "";
        const c_cyan = if (opts.color) "\x1b[36m" else "";
        const c_dim = if (opts.color) "\x1b[2m" else "";
        const c_rst = if (opts.color) "\x1b[0m" else "";
        try out.print("{s}ID                STATUS    BRANCH              USER{s}\n", .{ c_bold, c_rst });
        for (page.items) |j| {
            const st_txt = if (j.approved) "approved" else "pending";
            const st_c = if (!opts.color) "" else if (j.approved) "\x1b[32m" else "\x1b[33m";
            const user_short = if (j.user.len > 12) j.user[0..12] else j.user;
            try out.print("{s: <16}  {s}{s}{s}", .{ j.id, st_c, st_txt, if (st_c.len != 0) c_rst else "" });
            try out.splatByteAll(' ', 8 - @min(8, st_txt.len));
            try out.print("  {s}{s: <18}{s}  {s}{s}{s}\n", .{ c_cyan, j.branch, c_rst, c_dim, user_short, c_rst });
        }
    } else if (std.mem.eql(u8, sub, "request")) {
        const branch = if (tail.len > 0) tail[0] else return error.InvalidPeerArguments;
        var text: []const u8 = "request access";
        var id_opt: ?[]const u8 = null;
        var i: usize = 1;
        while (i < tail.len) : (i += 1) {
            if (std.mem.eql(u8, tail[i], "--id") and i + 1 < tail.len) {
                i += 1;
                id_opt = tail[i];
            } else if (std.mem.startsWith(u8, tail[i], "-")) {
                return error.UnknownFlag;
            } else {
                text = tail[i];
            }
        }
        const id = if (id_opt) |v| try requireId(v) else blk_id: {
            var rnd: [4]u8 = undefined;
            try io.randomSecure(&rnd);
            break :blk_id try std.fmt.allocPrint(a, "join-{s}", .{std.fmt.bytesToHex(rnd, .lower)});
        };
        const ack = try caller.result(.{ .action = .join_request, .id = id, .target = branch, .text = text }, try reqId(io, opts), Ack);
        if (opts.json) return printJson(a, out, ack) else try out.print("Submitted join request '{s}' for branch '{s}'\n", .{ id, branch });
    } else if (std.mem.eql(u8, sub, "approve")) {
        const id = try requireId(if (tail.len > 0) tail[0] else null);
        var role: policy.Role = .contributor;
        var exp_arg: []const u8 = "90d";
        var i: usize = 1;
        while (i < tail.len) : (i += 1) {
            if (std.mem.eql(u8, tail[i], "--role") and i + 1 < tail.len) {
                i += 1;
                role = std.meta.stringToEnum(policy.Role, tail[i]) orelse return error.InvalidRole;
            } else if (std.mem.eql(u8, tail[i], "--expires") and i + 1 < tail.len) {
                i += 1;
                exp_arg = tail[i];
            } else if (std.mem.startsWith(u8, tail[i], "-")) return error.UnknownFlag;
        }
        const Page = struct { items: []t.Join, cursor: u64 = 0, latest: u64 = 0 };
        const page = try caller.result(.{ .action = .join_list, .limit = 100 }, null, Page);
        var target_join: ?t.Join = null;
        for (page.items) |j| if (std.mem.eql(u8, j.id, id)) {
            target_join = j;
            break;
        };
        const j = target_join orelse return error.JoinNotFound;
        const owner = try ep.ownerKey(a, io, opts);
        const now = db_mod.currentUnixTimestampSec();
        const expires = try keys.parseExpiryOrDuration(exp_arg, now);
        var grant: policy.Grant = .{
            .project = try p.parseHash(ep.project_hex),
            .user = try p.parseHash(j.user),
            .role = role,
            .branch = j.branch,
            .expires = expires,
        };
        try grant.sign(a, owner);
        const ack = try caller.result(.{ .action = .join_approve, .id = id, .grant = try p.hex(a, try grant.encode(a)) }, try reqId(io, opts), Ack);
        if (opts.json) return printJson(a, out, ack);
        try out.print("Approved join request '{s}' ({s} as {s} on '{s}')\n", .{ id, j.user[0..12], @tagName(role), j.branch });
    } else if (std.mem.eql(u8, sub, "reject")) {
        const id = try requireId(if (tail.len > 0) tail[0] else null);
        const ack = try caller.result(.{ .action = .join_reject, .id = id }, try reqId(io, opts), Ack);
        if (opts.json) return printJson(a, out, ack) else try out.print("Rejected join request '{s}'\n", .{id});
    } else return error.InvalidPeerArguments;
}

fn handleInvite(a: A, io: std.Io, ep: ResolvedEndpoint, caller: cli.Caller, opts: CommonOpts, rest: []const []const u8, out: *std.Io.Writer) !void {
    const sub = if (rest.len > 0) rest[0] else return error.InvalidPeerArguments;
    const tail = if (rest.len > 1) rest[1..] else &.{};

    if (std.mem.eql(u8, sub, "create")) {
        if (tail.len < 3) return error.InvalidPeerArguments;
        const user_hex = tail[0];
        const role = std.meta.stringToEnum(policy.Role, tail[1]) orelse return error.InvalidRole;
        const branch = tail[2];
        var exp_arg: []const u8 = "90d";
        var id_opt: ?[]const u8 = null;
        var i: usize = 3;
        while (i < tail.len) : (i += 1) {
            if (std.mem.eql(u8, tail[i], "--expires") and i + 1 < tail.len) {
                i += 1;
                exp_arg = tail[i];
            } else if (std.mem.eql(u8, tail[i], "--id") and i + 1 < tail.len) {
                i += 1;
                id_opt = tail[i];
            } else if (std.mem.startsWith(u8, tail[i], "-")) return error.UnknownFlag;
        }
        const id = if (id_opt) |v| try requireId(v) else blk_id: {
            var rnd: [4]u8 = undefined;
            try io.randomSecure(&rnd);
            break :blk_id try std.fmt.allocPrint(a, "inv-{s}", .{std.fmt.bytesToHex(rnd, .lower)});
        };
        const owner = try ep.ownerKey(a, io, opts);
        const now = db_mod.currentUnixTimestampSec();
        var grant: policy.Grant = .{
            .project = try p.parseHash(ep.project_hex),
            .user = try p.parseHash(user_hex),
            .role = role,
            .branch = branch,
            .expires = try keys.parseExpiryOrDuration(exp_arg, now),
        };
        try grant.sign(a, owner);
        const inv = try caller.result(.{ .action = .invite_create, .id = id, .grant = try p.hex(a, try grant.encode(a)) }, try reqId(io, opts), t.Invite);
        if (opts.json) return printJson(a, out, inv);
        try out.print("Created invite '{s}' for user {s} ({s} on '{s}')\n", .{ inv.id, user_hex[0..12], @tagName(role), branch });
    } else if (std.mem.eql(u8, sub, "redeem")) {
        const id = try requireId(if (tail.len > 0) tail[0] else null);
        const ack = try caller.result(.{ .action = .invite_redeem, .id = id }, try reqId(io, opts), Ack);
        if (opts.json) return printJson(a, out, ack) else try out.print("Redeemed invite '{s}'\n", .{id});
    } else return error.InvalidPeerArguments;
}
