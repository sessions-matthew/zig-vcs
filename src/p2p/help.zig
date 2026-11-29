//! Shared peer/server help. Rendering is independent of repositories, keys and transport.
const std = @import("std");
const Writer = std.Io.Writer;
const Entry = struct { name: []const u8, params: []const u8, summary: []const u8, notes: []const u8, example: []const u8 };
fn command(name: []const u8, params: []const u8, summary: []const u8, notes: []const u8, example: []const u8) Entry {
    return .{ .name = name, .params = params, .summary = summary, .notes = notes, .example = example };
}
const entries = [_]Entry{
    command("add", "<name|server> [<link>|<repo>|<server>/<repo>] [device-key-file] [branch] [--local] [--json]", "Save a named peer connection", "Pins a peer link or auto-configures a repository on a paired server (<server> or <server>/<repo>). Defaults to your workstation device key and the current branch.", "add air"),
    command("remove", "<name> [--json]", "Remove a local peer connection", "Keeps remote permissions and history. Cancel unfinished transfers before removing their connection.", "remove origin"),
    command("list", "[--json]", "List named peer connections", "Prints saved links and branches. JSON includes the pinned public identities and credential paths.", "list"),
    command("status", "[--json]", "Inspect the current peer context", "Read-only: reports repository, host state, identity expiry, local permissions and pending transfers. Outside a checkout, discovers an initialized server. Does not query remote permissions or create keys.", "status"),
    command("config", "[name] [--json]", "Inspect effective peer settings", "Reports selected paths and their sources. Explicit command arguments override the saved repository connection, then user defaults. No global server fallback.", "config origin"),
    command("server status", "[state-directory] [--server <alias>] [--local] [--json]", "Inspect server context and running state", "Read-only. Shows local server status, or queries your paired remote server when run off-host.", "server status ./server"),
    command("server config", "[state-directory] [--json]", "Inspect effective server settings", "Reports the selected directory and source, registry, repository root and endpoint identity. Uses explicit or discovered context.", "server config"),
    command("server service", "<systemd|launchd|install> [state-directory] [--format F] [--out-dir D] [--start]", "Generate or install a background service unit", "Writes a systemd or launchd unit to stdout for review, or installs it with 'service install'.", "server service install ./server"),
    command("identity", "[user-key-file]", "Show or create your user identity", "Uses the persistent user key under ~/.config/zig-vcs by default. Creates a private key only if missing; existing identities are reused. An explicit file creates a separate identity outside checkouts.", "identity"),
    command("device", "<user-key-file> <device-key-file> <expires-unix>", "Authorize a device for your user", "Signs a device certificate with your user key. Expiry is a future Unix timestamp in seconds. Store both key files outside checkouts.", "device <user-key-file> <device-key-file> <expires-unix>"),
    command("init", "[owner-key-file]", "Enable collaboration for this repository", "Uses your persistent user identity by default. Creates a project ID with that owner. You can also run peer serve directly; it initializes collaboration when needed.", "init"),
    command("grant", "<owner-key-file> <user-public-key-hex> <role> <branch> <expires-unix>", "Grant a user access to a branch", "Roles: reader, contributor, maintainer. Expiry is a future Unix timestamp in seconds. Contributors publish only to explicitly granted proposals/<name> branches.", "grant <owner-key-file> <user-public-key-hex> contributor proposals/fix <expires-unix>"),
    command("revoke", "<owner-key-file> <user|device> <public-key-hex>", "Revoke a user or device", "Use the project owner's key. A user revocation covers that user's devices; a device revocation targets one device.", "revoke <owner-key-file> device <public-key-hex>"),
    command("grant-token", "<owner-key-file> <user-public-key-hex> <role> <branch> <expires-unix>", "Create a signed grant token", "Prints a grant token as hex. Roles: reader, contributor, maintainer. Expiry is a future Unix timestamp in seconds.", "grant-token <owner-key-file> <user-public-key-hex> reader main <expires-unix>"),
    command("link", "<endpoint-public-key-hex> [invite-id]", "Create a shareable project link", "Uses this repository's project ID and the host endpoint's public key. An optional invite ID can be included.", "link <endpoint-public-key-hex>"),
    command("serve", "[endpoint-key-file] [--local] [--once] [--json]", "Host this repository over Iroh", "Creates and reuses a persistent per-project endpoint key automatically. Initializes collaboration for your user if needed; existing ownership and grants are preserved. A custom endpoint key file is optional.", "serve"),
    command("seed", "<link> <device-key-file> <new-directory> [--local]", "Create a replica from a peer snapshot", "Downloads a snapshot using the project's shareable link. The destination must be a new directory.", "seed '<link>' <device-key-file> ./replica"),
    command("sync-fetch", "<link> <branch> <device-key-file> [--proposal <id>] [--local]", "Fetch history with resumable transfers", "Imports history and updates a peer tracking branch. The current checkout is preserved. Repeat the command to resume an interrupted transfer.", "sync-fetch '<link>' main <device-key-file>"),
    command("sync-publish", "<link> <branch> <expected-head|-> <device-key-file> <request-id-hex> [--local]", "Publish with resumable transfers", "Expected head is a 64-digit hex hash; '-' creates a missing branch. A request ID is 32 hex digits. Keep the same ID when retrying the same publication.", "sync-publish '<link>' main <expected-head> <device-key-file> <request-id-hex>"),
    command("fetch", "<name> [branch] [device-key-file] [--local] [--json]", "Fetch from a saved peer", "Resumes interrupted downloads and updates a tracking branch without changing the checkout. Uses the saved branch and pinned device by default.", "fetch origin"),
    command("publish", "<name> [branch] [device-key-file] [--local] [--json]", "Publish safely to a saved peer", "Requires the remote head to be an ancestor of your local branch. Fetch and integrate unseen history first. Interrupted transfers reuse their saved request ID.", "publish origin"),
    command("pending", "[cancel <transfer-id> <device-key-file> [--local-only] [--local]]", "List or cancel interrupted transfers", "Lists pending transfers as JSON. Cancellation normally contacts the remote peer; --local-only discards only the local transfer journal.", "pending"),
    command("review", "<proposal-id|commit-hash> <new-directory>", "Open an isolated review worktree", "Creates a review worktree in a new directory without overwriting the active checkout.", "review <proposal-id> ./review"),
    command("call", "<link|local> <device-key-file> <request-id-hex|-> '<JSON>' [--local]", "Run a collaboration action", "Returns JSON. Use '-' for query request IDs; mutations require an explicit 32-digit hex ID retained for retries. Actions include status, events, members, grant, revoke, policy_set, invite_create, invite_redeem, join_request, join_approve, proposal_*, queue_* and task_*. The address 'local' works without networking.", "call local <device-key-file> - '{\"action\":\"status\"}'"),
    command("poll", "<link|local> <device-key-file> <cursor-name> [--local]", "Read signed events from a saved cursor", "Prints events as JSON, then saves the cursor after successful output. Consumers should deduplicate event sequence IDs.", "poll local <device-key-file> agent"),
    command("backup", "<new-backup-file>", "Write a verified repository backup", "Includes history, drafts, configuration and undo records. Use a new file outside repository checkouts. Private identity keys are backed up separately.", "backup ../repository.backup"),
    command("restore", "<backup-file> <new-directory>", "Restore a verified backup", "Restores into a new directory. Restored authority stays disabled until current security policy is confirmed with recover or activate-handover.", "restore ../repository.backup ./restored"),
    command("recover", "<owner-key-file> --security-current", "Enable restored repository authority", "Requires the project owner's key and explicit confirmation that the restored security policy is current. Fenced handovers require activate-handover instead.", "recover <owner-key-file> --security-current"),
    command("activate-handover", "<owner-key-file> <fence-token> --security-current", "Activate a fenced server handover", "Requires the matching handover fence token, the project owner's key, and current security policy.", "activate-handover <owner-key-file> <fence-token> --security-current"),
    command("fork", "<new-owner-key-file> <new-directory>", "Create an independent collaboration project", "Retains repository history with a new project ID and owner. Creates a new directory and leaves the source unchanged.", "fork <new-owner-key-file> ./independent"),
    command("identity-backup", "<user-key-file> <passphrase-file> <new-backup-file>", "Encrypt an identity backup", "The passphrase file must be private (mode 0600) and contain 12 to 4096 bytes. Store all key and backup files outside checkouts.", "identity-backup <user-key-file> <passphrase-file> <new-backup-file>"),
    command("identity-restore", "<backup-file> <passphrase-file> <new-user-key-file>", "Restore an encrypted identity backup", "Requires the original passphrase file. The destination is a new private key file outside repository checkouts.", "identity-restore <backup-file> <passphrase-file> <new-user-key-file>"),
    command("device-renew", "<user-key-file> <device-key-file> <new-device-key-file> <expires-unix>", "Renew a device certificate", "Keeps the device identity and signs a new certificate with a future Unix expiry. Existing device revocations still apply. The destination must be a new file.", "device-renew <user-key-file> <device-key-file> <new-device-key-file> <expires-unix>"),
    command("owner-rotate", "<old-owner-key-file> <new-owner-key-file>", "Transfer ownership to a new identity", "Re-signs current grants, revokes the old owner, and invalidates outstanding invitations.", "owner-rotate <old-owner-key-file> <new-owner-key-file>"),
    command("transfer-gc", "", "Remove expired transfer staging data", "Cleans up expired or finished staging data while preserving active transfers.", "transfer-gc"),
    command("server up", "[state-directory] [--local] [--once] [--no-token] [--json]", "Bootstrap unclaimed server and start serving", "Initializes an unclaimed server if needed (keeping user.key off-host), prints a 1-step token link plus a secret-free request/approve pairing link, and serves over Iroh.", "server up ./server"),
    command("server init", "[--unclaimed] [state-directory] [repository-root] [owner-hex] [--json]", "Initialize a multi-repository server", "Defaults to the current directory, repositories underneath it, and your persistent user identity as owner (or unclaimed mode with --unclaimed).", "server init ./server"),
    command("server pair", "<server-link> [--name <alias>] [--label <L>] [--wait] [--local] [--json]", "Pair your workstation as server owner", "Claims an unclaimed server or submits a SAS-verified pairing request. Defaults to a deterministic two-word name (or --name <alias>).", "server pair '<server-link>'"),
    command("server pairs", "[state-directory] [--json]", "List pending and completed pairing requests", "Shows pairing request IDs, status, SAS verification codes, labels, and user keys.", "server pairs ./server"),
    command("server approve", "[state-directory] [request-id] [--json]", "Approve a pairing request and latch server owner", "Verifies and latches server ownership to the approved user key (auto-selects sole pending request when request-id is omitted).", "server approve ./server"),
    command("server reject", "[state-directory] <request-id> [--json]", "Reject a pending pairing request", "Marks a pending pairing request rejected without granting server ownership.", "server reject ./server pair-1234"),
    command("server paired", "[--json]", "List paired remote servers saved on workstation", "Shows saved server aliases, owner user key, endpoint ID, and address hints.", "server paired"),
    command("server rename", "<old-alias> [new-alias] [--json]", "Rename a paired server profile locally", "Renames a saved server alias and matching workspace peer; omits [new-alias] to reset to its deterministic two-word name.", "server rename air"),
    command("server unpair", "[alias] [--json]", "Remove a saved server profile from workstation", "Deletes the local alias JSON under ~/.config/zig-vcs/servers.", "server unpair calm-harbor"),
    command("server serve", "[state-directory] [endpoint-key-file] [--local] [--once] [--json]", "Serve registered repositories", "Uses an explicit initialized directory or discovers it from the current directory and its parents. Never falls back to a global server. Reuses the saved endpoint key. Ctrl-C or SIGTERM drains active requests.", "server serve ./server"),
    command("server events", "[state-directory] [after-sequence] [--json]", "Read server administration events", "Prints up to 100 registry events after the optional sequence. Uses the explicit or discovered server directory.", "server events 0"),
    command("server recover", "[state-directory] [--json]", "Clear abandoned request admissions", "Uses the explicit or discovered server directory. Requires an offline server; history and grants are preserved.", "server recover"),
    command("server repo create", "[state-directory] <name> [owner-public-key-hex] [--json]", "Create and register a repository", "Requires an initialized server, explicit or discovered. Uses its saved repository root and owner.", "server repo create ./server project"),
    command("server repo register", "[state-directory] <name> <repository-directory> [--json]", "Register an existing repository", "Uses the explicit or discovered server directory. Registers an existing collaboration project at a directory containing .vcs/db.vcs.", "server repo register project ./existing-project"),
    command("server repo list", "[state-directory] [--json]", "List registered repositories", "Uses the explicit or discovered server directory. Prints a readable table by default or one JSON array for automation.", "server repo list"),
    command("server repo inspect", "[state-directory] <name|project-hex> [--json]", "Inspect repository health and admission", "Accepts a repository name or project ID. Checks integrity and reports the owner, enabled state, active requests and admission limit as JSON.", "server repo inspect project"),
    command("server repo enable", "[state-directory] <name|project-hex> [--json]", "Enable a repository's route", "Uses the explicit or discovered server directory and accepts repository names. Project grants still determine each collaborator's access.", "server repo enable project"),
    command("server repo disable", "[state-directory] <name|project-hex> [--json]", "Disable new requests for a repository", "Uses the explicit or discovered server directory and accepts repository names. Stops new admissions; repository grants and separately launched hosts are unchanged.", "server repo disable project"),
    command("server repo unregister", "[state-directory] <name|project-hex> [--json]", "Remove routing metadata; keep files", "Uses the explicit or discovered server directory and accepts repository names. The repository must be disabled and idle. Files and history are retained.", "server repo unregister project"),
    command("server repo limit", "[state-directory] <name|project-hex> <1..4> [--json]", "Set the active request limit", "Uses the explicit or discovered server directory and accepts repository names. Sets the admission limit from 1 to 4 concurrent requests.", "server repo limit project 2"),
};

fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
fn flag(word: []const u8) bool {
    return eq(word, "--help") or eq(word, "-h");
}
fn namespace(words: []const []const u8) bool {
    return words.len == 0 or (eq(words[0], "server") and (words.len == 1 or (words.len == 2 and eq(words[1], "repo"))));
}
fn matches(name: []const u8, words: []const []const u8) bool {
    var tokens = std.mem.tokenizeScalar(u8, name, ' ');
    for (words) |word| if (!eq(tokens.next() orelse return false, word)) return false;
    return tokens.next() == null;
}
fn find(words: []const []const u8) ?Entry {
    for (entries) |entry| if (matches(entry.name, words)) return entry;
    return null;
}
fn wrap(out: *Writer, text: []const u8, initial_column: usize, indent: usize) !void {
    return wrapText(out, text, initial_column, indent, false);
}
fn wrapText(out: *Writer, text: []const u8, initial_column: usize, indent: usize, shell: bool) !void {
    var column = initial_column;
    var first = true;
    var tokens = std.mem.tokenizeScalar(u8, text, ' ');
    while (tokens.next()) |word| {
        if (column + word.len + @intFromBool(!first) > (if (shell) @as(usize, 76) else 78)) {
            if (shell) try out.writeAll(" \\");
            try out.writeByte('\n');
            try out.splatByteAll(' ', indent);
            column = indent;
        } else if (!first) {
            try out.writeByte(' ');
            column += 1;
        }
        try out.writeAll(word);
        column += word.len;
        first = false;
    }
    try out.writeByte('\n');
}
fn row(out: *Writer, name: []const u8, description: []const u8) !void {
    try out.print("    {s}", .{name});
    try out.splatByteAll(' ', 27 - @min(name.len, 26));
    try wrap(out, description, 31, 31);
}
fn group(out: *Writer, title: []const u8, names: []const []const u8) !void {
    try out.print("  {s}:\n", .{title});
    for (names) |name| for (entries) |entry| {
        if (eq(entry.name, name)) try row(out, name, entry.summary);
    };
    try out.writeByte('\n');
}
pub fn print(out: *Writer, words: []const []const u8) !void {
    if (words.len > 0 and flag(words[words.len - 1])) return print(out, words[0 .. words.len - 1]);
    if (namespace(words)) {
        if (words.len == 0) {
            try out.writeAll("Usage: zig_vcs peer <command> [args...]\n\nPeer Collaboration Commands:\n");
            try group(out, "Identity & Access", &.{ "identity", "device", "init", "grant", "revoke", "grant-token", "link" });
            try group(out, "Connections & Context", &.{ "add", "remove", "list", "status", "config" });
            try group(out, "Sync & Hosting", &.{ "serve", "fetch", "publish", "seed", "sync-fetch", "sync-publish", "pending" });
            try group(out, "Review & Automation", &.{ "review", "call", "poll" });
            try group(out, "Backup & Recovery", &.{ "backup", "restore", "recover", "activate-handover", "fork", "identity-backup", "identity-restore", "device-renew", "owner-rotate", "transfer-gc" });
            try out.writeAll("  Server Administration:\n");
            try row(out, "server <command>", "Host and manage multiple repositories");
            try out.writeAll("\nQuick Start:\n  zig_vcs peer serve\n  zig_vcs peer server init ./server\n  zig_vcs peer server repo create ./server project\n  zig_vcs peer server serve ./server\n\nFurther Help:\n  zig_vcs peer <command> --help\n  zig_vcs peer server --help\n  zig_vcs help peer <command>\n");
        } else if (words.len == 1) {
            try out.writeAll("Usage: zig_vcs server <command> [args...]\n  (alias: zig_vcs peer server <command>)\n\nMulti-Repository Server Commands:\n");
            try row(out, "up", "Bootstrap unclaimed server and start serving");
            try row(out, "pair", "Pair workstation with server (token or request)");
            try row(out, "pairs / approve / reject", "Review and approve workstation pairing requests");
            try row(out, "paired / rename / unpair", "Manage saved paired server profiles locally");
            try row(out, "repo <command>", "Create and manage repos (local or remote)");
            try row(out, "init / serve", "Explicitly initialize or serve an instance");
            try row(out, "status / config", "Inspect server status (local or paired remote)");
            try row(out, "service", "Generate or install systemd/launchd service");
            try row(out, "events / recover", "Read audit events or clear offline locks");
            try out.writeAll("\nWorkstation user.key never leaves your machine. Pair once, then push or\nmanage repos remotely without SSH.\n\nExamples:\n  zig_vcs server up ./server\n  zig_vcs server pair '<zigvcs-server://...>'\n  zig_vcs server repo create myproj\n  zig_vcs server repo --help\n\nFurther Help:\n  zig_vcs server <command> --help\n");
        } else {
            try out.writeAll("Usage: zig_vcs peer server repo <command> [args...]\n\nRepository Management Commands:\n");
            for (entries) |entry| if (std.mem.startsWith(u8, entry.name, "server repo ")) try row(out, entry.name[12..], entry.summary);
            try out.writeAll("\nUses an explicit or discovered initialized server directory.\nRepositories can be selected by name or project ID. No global fallback.\n\nExamples:\n  zig_vcs peer server repo create project\n  zig_vcs peer server repo list\n\nFurther Help:\n  zig_vcs peer server repo <command> --help\n");
        }
        try out.writeByte('\n');
        return;
    }
    const entry = find(words) orelse return error.UnknownPeerCommand;
    try out.print("Usage: zig_vcs peer {s}", .{entry.name});
    if (entry.params.len != 0) {
        try out.writeByte(' ');
        try wrap(out, entry.params, 21 + entry.name.len, 2);
    } else try out.writeByte('\n');
    try out.writeByte('\n');
    try wrap(out, entry.summary, 0, 0);
    try out.writeByte('\n');
    try wrap(out, entry.notes, 0, 0);
    const flags = [_]struct { name: []const u8, label: []const u8, description: []const u8 }{
        .{ .name = "--local-only", .label = "--local-only", .description = "Cancel only the local transfer journal" },
        .{ .name = "--local]", .label = "--local", .description = "Use local networking without external discovery or relays" },
        .{ .name = "--json", .label = "--json", .description = "Emit structured output and errors for automation" },
        .{ .name = "--once", .label = "--once", .description = "Handle one connection, then exit" },
        .{ .name = "--proposal", .label = "--proposal <id>", .description = "Fetch a proposal's review candidate" },
        .{ .name = "--security-current", .label = "--security-current", .description = "Confirm the restored security policy is current" },
    };
    var flag_heading = false;
    for (flags) |item| if (std.mem.indexOf(u8, entry.params, item.name) != null) {
        if (!flag_heading) {
            try out.writeAll("\nFlags:\n");
            flag_heading = true;
        }
        try row(out, item.label, item.description);
    };
    try out.writeAll("\nExamples:\n  zig_vcs peer ");
    try wrapText(out, entry.example, 15, 4, true);
    try out.writeByte('\n');
}
/// Help is dispatched before any credential, database or networking work.
pub fn handle(out: *Writer, args: []const []const u8, prefix: []const []const u8) !bool {
    var words: [3][]const u8 = undefined;
    @memcpy(words[0..prefix.len], prefix);
    var count = prefix.len;
    var requested = false;
    for (args) |arg| if (flag(arg)) {
        requested = true;
    };
    for (args) |arg| {
        if (flag(arg)) break;
        if (eq(arg, "help") and namespace(words[0..count])) {
            requested = true;
            continue;
        }
        if (count == words.len) break;
        words[count] = arg;
        count += 1;
        if (!namespace(words[0..count])) break;
    }
    if (!requested and !(args.len + prefix.len == count and namespace(words[0..count]))) return false;
    try print(out, words[0..count]);
    return true;
}
pub fn errorHint(out: *Writer, args: []const []const u8) !void {
    var count: usize = @min(args.len, 3);
    while (count > 0 and find(args[0..count]) == null and !namespace(args[0..count])) : (count -= 1) {}
    try out.writeAll("error: Invalid peer command arguments.\n  hint: See 'zig_vcs peer");
    for (args[0..count]) |word| try out.print(" {s}", .{word});
    try out.writeAll(" --help' for usage and examples.\n");
}

test "p2p. help aliases show scoped pages without repositories, credentials or network" {
    const a = std.testing.allocator;
    const cli = @import("../cli.zig");
    for (entries) |entry| {
        var words: [3][]const u8 = undefined;
        var count: usize = 0;
        var tokens = std.mem.tokenizeScalar(u8, entry.name, ' ');
        while (tokens.next()) |word| {
            words[count] = word;
            count += 1;
        }
        var args: [7][]const u8 = undefined;
        args[0] = "peer";
        @memcpy(args[1..][0..count], words[0..count]);
        args[count + 1] = "--help";
        const expected = try cli.executeCommandAlloc(a, std.testing.io, "/nonexistent-help-workspace", args[0 .. count + 2]);
        defer a.free(expected);
        try std.testing.expect(std.mem.startsWith(u8, expected, "Usage: zig_vcs peer "));
        try std.testing.expect(std.mem.indexOf(u8, expected, "Examples:\n") != null);
        var lines = std.mem.splitScalar(u8, expected, '\n');
        while (lines.next()) |line| try std.testing.expect(line.len <= 78);
        args[count + 1] = "-h";
        const short = try cli.executeCommandAlloc(a, std.testing.io, "/nonexistent-help-workspace", args[0 .. count + 2]);
        defer a.free(short);
        try std.testing.expectEqualStrings(expected, short);
        args[0] = "help";
        args[1] = "peer";
        @memcpy(args[2..][0..count], words[0..count]);
        const topic = try cli.executeCommandAlloc(a, std.testing.io, "/nonexistent-help-workspace", args[0 .. count + 2]);
        defer a.free(topic);
        try std.testing.expectEqualStrings(expected, topic);
        args[0] = "peer";
        args[1] = "help";
        const peer_topic = try cli.executeCommandAlloc(a, std.testing.io, "/nonexistent-help-workspace", args[0 .. count + 2]);
        defer a.free(peer_topic);
        try std.testing.expectEqualStrings(expected, peer_topic);
    }
    for ([_][]const []const u8{ &.{"peer"}, &.{ "peer", "server" }, &.{ "peer", "server", "repo" } }) |path| {
        const overview = try cli.executeCommandAlloc(a, std.testing.io, "/nonexistent-help-workspace", path);
        defer a.free(overview);
        try std.testing.expect(std.mem.indexOf(u8, overview, "Further Help:") != null);
        var args: [5][]const u8 = undefined;
        @memcpy(args[0..path.len], path);
        args[path.len] = "-h";
        const flagged = try cli.executeCommandAlloc(a, std.testing.io, "/nonexistent-help-workspace", args[0 .. path.len + 1]);
        defer a.free(flagged);
        try std.testing.expectEqualStrings(overview, flagged);
        args[path.len] = "help";
        const named = try cli.executeCommandAlloc(a, std.testing.io, "/nonexistent-help-workspace", args[0 .. path.len + 1]);
        defer a.free(named);
        try std.testing.expectEqualStrings(overview, named);
    }
    try std.testing.expectError(error.UnknownPeerCommand, cli.executeCommandAlloc(a, std.testing.io, "/nonexistent-help-workspace", &.{ "help", "peer", "server", "typo" }));
    const hint = try cli.formatCliErrorAlloc(a, error.InvalidPeerArguments, &.{ "peer", "server", "repo", "create" });
    defer a.free(hint);
    try std.testing.expect(std.mem.indexOf(u8, hint, "peer server repo create --help") != null);
}
