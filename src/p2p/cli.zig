//! Thin commands. Credentials are explicit files, independent of repository storage.
const std = @import("std");
const builtin = @import("builtin");
const p = @import("protocol.zig");
const identity = @import("identity.zig");
const adapter_mod = @import("repo_adapter.zig");
const host = @import("host.zig");
const db_mod = @import("../storage/repo_db.zig");
const materializer = @import("../worktree/materializer.zig");
const A = std.mem.Allocator;
const defaults_mod = @import("defaults.zig");

pub const help = @import("help.zig");

pub fn readPrivate(a: A, io: std.Io, path: []const u8) ![]u8 {
    const f = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer f.close(io);
    const stat = try f.stat(io);
    if (comptime builtin.os.tag != .windows) {
        if (stat.permissions.toMode() & 0o077 != 0) return error.InsecureKeyPermissions;
    }
    if (stat.size > 4096) return error.InvalidKeyFile;
    const bytes = try a.alloc(u8, @intCast(stat.size));
    errdefer a.free(bytes);
    if (try f.readPositionalAll(io, bytes, 0) != bytes.len) return error.InvalidKeyFile;
    return bytes;
}
pub fn ensureOutsideCheckout(a: A, io: std.Io, path: []const u8) !void {
    const parent = try std.Io.Dir.cwd().realPathFileAlloc(io, std.fs.path.dirname(path) orelse ".", a);
    defer a.free(parent);
    var ancestor: []const u8 = parent;
    while (true) {
        for ([_][]const u8{ ".vcs/db.vcs", ".vcs-link" }) |marker| {
            const probe = try std.fs.path.join(a, &.{ ancestor, marker });
            defer a.free(probe);
            if (std.Io.Dir.cwd().openFile(io, probe, .{})) |repository| {
                repository.close(io);
                return error.KeyInsideRepository;
            } else |err| switch (err) {
                error.FileNotFound, error.NotDir => {},
                else => return err,
            }
        }
        const next = std.fs.path.dirname(ancestor) orelse break;
        if (std.mem.eql(u8, next, ancestor)) break;
        ancestor = next;
    }
}
pub fn writePrivate(a: A, io: std.Io, path: []const u8, bytes: []const u8) !void {
    try ensureOutsideCheckout(a, io, path);
    const permissions: std.Io.File.Permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600);
    const f = try std.Io.Dir.cwd().createFile(io, path, .{ .exclusive = true, .permissions = permissions });
    defer f.close(io);
    try f.writeStreamingAll(io, bytes);
    try f.sync(io);
}
pub fn parseExpiryOrDuration(text: []const u8, now: i64) !i64 {
    if (text.len == 0) return error.InvalidPeerArguments;
    if (text[0] == '+') {
        const delta = try std.fmt.parseInt(i64, text[1..], 10);
        if (delta <= 0) return error.InvalidPeerArguments;
        return std.math.add(i64, now, delta);
    }
    if (text.len >= 2) {
        const suffix = text[text.len - 1];
        const mult: ?i64 = switch (suffix) {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            'w' => 604800,
            'y' => 31536000,
            else => null,
        };
        if (mult) |m| {
            var all_digits = true;
            for (text[0 .. text.len - 1]) |ch| {
                if (!std.ascii.isDigit(ch)) {
                    all_digits = false;
                    break;
                }
            }
            if (all_digits) {
                const count = try std.fmt.parseInt(i64, text[0 .. text.len - 1], 10);
                if (count <= 0) return error.InvalidPeerArguments;
                const delta = try std.math.mul(i64, count, m);
                return std.math.add(i64, now, delta);
            }
        }
    }
    return std.fmt.parseInt(i64, text, 10);
}

pub fn readKey(a: A, io: std.Io, path: []const u8) !identity.KeyPair {
    const bytes = try readPrivate(a, io, path);
    defer {
        @memset(bytes, 0);
        a.free(bytes);
    }
    if (bytes.len != 32) return error.InvalidKeyFile;
    return identity.KeyPair.generateDeterministic(bytes[0..32].*);
}
pub fn readDevice(a: A, io: std.Io, path: []const u8) !identity.Credentials {
    const bytes = try readPrivate(a, io, path);
    defer {
        @memset(bytes, 0);
        a.free(bytes);
    }
    if (bytes.len != 32 + identity.Certificate.encoded_length) return error.InvalidKeyFile;
    const key = try identity.KeyPair.generateDeterministic(bytes[0..32].*);
    const cert = identity.Certificate.decode(bytes[32..168].*);
    if (!p.eql(key.public_key.toBytes(), cert.device)) return error.InvalidKeyFile;
    try cert.verify(db_mod.currentUnixTimestampSec());
    return .{ .key = key, .certificate = cert };
}

pub fn execute(a: A, io: std.Io, workspace: []const u8, args: []const []const u8, out: *std.Io.Writer) !void {
    return executeWithColor(a, io, workspace, args, out, false);
}
pub fn executeWithColor(a: A, io: std.Io, workspace: []const u8, args: []const []const u8, out: *std.Io.Writer, use_color: bool) !void {
    if (try help.handleWithColor(out, args, &.{}, use_color)) return;
    const home = try defaults_mod.rootPath(a);
    defer a.free(home);
    return executeWithHomeAndColor(a, io, workspace, args, out, home, use_color);
}
pub fn executeWithHome(a: A, io: std.Io, workspace: []const u8, args: []const []const u8, out: *std.Io.Writer, home: []const u8) !void {
    return executeWithHomeAndColor(a, io, workspace, args, out, home, false);
}
pub fn executeWithHomeAndColor(a: A, io: std.Io, workspace: []const u8, args: []const []const u8, out: *std.Io.Writer, home: []const u8, use_color: bool) !void {
    if (try help.handleWithColor(out, args, &.{}, use_color)) return;
    const defaults: defaults_mod.Defaults = .{ .root = home };
    const cmd = args[0];
    if (std.mem.eql(u8, cmd, "server")) {
        try @import("../server/cli.zig").executeInDirectoryWithColor(a, io, workspace, args[1..], out, home, use_color);
        return;
    }
    if (try @import("local.zig").executeWithColor(a, io, workspace, args, out, home, use_color)) return;
    if (try @import("local.zig").syncNamed(a, io, workspace, args, out)) return;
    if (@import("../collab/human_cli.zig").handlesCommand(cmd)) {
        try @import("../collab/human_cli.zig").executeWithHomeAndColor(a, io, workspace, args, out, home, use_color);
        return;
    }
    if (try @import("../collab/cli.zig").executeWithColor(a, io, workspace, args, out, use_color)) return;
    const c_lbl = if (use_color) "\x1b[1m" else "";
    const c_val = if (use_color) "\x1b[36m" else "";
    const c_rst = if (use_color) "\x1b[0m" else "";
    if (std.mem.eql(u8, cmd, "identity")) {
        if (args.len == 1) {
            const key = try defaults.user(a, io);
            try out.print("{s}User public key:{s} {s}{s}{s}\n", .{ c_lbl, c_rst, c_val, std.fmt.bytesToHex(key.public_key.toBytes(), .lower), c_rst });
            return;
        }
        if (args.len != 2) return error.InvalidPeerArguments;
        var seed: [32]u8 = undefined;
        try io.randomSecure(&seed);
        defer @memset(&seed, 0);
        const key = try identity.KeyPair.generateDeterministic(seed);
        try writePrivate(a, io, args[1], &seed);
        try out.print("{s}User public key:{s} {s}{s}{s}\n", .{ c_lbl, c_rst, c_val, std.fmt.bytesToHex(key.public_key.toBytes(), .lower), c_rst });
        return;
    }
    if (std.mem.eql(u8, cmd, "device")) {
        const now = db_mod.currentUnixTimestampSec();
        if (args.len == 1) {
            const dev_file = try defaults.deviceFile(a, io);
            defer a.free(dev_file);
            const creds = try readDevice(a, io, dev_file);
            try out.print("{s}Device public key:{s} {s}{s}{s}\n", .{ c_lbl, c_rst, c_val, std.fmt.bytesToHex(creds.certificate.device, .lower), c_rst });
            return;
        }
        var user: identity.KeyPair = undefined;
        var dest_path: []const u8 = undefined;
        var expires: i64 = now + 365 * 86400;
        if (args.len == 2 or args.len == 3) {
            user = try defaults.user(a, io);
            dest_path = args[1];
            if (args.len == 3) expires = try parseExpiryOrDuration(args[2], now);
        } else if (args.len == 4) {
            user = try readKey(a, io, args[1]);
            dest_path = args[2];
            expires = try parseExpiryOrDuration(args[3], now);
        } else return error.InvalidPeerArguments;
        if (expires <= now) return error.ExpiredDevice;
        var bytes: [168]u8 = undefined;
        defer @memset(&bytes, 0);
        try io.randomSecure(bytes[0..32]);
        const key = try identity.KeyPair.generateDeterministic(bytes[0..32].*);
        const cert = try identity.Certificate.issue(user, key.public_key.toBytes(), expires);
        bytes[32..168].* = cert.encode();
        try writePrivate(a, io, dest_path, &bytes);
        try out.print("Device public key: {s}\n", .{std.fmt.bytesToHex(cert.device, .lower)});
        return;
    }
    var ctx = try materializer.resolveWorkspaceContext(a, io, workspace);
    defer ctx.deinit(a);
    if (std.mem.eql(u8, cmd, "serve")) {
        var i: usize = 1;
        const explicit_key = if (i < args.len and !std.mem.startsWith(u8, args[i], "--")) blk: {
            i += 1;
            break :blk args[i - 1];
        } else null;
        var local_only = false;
        var once = false;
        var json = false;
        for (args[i..]) |arg| {
            if (std.mem.eql(u8, arg, "--local")) local_only = true else if (std.mem.eql(u8, arg, "--once")) once = true else if (std.mem.eql(u8, arg, "--json")) json = true else return error.InvalidPeerArguments;
        }
        if (comptime !@import("p2p_options").iroh) return error.IrohDisabled;
        const key = try prepareServe(a, io, ctx.db_path, defaults, explicit_key);
        if (!json) try out.print("Repository: {s}\n", .{ctx.db_path});
        try host.serveOutput(a, io, ctx.db_path, key.secret_key.seed(), local_only, once, out, json);
        return;
    }

    const lock = try host.lockRepository(a, io, ctx.db_path);
    defer lock.close(io);
    var db = try db_mod.RepoDb.loadFromFile(a, io, ctx.db_path);
    defer db.deinit();
    if (std.mem.eql(u8, cmd, "init")) {
        if (args.len != 1 and args.len != 2) return error.InvalidPeerArguments;
        const owner = if (args.len == 2) try readKey(a, io, args[1]) else try defaults.user(a, io);
        var project: p.Hash = undefined;
        try io.randomSecure(&project);
        try adapter_mod.initialize(&db, project, owner.public_key.toBytes());
        try adapter_mod.grant(&db, owner, owner.public_key.toBytes(), .maintainer, "main", db_mod.currentUnixTimestampSec() + 10 * 365 * 86400);
        try out.print("Project: {s}\n", .{std.fmt.bytesToHex(project, .lower)});
    } else if (std.mem.eql(u8, cmd, "grant")) {
        const now = db_mod.currentUnixTimestampSec();
        const short_form = args.len >= 4 and (if (adapter_mod.parseHash(args[1])) |_| true else |_| false) and std.meta.stringToEnum(@import("policy.zig").Role, args[2]) != null;
        if (short_form) {
            if (args.len != 4 and args.len != 5) return error.InvalidPeerArguments;
            const owner = try defaults.user(a, io);
            const role = std.meta.stringToEnum(@import("policy.zig").Role, args[2]) orelse return error.InvalidRole;
            const expires = if (args.len == 5) try parseExpiryOrDuration(args[4], now) else now + 90 * 86400;
            if (expires <= now) return error.ExpiredGrant;
            try adapter_mod.grant(&db, owner, try adapter_mod.parseHash(args[1]), role, args[3], expires);
        } else {
            if (args.len != 5 and args.len != 6) return error.InvalidPeerArguments;
            const role = std.meta.stringToEnum(@import("policy.zig").Role, args[3]) orelse return error.InvalidRole;
            const expires = if (args.len == 6) try parseExpiryOrDuration(args[5], now) else now + 90 * 86400;
            if (expires <= now) return error.ExpiredGrant;
            try adapter_mod.grant(&db, try readKey(a, io, args[1]), try adapter_mod.parseHash(args[2]), role, args[4], expires);
        }
    } else if (std.mem.eql(u8, cmd, "revoke")) {
        const short_form = args.len == 3 and (std.mem.eql(u8, args[1], "device") or std.mem.eql(u8, args[1], "user"));
        if (short_form) {
            const device = std.mem.eql(u8, args[1], "device");
            try adapter_mod.revoke(&db, try defaults.user(a, io), try adapter_mod.parseHash(args[2]), device);
        } else {
            if (args.len != 4) return error.InvalidPeerArguments;
            const device = std.mem.eql(u8, args[2], "device");
            if (!device and !std.mem.eql(u8, args[2], "user")) return error.InvalidPeerArguments;
            try adapter_mod.revoke(&db, try readKey(a, io, args[1]), try adapter_mod.parseHash(args[3]), device);
        }
    } else return error.UnknownPeerCommand;
    try db.saveToFile(io, ctx.db_path);
}

/// Initialize only missing collaboration policy; preserve existing ownership and revocations.
pub fn prepareServe(a: A, io: std.Io, path: []const u8, defaults: defaults_mod.Defaults, explicit_key: ?[]const u8) !identity.KeyPair {
    const lock = try host.lockRepository(a, io, path);
    defer lock.close(io);
    var db = try db_mod.RepoDb.loadFromFile(a, io, path);
    defer db.deinit();
    if (db.getConfig("p2p.restored_pending") != null) return error.RestoredSecurityPolicyRequiresRecovery;
    const initialize = db.getConfig("p2p.project") == null;
    if (initialize) {
        if (db.getConfig("p2p.owner") != null) return error.ProjectNotInitialized;
        const owner = try defaults.user(a, io);
        var project: p.Hash = undefined;
        try io.randomSecure(&project);
        try adapter_mod.initialize(&db, project, owner.public_key.toBytes());
        try adapter_mod.grant(&db, owner, owner.public_key.toBytes(), .maintainer, "main", db_mod.currentUnixTimestampSec() + 10 * 365 * 86400);
    }
    _ = try adapter_mod.ownerId(&db);
    const key = if (explicit_key) |file| try readKey(a, io, file) else try defaults.peerEndpoint(a, io, try adapter_mod.projectId(&db));
    if (initialize) try db.saveToFile(io, path);
    return key;
}
