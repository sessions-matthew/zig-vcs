//! Explicit local recovery, key custody and staging maintenance. Never remote shell access.
const std = @import("std");
const p = @import("../p2p/protocol.zig");
const identity = @import("../p2p/identity.zig");
const keys = @import("../p2p/cli.zig");
const adapter = @import("../p2p/repo_adapter.zig");
const policy = @import("../p2p/policy.zig");
const db_mod = @import("../storage/repo_db.zig");
const materializer = @import("../worktree/materializer.zig");
const sm = @import("store.zig");
const t = @import("types.zig");
const A = std.mem.Allocator;
const Cipher = std.crypto.aead.chacha_poly.XChaCha20Poly1305;

pub fn seal(a: A, io: std.Io, seed: [32]u8, password: []const u8, salt: [16]u8, nonce: [24]u8) ![96]u8 {
    if (password.len < 12 or password.len > 4096) return error.InvalidRecoveryPassphrase;
    var derived: [32]u8 = undefined;
    defer @memset(&derived, 0);
    try std.crypto.pwhash.argon2.kdf(a, &derived, password, &salt, .interactive_2id, .argon2id, io);
    var out: [96]u8 = undefined;
    out[0..8].* = "ZVCKEY01".*;
    out[8..24].* = salt;
    out[24..48].* = nonce;
    Cipher.encrypt(out[48..80], out[80..96], &seed, out[0..48], nonce, derived);
    return out;
}
pub fn unseal(a: A, io: std.Io, bytes: []const u8, password: []const u8) ![32]u8 {
    if (bytes.len != 96 or !std.mem.eql(u8, bytes[0..8], "ZVCKEY01")) return error.InvalidRecoveryBackup;
    if (password.len < 12 or password.len > 4096) return error.InvalidRecoveryPassphrase;
    var derived: [32]u8 = undefined;
    defer @memset(&derived, 0);
    try std.crypto.pwhash.argon2.kdf(a, &derived, password, bytes[8..24], .interactive_2id, .argon2id, io);
    var seed: [32]u8 = undefined;
    try Cipher.decrypt(&seed, bytes[48..80], bytes[80..96].*, bytes[0..48], bytes[24..48].*, derived);
    return seed;
}
pub fn identityCommand(a: A, io: std.Io, args: []const []const u8, out: *std.Io.Writer) !void {
    if (std.mem.eql(u8, args[0], "device-renew")) {
        if (args.len != 5) return error.InvalidPeerArguments;
        const user = try keys.readKey(a, io, args[1]);
        const old = try keys.readPrivate(a, io, args[2]);
        defer @memset(old, 0);
        if (old.len != 168) return error.InvalidKeyFile;
        const cert = identity.Certificate.decode(old[32..168].*);
        try cert.verify(0);
        const device = try identity.KeyPair.generateDeterministic(old[0..32].*);
        if (!p.eql(cert.user, user.public_key.toBytes()) or !p.eql(cert.device, device.public_key.toBytes())) return error.InvalidKeyFile;
        const expires = try keys.parseExpiryOrDuration(args[4], db_mod.currentUnixTimestampSec());
        if (expires <= db_mod.currentUnixTimestampSec()) return error.ExpiredDevice;
        var renewed: [168]u8 = undefined;
        defer @memset(&renewed, 0);
        renewed[0..32].* = old[0..32].*;
        renewed[32..168].* = (try identity.Certificate.issue(user, cert.device, expires)).encode();
        try keys.writePrivate(a, io, args[3], &renewed);
        try out.writeAll("Renewed device certificate; device revocation still applies.\n");
        return;
    }
    if (args.len != 4) return error.InvalidPeerArguments;
    const password = try keys.readPrivate(a, io, args[2]);
    defer @memset(password, 0);
    if (std.mem.eql(u8, args[0], "identity-backup")) {
        const key = try keys.readKey(a, io, args[1]);
        var seed = key.secret_key.seed();
        defer @memset(&seed, 0);
        var salt: [16]u8 = undefined;
        var nonce: [24]u8 = undefined;
        try io.randomSecure(&salt);
        try io.randomSecure(&nonce);
        const bytes = try seal(a, io, seed, password, salt, nonce);
        try keys.writePrivate(a, io, args[3], &bytes);
        try out.writeAll("Encrypted identity backup created.\n");
    } else {
        const bytes = try keys.readPrivate(a, io, args[1]);
        var seed = try unseal(a, io, bytes, password);
        defer @memset(&seed, 0);
        try keys.writePrivate(a, io, args[3], &seed);
        try out.print("Restored user: {s}\n", .{std.fmt.bytesToHex((try identity.KeyPair.generateDeterministic(seed)).public_key.toBytes(), .lower)});
    }
}

pub fn repositoryCommand(a: A, io: std.Io, db: *db_mod.RepoDb, path: []const u8, args: []const []const u8, out: *std.Io.Writer) !void {
    if (std.mem.eql(u8, args[0], "backup")) {
        if (args.len != 2) return error.InvalidPeerArguments;
        _ = try db.verifyIntegrity();
        try (sm.Store{ .db = db, .allocator = a }).verifyEvents();
        const payload = try db.serializeToBytesCompact(a);
        var bytes: p.Encoder = .{ .allocator = a, .limit = 512 * 1024 * 1024 };
        try bytes.fixed("ZVCBAK01");
        try bytes.fixed(&p.hash(payload));
        try bytes.fixed(payload);
        try keys.writePrivate(a, io, args[1], bytes.data.items);
        try out.print("Verified backup: {s} ({s})\n", .{ args[1], std.fmt.bytesToHex(p.hash(payload), .lower) });
    } else if (std.mem.eql(u8, args[0], "recover") or std.mem.eql(u8, args[0], "activate-handover")) {
        const handover = std.mem.eql(u8, args[0], "activate-handover");
        const n: usize = if (handover) 4 else 3;
        if (args.len != n or !std.mem.eql(u8, args[n - 1], "--security-current")) return error.InvalidPeerArguments;
        const owner = try keys.readKey(a, io, args[1]);
        if (!p.eql(owner.public_key.toBytes(), try adapter.ownerId(db))) return error.NotProjectOwner;
        if (db.getConfig("p2p.restored_pending") == null) return error.NotRestoredRepository;
        if (db.getConfig("p2p.restore_was_readonly") != null) return error.ReadOnlyReplica;
        if (handover) {
            if (!std.mem.eql(u8, db.getConfig("p2p.fenced") orelse return error.NoHandoverFence, args[2])) return error.WrongHandoverFence;
            try db.setConfig("p2p.handover_activated", args[2]);
            _ = db.unsetConfig("p2p.fenced");
            _ = db.unsetConfig("p2p.fresh_until");
        } else if (db.getConfig("p2p.fenced") != null) return error.HandoverActivationRequired;
        _ = db.unsetConfig("p2p.restored_pending");
        _ = db.unsetConfig("p2p.readonly");
        try db.saveToFile(io, path);
        try out.writeAll("Recovered authority enabled with current security policy.\n");
    } else if (std.mem.eql(u8, args[0], "owner-rotate")) {
        if (args.len != 3) return error.InvalidPeerArguments;
        if (db.getConfig("p2p.readonly") != null or db.getConfig("p2p.restored_pending") != null or db.getConfig("p2p.fenced") != null) {
            return error.ReadOnlyReplica;
        }
        const old = try keys.readKey(a, io, args[1]);
        const next = try keys.readKey(a, io, args[2]);
        if (!p.eql(old.public_key.toBytes(), try adapter.ownerId(db))) return error.NotProjectOwner;
        if (p.eql(old.public_key.toBytes(), next.public_key.toBytes())) return error.SameOwner;
        const next_hex = try p.hex(a, &next.public_key.toBytes());
        if (db.getConfig(try std.fmt.allocPrint(a, "p2p.revoke.user.{s}", .{next_hex})) != null) return error.NewOwnerRevoked;
        const s: sm.Store = .{ .db = db, .allocator = a };
        const message = try std.fmt.allocPrint(a, "ZVCROT01:{s}:{s}:{s}:{d}", .{ try p.hex(a, &try adapter.projectId(db)), try p.hex(a, &old.public_key.toBytes()), next_hex, try s.sequence() + 1 });
        const old_signature = (try old.sign(message, null)).toBytes();
        const new_signature = (try next.sign(message, null)).toBytes();
        var old_linked: std.ArrayList(p.Hash) = .empty;
        var revoked_users: std.ArrayList(p.Hash) = .empty;
        var to_remove: std.ArrayList([]const u8) = .empty;
        for (db.configs.items) |cfg| {
            if (std.mem.startsWith(u8, cfg.name, "p2p.owner_key.")) {
                try old_linked.append(a, try p.parseHash(cfg.name["p2p.owner_key.".len..]));
                try to_remove.append(a, try a.dupe(u8, cfg.name));
            } else if (std.mem.startsWith(u8, cfg.name, "p2p.server_grant.")) {
                try to_remove.append(a, try a.dupe(u8, cfg.name));
            } else if (std.mem.startsWith(u8, cfg.name, "p2p.revoke.user.")) {
                try revoked_users.append(a, try p.parseHash(cfg.name["p2p.revoke.user.".len..]));
            }
        }
        var grant_keys: std.ArrayList([]const u8) = .empty;
        var grant_vals: std.ArrayList([]const u8) = .empty;
        for (db.configs.items) |cfg| if (std.mem.startsWith(u8, cfg.name, "p2p.grant.")) {
            try grant_keys.append(a, try a.dupe(u8, cfg.name));
            try grant_vals.append(a, try a.dupe(u8, cfg.path));
        };
        for (grant_keys.items, grant_vals.items) |gkey, gval| {
            var g = try policy.Grant.decode(try p.unhex(a, gval));
            var verified_ok = false;
            if (g.verify(a, old.public_key.toBytes())) |_| {
                verified_ok = true;
            } else |_| {
                for (old_linked.items) |ok| {
                    if (g.verify(a, ok)) |_| {
                        verified_ok = true;
                        break;
                    } else |_| {}
                }
            }
            if (!verified_ok) {
                var was_revoked = false;
                for (revoked_users.items) |ru| {
                    if (g.verify(a, ru)) |_| {
                        was_revoked = true;
                        break;
                    } else |_| {}
                }
                if (!was_revoked) return error.SignatureVerificationFailed;
                _ = db.unsetConfig(gkey);
                continue;
            }
            try g.sign(a, next);
            try db.setConfig(gkey, try p.hex(a, try g.encode(a)));
        }
        for (to_remove.items) |k| _ = db.unsetConfig(k);
        try db.setConfig("p2p.owner", next_hex);
        try db.setConfig(try std.fmt.allocPrint(a, "p2p.revoke.user.{s}", .{try p.hex(a, &old.public_key.toBytes())}), "1");
        for (old_linked.items) |ok| {
            try db.setConfig(try std.fmt.allocPrint(a, "p2p.revoke.user.{s}", .{try p.hex(a, &ok)}), "1");
        }
        // Outstanding invites were signed by the old owner; explicitly invalidate them.
        for (try s.list(t.Invite, "invite")) |invite| {
            var v = invite;
            v.used = true;
            try s.put("invite", v.id, v);
        }
        _ = try s.append(try p.hex(a, &old.public_key.toBytes()), "", db_mod.currentUnixTimestampSec(), .owner_rotate, "owner", "project", true, try sm.json(a, .{ .message = message, .old_signature = old_signature, .new_signature = new_signature }), try p.hex(a, &p.hash(message)));
        try db.saveToFile(io, path);
        try out.print("Project owner rotated to {s}; old owner revoked.\n", .{next_hex});
    } else if (std.mem.eql(u8, args[0], "fork")) {
        if (args.len != 3) return error.InvalidPeerArguments;
        const owner = try keys.readKey(a, io, args[1]);
        var forked = try db_mod.RepoDb.deserializeFromBytes(a, try db.serializeToBytes(a));
        defer forked.deinit();
        try forked.prepareAsFreshClone(".", "");
        var project: p.Hash = undefined;
        try io.randomSecure(&project);
        try adapter.initialize(&forked, project, owner.public_key.toBytes());
        const origin = try sm.json(a, .{ .project = db.getConfig("p2p.project") orelse "", .event_tip = db.getConfig("collab.tip") orelse "", .new_project = try p.hex(a, &project) });
        const signature = (try owner.sign(origin, null)).toBytes();
        try forked.setConfig("collab.origin", try sm.json(a, .{ .record = origin, .signature = signature }));
        try install(a, io, try forked.serializeToBytes(a), args[2], false);
        try out.print("Independent project: {s}; published history retained, source unchanged.\n", .{std.fmt.bytesToHex(project, .lower)});
    } else return error.UnknownPeerCommand;
}
fn rebasePaths(a: A, records: []db_mod.WorktreeRecord, root: []const u8) !void {
    for (records) |*wt| {
        const path = if (wt.id == 0) try a.dupe(u8, root) else try std.fmt.allocPrint(a, "{s}/recovered/worktree-{d}", .{ root, wt.id });
        a.free(wt.fs_path);
        wt.fs_path = path;
        wt.is_open = wt.id == 0;
    }
}
pub fn install(a: A, io: std.Io, bytes: []const u8, directory: []const u8, restored: bool) !void {
    var db = try db_mod.RepoDb.deserializeFromBytes(a, bytes);
    defer db.deinit();
    _ = try db.verifyIntegrity();
    try (sm.Store{ .db = &db, .allocator = a }).verifyEvents();
    try std.Io.Dir.cwd().createDir(io, directory, .default_dir);
    errdefer std.Io.Dir.cwd().deleteTree(io, directory) catch {};
    const root = try std.Io.Dir.cwd().realPathFileAlloc(io, directory, a);
    try rebasePaths(a, db.worktrees.items, root);
    for (db.oplog.items) |*entry| try rebasePaths(a, entry.worktrees.items, root);
    for (db.redo_stack.items) |*entry| try rebasePaths(a, entry.worktrees.items, root);
    for (db.stat_cache.items) |*item| item.deinit(a);
    db.stat_cache.clearRetainingCapacity();
    for (try (sm.Store{ .db = &db, .allocator = a }).list(t.Transfer, "transfer")) |v| {
        var closed = v;
        if (!closed.finished) closed.cancelled = true;
        closed.finished = true;
        try (sm.Store{ .db = &db, .allocator = a }).put("transfer", v.id, closed);
    }
    // Staging files are outside a DB backup. Never resurrect journals that
    // claim those missing files are available in the restored directory.
    var config_index: usize = 0;
    while (config_index < db.configs.items.len) {
        const name = db.configs.items[config_index].name;
        if (std.mem.startsWith(u8, name, "local.pending.")) _ = db.unsetConfig(name) else config_index += 1;
    }
    if (restored) {
        if (db.getConfig("p2p.readonly") != null) try db.setConfig("p2p.restore_was_readonly", "1");
        try db.setConfig("p2p.readonly", "1");
        try db.setConfig("p2p.restored_pending", "1");
    }
    try db.setConfig("local.install.hash", try p.hex(a, &p.hash(bytes)));
    const vcs = try std.fmt.allocPrint(a, "{s}/.vcs", .{root});
    try std.Io.Dir.cwd().createDirPath(io, vcs);
    try db.saveToFile(io, try std.fmt.allocPrint(a, "{s}/db.vcs", .{vcs}));
    try materializer.materializeWorktreeToDir(a, io, &db, 0, root);
}
pub fn restore(a: A, io: std.Io, args: []const []const u8, out: *std.Io.Writer) !void {
    if (args.len != 3) return error.InvalidPeerArguments;
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, args[1], a, .limited(512 * 1024 * 1024 + 1));
    if (bytes.len < 40 or !std.mem.eql(u8, bytes[0..8], "ZVCBAK01") or !p.eql(bytes[8..40].*, p.hash(bytes[40..]))) return error.InvalidBackup;
    try install(a, io, bytes[40..], args[2], true);
    try out.writeAll("Restored into new directory. Authority remains read-only until owner recovery.\n");
}
pub fn transferGc(a: A, io: std.Io, db: *db_mod.RepoDb, path: []const u8, out: *std.Io.Writer) !void {
    const s: sm.Store = .{ .db = db, .allocator = a };
    const now = db_mod.currentUnixTimestampSec();
    var keep: std.StringHashMap(void) = .init(a);
    defer keep.deinit();
    var pruned_meta: usize = 0;
    for (try s.list(t.Transfer, "transfer")) |v| {
        if (!v.finished and v.expires >= now) {
            try keep.put(try std.fmt.allocPrint(a, "{s}.transfer-{s}-{s}-{s}", .{ std.fs.path.basename(path), v.device, v.id, v.hash }), {});
        } else {
            const k = try std.fmt.allocPrint(a, "collab.transfer.{s}", .{v.id});
            if (db.unsetConfig(k)) pruned_meta += 1;
        }
    }
    if (pruned_meta > 0) try db.saveToFile(io, path);
    for (db.configs.items) |cfg| if (std.mem.startsWith(u8, cfg.name, "local.pending.")) {
        const suffix = cfg.name["local.pending.".len..];
        _ = p.parseHash(suffix) catch continue;
        try keep.put(try std.fmt.allocPrint(a, "{s}.pending-{s}", .{ std.fs.path.basename(path), suffix }), {});
    };
    const parent = std.fs.path.dirname(path) orelse ".";
    var dir = try std.Io.Dir.cwd().openDir(io, parent, .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    var removed: usize = 0;
    const prefix = try std.fmt.allocPrint(a, "{s}.transfer-", .{std.fs.path.basename(path)});
    const pending_prefix = try std.fmt.allocPrint(a, "{s}.pending-", .{std.fs.path.basename(path)});
    while (try it.next(io)) |entry| if (entry.kind == .file and (std.mem.startsWith(u8, entry.name, prefix) or std.mem.startsWith(u8, entry.name, pending_prefix)) and !keep.contains(entry.name)) {
        try dir.deleteFile(io, entry.name);
        removed += 1;
    };
    try out.print("Removed {d} finished, expired or orphaned staging files.\n", .{removed});
}
