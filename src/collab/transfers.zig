//! Bounded resumable staging. Files are never canonical until full validation + CAS.
const std = @import("std");
const p = @import("../p2p/protocol.zig");
const objects = @import("../p2p/objects.zig");
const Context = @import("service.zig").Context;
const t = @import("types.zig");
const sm = @import("store.zig");
pub const chunk_size = 64 * 1024;
const lifetime = 86400;

fn staging(ctx: Context, value: t.Transfer) ![]u8 {
    const path = ctx.path orelse return error.StagingRequiresRepositoryPath;
    return std.fmt.allocPrint(ctx.allocator, "{s}.transfer-{s}-{s}-{s}", .{ path, value.device, value.id, value.hash });
}
fn quota(ctx: Context) !void {
    var active: usize = 0;
    var bytes: u64 = 0;
    for (try ctx.store().list(t.Transfer, "transfer")) |v| if (!v.finished and v.expires >= ctx.now) {
        active += 1;
        bytes += v.size;
        if (std.mem.eql(u8, v.device, try ctx.device())) return error.DeviceTransferAlreadyActive;
    };
    if (active >= 8 or bytes >= 256 * 1024 * 1024) return error.TransferQuotaExceeded;
}
fn owned(ctx: Context, id: []const u8) !t.Transfer {
    const value = (try ctx.store().get(t.Transfer, "transfer", id)) orelse return error.TransferNotFound;
    if (!std.mem.eql(u8, value.user, try ctx.user()) or !std.mem.eql(u8, value.device, try ctx.device())) return error.PermissionDenied;
    if (value.cancelled) return error.TransferCancelled;
    if (value.expires < ctx.now) return error.TransferExpired;
    if (value.download) try ctx.read(value.branch) else {
        if (ctx.db.getConfig("p2p.readonly") != null) return error.ReadOnlyReplica;
        if (ctx.db.getConfig("p2p.fenced") != null) return error.AuthorityFenced;
        try ctx.write(value.branch);
    }
    return value;
}
fn checkProposalBranchOwnership(ctx: Context, branch: []const u8) !void {
    if (!std.mem.startsWith(u8, branch, "proposals/")) return;
    if (ctx.policy.admin(ctx.proof.certificate, ctx.now)) return;
    const actor = try ctx.user();
    for (try ctx.store().list(t.Proposal, "proposal")) |p_val| {
        if (p_val.state == .open and
            std.mem.eql(u8, p_val.source, branch) and
            !std.mem.eql(u8, p_val.author, actor) and
            !ctx.allowed(p_val.target, true))
        {
            return error.PermissionDenied;
        }
    }
}
pub fn execute(ctx: Context, cmd: t.Command) ![]u8 {
    const a = ctx.allocator;
    const s = ctx.store();
    switch (cmd.action) {
        .transfer_begin, .download_begin, .snapshot_begin => {
            if (try s.get(t.Transfer, "transfer", cmd.id) != null) return error.TransferAlreadyExists;
            if (cmd.action == .snapshot_begin) return snapshot(ctx, cmd);
            const downloading = cmd.action == .download_begin;
            if (downloading) try ctx.read(cmd.target) else {
                try ctx.write(cmd.target);
                try checkProposalBranchOwnership(ctx, cmd.target);
            }
            try quota(ctx);
            var bytes: []const u8 = "";
            var value: t.Transfer = .{ .id = cmd.id, .user = try ctx.user(), .device = try ctx.device(), .branch = cmd.target, .expected = cmd.base, .proposed = cmd.head, .creating = cmd.creating, .hash = cmd.hash, .size = cmd.size, .expires = ctx.now + lifetime, .download = downloading, .known = cmd.known };
            if (downloading) {
                const bid = ctx.db.findBranchByName(cmd.target) orelse return error.BranchNotFound;
                var cid = ctx.db.branches.items[bid].head_commit;
                if (cmd.name.len != 0) {
                    const proposal = try ctx.proposal(cmd.name);
                    if (!std.mem.eql(u8, cmd.target, proposal.target)) return error.PermissionDenied;
                    // Opening a proposal deliberately shares this pinned revision with target readers.
                    cid = try ctx.commit(if (proposal.candidate.len != 0) proposal.candidate else proposal.head);
                }
                value.proposed = try p.hex(a, &try objects.headHash(a, ctx.db, cid));
                bytes = try objects.exportMissing(a, ctx.db, cid, cmd.known);
                value.hash = try p.hex(a, &p.hash(bytes));
                value.size = bytes.len;
            } else {
                _ = try p.parseHash(value.hash);
                _ = try p.parseHash(value.proposed);
                _ = try p.parseHash(value.expected);
                if (value.size == 0 or value.size > objects.max_bundle) return error.InvalidTransferSize;
            }
            const file = try std.Io.Dir.cwd().createFile(ctx.io, try staging(ctx, value), .{ .permissions = .fromMode(0o600) });
            defer file.close(ctx.io);
            try file.writeStreamingAll(ctx.io, bytes);
            try file.sync(ctx.io);
            try s.put("transfer", cmd.id, value);
            return sm.json(a, value);
        },
        .transfer_status => return sm.json(a, try owned(ctx, cmd.id)),
        .download_chunk => {
            const v = try owned(ctx, cmd.id);
            if (!v.download or v.finished or cmd.offset > v.size) return error.InvalidTransfer;
            const file = try std.Io.Dir.cwd().openFile(ctx.io, try staging(ctx, v), .{});
            defer file.close(ctx.io);
            const bytes = try a.alloc(u8, @intCast(@min(chunk_size, v.size - cmd.offset)));
            if (try file.readPositionalAll(ctx.io, bytes, cmd.offset) != bytes.len) return error.TruncatedTransfer;
            return sm.json(a, .{ .offset = cmd.offset, .data = try p.hex(a, bytes), .hash = try p.hex(a, &p.hash(bytes)), .size = v.size });
        },
        .transfer_chunk => {
            var v = try owned(ctx, cmd.id);
            if (v.download or v.finished or cmd.offset > v.offset) return error.InvalidTransferOffset;
            const bytes = try p.unhex(a, cmd.data);
            if (bytes.len == 0 or bytes.len > chunk_size or cmd.offset + bytes.len > v.size) return error.InvalidTransferSize;
            if (cmd.offset == v.offset and bytes.len != chunk_size and cmd.offset + bytes.len != v.size) return error.InvalidTransferSize;
            if (!p.eql(p.hash(bytes), try p.parseHash(cmd.hash))) return error.HashMismatch;
            const file = try std.Io.Dir.cwd().openFile(ctx.io, try staging(ctx, v), .{ .mode = .read_write });
            defer file.close(ctx.io);
            // A retry may follow a file write whose database transaction was lost.
            // Overwrite the same committed offset, then sync before advancing metadata.
            if (cmd.offset < v.offset) {
                if (cmd.offset + bytes.len > v.offset) return error.InvalidTransferOffset;
                const old = try a.alloc(u8, bytes.len);
                if (try file.readPositionalAll(ctx.io, old, cmd.offset) != old.len or !std.mem.eql(u8, old, bytes)) return error.ChunkCollision;
            } else {
                try file.writePositionalAll(ctx.io, bytes, cmd.offset);
                try file.sync(ctx.io);
                v.offset += bytes.len;
                try s.put("transfer", cmd.id, v);
            }
            return sm.json(a, .{ .offset = v.offset, .size = v.size });
        },
        .transfer_finish => {
            var v = try owned(ctx, cmd.id);
            if (v.finished) return sm.json(a, v);
            if (v.download) {
                v.finished = true;
                try s.put("transfer", cmd.id, v);
                return sm.json(a, v);
            }
            if (v.offset != v.size) return error.IncompleteTransfer;
            try sm.requireDirectWrite(a, ctx.db, v.branch);
            try checkProposalBranchOwnership(ctx, v.branch);
            const bytes = try std.Io.Dir.cwd().readFileAlloc(ctx.io, try staging(ctx, v), a, .limited(objects.max_bundle + 1));
            if (bytes.len != v.size or !p.eql(p.hash(bytes), try p.parseHash(v.hash))) return error.HashMismatch;
            const bid = ctx.db.findBranchByName(v.branch);
            const expected = if (bid) |b| ctx.db.branches.items[b].head_commit else null;
            if ((v.creating and expected != null) or (!v.creating and expected == null)) return error.StaleHead;
            if (!p.eql(if (expected) |c| try objects.headHash(a, ctx.db, c) else @as(p.Hash, @splat(0)), try p.parseHash(v.expected))) return error.StaleHead;
            var readable = try ctx.readableBase();
            defer readable.deinit();
            var batch = try objects.decodeWithBase(a, bytes, &readable);
            defer batch.db.deinit();
            if (!p.eql(batch.head_hash, try p.parseHash(v.proposed))) return error.HashMismatch;
            const cid = try objects.importInto(a, ctx.db, &batch);
            // Authorization and expiry checked again immediately before publication.
            const now = if (ctx.path != null) @import("../storage/repo_db.zig").currentUnixTimestampSec() else ctx.now;
            var request = ctx.request;
            request.operation = .publish;
            request.branch = v.branch;
            if (!ctx.policy.allowed(ctx.proof.certificate, request, now)) return error.PermissionDenied;
            if (!try ctx.db.compareAndSwapBranchHead(v.branch, expected, cid)) return error.StaleHead;
            v.finished = true;
            try s.put("transfer", cmd.id, v);
            try ctx.event(cmd, cmd.id, v.branch, false, .{ .head = v.proposed });
            return sm.json(a, v);
        },
        .transfer_cancel => {
            var v = try owned(ctx, cmd.id);
            if (v.finished) return sm.json(a, v);
            v.finished = true;
            v.cancelled = true;
            try s.put("transfer", cmd.id, v);
            // File cleanup is explicit after the DB commit (peer transfer-gc).
            return sm.json(a, v);
        },
        else => return error.InvalidTransfer,
    }
}
fn snapshot(ctx: Context, cmd: t.Command) ![]u8 {
    // Seed snapshots contain published artifacts + policy, never source working state.
    try ctx.admin();
    try quota(ctx);
    const RepoDb = @import("../storage/repo_db.zig").RepoDb;
    var replica = try RepoDb.initNew(ctx.allocator, ".");
    defer replica.deinit();
    for (ctx.db.branches.items) |branch| {
        if (std.mem.startsWith(u8, branch.name, "peers/")) continue;
        const bytes = try objects.exportHead(ctx.allocator, ctx.db, branch.head_commit);
        var bundle = try objects.decode(ctx.allocator, bytes);
        defer bundle.db.deinit();
        const cid = try objects.importInto(ctx.allocator, &replica, &bundle);
        const old = if (replica.findBranchByName(branch.name)) |b| replica.branches.items[b].head_commit else null;
        _ = try replica.compareAndSwapBranchHead(branch.name, old, cid);
    }
    // Prepared proposal candidates are also explicitly published review artifacts.
    for (try ctx.store().list(t.Proposal, "proposal")) |proposal| {
        for ([_][]const u8{ proposal.head, proposal.candidate }) |hash| {
            if (hash.len == 0) continue;
            const bytes = try objects.exportHead(ctx.allocator, ctx.db, try ctx.commit(hash));
            var bundle = try objects.decode(ctx.allocator, bytes);
            defer bundle.db.deinit();
            _ = try objects.importInto(ctx.allocator, &replica, &bundle);
        }
    }
    try replica.prepareAsFreshClone(".", "");
    // Only public security policy is copied; no grants-in-waiting, receipts, drafts or local config.
    for (ctx.db.configs.items) |cfg| if (std.mem.eql(u8, cfg.name, "p2p.project") or std.mem.eql(u8, cfg.name, "p2p.owner") or std.mem.eql(u8, cfg.name, "p2p.visibility") or
        std.mem.startsWith(u8, cfg.name, "p2p.owner_key.") or std.mem.startsWith(u8, cfg.name, "p2p.server_grant.") or
        std.mem.startsWith(u8, cfg.name, "p2p.access.") or std.mem.startsWith(u8, cfg.name, "p2p.grant.") or std.mem.startsWith(u8, cfg.name, "p2p.revoke.")) try replica.setConfig(cfg.name, cfg.path);
    const rules = try ctx.projectPolicy();
    // Replicate collaboration state and its journal, excluding outstanding invites,
    // joins, receipts and transfers. Event bodies remain subject to normal read rules.
    for (ctx.db.configs.items) |cfg| {
        for ([_][]const u8{ "collab.proposal.", "collab.approval-", "collab.check-", "collab.task.", "collab.queue.", "collab.peer.", "collab.event." }) |prefix|
            if (std.mem.startsWith(u8, cfg.name, prefix)) {
                try replica.setConfig(cfg.name, cfg.path);
                break;
            };
        if (std.mem.eql(u8, cfg.name, "collab.sequence") or std.mem.eql(u8, cfg.name, "collab.tip")) try replica.setConfig(cfg.name, cfg.path);
    }
    try (sm.Store{ .db = &replica, .allocator = ctx.allocator }).put("policy", "project", rules);
    try replica.setConfig("p2p.readonly", "1");
    try replica.setConfig("p2p.fresh_until", try std.fmt.allocPrint(ctx.allocator, "{d}", .{@min(ctx.policy.fresh_until, ctx.now + rules.seed_lease_seconds)}));
    const bytes = try replica.serializeToBytes(ctx.allocator);
    if (bytes.len > objects.max_bundle) return error.InvalidTransferSize;
    const value: t.Transfer = .{ .id = cmd.id, .user = try ctx.user(), .device = try ctx.device(), .branch = "project", .expected = "", .proposed = "", .creating = false, .hash = try p.hex(ctx.allocator, &p.hash(bytes)), .size = bytes.len, .expires = ctx.now + lifetime, .download = true, .snapshot = true };
    const file = try std.Io.Dir.cwd().createFile(ctx.io, try staging(ctx, value), .{ .permissions = .fromMode(0o600) });
    defer file.close(ctx.io);
    try file.writeStreamingAll(ctx.io, bytes);
    try file.sync(ctx.io);
    try ctx.store().put("transfer", cmd.id, value);
    if (ctx.db.getConfig("p2p.fenced") == null) {
        try ctx.event(cmd, cmd.id, "project", true, .{ .hash = value.hash, .size = value.size });
    }
    return sm.json(ctx.allocator, value);
}
