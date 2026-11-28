//! Reachability-limited export and bounded validation. Never deserialize a remote RepoDb.
const std = @import("std");
const db_mod = @import("../storage/repo_db.zig");
const algebra = @import("../algebra/tree_sum.zig");
const p = @import("protocol.zig");
const A = std.mem.Allocator;
pub const Bundle = struct { db: db_mod.RepoDb, head: db_mod.CommitId, head_hash: p.Hash };
pub const max_bundle = 64 * 1024 * 1024;

pub fn headHash(a: A, db: *const db_mod.RepoDb, cid: db_mod.CommitId) !p.Hash {
    if (cid >= db.commits.items.len) return error.InvalidRevision;
    const hashes = try db.computeAllCommitStructuralHashes(a);
    defer a.free(hashes);
    return hashes[cid];
}

/// Build a fresh trusted prerequisite store from explicitly readable published
/// roots. Never let a remote hash alone select an orphan or private local commit.
pub fn selectHeads(a: A, source: *const db_mod.RepoDb, roots: []const u32) !db_mod.RepoDb {
    var dst = try db_mod.RepoDb.initNew(a, ".");
    errdefer dst.deinit();
    const selected = try a.alloc(bool, source.commits.items.len);
    defer a.free(selected);
    @memset(selected, false);
    for (roots) |cid| {
        if (cid >= selected.len) return error.InvalidRevision;
        selected[cid] = true;
    }
    var i = selected.len;
    while (i > 0) {
        i -= 1;
        if (!selected[i]) continue;
        const c = source.commits.items[i];
        for ([_]?u32{ c.parent1, c.parent2 }) |parent| if (parent) |pid| {
            if (pid >= i) return error.InvalidAncestry;
            selected[pid] = true;
        };
    }
    const mapping = try a.alloc(u32, selected.len);
    defer a.free(mapping);
    mapping[0] = 0;
    for (source.commits.items[1..], 1..) |c, cid| {
        if (!selected[cid]) continue;
        const tree = try source.getTree(c.root_tree_id);
        for (tree.entries.items) |entry| for (entry.sum.terms.items) |term| {
            if (!p.eql(term.hash, algebra.ABSENT_HASH) and dst.getBlob(term.hash) == null)
                _ = try dst.putBlob(source.getBlob(term.hash) orelse return error.MissingArtifactBlob);
        };
        const copied = try tree.clone(a);
        const tid = try dst.internTreeOwned(copied);
        mapping[cid] = try dst.appendCommitWithTimestampAndTz(if (c.parent1) |pid| mapping[pid] else null, if (c.parent2) |pid| mapping[pid] else null, tid, c.author, c.message, c.timestamp_sec, c.tz_offset_min);
    }
    return dst;
}

pub fn exportHead(a: A, db: *const db_mod.RepoDb, head: db_mod.CommitId) ![]u8 {
    return exportMissing(a, db, head, &.{});
}
/// Only omit ancestor closures the receiver claims to have. The decoder still
/// requires their exact content hashes in its own trusted database.
pub fn exportMissing(a: A, db: *const db_mod.RepoDb, head: db_mod.CommitId, known: []const []const u8) ![]u8 {
    if (head >= db.commits.items.len) return error.InvalidRevision;
    const reachable = try a.alloc(bool, db.commits.items.len);
    defer a.free(reachable);
    @memset(reachable, false);
    reachable[head] = true;
    var i = db.commits.items.len;
    while (i > 0) {
        i -= 1;
        if (!reachable[i]) continue;
        const c = db.commits.items[i];
        for ([_]?u32{ c.parent1, c.parent2 }) |parent| if (parent) |pid| {
            if (pid >= i) return error.InvalidAncestry;
            reachable[pid] = true;
        };
    }
    const hashes = try db.computeAllCommitStructuralHashes(a);
    defer a.free(hashes);
    const omitted = try a.alloc(bool, hashes.len);
    defer a.free(omitted);
    @memset(omitted, false);
    var bases: std.ArrayList(p.Hash) = .empty;
    defer bases.deinit(a);
    {
        if (known.len > 256) return error.TooManyPrerequisites;
        for (known) |value| {
            const wanted = try p.parseHash(value);
            for (hashes, 0..) |h, cid| if (reachable[cid] and p.eql(wanted, h) and !omitted[cid]) {
                omitted[cid] = true;
                try bases.append(a, h);
                break;
            };
        }
        std.mem.sort(p.Hash, bases.items, {}, struct {
            fn less(_: void, x: p.Hash, y: p.Hash) bool {
                return std.mem.order(u8, &x, &y) == .lt;
            }
        }.less);
        var index = hashes.len;
        while (index > 0) {
            index -= 1;
            if (!omitted[index]) continue;
            const c = db.commits.items[index];
            if (c.parent1) |pid| omitted[pid] = true;
            if (c.parent2) |pid| omitted[pid] = true;
        }
    }
    // Native history can contain two records with the same content identity
    // (for example, identical commits made after undo). Send one wire identity.
    var omitted_hashes: std.AutoHashMap(p.Hash, void) = .init(a);
    defer omitted_hashes.deinit();
    for (omitted, 0..) |yes, cid| if (yes) try omitted_hashes.put(hashes[cid], {});
    var seen: std.AutoHashMap(p.Hash, void) = .init(a);
    defer seen.deinit();
    for (reachable, 0..) |yes, cid| {
        if (!yes) continue;
        if (omitted_hashes.contains(hashes[cid])) omitted[cid] = true;
        if (seen.contains(hashes[cid])) reachable[cid] = false else try seen.put(hashes[cid], {});
    }
    var count: u32 = 0;
    for (reachable, 0..) |yes, cid| if (yes and cid != 0 and !omitted[cid]) {
        count += 1;
    };
    if (count > p.max_objects) return error.TooManyObjects;
    var e: p.Encoder = .{ .allocator = a, .limit = max_bundle };
    errdefer e.deinit();
    try e.fixed("ZVCOBJ02");
    try e.fixed(&hashes[head]);
    try e.int(u32, @intCast(bases.items.len));
    for (bases.items) |base| try e.fixed(&base);
    try e.int(u32, count);
    var budget: usize = p.max_objects;
    for (db.commits.items, 0..) |c, cid| {
        if (cid == 0 or !reachable[cid] or omitted[cid]) continue;
        try e.fixed(&hashes[cid]);
        try e.fixed(if (c.parent1) |pid| &hashes[pid] else &algebra.ABSENT_HASH);
        try e.fixed(if (c.parent2) |pid| &hashes[pid] else &algebra.ABSENT_HASH);
        try e.bytes(c.author);
        try e.bytes(c.message);
        try e.int(i64, c.timestamp_sec);
        try e.int(i16, c.tz_offset_min);
        const tree = try db.getTree(c.root_tree_id);
        try e.int(u32, @intCast(tree.entries.items.len));
        for (tree.entries.items) |entry| {
            if (budget == 0) return error.TooManyObjects;
            budget -= 1;
            try e.bytes(entry.path);
            try e.int(u32, @backingInt(entry.mode));
            try e.int(u32, @intCast(entry.sum.terms.items.len));
            for (entry.sum.terms.items) |term| {
                if (budget == 0) return error.TooManyObjects;
                budget -= 1;
                try e.int(i32, term.coeff);
                try e.fixed(&term.hash);
                if (!p.eql(term.hash, algebra.ABSENT_HASH)) try e.bytes(db.getBlob(term.hash) orelse return error.MissingArtifactBlob);
            }
        }
    }
    return e.owned();
}

pub fn decode(a: A, bytes: []const u8) !Bundle {
    return decodeWithBase(a, bytes, null);
}
pub fn decodeWithBase(a: A, bytes: []const u8, trusted: ?*const db_mod.RepoDb) !Bundle {
    if (bytes.len > max_bundle) return error.FrameTooLarge;
    var d: p.Decoder = .{ .data = bytes };
    if (!std.mem.eql(u8, try d.fixed(8), "ZVCOBJ02")) return error.InvalidBundle;
    const head = try d.array(32);
    var bases: std.ArrayList([]const u8) = .empty;
    defer {
        for (bases.items) |base| a.free(base);
        bases.deinit(a);
    }
    {
        const n = try d.int(u32);
        if (n > 256) return error.TooManyPrerequisites;
        for (0..n) |_| {
            const text = try p.hex(a, &try d.array(32));
            errdefer a.free(text);
            try bases.append(a, text);
        }
    }
    const count = try d.int(u32);
    if (count > p.max_objects) return error.TooManyObjects;
    var db = if (trusted) |base| blk: {
        const snapshot = try base.serializeToBytes(a);
        defer a.free(snapshot);
        break :blk try db_mod.RepoDb.deserializeFromBytes(a, snapshot);
    } else try db_mod.RepoDb.initNew(a, ".");
    errdefer db.deinit();
    var ids: std.AutoHashMap(p.Hash, u32) = .init(a);
    defer ids.deinit();
    try ids.put(algebra.ABSENT_HASH, 0);
    {
        const existing = try db.computeAllCommitStructuralHashes(a);
        defer a.free(existing);
        for (existing, 0..) |h, cid| try ids.put(h, @intCast(cid));
        for (bases.items) |base| if (!ids.contains(try p.parseHash(base))) return error.MissingPrerequisite;
    }
    var received: std.AutoHashMap(p.Hash, void) = .init(a);
    defer received.deinit();
    var budget: usize = p.max_objects;
    for (0..count) |_| {
        const claimed = try d.array(32);
        if (received.contains(claimed)) return error.DuplicateCommit;
        try received.put(claimed, {});
        const p1 = try d.array(32);
        const p2 = try d.array(32);
        const parent1 = ids.get(p1) orelse return error.InvalidAncestry;
        const parent2 = ids.get(p2) orelse return error.InvalidAncestry;
        const author = try d.bytes(4096);
        const message = try d.bytes(1024 * 1024);
        const timestamp = try d.int(i64);
        const tz = try d.int(i16);
        const entries = try d.int(u32);
        if (entries > budget) return error.TooManyObjects;
        var tree: algebra.TreeManifest = .{};
        errdefer tree.deinit(a);
        var previous_path: []const u8 = "";
        for (0..entries) |_| {
            if (budget == 0) return error.TooManyObjects;
            budget -= 1;
            const path = try d.bytes(4096);
            if (!algebra.isValidNormalizedPath(path) or std.mem.order(u8, previous_path, path) != .lt) return error.InvalidPath;
            previous_path = path;
            const mode = std.enums.fromInt(algebra.FileMode, try d.int(u32)) orelse return error.InvalidFileMode;
            const terms = try d.int(u32);
            if (terms == 0 or terms > budget) return error.TooManyObjects;
            var sum: algebra.PathSum = .{};
            errdefer sum.deinit(a);
            var previous_hash: ?p.Hash = null;
            for (0..terms) |_| {
                budget -= 1;
                const coeff = try d.int(i32);
                const hash = try d.array(32);
                if (coeff == 0 or @abs(coeff) > 1000) return error.InvalidCoefficient;
                if (previous_hash) |prev| if (std.mem.order(u8, &prev, &hash) != .lt) return error.NonCanonicalTree;
                previous_hash = hash;
                if (!p.eql(hash, algebra.ABSENT_HASH)) {
                    const blob = try d.bytes(max_bundle);
                    if (!p.eql(p.hash(blob), hash)) return error.HashMismatch;
                    const diff3 = @import("../algebra/diff3_anchors.zig");
                    if (diff3.hasConflictMarkers(blob) or diff3.hasInternalVcsConflictMarkers(blob)) {
                        return error.ConflictMarkersInBlobStore;
                    }
                    _ = try db.putBlob(blob);
                }
                try sum.addTermRaw(a, hash, coeff);
            }
            if (sum.sumCoefficients() != 1 or sum.isAbsentClean()) return error.InvalidCoefficient;
            const owned_sum = sum;
            sum = .{};
            try tree.setPathSumWithModeOwned(a, path, owned_sum, mode);
        }
        const owned_tree = tree;
        tree = .{};
        const tid = try db.internTreeOwned(owned_tree);
        // Validate wire metadata in an isolated record even if the receiver has
        // this content identity. Final import preserves the receiver's old row.
        const cid = try db.appendCommitWithTimestampAndTz(if (p.eql(p1, algebra.ABSENT_HASH)) 0 else parent1, if (p.eql(p2, algebra.ABSENT_HASH)) null else parent2, tid, author, message, timestamp, tz);
        const actual = db_mod.RepoDb.computeCommitContentHash(p1, p2, db.tree_hashes.items[tid], author, message);
        if (!p.eql(actual, claimed)) return error.HashMismatch;
        try ids.put(claimed, cid);
    }
    try d.end();
    const cid = ids.get(head) orelse return error.MissingHead;
    // No unattached records: even a signed contributor cannot inject unrelated history.
    const canonical = try exportMissing(a, &db, cid, bases.items);
    defer a.free(canonical);
    if (!std.mem.eql(u8, canonical, bytes)) return error.NonCanonicalBundle;
    return .{ .db = db, .head = cid, .head_hash = head };
}

/// Import validated reachable records, preserving every existing record, including timestamps.
pub fn importInto(a: A, dst: *db_mod.RepoDb, bundle: *const Bundle) !u32 {
    const hashes = try dst.computeAllCommitStructuralHashes(a);
    defer a.free(hashes);
    var ids: std.AutoHashMap(p.Hash, u32) = .init(a);
    defer ids.deinit();
    for (hashes, 0..) |h, cid| try ids.put(h, @intCast(cid));
    const source_hashes = try bundle.db.computeAllCommitStructuralHashes(a);
    defer a.free(source_hashes);
    const mapping = try a.alloc(u32, source_hashes.len);
    defer a.free(mapping);
    mapping[0] = 0;
    const dst_rc = try dst.ensureBlobIndexPopulated();
    for (bundle.db.blobs.items, 0..) |blob, b_idx| {
        if (!dst_rc.blob_index.contains(blob.hash)) {
            const raw_bytes = try bundle.db.getBlobByIndexChecked(@intCast(b_idx));
            _ = try dst.putBlob(raw_bytes);
        }
    }
    for (bundle.db.commits.items[1..], 1..) |c, cid| {
        if (ids.get(source_hashes[cid])) |existing| {
            mapping[cid] = existing;
            continue;
        }
        const tree = try (try bundle.db.getTree(c.root_tree_id)).clone(dst.allocator);
        const tid = try dst.internTreeOwned(tree);
        const id = try dst.appendCommitWithTimestampAndTz(if (c.parent1) |pid| mapping[pid] else null, if (c.parent2) |pid| mapping[pid] else null, tid, c.author, c.message, c.timestamp_sec, c.tz_offset_min);
        try ids.put(source_hashes[cid], id);
        mapping[cid] = id;
    }
    return mapping[bundle.head];
}

test "published export excludes drafts and unrelated commits; validation detects corruption" {
    const a = std.testing.allocator;
    var db = try db_mod.RepoDb.initNew(a, ".");
    defer db.deinit();
    try db.editFile(0, "published.txt", "public");
    const head = try db.commitWorktree(0, "test", "published");
    try db.editFile(0, "secret.txt", "private draft");
    const bytes = try exportHead(a, &db, head);
    defer a.free(bytes);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "private draft") == null);
    var decoded = try decode(a, bytes);
    defer decoded.db.deinit();
    try std.testing.expect(p.eql(db.computeCommitStructuralHash(head), decoded.db.computeCommitStructuralHash(decoded.head)));
    bytes[bytes.len - 1] ^= 1;
    try std.testing.expectError(error.HashMismatch, decode(a, bytes));
}

test "object validation releases every allocation when interrupted by OOM" {
    const a = std.testing.allocator;
    var db = try db_mod.RepoDb.initNew(a, ".");
    defer db.deinit();
    try db.editFile(0, "file.txt", "data");
    const head = try db.commitWorktree(0, "peer", "change");
    const bytes = try exportHead(a, &db, head);
    defer a.free(bytes);
    const NoRemap = struct {
        backing: A,
        fn allocator(self: *@This()) A {
            return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = A.noResize, .remap = A.noRemap, .free = free } };
        }
        fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.backing.rawAlloc(len, alignment, ra);
        }
        fn free(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, ra: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.backing.rawFree(buf, alignment, ra);
        }
    };
    const Harness = struct {
        fn run(allocator: A, data: []const u8) !void {
            var bundle = try decode(allocator, data);
            defer bundle.db.deinit();
        }
    };
    var det: NoRemap = .{ .backing = a };
    try std.testing.checkAllAllocationFailures(det.allocator(), Harness.run, .{bytes});
}

test "shared-parent DAG validation is topological rather than recursively exponential" {
    const a = std.testing.allocator;
    var db = try db_mod.RepoDb.initNew(a, ".");
    defer db.deinit();
    var head: u32 = 0;
    for (0..512) |_| head = try db.appendCommitWithTimestampAndTz(head, head, 0, "peer", "shared parents", 1, 0);
    const expected = try headHash(a, &db, head);
    const bytes = try exportHead(a, &db, head);
    defer a.free(bytes);
    var bundle = try decode(a, bytes);
    defer bundle.db.deinit();
    try std.testing.expect(p.eql(expected, bundle.head_hash));
    try std.testing.expectEqual(@as(usize, 513), bundle.db.commits.items.len);
}
