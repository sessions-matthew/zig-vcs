//! Single-File Transactional Repository Database (`RepoDb`).
//!
//! Unifies the three architectural pillars from `ARCHITECTURE.md`:
//! 1. **Pillar 1 (Per-Branch Working State & Multi-Worktree Isolation)**:
//!    - Eliminates the staging area (`index`), `stash`, and detached `HEAD`.
//!    - Auto-saves uncommitted working-tree state per `(WorktreeId, BranchId)` in `drafts`.
//!    - Closing a worktree (`closeWorktree`) preserves all drafts and undo history inside the
//!      main repository database (fixing Fossil's `.fslckout` data loss on `close`).
//! 2. **Pillar 2 (First-Class Conflicts via Formal Sum of Trees `B + C - A`)**:
//!    - Merges and rebases compute `threeWayMergeTrees` (`B + C - A`) + Pierce anchor-separated
//!      hunk lifting (`mergeTextAnchorDiff3`).
//!    - Never writes `<<<<<<<` conflict markers into the artifact store and never halts mid-merge.
//! 3. **Pillar 3 (Single-File Transactional Oplog & Storage)**:
//!    - Strictly append-only `artifacts`, `trees`, and `commits` tables.
//!    - Every mutating command records an `OplogEntry` before modifying `(branches, worktrees, drafts)`,
//!      enabling single-step `undo` and `redo`.
//!    - Persists artifact rows and view records atomically in SQLite WAL with BLAKE3 record checksums.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const tree_sum = @import("../algebra/tree_sum.zig");
const diff3 = @import("../algebra/diff3_anchors.zig");
const delta = @import("delta.zig");

pub const ArtifactHash = tree_sum.ArtifactHash;
pub const ABSENT_HASH = tree_sum.ABSENT_HASH;
pub const PathSum = tree_sum.PathSum;
pub const FileMode = tree_sum.FileMode;
pub const TreeManifest = tree_sum.TreeManifest;

pub const TreeId = u32;
pub const CommitId = u32;
pub const BranchId = u32;
pub const WorktreeId = u32;

pub const MAGIC_HEADER_V2 = "ZIGVCS02";
pub const TREE_DELTA_FLAG: u32 = 0x8000_0000;

pub const ArtifactBlob = struct {
    hash: ArtifactHash,
    /// Payload resides in the pinned SQLite snapshot or transient import spool.
    stored: bool = false,
    /// Populated when `delta_base_idx == null` (depth-0 raw keyframe). Empty (`&.{}`) when delta-compressed.
    bytes: []u8 = &.{},
    /// Points to an earlier blob `< idx` with bounded chain depth (`delta_depth < 32`).
    delta_base_idx: ?u32 = null,
    delta_bytes: []u8 = &.{},
    delta_depth: u8 = 0,
    is_anchor_base: bool = false,
    import_settled: bool = false,
    delta_chain_bytes: u32 = 0,

    pub fn deinit(self: *ArtifactBlob, allocator: Allocator) void {
        if (self.bytes.len > 0) allocator.free(self.bytes);
        if (self.delta_bytes.len > 0) allocator.free(self.delta_bytes);
    }
};

pub const CompactTreeDelta = struct {
    base_tid: TreeId,
    depth: u16,
    has_conflicts: bool,
    upserts: []tree_sum.PathEntry,
    deletes: [][]u8,

    pub fn deinit(self: *CompactTreeDelta, allocator: Allocator) void {
        for (self.upserts) |*e| {
            allocator.free(e.path);
            e.sum.deinit(allocator);
        }
        allocator.free(self.upserts);
        for (self.deletes) |d| allocator.free(d);
        allocator.free(self.deletes);
    }
};

pub const RuntimeCache = struct {
    blob_backing: ?*@import("sqlite_repo.zig").BlobBacking = null,
    sqlite_origin: ?@import("sqlite_repo.zig").Origin = null,
    spool_live_bytes: usize = 0,
    spool_evict_cursor: u32 = 0,
    blob_anchors: [4096][2]u32 = @splat(@splat(std.math.maxInt(u32))),
    decoded_blobs: [128]struct {
        idx: u32 = std.math.maxInt(u32),
        stamp: u32 = 0,
        bytes: []u8 = &.{},
    } = @splat(.{}),
    decoded_blob_cursor: usize = 0,
    decoded_blob_bytes: usize = 0,
    decoded_blob_tick: u32 = 0,
    decoded_trees: [32]struct {
        tid: TreeId = std.math.maxInt(TreeId),
        stamp: u32 = 0,
        manifest: TreeManifest = .{},
    } = @splat(.{}),
    decoded_tree_cursor: usize = 0,
    decoded_tree_tick: u32 = 0,
    flat_trees: [8]struct {
        tid: TreeId = std.math.maxInt(TreeId),
        bytes: []u8 = &.{},
        offsets: []u32 = &.{},
    } = @splat(.{}),
    flat_tree_cursor: usize = 0,
    blob_index: std.AutoHashMapUnmanaged(ArtifactHash, u32) = .empty,
    blob_index_populated: usize = 0,
    tree_index: std.AutoHashMapUnmanaged(ArtifactHash, TreeId) = .empty,
    tree_index_populated: usize = 0,
    lazy_tree_hashes: std.ArrayList(ArtifactHash) = .empty,

    pub fn deinit(self: *RuntimeCache, allocator: Allocator) void {
        if (self.blob_backing) |backing| backing.deinit(allocator);
        for (&self.decoded_blobs) |*slot| {
            if (slot.bytes.len > 0) allocator.free(slot.bytes);
        }
        for (&self.decoded_trees) |*slot| {
            if (slot.tid != std.math.maxInt(TreeId)) {
                slot.manifest.deinit(allocator);
            }
        }
        for (&self.flat_trees) |*slot| {
            if (slot.bytes.len > 0) allocator.free(slot.bytes);
            if (slot.offsets.len > 0) allocator.free(slot.offsets);
        }
        self.blob_index.deinit(allocator);
        self.tree_index.deinit(allocator);
        self.lazy_tree_hashes.deinit(allocator);
        allocator.destroy(self);
    }
};

pub const CommitRecord = struct {
    id: CommitId,
    parent1: ?CommitId,
    parent2: ?CommitId,
    root_tree_id: TreeId,
    author: []u8,
    message: []u8,
    timestamp_sec: i64 = 0,
    tz_offset_min: i16 = 0,

    pub fn deinit(self: *CommitRecord, allocator: Allocator) void {
        allocator.free(self.author);
        allocator.free(self.message);
    }
};

const PosixTm = extern struct {
    tm_sec: c_int,
    tm_min: c_int,
    tm_hour: c_int,
    tm_mday: c_int,
    tm_mon: c_int,
    tm_year: c_int,
    tm_wday: c_int,
    tm_yday: c_int,
    tm_isdst: c_int,
    tm_gmtoff: c_long,
    tm_zone: ?[*:0]const u8,
};
extern "c" fn localtime_r(timer: *const i64, result: *PosixTm) ?*PosixTm;

/// Returns the current real-world Unix epoch timestamp in seconds via `clock_gettime(.REALTIME)`.
pub fn currentUnixTimestampSec() i64 {
    var ts: std.posix.timespec = undefined;
    switch (std.posix.errno(std.posix.system.clock_gettime(.REALTIME, &ts))) {
        .SUCCESS => return @intCast(ts.sec),
        else => return 0,
    }
}

/// Returns the local timezone offset (in minutes east of UTC, e.g. `-480` for `-0800` PST)
/// for `timestamp_sec` via `localtime_r` on Darwin/libc targets (or `0` on freestanding targets).
pub fn localTzOffsetMinForTimestamp(timestamp_sec: i64) i16 {
    if (builtin.os.tag.isDarwin() or builtin.link_libc) {
        var t: i64 = timestamp_sec;
        var tm: PosixTm = undefined;
        if (localtime_r(&t, &tm) != null) {
            const off_min = @divTrunc(tm.tm_gmtoff, 60);
            return @intCast(std.math.clamp(off_min, -14 * 60, 14 * 60));
        }
    }
    return 0;
}

/// Returns the current local timezone offset in minutes east of UTC (e.g. `-480` for `-0800`).
pub fn currentLocalTzOffsetMin() i16 {
    return localTzOffsetMinForTimestamp(currentUnixTimestampSec());
}

/// Formats a timezone offset in minutes east of UTC as `±HHMM` (e.g., `"-0800"`, `"+0000"`, `"+0530"`).
pub fn formatTzOffsetBuf(tz_offset_min: i16, buf: *[5]u8) []const u8 {
    const sign: u8 = if (tz_offset_min < 0) '-' else '+';
    const abs_min: u16 = @abs(tz_offset_min);
    const hours: u16 = abs_min / 60;
    const mins: u16 = abs_min % 60;
    return std.fmt.bufPrint(buf, "{c}{d:0>2}{d:0>2}", .{ sign, @min(hours, 99), mins }) catch "+0000";
}

/// Parses an ISO-8601 / Git timezone offset string (`"-0800"`, `"+0530"`, `"-08:00"`, `"Z"`, `"UTC"`)
/// into minutes east of UTC (`i16`).
pub fn parseTzOffsetMin(s_raw: []const u8) ?i16 {
    const s = std.mem.trim(u8, s_raw, " \t\r\n");
    if (s.len == 0) return null;
    if (std.mem.eql(u8, s, "Z") or std.mem.eql(u8, s, "UTC") or std.mem.eql(u8, s, "GMT")) {
        return 0;
    }
    if (s[0] != '+' and s[0] != '-') return null;
    const sign: i16 = if (s[0] == '-') -1 else 1;
    const rest = s[1..];
    if (rest.len == 4) {
        const hh = std.fmt.parseInt(i16, rest[0..2], 10) catch return null;
        const mm = std.fmt.parseInt(i16, rest[2..4], 10) catch return null;
        if (hh > 14 or mm >= 60) return null;
        return sign * (hh * 60 + mm);
    } else if (rest.len == 5 and rest[2] == ':') {
        const hh = std.fmt.parseInt(i16, rest[0..2], 10) catch return null;
        const mm = std.fmt.parseInt(i16, rest[3..5], 10) catch return null;
        if (hh > 14 or mm >= 60) return null;
        return sign * (hh * 60 + mm);
    }
    return null;
}

/// Formats a Unix epoch timestamp (in seconds) with `tz_offset_min` (in minutes east of UTC)
/// as `YYYY-MM-DD HH:MM:SS ±HHMM` (25 bytes, e.g. `"2026-11-10 17:14:43 -0800"`).
pub fn formatTimestampWithOffsetBuf(timestamp_sec: i64, tz_offset_min: i16, buf: *[25]u8) []const u8 {
    const adjusted: i64 = timestamp_sec + @as(i64, tz_offset_min) * 60;
    const secs: u64 = if (adjusted > 0) @intCast(adjusted) else 0;
    const epoch_secs = std.time.epoch.EpochSeconds{ .secs = secs };
    const epoch_day = epoch_secs.getEpochDay();
    const day_secs = epoch_secs.getDaySeconds();
    const year_day = epoch_day.calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    var tz_buf: [5]u8 = undefined;
    const tz_str = formatTzOffsetBuf(tz_offset_min, &tz_buf);
    return std.fmt.bufPrint(
        buf,
        "{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2} {s}",
        .{
            year_day.year,
            month_day.month.numeric(),
            @as(u8, month_day.day_index) + 1,
            day_secs.getHoursIntoDay(),
            day_secs.getMinutesIntoHour(),
            day_secs.getSecondsIntoMinute(),
            tz_str,
        },
    ) catch "1970-01-01 00:00:00 +0000";
}

/// Formats a Unix epoch timestamp (in seconds) as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn formatTimestampUtcBuf(timestamp_sec: i64, buf: *[23]u8) []const u8 {
    const secs: u64 = if (timestamp_sec > 0) @intCast(timestamp_sec) else 0;
    const epoch_secs = std.time.epoch.EpochSeconds{ .secs = secs };
    const epoch_day = epoch_secs.getEpochDay();
    const day_secs = epoch_secs.getDaySeconds();
    const year_day = epoch_day.calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    return std.fmt.bufPrint(
        buf,
        "{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2} UTC",
        .{
            year_day.year,
            month_day.month.numeric(),
            @as(u8, month_day.day_index) + 1,
            day_secs.getHoursIntoDay(),
            day_secs.getMinutesIntoHour(),
            day_secs.getSecondsIntoMinute(),
        },
    ) catch "1970-01-01 00:00:00 UTC";
}

pub const BranchRecord = struct {
    id: BranchId,
    name: []u8,
    head_commit: CommitId,

    pub fn clone(self: BranchRecord, allocator: Allocator) !BranchRecord {
        return .{
            .id = self.id,
            .name = try allocator.dupe(u8, self.name),
            .head_commit = self.head_commit,
        };
    }

    pub fn deinit(self: *BranchRecord, allocator: Allocator) void {
        allocator.free(self.name);
    }
};

pub const WorktreeRecord = struct {
    id: WorktreeId,
    name: []u8,
    fs_path: []u8,
    branch_id: BranchId,
    working_tree_id: TreeId,
    is_dirty: bool,
    is_open: bool,

    pub fn clone(self: WorktreeRecord, allocator: Allocator) !WorktreeRecord {
        const name_dup = try allocator.dupe(u8, self.name);
        errdefer allocator.free(name_dup);
        const fs_path_dup = try allocator.dupe(u8, self.fs_path);
        return .{
            .id = self.id,
            .name = name_dup,
            .fs_path = fs_path_dup,
            .branch_id = self.branch_id,
            .working_tree_id = self.working_tree_id,
            .is_dirty = self.is_dirty,
            .is_open = self.is_open,
        };
    }

    pub fn deinit(self: *WorktreeRecord, allocator: Allocator) void {
        allocator.free(self.name);
        allocator.free(self.fs_path);
    }
};

pub const DraftEntry = struct {
    worktree_id: WorktreeId,
    branch_id: BranchId,
    tree_id: TreeId,
};

pub const TagRecord = struct {
    name: []u8,
    target_commit: CommitId,

    pub fn clone(self: TagRecord, allocator: Allocator) !TagRecord {
        return .{
            .name = try allocator.dupe(u8, self.name),
            .target_commit = self.target_commit,
        };
    }

    pub fn deinit(self: *TagRecord, allocator: Allocator) void {
        allocator.free(self.name);
    }
};

pub const RemoteRecord = struct {
    name: []u8,
    path: []u8,

    pub fn clone(self: RemoteRecord, allocator: Allocator) !RemoteRecord {
        const name_dup = try allocator.dupe(u8, self.name);
        errdefer allocator.free(name_dup);
        const path_dup = try allocator.dupe(u8, self.path);
        return .{
            .name = name_dup,
            .path = path_dup,
        };
    }

    pub fn deinit(self: *RemoteRecord, allocator: Allocator) void {
        allocator.free(self.name);
        allocator.free(self.path);
    }
};

pub const ResolveStrategy = enum {
    ours,
    theirs,
    base,
};

pub const FsckReport = struct {
    blobs_verified: usize,
    trees_verified: usize,
    commits_verified: usize,
    branches_verified: usize,
    worktrees_verified: usize,
    oplog_verified: usize,
};

pub const StatCacheEntry = struct {
    worktree_id: WorktreeId,
    path: []u8,
    mtime_ns: i64,
    size_bytes: u64,
    hash: ArtifactHash,
    /// Racy-stat-cache guard: set to `false` when freshly materialized to disk so the first
    /// subsequent scan verifies BLAKE3 content before trusting `(mtime_ns, size_bytes)`.
    verified_stable: bool = false,

    pub fn deinit(self: *StatCacheEntry, allocator: Allocator) void {
        allocator.free(self.path);
    }
};

pub const OplogEntry = struct {
    command_desc: []u8,
    branches: std.ArrayList(BranchRecord) = .empty,
    worktrees: std.ArrayList(WorktreeRecord) = .empty,
    drafts: std.ArrayList(DraftEntry) = .empty,
    tags: std.ArrayList(TagRecord) = .empty,
    remotes: std.ArrayList(RemoteRecord) = .empty,

    pub fn deinit(self: *OplogEntry, allocator: Allocator) void {
        allocator.free(self.command_desc);
        for (self.branches.items) |*b| b.deinit(allocator);
        self.branches.deinit(allocator);
        for (self.worktrees.items) |*w| w.deinit(allocator);
        self.worktrees.deinit(allocator);
        self.drafts.deinit(allocator);
        for (self.tags.items) |*t| t.deinit(allocator);
        self.tags.deinit(allocator);
        for (self.remotes.items) |*r| r.deinit(allocator);
        self.remotes.deinit(allocator);
    }
};

pub const StoredTreeMeta = struct {
    stored: bool = false,
    base_tid: ?TreeId = null,
    depth: u16 = 0,
    has_conflicts: bool = false,
};

pub const RepoDb = struct {
    allocator: Allocator,

    /// Enduring Append-Only Tables
    blobs: std.ArrayList(ArtifactBlob) = .empty,
    trees: std.ArrayList(TreeManifest) = .empty,
    tree_deltas: std.ArrayList(?CompactTreeDelta) = .empty,
    tree_stored: std.ArrayList(StoredTreeMeta) = .empty,
    tree_hashes: std.ArrayList(ArtifactHash) = .empty,
    commits: std.ArrayList(CommitRecord) = .empty,
    runtime_cache: ?*RuntimeCache = null,

    /// Transactional MVCC View Tables
    branches: std.ArrayList(BranchRecord) = .empty,
    worktrees: std.ArrayList(WorktreeRecord) = .empty,
    drafts: std.ArrayList(DraftEntry) = .empty,
    tags: std.ArrayList(TagRecord) = .empty,
    remotes: std.ArrayList(RemoteRecord) = .empty,
    configs: std.ArrayList(RemoteRecord) = .empty,
    stat_cache: std.ArrayList(StatCacheEntry) = .empty,

    /// Transactional Oplog & Redo Stack
    oplog: std.ArrayList(OplogEntry) = .empty,
    redo_stack: std.ArrayList(OplogEntry) = .empty,

    pub const MAX_TREE_DELTA_DEPTH: u16 = 512;

    /// Initialize a fresh single-file repository with an empty root commit `c0`,
    /// default branch `main` (`br0`), and primary worktree `wt0` at `default_wt_path`.
    pub fn initNew(allocator: Allocator, default_wt_path: []const u8) !RepoDb {
        var db = RepoDb{ .allocator = allocator };
        errdefer db.deinit();

        const rc = try allocator.create(RuntimeCache);
        rc.* = .{};
        db.runtime_cache = rc;

        const empty_tree: TreeManifest = .{};
        const root_tree_id = try db.internTreeOwned(empty_tree);

        _ = try db.appendCommit(null, null, root_tree_id, "system", "Initial empty root commit");

        {
            const main_name = try allocator.dupe(u8, "main");
            errdefer allocator.free(main_name);
            try db.branches.append(allocator, .{
                .id = 0,
                .name = main_name,
                .head_commit = 0,
            });
        }

        {
            const wt_name = try allocator.dupe(u8, "main-wt");
            errdefer allocator.free(wt_name);
            const wt_path = try allocator.dupe(u8, default_wt_path);
            errdefer allocator.free(wt_path);
            try db.worktrees.append(allocator, .{
                .id = 0,
                .name = wt_name,
                .fs_path = wt_path,
                .branch_id = 0,
                .working_tree_id = root_tree_id,
                .is_dirty = false,
                .is_open = true,
            });
        }

        return db;
    }

    pub fn deinit(self: *RepoDb) void {
        if (self.runtime_cache) |rc| {
            rc.deinit(self.allocator);
            self.runtime_cache = null;
        }
        for (self.blobs.items) |*b| b.deinit(self.allocator);
        self.blobs.deinit(self.allocator);

        for (self.trees.items) |*t| t.deinit(self.allocator);
        self.trees.deinit(self.allocator);
        for (self.tree_deltas.items) |*td_opt| {
            if (td_opt.*) |*td| td.deinit(self.allocator);
        }
        self.tree_deltas.deinit(self.allocator);
        self.tree_stored.deinit(self.allocator);
        self.tree_hashes.deinit(self.allocator);

        for (self.commits.items) |*c| c.deinit(self.allocator);
        self.commits.deinit(self.allocator);

        for (self.branches.items) |*b| b.deinit(self.allocator);
        self.branches.deinit(self.allocator);

        for (self.worktrees.items) |*w| w.deinit(self.allocator);
        self.worktrees.deinit(self.allocator);

        self.drafts.deinit(self.allocator);

        for (self.tags.items) |*t| t.deinit(self.allocator);
        self.tags.deinit(self.allocator);

        for (self.remotes.items) |*r| r.deinit(self.allocator);
        self.remotes.deinit(self.allocator);

        for (self.configs.items) |*cfg| cfg.deinit(self.allocator);
        self.configs.deinit(self.allocator);

        for (self.stat_cache.items) |*sc| sc.deinit(self.allocator);
        self.stat_cache.deinit(self.allocator);

        for (self.oplog.items) |*op| op.deinit(self.allocator);
        self.oplog.deinit(self.allocator);

        for (self.redo_stack.items) |*op| op.deinit(self.allocator);
        self.redo_stack.deinit(self.allocator);
    }

    // ========================================================================
    // 1. Enduring Append-Only Artifact Store Operations
    // ========================================================================

    pub fn ensureBlobIndexPopulated(self: *const RepoDb) !*RuntimeCache {
        const rc = self.runtime_cache orelse return error.CorruptDatabase;
        if (rc.blob_index_populated < self.blobs.items.len) {
            const missing = self.blobs.items.len - rc.blob_index_populated;
            try rc.blob_index.ensureUnusedCapacity(self.allocator, @intCast(missing));
            for (rc.blob_index_populated..self.blobs.items.len) |idx| {
                rc.blob_index.putAssumeCapacity(self.blobs.items[idx].hash, @intCast(idx));
            }
            rc.blob_index_populated = self.blobs.items.len;
        }
        return rc;
    }

    pub fn lookupBlobIndex(self: *const RepoDb, hash: ArtifactHash) ?u32 {
        const rc = self.ensureBlobIndexPopulated() catch return null;
        return rc.blob_index.get(hash);
    }

    /// Store a blob raw without speculative anchor searching (used when caller compresses by path).
    pub fn putBlobRaw(self: *RepoDb, bytes: []const u8) !ArtifactHash {
        return (try self.putBlobRawIndexed(bytes)).hash;
    }

    pub fn putBlobRawIndexed(self: *RepoDb, bytes: []const u8) !struct { idx: u32, hash: ArtifactHash } {
        const rc = try self.ensureBlobIndexPopulated();
        const hash = tree_sum.computeBlake3(bytes);
        if (rc.blob_index.get(hash)) |existing_idx| return .{ .idx = existing_idx, .hash = hash };
        try self.blobs.ensureUnusedCapacity(self.allocator, 1);
        try rc.blob_index.ensureUnusedCapacity(self.allocator, 1);
        const idx: u32 = @intCast(self.blobs.items.len);
        const duped = try self.allocator.dupe(u8, bytes);
        self.blobs.appendAssumeCapacity(.{
            .hash = hash,
            .bytes = duped,
        });
        rc.blob_index.putAssumeCapacity(hash, idx);
        rc.blob_index_populated = self.blobs.items.len;
        rc.spool_live_bytes += duped.len;
        return .{ .idx = idx, .hash = hash };
    }

    pub fn putBlobWithBaseHint(self: *RepoDb, bytes: []const u8, prev_hash_opt: ?ArtifactHash) !ArtifactHash {
        const before_len = self.blobs.items.len;
        const ins = try self.putBlobRawIndexed(bytes);
        if (self.blobs.items.len > before_len) {
            if (prev_hash_opt) |ph| {
                if (!tree_sum.hashEql(ph, ABSENT_HASH) and !tree_sum.hashEql(ph, ins.hash)) {
                    if (self.lookupBlobIndex(ph)) |prev_idx| {
                        try self.tryDeltaCompressBlobByIndex(ins.idx, prev_idx);
                        return ins.hash;
                    }
                }
            }
            try self.tryDeltaCompressBlobViaCacheIndex(ins.idx);
        }
        return ins.hash;
    }

    pub fn registerBlobAnchor(rc: *RuntimeCache, idx: u32, bytes: []const u8) void {
        if (bytes.len < 128 or bytes.len > 32 * 1024 * 1024) return;
        const q1 = bytes.len / 4;
        const q3 = (bytes.len * 3) / 4 - 16;
        const h0 = @as(usize, @as(u12, @truncate(std.hash.Wyhash.hash(0, bytes[q1..][0..32]))));
        const h1 = @as(usize, @as(u12, @truncate(std.hash.Wyhash.hash(1, bytes[q3..][0..32]))));
        rc.blob_anchors[h0][1] = rc.blob_anchors[h0][0];
        rc.blob_anchors[h0][0] = idx;
        if (h1 != h0) {
            rc.blob_anchors[h1][1] = rc.blob_anchors[h1][0];
            rc.blob_anchors[h1][0] = idx;
        }
    }

    const MAX_DECODED_BLOB_CACHE_BYTES: usize = 16 * 1024 * 1024;

    pub fn peekCachedBlob(self: *const RepoDb, target_idx: u32) ?[]const u8 {
        const rc = self.runtime_cache orelse return null;
        return findCachedBlob(rc, target_idx);
    }

    fn findCachedBlob(rc: *RuntimeCache, target_idx: u32) ?[]const u8 {
        for (&rc.decoded_blobs, 0..) |*slot, slot_i| {
            if (slot.idx == target_idx) {
                rc.decoded_blob_tick +%= 1;
                slot.stamp = rc.decoded_blob_tick;
                if (slot_i == rc.decoded_blob_cursor) {
                    rc.decoded_blob_cursor = (rc.decoded_blob_cursor + 1) % rc.decoded_blobs.len;
                }
                return slot.bytes;
            }
        }
        return null;
    }

    fn cacheDecodedBlobOwned(allocator: Allocator, rc: *RuntimeCache, target_idx: u32, raw_owned: []u8) void {
        rc.decoded_blob_tick +%= 1;
        const stamp = rc.decoded_blob_tick;
        var kept_slot: usize = 0;
        var found_existing = false;
        for (&rc.decoded_blobs, 0..) |*slot, i| {
            if (slot.idx == target_idx) {
                rc.decoded_blob_bytes -|= slot.bytes.len;
                if (slot.bytes.len > 0) allocator.free(slot.bytes);
                slot.bytes = raw_owned;
                slot.stamp = stamp;
                rc.decoded_blob_bytes += raw_owned.len;
                kept_slot = i;
                found_existing = true;
                break;
            }
        }
        if (!found_existing) {
            var slot_idx = rc.decoded_blob_cursor;
            var probe: usize = 0;
            while (probe < rc.decoded_blobs.len) : (probe += 1) {
                const cand = (rc.decoded_blob_cursor + probe) % rc.decoded_blobs.len;
                const cand_slot = rc.decoded_blobs[cand];
                if (cand_slot.idx == std.math.maxInt(u32) or (stamp -% cand_slot.stamp) >= 8) {
                    slot_idx = cand;
                    break;
                }
            }
            rc.decoded_blob_cursor = (slot_idx + 1) % rc.decoded_blobs.len;
            rc.decoded_blob_bytes -|= rc.decoded_blobs[slot_idx].bytes.len;
            if (rc.decoded_blobs[slot_idx].bytes.len > 0) {
                allocator.free(rc.decoded_blobs[slot_idx].bytes);
            }
            rc.decoded_blobs[slot_idx] = .{ .idx = target_idx, .stamp = stamp, .bytes = raw_owned };
            rc.decoded_blob_bytes += raw_owned.len;
            kept_slot = slot_idx;
        }
        if (rc.decoded_blob_bytes > MAX_DECODED_BLOB_CACHE_BYTES) {
            var scanned: usize = 0;
            while (scanned < rc.decoded_blobs.len and rc.decoded_blob_bytes > MAX_DECODED_BLOB_CACHE_BYTES) : (scanned += 1) {
                const idx = (rc.decoded_blob_cursor + scanned) % rc.decoded_blobs.len;
                if (idx == kept_slot) continue;
                const slot = &rc.decoded_blobs[idx];
                if (slot.idx != std.math.maxInt(u32) and (stamp -% slot.stamp) >= 8) {
                    rc.decoded_blob_bytes -|= slot.bytes.len;
                    if (slot.bytes.len > 0) allocator.free(slot.bytes);
                    slot.* = .{};
                }
            }
        }
    }

    pub fn hasSampledOverlap(base: []const u8, target: []const u8) bool {
        if (@min(base.len, target.len) < 64 * 1024) return true;
        if (std.mem.eql(u8, base[0..32], target[0..32])) return true;
        if (std.mem.eql(u8, base[base.len - 32 ..], target[target.len - 32 ..])) return true;

        var table: [256]u32 = @splat(std.math.maxInt(u32));
        const base_span = base.len - 16;
        for (0..256) |i| {
            const off = base_span * i / 256;
            const bucket = @as(u8, @truncate(std.hash.Wyhash.hash(0, base[off..][0..16])));
            table[bucket] = @intCast(off);
        }

        const target_span = target.len - 80;
        for (0..16) |r| {
            const region = target_span * r / 16;
            for (0..64) |s| {
                const toff = region + s;
                const bucket = @as(u8, @truncate(std.hash.Wyhash.hash(0, target[toff..][0..16])));
                const boff = table[bucket];
                if (boff != std.math.maxInt(u32) and std.mem.eql(u8, base[boff..][0..16], target[toff..][0..16])) {
                    return true;
                }
            }
        }
        return false;
    }

    /// Compress an existing unreferenced raw blob `target_hash` into a bounded-depth `ZDL1` delta
    /// against `prev_hash` (`depth < 32` and `delta_chain_bytes <= 2 * target.len`).
    pub fn tryDeltaCompressBlobAgainst(self: *RepoDb, target_hash: ArtifactHash, prev_hash: ArtifactHash) !void {
        if (tree_sum.hashEql(target_hash, prev_hash) or
            tree_sum.hashEql(target_hash, ABSENT_HASH) or
            tree_sum.hashEql(prev_hash, ABSENT_HASH))
        {
            return;
        }
        const rc = try self.ensureBlobIndexPopulated();
        const target_idx = rc.blob_index.get(target_hash) orelse return;
        const prev_idx = rc.blob_index.get(prev_hash) orelse return;
        return self.tryDeltaCompressBlobAgainstIndex(target_idx, prev_idx);
    }

    pub fn tryDeltaCompressBlobByIndex(self: *RepoDb, target_idx: u32, prev_idx_opt: ?u32) !void {
        if (prev_idx_opt) |prev_idx| {
            return self.tryDeltaCompressBlobAgainstIndex(target_idx, prev_idx);
        }
        return self.tryDeltaCompressBlobViaCacheIndex(target_idx);
    }

    fn tryDeltaCompressBlobAgainstIndex(self: *RepoDb, target_idx: u32, prev_idx: u32) !void {
        if (target_idx <= prev_idx or target_idx >= self.blobs.items.len) return;

        const target_blob = self.blobs.items[target_idx];
        if (target_blob.delta_base_idx != null or
            target_blob.is_anchor_base or
            target_blob.bytes.len < 64 or
            target_blob.bytes.len > 32 * 1024 * 1024)
        {
            return;
        }

        var cands: [3]u32 = undefined;
        var cand_len: usize = 0;
        const prev_depth = self.blobs.items[prev_idx].delta_depth;
        if (prev_depth + 1 < 32) {
            cands[cand_len] = prev_idx;
            cand_len += 1;
        }
        if (prev_depth >= 16) {
            var mid = prev_idx;
            var guard: usize = 0;
            while (guard < 32 and self.blobs.items[mid].delta_depth > 15) : (guard += 1) {
                mid = self.blobs.items[mid].delta_base_idx orelse break;
            }
            if (mid < target_idx and self.blobs.items[mid].delta_depth + 1 < 32) {
                var dup = false;
                for (cands[0..cand_len]) |c| if (c == mid) {
                    dup = true;
                    break;
                };
                if (!dup) {
                    cands[cand_len] = mid;
                    cand_len += 1;
                }
            }
        }
        {
            var root = prev_idx;
            var guard: usize = 0;
            while (guard < 32) : (guard += 1) {
                root = self.blobs.items[root].delta_base_idx orelse break;
            }
            if (root < target_idx and self.blobs.items[root].delta_depth + 1 < 32) {
                var dup = false;
                for (cands[0..cand_len]) |c| if (c == root) {
                    dup = true;
                    break;
                };
                if (!dup) {
                    cands[cand_len] = root;
                    cand_len += 1;
                }
            }
        }

        const step_limit = @min((target_blob.bytes.len * 3) / 5, target_blob.bytes.len -| 24);
        for (cands[0..cand_len]) |cand_idx| {
            const cand_blob = self.blobs.items[cand_idx];
            if (cand_blob.delta_depth + 1 >= 32) continue;
            const cand_bytes = self.getBlobByIndex(cand_idx) orelse continue;
            if (cand_bytes.len < 16) continue;
            if (@max(cand_bytes.len, target_blob.bytes.len) > @min(cand_bytes.len, target_blob.bytes.len) * 4) continue;
            // Avoid constructing a rolling-hash table for unrelated large binaries.
            // This only chooses compression; raw bytes remain the exact same artifact.
            if (!hasSampledOverlap(cand_bytes, target_blob.bytes)) continue;

            const d = try delta.encodeDeltaWithHash(self.allocator, cand_bytes, target_blob.bytes, target_blob.hash);
            const chain_ok = @as(u64, cand_blob.delta_chain_bytes) + d.len <= @max(@as(u64, target_blob.bytes.len) * 2, 4096);
            if (d.len < step_limit and chain_ok) {
                const raw_owned = self.blobs.items[target_idx].bytes;
                if (self.runtime_cache) |rc| {
                    if (cand_blob.delta_depth + 1 < 28) registerBlobAnchor(rc, target_idx, raw_owned);
                    rc.spool_live_bytes = (rc.spool_live_bytes -| raw_owned.len) + d.len;
                    if (raw_owned.len <= 4 * 1024 * 1024) {
                        cacheDecodedBlobOwned(self.allocator, rc, target_idx, raw_owned);
                    } else {
                        self.allocator.free(raw_owned);
                    }
                } else {
                    self.allocator.free(raw_owned);
                }
                self.blobs.items[target_idx].bytes = &.{};
                self.blobs.items[target_idx].delta_base_idx = cand_idx;
                self.blobs.items[target_idx].delta_bytes = d;
                self.blobs.items[target_idx].delta_depth = cand_blob.delta_depth + 1;
                self.blobs.items[target_idx].delta_chain_bytes = cand_blob.delta_chain_bytes + @as(u32, @intCast(d.len));
                self.blobs.items[cand_idx].is_anchor_base = true;
                return;
            }
            self.allocator.free(d);
        }

        return self.tryDeltaCompressBlobViaCacheIndex(target_idx);
    }

    /// Fallback compression for newly added or renamed files (`prev_hash == null`) using quartile anchors.
    pub fn tryDeltaCompressBlobViaCache(self: *RepoDb, target_hash: ArtifactHash) !void {
        if (tree_sum.hashEql(target_hash, ABSENT_HASH)) return;
        const rc = try self.ensureBlobIndexPopulated();
        const target_idx = rc.blob_index.get(target_hash) orelse return;
        return self.tryDeltaCompressBlobViaCacheIndex(target_idx);
    }

    fn tryDeltaCompressBlobViaCacheIndex(self: *RepoDb, target_idx: u32) !void {
        const rc = self.runtime_cache orelse return;
        if (target_idx >= self.blobs.items.len) return;
        const target_blob = self.blobs.items[target_idx];
        if (target_blob.delta_base_idx != null or
            target_blob.is_anchor_base or
            target_blob.bytes.len < 128 or
            target_blob.bytes.len > 32 * 1024 * 1024)
        {
            return;
        }

        const q1 = target_blob.bytes.len / 4;
        const q3 = (target_blob.bytes.len * 3) / 4 - 16;
        const h0 = @as(usize, @as(u12, @truncate(std.hash.Wyhash.hash(0, target_blob.bytes[q1..][0..32]))));
        const h1 = @as(usize, @as(u12, @truncate(std.hash.Wyhash.hash(1, target_blob.bytes[q3..][0..32]))));
        const raw_cands = [4]u32{
            rc.blob_anchors[h0][0],
            rc.blob_anchors[h0][1],
            rc.blob_anchors[h1][0],
            rc.blob_anchors[h1][1],
        };

        var best_delta: ?[]u8 = null;
        errdefer if (best_delta) |bd| self.allocator.free(bd);
        var best_base_idx: u32 = 0;

        for (raw_cands, 0..) |cand_idx, ci| {
            if (cand_idx == std.math.maxInt(u32) or cand_idx >= target_idx) continue;
            var dup_cand = false;
            for (0..ci) |pi| {
                if (raw_cands[pi] == cand_idx) {
                    dup_cand = true;
                    break;
                }
            }
            if (dup_cand) continue;
            const cand_blob = self.blobs.items[cand_idx];
            if (cand_blob.delta_depth + 1 >= 32) continue;
            const anchor = self.getBlobByIndex(cand_idx) orelse continue;
            if (anchor.len < 16) continue;
            if (@max(anchor.len, target_blob.bytes.len) > @min(anchor.len, target_blob.bytes.len) * 4) continue;

            const d = try delta.encodeDeltaWithHash(self.allocator, anchor, target_blob.bytes, target_blob.hash);
            const limit = if (best_delta) |bd| bd.len else @min(target_blob.bytes.len / 3, target_blob.bytes.len -| 24);
            const chain_ok = @as(u64, cand_blob.delta_chain_bytes) + d.len <= @max(@as(u64, target_blob.bytes.len) * 2, 4096);
            if (d.len < limit and chain_ok) {
                if (best_delta) |bd| self.allocator.free(bd);
                best_delta = d;
                best_base_idx = cand_idx;
                if (d.len <= 64 + target_blob.bytes.len / 32) break;
            } else {
                self.allocator.free(d);
            }
        }

        if (best_delta) |bd| {
            const raw_owned = self.blobs.items[target_idx].bytes;
            const base_blob = self.blobs.items[best_base_idx];
            if (base_blob.delta_depth + 1 < 28) registerBlobAnchor(rc, target_idx, raw_owned);
            rc.spool_live_bytes = (rc.spool_live_bytes -| raw_owned.len) + bd.len;
            if (raw_owned.len <= 256 * 1024) {
                cacheDecodedBlobOwned(self.allocator, rc, target_idx, raw_owned);
            } else {
                self.allocator.free(raw_owned);
            }
            self.blobs.items[target_idx].bytes = &.{};
            self.blobs.items[target_idx].delta_base_idx = best_base_idx;
            self.blobs.items[target_idx].delta_bytes = bd;
            self.blobs.items[target_idx].delta_depth = base_blob.delta_depth + 1;
            self.blobs.items[target_idx].delta_chain_bytes = base_blob.delta_chain_bytes + @as(u32, @intCast(bd.len));
            self.blobs.items[best_base_idx].is_anchor_base = true;
            return;
        }

        registerBlobAnchor(rc, target_idx, target_blob.bytes);
    }

    pub fn putBlob(self: *RepoDb, bytes: []const u8) !ArtifactHash {
        const rc_idx = try self.ensureBlobIndexPopulated();
        const hash = tree_sum.computeBlake3(bytes);
        if (rc_idx.blob_index.contains(hash)) return hash;
        try self.blobs.ensureUnusedCapacity(self.allocator, 1);
        try rc_idx.blob_index.ensureUnusedCapacity(self.allocator, 1);
        const idx: u32 = @intCast(self.blobs.items.len);

        if (self.runtime_cache) |rc| {
            if (bytes.len >= 128 and bytes.len <= 32 * 1024 * 1024) {
                const q1 = bytes.len / 4;
                const q3 = (bytes.len * 3) / 4 - 16;
                const h0 = @as(usize, @as(u12, @truncate(std.hash.Wyhash.hash(0, bytes[q1..][0..32]))));
                const h1 = @as(usize, @as(u12, @truncate(std.hash.Wyhash.hash(1, bytes[q3..][0..32]))));

                const raw_cands = [4]u32{
                    rc.blob_anchors[h0][0],
                    rc.blob_anchors[h0][1],
                    rc.blob_anchors[h1][0],
                    rc.blob_anchors[h1][1],
                };
                var best_delta: ?[]u8 = null;
                errdefer if (best_delta) |bd| self.allocator.free(bd);
                var best_anchor_idx: u32 = 0;

                for (raw_cands, 0..) |cand_idx, ci| {
                    if (cand_idx == std.math.maxInt(u32) or cand_idx >= self.blobs.items.len) continue;
                    var dup_cand = false;
                    for (0..ci) |pi| {
                        if (raw_cands[pi] == cand_idx) {
                            dup_cand = true;
                            break;
                        }
                    }
                    if (dup_cand) continue;
                    const anchor_blob = self.blobs.items[cand_idx];
                    if (anchor_blob.delta_depth + 1 >= 32) continue;
                    const anchor = self.getBlobByIndex(cand_idx) orelse continue;
                    if (anchor.len == 0) continue;
                    if (@max(anchor.len, bytes.len) > @min(anchor.len, bytes.len) * 4) continue;

                    const d = try delta.encodeDeltaWithHash(self.allocator, anchor, bytes, hash);
                    const limit = if (best_delta) |bd| bd.len else @min(bytes.len / 3, bytes.len -| 24);
                    const chain_ok = @as(u64, anchor_blob.delta_chain_bytes) + d.len <= @max(@as(u64, bytes.len) * 2, 4096);
                    if (d.len < limit and chain_ok) {
                        if (best_delta) |bd| self.allocator.free(bd);
                        best_delta = d;
                        best_anchor_idx = cand_idx;
                        if (d.len <= 64 + bytes.len / 32) break;
                    } else {
                        self.allocator.free(d);
                    }
                }

                if (best_delta) |bd| {
                    const base_blob = self.blobs.items[best_anchor_idx];
                    self.blobs.appendAssumeCapacity(.{
                        .hash = hash,
                        .delta_base_idx = best_anchor_idx,
                        .delta_bytes = bd,
                        .delta_depth = base_blob.delta_depth + 1,
                        .delta_chain_bytes = base_blob.delta_chain_bytes + @as(u32, @intCast(bd.len)),
                    });
                    self.blobs.items[best_anchor_idx].is_anchor_base = true;
                    rc_idx.blob_index.putAssumeCapacity(hash, idx);
                    rc_idx.blob_index_populated = self.blobs.items.len;
                    return hash;
                }

                const duped = try self.allocator.dupe(u8, bytes);
                self.blobs.appendAssumeCapacity(.{
                    .hash = hash,
                    .bytes = duped,
                });
                rc_idx.blob_index.putAssumeCapacity(hash, idx);
                rc_idx.blob_index_populated = self.blobs.items.len;
                registerBlobAnchor(rc, idx, duped);
                return hash;
            }
        }

        const duped = try self.allocator.dupe(u8, bytes);
        self.blobs.appendAssumeCapacity(.{
            .hash = hash,
            .bytes = duped,
        });
        rc_idx.blob_index.putAssumeCapacity(hash, idx);
        rc_idx.blob_index_populated = self.blobs.items.len;
        return hash;
    }

    pub fn getBlobByIndex(self: *const RepoDb, idx: usize) ?[]const u8 {
        return self.getBlobByIndexChecked(idx) catch null;
    }

    pub fn getBlobByIndexChecked(self: *const RepoDb, idx: usize) anyerror![]const u8 {
        if (idx >= self.blobs.items.len) return error.MissingArtifactBlob;
        const b = self.blobs.items[idx];
        if (b.stored) {
            const rc = self.runtime_cache orelse return error.MissingArtifactBlob;
            if (findCachedBlob(rc, @intCast(idx))) |cached| return cached;
            const backing = rc.blob_backing orelse return error.MissingArtifactBlob;
            const raw = try backing.readCached(self, @intCast(idx));
            if (b.delta_depth < 28) registerBlobAnchor(rc, @intCast(idx), raw);
            cacheDecodedBlobOwned(self.allocator, rc, @intCast(idx), raw);
            return raw;
        }
        if (b.delta_base_idx == null) return b.bytes;
        const rc = self.runtime_cache orelse return error.MissingArtifactBlob;

        const target_idx: u32 = @intCast(idx);
        if (findCachedBlob(rc, target_idx)) |cached| return cached;

        var chain: [40]u32 = undefined;
        var chain_len: usize = 0;
        var curr: u32 = target_idx;
        var base_slice: []const u8 = &.{};

        while (true) {
            if (curr != target_idx) {
                if (findCachedBlob(rc, curr)) |cached| {
                    base_slice = cached;
                    break;
                }
            }
            if (curr >= self.blobs.items.len) return error.MissingArtifactBlob;
            const cb = self.blobs.items[curr];
            if (cb.stored) {
                base_slice = try self.getBlobByIndexChecked(curr);
                break;
            }
            if (cb.delta_base_idx) |next_base| {
                if (next_base >= curr or chain_len >= chain.len) return error.MissingArtifactBlob;
                chain[chain_len] = curr;
                chain_len += 1;
                curr = next_base;
                continue;
            }
            base_slice = cb.bytes;
            break;
        }

        if (chain_len == 0) return base_slice;

        var current_owned: ?[]u8 = null;
        var cur_base = base_slice;
        var step_i = chain_len;
        while (step_i > 0) {
            step_i -= 1;
            const step_idx = chain[step_i];
            const res = delta.applyDeltaUnchecked(
                self.allocator,
                cur_base,
                self.blobs.items[step_idx].delta_bytes,
            ) catch |err| {
                if (current_owned) |co| self.allocator.free(co);
                return err;
            };
            if (current_owned) |co| self.allocator.free(co);
            current_owned = res.raw;
            cur_base = res.raw;
            if (step_i == 0) {
                const actual_hash = tree_sum.computeBlake3(res.raw);
                if (!tree_sum.hashEql(res.expected_hash, actual_hash)) {
                    self.allocator.free(res.raw);
                    return error.DeltaHashMismatch;
                }
                if (!tree_sum.hashEql(self.blobs.items[target_idx].hash, actual_hash)) {
                    self.allocator.free(res.raw);
                    return error.CorruptBlobHash;
                }
            }
        }

        const final_raw = current_owned.?;
        if (self.blobs.items[target_idx].delta_depth < 28) registerBlobAnchor(rc, target_idx, final_raw);
        cacheDecodedBlobOwned(self.allocator, rc, target_idx, final_raw);
        return final_raw;
    }

    pub fn getBlob(self: *const RepoDb, hash: ArtifactHash) ?[]const u8 {
        return self.getBlobChecked(hash) catch null;
    }

    /// Disk read, corruption and allocation failures must reach checkout callers.
    pub fn getBlobChecked(self: *const RepoDb, hash: ArtifactHash) anyerror![]const u8 {
        if (tree_sum.hashEql(hash, ABSENT_HASH)) return "";
        const rc = try self.ensureBlobIndexPopulated();
        const idx = rc.blob_index.get(hash) orelse return error.MissingArtifactBlob;
        return self.getBlobByIndexChecked(idx);
    }

    fn findCachedTree(rc: *RuntimeCache, tid: TreeId) ?*const TreeManifest {
        for (&rc.decoded_trees, 0..) |*slot, slot_i| {
            if (slot.tid == tid) {
                rc.decoded_tree_tick +%= 1;
                slot.stamp = rc.decoded_tree_tick;
                if (slot_i == rc.decoded_tree_cursor) {
                    rc.decoded_tree_cursor = (rc.decoded_tree_cursor + 1) % rc.decoded_trees.len;
                }
                return &slot.manifest;
            }
        }
        return null;
    }

    pub fn getTreeDepth(self: *const RepoDb, tid: TreeId) u16 {
        if (tid < self.tree_stored.items.len and self.tree_stored.items[tid].stored) {
            return self.tree_stored.items[tid].depth;
        }
        if (tid < self.tree_deltas.items.len) {
            if (self.tree_deltas.items[tid]) |td| return td.depth;
        }
        return 0;
    }

    pub fn treeHasConflicts(self: *const RepoDb, tid: TreeId) bool {
        if (tid >= self.trees.items.len) return false;
        if (tid < self.tree_stored.items.len and self.tree_stored.items[tid].stored) {
            return self.tree_stored.items[tid].has_conflicts;
        }
        if (tid < self.tree_deltas.items.len) {
            if (self.tree_deltas.items[tid]) |td| return td.has_conflicts;
        }
        return self.trees.items[tid].hasConflicts();
    }

    pub fn getTree(self: *const RepoDb, tid: TreeId) !*const TreeManifest {
        if (tid >= self.trees.items.len) return error.InvalidTreeId;
        if (tid < self.tree_stored.items.len and self.tree_stored.items[tid].stored) {
            const rc = self.runtime_cache orelse return error.InvalidTreeId;
            if (findCachedTree(rc, tid)) |cached| return cached;
            const backing = rc.blob_backing orelse return error.InvalidTreeId;
            try backing.hydrateTreeChain(self, tid);
        }
        if (tid >= self.tree_deltas.items.len or self.tree_deltas.items[tid] == null) return &self.trees.items[tid];
        const rc = self.runtime_cache orelse return error.InvalidTreeId;
        if (findCachedTree(rc, tid)) |cached| return cached;
        var chain: [520]TreeId = undefined;
        var length: usize = 0;
        var curr = tid;
        var acc: TreeManifest = blk_acc: {
            while (self.tree_deltas.items[curr]) |td| {
                if (curr != tid) {
                    if (findCachedTree(rc, curr)) |cached_anc| {
                        break :blk_acc try cached_anc.clone(self.allocator);
                    }
                }
                if (td.base_tid >= curr or length == chain.len) return error.CorruptDatabase;
                chain[length] = curr;
                length += 1;
                curr = td.base_tid;
            }
            break :blk_acc try self.trees.items[curr].clone(self.allocator);
        };
        errdefer acc.deinit(self.allocator);
        while (length > 0) {
            length -= 1;
            try applyCompactTreeDelta(self.allocator, &acc, self.tree_deltas.items[chain[length]].?);
        }
        rc.decoded_tree_tick +%= 1;
        const now_stamp = rc.decoded_tree_tick;
        var slot = rc.decoded_tree_cursor;
        for (0..rc.decoded_trees.len) |probe| {
            const cand_idx = (rc.decoded_tree_cursor + probe) % rc.decoded_trees.len;
            const cand = &rc.decoded_trees[cand_idx];
            if (cand.tid == std.math.maxInt(TreeId) or (now_stamp -% cand.stamp) >= 8) {
                slot = cand_idx;
                break;
            }
        }
        rc.decoded_tree_cursor = (slot + 1) % rc.decoded_trees.len;
        if (rc.decoded_trees[slot].tid != std.math.maxInt(TreeId)) rc.decoded_trees[slot].manifest.deinit(self.allocator);
        rc.decoded_trees[slot] = .{ .tid = tid, .stamp = now_stamp, .manifest = acc };
        return &rc.decoded_trees[slot].manifest;
    }

    fn materializeTreeSlot(self: *RepoDb, tid: TreeId) !void {
        if (tid >= self.trees.items.len) return;
        if (tid < self.tree_stored.items.len and self.tree_stored.items[tid].stored) {
            _ = try self.getTree(tid);
        }
        const has_mem_delta = (tid < self.tree_deltas.items.len and self.tree_deltas.items[tid] != null);
        if (!has_mem_delta) return;

        const mat_ptr = try self.getTree(tid);
        const cloned = try mat_ptr.clone(self.allocator);

        if (has_mem_delta) {
            if (self.tree_deltas.items[tid]) |*td| {
                td.deinit(self.allocator);
                self.tree_deltas.items[tid] = null;
            }
        }

        self.trees.items[tid].deinit(self.allocator);
        self.trees.items[tid] = cloned;
    }

    pub fn ensureActiveViewTreesMaterialized(self: *RepoDb) !void {
        for (self.worktrees.items) |wt| {
            try self.materializeTreeSlot(wt.working_tree_id);
        }
        if (self.trees.items.len > 256) {
            for (self.worktrees.items) |wt| {
                if (wt.branch_id < self.branches.items.len) {
                    const hc = self.branches.items[wt.branch_id].head_commit;
                    if (hc < self.commits.items.len) {
                        try self.materializeTreeSlot(self.commits.items[hc].root_tree_id);
                    }
                }
            }
        } else {
            for (self.branches.items) |br| {
                if (br.head_commit < self.commits.items.len) {
                    try self.materializeTreeSlot(self.commits.items[br.head_commit].root_tree_id);
                }
            }
        }
        for (self.drafts.items) |d| {
            try self.materializeTreeSlot(d.tree_id);
        }
    }

    pub fn getTreeHash(self: *const RepoDb, tid: TreeId) !ArtifactHash {
        if (tid < self.tree_hashes.items.len) return self.tree_hashes.items[tid];
        if (tid >= self.trees.items.len) return error.InvalidTreeId;
        const rc = self.runtime_cache orelse return (try self.getTree(tid)).computeTreeHash();
        if (rc.lazy_tree_hashes.items.len < self.trees.items.len) {
            const start = rc.lazy_tree_hashes.items.len;
            try rc.lazy_tree_hashes.ensureUnusedCapacity(self.allocator, self.trees.items.len - start);
            for (start..self.trees.items.len) |idx| {
                const h = if (idx < self.tree_hashes.items.len)
                    self.tree_hashes.items[idx]
                else
                    (try self.getTree(@intCast(idx))).computeTreeHash();
                rc.lazy_tree_hashes.appendAssumeCapacity(h);
            }
        }
        return rc.lazy_tree_hashes.items[tid];
    }

    fn ensureTreeIndexPopulated(self: *RepoDb) !*RuntimeCache {
        const rc = self.runtime_cache orelse return error.CorruptDatabase;
        if (self.tree_hashes.items.len < self.trees.items.len) {
            const start = self.tree_hashes.items.len;
            const needed = self.trees.items.len - start;
            try self.tree_hashes.ensureUnusedCapacity(self.allocator, needed);
            for (start..self.trees.items.len) |idx| {
                const h = if (idx < rc.lazy_tree_hashes.items.len)
                    rc.lazy_tree_hashes.items[idx]
                else
                    (try self.getTree(@intCast(idx))).computeTreeHash();
                self.tree_hashes.appendAssumeCapacity(h);
            }
        }
        if (rc.tree_index_populated < self.tree_hashes.items.len) {
            const needed_idx = self.tree_hashes.items.len - rc.tree_index_populated;
            try rc.tree_index.ensureUnusedCapacity(self.allocator, @intCast(needed_idx));
            for (rc.tree_index_populated..self.tree_hashes.items.len) |idx| {
                rc.tree_index.putAssumeCapacity(self.tree_hashes.items[idx], @intCast(idx));
            }
            rc.tree_index_populated = self.tree_hashes.items.len;
        }
        return rc;
    }

    pub const StagedOpKind = enum { clean, conflict, delete };
    pub const StagedTreeOp = struct {
        path: []const u8,
        kind: StagedOpKind,
        mode: FileMode = .regular,
        clean_hash: ArtifactHash = ABSENT_HASH,
        conflict_terms: []const tree_sum.Term = &.{},
    };

    fn pathInSortedSlice(slice: []const []const u8, target: []const u8) bool {
        var lo: usize = 0;
        var hi: usize = slice.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            switch (std.mem.order(u8, slice[mid], target)) {
                .lt => lo = mid + 1,
                .gt => hi = mid,
                .eq => return true,
            }
        }
        return false;
    }

    fn findPathInSortedEntries(entries: []const tree_sum.PathEntry, target: []const u8) bool {
        var lo: usize = 0;
        var hi: usize = entries.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            switch (std.mem.order(u8, entries[mid].path, target)) {
                .lt => lo = mid + 1,
                .gt => hi = mid,
                .eq => return true,
            }
        }
        return false;
    }

    fn hasDescendantInSortedEntries(entries: []const tree_sum.PathEntry, prefix: []const u8) bool {
        var lo: usize = 0;
        var hi: usize = entries.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const cand = entries[mid].path;
            const min_p = @min(cand.len, prefix.len);
            const cmp = std.mem.order(u8, cand[0..min_p], prefix[0..min_p]);
            const ord: std.math.Order = if (cmp != .eq)
                cmp
            else if (cand.len <= prefix.len)
                .lt
            else
                std.math.order(cand[prefix.len], '/');
            switch (ord) {
                .lt => lo = mid + 1,
                .gt, .eq => hi = mid,
            }
        }
        return lo < entries.len and
            entries[lo].path.len > prefix.len and
            std.mem.startsWith(u8, entries[lo].path, prefix) and
            entries[lo].path[prefix.len] == '/';
    }

    fn baseTreeHasActiveDescendant(
        base_entries: []const tree_sum.PathEntry,
        deletes: []const []const u8,
        prefix: []const u8,
    ) bool {
        var lo: usize = 0;
        var hi: usize = base_entries.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const cand = base_entries[mid].path;
            const min_p = @min(cand.len, prefix.len);
            const cmp = std.mem.order(u8, cand[0..min_p], prefix[0..min_p]);
            const ord: std.math.Order = if (cmp != .eq)
                cmp
            else if (cand.len <= prefix.len)
                .lt
            else
                std.math.order(cand[prefix.len], '/');
            switch (ord) {
                .lt => lo = mid + 1,
                .gt, .eq => hi = mid,
            }
        }
        while (lo < base_entries.len) : (lo += 1) {
            const cand = base_entries[lo].path;
            if (cand.len <= prefix.len or !std.mem.startsWith(u8, cand, prefix) or cand[prefix.len] != '/') break;
            if (!pathInSortedSlice(deletes, cand)) return true;
        }
        return false;
    }

    fn termsSliceEql(a: []const tree_sum.Term, b: []const tree_sum.Term) bool {
        if (a.len != b.len) return false;
        for (a, b) |ta, tb| {
            if (!ta.eql(tb)) return false;
        }
        return true;
    }

    fn appendSerializedTreeEntry(
        allocator: Allocator,
        out: *std.ArrayList(u8),
        path: []const u8,
        mode: FileMode,
        terms: []const tree_sum.Term,
    ) !void {
        const extra: usize = 1 + (if (mode != .regular) @as(usize, 4) else 0) + 4 + terms.len * 36;
        try out.ensureUnusedCapacity(allocator, path.len + extra);
        out.appendSliceAssumeCapacity(path);
        out.appendAssumeCapacity(0);
        var buf: [4]u8 = undefined;
        if (mode != .regular) {
            std.mem.writeInt(u32, &buf, @intFromEnum(mode), .little);
            out.appendSliceAssumeCapacity(&buf);
        }
        std.mem.writeInt(u32, &buf, @intCast(terms.len), .little);
        out.appendSliceAssumeCapacity(&buf);
        for (terms) |t| {
            std.mem.writeInt(i32, &buf, t.coeff, .little);
            out.appendSliceAssumeCapacity(&buf);
            out.appendSliceAssumeCapacity(&t.hash);
        }
    }

    fn installFlatTreeOwned(
        allocator: Allocator,
        rc: *RuntimeCache,
        tid: TreeId,
        bytes: []u8,
        offsets: []u32,
    ) void {
        for (&rc.flat_trees) |*slot| {
            if (slot.tid == tid) {
                if (slot.bytes.len > 0) allocator.free(slot.bytes);
                if (slot.offsets.len > 0) allocator.free(slot.offsets);
                slot.bytes = bytes;
                slot.offsets = offsets;
                return;
            }
        }
        const idx = rc.flat_tree_cursor;
        rc.flat_tree_cursor = (idx + 1) % rc.flat_trees.len;
        if (rc.flat_trees[idx].bytes.len > 0) allocator.free(rc.flat_trees[idx].bytes);
        if (rc.flat_trees[idx].offsets.len > 0) allocator.free(rc.flat_trees[idx].offsets);
        rc.flat_trees[idx] = .{ .tid = tid, .bytes = bytes, .offsets = offsets };
    }

    fn getOrBuildFlatTree(
        allocator: Allocator,
        rc: *RuntimeCache,
        tid: TreeId,
        tree: *const TreeManifest,
    ) !usize {
        for (&rc.flat_trees, 0..) |*slot, i| {
            if (slot.tid == tid) return i;
        }
        var bytes: std.ArrayList(u8) = .empty;
        errdefer bytes.deinit(allocator);
        try bytes.ensureTotalCapacity(allocator, tree.entries.items.len * 72 + 64);

        var offsets: std.ArrayList(u32) = .empty;
        errdefer offsets.deinit(allocator);
        try offsets.ensureTotalCapacityPrecise(allocator, tree.entries.items.len + 1);
        offsets.appendAssumeCapacity(0);

        for (tree.entries.items) |e| {
            try appendSerializedTreeEntry(allocator, &bytes, e.path, e.mode, e.sum.terms.items);
            const end_u32 = std.math.cast(u32, bytes.items.len) orelse return error.OutOfMemory;
            offsets.appendAssumeCapacity(end_u32);
        }

        const owned_bytes = try bytes.toOwnedSlice(allocator);
        errdefer allocator.free(owned_bytes);
        const owned_offsets = try offsets.toOwnedSlice(allocator);

        const idx = rc.flat_tree_cursor;
        rc.flat_tree_cursor = (idx + 1) % rc.flat_trees.len;
        if (rc.flat_trees[idx].bytes.len > 0) allocator.free(rc.flat_trees[idx].bytes);
        if (rc.flat_trees[idx].offsets.len > 0) allocator.free(rc.flat_trees[idx].offsets);
        rc.flat_trees[idx] = .{ .tid = tid, .bytes = owned_bytes, .offsets = owned_offsets };
        return idx;
    }

    /// Intern a new tree by applying sorted `sorted_ops` on top of `base_tid` in O(F + k)
    /// without cloning the entire parent `TreeManifest` on incremental commits.
    pub fn internTreeApplyingOps(
        self: *RepoDb,
        base_tid: TreeId,
        sorted_ops: []const StagedTreeOp,
    ) !TreeId {
        if (sorted_ops.len == 0) return base_tid;
        for (sorted_ops, 0..) |op, i| {
            if (!tree_sum.isValidNormalizedPath(op.path)) return error.InvalidRepoPath;
            if (i > 0 and std.mem.order(u8, sorted_ops[i - 1].path, op.path) != .lt) {
                return error.InvalidRepoPath;
            }
        }

        if (self.treeHasConflicts(base_tid)) {
            var cloned = try (try self.getTree(base_tid)).clone(self.allocator);
            var owned = true;
            errdefer if (owned) cloned.deinit(self.allocator);
            for (sorted_ops) |op| {
                switch (op.kind) {
                    .delete => cloned.removePath(self.allocator, op.path),
                    .clean => try cloned.setCleanFileWithMode(self.allocator, op.path, op.clean_hash, op.mode),
                    .conflict => {
                        var sum: PathSum = .{};
                        errdefer sum.deinit(self.allocator);
                        for (op.conflict_terms) |t| try sum.addTermRaw(self.allocator, t.hash, t.coeff);
                        try cloned.setPathSumWithModeOwned(self.allocator, op.path, sum, op.mode);
                    },
                }
            }
            owned = false;
            return self.internTreeWithBaseHint(cloned, base_tid);
        }

        const rc_idx = try self.ensureTreeIndexPopulated();
        const base_tree = try self.getTree(base_tid);
        const b_items = base_tree.entries.items;

        var upserts: std.ArrayList(tree_sum.PathEntry) = .empty;
        errdefer {
            for (upserts.items) |*u| {
                self.allocator.free(u.path);
                u.sum.deinit(self.allocator);
            }
            upserts.deinit(self.allocator);
        }
        var deletes: std.ArrayList([]u8) = .empty;
        errdefer {
            for (deletes.items) |d| self.allocator.free(d);
            deletes.deinit(self.allocator);
        }

        var hasher = std.crypto.hash.Blake3.init(.{});
        hasher.update("ZIGVCS_TREE_V1\x00");
        var result_len: usize = 0;
        var any_term_conflict = false;

        var new_flat_bytes: std.ArrayList(u8) = .empty;
        errdefer new_flat_bytes.deinit(self.allocator);
        var new_flat_offsets: std.ArrayList(u32) = .empty;
        errdefer new_flat_offsets.deinit(self.allocator);
        var built_flat = false;

        if (self.runtime_cache != null and b_items.len >= 256 and sorted_ops.len <= 64 and b_items.len <= 10_000_000) {
            const rc = self.runtime_cache.?;
            const slot_idx = try getOrBuildFlatTree(self.allocator, rc, base_tid, base_tree);
            const flat = rc.flat_trees[slot_idx];
            if (flat.bytes.len <= std.math.maxInt(u32) / 2) {
                built_flat = true;
                try new_flat_bytes.ensureTotalCapacity(self.allocator, flat.bytes.len + sorted_ops.len * 96 + 64);
                try new_flat_offsets.ensureTotalCapacityPrecise(self.allocator, b_items.len + sorted_ops.len + 1);
                new_flat_offsets.appendAssumeCapacity(0);

                var ib: usize = 0;
                for (sorted_ops) |op| {
                    var lo: usize = ib;
                    var hi: usize = b_items.len;
                    while (lo < hi) {
                        const mid = lo + (hi - lo) / 2;
                        switch (std.mem.order(u8, b_items[mid].path, op.path)) {
                            .lt => lo = mid + 1,
                            .gt => hi = mid,
                            .eq => {
                                lo = mid;
                                break;
                            },
                        }
                    }

                    const span_count = lo - ib;
                    if (span_count > 0) {
                        const base_in_off = flat.offsets[ib];
                        const base_out_off: u32 = @intCast(new_flat_bytes.items.len);
                        const span_bytes = flat.bytes[base_in_off..flat.offsets[lo]];
                        hasher.update(span_bytes);
                        try new_flat_bytes.appendSlice(self.allocator, span_bytes);
                        for (flat.offsets[ib + 1 .. lo + 1]) |foff| {
                            new_flat_offsets.appendAssumeCapacity(base_out_off + (foff - base_in_off));
                        }
                        result_len += span_count;
                    }

                    const eq_match = lo < b_items.len and std.mem.eql(u8, b_items[lo].path, op.path);
                    const is_del = op.kind == .delete or (op.kind == .clean and tree_sum.hashEql(op.clean_hash, ABSENT_HASH));
                    if (eq_match) {
                        const be = b_items[lo];
                        if (is_del) {
                            const d_dup = try self.allocator.dupe(u8, be.path);
                            errdefer self.allocator.free(d_dup);
                            try deletes.append(self.allocator, d_dup);
                        } else {
                            var single_term: [1]tree_sum.Term = undefined;
                            const terms: []const tree_sum.Term = switch (op.kind) {
                                .clean => blk_t: {
                                    single_term[0] = .{ .hash = op.clean_hash, .coeff = 1 };
                                    break :blk_t &single_term;
                                },
                                .conflict => op.conflict_terms,
                                .delete => unreachable,
                            };
                            if (terms.len == 0) return error.EmptyPathSum;
                            if (terms.len > 1 or terms[0].coeff != 1) any_term_conflict = true;
                            const entry_start = new_flat_bytes.items.len;
                            try appendSerializedTreeEntry(self.allocator, &new_flat_bytes, op.path, op.mode, terms);
                            const end_u32 = std.math.cast(u32, new_flat_bytes.items.len) orelse return error.OutOfMemory;
                            new_flat_offsets.appendAssumeCapacity(end_u32);
                            hasher.update(new_flat_bytes.items[entry_start..]);
                            if (be.mode != op.mode or !termsSliceEql(be.sum.terms.items, terms)) {
                                const p_dup = try self.allocator.dupe(u8, op.path);
                                errdefer self.allocator.free(p_dup);
                                var sum: PathSum = .{};
                                errdefer sum.deinit(self.allocator);
                                try sum.terms.ensureTotalCapacityPrecise(self.allocator, terms.len);
                                sum.terms.appendSliceAssumeCapacity(terms);
                                try upserts.append(self.allocator, .{ .path = p_dup, .sum = sum, .mode = op.mode });
                            }
                            result_len += 1;
                        }
                        ib = lo + 1;
                    } else {
                        if (!is_del) {
                            var single_term: [1]tree_sum.Term = undefined;
                            const terms: []const tree_sum.Term = switch (op.kind) {
                                .clean => blk_t: {
                                    single_term[0] = .{ .hash = op.clean_hash, .coeff = 1 };
                                    break :blk_t &single_term;
                                },
                                .conflict => op.conflict_terms,
                                .delete => unreachable,
                            };
                            if (terms.len == 0) return error.EmptyPathSum;
                            if (terms.len > 1 or terms[0].coeff != 1) any_term_conflict = true;
                            const entry_start = new_flat_bytes.items.len;
                            try appendSerializedTreeEntry(self.allocator, &new_flat_bytes, op.path, op.mode, terms);
                            const end_u32 = std.math.cast(u32, new_flat_bytes.items.len) orelse return error.OutOfMemory;
                            new_flat_offsets.appendAssumeCapacity(end_u32);
                            hasher.update(new_flat_bytes.items[entry_start..]);
                            const p_dup = try self.allocator.dupe(u8, op.path);
                            errdefer self.allocator.free(p_dup);
                            var sum: PathSum = .{};
                            errdefer sum.deinit(self.allocator);
                            try sum.terms.ensureTotalCapacityPrecise(self.allocator, terms.len);
                            sum.terms.appendSliceAssumeCapacity(terms);
                            try upserts.append(self.allocator, .{ .path = p_dup, .sum = sum, .mode = op.mode });
                            result_len += 1;
                        }
                        ib = lo;
                    }
                }

                if (ib < b_items.len) {
                    const rem_count = b_items.len - ib;
                    const base_in_off = flat.offsets[ib];
                    const base_out_off: u32 = @intCast(new_flat_bytes.items.len);
                    const tail_bytes = flat.bytes[base_in_off..flat.offsets[b_items.len]];
                    hasher.update(tail_bytes);
                    try new_flat_bytes.appendSlice(self.allocator, tail_bytes);
                    for (flat.offsets[ib + 1 .. b_items.len + 1]) |foff| {
                        new_flat_offsets.appendAssumeCapacity(base_out_off + (foff - base_in_off));
                    }
                    result_len += rem_count;
                }
            }
        }

        if (!built_flat) {
            var ib: usize = 0;
            var io_idx: usize = 0;
            while (ib < b_items.len or io_idx < sorted_ops.len) {
                const ord: std.math.Order = if (ib < b_items.len and io_idx < sorted_ops.len)
                    std.mem.order(u8, b_items[ib].path, sorted_ops[io_idx].path)
                else if (ib < b_items.len)
                    .lt
                else
                    .gt;

                switch (ord) {
                    .lt => {
                        const be = b_items[ib];
                        tree_sum.feedTreeEntryHash(&hasher, be.path, be.mode, be.sum.terms.items);
                        result_len += 1;
                        ib += 1;
                    },
                    .gt => {
                        const op = sorted_ops[io_idx];
                        const is_del = op.kind == .delete or (op.kind == .clean and tree_sum.hashEql(op.clean_hash, ABSENT_HASH));
                        if (!is_del) {
                            var single_term: [1]tree_sum.Term = undefined;
                            const terms: []const tree_sum.Term = switch (op.kind) {
                                .clean => blk_t: {
                                    single_term[0] = .{ .hash = op.clean_hash, .coeff = 1 };
                                    break :blk_t &single_term;
                                },
                                .conflict => op.conflict_terms,
                                .delete => unreachable,
                            };
                            if (terms.len == 0) return error.EmptyPathSum;
                            if (terms.len > 1 or terms[0].coeff != 1) any_term_conflict = true;
                            tree_sum.feedTreeEntryHash(&hasher, op.path, op.mode, terms);
                            const p_dup = try self.allocator.dupe(u8, op.path);
                            errdefer self.allocator.free(p_dup);
                            var sum: PathSum = .{};
                            errdefer sum.deinit(self.allocator);
                            try sum.terms.ensureTotalCapacityPrecise(self.allocator, terms.len);
                            sum.terms.appendSliceAssumeCapacity(terms);
                            try upserts.append(self.allocator, .{ .path = p_dup, .sum = sum, .mode = op.mode });
                            result_len += 1;
                        }
                        io_idx += 1;
                    },
                    .eq => {
                        const be = b_items[ib];
                        const op = sorted_ops[io_idx];
                        const is_del = op.kind == .delete or (op.kind == .clean and tree_sum.hashEql(op.clean_hash, ABSENT_HASH));
                        if (is_del) {
                            const d_dup = try self.allocator.dupe(u8, be.path);
                            errdefer self.allocator.free(d_dup);
                            try deletes.append(self.allocator, d_dup);
                        } else {
                            var single_term: [1]tree_sum.Term = undefined;
                            const terms: []const tree_sum.Term = switch (op.kind) {
                                .clean => blk_t: {
                                    single_term[0] = .{ .hash = op.clean_hash, .coeff = 1 };
                                    break :blk_t &single_term;
                                },
                                .conflict => op.conflict_terms,
                                .delete => unreachable,
                            };
                            if (terms.len == 0) return error.EmptyPathSum;
                            if (terms.len > 1 or terms[0].coeff != 1) any_term_conflict = true;
                            tree_sum.feedTreeEntryHash(&hasher, op.path, op.mode, terms);
                            if (be.mode != op.mode or !termsSliceEql(be.sum.terms.items, terms)) {
                                const p_dup = try self.allocator.dupe(u8, op.path);
                                errdefer self.allocator.free(p_dup);
                                var sum: PathSum = .{};
                                errdefer sum.deinit(self.allocator);
                                try sum.terms.ensureTotalCapacityPrecise(self.allocator, terms.len);
                                sum.terms.appendSliceAssumeCapacity(terms);
                                try upserts.append(self.allocator, .{ .path = p_dup, .sum = sum, .mode = op.mode });
                            }
                            result_len += 1;
                        }
                        ib += 1;
                        io_idx += 1;
                    },
                }
            }
        }

        var target_hash: ArtifactHash = undefined;
        hasher.final(&target_hash);
        if (rc_idx.tree_index.get(target_hash)) |existing_tid| {
            new_flat_bytes.deinit(self.allocator);
            new_flat_offsets.deinit(self.allocator);
            for (upserts.items) |*u| {
                self.allocator.free(u.path);
                u.sum.deinit(self.allocator);
            }
            upserts.deinit(self.allocator);
            for (deletes.items) |d| self.allocator.free(d);
            deletes.deinit(self.allocator);
            return existing_tid;
        }

        var has_conflicts = any_term_conflict;
        if (!has_conflicts) {
            const del_slices: []const []const u8 = @ptrCast(deletes.items);
            for (upserts.items) |u| {
                if (hasDescendantInSortedEntries(upserts.items, u.path) or
                    baseTreeHasActiveDescendant(b_items, del_slices, u.path))
                {
                    has_conflicts = true;
                    break;
                }
                var slash_pos: usize = 0;
                while (std.mem.indexOfScalarPos(u8, u.path, slash_pos, '/')) |s_idx| {
                    const anc = u.path[0..s_idx];
                    if (findPathInSortedEntries(upserts.items, anc) or
                        (base_tree.findEntryIndex(anc).found and !pathInSortedSlice(del_slices, anc)))
                    {
                        has_conflicts = true;
                        break;
                    }
                    slash_pos = s_idx + 1;
                }
                if (has_conflicts) break;
            }
        }

        try self.trees.ensureUnusedCapacity(self.allocator, 1);
        try self.tree_deltas.ensureUnusedCapacity(self.allocator, 1);
        try self.tree_hashes.ensureUnusedCapacity(self.allocator, 1);
        try rc_idx.tree_index.ensureUnusedCapacity(self.allocator, 1);
        const tid: TreeId = @intCast(self.trees.items.len);

        const base_depth: u16 = self.getTreeDepth(base_tid);

        if (self.trees.items.len > 0 and
            base_depth + 1 < MAX_TREE_DELTA_DEPTH and
            (upserts.items.len + deletes.items.len) * 2 < result_len)
        {
            const owned_upserts = try upserts.toOwnedSlice(self.allocator);
            errdefer {
                for (owned_upserts) |*u| {
                    self.allocator.free(u.path);
                    u.sum.deinit(self.allocator);
                }
                self.allocator.free(owned_upserts);
            }
            const owned_deletes = try deletes.toOwnedSlice(self.allocator);
            errdefer {
                for (owned_deletes) |d| self.allocator.free(d);
                self.allocator.free(owned_deletes);
            }
            const flat_b: ?[]u8 = if (built_flat) try new_flat_bytes.toOwnedSlice(self.allocator) else null;
            errdefer if (flat_b) |fb| self.allocator.free(fb);
            const flat_o: ?[]u32 = if (built_flat) try new_flat_offsets.toOwnedSlice(self.allocator) else null;

            const td: CompactTreeDelta = .{
                .base_tid = base_tid,
                .depth = base_depth + 1,
                .has_conflicts = has_conflicts,
                .upserts = owned_upserts,
                .deletes = owned_deletes,
            };
            self.trees.appendAssumeCapacity(.{});
            self.tree_deltas.appendAssumeCapacity(td);
            self.tree_hashes.appendAssumeCapacity(target_hash);
            rc_idx.tree_index.putAssumeCapacity(target_hash, tid);
            rc_idx.tree_index_populated = self.tree_hashes.items.len;

            if (self.runtime_cache) |rc| {
                if (flat_b != null and flat_o != null) {
                    installFlatTreeOwned(self.allocator, rc, tid, flat_b.?, flat_o.?);
                }
                if (td.upserts.len + td.deletes.len <= 64) {
                    for (&rc.decoded_trees) |*slot| {
                        if (slot.tid == base_tid) {
                            if (applyCompactTreeDelta(self.allocator, &slot.manifest, td)) |_| {
                                rc.decoded_tree_tick +%= 1;
                                slot.tid = tid;
                                slot.stamp = rc.decoded_tree_tick;
                            } else |_| {
                                slot.manifest.deinit(self.allocator);
                                slot.* = .{};
                            }
                            break;
                        }
                    }
                }
            } else {
                if (flat_b) |fb| self.allocator.free(fb);
                if (flat_o) |fo| self.allocator.free(fo);
            }
            return tid;
        }

        var mat = try base_tree.clone(self.allocator);
        errdefer mat.deinit(self.allocator);
        const tmp_upserts = try upserts.toOwnedSlice(self.allocator);
        const tmp_deletes = try deletes.toOwnedSlice(self.allocator);
        var td_tmp: CompactTreeDelta = .{
            .base_tid = base_tid,
            .depth = base_depth + 1,
            .has_conflicts = has_conflicts,
            .upserts = tmp_upserts,
            .deletes = tmp_deletes,
        };
        defer td_tmp.deinit(self.allocator);
        try applyCompactTreeDelta(self.allocator, &mat, td_tmp);

        const flat_b: ?[]u8 = if (built_flat) try new_flat_bytes.toOwnedSlice(self.allocator) else null;
        errdefer if (flat_b) |fb| self.allocator.free(fb);
        const flat_o: ?[]u32 = if (built_flat) try new_flat_offsets.toOwnedSlice(self.allocator) else null;
        errdefer if (flat_o) |fo| self.allocator.free(fo);

        if (self.runtime_cache) |rc| {
            if (flat_b != null and flat_o != null) {
                installFlatTreeOwned(self.allocator, rc, tid, flat_b.?, flat_o.?);
            }
        } else {
            if (flat_b) |fb| self.allocator.free(fb);
            if (flat_o) |fo| self.allocator.free(fo);
        }

        self.trees.appendAssumeCapacity(mat);
        self.tree_deltas.appendAssumeCapacity(null);
        self.tree_hashes.appendAssumeCapacity(target_hash);
        rc_idx.tree_index.putAssumeCapacity(target_hash, tid);
        rc_idx.tree_index_populated = self.tree_hashes.items.len;
        return tid;
    }

    pub fn internTreeOwned(self: *RepoDb, manifest_in: TreeManifest) !TreeId {
        return self.internTreeWithBaseHint(manifest_in, null);
    }

    pub fn internTreeWithBaseHint(
        self: *RepoDb,
        manifest_in: TreeManifest,
        base_tid_opt: ?TreeId,
    ) !TreeId {
        var manifest = manifest_in;
        errdefer manifest.deinit(self.allocator);
        const rc_idx = try self.ensureTreeIndexPopulated();
        manifest.sortEntries();
        const target_hash = manifest.computeTreeHash();
        if (rc_idx.tree_index.get(target_hash)) |existing_tid| {
            manifest.deinit(self.allocator);
            return existing_tid;
        }
        try self.trees.ensureUnusedCapacity(self.allocator, 1);
        try self.tree_deltas.ensureUnusedCapacity(self.allocator, 1);
        try self.tree_hashes.ensureUnusedCapacity(self.allocator, 1);
        try rc_idx.tree_index.ensureUnusedCapacity(self.allocator, 1);
        const tid: TreeId = @intCast(self.trees.items.len);

        if (self.trees.items.len > 0) {
            if (self.runtime_cache) |rc| {
                if (base_tid_opt) |base_tid| {
                    if (base_tid < self.trees.items.len) {
                        const base_depth = self.getTreeDepth(base_tid);
                        if (base_depth + 1 < MAX_TREE_DELTA_DEPTH) {
                            const base_tree = try self.getTree(base_tid);
                            const counts = countTreeDeltaOps(base_tree.*, manifest);
                            if ((counts.upserts + counts.deletes) * 2 < manifest.entries.items.len) {
                                const td = try buildCompactTreeDelta(
                                    self.allocator,
                                    base_tid,
                                    base_depth + 1,
                                    manifest.hasConflicts(),
                                    base_tree.*,
                                    manifest,
                                );
                                self.trees.appendAssumeCapacity(.{});
                                self.tree_deltas.appendAssumeCapacity(td);
                                self.tree_hashes.appendAssumeCapacity(target_hash);
                                rc_idx.tree_index.putAssumeCapacity(target_hash, tid);
                                rc_idx.tree_index_populated = self.tree_hashes.items.len;

                                // Cache `manifest` directly in `decoded_trees` so the next commit hits O(1)
                                const slot_idx = rc.decoded_tree_cursor;
                                rc.decoded_tree_cursor = (rc.decoded_tree_cursor + 1) % rc.decoded_trees.len;
                                if (rc.decoded_trees[slot_idx].tid != std.math.maxInt(TreeId)) {
                                    rc.decoded_trees[slot_idx].manifest.deinit(self.allocator);
                                }
                                rc.decoded_trees[slot_idx] = .{ .tid = tid, .manifest = manifest };
                                return tid;
                            }
                        }
                    }
                }
            }
        }

        self.trees.appendAssumeCapacity(manifest);
        self.tree_deltas.appendAssumeCapacity(null);
        self.tree_hashes.appendAssumeCapacity(target_hash);
        rc_idx.tree_index.putAssumeCapacity(target_hash, tid);
        rc_idx.tree_index_populated = self.tree_hashes.items.len;
        return tid;
    }

    fn appendCommit(
        self: *RepoDb,
        parent1: ?CommitId,
        parent2: ?CommitId,
        root_tree_id: TreeId,
        author: []const u8,
        message: []const u8,
    ) !CommitId {
        const cid: CommitId = @intCast(self.commits.items.len);
        var ts: i64 = if (cid == 0) 0 else currentUnixTimestampSec();
        if (cid > 0) {
            if (parent1) |p1| {
                if (p1 < self.commits.items.len) {
                    ts = @max(ts, self.commits.items[p1].timestamp_sec);
                }
            }
            if (parent2) |p2| {
                if (p2 < self.commits.items.len) {
                    ts = @max(ts, self.commits.items[p2].timestamp_sec);
                }
            }
        }
        const tz_min: i16 = if (cid == 0) 0 else localTzOffsetMinForTimestamp(ts);
        return self.appendCommitWithTimestampAndTz(parent1, parent2, root_tree_id, author, message, ts, tz_min);
    }

    pub fn appendCommitWithTimestamp(
        self: *RepoDb,
        parent1: ?CommitId,
        parent2: ?CommitId,
        root_tree_id: TreeId,
        author: []const u8,
        message: []const u8,
        timestamp_sec: i64,
    ) !CommitId {
        const cid: CommitId = @intCast(self.commits.items.len);
        const tz_min: i16 = if (cid == 0 or timestamp_sec <= 0) 0 else localTzOffsetMinForTimestamp(timestamp_sec);
        return self.appendCommitWithTimestampAndTz(parent1, parent2, root_tree_id, author, message, timestamp_sec, tz_min);
    }

    pub fn appendCommitWithTimestampAndTz(
        self: *RepoDb,
        parent1: ?CommitId,
        parent2: ?CommitId,
        root_tree_id: TreeId,
        author: []const u8,
        message: []const u8,
        timestamp_sec: i64,
        tz_offset_min: i16,
    ) !CommitId {
        const cid: CommitId = @intCast(self.commits.items.len);
        const author_dup = try self.allocator.dupe(u8, author);
        errdefer self.allocator.free(author_dup);
        const message_dup = try self.allocator.dupe(u8, message);
        errdefer self.allocator.free(message_dup);
        try self.commits.append(self.allocator, .{
            .id = cid,
            .parent1 = parent1,
            .parent2 = parent2,
            .root_tree_id = root_tree_id,
            .author = author_dup,
            .message = message_dup,
            .timestamp_sec = timestamp_sec,
            .tz_offset_min = tz_offset_min,
        });
        return cid;
    }

    /// Compute a deterministic BLAKE3 structural hash for commit `cid` across its causal parent
    /// structural hashes, `root_tree_id` content hash, `author`, and `message`.
    /// Enables content-addressed commit negotiation across distributed clones (`fetch`, `pull`, `push`).
    pub fn computeCommitStructuralHash(self: *const RepoDb, cid: CommitId) ArtifactHash {
        if (cid == 0 or cid >= self.commits.items.len) return ABSENT_HASH;
        const c = self.commits.items[cid];
        const p1_hash = if (c.parent1) |p1| self.computeCommitStructuralHash(p1) else ABSENT_HASH;
        const p2_hash = if (c.parent2) |p2| self.computeCommitStructuralHash(p2) else ABSENT_HASH;
        const tree_hash = if (c.root_tree_id < self.tree_hashes.items.len)
            self.tree_hashes.items[c.root_tree_id]
        else
            (self.getTree(c.root_tree_id) catch return ABSENT_HASH).computeTreeHash();

        return computeCommitContentHash(p1_hash, p2_hash, tree_hash, c.author, c.message);
    }

    /// Canonical commit identity from already-validated parent and tree hashes.
    /// Allows bounded, topological import without recursively traversing shared ancestry.
    pub fn computeCommitContentHash(p1_hash: ArtifactHash, p2_hash: ArtifactHash, tree_hash: ArtifactHash, author: []const u8, message: []const u8) ArtifactHash {
        var hasher = std.crypto.hash.Blake3.init(.{});
        hasher.update("ZIGVCS_COMMIT_V1\n");
        hasher.update(&p1_hash);
        hasher.update(&p2_hash);
        hasher.update(&tree_hash);

        var len_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_buf, @intCast(author.len), .little);
        hasher.update(&len_buf);
        hasher.update(author);

        std.mem.writeInt(u32, &len_buf, @intCast(message.len), .little);
        hasher.update(&len_buf);
        hasher.update(message);

        var out: ArtifactHash = undefined;
        hasher.final(&out);
        return out;
    }

    // ========================================================================
    // 2. Oplog Snapshot & Atomic Undo / Redo
    // ========================================================================

    fn captureSnapshot(self: *const RepoDb, desc: []const u8) !OplogEntry {
        var entry: OplogEntry = .{
            .command_desc = try self.allocator.dupe(u8, desc),
        };
        errdefer entry.deinit(self.allocator);

        for (self.branches.items) |b| {
            var b_clone = try b.clone(self.allocator);
            errdefer b_clone.deinit(self.allocator);
            try entry.branches.append(self.allocator, b_clone);
        }
        for (self.worktrees.items) |w| {
            var w_clone = try w.clone(self.allocator);
            errdefer w_clone.deinit(self.allocator);
            try entry.worktrees.append(self.allocator, w_clone);
        }
        try entry.drafts.appendSlice(self.allocator, self.drafts.items);
        for (self.tags.items) |t| {
            var t_clone = try t.clone(self.allocator);
            errdefer t_clone.deinit(self.allocator);
            try entry.tags.append(self.allocator, t_clone);
        }
        for (self.remotes.items) |r| {
            var r_clone = try r.clone(self.allocator);
            errdefer r_clone.deinit(self.allocator);
            try entry.remotes.append(self.allocator, r_clone);
        }
        return entry;
    }

    fn clearRedoStack(self: *RepoDb) void {
        for (self.redo_stack.items) |*r| r.deinit(self.allocator);
        self.redo_stack.clearRetainingCapacity();
    }

    fn recordOplog(self: *RepoDb, desc: []const u8) !void {
        var snap = try self.captureSnapshot(desc);
        errdefer snap.deinit(self.allocator);
        try self.oplog.append(self.allocator, snap);
    }

    fn abortLastOplog(self: *RepoDb) void {
        if (self.oplog.pop()) |last| {
            var mut_last = last;
            mut_last.deinit(self.allocator);
        }
    }

    fn restoreFromSnapshot(self: *RepoDb, snap: OplogEntry) !void {
        var new_branches: std.ArrayList(BranchRecord) = .empty;
        errdefer {
            for (new_branches.items) |*b| b.deinit(self.allocator);
            new_branches.deinit(self.allocator);
        }
        for (snap.branches.items) |b| {
            var b_clone = try b.clone(self.allocator);
            errdefer b_clone.deinit(self.allocator);
            try new_branches.append(self.allocator, b_clone);
        }

        var new_worktrees: std.ArrayList(WorktreeRecord) = .empty;
        errdefer {
            for (new_worktrees.items) |*w| w.deinit(self.allocator);
            new_worktrees.deinit(self.allocator);
        }
        for (snap.worktrees.items) |w| {
            var w_clone = try w.clone(self.allocator);
            errdefer w_clone.deinit(self.allocator);
            try new_worktrees.append(self.allocator, w_clone);
        }

        var new_drafts: std.ArrayList(DraftEntry) = .empty;
        errdefer new_drafts.deinit(self.allocator);
        try new_drafts.appendSlice(self.allocator, snap.drafts.items);

        var new_tags: std.ArrayList(TagRecord) = .empty;
        errdefer {
            for (new_tags.items) |*t| t.deinit(self.allocator);
            new_tags.deinit(self.allocator);
        }
        for (snap.tags.items) |t| {
            var t_clone = try t.clone(self.allocator);
            errdefer t_clone.deinit(self.allocator);
            try new_tags.append(self.allocator, t_clone);
        }

        var new_remotes: std.ArrayList(RemoteRecord) = .empty;
        errdefer {
            for (new_remotes.items) |*r| r.deinit(self.allocator);
            new_remotes.deinit(self.allocator);
        }
        for (snap.remotes.items) |r| {
            var r_clone = try r.clone(self.allocator);
            errdefer r_clone.deinit(self.allocator);
            try new_remotes.append(self.allocator, r_clone);
        }

        // Swap in atomically now that all allocations have succeeded
        for (self.branches.items) |*b| b.deinit(self.allocator);
        self.branches.deinit(self.allocator);
        self.branches = new_branches;

        for (self.worktrees.items) |*w| w.deinit(self.allocator);
        self.worktrees.deinit(self.allocator);
        self.worktrees = new_worktrees;

        self.drafts.deinit(self.allocator);
        self.drafts = new_drafts;

        for (self.tags.items) |*t| t.deinit(self.allocator);
        self.tags.deinit(self.allocator);
        self.tags = new_tags;

        for (self.remotes.items) |*r| r.deinit(self.allocator);
        self.remotes.deinit(self.allocator);
        self.remotes = new_remotes;
    }

    /// Atomic Undo: restores `(branches, worktrees, drafts)` from the top of `oplog`
    /// while keeping all `blobs`, `trees`, and `commits` strictly monotonic!
    pub fn undo(self: *RepoDb) !bool {
        if (self.oplog.items.len == 0) return false;
        const top_idx = self.oplog.items.len - 1;
        const target_snap = self.oplog.items[top_idx];

        var redo_snap = try self.captureSnapshot(target_snap.command_desc);
        var redo_pushed = false;
        errdefer if (!redo_pushed) redo_snap.deinit(self.allocator);

        try self.redo_stack.append(self.allocator, redo_snap);
        redo_pushed = true;
        errdefer {
            var popped = self.redo_stack.pop().?;
            popped.deinit(self.allocator);
        }

        try self.restoreFromSnapshot(target_snap);
        try self.ensureActiveViewTreesMaterialized();

        var last = self.oplog.pop().?;
        last.deinit(self.allocator);
        return true;
    }

    /// Atomic Redo: re-applies the most recently undone state transition.
    pub fn redo(self: *RepoDb) !bool {
        if (self.redo_stack.items.len == 0) return false;
        const top_idx = self.redo_stack.items.len - 1;
        const target_snap = self.redo_stack.items[top_idx];

        var undo_snap = try self.captureSnapshot(target_snap.command_desc);
        var undo_pushed = false;
        errdefer if (!undo_pushed) undo_snap.deinit(self.allocator);

        try self.oplog.append(self.allocator, undo_snap);
        undo_pushed = true;
        errdefer {
            var popped = self.oplog.pop().?;
            popped.deinit(self.allocator);
        }

        try self.restoreFromSnapshot(target_snap);
        try self.ensureActiveViewTreesMaterialized();

        var next_snap = self.redo_stack.pop().?;
        next_snap.deinit(self.allocator);
        return true;
    }

    // ========================================================================
    // 3. Lookups & Draft Table Helpers
    // ========================================================================

    pub fn isInternalTrackingBranchName(name: []const u8) bool {
        return std.mem.startsWith(u8, name, "peers/") or std.mem.startsWith(u8, name, "reviews/");
    }

    pub fn findBranchByName(self: *const RepoDb, name: []const u8) ?BranchId {
        for (self.branches.items) |b| {
            if (std.mem.eql(u8, b.name, name)) return b.id;
        }
        return null;
    }

    pub const REMOTE_HEAD_PREFIX = "local.remote_head.";

    pub fn hasConfiguredRemoteOrPeer(self: *const RepoDb, remote_name: []const u8) bool {
        if (remote_name.len == 0) return false;
        if (self.findRemotePath(remote_name) != null) return true;
        var key_buf: [192]u8 = undefined;
        if (std.fmt.bufPrint(&key_buf, "local.peer.{s}", .{remote_name})) |k| {
            return self.getConfig(k) != null;
        } else |_| {
            const k = std.fmt.allocPrint(self.allocator, "local.peer.{s}", .{remote_name}) catch return false;
            defer self.allocator.free(k);
            return self.getConfig(k) != null;
        }
    }

    pub fn setRemoteTrackingHead(self: *RepoDb, remote_name: []const u8, branch_name: []const u8, cid: CommitId) !void {
        if (remote_name.len == 0 or branch_name.len == 0 or
            std.mem.indexOfScalar(u8, remote_name, '/') != null or
            cid >= self.commits.items.len) return;
        const cfg_key = try std.fmt.allocPrint(self.allocator, REMOTE_HEAD_PREFIX ++ "{s}/{s}", .{ remote_name, branch_name });
        defer self.allocator.free(cfg_key);
        var val_buf: [32]u8 = undefined;
        const val = try std.fmt.bufPrint(&val_buf, "{d}", .{cid});
        try self.setConfig(cfg_key, val);
    }

    pub fn removeRemoteTrackingHeads(self: *RepoDb, remote_name: []const u8) void {
        if (remote_name.len == 0) return;
        const prefix = std.fmt.allocPrint(self.allocator, REMOTE_HEAD_PREFIX ++ "{s}/", .{remote_name}) catch return;
        defer self.allocator.free(prefix);
        var idx = self.configs.items.len;
        while (idx > 0) {
            idx -= 1;
            if (std.mem.startsWith(u8, self.configs.items[idx].name, prefix)) {
                var removed = self.configs.orderedRemove(idx);
                removed.deinit(self.allocator);
            }
        }
    }

    pub fn renameRemoteTrackingHeads(self: *RepoDb, old_name: []const u8, new_name: []const u8) !void {
        if (old_name.len == 0 or new_name.len == 0 or std.mem.eql(u8, old_name, new_name)) return;
        if (std.mem.indexOfScalar(u8, new_name, '/') != null) return;
        const old_prefix = try std.fmt.allocPrint(self.allocator, REMOTE_HEAD_PREFIX ++ "{s}/", .{old_name});
        defer self.allocator.free(old_prefix);

        const Entry = struct { br: []u8, val: []u8 };
        var saved: std.ArrayList(Entry) = .empty;
        defer {
            for (saved.items) |it| {
                self.allocator.free(it.br);
                self.allocator.free(it.val);
            }
            saved.deinit(self.allocator);
        }

        for (self.configs.items) |cfg| {
            if (!std.mem.startsWith(u8, cfg.name, old_prefix)) continue;
            const br_dup = try self.allocator.dupe(u8, cfg.name[old_prefix.len..]);
            errdefer self.allocator.free(br_dup);
            const val_dup = try self.allocator.dupe(u8, cfg.path);
            errdefer self.allocator.free(val_dup);
            try saved.append(self.allocator, .{ .br = br_dup, .val = val_dup });
        }

        self.removeRemoteTrackingHeads(old_name);
        for (saved.items) |it| {
            const new_key = try std.fmt.allocPrint(self.allocator, REMOTE_HEAD_PREFIX ++ "{s}/{s}", .{ new_name, it.br });
            defer self.allocator.free(new_key);
            try self.setConfig(new_key, it.val);
        }
    }

    pub fn recordRemoteTrackingFromSnap(self: *RepoDb, remote_name: []const u8, remote: *const RepoDb) !void {
        if (remote_name.len == 0 or std.mem.indexOfScalar(u8, remote_name, '/') != null) return;

        const local_hashes = try self.computeAllCommitStructuralHashes(self.allocator);
        defer self.allocator.free(local_hashes);
        var local_hash_map = std.AutoHashMap(ArtifactHash, CommitId).init(self.allocator);
        defer local_hash_map.deinit();
        try local_hash_map.ensureTotalCapacity(@intCast(self.commits.items.len));
        for (local_hashes, 0..) |lh, l_idx| {
            if (l_idx > 0) local_hash_map.putAssumeCapacity(lh, @intCast(l_idx));
        }

        const remote_hashes = try remote.computeAllCommitStructuralHashes(self.allocator);
        defer self.allocator.free(remote_hashes);

        self.removeRemoteTrackingHeads(remote_name);
        for (remote.branches.items) |rbr| {
            if (isInternalTrackingBranchName(rbr.name)) continue;
            if (rbr.head_commit == 0) {
                if (remote.commits.items.len == 1 and self.commits.items.len == 1) {
                    try self.setRemoteTrackingHead(remote_name, rbr.name, 0);
                }
                continue;
            }
            if (rbr.head_commit < remote_hashes.len) {
                if (local_hash_map.get(remote_hashes[rbr.head_commit])) |mapped_cid| {
                    try self.setRemoteTrackingHead(remote_name, rbr.name, mapped_cid);
                }
            }
        }
    }

    pub fn resolveRemoteTrackingCommit(self: *const RepoDb, spec: []const u8) ?CommitId {
        const trimmed = if (std.mem.startsWith(u8, spec, "remotes/")) spec["remotes/".len..] else spec;
        const slash_idx = std.mem.indexOfScalar(u8, trimmed, '/') orelse return null;
        const remote_name = trimmed[0..slash_idx];
        const branch_name = trimmed[slash_idx + 1 ..];
        if (remote_name.len == 0 or branch_name.len == 0) return null;
        if (!self.hasConfiguredRemoteOrPeer(remote_name)) return null;

        var key_buf: [256]u8 = undefined;
        const cfg_val: ?[]const u8 = if (std.fmt.bufPrint(&key_buf, REMOTE_HEAD_PREFIX ++ "{s}/{s}", .{ remote_name, branch_name })) |k|
            self.getConfig(k)
        else |_| blk: {
            const k = std.fmt.allocPrint(self.allocator, REMOTE_HEAD_PREFIX ++ "{s}/{s}", .{ remote_name, branch_name }) catch return null;
            defer self.allocator.free(k);
            break :blk self.getConfig(k);
        };
        const cid_str = cfg_val orelse return null;
        const parsed = std.fmt.parseInt(CommitId, cid_str, 10) catch return null;
        if (parsed >= self.commits.items.len) return null;
        return parsed;
    }

    /// Resolve a local branch name, canonical tracking ref (`peers/<hex>/<branch>`),
    /// or friendly `<peer>/<branch>` / `remotes/<peer>/<branch>` alias (read/merge/rebase only).
    pub fn resolveBranchOrPeerRef(self: *const RepoDb, name: []const u8) ?BranchId {
        if (self.findBranchByName(name)) |bid| return bid;
        const trimmed = if (std.mem.startsWith(u8, name, "remotes/")) name["remotes/".len..] else name;
        const slash_idx = std.mem.indexOfScalar(u8, trimmed, '/') orelse return null;
        const peer_name = trimmed[0..slash_idx];
        const remote_br = trimmed[slash_idx + 1 ..];
        if (peer_name.len == 0 or remote_br.len == 0) return null;

        var key_buf: [192]u8 = undefined;
        const cfg_key = std.fmt.bufPrint(&key_buf, "local.peer.{s}", .{peer_name}) catch return null;
        const cfg_json = self.getConfig(cfg_key) orelse return null;
        const PeerMeta = struct { link: []const u8 = "" };
        const parsed = std.json.parseFromSlice(PeerMeta, self.allocator, cfg_json, .{ .ignore_unknown_fields = true }) catch return null;
        defer parsed.deinit();
        const link = @import("../collab/link.zig").Link.parse(parsed.value.link) catch return null;
        const proj_hex = std.fmt.bytesToHex(link.project, .lower);
        var full_buf: [512]u8 = undefined;
        if (std.fmt.bufPrint(&full_buf, "peers/{s}/{s}", .{ proj_hex, remote_br })) |full| {
            return self.findBranchByName(full);
        } else |_| {
            const full_alloc = std.fmt.allocPrint(self.allocator, "peers/{s}/{s}", .{ proj_hex, remote_br }) catch return null;
            defer self.allocator.free(full_alloc);
            return self.findBranchByName(full_alloc);
        }
    }

    /// Atomically publish an existing commit with optimistic concurrency control.
    /// `null` expects a missing branch. Leaves working copies and drafts untouched;
    /// callers must serialize transactions and persist before acknowledging success.
    pub fn compareAndSwapBranchHead(self: *RepoDb, name: []const u8, expected: ?CommitId, next: CommitId) !bool {
        if (next >= self.commits.items.len or name.len == 0) return error.InvalidRevision;
        if (self.findBranchByName(name)) |bid| {
            if (expected == null or self.branches.items[bid].head_commit != expected.?) return false;
            try self.recordOplog("publish-head");
            self.clearRedoStack();
            self.branches.items[bid].head_commit = next;
        } else {
            if (expected != null) return false;
            const owned_name = try self.allocator.dupe(u8, name);
            errdefer self.allocator.free(owned_name);
            try self.branches.ensureUnusedCapacity(self.allocator, 1);
            try self.recordOplog("publish-head-new-branch");
            self.clearRedoStack();
            self.branches.appendAssumeCapacity(.{ .id = @intCast(self.branches.items.len), .name = owned_name, .head_commit = next });
        }
        return true;
    }

    pub fn getOrCreateBranch(self: *RepoDb, name: []const u8, default_head: CommitId) !BranchId {
        if (name.len == 0 or default_head >= self.commits.items.len) return error.InvalidBranchName;
        if (self.findBranchByName(name)) |bid| return bid;
        const bid: BranchId = @intCast(self.branches.items.len);
        const name_dup = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(name_dup);
        try self.branches.append(self.allocator, .{
            .id = bid,
            .name = name_dup,
            .head_commit = default_head,
        });
        return bid;
    }

    pub fn getDraft(self: *const RepoDb, wt_id: WorktreeId, br_id: BranchId) ?TreeId {
        for (self.drafts.items) |d| {
            if (d.worktree_id == wt_id and d.branch_id == br_id) return d.tree_id;
        }
        return null;
    }

    fn setDraft(self: *RepoDb, wt_id: WorktreeId, br_id: BranchId, tree_id: ?TreeId) !void {
        for (self.drafts.items, 0..) |*d, idx| {
            if (d.worktree_id == wt_id and d.branch_id == br_id) {
                if (tree_id) |tid| {
                    d.tree_id = tid;
                } else {
                    _ = self.drafts.orderedRemove(idx);
                }
                return;
            }
        }
        if (tree_id) |tid| {
            try self.drafts.append(self.allocator, .{
                .worktree_id = wt_id,
                .branch_id = br_id,
                .tree_id = tid,
            });
        }
    }

    fn statCacheOrder(a_wt: WorktreeId, a_path: []const u8, b_wt: WorktreeId, b_path: []const u8) std.math.Order {
        if (a_wt < b_wt) return .lt;
        if (a_wt > b_wt) return .gt;
        return std.mem.order(u8, a_path, b_path);
    }

    fn findStatCacheIndex(self: *const RepoDb, wt_id: WorktreeId, path: []const u8) struct { found: bool, index: usize } {
        var lo: usize = 0;
        var hi: usize = self.stat_cache.items.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const item = self.stat_cache.items[mid];
            switch (statCacheOrder(item.worktree_id, item.path, wt_id, path)) {
                .lt => lo = mid + 1,
                .gt => hi = mid,
                .eq => return .{ .found = true, .index = mid },
            }
        }
        return .{ .found = false, .index = lo };
    }

    pub fn getStatCache(self: *const RepoDb, wt_id: WorktreeId, path: []const u8) ?StatCacheEntry {
        const loc = self.findStatCacheIndex(wt_id, path);
        if (loc.found) return self.stat_cache.items[loc.index];
        return null;
    }

    pub fn upsertStatCache(
        self: *RepoDb,
        wt_id: WorktreeId,
        path: []const u8,
        mtime_ns: i64,
        size_bytes: u64,
        hash: ArtifactHash,
        verified_stable: bool,
    ) !bool {
        const loc = self.findStatCacheIndex(wt_id, path);
        if (loc.found) {
            var sc = &self.stat_cache.items[loc.index];
            if (sc.mtime_ns == mtime_ns and
                sc.size_bytes == size_bytes and
                tree_sum.hashEql(sc.hash, hash) and
                sc.verified_stable == verified_stable)
            {
                return false;
            }
            sc.mtime_ns = mtime_ns;
            sc.size_bytes = size_bytes;
            sc.hash = hash;
            sc.verified_stable = verified_stable;
            return true;
        }
        const path_dup = try self.allocator.dupe(u8, path);
        errdefer self.allocator.free(path_dup);
        try self.stat_cache.insert(self.allocator, loc.index, .{
            .worktree_id = wt_id,
            .path = path_dup,
            .mtime_ns = mtime_ns,
            .size_bytes = size_bytes,
            .hash = hash,
            .verified_stable = verified_stable,
        });
        return true;
    }

    pub fn removeStatCache(self: *RepoDb, wt_id: WorktreeId, path: []const u8) bool {
        const loc = self.findStatCacheIndex(wt_id, path);
        if (loc.found) {
            self.stat_cache.items[loc.index].deinit(self.allocator);
            _ = self.stat_cache.orderedRemove(loc.index);
            return true;
        }
        return false;
    }

    /// Atomically apply a scanned working-tree manifest (`new_tid`) to worktree `wt_id`.
    /// Records an `oplog` entry if and only if the working tree actually changed!
    pub fn applyWorkingTreeSync(self: *RepoDb, wt_id: WorktreeId, new_tid: TreeId) !bool {
        const old_tid = self.worktrees.items[wt_id].working_tree_id;
        if (old_tid == new_tid) return false;

        try self.recordOplog("sync-worktree");
        self.clearRedoStack();
        const wt = &self.worktrees.items[wt_id];
        const head_cid = self.branches.items[wt.branch_id].head_commit;
        const head_tid = self.commits.items[head_cid].root_tree_id;

        wt.working_tree_id = new_tid;
        wt.is_dirty = (new_tid != head_tid);
        return true;
    }

    // ========================================================================
    // 4. Verified VCS State Machine Transitions
    // ========================================================================

    /// Edit or create a file at `path` inside worktree `wt_id`.
    pub fn editFile(self: *RepoDb, wt_id: WorktreeId, path: []const u8, content: []const u8) !void {
        return self.editFileWithMode(wt_id, path, content, .regular);
    }

    /// Edit or create a file at `path` with an explicit `FileMode` (`regular`, `executable`, `symlink`).
    pub fn editFileWithMode(
        self: *RepoDb,
        wt_id: WorktreeId,
        path: []const u8,
        content: []const u8,
        mode: FileMode,
    ) !void {
        const norm_path = try tree_sum.validateAndNormalizePath(self.allocator, path);
        defer self.allocator.free(norm_path);
        const cur_tid = self.worktrees.items[wt_id].working_tree_id;
        const cur_tree = try self.getTree(cur_tid);
        const prev_hash_opt = if (cur_tree.getPathSum(norm_path)) |ps| ps.getCleanHash() else null;
        const hash = try self.putBlobWithBaseHint(content, prev_hash_opt);
        var manifest = try (try self.getTree(cur_tid)).clone(self.allocator);
        var manifest_owned = true;
        errdefer if (manifest_owned) manifest.deinit(self.allocator);

        try manifest.setCleanFileWithMode(self.allocator, norm_path, hash, mode);
        manifest_owned = false;
        const new_tid = try self.internTreeWithBaseHint(manifest, cur_tid);

        try self.recordOplog("edit");
        self.clearRedoStack();
        const wt = &self.worktrees.items[wt_id];
        const head_tid = self.commits.items[self.branches.items[wt.branch_id].head_commit].root_tree_id;
        wt.working_tree_id = new_tid;
        wt.is_dirty = (new_tid != head_tid);
    }

    /// Delete a file at `path` inside worktree `wt_id`.
    pub fn deleteFile(self: *RepoDb, wt_id: WorktreeId, path: []const u8) !void {
        const norm_path = try tree_sum.validateAndNormalizePath(self.allocator, path);
        defer self.allocator.free(norm_path);
        const cur_tid = self.worktrees.items[wt_id].working_tree_id;
        var manifest = try (try self.getTree(cur_tid)).clone(self.allocator);
        var manifest_owned = true;
        errdefer if (manifest_owned) manifest.deinit(self.allocator);

        manifest.removePath(self.allocator, norm_path);
        manifest_owned = false;
        const new_tid = try self.internTreeWithBaseHint(manifest, cur_tid);

        try self.recordOplog("delete");
        self.clearRedoStack();
        const wt = &self.worktrees.items[wt_id];
        const head_tid = self.commits.items[self.branches.items[wt.branch_id].head_commit].root_tree_id;
        wt.working_tree_id = new_tid;
        wt.is_dirty = (new_tid != head_tid);
    }

    /// Commit a new `new_head_tid` from `wt_id` onto `br_id` while automatically updating or
    /// algebraically rebasing any *other* worktree (`wt_other != wt_id`) or shelved draft on `br_id`.
    fn finalizeWorktreeCommitOnBranch(
        self: *RepoDb,
        wt_id: WorktreeId,
        br_id: BranchId,
        old_head_cid: CommitId,
        parent2_cid: ?CommitId,
        new_head_tid: TreeId,
        author: []const u8,
        message: []const u8,
        oplog_desc: []const u8,
    ) !CommitId {
        const old_head_tid = self.commits.items[old_head_cid].root_tree_id;

        var has_other_on_branch = false;
        for (self.worktrees.items) |wt| {
            if (wt.id != wt_id and wt.branch_id == br_id) {
                has_other_on_branch = true;
                break;
            }
        }
        if (!has_other_on_branch) {
            for (self.drafts.items) |d| {
                if (d.worktree_id != wt_id and d.branch_id == br_id) {
                    has_other_on_branch = true;
                    break;
                }
            }
        }

        var other_wt_trees: ?[]TreeId = null;
        defer if (other_wt_trees) |s| self.allocator.free(s);
        var other_draft_trees: ?[]TreeId = null;
        defer if (other_draft_trees) |s| self.allocator.free(s);

        if (has_other_on_branch) {
            const wt_slice = try self.allocator.alloc(TreeId, self.worktrees.items.len);
            other_wt_trees = wt_slice;
            for (self.worktrees.items, 0..) |wt, idx| {
                if (wt.id != wt_id and wt.branch_id == br_id) {
                    if (!wt.is_dirty) {
                        wt_slice[idx] = new_head_tid;
                    } else {
                        wt_slice[idx] = try self.mergeTreeIds(old_head_tid, wt.working_tree_id, new_head_tid);
                    }
                } else {
                    wt_slice[idx] = wt.working_tree_id;
                }
            }

            const draft_slice = try self.allocator.alloc(TreeId, self.drafts.items.len);
            other_draft_trees = draft_slice;
            for (self.drafts.items, 0..) |d, idx| {
                if (d.worktree_id != wt_id and d.branch_id == br_id) {
                    draft_slice[idx] = try self.mergeTreeIds(old_head_tid, d.tree_id, new_head_tid);
                } else {
                    draft_slice[idx] = d.tree_id;
                }
            }
        }

        try self.recordOplog(oplog_desc);
        errdefer self.abortLastOplog();

        const new_cid = try self.appendCommit(
            old_head_cid,
            parent2_cid,
            new_head_tid,
            author,
            message,
        );

        self.branches.items[br_id].head_commit = new_cid;
        self.worktrees.items[wt_id].working_tree_id = new_head_tid;
        self.worktrees.items[wt_id].is_dirty = false;
        try self.setDraft(wt_id, br_id, null);

        if (other_wt_trees) |wt_slice| {
            for (self.worktrees.items, 0..) |*wt, idx| {
                if (wt.id != wt_id and wt.branch_id == br_id) {
                    wt.working_tree_id = wt_slice[idx];
                    wt.is_dirty = (wt.working_tree_id != new_head_tid);
                }
            }
        }
        if (other_draft_trees) |draft_slice| {
            for (self.drafts.items, 0..) |*d, idx| {
                if (d.worktree_id != wt_id and d.branch_id == br_id) {
                    d.tree_id = draft_slice[idx];
                }
            }
        }

        self.clearRedoStack();
        return new_cid;
    }

    /// Commit the working tree of `wt_id` to its checked-out branch.
    pub fn commitWorktree(
        self: *RepoDb,
        wt_id: WorktreeId,
        author: []const u8,
        message: []const u8,
    ) !CommitId {
        const wt = self.worktrees.items[wt_id];
        const br_id = wt.branch_id;
        const parent_cid = self.branches.items[br_id].head_commit;
        return self.finalizeWorktreeCommitOnBranch(
            wt_id,
            br_id,
            parent_cid,
            null,
            wt.working_tree_id,
            author,
            message,
            "commit",
        );
    }

    /// Safe Branch Switch (Pillar 1):
    /// Automatically shelves any dirty working tree into `drafts[wt_id][old_branch]` and
    /// restores `drafts[wt_id][target_branch]` (or the branch's head commit tree if clean).
    pub fn switchBranch(self: *RepoDb, wt_id: WorktreeId, target_branch_name: []const u8) !BranchId {
        try self.drafts.ensureUnusedCapacity(self.allocator, 1);
        try self.recordOplog("switch");
        errdefer self.abortLastOplog();

        const old_br = self.worktrees.items[wt_id].branch_id;
        const current_head = self.branches.items[old_br].head_commit;
        const target_br = try self.getOrCreateBranch(target_branch_name, current_head);

        if (old_br == target_br) {
            self.clearRedoStack();
            return target_br;
        }

        const wt_old = self.worktrees.items[wt_id];
        if (wt_old.is_dirty) {
            try self.setDraft(wt_id, old_br, wt_old.working_tree_id);
        } else {
            try self.setDraft(wt_id, old_br, null);
        }

        if (self.getDraft(wt_id, target_br)) |saved_draft_tid| {
            self.worktrees.items[wt_id].branch_id = target_br;
            self.worktrees.items[wt_id].working_tree_id = saved_draft_tid;
            self.worktrees.items[wt_id].is_dirty = true;
        } else {
            const head_cid = self.branches.items[target_br].head_commit;
            const head_tree_id = self.commits.items[head_cid].root_tree_id;
            self.worktrees.items[wt_id].branch_id = target_br;
            self.worktrees.items[wt_id].working_tree_id = head_tree_id;
            self.worktrees.items[wt_id].is_dirty = false;
        }
        try self.ensureActiveViewTreesMaterialized();
        self.clearRedoStack();
        return target_br;
    }

    /// Find Lowest Common Ancestor (LCA) commit in the commit DAG in O(C) topological sweep (`INV-2`: `parent < cid`).
    pub fn findLowestCommonAncestor(self: *const RepoDb, c1: CommitId, c2: CommitId) CommitId {
        if (c1 == c2) return c1;
        if (c1 >= self.commits.items.len or c2 >= self.commits.items.len) return 0;

        const max_cid = @max(c1, c2);
        const flags = self.allocator.alloc(u8, max_cid + 1) catch return 0;
        defer self.allocator.free(flags);
        @memset(flags, 0);

        flags[c1] |= 1;
        flags[c2] |= 2;

        var idx: usize = max_cid + 1;
        while (idx > 0) {
            idx -= 1;
            const f = flags[idx];
            if (f == 0) continue;
            if ((f & 3) == 3) return @intCast(idx);
            const rec = self.commits.items[idx];
            if (rec.parent1) |p1| flags[p1] |= f;
            if (rec.parent2) |p2| flags[p2] |= f;
        }
        return 0;
    }

    /// Find all Minimal Common Ancestors (MCAs / lowest common ancestors) of `c1` and `c2`:
    /// common ancestors `a` such that no other common ancestor `a'` has `a` as a strict ancestor.
    /// Exploits `INV-2` (`parent < cid`) to compute exact crisscross MCAs in a single O(C) downward pass!
    pub fn findMinimalCommonAncestors(
        self: *const RepoDb,
        allocator: Allocator,
        c1: CommitId,
        c2: CommitId,
    ) ![]CommitId {
        if (c1 >= self.commits.items.len or c2 >= self.commits.items.len) {
            const out = try allocator.alloc(CommitId, 1);
            out[0] = 0;
            return out;
        }
        if (c1 == c2) {
            const out = try allocator.alloc(CommitId, 1);
            out[0] = c1;
            return out;
        }

        const max_cid = @max(c1, c2);
        const flags = try allocator.alloc(u8, max_cid + 1);
        defer allocator.free(flags);
        @memset(flags, 0);

        flags[c1] |= 1;
        flags[c2] |= 2;

        var mcas: std.ArrayList(CommitId) = .empty;
        errdefer mcas.deinit(allocator);

        var idx: usize = max_cid + 1;
        while (idx > 0) {
            idx -= 1;
            var f = flags[idx];
            if (f == 0) continue;
            if ((f & 3) == 3) {
                if ((f & 4) == 0) {
                    try mcas.append(allocator, @intCast(idx));
                }
                f |= 4;
            }
            const rec = self.commits.items[idx];
            if (rec.parent1) |p1| flags[p1] |= f;
            if (rec.parent2) |p2| flags[p2] |= f;
        }

        if (mcas.items.len == 0) {
            try mcas.append(allocator, 0);
        }
        std.mem.reverse(CommitId, mcas.items);
        return mcas.toOwnedSlice(allocator);
    }

    /// Compute the Virtual Merge Base Tree for `c1` and `c2` (Recursive / Crisscross Merge):
    /// - If `c1` and `c2` have a unique LCA `l_0`, returns `commits[l_0].root_tree_id`.
    /// - If `c1` and `c2` form a Crisscross Merge with multiple incomparable MCAs `{l_0, l_1, ...}`,
    ///   recursively merges the MCA trees over their own LCA so that changes shared by all MCAs
    ///   (and subsequently reverted on one branch) are accurately represented in the virtual base!
    pub fn computeVirtualMergeBaseTree(self: *RepoDb, c1: CommitId, c2: CommitId) !TreeId {
        const mcas = try self.findMinimalCommonAncestors(self.allocator, c1, c2);
        defer self.allocator.free(mcas);

        var virtual_tid = self.commits.items[mcas[0]].root_tree_id;
        var prev_mca = mcas[0];
        for (mcas[1..]) |next_mca| {
            const meta_lca = self.findLowestCommonAncestor(prev_mca, next_mca);
            const meta_base_tid = self.commits.items[meta_lca].root_tree_id;
            const next_tid = self.commits.items[next_mca].root_tree_id;
            virtual_tid = try self.mergeTreeIds(meta_base_tid, virtual_tid, next_tid);
            prev_mca = next_mca;
        }
        return virtual_tid;
    }

    /// Check whether `base_bytes` and `cand_bytes` share >= 50% line similarity (or exact hash)
    /// for automatic rename/move detection across 3-way merges.
    fn areBlobsRenameSimilar(base_bytes: []const u8, cand_bytes: []const u8) bool {
        if (std.mem.eql(u8, base_bytes, cand_bytes)) return true;
        if (base_bytes.len < 8 or cand_bytes.len < 8) return false;
        if (diff3.isBinaryBlob(base_bytes) or diff3.isBinaryBlob(cand_bytes)) return false;

        var total_base_lines: usize = 0;
        var matched_lines: usize = 0;

        var it = std.mem.splitScalar(u8, std.mem.trimEnd(u8, base_bytes, "\n"), '\n');
        while (it.next()) |line| {
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len == 0) continue;
            total_base_lines += 1;
            if (std.mem.indexOf(u8, cand_bytes, trimmed) != null) {
                matched_lines += 1;
            }
        }
        return total_base_lines > 0 and (matched_lines * 2 >= total_base_lines);
    }

    /// Detect file renames where one side moved `old_path -> new_path` (with >= 50% similarity)
    /// while the other side modified `old_path`, lifting the 3-way merge onto `new_path` (`B_new + C_old - A_old`)!
    fn applySimilarityRenameDetection(
        self: *const RepoDb,
        base_tree: TreeManifest,
        ours_tree: TreeManifest,
        theirs_tree: TreeManifest,
        merged: *TreeManifest,
    ) !void {
        const DeletedMod = struct {
            old_path: []const u8,
            hash_a: ArtifactHash,
            hash_other: ArtifactHash,
        };

        var del_in_ours: std.ArrayList(DeletedMod) = .empty;
        defer del_in_ours.deinit(self.allocator);
        var del_in_theirs: std.ArrayList(DeletedMod) = .empty;
        defer del_in_theirs.deinit(self.allocator);
        var added_in_ours: std.ArrayList(tree_sum.PathEntry) = .empty;
        defer added_in_ours.deinit(self.allocator);
        var added_in_theirs: std.ArrayList(tree_sum.PathEntry) = .empty;
        defer added_in_theirs.deinit(self.allocator);

        const a_items = base_tree.entries.items;
        const b_items = ours_tree.entries.items;
        const c_items = theirs_tree.entries.items;

        var ia: usize = 0;
        var ib: usize = 0;
        var ic: usize = 0;

        while (ia < a_items.len or ib < b_items.len or ic < c_items.len) {
            var min_path: []const u8 = undefined;
            var has_min = false;
            if (ia < a_items.len) {
                min_path = a_items[ia].path;
                has_min = true;
            }
            if (ib < b_items.len and (!has_min or std.mem.order(u8, b_items[ib].path, min_path) == .lt)) {
                min_path = b_items[ib].path;
                has_min = true;
            }
            if (ic < c_items.len and (!has_min or std.mem.order(u8, c_items[ic].path, min_path) == .lt)) {
                min_path = c_items[ic].path;
                has_min = true;
            }

            const ea: ?tree_sum.PathEntry = if (ia < a_items.len and std.mem.eql(u8, a_items[ia].path, min_path)) blk: {
                const e = a_items[ia];
                ia += 1;
                break :blk e;
            } else null;

            const eb: ?tree_sum.PathEntry = if (ib < b_items.len and std.mem.eql(u8, b_items[ib].path, min_path)) blk: {
                const e = b_items[ib];
                ib += 1;
                break :blk e;
            } else null;

            const ec: ?tree_sum.PathEntry = if (ic < c_items.len and std.mem.eql(u8, c_items[ic].path, min_path)) blk: {
                const e = c_items[ic];
                ic += 1;
                break :blk e;
            } else null;

            if (ea) |base_e| {
                const hash_a = base_e.sum.getCleanHash() orelse continue;
                if (eb == null and ec != null) {
                    const hash_c = ec.?.sum.getCleanHash() orelse continue;
                    if (!tree_sum.hashEql(hash_c, hash_a)) {
                        try del_in_ours.append(self.allocator, .{
                            .old_path = base_e.path,
                            .hash_a = hash_a,
                            .hash_other = hash_c,
                        });
                    }
                } else if (ec == null and eb != null) {
                    const hash_b = eb.?.sum.getCleanHash() orelse continue;
                    if (!tree_sum.hashEql(hash_b, hash_a)) {
                        try del_in_theirs.append(self.allocator, .{
                            .old_path = base_e.path,
                            .hash_a = hash_a,
                            .hash_other = hash_b,
                        });
                    }
                }
            } else {
                if (eb != null and ec == null) {
                    try added_in_ours.append(self.allocator, eb.?);
                } else if (ec != null and eb == null) {
                    try added_in_theirs.append(self.allocator, ec.?);
                }
            }
        }

        const used_ours = try self.allocator.alloc(bool, added_in_ours.items.len);
        defer self.allocator.free(used_ours);
        @memset(used_ours, false);

        // Case 1: `ours` deleted `old_path` and added a similar `new_path`; `theirs` edited `old_path`
        for (del_in_ours.items) |dm| {
            const bytes_a_slice = self.getBlob(dm.hash_a) orelse continue;
            const bytes_a = try self.allocator.dupe(u8, bytes_a_slice);
            defer self.allocator.free(bytes_a);
            for (added_in_ours.items, 0..) |ours_cand, o_idx| {
                if (used_ours[o_idx]) continue;
                const hash_b = ours_cand.sum.getCleanHash() orelse continue;
                const bytes_b = self.getBlob(hash_b) orelse continue;

                if (tree_sum.hashEql(dm.hash_a, hash_b) or areBlobsRenameSimilar(bytes_a, bytes_b)) {
                    const sum_a = try PathSum.fromClean(self.allocator, dm.hash_a);
                    defer {
                        var mut_a = sum_a;
                        mut_a.deinit(self.allocator);
                    }
                    const sum_b = try PathSum.fromClean(self.allocator, hash_b);
                    defer {
                        var mut_b = sum_b;
                        mut_b.deinit(self.allocator);
                    }
                    const sum_c = try PathSum.fromClean(self.allocator, dm.hash_other);
                    defer {
                        var mut_c = sum_c;
                        mut_c.deinit(self.allocator);
                    }
                    const renamed_sum = try PathSum.threeWayMerge(self.allocator, sum_a, sum_b, sum_c);
                    try merged.setPathSumWithModeOwned(self.allocator, ours_cand.path, renamed_sum, ours_cand.mode);
                    merged.removePath(self.allocator, dm.old_path);
                    used_ours[o_idx] = true;
                    break;
                }
            }
        }

        const used_theirs = try self.allocator.alloc(bool, added_in_theirs.items.len);
        defer self.allocator.free(used_theirs);
        @memset(used_theirs, false);

        // Case 2: `theirs` deleted `old_path` and added a similar `new_path`; `ours` edited `old_path`
        for (del_in_theirs.items) |dm| {
            const bytes_a_slice = self.getBlob(dm.hash_a) orelse continue;
            const bytes_a = try self.allocator.dupe(u8, bytes_a_slice);
            defer self.allocator.free(bytes_a);
            for (added_in_theirs.items, 0..) |theirs_cand, t_idx| {
                if (used_theirs[t_idx]) continue;
                const hash_c = theirs_cand.sum.getCleanHash() orelse continue;
                const bytes_c = self.getBlob(hash_c) orelse continue;

                if (tree_sum.hashEql(dm.hash_a, hash_c) or areBlobsRenameSimilar(bytes_a, bytes_c)) {
                    const sum_a = try PathSum.fromClean(self.allocator, dm.hash_a);
                    defer {
                        var mut_a = sum_a;
                        mut_a.deinit(self.allocator);
                    }
                    const sum_b = try PathSum.fromClean(self.allocator, dm.hash_other);
                    defer {
                        var mut_b = sum_b;
                        mut_b.deinit(self.allocator);
                    }
                    const sum_c = try PathSum.fromClean(self.allocator, hash_c);
                    defer {
                        var mut_c = sum_c;
                        mut_c.deinit(self.allocator);
                    }
                    const renamed_sum = try PathSum.threeWayMerge(self.allocator, sum_a, sum_b, sum_c);
                    try merged.setPathSumWithModeOwned(self.allocator, theirs_cand.path, renamed_sum, theirs_cand.mode);
                    merged.removePath(self.allocator, dm.old_path);
                    used_theirs[t_idx] = true;
                    break;
                }
            }
        }
    }

    /// Compute 3-way algebraic tree merge (`B + C - A`) plus similarity rename detection and
    /// Pierce anchor-separated text hunk lifting!
    pub fn mergeTreeIds(
        self: *RepoDb,
        base_tid: TreeId,
        ours_tid: TreeId,
        theirs_tid: TreeId,
    ) !TreeId {
        if (base_tid == ours_tid) return theirs_tid;
        if (base_tid == theirs_tid) return ours_tid;

        const base_tree = (try self.getTree(base_tid)).*;
        const ours_tree = (try self.getTree(ours_tid)).*;
        const theirs_tree = (try self.getTree(theirs_tid)).*;

        var merged = try tree_sum.threeWayMergeTrees(
            self.allocator,
            base_tree,
            ours_tree,
            theirs_tree,
        );
        var merged_owned = true;
        errdefer if (merged_owned) merged.deinit(self.allocator);

        // 1. Similarity-Based Rename & Move Detection (`old_path -> new_path`)
        try self.applySimilarityRenameDetection(base_tree, ours_tree, theirs_tree, &merged);

        // 2. Sub-File Hunk Lifting: for any path with a 2-sided conflict (B + C - A),
        // run Pierce's anchor-separated 3-way text merger. If all regions between unique
        // anchors resolve cleanly, store the merged clean blob and collapse to `1 * M_clean`!
        for (merged.entries.items) |*entry| {
            if (entry.sum.extractTwoSidedConflict()) |two_sided| {
                const base_bytes = self.getBlob(two_sided.base) orelse continue;
                const ours_bytes = self.getBlob(two_sided.ours) orelse continue;
                const theirs_bytes = self.getBlob(two_sided.theirs) orelse continue;

                const hunk_res = try diff3.mergeTextAnchorDiff3(
                    self.allocator,
                    base_bytes,
                    ours_bytes,
                    theirs_bytes,
                    "ours",
                    "base",
                    "theirs",
                );
                defer self.allocator.free(hunk_res.bytes);

                if (hunk_res.is_clean) {
                    const clean_hash = try self.putBlob(hunk_res.bytes);
                    const clean_sum = try PathSum.fromClean(self.allocator, clean_hash);
                    entry.sum.deinit(self.allocator);
                    entry.sum = clean_sum;
                }
            }
        }

        merged_owned = false;
        return self.internTreeOwned(merged);
    }

    /// Total First-Class Conflict Merge (Pillar 2):
    /// Merges `source_branch_name` into `wt_id`'s current branch.
    /// Always creates a valid merge commit and never leaves the worktree wedged!
    pub fn mergeBranch(
        self: *RepoDb,
        wt_id: WorktreeId,
        source_branch_name: []const u8,
        author: []const u8,
        message: []const u8,
    ) !CommitId {
        const src_br = self.resolveBranchOrPeerRef(source_branch_name) orelse return error.BranchNotFound;
        const target_br = self.worktrees.items[wt_id].branch_id;
        const ours_cid = self.branches.items[target_br].head_commit;
        const theirs_cid = self.branches.items[src_br].head_commit;

        // Compute virtual merge base tree (handles both standard LCA and Crisscross Merges!)
        const base_tid = try self.computeVirtualMergeBaseTree(ours_cid, theirs_cid);
        const ours_tid = self.worktrees.items[wt_id].working_tree_id;
        const theirs_tid = self.commits.items[theirs_cid].root_tree_id;

        const merged_tid = try self.mergeTreeIds(base_tid, ours_tid, theirs_tid);
        return self.finalizeWorktreeCommitOnBranch(
            wt_id,
            target_br,
            ours_cid,
            theirs_cid,
            merged_tid,
            author,
            message,
            "merge",
        );
    }

    /// Check whether `ancestor` is in the ancestor set of `descendant`.
    /// Exploits `INV-2` (`parent < child`) for an allocation-minimal bounded downward sweep.
    pub fn isCommitAncestor(self: *const RepoDb, ancestor: CommitId, descendant: CommitId) bool {
        if (ancestor == descendant) return true;
        if (ancestor > descendant or descendant >= self.commits.items.len) return false;
        const span = @as(usize, descendant - ancestor) + 1;
        var stack_buf: [512]bool = undefined;
        var heap_buf: ?[]bool = null;
        const reachable: []bool = if (span <= stack_buf.len)
            stack_buf[0..span]
        else blk: {
            const b = self.allocator.alloc(bool, span) catch return false;
            heap_buf = b;
            break :blk b;
        };
        defer if (heap_buf) |hb| self.allocator.free(hb);
        @memset(reachable, false);
        reachable[span - 1] = true;

        var offset: usize = span - 1;
        while (offset > 0) : (offset -= 1) {
            if (!reachable[offset]) continue;
            const cur_cid = ancestor + @as(CommitId, @intCast(offset));
            const rec = self.commits.items[cur_cid];
            if (rec.parent1) |p1| {
                if (p1 == ancestor) return true;
                if (p1 > ancestor and p1 < cur_cid) reachable[p1 - ancestor] = true;
            }
            if (rec.parent2) |p2| {
                if (p2 == ancestor) return true;
                if (p2 > ancestor and p2 < cur_cid) reachable[p2 - ancestor] = true;
            }
        }
        return false;
    }

    fn computeAncestorMask(self: *const RepoDb, allocator: Allocator, seed: CommitId) ![]bool {
        if (self.commits.items.len == 0) return allocator.alloc(bool, 0);
        const bounded_seed = @min(seed, @as(CommitId, @intCast(self.commits.items.len - 1)));
        const mask = try allocator.alloc(bool, bounded_seed + 1);
        @memset(mask, false);
        mask[bounded_seed] = true;
        var idx: usize = bounded_seed + 1;
        while (idx > 0) {
            idx -= 1;
            if (!mask[idx]) continue;
            const rec = self.commits.items[idx];
            if (rec.parent1) |p1| {
                if (p1 < idx) mask[p1] = true;
            }
            if (rec.parent2) |p2| {
                if (p2 < idx) mask[p2] = true;
            }
        }
        return mask;
    }

    /// Atomically move `br_id` from `old_head_cid` to `new_head_cid` while algebraically
    /// auto-rebasing any dirty worktree (`wt.is_dirty`) or shelved draft (`db.drafts`) on `br_id`
    /// via `T_draft + T_new - T_old` (`dirty_draft_rebase_preserves_delta`).
    fn transitionBranchAndRebaseDrafts(
        self: *RepoDb,
        br_id: BranchId,
        old_head_cid: CommitId,
        new_head_cid: CommitId,
        oplog_desc: []const u8,
    ) !void {
        const old_head_tid = self.commits.items[old_head_cid].root_tree_id;
        const new_head_tid = self.commits.items[new_head_cid].root_tree_id;

        var new_wt_trees = try self.allocator.alloc(TreeId, self.worktrees.items.len);
        defer self.allocator.free(new_wt_trees);
        for (self.worktrees.items, 0..) |wt, idx| {
            if (wt.branch_id == br_id) {
                if (!wt.is_dirty) {
                    new_wt_trees[idx] = new_head_tid;
                } else {
                    new_wt_trees[idx] = try self.mergeTreeIds(old_head_tid, wt.working_tree_id, new_head_tid);
                }
            } else {
                new_wt_trees[idx] = wt.working_tree_id;
            }
        }

        var new_draft_trees = try self.allocator.alloc(TreeId, self.drafts.items.len);
        defer self.allocator.free(new_draft_trees);
        for (self.drafts.items, 0..) |d, idx| {
            if (d.branch_id == br_id) {
                new_draft_trees[idx] = try self.mergeTreeIds(old_head_tid, d.tree_id, new_head_tid);
            } else {
                new_draft_trees[idx] = d.tree_id;
            }
        }

        try self.recordOplog(oplog_desc);
        self.clearRedoStack();
        self.branches.items[br_id].head_commit = new_head_cid;
        for (self.worktrees.items, 0..) |*wt, idx| {
            wt.working_tree_id = new_wt_trees[idx];
            if (wt.branch_id == br_id) {
                wt.is_dirty = (wt.working_tree_id != new_head_tid);
            }
        }
        for (self.drafts.items, 0..) |*d, idx| {
            d.tree_id = new_draft_trees[idx];
        }
        try self.ensureActiveViewTreesMaterialized();
    }

    /// Algebraic Rebase (Pillar 2):
    /// Rebases the commit chain on `branch_name` onto `onto_branch_name` via `B + C - A`.
    /// - If `old_head_cid` is a merge commit whose `parent2` is an ancestor of `onto_head_cid`,
    ///   rebases the merge commit relative to `parent2` (`(B + C - A) + D - C = B + D - A`).
    /// - Otherwise, collects the full first-parent topological commit chain `(lca .. old_head_cid]`
    ///   and replays every commit in order onto `onto_head_cid`!
    /// - Any dirty worktree or shelved draft on `branch_name` is automatically rebased onto the new head!
    pub fn rebaseCommitOnto(
        self: *RepoDb,
        branch_name: []const u8,
        onto_branch_name: []const u8,
    ) !CommitId {
        const br_id = self.findBranchByName(branch_name) orelse return error.BranchNotFound;
        const onto_br_id = self.resolveBranchOrPeerRef(onto_branch_name) orelse return error.BranchNotFound;

        const old_head_cid = self.branches.items[br_id].head_commit;
        const onto_head_cid = self.branches.items[onto_br_id].head_commit;
        const old_commit = self.commits.items[old_head_cid];

        // Case 1: Rebasing a merge commit relative to its second parent `parent2`
        if (old_commit.parent2) |p2| {
            if (self.isCommitAncestor(p2, onto_head_cid)) {
                const parent_tid = self.commits.items[p2].root_tree_id;
                const commit_tid = old_commit.root_tree_id;
                const onto_tid = self.commits.items[onto_head_cid].root_tree_id;

                const rebased_tid = try self.mergeTreeIds(parent_tid, commit_tid, onto_tid);
                const author_copy = try self.allocator.dupe(u8, old_commit.author);
                defer self.allocator.free(author_copy);
                const msg_copy = try self.allocator.dupe(u8, old_commit.message);
                defer self.allocator.free(msg_copy);

                const new_cid = try self.appendCommit(
                    onto_head_cid,
                    null,
                    rebased_tid,
                    author_copy,
                    msg_copy,
                );
                try self.transitionBranchAndRebaseDrafts(br_id, old_head_cid, new_cid, "rebase");
                return new_cid;
            }
        }

        // Case 2: Collect topological first-parent chain `(lca .. old_head_cid]`
        const lca = self.findLowestCommonAncestor(old_head_cid, onto_head_cid);
        var chain: std.ArrayList(CommitId) = .empty;
        defer chain.deinit(self.allocator);

        var curr_opt: ?CommitId = old_head_cid;
        while (curr_opt) |cid| {
            if (cid == lca) break;
            try chain.append(self.allocator, cid);
            curr_opt = self.commits.items[cid].parent1;
        }
        // If `old_head_cid == lca` (e.g., rebasing a branch that is an ancestor of `onto`),
        // replay `old_head_cid` itself so the branch advances onto `onto_head_cid`.
        if (chain.items.len == 0) {
            try chain.append(self.allocator, old_head_cid);
        }

        // Reverse `chain` so we replay from oldest commit (just above `lca`) to `old_head_cid`
        std.mem.reverse(CommitId, chain.items);

        var current_onto_cid: CommitId = onto_head_cid;
        for (chain.items) |src_cid| {
            const src_rec = self.commits.items[src_cid];
            const src_parent_cid = src_rec.parent1 orelse 0;
            const parent_tid = self.commits.items[src_parent_cid].root_tree_id;
            const commit_tid = src_rec.root_tree_id;
            const onto_tid = self.commits.items[current_onto_cid].root_tree_id;

            const rebased_tid = try self.mergeTreeIds(parent_tid, commit_tid, onto_tid);
            const author_copy = try self.allocator.dupe(u8, src_rec.author);
            defer self.allocator.free(author_copy);
            const msg_copy = try self.allocator.dupe(u8, src_rec.message);
            defer self.allocator.free(msg_copy);

            current_onto_cid = try self.appendCommit(
                current_onto_cid,
                null,
                rebased_tid,
                author_copy,
                msg_copy,
            );
        }

        try self.transitionBranchAndRebaseDrafts(br_id, old_head_cid, current_onto_cid, "rebase");
        return current_onto_cid;
    }

    /// Resolve a conflicted path in `wt_id` to `resolved_bytes`, collapsing its `PathSum`
    /// to a single positive basis term `1 * hash(resolved_bytes)`.
    pub fn resolveFile(
        self: *RepoDb,
        wt_id: WorktreeId,
        path: []const u8,
        resolved_bytes: []const u8,
    ) !void {
        const norm_path = try tree_sum.validateAndNormalizePath(self.allocator, path);
        defer self.allocator.free(norm_path);
        const cur_tid = self.worktrees.items[wt_id].working_tree_id;
        const cur_tree = try self.getTree(cur_tid);
        const old_mode = cur_tree.getPathMode(norm_path) orelse .regular;
        const prev_hash_opt: ?ArtifactHash = if (cur_tree.getPathSum(norm_path)) |ps| blk_ph: {
            for (ps.terms.items) |t| {
                if (!tree_sum.hashEql(t.hash, ABSENT_HASH)) break :blk_ph t.hash;
            }
            break :blk_ph null;
        } else null;
        const clean_hash = try self.putBlobWithBaseHint(resolved_bytes, prev_hash_opt);
        var manifest = try (try self.getTree(cur_tid)).clone(self.allocator);
        var manifest_owned = true;
        errdefer if (manifest_owned) manifest.deinit(self.allocator);

        try manifest.setCleanFileWithMode(self.allocator, norm_path, clean_hash, old_mode);
        manifest_owned = false;
        const new_tid = try self.internTreeWithBaseHint(manifest, cur_tid);

        try self.recordOplog("resolve");
        self.clearRedoStack();
        const wt = &self.worktrees.items[wt_id];
        const head_tid = self.commits.items[self.branches.items[wt.branch_id].head_commit].root_tree_id;
        wt.working_tree_id = new_tid;
        wt.is_dirty = (new_tid != head_tid);
    }

    /// Attach a new isolated worktree to the single-file repository database.
    pub fn addWorktree(
        self: *RepoDb,
        name: []const u8,
        fs_path: []const u8,
        branch_name: []const u8,
    ) !WorktreeId {
        try self.worktrees.ensureUnusedCapacity(self.allocator, 1);
        const name_dup = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(name_dup);
        const path_dup = try self.allocator.dupe(u8, fs_path);
        errdefer self.allocator.free(path_dup);

        try self.recordOplog("worktree-add");
        errdefer self.abortLastOplog();

        const current_head = self.branches.items[0].head_commit;
        const br_id = try self.getOrCreateBranch(branch_name, current_head);
        const head_cid = self.branches.items[br_id].head_commit;
        const head_tid = self.commits.items[head_cid].root_tree_id;

        const wt_id: WorktreeId = @intCast(self.worktrees.items.len);
        self.worktrees.appendAssumeCapacity(.{
            .id = wt_id,
            .name = name_dup,
            .fs_path = path_dup,
            .branch_id = br_id,
            .working_tree_id = head_tid,
            .is_dirty = false,
            .is_open = true,
        });
        self.clearRedoStack();
        return wt_id;
    }

    /// Close a worktree without losing uncommitted drafts or undo history!
    /// (Fixes Fossil's `.fslckout` flaw documented in `fossil_tech_overview.wiki` §2.3.)
    pub fn closeWorktree(self: *RepoDb, wt_id: WorktreeId) !void {
        try self.drafts.ensureUnusedCapacity(self.allocator, 1);
        try self.recordOplog("worktree-close");
        errdefer self.abortLastOplog();
        const wt = self.worktrees.items[wt_id];
        if (wt.is_dirty) {
            try self.setDraft(wt_id, wt.branch_id, wt.working_tree_id);
        } else {
            try self.setDraft(wt_id, wt.branch_id, null);
        }
        self.worktrees.items[wt_id].is_open = false;
        self.clearRedoStack();
    }

    /// Reopen a previously closed worktree, automatically restoring its saved draft if any.
    pub fn reopenWorktree(self: *RepoDb, wt_id: WorktreeId) !void {
        try self.recordOplog("worktree-reopen");
        errdefer self.abortLastOplog();
        var wt = &self.worktrees.items[wt_id];
        wt.is_open = true;
        if (self.getDraft(wt_id, wt.branch_id)) |draft_tid| {
            wt.working_tree_id = draft_tid;
            wt.is_dirty = true;
        }
        try self.ensureActiveViewTreesMaterialized();
        self.clearRedoStack();
    }

    /// Find a worktree by its logical name (e.g. `"main-wt"`, `"wt1"`).
    pub fn findWorktreeByName(self: *const RepoDb, name: []const u8) ?WorktreeId {
        for (self.worktrees.items) |wt| {
            if (std.mem.eql(u8, wt.name, name)) return wt.id;
        }
        return null;
    }

    /// Algebraic Backout (`T_ours + T_parent(C) - T_C`, Pillar 2 `backout_conflict_cancels`):
    /// Reverts the changes introduced by `target_cid` (relative to its first parent) on `wt_id`.
    /// Even if `target_cid` was a conflicted merge commit (`B + C - A` over parent `B`),
    /// backing it out algebraically cancels the conflict back to clean `B`!
    pub fn backoutCommit(
        self: *RepoDb,
        wt_id: WorktreeId,
        target_cid: CommitId,
        author: []const u8,
        message: []const u8,
    ) !CommitId {
        if (target_cid >= self.commits.items.len) return error.InvalidCommitId;
        const target_rec = self.commits.items[target_cid];
        const parent_cid = target_rec.parent1 orelse 0;

        const target_tid = target_rec.root_tree_id;
        const parent_tid = self.commits.items[parent_cid].root_tree_id;
        const ours_tid = self.worktrees.items[wt_id].working_tree_id;

        // Compute `T_ours + T_parent(C) - T_C`
        const backed_out_tid = try self.mergeTreeIds(target_tid, ours_tid, parent_tid);
        const br_id = self.worktrees.items[wt_id].branch_id;
        const head_cid = self.branches.items[br_id].head_commit;
        return self.finalizeWorktreeCommitOnBranch(
            wt_id,
            br_id,
            head_cid,
            null,
            backed_out_tid,
            author,
            message,
            "backout",
        );
    }

    /// Algebraic Cherry-Pick (`T_ours + T_C - T_parent(C)`, Pillar 2 `cherryPick_then_backout_inv`):
    /// Applies the delta of `target_cid` (relative to its first parent) onto `wt_id`.
    /// By Theorem 6f (`cherryPick_then_backout_inv`), `cherryPickCommit(C)` followed by
    /// `backoutCommit(C)` is an exact algebraic identity!
    pub fn cherryPickCommit(
        self: *RepoDb,
        wt_id: WorktreeId,
        target_cid: CommitId,
        author: []const u8,
        message: []const u8,
    ) !CommitId {
        if (target_cid >= self.commits.items.len) return error.InvalidCommitId;
        const target_rec = self.commits.items[target_cid];
        const parent_cid = target_rec.parent1 orelse 0;

        const parent_tid = self.commits.items[parent_cid].root_tree_id;
        const target_tid = target_rec.root_tree_id;
        const ours_tid = self.worktrees.items[wt_id].working_tree_id;

        // Compute `T_ours + T_C - T_parent(C)`
        const picked_tid = try self.mergeTreeIds(parent_tid, ours_tid, target_tid);
        const br_id = self.worktrees.items[wt_id].branch_id;
        const head_cid = self.branches.items[br_id].head_commit;
        return self.finalizeWorktreeCommitOnBranch(
            wt_id,
            br_id,
            head_cid,
            null,
            picked_tid,
            author,
            message,
            "cherry-pick",
        );
    }

    /// Telescoping Multi-Commit Range Cherry-Pick (`zig-vcs cherry-pick A..B`, Lean 4 Theorem 12a
    /// `telescoping_range_cherry_pick_exact`):
    /// Forward-ports the entire net delta of commit range `(base_cid .. tip_cid]` onto `wt_id`
    /// in a single $O(F)$ algebraic merge `T_ours + T_{tip} - T_{base}`!
    pub fn cherryPickCommitRange(
        self: *RepoDb,
        wt_id: WorktreeId,
        base_cid: CommitId,
        tip_cid: CommitId,
        author: []const u8,
        message: []const u8,
    ) !CommitId {
        if (base_cid >= self.commits.items.len or tip_cid >= self.commits.items.len) {
            return error.InvalidCommitId;
        }
        const base_tid = self.commits.items[base_cid].root_tree_id;
        const tip_tid = self.commits.items[tip_cid].root_tree_id;
        const ours_tid = self.worktrees.items[wt_id].working_tree_id;

        const picked_tid = try self.mergeTreeIds(base_tid, ours_tid, tip_tid);
        const br_id = self.worktrees.items[wt_id].branch_id;
        const head_cid = self.branches.items[br_id].head_commit;
        return self.finalizeWorktreeCommitOnBranch(
            wt_id,
            br_id,
            head_cid,
            null,
            picked_tid,
            author,
            message,
            "cherry-pick-range",
        );
    }

    /// Telescoping Multi-Commit Range Backout (`zig-vcs backout A..B`, Lean 4 Theorem 12b
    /// `telescoping_range_backout_inverse`):
    /// Reverts the entire net delta of commit range `(base_cid .. tip_cid]` from `wt_id`
    /// in a single $O(F)$ algebraic merge `T_ours + T_{base} - T_{tip}`!
    pub fn backoutCommitRange(
        self: *RepoDb,
        wt_id: WorktreeId,
        base_cid: CommitId,
        tip_cid: CommitId,
        author: []const u8,
        message: []const u8,
    ) !CommitId {
        if (base_cid >= self.commits.items.len or tip_cid >= self.commits.items.len) {
            return error.InvalidCommitId;
        }
        const base_tid = self.commits.items[base_cid].root_tree_id;
        const tip_tid = self.commits.items[tip_cid].root_tree_id;
        const ours_tid = self.worktrees.items[wt_id].working_tree_id;

        const backed_out_tid = try self.mergeTreeIds(tip_tid, ours_tid, base_tid);
        const br_id = self.worktrees.items[wt_id].branch_id;
        const head_cid = self.branches.items[br_id].head_commit;
        return self.finalizeWorktreeCommitOnBranch(
            wt_id,
            br_id,
            head_cid,
            null,
            backed_out_tid,
            author,
            message,
            "backout-range",
        );
    }

    /// Jujutsu-Style Historical Commit Amend + Automatic Topological Descendant Cascade
    /// (`amend_cascade_reversible` & `amend_cascade_two_level_transitivity`):
    /// - Rewrites `target_cid_opt orelse head_commit` by folding in any dirty working-tree delta from `wt_id`
    ///   (and/or updating its commit message to `new_message`).
    /// - Automatically rebases every descendant commit `D` (`parent1` or `parent2`), branch pointer,
    ///   worktree, and saved draft via `T_D + T_{C'} - T_C` in a single atomic oplog transaction!
    pub fn amendCommit(
        self: *RepoDb,
        wt_id: WorktreeId,
        target_cid_opt: ?CommitId,
        new_message: ?[]const u8,
    ) !CommitId {
        const br_id = self.worktrees.items[wt_id].branch_id;
        const head_cid = self.branches.items[br_id].head_commit;
        const target_cid = target_cid_opt orelse head_cid;
        if (target_cid == 0 or target_cid >= self.commits.items.len) return error.InvalidCommitId;

        const old_target_tid = self.commits.items[target_cid].root_tree_id;
        const head_tid = self.commits.items[head_cid].root_tree_id;
        const wt_dirty = self.worktrees.items[wt_id].is_dirty;
        const working_tid = self.worktrees.items[wt_id].working_tree_id;

        const new_target_tid = if (wt_dirty)
            try self.mergeTreeIds(head_tid, old_target_tid, working_tid)
        else
            old_target_tid;

        return self.rewriteCommitAndCascadeDescendants(
            target_cid,
            new_target_tid,
            new_message,
            if (wt_dirty) wt_id else null,
        );
    }

    /// Compute a boolean mask over `0 .. count` marking commits reachable from any live
    /// `branch.head_commit`, `tag.target_commit`, or `extra_roots` in O(count) reverse topological order (`INV-2`).
    /// Prevents `amend` and `squash` from cascading onto retired/unreachable historical commits.
    fn computeLiveReachableCommits(
        self: *const RepoDb,
        count: usize,
        extra_roots: []const CommitId,
    ) ![]bool {
        const reachable = try self.allocator.alloc(bool, count);
        @memset(reachable, false);
        for (self.branches.items) |br| {
            if (br.head_commit > 0 and br.head_commit < count) {
                reachable[br.head_commit] = true;
            }
        }
        for (self.tags.items) |t| {
            if (t.target_commit > 0 and t.target_commit < count) {
                reachable[t.target_commit] = true;
            }
        }
        for (extra_roots) |rcid| {
            if (rcid > 0 and rcid < count) {
                reachable[rcid] = true;
            }
        }
        var rev_i: usize = count;
        while (rev_i > 1) {
            rev_i -= 1;
            if (!reachable[rev_i]) continue;
            const rec = self.commits.items[rev_i];
            if (rec.parent1) |p1| {
                if (p1 < count) reachable[p1] = true;
            }
            if (rec.parent2) |p2| {
                if (p2 < count) reachable[p2] = true;
            }
        }
        return reachable;
    }

    /// Rewrite `target_cid` with `new_target_tid` (and optional `new_message`) and topologically
    /// cascade the algebraic delta `T_{new} - T_{old}` to all descendant commits, branches, worktrees, and drafts.
    pub fn rewriteCommitAndCascadeDescendants(
        self: *RepoDb,
        target_cid: CommitId,
        new_target_tid: TreeId,
        new_message: ?[]const u8,
        absorbed_wt_id: ?WorktreeId,
    ) !CommitId {
        if (target_cid == 0 or target_cid >= self.commits.items.len) return error.InvalidCommitId;

        var remap = std.AutoHashMap(CommitId, CommitId).init(self.allocator);
        defer remap.deinit();

        const initial_commit_count = self.commits.items.len;
        const live_reachable = try self.computeLiveReachableCommits(initial_commit_count, &.{target_cid});
        defer self.allocator.free(live_reachable);

        // 1. Append the rewritten target commit `C'`
        const target_rec = self.commits.items[target_cid];
        const target_author = try self.allocator.dupe(u8, target_rec.author);
        defer self.allocator.free(target_author);
        const target_msg = try self.allocator.dupe(u8, new_message orelse target_rec.message);
        defer self.allocator.free(target_msg);

        const new_target_cid = try self.appendCommit(
            target_rec.parent1,
            target_rec.parent2,
            new_target_tid,
            target_author,
            target_msg,
        );
        try remap.put(target_cid, new_target_cid);

        // 2. Topologically scan `(target_cid + 1) .. initial_commit_count` and cascade to all live descendants
        for ((target_cid + 1)..initial_commit_count) |cid_usize| {
            if (!live_reachable[cid_usize]) continue;
            const cid: CommitId = @intCast(cid_usize);
            const rec = self.commits.items[cid];

            const mapped_p1 = if (rec.parent1) |p1| remap.get(p1) else null;
            const mapped_p2 = if (rec.parent2) |p2| remap.get(p2) else null;
            if (mapped_p1 == null and mapped_p2 == null) continue;

            var cascaded_tid = rec.root_tree_id;
            if (mapped_p1) |new_p1| {
                const old_p1 = rec.parent1.?;
                const old_p1_tid = self.commits.items[old_p1].root_tree_id;
                const new_p1_tid = self.commits.items[new_p1].root_tree_id;
                cascaded_tid = try self.mergeTreeIds(old_p1_tid, cascaded_tid, new_p1_tid);
            }
            if (mapped_p2) |new_p2| {
                const old_p2 = rec.parent2.?;
                const old_p2_tid = self.commits.items[old_p2].root_tree_id;
                const new_p2_tid = self.commits.items[new_p2].root_tree_id;
                cascaded_tid = try self.mergeTreeIds(old_p2_tid, cascaded_tid, new_p2_tid);
            }

            const a_copy = try self.allocator.dupe(u8, rec.author);
            defer self.allocator.free(a_copy);
            const m_copy = try self.allocator.dupe(u8, rec.message);
            defer self.allocator.free(m_copy);

            const is_legacy_ts = (rec.timestamp_sec >= 1700000000 and rec.timestamp_sec < 1700010000);
            const cascaded_ts: i64 = if (is_legacy_ts)
                currentUnixTimestampSec()
            else
                rec.timestamp_sec;
            const cascaded_tz: i16 = if (is_legacy_ts)
                localTzOffsetMinForTimestamp(cascaded_ts)
            else
                rec.tz_offset_min;
            const new_cid = try self.appendCommitWithTimestampAndTz(
                mapped_p1 orelse rec.parent1,
                mapped_p2 orelse rec.parent2,
                cascaded_tid,
                a_copy,
                m_copy,
                cascaded_ts,
                cascaded_tz,
            );
            try remap.put(cid, new_cid);
        }

        // 3. Pre-compute rebased trees for any dirty worktrees or drafts on affected branches
        var new_wt_trees = try self.allocator.alloc(TreeId, self.worktrees.items.len);
        defer self.allocator.free(new_wt_trees);
        for (self.worktrees.items, 0..) |wt, idx| {
            const old_head = self.branches.items[wt.branch_id].head_commit;
            if (remap.get(old_head)) |new_head| {
                const new_head_tid = self.commits.items[new_head].root_tree_id;
                if (!wt.is_dirty or (absorbed_wt_id != null and absorbed_wt_id.? == wt.id)) {
                    new_wt_trees[idx] = new_head_tid;
                } else {
                    const old_head_tid = self.commits.items[old_head].root_tree_id;
                    new_wt_trees[idx] = try self.mergeTreeIds(old_head_tid, wt.working_tree_id, new_head_tid);
                }
            } else {
                new_wt_trees[idx] = wt.working_tree_id;
            }
        }

        var new_draft_trees = try self.allocator.alloc(TreeId, self.drafts.items.len);
        defer self.allocator.free(new_draft_trees);
        for (self.drafts.items, 0..) |d, idx| {
            const old_head = self.branches.items[d.branch_id].head_commit;
            if (remap.get(old_head)) |new_head| {
                const old_head_tid = self.commits.items[old_head].root_tree_id;
                const new_head_tid = self.commits.items[new_head].root_tree_id;
                new_draft_trees[idx] = try self.mergeTreeIds(old_head_tid, d.tree_id, new_head_tid);
            } else {
                new_draft_trees[idx] = d.tree_id;
            }
        }

        // 4. Record atomic oplog snapshot and commit all remapped pointers
        try self.recordOplog("amend");
        errdefer self.abortLastOplog();

        for (self.branches.items) |*br| {
            if (remap.get(br.head_commit)) |new_head| {
                br.head_commit = new_head;
            }
        }
        for (self.worktrees.items, 0..) |*wt, idx| {
            wt.working_tree_id = new_wt_trees[idx];
            if (absorbed_wt_id != null and absorbed_wt_id.? == wt.id) {
                wt.is_dirty = false;
                try self.setDraft(wt.id, wt.branch_id, null);
            }
        }
        for (self.drafts.items, 0..) |*d, idx| {
            d.tree_id = new_draft_trees[idx];
        }
        for (self.tags.items) |*t| {
            if (remap.get(t.target_commit)) |new_cid| {
                t.target_commit = new_cid;
            }
        }

        try self.ensureActiveViewTreesMaterialized();
        self.clearRedoStack();
        return new_target_cid;
    }

    // ========================================================================
    // 4b. Transactional Tags, Revision Specifier Resolver, Bisect & Search
    // ========================================================================

    /// Find the commit pointed to by tag `name`, if any.
    pub fn findTagByName(self: *const RepoDb, name: []const u8) ?CommitId {
        for (self.tags.items) |t| {
            if (std.mem.eql(u8, t.name, name)) return t.target_commit;
        }
        return null;
    }

    /// Create or update a named tag without recording an oplog snapshot (used during bulk import).
    pub fn putTagNoOplog(self: *RepoDb, name: []const u8, target_cid: CommitId) !void {
        if (name.len == 0) return error.InvalidTagName;
        if (target_cid >= self.commits.items.len) return error.InvalidCommitId;

        for (self.tags.items) |*t| {
            if (std.mem.eql(u8, t.name, name)) {
                t.target_commit = target_cid;
                return;
            }
        }

        try self.tags.ensureUnusedCapacity(self.allocator, 1);
        const name_dup = try self.allocator.dupe(u8, name);
        self.tags.appendAssumeCapacity(.{
            .name = name_dup,
            .target_commit = target_cid,
        });
    }

    /// Record a single atomic oplog checkpoint prior to a bulk import.
    pub fn recordImportOplog(self: *RepoDb) !void {
        try self.recordOplog("git-import");
        self.clearRedoStack();
    }

    /// Create or update a named tag pointing to `target_cid` (with atomic oplog undo/redo).
    pub fn createTag(self: *RepoDb, name: []const u8, target_cid: CommitId) !void {
        if (name.len == 0) return error.InvalidTagName;
        if (target_cid >= self.commits.items.len) return error.InvalidCommitId;

        for (self.tags.items) |*t| {
            if (std.mem.eql(u8, t.name, name)) {
                try self.recordOplog("tag-update");
                self.clearRedoStack();
                t.target_commit = target_cid;
                return;
            }
        }

        try self.tags.ensureUnusedCapacity(self.allocator, 1);
        const name_dup = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(name_dup);

        try self.recordOplog("tag-create");
        self.clearRedoStack();
        self.tags.appendAssumeCapacity(.{
            .name = name_dup,
            .target_commit = target_cid,
        });
    }

    /// Delete a named tag (with atomic oplog undo/redo).
    pub fn deleteTag(self: *RepoDb, name: []const u8) !bool {
        for (self.tags.items, 0..) |t, idx| {
            if (std.mem.eql(u8, t.name, name)) {
                try self.recordOplog("tag-delete");
                self.clearRedoStack();
                var removed = self.tags.orderedRemove(idx);
                removed.deinit(self.allocator);
                return true;
            }
        }
        return false;
    }

    /// Resolve a revision specifier (`HEAD`, `@`, `<branch>`, `<tag>`, `c<id>`, `<id>`)
    /// with optional chained ancestry operators (`~N`, `^`, `^1`, `^2`), e.g.:
    /// - `"HEAD~2"` -> 2nd first-parent ancestor of `wt_id`'s branch head
    /// - `"main^2"` -> second merge parent of `main`
    /// - `"v1.0.0~1"` -> parent of tag `v1.0.0`
    pub fn resolveRevision(self: *const RepoDb, wt_id: WorktreeId, spec: []const u8) !CommitId {
        if (spec.len == 0) return error.InvalidRevisionSpec;

        const mod_idx: usize = if (std.mem.startsWith(u8, spec, "@-"))
            1
        else
            (std.mem.indexOfAny(u8, spec, "~^") orelse spec.len);
        const base_str = spec[0..mod_idx];
        const mods = spec[mod_idx..];

        var curr_cid: CommitId = blk: {
            if (std.mem.eql(u8, base_str, "HEAD") or std.mem.eql(u8, base_str, "@")) {
                const bid = self.worktrees.items[wt_id].branch_id;
                break :blk self.branches.items[bid].head_commit;
            }
            if (self.findBranchByName(base_str)) |bid| {
                break :blk self.branches.items[bid].head_commit;
            }
            if (self.resolveRemoteTrackingCommit(base_str)) |rcid| {
                break :blk rcid;
            }
            if (self.resolveBranchOrPeerRef(base_str)) |bid| {
                break :blk self.branches.items[bid].head_commit;
            }
            if (self.findTagByName(base_str)) |tcid| {
                break :blk tcid;
            }
            const stripped = if (std.mem.startsWith(u8, base_str, "c")) base_str[1..] else base_str;
            const parsed = std.fmt.parseInt(CommitId, stripped, 10) catch return error.UnknownRevision;
            if (parsed >= self.commits.items.len) return error.InvalidCommitId;
            break :blk parsed;
        };

        var pos: usize = 0;
        while (pos < mods.len) {
            const op = mods[pos];
            pos += 1;
            const num_start = pos;
            while (pos < mods.len and std.ascii.isDigit(mods[pos])) : (pos += 1) {}
            const count: u32 = if (pos > num_start)
                try std.fmt.parseInt(u32, mods[num_start..pos], 10)
            else
                1;

            if (op == '~' or op == '-') {
                for (0..count) |_| {
                    curr_cid = self.commits.items[curr_cid].parent1 orelse return error.RevisionAncestorOutOfBounds;
                }
            } else if (op == '^') {
                if (count == 0) {
                    // `rev^0` is `rev` itself
                } else if (count == 1) {
                    curr_cid = self.commits.items[curr_cid].parent1 orelse return error.RevisionAncestorOutOfBounds;
                } else if (count == 2) {
                    curr_cid = self.commits.items[curr_cid].parent2 orelse return error.RevisionAncestorOutOfBounds;
                } else {
                    return error.UnsupportedParentIndex;
                }
            } else {
                return error.InvalidRevisionSpec;
            }
        }

        return curr_cid;
    }

    /// Zero-Checkout In-Memory Binary Search (`zig-vcs bisect <good_rev> <bad_rev> <path> <needle>`):
    /// Walks the first-parent commit lineage `(good_cid .. bad_cid]` and performs an $O(\log N)$
    /// binary search in memory (without touching the working directory on disk!) to find the
    /// exact first commit that introduced `needle` into `path` (or introduced a conflict if `needle == "CONFLICT"`).
    pub fn bisectCommitRange(
        self: *const RepoDb,
        allocator: Allocator,
        good_cid: CommitId,
        bad_cid: CommitId,
        path: []const u8,
        needle: []const u8,
    ) !CommitId {
        if (good_cid >= self.commits.items.len or bad_cid >= self.commits.items.len) {
            return error.InvalidCommitId;
        }
        const norm_path = try tree_sum.validateAndNormalizePath(allocator, path);
        defer allocator.free(norm_path);

        var lineage: std.ArrayList(CommitId) = .empty;
        defer lineage.deinit(allocator);

        var curr_opt: ?CommitId = bad_cid;
        var found_good = false;
        while (curr_opt) |cid| {
            if (cid == good_cid) {
                found_good = true;
                break;
            }
            try lineage.append(allocator, cid);
            curr_opt = self.commits.items[cid].parent1;
        }
        if (!found_good or lineage.items.len == 0) return error.InvalidBisectRange;

        // Reverse so `lineage[0]` is the oldest child of `good_cid` and `lineage[len-1] == bad_cid`
        std.mem.reverse(CommitId, lineage.items);

        var lo: usize = 0;
        var hi: usize = lineage.items.len - 1;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const mid_cid = lineage.items[mid];
            if (self.commitMatchesBisectPredicate(mid_cid, norm_path, needle)) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }

        return lineage.items[lo];
    }

    fn commitMatchesBisectPredicate(
        self: *const RepoDb,
        cid: CommitId,
        norm_path: []const u8,
        needle: []const u8,
    ) bool {
        const tree = (self.getTree(self.commits.items[cid].root_tree_id) catch return false).*;
        const sum = tree.getPathSum(norm_path) orelse return false;
        if (std.mem.eql(u8, needle, "CONFLICT")) {
            return sum.isConflicted();
        }
        if (sum.getCleanHash()) |h| {
            const bytes = self.getBlob(h) orelse return false;
            return std.mem.indexOf(u8, bytes, needle) != null;
        }
        for (sum.terms.items) |t| {
            if (t.coeff > 0) {
                const bytes = self.getBlob(t.hash) orelse continue;
                if (std.mem.indexOf(u8, bytes, needle) != null) return true;
            }
        }
        return false;
    }

    const SinglePathState = union(enum) {
        absent,
        conflicted,
        clean: ArtifactHash,
    };

    fn lookupPathStateInTree(self: *const RepoDb, tid: TreeId, norm_path: []const u8) !SinglePathState {
        if (self.runtime_cache) |rc| {
            if (rc.blob_backing) |backing| {
                if (!backing.is_spool) {
                    const res = try backing.lookupPathInTree(self, tid, norm_path);
                    return switch (res) {
                        .absent => .absent,
                        .conflicted => .conflicted,
                        .clean => |h| .{ .clean = h },
                    };
                }
            }
        }
        const tree = (try self.getTree(tid)).*;
        const sum = tree.getPathSum(norm_path) orelse return .absent;
        if (sum.getCleanHash()) |ch| return .{ .clean = ch };
        if (sum.isAbsentClean()) return .absent;
        return .conflicted;
    }

    fn treeDeltaMayTouchExactPath(self: *const RepoDb, old_tid: TreeId, new_tid: TreeId, norm_path: []const u8) bool {
        if (old_tid == new_tid) return false;
        if (new_tid < self.tree_deltas.items.len) {
            if (self.tree_deltas.items[new_tid]) |td| {
                if (td.base_tid == old_tid) {
                    // Binary search `td.upserts`
                    var lo: usize = 0;
                    var hi: usize = td.upserts.len;
                    while (lo < hi) {
                        const mid = lo + (hi - lo) / 2;
                        switch (std.mem.order(u8, td.upserts[mid].path, norm_path)) {
                            .lt => lo = mid + 1,
                            .gt => hi = mid,
                            .eq => return true,
                        }
                    }
                    lo = 0;
                    hi = td.deletes.len;
                    while (lo < hi) {
                        const mid = lo + (hi - lo) / 2;
                        switch (std.mem.order(u8, td.deletes[mid], norm_path)) {
                            .lt => lo = mid + 1,
                            .gt => hi = mid,
                            .eq => return true,
                        }
                    }
                    return false;
                }
            }
        }
        if (new_tid < self.tree_stored.items.len and self.tree_stored.items[new_tid].stored) {
            if (self.tree_stored.items[new_tid].base_tid) |base| {
                if (base == old_tid) {
                    if (self.runtime_cache) |rc| {
                        if (rc.blob_backing) |backing| {
                            if (!backing.is_spool) {
                                return backing.storedDeltaTouchesPathFilter(
                                    self.allocator,
                                    new_tid,
                                    self.tree_hashes.items[new_tid],
                                    old_tid,
                                    norm_path,
                                ) catch true;
                            }
                        }
                    }
                }
            }
        }
        return true;
    }

    /// Instant Pickaxe History Search (`zig-vcs search <needle>`):
    /// Scans all commits in topological order and reports every commit `(c<id>, author, message, path)`
    /// that newly introduced a line containing `needle`.
    /// Uses 1-step delta-forest DFS blob pre-filtering + per-commit delta inspection so unchanged
    /// blobs and unchanged tree entries are never decoded.
    pub fn searchHistory(
        self: *const RepoDb,
        allocator: Allocator,
        needle: []const u8,
    ) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        if (self.commits.items.len <= 1) return out.toOwnedSlice(allocator);

        if (needle.len == 0 or self.blobs.items.len == 0) {
            for (self.commits.items, 0..) |c, cid| {
                if (cid == 0) continue;
                const cur_tree = (try self.getTree(c.root_tree_id)).*;
                const parent_cid = c.parent1 orelse 0;
                const parent_tree = (try self.getTree(self.commits.items[parent_cid].root_tree_id)).*;

                for (cur_tree.entries.items) |entry| {
                    const cur_hash = entry.sum.getCleanHash() orelse continue;
                    const parent_hash = if (parent_tree.getPathSum(entry.path)) |ps| ps.getCleanHash() else null;
                    if (parent_hash != null and tree_sum.hashEql(cur_hash, parent_hash.?)) continue;

                    const cur_bytes = self.getBlob(cur_hash) orelse continue;
                    const parent_bytes = if (parent_hash) |ph| (self.getBlob(ph) orelse "") else "";

                    if (std.mem.indexOf(u8, cur_bytes, needle) != null and
                        std.mem.indexOf(u8, parent_bytes, needle) == null)
                    {
                        var it = std.mem.splitScalar(u8, std.mem.trimEnd(u8, cur_bytes, "\n"), '\n');
                        while (it.next()) |line| {
                            if (std.mem.indexOf(u8, line, needle) != null and !containsExactLine(parent_bytes, line)) {
                                try out.print(
                                    allocator,
                                    "c{d} ({s}: \"{s}\") {s}: {s}\n",
                                    .{ c.id, c.author, c.message, entry.path, line },
                                );
                            }
                        }
                    }
                }
            }
            return out.toOwnedSlice(allocator);
        }

        const sqlite_repo = @import("sqlite_repo.zig");
        const rc = try self.ensureBlobIndexPopulated();

        var blob_has_needle = try std.DynamicBitSetUnmanaged.initEmpty(allocator, self.blobs.items.len);
        defer blob_has_needle.deinit(allocator);

        const SearchBlobCtx = struct {
            needle: []const u8,
            bits: *std.DynamicBitSetUnmanaged,
            any_match: bool = false,

            fn visit(ctx: *@This(), b_idx: u32, bytes: []const u8) !void {
                if (std.mem.indexOf(u8, bytes, ctx.needle) != null) {
                    ctx.bits.set(b_idx);
                    ctx.any_match = true;
                }
            }
        };
        var sctx = SearchBlobCtx{ .needle = needle, .bits = &blob_has_needle };
        try sqlite_repo.scanBlobsDfs(self, allocator, false, &sctx, SearchBlobCtx.visit);
        if (!sctx.any_match) return out.toOwnedSlice(allocator);

        const backing_opt: ?*sqlite_repo.BlobBacking = if (rc.blob_backing) |b| (if (!b.is_spool) b else null) else null;
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();

        const emitCandidate = struct {
            fn check(
                db: *const RepoDb,
                alloc: Allocator,
                cache: *RuntimeCache,
                bits: *const std.DynamicBitSetUnmanaged,
                c: CommitRecord,
                parent_tid: TreeId,
                path: []const u8,
                cur_hash: ArtifactHash,
                needle_str: []const u8,
                out_buf: *std.ArrayList(u8),
            ) !void {
                const cur_bidx = cache.blob_index.get(cur_hash) orelse return;
                if (!bits.isSet(cur_bidx)) return;

                const parent_state = try db.lookupPathStateInTree(parent_tid, path);
                const parent_hash: ?ArtifactHash = switch (parent_state) {
                    .clean => |ph| ph,
                    else => null,
                };
                if (parent_hash) |ph| {
                    if (tree_sum.hashEql(cur_hash, ph)) return;
                    if (cache.blob_index.get(ph)) |par_bidx| {
                        if (bits.isSet(par_bidx)) return;
                    }
                }

                const cur_bytes = db.getBlobByIndex(cur_bidx) orelse return;
                const parent_bytes = if (parent_hash) |ph| (db.getBlob(ph) orelse "") else "";

                if (std.mem.indexOf(u8, cur_bytes, needle_str) != null and
                    std.mem.indexOf(u8, parent_bytes, needle_str) == null)
                {
                    var it = std.mem.splitScalar(u8, std.mem.trimEnd(u8, cur_bytes, "\n"), '\n');
                    while (it.next()) |line| {
                        if (std.mem.indexOf(u8, line, needle_str) != null and !containsExactLine(parent_bytes, line)) {
                            try out_buf.print(
                                alloc,
                                "c{d} ({s}: \"{s}\") {s}: {s}\n",
                                .{ c.id, c.author, c.message, path, line },
                            );
                        }
                    }
                }
            }
        }.check;

        for (self.commits.items, 0..) |c, cid| {
            if (cid == 0) continue;
            const parent_cid = c.parent1 orelse 0;
            const parent_tid = self.commits.items[parent_cid].root_tree_id;
            const cur_tid = c.root_tree_id;
            if (cur_tid == parent_tid) continue;

            if (cur_tid < self.tree_deltas.items.len) {
                if (self.tree_deltas.items[cur_tid]) |td| {
                    if (td.base_tid == parent_tid) {
                        for (td.upserts) |u| {
                            const ch = u.sum.getCleanHash() orelse continue;
                            try emitCandidate(self, allocator, rc, &blob_has_needle, c, parent_tid, u.path, ch, needle, &out);
                        }
                        continue;
                    }
                }
            }

            if (backing_opt) |backing| {
                if (cur_tid < self.tree_stored.items.len and self.tree_stored.items[cur_tid].stored) {
                    if (self.tree_stored.items[cur_tid].base_tid) |base| {
                        if (base == parent_tid) {
                            defer _ = scratch.reset(.{ .retain_with_limit = 64 * 1024 });
                            const upserts = try backing.readStoredDeltaUpserts(
                                scratch.allocator(),
                                cur_tid,
                                self.tree_hashes.items[cur_tid],
                                parent_tid,
                            );
                            for (upserts) |u| {
                                const ch = u.clean_hash orelse continue;
                                try emitCandidate(self, allocator, rc, &blob_has_needle, c, parent_tid, u.path, ch, needle, &out);
                            }
                            continue;
                        }
                    }
                }
            }

            const cur_tree = (try self.getTree(cur_tid)).*;
            for (cur_tree.entries.items) |entry| {
                const ch = entry.sum.getCleanHash() orelse continue;
                try emitCandidate(self, allocator, rc, &blob_has_needle, c, parent_tid, entry.path, ch, needle, &out);
            }
        }

        return out.toOwnedSlice(allocator);
    }

    fn pathMatchesOrIsUnderPrefix(path: []const u8, prefix: []const u8) bool {
        if (std.mem.eql(u8, path, prefix)) return true;
        if (path.len > prefix.len and
            std.mem.startsWith(u8, path, prefix) and
            path[prefix.len] == '/')
        {
            return true;
        }
        return false;
    }

    /// Selectively restore `path_or_prefix` (a single file path or a directory prefix) in `wt_id`
    /// from `source_cid_opt orelse head_commit` with full atomic `oplog` undo/redo (`INV-6`).
    pub fn restorePathFromRevision(
        self: *RepoDb,
        wt_id: WorktreeId,
        path_or_prefix: []const u8,
        source_cid_opt: ?CommitId,
    ) !usize {
        const br_id = self.worktrees.items[wt_id].branch_id;
        const head_cid = self.branches.items[br_id].head_commit;
        const source_cid = source_cid_opt orelse head_cid;
        if (source_cid >= self.commits.items.len) return error.InvalidCommitId;

        const norm_prefix = try tree_sum.validateAndNormalizePath(self.allocator, path_or_prefix);
        defer self.allocator.free(norm_prefix);

        const cur_tid = self.worktrees.items[wt_id].working_tree_id;
        const source_tid = self.commits.items[source_cid].root_tree_id;
        const source_tree = (try self.getTree(source_tid)).*;

        var manifest = try (try self.getTree(cur_tid)).clone(self.allocator);
        var manifest_owned = true;
        errdefer if (manifest_owned) manifest.deinit(self.allocator);

        var paths_affected: usize = 0;

        // 1. Remove any matching path in `manifest` that is absent from `source_tree`
        var idx = manifest.entries.items.len;
        while (idx > 0) {
            idx -= 1;
            const e_path = manifest.entries.items[idx].path;
            if (pathMatchesOrIsUnderPrefix(e_path, norm_prefix)) {
                if (source_tree.getPathSum(e_path) == null) {
                    self.allocator.free(manifest.entries.items[idx].path);
                    manifest.entries.items[idx].sum.deinit(self.allocator);
                    _ = manifest.entries.orderedRemove(idx);
                    paths_affected += 1;
                }
            }
        }

        // 2. Copy all matching entries from `source_tree` into `manifest`
        for (source_tree.entries.items) |src_entry| {
            if (pathMatchesOrIsUnderPrefix(src_entry.path, norm_prefix)) {
                const cloned_sum = try src_entry.sum.clone(self.allocator);
                try manifest.setPathSumWithModeOwned(
                    self.allocator,
                    src_entry.path,
                    cloned_sum,
                    src_entry.mode,
                );
                paths_affected += 1;
            }
        }

        manifest_owned = false;
        const new_tid = try self.internTreeOwned(manifest);
        const head_tid = self.commits.items[head_cid].root_tree_id;

        try self.recordOplog("restore");
        self.clearRedoStack();
        self.worktrees.items[wt_id].working_tree_id = new_tid;
        self.worktrees.items[wt_id].is_dirty = (new_tid != head_tid);
        return paths_affected;
    }

    /// Algebraic Octopus (`N`-Way) Merge (`threeWayMerge_assoc` + `threeWayMerge_comm`):
    /// Merges multiple `source_branches` simultaneously into `wt_id`'s current branch in `Z[A_bot]`.
    /// Never halts even if 3 or more branches conflict on the same file!
    pub fn mergeMultipleBranches(
        self: *RepoDb,
        wt_id: WorktreeId,
        source_branches: []const []const u8,
        author: []const u8,
        message: []const u8,
    ) !CommitId {
        if (source_branches.len == 0) return error.NoBranchesProvided;
        if (source_branches.len == 1) {
            return self.mergeBranch(wt_id, source_branches[0], author, message);
        }

        const target_br = self.worktrees.items[wt_id].branch_id;
        const ours_cid = self.branches.items[target_br].head_commit;
        var acc_tid = self.worktrees.items[wt_id].working_tree_id;
        var last_theirs_cid: ?CommitId = null;

        for (source_branches) |src_name| {
            const src_br = self.resolveBranchOrPeerRef(src_name) orelse return error.BranchNotFound;
            const theirs_cid = self.branches.items[src_br].head_commit;
            const base_tid = try self.computeVirtualMergeBaseTree(ours_cid, theirs_cid);
            const theirs_tid = self.commits.items[theirs_cid].root_tree_id;
            acc_tid = try self.mergeTreeIds(base_tid, acc_tid, theirs_tid);
            last_theirs_cid = theirs_cid;
        }

        return self.finalizeWorktreeCommitOnBranch(
            wt_id,
            target_br,
            ours_cid,
            last_theirs_cid,
            acc_tid,
            author,
            message,
            "octopus-merge",
        );
    }

    /// Find the earliest commit in the repository that introduced `(path, target_hash)`.
    fn findCommitIntroducingBlob(self: *const RepoDb, path: []const u8, target_hash: ArtifactHash) CommitId {
        for (self.commits.items) |c| {
            const tree = (self.getTree(c.root_tree_id) catch continue).*;
            if (tree.getPathSum(path)) |sum| {
                for (sum.terms.items) |term| {
                    if (term.coeff > 0 and tree_sum.hashEql(term.hash, target_hash)) {
                        return c.id;
                    }
                }
            }
        }
        return 0;
    }

    /// Line-level provenance & conflict-aware `blame` (`zig-vcs blame <path>`):
    /// Walks the commit history up to `commit_id` and attributes every line of `path` to the
    /// exact `(CommitId, author)` that introduced it. For conflicted `PathSum` files, annotates
    /// each algebraic basis term with its originating commit!
    pub fn blameFile(
        self: *const RepoDb,
        allocator: Allocator,
        commit_id: CommitId,
        path: []const u8,
    ) ![]u8 {
        if (commit_id >= self.commits.items.len) return error.InvalidCommitId;
        const norm_path = try tree_sum.validateAndNormalizePath(allocator, path);
        defer allocator.free(norm_path);

        const target_tree = (try self.getTree(self.commits.items[commit_id].root_tree_id)).*;
        var sum = try (target_tree.getPathSum(norm_path) orelse return error.FileNotFound).clone(allocator);
        defer sum.deinit(allocator);

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        // If `path` is in a conflicted state (`B + C - A`), attribute each algebraic basis term
        if (sum.isConflicted()) {
            try out.print(allocator, "=== Algebraic Conflict Blame for '{s}' ({d} terms) ===\n", .{ norm_path, sum.terms.items.len });
            for (sum.terms.items) |term| {
                const origin_cid = self.findCommitIntroducingBlob(norm_path, term.hash);
                const origin_rec = self.commits.items[origin_cid];
                const sign_str = if (term.coeff > 0) "+" else "-";
                try out.print(
                    allocator,
                    "--- Term {s}{d} from c{d} ({s}: \"{s}\") ---\n",
                    .{ sign_str, @abs(term.coeff), origin_cid, origin_rec.author, origin_rec.message },
                );
                const blob_bytes = self.getBlob(term.hash) orelse "";
                if (blob_bytes.len > 0) {
                    const trimmed_blob = if (blob_bytes[blob_bytes.len - 1] == '\n') blob_bytes[0 .. blob_bytes.len - 1] else blob_bytes;
                    var it = std.mem.splitScalar(u8, trimmed_blob, '\n');
                    while (it.next()) |line| {
                        try out.print(allocator, "c{d} ({s}): {s}\n", .{ origin_cid, origin_rec.author, line });
                    }
                }
            }
            return out.toOwnedSlice(allocator);
        }

        const clean_hash = sum.getCleanHash().?;
        const current_bytes = try allocator.dupe(u8, self.getBlob(clean_hash) orelse "");
        defer allocator.free(current_bytes);
        if (current_bytes.len == 0) return out.toOwnedSlice(allocator);

        // Collect first-parent ancestry chain from `commit_id` back to root
        var chain: std.ArrayList(CommitId) = .empty;
        defer chain.deinit(allocator);
        var curr_opt: ?CommitId = commit_id;
        while (curr_opt) |cid| {
            try chain.append(allocator, cid);
            curr_opt = self.commits.items[cid].parent1;
        }
        std.mem.reverse(CommitId, chain.items);

        // Split current file into lines (strip at most one trailing newline so blank lines at EOF are preserved)
        var cur_lines: std.ArrayList([]const u8) = .empty;
        defer cur_lines.deinit(allocator);
        const trimmed_cur = if (current_bytes[current_bytes.len - 1] == '\n') current_bytes[0 .. current_bytes.len - 1] else current_bytes;
        var it_cur = std.mem.splitScalar(u8, trimmed_cur, '\n');
        while (it_cur.next()) |line| {
            try cur_lines.append(allocator, line);
        }

        // Pre-resolve distinct `(cid, clean_hash)` transitions along `chain` without hydrating untouched trees!
        const AncSnapshot = struct {
            cid: CommitId,
            hash: ArtifactHash,
        };
        const chain_states = try allocator.alloc(SinglePathState, chain.items.len);
        defer allocator.free(chain_states);

        if (chain.items.len > 0) {
            var k: usize = chain.items.len - 1;
            var cur_state: SinglePathState = .{ .clean = clean_hash };
            chain_states[k] = cur_state;
            while (k > 0) {
                const child_cid = chain.items[k];
                const par_cid = chain.items[k - 1];
                const child_tid = self.commits.items[child_cid].root_tree_id;
                const par_tid = self.commits.items[par_cid].root_tree_id;
                if (self.treeDeltaMayTouchExactPath(par_tid, child_tid, norm_path)) {
                    cur_state = try self.lookupPathStateInTree(par_tid, norm_path);
                }
                k -= 1;
                chain_states[k] = cur_state;
            }
        }

        var anc_snaps: std.ArrayList(AncSnapshot) = .empty;
        defer anc_snaps.deinit(allocator);

        var prev_hash: ?ArtifactHash = null;
        for (chain.items, chain_states) |anc_cid, st| {
            if (anc_cid == 0) continue;
            switch (st) {
                .clean => |anc_hash| {
                    if (prev_hash != null and tree_sum.hashEql(prev_hash.?, anc_hash)) continue;
                    prev_hash = anc_hash;
                    try anc_snaps.append(allocator, .{ .cid = anc_cid, .hash = anc_hash });
                },
                else => {},
            }
        }

        // Index all unique lines of `cur_lines` into an intrusive linked list and stream `anc_snaps`
        // oldest-to-newest once, removing matched lines immediately and stopping when all lines are attributed!
        const attributed = try allocator.alloc(CommitId, cur_lines.items.len);
        defer allocator.free(attributed);
        @memset(attributed, commit_id);

        const none_line = std.math.maxInt(u32);
        const next_same_line = try allocator.alloc(u32, cur_lines.items.len);
        defer allocator.free(next_same_line);
        @memset(next_same_line, none_line);

        var unattributed_map: std.StringHashMapUnmanaged(u32) = .empty;
        defer unattributed_map.deinit(allocator);
        try unattributed_map.ensureTotalCapacity(allocator, @intCast(cur_lines.items.len));

        for (cur_lines.items, 0..) |line, line_idx| {
            const gop = unattributed_map.getOrPutAssumeCapacity(line);
            if (gop.found_existing) {
                next_same_line[line_idx] = gop.value_ptr.*;
                gop.value_ptr.* = @intCast(line_idx);
            } else {
                gop.value_ptr.* = @intCast(line_idx);
            }
        }

        for (anc_snaps.items) |snap| {
            if (unattributed_map.count() == 0) break;
            const snap_bytes = self.getBlob(snap.hash) orelse continue;
            if (snap_bytes.len == 0) continue;
            const trimmed_snap = if (snap_bytes[snap_bytes.len - 1] == '\n') snap_bytes[0 .. snap_bytes.len - 1] else snap_bytes;
            var it = std.mem.splitScalar(u8, trimmed_snap, '\n');
            while (it.next()) |l| {
                if (unattributed_map.fetchRemove(l)) |kv| {
                    var idx = kv.value;
                    while (idx != none_line) {
                        attributed[idx] = snap.cid;
                        idx = next_same_line[idx];
                    }
                    if (unattributed_map.count() == 0) break;
                }
            }
        }

        for (cur_lines.items, 0..) |line, line_idx| {
            const attributed_cid = attributed[line_idx];
            const rec = self.commits.items[attributed_cid];
            try out.print(allocator, "c{d} ({s}) L{d}: {s}\n", .{
                attributed_cid,
                rec.author,
                line_idx + 1,
                line,
            });
        }

        return out.toOwnedSlice(allocator);
    }

    fn containsExactLine(blob: []const u8, target_line: []const u8) bool {
        if (blob.len == 0) return false;
        var it = std.mem.splitScalar(u8, std.mem.trimEnd(u8, blob, "\n"), '\n');
        while (it.next()) |l| {
            if (std.mem.eql(u8, l, target_line)) return true;
        }
        return false;
    }

    /// Generate a unified diff (`--- a/<path>`, `+++ b/<path>`, `@@ -l,c +l,c @@`) between two `TreeId`s.
    pub fn diffTreesUnified(
        self: *const RepoDb,
        allocator: Allocator,
        old_tid: TreeId,
        new_tid: TreeId,
    ) ![]u8 {
        return self.diffTreesUnifiedFiltered(allocator, old_tid, new_tid, null);
    }

    /// Generate a unified diff between two `TreeId`s in O(F) sorted-cursor time, optionally filtered to paths matching `path_prefix`.
    pub fn diffTreesUnifiedFiltered(
        self: *const RepoDb,
        allocator: Allocator,
        old_tid: TreeId,
        new_tid: TreeId,
        path_prefix: ?[]const u8,
    ) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        if (old_tid == new_tid) return out.toOwnedSlice(allocator);

        const old_items = (try self.getTree(old_tid)).entries.items;
        const new_items = (try self.getTree(new_tid)).entries.items;

        var i_old: usize = 0;
        var i_new: usize = 0;

        while (i_old < old_items.len or i_new < new_items.len) {
            const ord: std.math.Order = if (i_old < old_items.len and i_new < new_items.len)
                std.mem.order(u8, old_items[i_old].path, new_items[i_new].path)
            else if (i_old < old_items.len)
                .lt
            else
                .gt;

            const path: []const u8 = switch (ord) {
                .lt => old_items[i_old].path,
                .gt => new_items[i_new].path,
                .eq => old_items[i_old].path,
            };
            const old_entry: ?tree_sum.PathEntry = switch (ord) {
                .lt, .eq => blk: {
                    const e = old_items[i_old];
                    i_old += 1;
                    break :blk e;
                },
                .gt => null,
            };
            const new_entry: ?tree_sum.PathEntry = switch (ord) {
                .gt, .eq => blk: {
                    const e = new_items[i_new];
                    i_new += 1;
                    break :blk e;
                },
                .lt => null,
            };

            if (path_prefix) |prefix| {
                if (!std.mem.startsWith(u8, path, prefix)) continue;
            }

            const old_sum: ?PathSum = if (old_entry) |e| e.sum else null;
            const new_sum: ?PathSum = if (new_entry) |e| e.sum else null;
            const old_mode: FileMode = if (old_entry) |e| e.mode else .regular;
            const new_mode: FileMode = if (new_entry) |e| e.mode else .regular;

            if (old_sum != null and new_sum != null and old_sum.?.eql(new_sum.?) and old_mode == new_mode) {
                continue;
            }

            try out.print(allocator, "--- a/{s}\n+++ b/{s}\n", .{ path, path });
            if (old_mode != new_mode and old_sum != null and new_sum != null) {
                try out.print(allocator, "old mode {o}\nnew mode {o}\n", .{ @backingInt(old_mode), @backingInt(new_mode) });
            }

            if (new_sum != null and new_sum.?.isConflicted()) {
                try out.print(allocator, "@@ algebraic conflict ({d} basis terms in Z[A_bot]) @@\n", .{new_sum.?.terms.items.len});
                continue;
            }

            const old_bytes: []const u8 = if (old_sum) |os|
                (if (os.getCleanHash()) |h| (self.getBlob(h) orelse "") else "<conflicted>\n")
            else
                "";
            const new_bytes: []const u8 = if (new_sum) |ns|
                (if (ns.getCleanHash()) |h| (self.getBlob(h) orelse "") else "<conflicted>\n")
            else
                "";

            if (diff3.isBinaryBlob(old_bytes) or diff3.isBinaryBlob(new_bytes)) {
                try out.print(allocator, "Binary files a/{s} and b/{s} differ\n", .{ path, path });
                continue;
            }

            const hunks = try diff3.renderUnifiedDiffHunks(allocator, old_bytes, new_bytes);
            defer allocator.free(hunks);
            try out.appendSlice(allocator, hunks);
        }

        return out.toOwnedSlice(allocator);
    }

    const CommitDecorations = struct {
        branches: std.ArrayList([]u8) = .empty,
        remotes: std.ArrayList([]u8) = .empty,
        tags: std.ArrayList([]u8) = .empty,

        fn deinit(self: *CommitDecorations, allocator: Allocator) void {
            for (self.branches.items) |s| allocator.free(s);
            self.branches.deinit(allocator);
            for (self.remotes.items) |s| allocator.free(s);
            self.remotes.deinit(allocator);
            for (self.tags.items) |s| allocator.free(s);
            self.tags.deinit(allocator);
        }

        fn appendUnique(list: *std.ArrayList([]u8), allocator: Allocator, val: []const u8) !void {
            for (list.items) |existing| {
                if (std.mem.eql(u8, existing, val)) return;
            }
            const dup = try allocator.dupe(u8, val);
            errdefer allocator.free(dup);
            try list.append(allocator, dup);
        }
    };

    fn collectCommitDecorations(self: *const RepoDb, allocator: Allocator, cid: CommitId) !CommitDecorations {
        var decs: CommitDecorations = .{};
        errdefer decs.deinit(allocator);

        // 1. Local branches pointing at `cid`
        for (self.branches.items) |br| {
            if (isInternalTrackingBranchName(br.name)) continue;
            if (br.head_commit == cid) {
                try CommitDecorations.appendUnique(&decs.branches, allocator, br.name);
            }
        }

        // 2. Recorded remote & peer tracking heads (`local.remote_head.<remote>/<branch>`)
        for (self.configs.items) |cfg| {
            if (!std.mem.startsWith(u8, cfg.name, REMOTE_HEAD_PREFIX)) continue;
            const ref_spec = cfg.name[REMOTE_HEAD_PREFIX.len..];
            const slash_idx = std.mem.indexOfScalar(u8, ref_spec, '/') orelse continue;
            const rem_name = ref_spec[0..slash_idx];
            const rem_br = ref_spec[slash_idx + 1 ..];
            if (rem_name.len == 0 or rem_br.len == 0) continue;
            if (!self.hasConfiguredRemoteOrPeer(rem_name)) continue;
            const tracked_cid = std.fmt.parseInt(CommitId, cfg.path, 10) catch continue;
            if (tracked_cid == cid) {
                try CommitDecorations.appendUnique(&decs.remotes, allocator, ref_spec);
            }
        }

        // 3. Internal P2P `peers/<hex>/<branch>` & `reviews/<id>` branches
        const LinkMod = @import("../collab/link.zig").Link;
        const PeerMeta = struct { link: []const u8 = "" };
        for (self.branches.items) |br| {
            if (!isInternalTrackingBranchName(br.name)) continue;
            if (std.mem.startsWith(u8, br.name, "peers/")) {
                const rest = br.name["peers/".len..];
                const slash = std.mem.indexOfScalar(u8, rest, '/') orelse {
                    if (br.head_commit == cid) try CommitDecorations.appendUnique(&decs.remotes, allocator, br.name);
                    continue;
                };
                const proj_hex = rest[0..slash];
                const rem_br = rest[slash + 1 ..];
                var matched_any = false;
                for (self.configs.items) |cfg| {
                    if (!std.mem.startsWith(u8, cfg.name, "local.peer.")) continue;
                    const parsed = std.json.parseFromSlice(PeerMeta, allocator, cfg.path, .{ .ignore_unknown_fields = true }) catch continue;
                    defer parsed.deinit();
                    const link = LinkMod.parse(parsed.value.link) catch continue;
                    const hex = std.fmt.bytesToHex(link.project, .lower);
                    if (!std.mem.eql(u8, &hex, proj_hex)) continue;
                    matched_any = true;
                    const pname = cfg.name["local.peer.".len..];
                    const rh_key = try std.fmt.allocPrint(allocator, REMOTE_HEAD_PREFIX ++ "{s}/{s}", .{ pname, rem_br });
                    defer allocator.free(rh_key);
                    // Recorded `local.remote_head.<pname>/<rem_br>` overrides older `peers/` head.
                    if (self.getConfig(rh_key) == null and br.head_commit == cid) {
                        const label = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ pname, rem_br });
                        defer allocator.free(label);
                        try CommitDecorations.appendUnique(&decs.remotes, allocator, label);
                    }
                }
                if (!matched_any and br.head_commit == cid) {
                    if (proj_hex.len >= 12) {
                        const label = try std.fmt.allocPrint(allocator, "peers/{s}../{s}", .{ proj_hex[0..12], rem_br });
                        defer allocator.free(label);
                        try CommitDecorations.appendUnique(&decs.remotes, allocator, label);
                    } else {
                        try CommitDecorations.appendUnique(&decs.remotes, allocator, br.name);
                    }
                }
            } else if (std.mem.startsWith(u8, br.name, "reviews/") and br.head_commit == cid) {
                const rest = br.name["reviews/".len..];
                if (rest.len > 12) {
                    const label = try std.fmt.allocPrint(allocator, "reviews/{s}..", .{rest[0..12]});
                    defer allocator.free(label);
                    try CommitDecorations.appendUnique(&decs.remotes, allocator, label);
                } else {
                    try CommitDecorations.appendUnique(&decs.remotes, allocator, br.name);
                }
            }
        }

        // 4. Tags pointing at `cid`
        for (self.tags.items) |t| {
            if (t.target_commit == cid) {
                try CommitDecorations.appendUnique(&decs.tags, allocator, t.name);
            }
        }

        return decs;
    }

    fn appendFormattedCommitDecorations(self: *const RepoDb, allocator: Allocator, out: *std.ArrayList(u8), cid: CommitId) !void {
        var decs = try self.collectCommitDecorations(allocator, cid);
        defer decs.deinit(allocator);
        if (decs.branches.items.len == 0 and decs.remotes.items.len == 0 and decs.tags.items.len == 0) return;

        var first_dec = true;
        for (decs.branches.items) |bname| {
            try out.appendSlice(allocator, if (first_dec) " (" else ", ");
            first_dec = false;
            try out.appendSlice(allocator, bname);
        }
        for (decs.remotes.items) |rname| {
            try out.appendSlice(allocator, if (first_dec) " (" else ", ");
            first_dec = false;
            try out.appendSlice(allocator, rname);
        }
        for (decs.tags.items) |tname| {
            try out.appendSlice(allocator, if (first_dec) " (" else ", ");
            first_dec = false;
            try out.print(allocator, "tag: {s}", .{tname});
        }
        try out.appendSlice(allocator, ")");
    }

    /// Format the commit DAG in reverse topological order with branch & worktree annotations.
    pub fn formatCommitLogGraph(self: *const RepoDb, allocator: Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        var idx = self.commits.items.len;
        while (idx > 0) {
            idx -= 1;
            const c = self.commits.items[idx];
            const conf_tag = if (self.treeHasConflicts(c.root_tree_id)) " [CONFLICTED]" else "";

            try out.print(allocator, "* commit c{d}", .{c.id});
            try self.appendFormattedCommitDecorations(allocator, &out, c.id);

            if (c.parent1) |p1| {
                if (c.parent2) |p2| {
                    try out.print(allocator, " [merge: c{d} + c{d}]{s}\n", .{ p1, p2, conf_tag });
                } else {
                    try out.print(allocator, " [parent: c{d}]{s}\n", .{ p1, conf_tag });
                }
            } else {
                try out.print(allocator, " [root]{s}\n", .{conf_tag});
            }
            var date_buf: [25]u8 = undefined;
            const date_str = formatTimestampWithOffsetBuf(c.timestamp_sec, c.tz_offset_min, &date_buf);
            try out.print(allocator, "| Author: {s}\n| Date:   {s}\n|     {s}\n|\n", .{ c.author, date_str, c.message });
        }

        return out.toOwnedSlice(allocator);
    }

    // ========================================================================
    // 4b. Distributed Sync (`fetch`, `pull`, `push`), Branch Ops, & `mv`/`show`
    // ========================================================================

    pub fn computeAllCommitStructuralHashes(self: *const RepoDb, allocator: Allocator) ![]ArtifactHash {
        const hashes = try allocator.alloc(ArtifactHash, self.commits.items.len);
        errdefer allocator.free(hashes);
        if (self.commits.items.len == 0) return hashes;
        hashes[0] = ABSENT_HASH;

        for (self.commits.items[1..], 1..) |c, cid| {
            const p1_hash = if (c.parent1) |p1| hashes[p1] else ABSENT_HASH;
            const p2_hash = if (c.parent2) |p2| hashes[p2] else ABSENT_HASH;
            const tree_hash = if (c.root_tree_id < self.tree_hashes.items.len)
                self.tree_hashes.items[c.root_tree_id]
            else
                (try self.getTree(c.root_tree_id)).computeTreeHash();

            hashes[cid] = computeCommitContentHash(p1_hash, p2_hash, tree_hash, c.author, c.message);
        }
        return hashes;
    }

    /// Content-addressed topological object fetch (`zig-vcs fetch`):
    /// Imports all missing blobs, trees, and commits from `remote` into `self` while deduplicating
    /// shared commits via `computeCommitStructuralHash`. Returns the local `CommitId` in `self`
    /// corresponding to `remote`'s head commit on `branch_name`.
    pub fn fetchFromRemote(
        self: *RepoDb,
        remote: *const RepoDb,
        branch_name: []const u8,
    ) !CommitId {
        const remote_br_id = remote.findBranchByName(branch_name) orelse return error.BranchNotFound;
        const remote_head_cid = remote.branches.items[remote_br_id].head_commit;

        // 1. Import all missing blobs (content-addressed by BLAKE3; skip already-present blobs without decoding!)
        const blob_cache = try self.ensureBlobIndexPopulated();
        for (remote.blobs.items, 0..) |b, b_idx| {
            if (!blob_cache.blob_index.contains(b.hash)) {
                const raw = remote.getBlobByIndex(b_idx) orelse return error.MissingArtifactBlob;
                _ = try self.putBlob(raw);
            }
        }

        // 2. Map every remote TreeId to its interned local TreeId
        var remote_to_local_tree = try self.allocator.alloc(TreeId, remote.trees.items.len);
        defer self.allocator.free(remote_to_local_tree);
        for (0..remote.trees.items.len) |rt_idx| {
            const rt = try remote.getTree(@intCast(rt_idx));
            const cloned_tree = try rt.clone(self.allocator);
            const hint_tid: ?TreeId = if (rt_idx < remote.tree_deltas.items.len)
                (if (remote.tree_deltas.items[rt_idx]) |td| remote_to_local_tree[td.base_tid] else null)
            else
                null;
            remote_to_local_tree[rt_idx] = try self.internTreeWithBaseHint(cloned_tree, hint_tid);
        }

        // 3. Precompute structural hashes iteratively for local & remote commits in O(C)
        const local_hashes = try self.computeAllCommitStructuralHashes(self.allocator);
        defer self.allocator.free(local_hashes);
        var local_hash_map = std.AutoHashMap(ArtifactHash, CommitId).init(self.allocator);
        defer local_hash_map.deinit();
        try local_hash_map.ensureTotalCapacity(@intCast(self.commits.items.len));
        for (local_hashes, 0..) |lh, l_idx| {
            if (l_idx > 0) local_hash_map.putAssumeCapacity(lh, @intCast(l_idx));
        }

        const remote_hashes = try remote.computeAllCommitStructuralHashes(self.allocator);
        defer self.allocator.free(remote_hashes);

        // 4. Map remote commits in topological order (0 .. remote.commits.items.len)
        var remote_to_local_commit = try self.allocator.alloc(CommitId, remote.commits.items.len);
        defer self.allocator.free(remote_to_local_commit);
        remote_to_local_commit[0] = 0;

        for (1..remote.commits.items.len) |rc_idx| {
            const rc_hash = remote_hashes[rc_idx];
            if (local_hash_map.get(rc_hash)) |existing_cid| {
                remote_to_local_commit[rc_idx] = existing_cid;
            } else {
                const rc = remote.commits.items[rc_idx];
                const local_p1 = if (rc.parent1) |p1| remote_to_local_commit[p1] else null;
                const local_p2 = if (rc.parent2) |p2| remote_to_local_commit[p2] else null;
                const local_tid = remote_to_local_tree[rc.root_tree_id];
                const new_cid = try self.appendCommitWithTimestampAndTz(
                    local_p1,
                    local_p2,
                    local_tid,
                    rc.author,
                    rc.message,
                    rc.timestamp_sec,
                    rc.tz_offset_min,
                );
                try local_hash_map.put(rc_hash, new_cid);
                remote_to_local_commit[rc_idx] = new_cid;
            }
        }

        return remote_to_local_commit[remote_head_cid];
    }

    /// Distributed Algebraic Pull (`zig-vcs pull`, Theorem 7a `pull_symmetric_commutativity` &
    /// Theorem 7b `fast_forward_pull_is_exact_remote`):
    /// Fetches `branch_name` from `remote`, fast-forwards if `local_head` is an ancestor of
    /// `remote_head`, or performs an algebraic 3-way merge (`B + C - A`) over the virtual merge base!
    pub fn pullFromRemote(
        self: *RepoDb,
        wt_id: WorktreeId,
        remote: *const RepoDb,
        branch_name: []const u8,
        author: []const u8,
    ) !CommitId {
        _ = wt_id;
        const fetched_cid = try self.fetchFromRemote(remote, branch_name);

        if (self.findBranchByName(branch_name) == null) {
            try self.recordOplog("pull-new-branch");
            errdefer self.abortLastOplog();
            _ = try self.getOrCreateBranch(branch_name, fetched_cid);
            self.clearRedoStack();
            return fetched_cid;
        }

        const br_id = self.findBranchByName(branch_name).?;
        const local_head_cid = self.branches.items[br_id].head_commit;

        // Already up-to-date (remote commit is already an ancestor of local head)
        if (fetched_cid == local_head_cid or self.isCommitAncestor(fetched_cid, local_head_cid)) {
            return local_head_cid;
        }

        // Fast-forward (`local_head_cid` is an ancestor of `fetched_cid`, Theorem 7b)
        if (self.isCommitAncestor(local_head_cid, fetched_cid)) {
            try self.transitionBranchAndRebaseDrafts(br_id, local_head_cid, fetched_cid, "pull-ff");
            return fetched_cid;
        }

        // Divergent histories: compute virtual merge base `A` and merge `B + C - A` (Theorem 7a)
        const base_tid = try self.computeVirtualMergeBaseTree(local_head_cid, fetched_cid);
        const local_tid = self.commits.items[local_head_cid].root_tree_id;
        const remote_tid = self.commits.items[fetched_cid].root_tree_id;
        const merged_tid = try self.mergeTreeIds(base_tid, local_tid, remote_tid);

        const new_cid = try self.appendCommit(
            local_head_cid,
            fetched_cid,
            merged_tid,
            author,
            "Merge remote branch via pull",
        );
        try self.transitionBranchAndRebaseDrafts(br_id, local_head_cid, new_cid, "pull-merge");
        return new_cid;
    }

    /// Distributed Push (`zig-vcs push`):
    /// Transfers missing objects from `self` into `remote` for `branch_name`.
    /// Enforces fast-forward safety on `remote` (returning `error.NonFastForwardPush` if `remote`
    /// has diverged and `!force`), and auto-rebases any dirty worktree/draft on `remote`!
    pub fn pushToRemote(
        self: *const RepoDb,
        remote: *RepoDb,
        branch_name: []const u8,
        force: bool,
    ) !CommitId {
        if (self.findBranchByName(branch_name) == null) return error.BranchNotFound;
        const new_remote_cid = try remote.fetchFromRemote(self, branch_name);

        if (remote.findBranchByName(branch_name)) |remote_br_id| {
            const old_remote_cid = remote.branches.items[remote_br_id].head_commit;
            if (old_remote_cid == new_remote_cid) return new_remote_cid;
            if (!force and !remote.isCommitAncestor(old_remote_cid, new_remote_cid)) {
                return error.NonFastForwardPush;
            }
            try remote.transitionBranchAndRebaseDrafts(remote_br_id, old_remote_cid, new_remote_cid, "push-receive");
            return new_remote_cid;
        } else {
            try remote.recordOplog("push-receive-new-branch");
            errdefer remote.abortLastOplog();
            _ = try remote.getOrCreateBranch(branch_name, new_remote_cid);
            remote.clearRedoStack();
            return new_remote_cid;
        }
    }

    /// Rename branch `old_name` to `new_name` with full atomic `oplog` undo/redo (`INV-6`).
    pub fn renameBranch(self: *RepoDb, old_name: []const u8, new_name: []const u8) !void {
        if (new_name.len == 0) return error.InvalidBranchName;
        const br_id = self.findBranchByName(old_name) orelse return error.BranchNotFound;
        if (std.mem.eql(u8, old_name, new_name)) return;
        if (self.findBranchByName(new_name) != null) return error.BranchAlreadyExists;

        const new_name_dup = try self.allocator.dupe(u8, new_name);
        errdefer self.allocator.free(new_name_dup);

        try self.recordOplog("branch-rename");
        self.clearRedoStack();
        self.allocator.free(self.branches.items[br_id].name);
        self.branches.items[br_id].name = new_name_dup;
    }

    /// Delete branch `name` (if not currently checked out in any worktree) with full atomic `oplog` undo/redo (`INV-6`).
    pub fn deleteBranch(self: *RepoDb, name: []const u8) !void {
        const br_id = self.findBranchByName(name) orelse return error.BranchNotFound;
        if (self.branches.items.len <= 1) return error.CannotDeleteCheckedOutBranch;
        for (self.worktrees.items) |wt| {
            if (wt.branch_id == br_id) return error.CannotDeleteCheckedOutBranch;
        }

        try self.recordOplog("branch-delete");
        self.clearRedoStack();

        var removed = self.branches.orderedRemove(br_id);
        removed.deinit(self.allocator);

        for (self.branches.items, 0..) |*b, idx| {
            b.id = @intCast(idx);
        }
        for (self.worktrees.items) |*wt| {
            if (wt.branch_id > br_id) wt.branch_id -= 1;
        }

        var d_idx = self.drafts.items.len;
        while (d_idx > 0) {
            d_idx -= 1;
            if (self.drafts.items[d_idx].branch_id == br_id) {
                _ = self.drafts.orderedRemove(d_idx);
            } else if (self.drafts.items[d_idx].branch_id > br_id) {
                self.drafts.items[d_idx].branch_id -= 1;
            }
        }
    }

    /// Move or rename `src_path -> dst_path` inside `wt_id` (preserving its `PathSum` and `FileMode`)
    /// with a single atomic `"mv"` oplog entry.
    pub fn moveFile(
        self: *RepoDb,
        wt_id: WorktreeId,
        src_path: []const u8,
        dst_path: []const u8,
    ) !void {
        const norm_src = try tree_sum.validateAndNormalizePath(self.allocator, src_path);
        defer self.allocator.free(norm_src);
        const norm_dst = try tree_sum.validateAndNormalizePath(self.allocator, dst_path);
        defer self.allocator.free(norm_dst);

        const cur_tid = self.worktrees.items[wt_id].working_tree_id;
        const cur_tree = (try self.getTree(cur_tid)).*;
        const src_sum = cur_tree.getPathSum(norm_src) orelse return error.FileNotFound;
        const src_mode = cur_tree.getPathMode(norm_src) orelse .regular;

        if (std.mem.eql(u8, norm_src, norm_dst)) return;

        var manifest = try cur_tree.clone(self.allocator);
        var manifest_owned = true;
        errdefer if (manifest_owned) manifest.deinit(self.allocator);

        const cloned_sum = try src_sum.clone(self.allocator);
        try manifest.setPathSumWithModeOwned(self.allocator, norm_dst, cloned_sum, src_mode);
        manifest.removePath(self.allocator, norm_src);

        manifest_owned = false;
        const new_tid = try self.internTreeOwned(manifest);
        const br_id = self.worktrees.items[wt_id].branch_id;
        const head_tid = self.commits.items[self.branches.items[br_id].head_commit].root_tree_id;

        try self.recordOplog("mv");
        self.clearRedoStack();
        self.worktrees.items[wt_id].working_tree_id = new_tid;
        self.worktrees.items[wt_id].is_dirty = (new_tid != head_tid);
    }

    /// Inspect a commit or a file at a revision (`zig-vcs show [rev[:path]] [path_filter]`):
    /// - If `spec` contains `:` (`<rev>:<path>`), returns the exact file content (or algebraic
    ///   conflict summary) at `<path>` in `<rev>`.
    /// - Otherwise, returns the commit metadata header (`commit`, `Author`, `Timestamp`, message)
    ///   followed by the unified diff against its first parent (optionally filtered to `path_filter_opt`).
    pub fn showRevision(
        self: *const RepoDb,
        allocator: Allocator,
        wt_id: WorktreeId,
        spec: []const u8,
    ) ![]u8 {
        return self.showRevisionFiltered(allocator, wt_id, spec, null);
    }

    pub fn showRevisionFiltered(
        self: *const RepoDb,
        allocator: Allocator,
        wt_id: WorktreeId,
        spec: []const u8,
        path_filter_opt: ?[]const u8,
    ) ![]u8 {
        return self.showRevisionWithOptions(allocator, wt_id, spec, false, path_filter_opt);
    }

    pub fn showRevisionWithOptions(
        self: *const RepoDb,
        allocator: Allocator,
        wt_id: WorktreeId,
        spec: []const u8,
        include_stat: bool,
        path_filter_opt: ?[]const u8,
    ) ![]u8 {
        if (std.mem.indexOfScalar(u8, spec, ':')) |colon_idx| {
            const rev_part = if (colon_idx == 0) "HEAD" else spec[0..colon_idx];
            const path_part = spec[colon_idx + 1 ..];
            const cid = try self.resolveRevision(wt_id, rev_part);
            const norm_path = try tree_sum.validateAndNormalizePath(allocator, path_part);
            defer allocator.free(norm_path);

            const tree = (try self.getTree(self.commits.items[cid].root_tree_id)).*;
            const sum = tree.getPathSum(norm_path) orelse return error.FileNotFound;
            if (sum.getCleanHash()) |clean_hash| {
                return allocator.dupe(u8, self.getBlob(clean_hash) orelse "");
            }
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            try out.print(allocator, "<conflicted PathSum ({d} terms in Z[A_bot])>\n", .{sum.terms.items.len});
            return out.toOwnedSlice(allocator);
        }

        const cid = try self.resolveRevision(wt_id, spec);
        const c = self.commits.items[cid];
        const parent_cid = c.parent1 orelse 0;
        const parent_tid = self.commits.items[parent_cid].root_tree_id;
        const body_txt = if (cid == 0)
            try allocator.dupe(u8, "")
        else if (include_stat)
            try self.formatDiffStat(allocator, parent_tid, c.root_tree_id)
        else
            try self.diffTreesUnifiedFiltered(allocator, parent_tid, c.root_tree_id, path_filter_opt);
        defer allocator.free(body_txt);

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var date_buf: [25]u8 = undefined;
        const date_str = formatTimestampWithOffsetBuf(c.timestamp_sec, c.tz_offset_min, &date_buf);
        try out.print(allocator, "commit c{d}", .{c.id});
        try self.appendFormattedCommitDecorations(allocator, &out, c.id);
        try out.print(
            allocator,
            "\nAuthor: {s}\nDate:   {s}\n\n    {s}\n\n{s}",
            .{ c.author, date_str, c.message, body_txt },
        );
        return out.toOwnedSlice(allocator);
    }

    /// Add or update a named remote (`zig-vcs remote add <name> <path>` or `remote set-url <name> <path>`)
    /// with full atomic `oplog` undo/redo (`INV-6`).
    pub fn setRemote(self: *RepoDb, name: []const u8, path: []const u8) !void {
        if (name.len == 0 or path.len == 0) return error.InvalidRemoteSpec;
        const path_dup = try self.allocator.dupe(u8, path);
        errdefer self.allocator.free(path_dup);

        for (self.remotes.items, 0..) |r, idx| {
            if (std.mem.eql(u8, r.name, name)) {
                const changed_url = !std.mem.eql(u8, self.remotes.items[idx].path, path);
                try self.recordOplog("remote-set");
                self.clearRedoStack();
                self.allocator.free(self.remotes.items[idx].path);
                self.remotes.items[idx].path = path_dup;
                if (changed_url) self.removeRemoteTrackingHeads(name);
                return;
            }
        }

        const name_dup = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(name_dup);
        try self.remotes.ensureUnusedCapacity(self.allocator, 1);

        try self.recordOplog("remote-add");
        self.clearRedoStack();
        self.remotes.appendAssumeCapacity(.{
            .name = name_dup,
            .path = path_dup,
        });
    }

    /// Remove a named remote (`zig-vcs remote remove <name>`) with full atomic `oplog` undo/redo.
    pub fn removeRemote(self: *RepoDb, name: []const u8) !bool {
        for (self.remotes.items, 0..) |r, idx| {
            if (std.mem.eql(u8, r.name, name)) {
                try self.recordOplog("remote-remove");
                self.clearRedoStack();
                var removed = self.remotes.orderedRemove(idx);
                removed.deinit(self.allocator);
                self.removeRemoteTrackingHeads(name);
                return true;
            }
        }
        return false;
    }

    pub fn findRemotePath(self: *const RepoDb, name: []const u8) ?[]const u8 {
        for (self.remotes.items) |r| {
            if (std.mem.eql(u8, r.name, name)) return r.path;
        }
        return null;
    }

    pub fn resolveRemoteOrPath(self: *const RepoDb, name_or_path: []const u8) []const u8 {
        return self.findRemotePath(name_or_path) orelse name_or_path;
    }

    /// Set a repository configuration key-value pair (`zig_vcs config <key> <value>`).
    pub fn setConfig(self: *RepoDb, key: []const u8, value: []const u8) !void {
        if (key.len == 0) return error.MissingConfigKey;
        const val_dup = try self.allocator.dupe(u8, value);
        errdefer self.allocator.free(val_dup);

        for (self.configs.items, 0..) |cfg, idx| {
            if (std.mem.eql(u8, cfg.name, key)) {
                self.allocator.free(self.configs.items[idx].path);
                self.configs.items[idx].path = val_dup;
                return;
            }
        }

        const key_dup = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(key_dup);
        try self.configs.append(self.allocator, .{
            .name = key_dup,
            .path = val_dup,
        });
    }

    /// Look up a repository configuration value by `key` (`zig_vcs config <key>`).
    pub fn getConfig(self: *const RepoDb, key: []const u8) ?[]const u8 {
        for (self.configs.items) |cfg| {
            if (std.mem.eql(u8, cfg.name, key)) return cfg.path;
        }
        return null;
    }

    /// Remove a repository configuration key (`zig_vcs config --unset <key>`).
    pub fn unsetConfig(self: *RepoDb, key: []const u8) bool {
        for (self.configs.items, 0..) |cfg, idx| {
            if (std.mem.eql(u8, cfg.name, key)) {
                var removed = self.configs.orderedRemove(idx);
                removed.deinit(self.allocator);
                return true;
            }
        }
        return false;
    }

    /// Resolve the commit author string from:
    /// 1. `explicit_author` (`--author "<author>"`)
    /// 2. `db.getConfig("user.name")` + optional `db.getConfig("user.email")`
    /// 3. Fallback `"user"`.
    pub fn resolveCommitAuthorAlloc(
        self: *const RepoDb,
        allocator: Allocator,
        explicit_author: ?[]const u8,
    ) ![]u8 {
        if (explicit_author) |ea| {
            return allocator.dupe(u8, ea);
        }
        if (self.getConfig("user.name")) |uname| {
            if (self.getConfig("user.email")) |uemail| {
                return std.fmt.allocPrint(allocator, "{s} <{s}>", .{ uname, uemail });
            }
            return allocator.dupe(u8, uname);
        }
        if (self.getConfig("user.email")) |uemail| {
            return allocator.dupe(u8, uemail);
        }
        return allocator.dupe(u8, "user");
    }

    /// Resolve a conflicted path in `wt_id` using an algebraic side projection strategy
    /// (`--ours` -> $B$, `--theirs` -> $C$, `--base` -> $A$, Lean 4 Theorem 8d `resolve_strategy_projects_ours_theirs_base`).
    pub fn resolveFileWithStrategy(
        self: *RepoDb,
        wt_id: WorktreeId,
        path: []const u8,
        strategy: ResolveStrategy,
    ) !void {
        const norm_path = try tree_sum.validateAndNormalizePath(self.allocator, path);
        defer self.allocator.free(norm_path);

        const cur_tid = self.worktrees.items[wt_id].working_tree_id;
        const cur_tree = (try self.getTree(cur_tid)).*;
        const sum = cur_tree.getPathSum(norm_path) orelse return error.FileNotFound;
        const mode = cur_tree.getPathMode(norm_path) orelse .regular;

        if (!sum.isConflicted()) return;

        const br_id = self.worktrees.items[wt_id].branch_id;
        const head_cid = self.branches.items[br_id].head_commit;
        const head_rec = self.commits.items[head_cid];

        const target_hash: ArtifactHash = if (sum.extractTwoSidedConflict()) |two_sided| blk_two: {
            if (strategy == .base) break :blk_two two_sided.base;

            // Identify which of the two `+1` terms in `B + C - A` is `ours` (`B`) vs `theirs` (`C`)
            // using the branch head commit (or its first parent `parent1` when `head_cid` is a merge commit).
            var ours_hash = two_sided.ours;
            var theirs_hash = two_sided.theirs;

            var ref_cid: CommitId = if (head_rec.parent2 != null and head_rec.parent1 != null)
                head_rec.parent1.?
            else
                head_cid;
            var ref_tree = (try self.getTree(self.commits.items[ref_cid].root_tree_id)).*;
            if (ref_cid == head_cid and head_rec.parent1 != null) {
                if (ref_tree.getPathSum(norm_path)) |hs| {
                    if (hs.isConflicted()) {
                        ref_cid = head_rec.parent1.?;
                        ref_tree = (try self.getTree(self.commits.items[ref_cid].root_tree_id)).*;
                    }
                }
            }
            const ref_hash: ArtifactHash = if (ref_tree.getPathSum(norm_path)) |s|
                (s.getCleanHash() orelse ABSENT_HASH)
            else
                ABSENT_HASH;

            if (tree_sum.hashEql(ref_hash, two_sided.theirs)) {
                ours_hash = two_sided.theirs;
                theirs_hash = two_sided.ours;
            } else if (head_rec.parent2) |p2| {
                const p2_tree = (try self.getTree(self.commits.items[p2].root_tree_id)).*;
                const p2_hash: ArtifactHash = if (p2_tree.getPathSum(norm_path)) |s|
                    (s.getCleanHash() orelse ABSENT_HASH)
                else
                    ABSENT_HASH;
                if (tree_sum.hashEql(p2_hash, two_sided.ours)) {
                    ours_hash = two_sided.theirs;
                    theirs_hash = two_sided.ours;
                }
            }

            break :blk_two switch (strategy) {
                .ours => ours_hash,
                .theirs => theirs_hash,
                .base => two_sided.base,
            };
        } else blk: {
            switch (strategy) {
                .ours => {
                    for (sum.terms.items) |t| {
                        if (t.coeff > 0) break :blk t.hash;
                    }
                    break :blk ABSENT_HASH;
                },
                .theirs => {
                    var chosen: ArtifactHash = ABSENT_HASH;
                    for (sum.terms.items) |t| {
                        if (t.coeff > 0) chosen = t.hash;
                    }
                    break :blk chosen;
                },
                .base => {
                    for (sum.terms.items) |t| {
                        if (t.coeff < 0) break :blk t.hash;
                    }
                    break :blk ABSENT_HASH;
                },
            }
        };

        var manifest = try cur_tree.clone(self.allocator);
        var manifest_owned = true;
        errdefer if (manifest_owned) manifest.deinit(self.allocator);

        if (tree_sum.hashEql(target_hash, ABSENT_HASH)) {
            manifest.removePath(self.allocator, norm_path);
        } else {
            try manifest.setCleanFileWithMode(self.allocator, norm_path, target_hash, mode);
        }

        manifest_owned = false;
        const new_tid = try self.internTreeOwned(manifest);
        const head_tid = head_rec.root_tree_id;

        try self.recordOplog("resolve-strategy");
        self.clearRedoStack();
        self.worktrees.items[wt_id].working_tree_id = new_tid;
        self.worktrees.items[wt_id].is_dirty = (new_tid != head_tid);
    }

    fn countSplitLinesFast(bytes: []const u8) usize {
        if (bytes.len == 0) return 0;
        var count: usize = 1;
        for (std.mem.trimEnd(u8, bytes, "\n")) |ch| {
            if (ch == '\n') count += 1;
        }
        return count;
    }

    fn appendDiffStatFileLine(
        self: *const RepoDb,
        allocator: Allocator,
        out: *std.ArrayList(u8),
        path: []const u8,
        old_hash_opt: ?ArtifactHash,
        old_is_conflicted: bool,
        new_hash_opt: ?ArtifactHash,
        new_is_conflicted: bool,
        files_changed: *usize,
        total_added: *usize,
        total_deleted: *usize,
    ) !void {
        _ = old_is_conflicted;
        _ = new_is_conflicted;
        files_changed.* += 1;

        const old_bytes: []const u8 = if (old_hash_opt) |h| (self.getBlob(h) orelse "") else "";
        const new_bytes: []const u8 = if (new_hash_opt) |h| (self.getBlob(h) orelse "") else "";

        var file_added: usize = 0;
        var file_deleted: usize = 0;

        if (old_bytes.len == 0) {
            file_added = countSplitLinesFast(new_bytes);
        } else if (new_bytes.len == 0) {
            file_deleted = countSplitLinesFast(old_bytes);
        } else if (old_bytes.len + new_bytes.len > 4096) {
            var old_set: std.StringHashMapUnmanaged(void) = .empty;
            defer old_set.deinit(allocator);
            var it_o1 = std.mem.splitScalar(u8, std.mem.trimEnd(u8, old_bytes, "\n"), '\n');
            while (it_o1.next()) |ol| {
                try old_set.put(allocator, ol, {});
            }

            var new_set: std.StringHashMapUnmanaged(void) = .empty;
            defer new_set.deinit(allocator);
            var it_n1 = std.mem.splitScalar(u8, std.mem.trimEnd(u8, new_bytes, "\n"), '\n');
            while (it_n1.next()) |nl| {
                if (!old_set.contains(nl)) file_added += 1;
                try new_set.put(allocator, nl, {});
            }

            var it_o2 = std.mem.splitScalar(u8, std.mem.trimEnd(u8, old_bytes, "\n"), '\n');
            while (it_o2.next()) |ol| {
                if (!new_set.contains(ol)) file_deleted += 1;
            }
        } else {
            var it_new = std.mem.splitScalar(u8, std.mem.trimEnd(u8, new_bytes, "\n"), '\n');
            while (it_new.next()) |nl| {
                if (!containsExactLine(old_bytes, nl)) file_added += 1;
            }
            var it_old = std.mem.splitScalar(u8, std.mem.trimEnd(u8, old_bytes, "\n"), '\n');
            while (it_old.next()) |ol| {
                if (!containsExactLine(new_bytes, ol)) file_deleted += 1;
            }
        }

        total_added.* += file_added;
        total_deleted.* += file_deleted;
        try out.print(allocator, " {s} | +{d} -{d}\n", .{ path, file_added, file_deleted });
    }

    /// Generate a per-file and total diffstat summary (`+insertions -deletions`) between `old_tid` and `new_tid`
    /// using an $O(|\Delta|)$ delta fast path when `new_tid` is a delta over `old_tid` and $O(F)$ sorted cursor otherwise.
    pub fn formatDiffStat(
        self: *const RepoDb,
        allocator: Allocator,
        old_tid: TreeId,
        new_tid: TreeId,
    ) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        var files_changed: usize = 0;
        var total_added: usize = 0;
        var total_deleted: usize = 0;

        if (old_tid == new_tid) {
            try out.print(allocator, " 0 file(s) changed, 0 insertion(s)(+), 0 deletion(s)(-)\n", .{});
            return out.toOwnedSlice(allocator);
        }

        // Fast Path A: in-memory `CompactTreeDelta` directly on `old_tid`
        if (new_tid < self.tree_deltas.items.len) {
            if (self.tree_deltas.items[new_tid]) |td| {
                if (td.base_tid == old_tid) {
                    const old_tree = (try self.getTree(old_tid)).*;
                    var iu: usize = 0;
                    var id: usize = 0;
                    while (iu < td.upserts.len or id < td.deletes.len) {
                        const ord: std.math.Order = if (iu < td.upserts.len and id < td.deletes.len)
                            std.mem.order(u8, td.upserts[iu].path, td.deletes[id])
                        else if (iu < td.upserts.len)
                            .lt
                        else
                            .gt;

                        switch (ord) {
                            .lt => {
                                const ue = td.upserts[iu];
                                iu += 1;
                                const loc = old_tree.findEntryIndex(ue.path);
                                const old_e_opt = if (loc.found) old_tree.entries.items[loc.index] else null;
                                if (old_e_opt) |oe| {
                                    if (oe.mode == ue.mode and oe.sum.eql(ue.sum)) continue;
                                }
                                try self.appendDiffStatFileLine(
                                    allocator,
                                    &out,
                                    ue.path,
                                    if (old_e_opt) |oe| oe.sum.getCleanHash() else null,
                                    if (old_e_opt) |oe| oe.sum.isConflicted() else false,
                                    ue.sum.getCleanHash(),
                                    ue.sum.isConflicted(),
                                    &files_changed,
                                    &total_added,
                                    &total_deleted,
                                );
                            },
                            .gt => {
                                const dpath = td.deletes[id];
                                id += 1;
                                const loc = old_tree.findEntryIndex(dpath);
                                const old_e_opt = if (loc.found) old_tree.entries.items[loc.index] else null;
                                if (old_e_opt) |oe| {
                                    try self.appendDiffStatFileLine(
                                        allocator,
                                        &out,
                                        dpath,
                                        oe.sum.getCleanHash(),
                                        oe.sum.isConflicted(),
                                        null,
                                        false,
                                        &files_changed,
                                        &total_added,
                                        &total_deleted,
                                    );
                                }
                            },
                            .eq => {
                                iu += 1;
                                id += 1;
                            },
                        }
                    }
                    try out.print(
                        allocator,
                        " {d} file(s) changed, {d} insertion(s)(+), {d} deletion(s)(-)\n",
                        .{ files_changed, total_added, total_deleted },
                    );
                    return out.toOwnedSlice(allocator);
                }
            }
        }

        const old_items = (try self.getTree(old_tid)).entries.items;
        const new_items = (try self.getTree(new_tid)).entries.items;

        var i_old: usize = 0;
        var i_new: usize = 0;

        while (i_old < old_items.len or i_new < new_items.len) {
            const ord: std.math.Order = if (i_old < old_items.len and i_new < new_items.len)
                std.mem.order(u8, old_items[i_old].path, new_items[i_new].path)
            else if (i_old < old_items.len)
                .lt
            else
                .gt;

            const path: []const u8 = switch (ord) {
                .lt => old_items[i_old].path,
                .gt => new_items[i_new].path,
                .eq => old_items[i_old].path,
            };
            const old_entry: ?tree_sum.PathEntry = switch (ord) {
                .lt, .eq => blk: {
                    const e = old_items[i_old];
                    i_old += 1;
                    break :blk e;
                },
                .gt => null,
            };
            const new_entry: ?tree_sum.PathEntry = switch (ord) {
                .gt, .eq => blk: {
                    const e = new_items[i_new];
                    i_new += 1;
                    break :blk e;
                },
                .lt => null,
            };

            const old_sum: ?PathSum = if (old_entry) |e| e.sum else null;
            const new_sum: ?PathSum = if (new_entry) |e| e.sum else null;
            const old_mode: FileMode = if (old_entry) |e| e.mode else .regular;
            const new_mode: FileMode = if (new_entry) |e| e.mode else .regular;

            if (old_sum != null and new_sum != null and old_sum.?.eql(new_sum.?) and old_mode == new_mode) {
                continue;
            }
            try self.appendDiffStatFileLine(
                allocator,
                &out,
                path,
                if (old_sum) |os| os.getCleanHash() else null,
                if (old_sum) |os| os.isConflicted() else false,
                if (new_sum) |ns| ns.getCleanHash() else null,
                if (new_sum) |ns| ns.isConflicted() else false,
                &files_changed,
                &total_added,
                &total_deleted,
            );
        }

        try out.print(
            allocator,
            " {d} file(s) changed, {d} insertion(s)(+), {d} deletion(s)(-)\n",
            .{ files_changed, total_added, total_deleted },
        );
        return out.toOwnedSlice(allocator);
    }

    /// Zero-allocation check testing whether `new_tid` modified, added,
    /// or deleted at least one file matching `path_filter` relative to `old_tid`
    /// (O(|\Delta|) direct inspection when `new_tid` is a delta over `old_tid`, O(F) otherwise;
    /// Lean 4 Theorem 10b `path_filtered_log_sound_and_complete`).
    pub fn treeModifiedUnderPathFilter(
        self: *const RepoDb,
        old_tid: TreeId,
        new_tid: TreeId,
        path_filter: []const u8,
    ) bool {
        if (old_tid == new_tid) return false;

        if (new_tid < self.tree_deltas.items.len) {
            if (self.tree_deltas.items[new_tid]) |td| {
                if (td.base_tid == old_tid) {
                    for (td.upserts) |u| {
                        if (pathMatchesFilter(u.path, path_filter)) return true;
                    }
                    for (td.deletes) |d| {
                        if (pathMatchesFilter(d, path_filter)) return true;
                    }
                    return false;
                }
            }
        }

        if (new_tid < self.tree_stored.items.len and self.tree_stored.items[new_tid].stored) {
            if (self.tree_stored.items[new_tid].base_tid) |base| {
                if (base == old_tid) {
                    if (self.runtime_cache) |rc| {
                        if (rc.blob_backing) |backing| {
                            if (!backing.is_spool) {
                                if (backing.storedDeltaTouchesPathFilter(
                                    self.allocator,
                                    new_tid,
                                    self.tree_hashes.items[new_tid],
                                    old_tid,
                                    path_filter,
                                )) |touched| {
                                    return touched;
                                } else |_| {}
                            }
                        }
                    }
                }
            }
        }

        const old_items = (self.getTree(old_tid) catch return false).entries.items;
        const new_items = (self.getTree(new_tid) catch return false).entries.items;

        var i_old: usize = 0;
        var i_new: usize = 0;

        while (i_old < old_items.len or i_new < new_items.len) {
            const ord: std.math.Order = if (i_old < old_items.len and i_new < new_items.len)
                std.mem.order(u8, old_items[i_old].path, new_items[i_new].path)
            else if (i_old < old_items.len)
                .lt
            else
                .gt;

            switch (ord) {
                .lt => {
                    const p = old_items[i_old].path;
                    i_old += 1;
                    if (pathMatchesFilter(p, path_filter)) return true;
                },
                .gt => {
                    const p = new_items[i_new].path;
                    i_new += 1;
                    if (pathMatchesFilter(p, path_filter)) return true;
                },
                .eq => {
                    const oe = old_items[i_old];
                    const ne = new_items[i_new];
                    i_old += 1;
                    i_new += 1;
                    if (pathMatchesFilter(oe.path, path_filter)) {
                        if (oe.mode != ne.mode or !oe.sum.eql(ne.sum)) return true;
                    }
                },
            }
        }
        return false;
    }

    /// Format commit log with optional starting revision (`start_cid_opt`), maximum commit limit
    /// (`max_count_opt`), and per-commit diffstat (`include_stat`).
    pub fn formatCommitLogFiltered(
        self: *const RepoDb,
        allocator: Allocator,
        start_cid_opt: ?CommitId,
        max_count_opt: ?usize,
        include_stat: bool,
    ) ![]u8 {
        return self.formatCommitLogFilteredWithPath(
            allocator,
            start_cid_opt,
            max_count_opt,
            include_stat,
            null,
        );
    }

    /// Format commit log with optional starting revision (`start_cid_opt`), maximum commit limit
    /// (`max_count_opt`), per-commit diffstat (`include_stat`), and path prefix filter (`path_filter_opt`).
    pub fn formatCommitLogFilteredWithPath(
        self: *const RepoDb,
        allocator: Allocator,
        start_cid_opt: ?CommitId,
        max_count_opt: ?usize,
        include_stat: bool,
        path_filter_opt: ?[]const u8,
    ) ![]u8 {
        return self.formatCommitLogRange(
            allocator,
            null,
            start_cid_opt,
            max_count_opt,
            include_stat,
            path_filter_opt,
        );
    }

    fn appendJsonEscapedInner(allocator: Allocator, out: *std.ArrayList(u8), s: []const u8) !void {
        for (s) |ch| {
            switch (ch) {
                '"' => try out.appendSlice(allocator, "\\\""),
                '\\' => try out.appendSlice(allocator, "\\\\"),
                '\n' => try out.appendSlice(allocator, "\\n"),
                '\r' => try out.appendSlice(allocator, "\\r"),
                '\t' => try out.appendSlice(allocator, "\\t"),
                else => {
                    if (ch < 0x20) {
                        try out.print(allocator, "\\u{x:0>4}", .{ch});
                    } else {
                        try out.append(allocator, ch);
                    }
                },
            }
        }
    }

    fn appendJsonEscaped(allocator: Allocator, out: *std.ArrayList(u8), s: []const u8) !void {
        try out.append(allocator, '"');
        try appendJsonEscapedInner(allocator, out, s);
        try out.append(allocator, '"');
    }

    /// Format repository & worktree status as machine-readable JSON (`zig-vcs status --json`).
    pub fn formatStatusJson(
        self: *const RepoDb,
        allocator: Allocator,
        wt_id: WorktreeId,
    ) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        const wt = self.worktrees.items[wt_id];
        const br = self.branches.items[wt.branch_id];
        const work_tree = (try self.getTree(wt.working_tree_id)).*;
        const head_tree = (try self.getTree(self.commits.items[br.head_commit].root_tree_id)).*;
        try out.ensureTotalCapacity(allocator, work_tree.entries.items.len * 80 + 256);

        try out.print(
            allocator,
            "{{\"commits\":{d},\"trees\":{d},\"blobs\":{d},\"oplog\":{d},\"worktree\":{{\"id\":{d},\"name\":",
            .{
                self.commits.items.len,
                self.trees.items.len,
                self.blobs.items.len,
                self.oplog.items.len,
                wt.id,
            },
        );
        try appendJsonEscaped(allocator, &out, wt.name);
        try out.appendSlice(allocator, ",\"branch\":");
        try appendJsonEscaped(allocator, &out, br.name);
        try out.print(
            allocator,
            ",\"head_commit\":{d},\"is_dirty\":{s},\"is_open\":{s},\"has_conflicts\":{s},\"files\":[",
            .{
                br.head_commit,
                if (wt.is_dirty) "true" else "false",
                if (wt.is_open) "true" else "false",
                if (work_tree.hasConflicts()) "true" else "false",
            },
        );

        const head_items = head_tree.entries.items;
        var ih: usize = 0;
        var first_f = true;
        for (work_tree.entries.items) |e| {
            if (!first_f) try out.append(allocator, ',');
            first_f = false;

            while (ih < head_items.len and std.mem.order(u8, head_items[ih].path, e.path) == .lt) {
                ih += 1;
            }
            const head_sum_opt: ?PathSum = if (ih < head_items.len and std.mem.eql(u8, head_items[ih].path, e.path))
                head_items[ih].sum
            else
                null;

            const status_str: []const u8 = if (e.sum.isConflicted())
                "conflicted"
            else if (head_sum_opt) |hs|
                (if (hs.eql(e.sum)) "clean" else "modified")
            else
                "added";

            try out.appendSlice(allocator, "{\"path\":");
            try appendJsonEscaped(allocator, &out, e.path);
            try out.print(
                allocator,
                ",\"status\":\"{s}\",\"mode\":{d},\"terms\":{d}}}",
                .{ status_str, @backingInt(e.mode), e.sum.terms.items.len },
            );
        }
        try out.appendSlice(allocator, "]}}\n");
        return out.toOwnedSlice(allocator);
    }

    /// Format compact 1-line-per-changed-file status (`zig-vcs status -s` / `--short`),
    /// using an $O(F)$ 2-way sorted cursor over `head_tree` and `work_tree`.
    pub fn formatStatusShort(
        self: *const RepoDb,
        allocator: Allocator,
        wt_id: WorktreeId,
    ) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        const wt = self.worktrees.items[wt_id];
        const br = self.branches.items[wt.branch_id];
        const work_items = (try self.getTree(wt.working_tree_id)).entries.items;
        const head_items = (try self.getTree(self.commits.items[br.head_commit].root_tree_id)).entries.items;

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
                    try out.print(allocator, "D  {s}\n", .{head_items[ih].path});
                    ih += 1;
                },
                .gt => {
                    const we = work_items[iw];
                    if (we.sum.isConflicted()) {
                        try out.print(allocator, "U  {s} ({d} terms)\n", .{ we.path, we.sum.terms.items.len });
                    } else {
                        try out.print(allocator, "A  {s}\n", .{we.path});
                    }
                    iw += 1;
                },
                .eq => {
                    const he = head_items[ih];
                    const we = work_items[iw];
                    if (we.sum.isConflicted()) {
                        try out.print(allocator, "U  {s} ({d} terms)\n", .{ we.path, we.sum.terms.items.len });
                    } else if (he.mode != we.mode or !he.sum.eql(we.sum)) {
                        try out.print(allocator, "M  {s}\n", .{we.path});
                    }
                    ih += 1;
                    iw += 1;
                },
            }
        }
        return out.toOwnedSlice(allocator);
    }

    /// Format compact 1-line-per-commit log (`zig-vcs log --oneline`) with optional range and path filter.
    pub fn formatCommitLogOneline(
        self: *const RepoDb,
        allocator: Allocator,
        base_cid_opt: ?CommitId,
        start_cid_opt: ?CommitId,
        max_count_opt: ?usize,
        path_filter_opt: ?[]const u8,
    ) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        if (self.commits.items.len == 0) return out.toOwnedSlice(allocator);

        const max_cid: CommitId = if (start_cid_opt) |scid|
            @min(scid, @as(CommitId, @intCast(self.commits.items.len - 1)))
        else
            @as(CommitId, @intCast(self.commits.items.len - 1));

        var reachable_opt: ?[]bool = null;
        defer if (reachable_opt) |r| allocator.free(r);
        if (start_cid_opt != null) {
            const r = try allocator.alloc(bool, max_cid + 1);
            @memset(r, false);
            r[max_cid] = true;
            reachable_opt = r;
        }

        const excluded_opt: ?[]bool = if (base_cid_opt) |bcid|
            try self.computeAncestorMask(allocator, bcid)
        else
            null;
        defer if (excluded_opt) |ex| allocator.free(ex);

        var emitted: usize = 0;
        var idx: usize = max_cid + 1;

        while (idx > 0) {
            idx -= 1;
            const cid: CommitId = @intCast(idx);
            const c = self.commits.items[idx];
            if (reachable_opt) |r| {
                if (!r[cid]) continue;
                if (c.parent1) |p1| {
                    if (p1 < cid) r[p1] = true;
                }
                if (c.parent2) |p2| {
                    if (p2 < cid) r[p2] = true;
                }
            }
            if (excluded_opt) |ex| {
                if (cid < ex.len and ex[cid]) continue;
            }
            if (path_filter_opt) |pf| {
                if (c.id == 0) continue;
                const parent_cid = c.parent1 orelse 0;
                const parent_tid = self.commits.items[parent_cid].root_tree_id;
                if (!self.treeModifiedUnderPathFilter(parent_tid, c.root_tree_id, pf)) continue;
            }
            if (max_count_opt) |limit| {
                if (emitted >= limit) break;
            }
            emitted += 1;

            try out.print(allocator, "c{d}", .{c.id});
            try self.appendFormattedCommitDecorations(allocator, &out, c.id);
            if (self.treeHasConflicts(c.root_tree_id)) {
                try out.appendSlice(allocator, " [CONFLICTED]");
            }
            try out.print(allocator, " {s}\n", .{c.message});
        }
        return out.toOwnedSlice(allocator);
    }

    /// Format commit log as machine-readable JSON (`zig-vcs log --json`).
    pub fn formatCommitLogJson(
        self: *const RepoDb,
        allocator: Allocator,
        start_cid_opt: ?CommitId,
        max_count_opt: ?usize,
        path_filter_opt: ?[]const u8,
    ) ![]u8 {
        return self.formatCommitLogJsonRange(
            allocator,
            null,
            start_cid_opt,
            max_count_opt,
            path_filter_opt,
        );
    }

    /// Format branches as machine-readable JSON (`zig-vcs branch --json`).
    pub fn formatBranchesJson(
        self: *const RepoDb,
        allocator: Allocator,
        active_wt_id: WorktreeId,
    ) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        const active_br = self.worktrees.items[active_wt_id].branch_id;
        try out.appendSlice(allocator, "{\"branches\":[");
        for (self.branches.items, 0..) |br, idx| {
            if (idx > 0) try out.append(allocator, ',');
            try out.print(allocator, "{{\"id\":{d},\"name\":", .{br.id});
            try appendJsonEscaped(allocator, &out, br.name);
            try out.print(
                allocator,
                ",\"head_commit\":{d},\"is_current\":{s}}}",
                .{ br.head_commit, if (br.id == active_br) "true" else "false" },
            );
        }
        try out.appendSlice(allocator, "]}\n");
        return out.toOwnedSlice(allocator);
    }

    /// Format worktrees as machine-readable JSON (`zig-vcs worktree --json`).
    pub fn formatWorktreesJson(self: *const RepoDb, allocator: Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        try out.appendSlice(allocator, "{\"worktrees\":[");
        for (self.worktrees.items, 0..) |wt, idx| {
            if (idx > 0) try out.append(allocator, ',');
            const br_name = self.branches.items[wt.branch_id].name;
            try out.print(allocator, "{{\"id\":{d},\"name\":", .{wt.id});
            try appendJsonEscaped(allocator, &out, wt.name);
            try out.appendSlice(allocator, ",\"path\":");
            try appendJsonEscaped(allocator, &out, wt.fs_path);
            try out.appendSlice(allocator, ",\"branch\":");
            try appendJsonEscaped(allocator, &out, br_name);
            try out.print(
                allocator,
                ",\"is_dirty\":{s},\"is_open\":{s}}}",
                .{
                    if (wt.is_dirty) "true" else "false",
                    if (wt.is_open) "true" else "false",
                },
            );
        }
        try out.appendSlice(allocator, "]}\n");
        return out.toOwnedSlice(allocator);
    }

    /// Format commit log with optional revision range (`base_cid..head_cid`, Lean 4 Theorem 11b),
    /// maximum commit limit (`max_count_opt`), per-commit diffstat (`include_stat`), and path filter.
    pub fn formatCommitLogRange(
        self: *const RepoDb,
        allocator: Allocator,
        base_cid_opt: ?CommitId,
        start_cid_opt: ?CommitId,
        max_count_opt: ?usize,
        include_stat: bool,
        path_filter_opt: ?[]const u8,
    ) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        if (self.commits.items.len == 0) return out.toOwnedSlice(allocator);

        const max_cid: CommitId = if (start_cid_opt) |scid|
            @min(scid, @as(CommitId, @intCast(self.commits.items.len - 1)))
        else
            @as(CommitId, @intCast(self.commits.items.len - 1));

        var reachable_opt: ?[]bool = null;
        defer if (reachable_opt) |r| allocator.free(r);
        if (start_cid_opt != null) {
            const r = try allocator.alloc(bool, max_cid + 1);
            @memset(r, false);
            r[max_cid] = true;
            reachable_opt = r;
        }

        const excluded_opt: ?[]bool = if (base_cid_opt) |bcid|
            try self.computeAncestorMask(allocator, bcid)
        else
            null;
        defer if (excluded_opt) |ex| allocator.free(ex);

        var emitted: usize = 0;
        var idx: usize = max_cid + 1;

        while (idx > 0) {
            idx -= 1;
            const cid: CommitId = @intCast(idx);
            const c = self.commits.items[idx];
            if (reachable_opt) |r| {
                if (!r[cid]) continue;
                if (c.parent1) |p1| {
                    if (p1 < cid) r[p1] = true;
                }
                if (c.parent2) |p2| {
                    if (p2 < cid) r[p2] = true;
                }
            }
            if (excluded_opt) |ex| {
                if (cid < ex.len and ex[cid]) continue;
            }
            if (path_filter_opt) |pf| {
                if (c.id == 0) continue;
                const parent_cid = c.parent1 orelse 0;
                const parent_tid = self.commits.items[parent_cid].root_tree_id;
                if (!self.treeModifiedUnderPathFilter(parent_tid, c.root_tree_id, pf)) continue;
            }
            if (max_count_opt) |limit| {
                if (emitted >= limit) break;
            }
            emitted += 1;

            const conf_tag = if (self.treeHasConflicts(c.root_tree_id)) " [CONFLICTED]" else "";

            try out.print(allocator, "* commit c{d}", .{c.id});
            try self.appendFormattedCommitDecorations(allocator, &out, c.id);

            if (c.parent1) |p1| {
                if (c.parent2) |p2| {
                    try out.print(allocator, " [merge: c{d} + c{d}]{s}\n", .{ p1, p2, conf_tag });
                } else {
                    try out.print(allocator, " [parent: c{d}]{s}\n", .{ p1, conf_tag });
                }
            } else {
                try out.print(allocator, " [root]{s}\n", .{conf_tag});
            }
            var date_buf: [25]u8 = undefined;
            const date_str = formatTimestampWithOffsetBuf(c.timestamp_sec, c.tz_offset_min, &date_buf);
            try out.print(allocator, "| Author: {s}\n| Date:   {s}\n|     {s}\n", .{ c.author, date_str, c.message });
            if (include_stat and c.id > 0) {
                const parent_cid = c.parent1 orelse 0;
                const stat_txt = try self.formatDiffStat(allocator, self.commits.items[parent_cid].root_tree_id, c.root_tree_id);
                defer allocator.free(stat_txt);
                try out.appendSlice(allocator, stat_txt);
            }
            try out.appendSlice(allocator, "|\n");
        }

        return out.toOwnedSlice(allocator);
    }

    /// Format commit log as machine-readable JSON with optional revision range (`base_cid..head_cid`).
    pub fn formatCommitLogJsonRange(
        self: *const RepoDb,
        allocator: Allocator,
        base_cid_opt: ?CommitId,
        start_cid_opt: ?CommitId,
        max_count_opt: ?usize,
        path_filter_opt: ?[]const u8,
    ) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        try out.appendSlice(allocator, "{\"commits\":[");
        if (self.commits.items.len == 0) {
            try out.appendSlice(allocator, "]}\n");
            return out.toOwnedSlice(allocator);
        }

        const max_cid: CommitId = if (start_cid_opt) |scid|
            @min(scid, @as(CommitId, @intCast(self.commits.items.len - 1)))
        else
            @as(CommitId, @intCast(self.commits.items.len - 1));

        var reachable_opt: ?[]bool = null;
        defer if (reachable_opt) |r| allocator.free(r);
        if (start_cid_opt != null) {
            const r = try allocator.alloc(bool, max_cid + 1);
            @memset(r, false);
            r[max_cid] = true;
            reachable_opt = r;
        }

        const excluded_opt: ?[]bool = if (base_cid_opt) |bcid|
            try self.computeAncestorMask(allocator, bcid)
        else
            null;
        defer if (excluded_opt) |ex| allocator.free(ex);

        var emitted: usize = 0;
        var idx: usize = max_cid + 1;

        while (idx > 0) {
            idx -= 1;
            const cid: CommitId = @intCast(idx);
            const c = self.commits.items[idx];
            if (reachable_opt) |r| {
                if (!r[cid]) continue;
                if (c.parent1) |p1| {
                    if (p1 < cid) r[p1] = true;
                }
                if (c.parent2) |p2| {
                    if (p2 < cid) r[p2] = true;
                }
            }
            if (excluded_opt) |ex| {
                if (cid < ex.len and ex[cid]) continue;
            }
            if (path_filter_opt) |pf| {
                if (c.id == 0) continue;
                const parent_cid = c.parent1 orelse 0;
                const parent_tid = self.commits.items[parent_cid].root_tree_id;
                if (!self.treeModifiedUnderPathFilter(parent_tid, c.root_tree_id, pf)) continue;
            }
            if (max_count_opt) |limit| {
                if (emitted >= limit) break;
            }
            if (emitted > 0) try out.append(allocator, ',');
            emitted += 1;

            const tree_ptr = try self.getTree(c.root_tree_id);
            try out.print(allocator, "{{\"id\":{d},\"parent1\":", .{c.id});
            if (c.parent1) |p1| {
                try out.print(allocator, "{d}", .{p1});
            } else {
                try out.appendSlice(allocator, "null");
            }
            try out.appendSlice(allocator, ",\"parent2\":");
            if (c.parent2) |p2| {
                try out.print(allocator, "{d}", .{p2});
            } else {
                try out.appendSlice(allocator, "null");
            }
            try out.appendSlice(allocator, ",\"author\":");
            try appendJsonEscaped(allocator, &out, c.author);
            try out.appendSlice(allocator, ",\"message\":");
            try appendJsonEscaped(allocator, &out, c.message);
            try out.print(
                allocator,
                ",\"timestamp\":{d},\"has_conflicts\":{s}",
                .{ c.timestamp_sec, if (tree_ptr.hasConflicts()) "true" else "false" },
            );
            var decs = try self.collectCommitDecorations(allocator, c.id);
            defer decs.deinit(allocator);
            try out.appendSlice(allocator, ",\"branches\":[");
            for (decs.branches.items, 0..) |bname, d_i| {
                if (d_i > 0) try out.append(allocator, ',');
                try appendJsonEscaped(allocator, &out, bname);
            }
            try out.appendSlice(allocator, "],\"remotes\":[");
            for (decs.remotes.items, 0..) |rname, d_i| {
                if (d_i > 0) try out.append(allocator, ',');
                try appendJsonEscaped(allocator, &out, rname);
            }
            try out.appendSlice(allocator, "],\"tags\":[");
            for (decs.tags.items, 0..) |tname, d_i| {
                if (d_i > 0) try out.append(allocator, ',');
                try appendJsonEscaped(allocator, &out, tname);
            }
            try out.appendSlice(allocator, "],\"files\":[");
            if (c.id > 0) {
                const parent_cid = c.parent1 orelse 0;
                const parent_tid = self.commits.items[parent_cid].root_tree_id;
                const old_items = (try self.getTree(parent_tid)).entries.items;
                const new_items = tree_ptr.entries.items;
                var i_old: usize = 0;
                var i_new: usize = 0;
                var file_emitted: usize = 0;
                while ((i_old < old_items.len or i_new < new_items.len) and file_emitted < 16) {
                    const ord: std.math.Order = if (i_old < old_items.len and i_new < new_items.len)
                        std.mem.order(u8, old_items[i_old].path, new_items[i_new].path)
                    else if (i_old < old_items.len)
                        .lt
                    else
                        .gt;
                    switch (ord) {
                        .lt => {
                            if (file_emitted > 0) try out.append(allocator, ',');
                            file_emitted += 1;
                            try out.appendSlice(allocator, "\"D:");
                            try appendJsonEscapedInner(allocator, &out, old_items[i_old].path);
                            try out.append(allocator, '"');
                            i_old += 1;
                        },
                        .gt => {
                            if (file_emitted > 0) try out.append(allocator, ',');
                            file_emitted += 1;
                            const st_ch: u8 = if (new_items[i_new].sum.isConflicted()) 'U' else 'A';
                            try out.print(allocator, "\"{c}:", .{st_ch});
                            try appendJsonEscapedInner(allocator, &out, new_items[i_new].path);
                            try out.append(allocator, '"');
                            i_new += 1;
                        },
                        .eq => {
                            const oe = old_items[i_old];
                            const ne = new_items[i_new];
                            i_old += 1;
                            i_new += 1;
                            if (!oe.sum.eql(ne.sum) or oe.mode != ne.mode) {
                                if (file_emitted > 0) try out.append(allocator, ',');
                                file_emitted += 1;
                                const st_ch: u8 = if (ne.sum.isConflicted()) 'U' else 'M';
                                try out.print(allocator, "\"{c}:", .{st_ch});
                                try appendJsonEscapedInner(allocator, &out, ne.path);
                                try out.append(allocator, '"');
                            }
                        },
                    }
                }
            }
            try out.appendSlice(allocator, "]}");
        }
        try out.appendSlice(allocator, "]}\n");
        return out.toOwnedSlice(allocator);
    }

    /// Format saved per-`(worktree_id, branch_id)` drafts as human-readable text (`zig-vcs draft list`).
    pub fn formatDraftsList(self: *const RepoDb, allocator: Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        if (self.drafts.items.len == 0) {
            try out.appendSlice(allocator, "No shelved drafts in repository.\n");
            return out.toOwnedSlice(allocator);
        }

        for (self.drafts.items) |d| {
            const wt_name = self.worktrees.items[d.worktree_id].name;
            const br = self.branches.items[d.branch_id];
            const head_tid = self.commits.items[br.head_commit].root_tree_id;
            const counts = countTreeDeltaOps((try self.getTree(head_tid)).*, (try self.getTree(d.tree_id)).*);
            try out.print(
                allocator,
                "wt{d} ({s})\tbranch={s} (base=c{d})\ttree=#{d}\tchanges={d} (+/~{d} -{d})\n",
                .{
                    d.worktree_id,
                    wt_name,
                    br.name,
                    br.head_commit,
                    d.tree_id,
                    counts.upserts + counts.deletes,
                    counts.upserts,
                    counts.deletes,
                },
            );
        }
        return out.toOwnedSlice(allocator);
    }

    /// Format saved per-`(worktree_id, branch_id)` drafts as machine-readable JSON (`zig-vcs draft list --json`).
    pub fn formatDraftsJson(self: *const RepoDb, allocator: Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        try out.appendSlice(allocator, "{\"drafts\":[");
        for (self.drafts.items, 0..) |d, idx| {
            if (idx > 0) try out.append(allocator, ',');
            const wt_name = self.worktrees.items[d.worktree_id].name;
            const br = self.branches.items[d.branch_id];
            const head_tid = self.commits.items[br.head_commit].root_tree_id;
            const counts = countTreeDeltaOps((try self.getTree(head_tid)).*, (try self.getTree(d.tree_id)).*);
            try out.print(allocator, "{{\"worktree_id\":{d},\"worktree\":", .{d.worktree_id});
            try appendJsonEscaped(allocator, &out, wt_name);
            try out.appendSlice(allocator, ",\"branch\":");
            try appendJsonEscaped(allocator, &out, br.name);
            try out.print(
                allocator,
                ",\"base_commit\":{d},\"tree_id\":{d},\"upserts\":{d},\"deletes\":{d}}}",
                .{ br.head_commit, d.tree_id, counts.upserts, counts.deletes },
            );
        }
        try out.appendSlice(allocator, "]}\n");
        return out.toOwnedSlice(allocator);
    }

    /// Show unified diff of a shelved draft on `branch_name` relative to its branch `head_commit`
    /// (`zig-vcs draft show [branch]`).
    pub fn showBranchDraftDiff(
        self: *const RepoDb,
        allocator: Allocator,
        wt_id: WorktreeId,
        branch_name: []const u8,
    ) ![]u8 {
        const br_id = self.findBranchByName(branch_name) orelse return error.BranchNotFound;
        const draft_tid = self.getDraft(wt_id, br_id) orelse blk: {
            for (self.drafts.items) |d| {
                if (d.branch_id == br_id) break :blk d.tree_id;
            }
            return error.DraftNotFound;
        };
        const head_cid = self.branches.items[br_id].head_commit;
        const head_tid = self.commits.items[head_cid].root_tree_id;
        return self.diffTreesUnifiedFiltered(allocator, head_tid, draft_tid, null);
    }

    pub fn createBranch(self: *RepoDb, name: []const u8, head_commit: CommitId) !BranchId {
        if (name.len == 0) return error.InvalidBranchName;
        if (self.findBranchByName(name) != null) return error.BranchAlreadyExists;
        if (head_commit >= self.commits.items.len) return error.InvalidCommitId;
        try self.recordOplog("branch-create");
        errdefer self.abortLastOplog();
        const bid = try self.getOrCreateBranch(name, head_commit);
        self.clearRedoStack();
        return bid;
    }

    /// Algebraically apply a shelved draft from `src_branch_name` onto `wt_id`'s active working tree
    /// (`T_active + T_draft(b) - T_head(b)` in `Z[A_bot]`, Lean 4 Theorem 11a `draft_apply_identity_and_inverse`).
    pub fn applyBranchDraft(
        self: *RepoDb,
        wt_id: WorktreeId,
        src_branch_name: []const u8,
    ) !TreeId {
        if (wt_id >= self.worktrees.items.len) return error.InvalidWorktreeId;
        const src_br_id = self.findBranchByName(src_branch_name) orelse return error.BranchNotFound;
        const draft_tid = self.getDraft(wt_id, src_br_id) orelse blk: {
            for (self.drafts.items) |d| {
                if (d.branch_id == src_br_id) break :blk d.tree_id;
            }
            return error.DraftNotFound;
        };

        try self.recordOplog("draft-apply");
        errdefer self.abortLastOplog();

        const src_head_cid = self.branches.items[src_br_id].head_commit;
        const src_head_tid = self.commits.items[src_head_cid].root_tree_id;
        const active_tid = self.worktrees.items[wt_id].working_tree_id;

        const merged_tid = try self.mergeTreeIds(src_head_tid, active_tid, draft_tid);
        const cur_br_id = self.worktrees.items[wt_id].branch_id;
        const cur_head_tid = self.commits.items[self.branches.items[cur_br_id].head_commit].root_tree_id;

        self.worktrees.items[wt_id].working_tree_id = merged_tid;
        self.worktrees.items[wt_id].is_dirty = (merged_tid != cur_head_tid);
        self.clearRedoStack();
        return merged_tid;
    }

    /// Discard a shelved draft for `branch_name` (`zig-vcs draft drop <branch>`) with atomic
    /// `oplog` undo/redo invertibility (`INV-6`).
    pub fn dropBranchDraft(
        self: *RepoDb,
        wt_id: WorktreeId,
        branch_name: []const u8,
    ) !bool {
        const br_id = self.findBranchByName(branch_name) orelse return error.BranchNotFound;
        var found_wt: ?WorktreeId = if (self.getDraft(wt_id, br_id) != null) wt_id else null;
        if (found_wt == null) {
            for (self.drafts.items) |d| {
                if (d.branch_id == br_id) {
                    found_wt = d.worktree_id;
                    break;
                }
            }
        }
        const target_wt = found_wt orelse return false;
        try self.recordOplog("draft-drop");
        errdefer self.abortLastOplog();
        try self.setDraft(target_wt, br_id, null);
        self.clearRedoStack();
        return true;
    }

    /// Restore any arbitrary historical `OplogEntry` at `index` (`zig-vcs oplog restore <index>`,
    /// Lean 4 Theorem 13b `oplog_restore_idx_invertible`):
    /// Prepends the current mutable view to `oplog` prior to adopting `oplog[index]`, making
    /// the time-travel jump itself immediately undoable via a single `zig-vcs undo` (`INV-6`).
    pub fn restoreOplogAtIndex(self: *RepoDb, index: usize) !void {
        if (index >= self.oplog.items.len) return error.InvalidOplogIndex;
        try self.recordOplog("oplog-restore");
        errdefer self.abortLastOplog();
        try self.restoreFromSnapshot(self.oplog.items[index]);
        try self.ensureActiveViewTreesMaterialized();
        self.clearRedoStack();
    }

    /// Format the transactional operation log as machine-readable JSON (`zig-vcs oplog --json`).
    pub fn formatOplogJson(
        self: *const RepoDb,
        allocator: Allocator,
        max_count_opt: ?usize,
    ) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        try out.appendSlice(allocator, "{\"oplog\":[");
        var emitted: usize = 0;
        var idx = self.oplog.items.len;
        while (idx > 0) {
            idx -= 1;
            if (max_count_opt) |limit| {
                if (emitted >= limit) break;
            }
            if (emitted > 0) try out.append(allocator, ',');
            emitted += 1;

            const op = self.oplog.items[idx];
            try out.print(allocator, "{{\"index\":{d},\"command\":", .{idx});
            try appendJsonEscaped(allocator, &out, op.command_desc);
            try out.print(
                allocator,
                ",\"branches\":{d},\"worktrees\":{d},\"drafts\":{d}}}",
                .{ op.branches.items.len, op.worktrees.items.len, op.drafts.items.len },
            );
        }
        try out.appendSlice(allocator, "]}\n");
        return out.toOwnedSlice(allocator);
    }

    /// Zero-Checkout Deterministic POSIX USTAR `.tar` Archive Exporter
    /// (`zig-vcs archive <output.tar> [rev] [--prefix <dir>/]`):
    /// Exports any commit, branch, or tag tree directly from `.vcs/db.vcs` into a standard
    /// 512-byte blocked POSIX `ustar` archive, preserving `FileMode` (`0644`, `0755`, `0120000`
    /// symlinks) and commit timestamp deterministically.
    fn appendPaxRecord(allocator: Allocator, buf: *std.ArrayList(u8), key: []const u8, val: []const u8) !void {
        const rest_len = 1 + key.len + 1 + val.len + 1;
        var digits: usize = 1;
        var threshold: usize = 10;
        while (digits + rest_len >= threshold) {
            digits += 1;
            threshold *= 10;
        }
        const total_len = digits + rest_len;
        try buf.print(allocator, "{d} {s}={s}\n", .{ total_len, key, val });
    }

    fn splitUstarPath(tar_path: []const u8) ?struct { prefix: []const u8, name: []const u8 } {
        if (tar_path.len <= 99) return .{ .prefix = "", .name = tar_path };
        if (tar_path.len > 256) return null;
        // Find a `/` split with `1 <= prefix.len <= 155` and `1 <= name.len <= 100`
        const min_sep = if (tar_path.len > 101) tar_path.len - 101 else 1;
        const max_sep = @min(@as(usize, 155), tar_path.len - 2);
        if (min_sep > max_sep) return null;
        var sep: usize = max_sep + 1;
        while (sep > min_sep) {
            sep -= 1;
            if (tar_path[sep] == '/') {
                const p = tar_path[0..sep];
                const n = tar_path[sep + 1 ..];
                if (p.len >= 1 and p.len <= 155 and n.len >= 1 and n.len <= 100) {
                    return .{ .prefix = p, .name = n };
                }
            }
        }
        return null;
    }

    fn finalizeUstarHeaderChecksum(hdr: *[512]u8, typeflag: u8, mode_octal: u32, payload_size: usize, mtime: u64) void {
        const ustar_max: u64 = 0o77777777777;
        const clamped_size: u64 = @min(@as(u64, payload_size), ustar_max);
        const clamped_mtime: u64 = @min(mtime, ustar_max);
        _ = std.fmt.bufPrint(hdr[100..107], "{o:0>7}", .{mode_octal & 0o7777777}) catch unreachable;
        _ = std.fmt.bufPrint(hdr[108..115], "{o:0>7}", .{@as(u32, 0)}) catch unreachable;
        _ = std.fmt.bufPrint(hdr[116..123], "{o:0>7}", .{@as(u32, 0)}) catch unreachable;
        _ = std.fmt.bufPrint(hdr[124..135], "{o:0>11}", .{clamped_size}) catch unreachable;
        _ = std.fmt.bufPrint(hdr[136..147], "{o:0>11}", .{clamped_mtime}) catch unreachable;
        @memset(hdr[148..156], ' ');
        hdr[156] = typeflag;
        @memcpy(hdr[257..263], "ustar\x00");
        @memcpy(hdr[263..265], "00");

        var chksum: u32 = 0;
        for (hdr.*) |b| chksum += b;
        _ = std.fmt.bufPrint(hdr[148..154], "{o:0>6}", .{chksum}) catch unreachable;
        hdr[154] = 0;
        hdr[155] = ' ';
    }

    /// Stream revision `cid` directly to `writer` as a deterministic 512-byte blocked POSIX `ustar`
    /// archive (with `prefix[155]` + PAX `'x'` extended headers for paths > 99 bytes), returning
    /// the total byte count written without buffering the entire archive in RAM.
    pub fn exportRevisionTarToWriter(
        self: *const RepoDb,
        allocator: Allocator,
        cid: CommitId,
        prefix_raw: []const u8,
        writer: *std.Io.Writer,
    ) !u64 {
        if (cid >= self.commits.items.len) return error.InvalidCommitId;
        const c = self.commits.items[cid];
        const tree = (try self.getTree(c.root_tree_id)).*;
        const mtime: u64 = if (c.timestamp_sec > 0) @intCast(c.timestamp_sec) else 1700000000;
        const trimmed_prefix = std.mem.trim(u8, prefix_raw, "/");
        var norm_prefix_owned: ?[]u8 = null;
        defer if (norm_prefix_owned) |np| allocator.free(np);
        const prefix: []const u8 = if (trimmed_prefix.len > 0) blk_p: {
            const np = try tree_sum.validateAndNormalizePath(allocator, trimmed_prefix);
            norm_prefix_owned = np;
            break :blk_p np;
        } else "";

        var total_written: u64 = 0;
        const zero_block: [512]u8 = @splat(0);
        var full_path_buf: std.ArrayList(u8) = .empty;
        defer full_path_buf.deinit(allocator);
        var pax_buf: std.ArrayList(u8) = .empty;
        defer pax_buf.deinit(allocator);

        for (tree.entries.items) |e| {
            full_path_buf.clearRetainingCapacity();
            if (prefix.len > 0) {
                try full_path_buf.print(allocator, "{s}/{s}", .{ prefix, e.path });
            } else {
                try full_path_buf.appendSlice(allocator, e.path);
            }
            const tar_path = full_path_buf.items;

            var rendered_owned: ?[]u8 = null;
            defer if (rendered_owned) |ro| allocator.free(ro);

            const content: []const u8 = if (e.sum.getCleanHash()) |h|
                (self.getBlob(h) orelse "")
            else blk: {
                var cbuf: std.ArrayList(u8) = .empty;
                errdefer cbuf.deinit(allocator);
                try cbuf.print(allocator, "<conflicted PathSum ({d} terms in Z[A_bot])>\n", .{e.sum.terms.items.len});
                const r = try cbuf.toOwnedSlice(allocator);
                rendered_owned = r;
                break :blk r;
            };

            const is_symlink = (e.mode == .symlink and e.sum.getCleanHash() != null);
            const ustar_split = splitUstarPath(tar_path);
            const need_pax_path = (ustar_split == null);
            const need_pax_link = (is_symlink and content.len > 99);

            if (need_pax_path or need_pax_link) {
                pax_buf.clearRetainingCapacity();
                if (need_pax_path) try appendPaxRecord(allocator, &pax_buf, "path", tar_path);
                if (need_pax_link) try appendPaxRecord(allocator, &pax_buf, "linkpath", content);

                var pax_hdr: [512]u8 = @splat(0);
                const pax_name = "PaxHeader/entry";
                @memcpy(pax_hdr[0..pax_name.len], pax_name);
                finalizeUstarHeaderChecksum(&pax_hdr, 'x', 0o644, pax_buf.items.len, mtime);
                try writer.writeAll(&pax_hdr);
                total_written += 512;

                try writer.writeAll(pax_buf.items);
                total_written += pax_buf.items.len;
                const pax_rem = pax_buf.items.len % 512;
                if (pax_rem != 0) {
                    const pad = 512 - pax_rem;
                    try writer.writeAll(zero_block[0..pad]);
                    total_written += pad;
                }
            }

            var hdr: [512]u8 = @splat(0);
            if (ustar_split) |sp| {
                @memcpy(hdr[0..sp.name.len], sp.name);
                if (sp.prefix.len > 0) {
                    @memcpy(hdr[345 .. 345 + sp.prefix.len], sp.prefix);
                }
            } else {
                const trunc_len = @min(@as(usize, 99), tar_path.len);
                @memcpy(hdr[0..trunc_len], tar_path[0..trunc_len]);
            }

            const mode_octal: u32 = switch (e.mode) {
                .executable => 0o755,
                .symlink => 0o777,
                .regular => 0o644,
            };
            const payload_size: usize = if (is_symlink) 0 else content.len;
            if (is_symlink) {
                const link_inline_len: usize = @min(99, content.len);
                @memcpy(hdr[157..][0..link_inline_len], content[0..link_inline_len]);
            }
            finalizeUstarHeaderChecksum(&hdr, if (is_symlink) '2' else '0', mode_octal, payload_size, mtime);

            try writer.writeAll(&hdr);
            total_written += 512;
            if (payload_size > 0) {
                try writer.writeAll(content);
                total_written += payload_size;
                const rem = payload_size % 512;
                if (rem != 0) {
                    const pad = 512 - rem;
                    try writer.writeAll(zero_block[0..pad]);
                    total_written += pad;
                }
            }
        }

        // Standard 2x512-byte zero EOF blocks
        try writer.writeAll(&zero_block);
        try writer.writeAll(&zero_block);
        total_written += 1024;
        return total_written;
    }

    pub fn exportRevisionTarBytes(
        self: *const RepoDb,
        allocator: Allocator,
        cid: CommitId,
        prefix_raw: []const u8,
    ) ![]u8 {
        var aw: std.Io.Writer.Allocating = .init(allocator);
        errdefer aw.deinit();
        _ = try self.exportRevisionTarToWriter(allocator, cid, prefix_raw, &aw.writer);
        return aw.toOwnedSlice();
    }

    fn pathMatchesFilter(path: []const u8, filter_raw: []const u8) bool {
        const filter = std.mem.trim(u8, filter_raw, "/");
        if (filter.len == 0) return true;
        if (std.mem.eql(u8, path, filter)) return true;
        if (std.mem.startsWith(u8, path, filter) and path.len > filter.len and path[filter.len] == '/') {
            return true;
        }
        return false;
    }

    fn pathMatchesAnyFilter(path: []const u8, filters: []const []const u8) bool {
        for (filters) |f| {
            if (pathMatchesFilter(path, f)) return true;
        }
        return false;
    }

    /// Path-Selective Commit (`zig-vcs commit "<message>" <path1> [path2 ...]`, Lean 4 Theorem 9a
    /// `selective_commit_partition_conservation`):
    /// Commits only the paths matching `path_filters` from `wt_id`'s working tree while leaving
    /// all other uncommitted edits intact in `wt_id` (`wt.working_tree_id` remains unchanged,
    /// and `wt.is_dirty` is updated to `wt.working_tree_id != commit_tid`).
    pub fn commitWorktreePaths(
        self: *RepoDb,
        wt_id: WorktreeId,
        author: []const u8,
        message: []const u8,
        path_filters: []const []const u8,
    ) !CommitId {
        if (path_filters.len == 0) {
            return self.commitWorktree(wt_id, author, message);
        }

        const wt = self.worktrees.items[wt_id];
        const br_id = wt.branch_id;
        const old_head_cid = self.branches.items[br_id].head_commit;
        const head_tid = self.commits.items[old_head_cid].root_tree_id;
        const work_tid = wt.working_tree_id;

        const head_tree = (try self.getTree(head_tid)).*;
        const work_tree = (try self.getTree(work_tid)).*;

        var commit_manifest = try head_tree.clone(self.allocator);
        var manifest_owned = true;
        errdefer if (manifest_owned) commit_manifest.deinit(self.allocator);

        // 1. Remove any path in `head_tree` matching `path_filters` that was deleted in `work_tree`
        for (head_tree.entries.items) |he| {
            if (pathMatchesAnyFilter(he.path, path_filters)) {
                if (work_tree.getPathSum(he.path) == null) {
                    commit_manifest.removePath(self.allocator, he.path);
                }
            }
        }

        // 2. Copy any path in `work_tree` matching `path_filters` into `commit_manifest`
        for (work_tree.entries.items) |we| {
            if (pathMatchesAnyFilter(we.path, path_filters)) {
                const cloned_sum = try we.sum.clone(self.allocator);
                try commit_manifest.setPathSumWithModeOwned(self.allocator, we.path, cloned_sum, we.mode);
            }
        }

        manifest_owned = false;
        const commit_tid = try self.internTreeOwned(commit_manifest);

        // 3. Commit `commit_tid` onto `br_id` while preserving `work_tid` as `wt_id`'s working tree!
        const new_cid = try self.finalizeWorktreeCommitOnBranch(
            wt_id,
            br_id,
            old_head_cid,
            null,
            commit_tid,
            author,
            message,
            "commit-paths",
        );

        // Restore `wt_id`'s remaining uncommitted changes (`work_tid`) if any paths were left uncommitted
        self.worktrees.items[wt_id].working_tree_id = work_tid;
        self.worktrees.items[wt_id].is_dirty = (work_tid != commit_tid);
        return new_cid;
    }

    /// Algebraic Commit Squash (`zig-vcs squash [commit_id] [message]`, Lean 4 Theorem 9b
    /// `squash_cascade_preserves_descendants`):
    /// Folds `child_cid` (defaults to the current branch head commit) into its first parent
    /// `parent_cid`, automatically cascading and rebasing all descendant commits, branches,
    /// tags, worktrees, and shelved drafts in a single atomic `"squash"` oplog entry (`INV-1`..`INV-6`).
    pub fn squashCommit(
        self: *RepoDb,
        wt_id: WorktreeId,
        target_cid_opt: ?CommitId,
        new_message_opt: ?[]const u8,
    ) !CommitId {
        const br_id = self.worktrees.items[wt_id].branch_id;
        const child_cid = target_cid_opt orelse self.branches.items[br_id].head_commit;
        if (child_cid == 0 or child_cid >= self.commits.items.len) return error.CannotSquashRootCommit;

        const child_rec = self.commits.items[child_cid];
        const parent_cid = child_rec.parent1 orelse return error.CannotSquashRootCommit;
        if (parent_cid == 0) return error.CannotSquashRootCommit;

        const parent_rec = self.commits.items[parent_cid];
        const parent_tid = parent_rec.root_tree_id;
        const child_tid = child_rec.root_tree_id;

        // If `child_cid` had a different parent than `parent_cid`, algebraically fold `child` onto `parent`;
        // when `child.parent1 == parent_cid`, `mergeTreeIds(parent_tid, parent_tid, child_tid) == child_tid` (Theorem 9b).
        const squashed_tid = try self.mergeTreeIds(parent_tid, parent_tid, child_tid);

        const sq_author = try self.allocator.dupe(u8, parent_rec.author);
        defer self.allocator.free(sq_author);
        const sq_msg = if (new_message_opt) |m|
            try self.allocator.dupe(u8, m)
        else
            try std.fmt.allocPrint(self.allocator, "{s}\n\n{s}", .{ parent_rec.message, child_rec.message });
        defer self.allocator.free(sq_msg);

        var remap = std.AutoHashMap(CommitId, CommitId).init(self.allocator);
        defer remap.deinit();

        const initial_commit_count = self.commits.items.len;
        const live_reachable = try self.computeLiveReachableCommits(initial_commit_count, &.{ parent_cid, child_cid });
        defer self.allocator.free(live_reachable);
        const new_sq_cid = try self.appendCommit(
            parent_rec.parent1,
            parent_rec.parent2,
            squashed_tid,
            sq_author,
            sq_msg,
        );
        try remap.put(parent_cid, new_sq_cid);
        try remap.put(child_cid, new_sq_cid);

        // Cascade to all live descendants of `parent_cid` or `child_cid`
        for ((parent_cid + 1)..initial_commit_count) |cid_usize| {
            const cid: CommitId = @intCast(cid_usize);
            if (cid == child_cid or !live_reachable[cid_usize]) continue;

            const rec = self.commits.items[cid];
            const mapped_p1 = if (rec.parent1) |p1| remap.get(p1) else null;
            const mapped_p2 = if (rec.parent2) |p2| remap.get(p2) else null;
            if (mapped_p1 == null and mapped_p2 == null) continue;

            var cascaded_tid = rec.root_tree_id;
            if (mapped_p1) |new_p1| {
                const old_p1 = rec.parent1.?;
                const old_p1_tid = self.commits.items[old_p1].root_tree_id;
                const new_p1_tid = self.commits.items[new_p1].root_tree_id;
                cascaded_tid = try self.mergeTreeIds(old_p1_tid, cascaded_tid, new_p1_tid);
            }
            if (mapped_p2) |new_p2| {
                const old_p2 = rec.parent2.?;
                const old_p2_tid = self.commits.items[old_p2].root_tree_id;
                const new_p2_tid = self.commits.items[new_p2].root_tree_id;
                cascaded_tid = try self.mergeTreeIds(old_p2_tid, cascaded_tid, new_p2_tid);
            }

            const a_copy = try self.allocator.dupe(u8, rec.author);
            defer self.allocator.free(a_copy);
            const m_copy = try self.allocator.dupe(u8, rec.message);
            defer self.allocator.free(m_copy);

            const is_legacy_ts = (rec.timestamp_sec >= 1700000000 and rec.timestamp_sec < 1700010000);
            const cascaded_ts: i64 = if (is_legacy_ts)
                currentUnixTimestampSec()
            else
                rec.timestamp_sec;
            const cascaded_tz: i16 = if (is_legacy_ts)
                localTzOffsetMinForTimestamp(cascaded_ts)
            else
                rec.tz_offset_min;
            const new_cid = try self.appendCommitWithTimestampAndTz(
                mapped_p1 orelse rec.parent1,
                mapped_p2 orelse rec.parent2,
                cascaded_tid,
                a_copy,
                m_copy,
                cascaded_ts,
                cascaded_tz,
            );
            try remap.put(cid, new_cid);
        }

        var new_wt_trees = try self.allocator.alloc(TreeId, self.worktrees.items.len);
        defer self.allocator.free(new_wt_trees);
        for (self.worktrees.items, 0..) |wt, idx| {
            const old_head = self.branches.items[wt.branch_id].head_commit;
            if (remap.get(old_head)) |new_head| {
                const new_head_tid = self.commits.items[new_head].root_tree_id;
                if (!wt.is_dirty) {
                    new_wt_trees[idx] = new_head_tid;
                } else {
                    const old_head_tid = self.commits.items[old_head].root_tree_id;
                    new_wt_trees[idx] = try self.mergeTreeIds(old_head_tid, wt.working_tree_id, new_head_tid);
                }
            } else {
                new_wt_trees[idx] = wt.working_tree_id;
            }
        }

        var new_draft_trees = try self.allocator.alloc(TreeId, self.drafts.items.len);
        defer self.allocator.free(new_draft_trees);
        for (self.drafts.items, 0..) |d, idx| {
            const old_head = self.branches.items[d.branch_id].head_commit;
            if (remap.get(old_head)) |new_head| {
                const old_head_tid = self.commits.items[old_head].root_tree_id;
                const new_head_tid = self.commits.items[new_head].root_tree_id;
                new_draft_trees[idx] = try self.mergeTreeIds(old_head_tid, d.tree_id, new_head_tid);
            } else {
                new_draft_trees[idx] = d.tree_id;
            }
        }

        try self.recordOplog("squash");
        errdefer self.abortLastOplog();

        for (self.branches.items) |*br| {
            if (remap.get(br.head_commit)) |new_head| {
                br.head_commit = new_head;
            }
        }
        for (self.worktrees.items, 0..) |*wt, idx| {
            wt.working_tree_id = new_wt_trees[idx];
        }
        for (self.drafts.items, 0..) |*d, idx| {
            d.tree_id = new_draft_trees[idx];
        }
        for (self.tags.items) |*t| {
            if (remap.get(t.target_commit)) |new_cid| {
                t.target_commit = new_cid;
            }
        }

        try self.ensureActiveViewTreesMaterialized();
        self.clearRedoStack();
        return new_sq_cid;
    }

    /// Cryptographic, Algebraic, and Referential Integrity Verifier (`zig-vcs fsck`):
    /// Verifies:
    /// 1. Every blob's BLAKE3 hash matches its content bytes and contains zero `<<<<<<<` conflict markers (`INV-5`).
    /// 2. Every `TreeManifest` is strictly sorted by path, every `PathSum` has non-zero coefficients summing
    ///    to `1` in $\mathbb{Z}[\mathcal{A}_\bot]$ (`INV-5`), and every non-absent blob hash exists in `db.blobs`.
    /// 3. Every commit's `root_tree_id` is in bounds and `parent1, parent2 < cid` (`INV-2` DAG acyclicity).
    /// 4. Every branch, tag, worktree, draft, and `oplog`/`redo_stack` snapshot references valid IDs (`INV-2`, `INV-6`).
    pub fn verifyIntegrity(self: *const RepoDb) !FsckReport {
        const rc = try self.ensureBlobIndexPopulated();

        // 1. Verify blobs via 1-step delta-forest DFS (BLAKE3 hash + storage purity INV-5)
        const FsckBlobVisitor = struct {
            fn visit(_: void, _: u32, bytes: []const u8) !void {
                if (diff3.hasInternalVcsConflictMarkers(bytes)) return error.ConflictMarkersInBlobStore;
            }
        };
        try @import("sqlite_repo.zig").scanBlobsDfs(self, self.allocator, true, {}, FsckBlobVisitor.visit);

        // 2. Verify trees (`Z[A_bot]` coefficient conservation + blob referential integrity)
        const can_evict_trees = (rc.blob_backing != null and !rc.blob_backing.?.is_spool and
            self.tree_stored.items.len == self.trees.items.len);
        var was_stored = if (can_evict_trees)
            try std.DynamicBitSetUnmanaged.initEmpty(self.allocator, self.trees.items.len)
        else
            std.DynamicBitSetUnmanaged{};
        defer if (can_evict_trees) was_stored.deinit(self.allocator);
        if (can_evict_trees) {
            for (self.tree_stored.items, 0..) |ts, idx| {
                if (ts.stored) was_stored.set(idx);
            }
        }

        for (0..self.trees.items.len) |t_idx| {
            defer if (can_evict_trees and t_idx >= 128) {
                const evict_tid = t_idx - 128;
                if (was_stored.isSet(evict_tid) and !self.tree_stored.items[evict_tid].stored) {
                    self.trees.items[evict_tid].deinit(self.allocator);
                    self.trees.items[evict_tid] = .{};
                    if (self.tree_deltas.items[evict_tid]) |*td| {
                        td.deinit(self.allocator);
                        self.tree_deltas.items[evict_tid] = null;
                    }
                    self.tree_stored.items[evict_tid].stored = true;
                }
            };
            if (t_idx < self.tree_stored.items.len and self.tree_stored.items[t_idx].stored) {
                const backing = rc.blob_backing orelse return error.CorruptDatabase;
                try backing.hydrateTreeChain(self, @intCast(t_idx));
            }
            const tree = self.trees.items[t_idx];
            if (t_idx < self.tree_deltas.items.len) {
                if (self.tree_deltas.items[t_idx]) |td| {
                    if (td.base_tid >= t_idx) return error.CorruptDatabase;
                    for (td.upserts, 0..) |entry, e_idx| {
                        if (!tree_sum.isValidNormalizedPath(entry.path)) return error.InvalidRepoPath;
                        if (e_idx > 0) {
                            if (std.mem.order(u8, td.upserts[e_idx - 1].path, entry.path) != .lt) {
                                return error.UnsortedTreeEntries;
                            }
                        }
                        if (entry.sum.terms.items.len == 0) return error.EmptyPathSum;
                        for (entry.sum.terms.items) |term| {
                            if (term.coeff == 0) return error.ZeroCoefficientInPathSum;
                            if (!tree_sum.hashEql(term.hash, ABSENT_HASH)) {
                                if (!rc.blob_index.contains(term.hash)) return error.DanglingBlobHashInTree;
                            }
                        }
                        if (entry.sum.sumCoefficients() != 1) return error.InvalidPathSumCoefficientConservation;
                    }
                    for (td.deletes, 0..) |del_path, d_idx| {
                        if (!tree_sum.isValidNormalizedPath(del_path)) return error.InvalidRepoPath;
                        if (d_idx > 0) {
                            if (std.mem.order(u8, td.deletes[d_idx - 1], del_path) != .lt) {
                                return error.UnsortedTreeEntries;
                            }
                        }
                    }
                    if (t_idx < self.tree_hashes.items.len) {
                        const full_tree = try self.getTree(@intCast(t_idx));
                        if (!tree_sum.hashEql(full_tree.computeTreeHash(), self.tree_hashes.items[t_idx])) {
                            return error.CorruptDatabase;
                        }
                        if (full_tree.hasConflicts() != td.has_conflicts) return error.CorruptDatabase;
                    }
                    continue;
                }
            }

            for (tree.entries.items, 0..) |entry, e_idx| {
                if (!tree_sum.isValidNormalizedPath(entry.path)) return error.InvalidRepoPath;
                if (e_idx > 0) {
                    const prev_path = tree.entries.items[e_idx - 1].path;
                    if (std.mem.order(u8, prev_path, entry.path) != .lt) {
                        return error.UnsortedTreeEntries;
                    }
                }
                if (entry.sum.terms.items.len == 0) return error.EmptyPathSum;
                for (entry.sum.terms.items) |term| {
                    if (term.coeff == 0) return error.ZeroCoefficientInPathSum;
                    if (!tree_sum.hashEql(term.hash, ABSENT_HASH)) {
                        if (!rc.blob_index.contains(term.hash)) return error.DanglingBlobHashInTree;
                    }
                }
                if (entry.sum.sumCoefficients() != 1) return error.InvalidPathSumCoefficientConservation;
            }
            if (t_idx < self.tree_hashes.items.len) {
                const computed_th = tree.computeTreeHash();
                if (!tree_sum.hashEql(computed_th, self.tree_hashes.items[t_idx])) return error.CorruptDatabase;
            }
        }

        // 3. Verify commits (DAG acyclicity + tree bounds `INV-2`)
        if (self.commits.items.len == 0) return error.EmptyCommitTable;
        for (self.commits.items, 0..) |c, cid_usize| {
            const cid: CommitId = @intCast(cid_usize);
            if (c.id != cid) return error.CorruptCommitId;
            if (c.root_tree_id >= self.trees.items.len) return error.DanglingTreeInCommit;
            if (c.parent1) |p1| {
                if (p1 >= cid) return error.CommitDagCycleDetected;
            }
            if (c.parent2) |p2| {
                if (p2 >= cid) return error.CommitDagCycleDetected;
            }
        }

        // 4. Verify branches, tags, worktrees, drafts, and oplog snapshots
        if (self.branches.items.len == 0) return error.EmptyBranchTable;
        for (self.branches.items, 0..) |b, bid_usize| {
            const bid: BranchId = @intCast(bid_usize);
            if (b.id != bid) return error.CorruptBranchId;
            if (b.head_commit >= self.commits.items.len) return error.DanglingCommitInBranch;
        }

        for (self.tags.items) |t| {
            if (t.target_commit >= self.commits.items.len) return error.DanglingCommitInTag;
        }

        for (self.worktrees.items, 0..) |wt, wid_usize| {
            const wid: WorktreeId = @intCast(wid_usize);
            if (wt.id != wid) return error.CorruptWorktreeId;
            if (wt.branch_id >= self.branches.items.len) return error.DanglingBranchInWorktree;
            if (wt.working_tree_id >= self.trees.items.len) return error.DanglingTreeInWorktree;
        }

        for (self.drafts.items) |d| {
            if (d.worktree_id >= self.worktrees.items.len) return error.DanglingWorktreeInDraft;
            if (d.branch_id >= self.branches.items.len) return error.DanglingBranchInDraft;
            if (d.tree_id >= self.trees.items.len) return error.DanglingTreeInDraft;
        }

        for ([_][]const OplogEntry{ self.oplog.items, self.redo_stack.items }) |log_slice| {
            for (log_slice) |op| {
                if (op.branches.items.len == 0) return error.EmptyBranchTable;
                for (op.branches.items, 0..) |b, b_idx| {
                    if (b.id != b_idx or b.head_commit >= self.commits.items.len) return error.DanglingCommitInOplog;
                }
                for (op.worktrees.items, 0..) |wt, w_idx| {
                    if (wt.id != w_idx) return error.CorruptWorktreeId;
                    if (wt.branch_id >= op.branches.items.len) return error.DanglingBranchInOplog;
                    if (wt.working_tree_id >= self.trees.items.len) return error.DanglingTreeInOplog;
                }
                for (op.drafts.items) |d| {
                    if (d.worktree_id >= op.worktrees.items.len) return error.DanglingWorktreeInOplog;
                    if (d.branch_id >= op.branches.items.len) return error.DanglingBranchInOplog;
                    if (d.tree_id >= self.trees.items.len) return error.DanglingTreeInOplog;
                }
                for (op.tags.items) |t| {
                    if (t.target_commit >= self.commits.items.len) return error.DanglingCommitInOplog;
                }
            }
        }

        return .{
            .blobs_verified = self.blobs.items.len,
            .trees_verified = self.trees.items.len,
            .commits_verified = self.commits.items.len,
            .branches_verified = self.branches.items.len,
            .worktrees_verified = self.worktrees.items.len,
            .oplog_verified = self.oplog.items.len,
        };
    }

    // ========================================================================
    // 5. Portable snapshot serialization (ZIGVCS02; distinct from SQLite pages)
    // ========================================================================

    /// Portable current-format snapshot used for backups and transaction candidates.
    pub fn serializeToBytes(self: *const RepoDb, allocator: Allocator) ![]u8 {
        return self.serializeToBytesCompact(allocator);
    }

    const CompactSink = struct {
        writer: *Io.Writer,
        v2_hasher: std.crypto.hash.Blake3,
        sb_hasher: ?*std.crypto.hash.Blake3 = null,
        bytes_written: usize = 0,

        fn writeBytes(self: *CompactSink, data: []const u8) !void {
            if (data.len == 0) return;
            try self.writer.writeAll(data);
            self.v2_hasher.update(data);
            if (self.sb_hasher) |sh| sh.update(data);
            self.bytes_written += data.len;
        }

        pub fn writeByte(self: *CompactSink, v: u8) !void {
            const one = [1]u8{v};
            try self.writeBytes(&one);
        }

        fn writeI16(self: *CompactSink, v: i16) !void {
            var buf: [2]u8 = undefined;
            std.mem.writeInt(i16, &buf, v, .little);
            try self.writeBytes(&buf);
        }

        pub fn writeU32(self: *CompactSink, v: u32) !void {
            var buf: [4]u8 = undefined;
            std.mem.writeInt(u32, &buf, v, .little);
            try self.writeBytes(&buf);
        }

        fn writeI32(self: *CompactSink, v: i32) !void {
            var buf: [4]u8 = undefined;
            std.mem.writeInt(i32, &buf, v, .little);
            try self.writeBytes(&buf);
        }

        fn writeI64(self: *CompactSink, v: i64) !void {
            var buf: [8]u8 = undefined;
            std.mem.writeInt(i64, &buf, v, .little);
            try self.writeBytes(&buf);
        }

        fn writeU64(self: *CompactSink, v: u64) !void {
            var buf: [8]u8 = undefined;
            std.mem.writeInt(u64, &buf, v, .little);
            try self.writeBytes(&buf);
        }

        fn writeOptU32(self: *CompactSink, v: ?u32) !void {
            if (v) |val| {
                try self.writeByte(1);
                try self.writeU32(val);
            } else {
                try self.writeByte(0);
            }
        }

        pub fn writeSlice(self: *CompactSink, s: []const u8) !void {
            try self.writeU32(@intCast(s.len));
            try self.writeBytes(s);
        }

        fn writeTreeEntryV2(self: *CompactSink, e: tree_sum.PathEntry) !void {
            try self.writeSlice(e.path);
            try self.writeU32(@backingInt(e.mode));
            try self.writeU32(@intCast(e.sum.terms.items.len));
            for (e.sum.terms.items) |term| {
                try self.writeBytes(&term.hash);
                try self.writeI32(term.coeff);
            }
        }

        fn writeMutableView(
            self: *CompactSink,
            branches: []const BranchRecord,
            worktrees: []const WorktreeRecord,
            drafts: []const DraftEntry,
        ) !void {
            try self.writeU32(@intCast(branches.len));
            for (branches) |b| {
                try self.writeU32(b.id);
                try self.writeSlice(b.name);
                try self.writeU32(b.head_commit);
            }
            try self.writeU32(@intCast(worktrees.len));
            for (worktrees) |w| {
                try self.writeU32(w.id);
                try self.writeSlice(w.name);
                try self.writeSlice(w.fs_path);
                try self.writeU32(w.branch_id);
                try self.writeU32(w.working_tree_id);
                try self.writeByte(if (w.is_dirty) 1 else 0);
                try self.writeByte(if (w.is_open) 1 else 0);
            }
            try self.writeU32(@intCast(drafts.len));
            for (drafts) |d| {
                try self.writeU32(d.worktree_id);
                try self.writeU32(d.branch_id);
                try self.writeU32(d.tree_id);
            }
        }

        fn writeTagsList(self: *CompactSink, tags: []const TagRecord) !void {
            try self.writeU32(@intCast(tags.len));
            for (tags) |t| {
                try self.writeSlice(t.name);
                try self.writeU32(t.target_commit);
            }
        }

        fn writeRemotesList(self: *CompactSink, remotes: []const RemoteRecord) !void {
            try self.writeU32(@intCast(remotes.len));
            for (remotes) |r| {
                try self.writeSlice(r.name);
                try self.writeSlice(r.path);
            }
        }
    };

    fn streamWriteCompactV2Body(self: *const RepoDb, allocator: Allocator, sink: *CompactSink) !void {
        // 1. Magic Header V2
        try sink.writeBytes(MAGIC_HEADER_V2);

        // 2. Blobs (preserving bounded ZDL1 chains and compressing small raw blobs safely)
        const num_blobs = self.blobs.items.len;
        const is_blob_anchor = try allocator.alloc(bool, num_blobs);
        defer allocator.free(is_blob_anchor);
        @memset(is_blob_anchor, false);
        for (self.blobs.items) |b| {
            if (b.delta_base_idx) |base_i| {
                if (base_i < num_blobs) is_blob_anchor[base_i] = true;
            }
        }
        const encoded_blob_depth = try allocator.alloc(u8, num_blobs);
        defer allocator.free(encoded_blob_depth);
        @memset(encoded_blob_depth, 0);

        try sink.writeU32(@intCast(num_blobs));
        const blob_loop_start: usize = 0;

        for (self.blobs.items[blob_loop_start..], blob_loop_start..) |b, idx| {
            try sink.writeBytes(&b.hash);
            if (b.stored) {
                try @import("sqlite_repo.zig").writeSnapshotStoredBlob(self.runtime_cache.?.blob_backing.?, allocator, idx, encoded_blob_depth, sink);
                continue;
            }

            if (b.delta_base_idx) |base_idx| {
                if (base_idx < idx and encoded_blob_depth[base_idx] + 1 < 32) {
                    encoded_blob_depth[idx] = encoded_blob_depth[base_idx] + 1;
                    try sink.writeByte(1); // delta-compressed blob
                    try sink.writeU32(base_idx);
                    try sink.writeSlice(b.delta_bytes);
                } else {
                    const raw_bytes = self.getBlobByIndex(idx) orelse return error.CorruptDatabase;
                    try sink.writeByte(0);
                    try sink.writeSlice(raw_bytes);
                }
                continue;
            }

            var best_delta: ?[]u8 = null;
            var best_base_idx: u32 = 0;
            defer if (best_delta) |bd| allocator.free(bd);

            if (!is_blob_anchor[idx] and idx > 0 and b.bytes.len >= 32 and b.bytes.len <= 32 * 1024) {
                const window: usize = if (num_blobs > 128) 1 else 4;
                const start_idx = if (idx > window) idx - window else 0;
                for (start_idx..idx) |cand_idx| {
                    const cand_blob = self.blobs.items[cand_idx];
                    if (cand_blob.delta_base_idx != null or encoded_blob_depth[cand_idx] + 1 >= 32) continue;
                    const cand_base = cand_blob.bytes;
                    if (cand_base.len < 16 or cand_base.len > 32 * 1024) continue;
                    if (@max(cand_base.len, b.bytes.len) > @min(cand_base.len, b.bytes.len) * 2) continue;
                    if (num_blobs > 128 and !std.mem.eql(u8, cand_base[0..8], b.bytes[0..8])) continue;
                    const d_bytes = try delta.encodeDelta(allocator, cand_base, b.bytes);
                    const limit = if (best_delta) |bd| bd.len else b.bytes.len -| 6;
                    if (d_bytes.len < limit) {
                        if (best_delta) |bd| allocator.free(bd);
                        best_delta = d_bytes;
                        best_base_idx = @intCast(cand_idx);
                    } else {
                        allocator.free(d_bytes);
                    }
                }
            }

            if (best_delta) |bd| {
                encoded_blob_depth[idx] = encoded_blob_depth[best_base_idx] + 1;
                try sink.writeByte(1); // delta-compressed blob
                try sink.writeU32(best_base_idx);
                try sink.writeSlice(bd);
            } else {
                try sink.writeByte(0); // raw blob
                try sink.writeSlice(b.bytes);
            }
        }

        // 3. Trees (with `FileMode` & Commit-Parent-Aware Incremental Tree Delta Compression, Lean 4 Theorem 10a)
        const num_trees = self.trees.items.len;
        const parent_tree_hints = try allocator.alloc(?usize, num_trees);
        defer allocator.free(parent_tree_hints);
        @memset(parent_tree_hints, null);

        for (self.commits.items) |c| {
            if (c.parent1) |p1| {
                if (p1 < self.commits.items.len) {
                    const p_tid: usize = self.commits.items[p1].root_tree_id;
                    const c_tid: usize = c.root_tree_id;
                    if (p_tid < c_tid and c_tid < num_trees) {
                        parent_tree_hints[c_tid] = p_tid;
                    }
                }
            }
        }
        for (self.worktrees.items) |wt| {
            if (wt.branch_id < self.branches.items.len) {
                const head_cid = self.branches.items[wt.branch_id].head_commit;
                if (head_cid < self.commits.items.len) {
                    const h_tid: usize = self.commits.items[head_cid].root_tree_id;
                    const w_tid: usize = wt.working_tree_id;
                    if (h_tid < w_tid and w_tid < num_trees and parent_tree_hints[w_tid] == null) {
                        parent_tree_hints[w_tid] = h_tid;
                    }
                }
            }
        }
        for (self.drafts.items) |d| {
            if (d.branch_id < self.branches.items.len) {
                const head_cid = self.branches.items[d.branch_id].head_commit;
                if (head_cid < self.commits.items.len) {
                    const h_tid: usize = self.commits.items[head_cid].root_tree_id;
                    const d_tid: usize = d.tree_id;
                    if (h_tid < d_tid and d_tid < num_trees and parent_tree_hints[d_tid] == null) {
                        parent_tree_hints[d_tid] = h_tid;
                    }
                }
            }
        }

        const encoded_depth = try allocator.alloc(u16, num_trees);
        defer allocator.free(encoded_depth);
        @memset(encoded_depth, 0);

        try sink.writeU32(@intCast(num_trees));
        const tree_loop_start: usize = 0;

        for (tree_loop_start..num_trees) |t_idx| {
            // Fast path: stream clean `CompactTreeDelta` directly in O(|Delta|) without materializing
            if (t_idx < self.tree_deltas.items.len) {
                if (self.tree_deltas.items[t_idx]) |td| {
                    if (td.base_tid < t_idx and
                        !td.has_conflicts and
                        !self.treeHasConflicts(td.base_tid) and
                        encoded_depth[td.base_tid] + 1 < 128)
                    {
                        encoded_depth[t_idx] = encoded_depth[td.base_tid] + 1;
                        try sink.writeU32(TREE_DELTA_FLAG | td.base_tid);
                        try sink.writeU32(@intCast(td.upserts.len));
                        try sink.writeU32(@intCast(td.deletes.len));
                        for (td.upserts) |u| try sink.writeTreeEntryV2(u);
                        for (td.deletes) |d| try sink.writeSlice(d);
                        continue;
                    }
                }
            }

            const t_ptr = try self.getTree(@intCast(t_idx));
            var use_delta = false;
            var best_base_tid: usize = 0;
            var best_counts: TreeDeltaCounts = .{ .upserts = 0, .deletes = 0 };

            if (t_idx > 0 and !t_ptr.hasConflicts() and t_ptr.entries.items.len >= 4) {
                var min_ops: usize = std.math.maxInt(usize);

                if (parent_tree_hints[t_idx]) |hint_idx| {
                    if (!self.treeHasConflicts(@intCast(hint_idx)) and encoded_depth[hint_idx] + 1 < 128) {
                        const cand_tree = try self.getTree(@intCast(hint_idx));
                        if (cand_tree.entries.items.len >= 2) {
                            const counts = countTreeDeltaOps(cand_tree.*, t_ptr.*);
                            min_ops = counts.upserts + counts.deletes;
                            best_base_tid = hint_idx;
                            best_counts = counts;
                        }
                    }
                }

                if (min_ops > 4 and (num_trees <= 256 or t_idx + 1 == num_trees)) {
                    const start_cand = if (t_idx > 3) t_idx - 3 else 0;
                    for (start_cand..t_idx) |cand_idx| {
                        if (parent_tree_hints[t_idx] != null and cand_idx == parent_tree_hints[t_idx].?) continue;
                        if (self.treeHasConflicts(@intCast(cand_idx)) or encoded_depth[cand_idx] + 1 >= 128) continue;
                        const cand_tree = try self.getTree(@intCast(cand_idx));
                        if (cand_tree.entries.items.len < 2) continue;
                        const counts = countTreeDeltaOps(cand_tree.*, t_ptr.*);
                        const total_ops = counts.upserts + counts.deletes;
                        if (total_ops < min_ops) {
                            min_ops = total_ops;
                            best_base_tid = cand_idx;
                            best_counts = counts;
                        }
                    }
                }
                if (min_ops < std.math.maxInt(usize) and min_ops * 2 < t_ptr.entries.items.len) {
                    use_delta = true;
                }
            }

            if (use_delta) {
                encoded_depth[t_idx] = encoded_depth[best_base_tid] + 1;
                try sink.writeU32(TREE_DELTA_FLAG | @as(u32, @intCast(best_base_tid)));
                try sink.writeU32(@intCast(best_counts.upserts));
                try sink.writeU32(@intCast(best_counts.deletes));

                const b_items = (try self.getTree(@intCast(best_base_tid))).entries.items;
                const c_items = (try self.getTree(@intCast(t_idx))).entries.items;

                // Pass 1: write upserted entries (`path`, `mode`, `terms`)
                {
                    var ib: usize = 0;
                    var ic: usize = 0;
                    while (ib < b_items.len or ic < c_items.len) {
                        const ord: std.math.Order = if (ib < b_items.len and ic < c_items.len)
                            std.mem.order(u8, b_items[ib].path, c_items[ic].path)
                        else if (ib < b_items.len)
                            .lt
                        else
                            .gt;

                        switch (ord) {
                            .lt => ib += 1,
                            .gt => {
                                try sink.writeTreeEntryV2(c_items[ic]);
                                ic += 1;
                            },
                            .eq => {
                                const be = b_items[ib];
                                const ce = c_items[ic];
                                if (be.mode != ce.mode or !be.sum.eql(ce.sum)) {
                                    try sink.writeTreeEntryV2(ce);
                                }
                                ib += 1;
                                ic += 1;
                            },
                        }
                    }
                }

                // Pass 2: write deleted paths
                {
                    var ib: usize = 0;
                    var ic: usize = 0;
                    while (ib < b_items.len or ic < c_items.len) {
                        const ord: std.math.Order = if (ib < b_items.len and ic < c_items.len)
                            std.mem.order(u8, b_items[ib].path, c_items[ic].path)
                        else if (ib < b_items.len)
                            .lt
                        else
                            .gt;

                        switch (ord) {
                            .lt => {
                                try sink.writeSlice(b_items[ib].path);
                                ib += 1;
                            },
                            .gt => ic += 1,
                            .eq => {
                                ib += 1;
                                ic += 1;
                            },
                        }
                    }
                }
            } else {
                try sink.writeU32(@intCast(t_ptr.entries.items.len));
                for (t_ptr.entries.items) |e| {
                    try sink.writeTreeEntryV2(e);
                }
            }
        }

        // 4. Commits
        try sink.writeU32(@intCast(self.commits.items.len));
        for (self.commits.items) |c| {
            try sink.writeU32(c.id);
            try sink.writeOptU32(c.parent1);
            try sink.writeOptU32(c.parent2);
            try sink.writeU32(c.root_tree_id);
            try sink.writeSlice(c.author);
            try sink.writeSlice(c.message);
        }

        // 5. Current Mutable View (`branches`, `worktrees`, `drafts`)
        try sink.writeMutableView(self.branches.items, self.worktrees.items, self.drafts.items);

        // 6. Oplog
        try sink.writeU32(@intCast(self.oplog.items.len));
        for (self.oplog.items) |op| {
            try sink.writeSlice(op.command_desc);
            try sink.writeMutableView(op.branches.items, op.worktrees.items, op.drafts.items);
        }

        // 7. Stat Cache
        try sink.writeU32(@intCast(self.stat_cache.items.len));
        for (self.stat_cache.items) |sc| {
            try sink.writeU32(sc.worktree_id);
            try sink.writeSlice(sc.path);
            try sink.writeI64(sc.mtime_ns);
            try sink.writeU64(sc.size_bytes);
            try sink.writeBytes(&sc.hash);
            try sink.writeByte(if (sc.verified_stable) 1 else 0);
        }

        // 7b. Tags & Oplog Tags
        try sink.writeTagsList(self.tags.items);
        for (self.oplog.items) |op| {
            try sink.writeTagsList(op.tags.items);
        }

        // 7c. Commit Timestamps
        try sink.writeU32(@intCast(self.commits.items.len));
        for (self.commits.items) |c| {
            try sink.writeI64(c.timestamp_sec);
        }

        // 7d. Remotes & Oplog Remotes
        try sink.writeRemotesList(self.remotes.items);
        for (self.oplog.items) |op| {
            try sink.writeRemotesList(op.remotes.items);
        }

        // 7e. Redo Stack
        try sink.writeU32(@intCast(self.redo_stack.items.len));
        for (self.redo_stack.items) |op| {
            try sink.writeSlice(op.command_desc);
            try sink.writeMutableView(op.branches.items, op.worktrees.items, op.drafts.items);
            try sink.writeTagsList(op.tags.items);
            try sink.writeRemotesList(op.remotes.items);
        }

        // 7f. Config Key-Value Pairs
        try sink.writeRemotesList(self.configs.items);

        // 7g. Commit Timezone Offsets (in minutes east of UTC)
        try sink.writeU32(@intCast(self.commits.items.len));
        for (self.commits.items) |c| {
            try sink.writeI16(c.tz_offset_min);
        }
    }

    /// Compact V2 serializer (`ZIGVCS02`):
    /// Automatically encodes blobs using Fossil-style `ZDL1` rolling-hash byte deltas against prior
    /// blobs whenever the delta representation is smaller than the raw blob, and persists `FileMode`.
    pub fn serializeToBytesCompact(self: *const RepoDb, allocator: Allocator) ![]u8 {
        var est_bytes: usize = 4096 + self.commits.items.len * 96 + self.stat_cache.items.len * 80;
        for (self.blobs.items) |b| est_bytes += 40 + b.bytes.len + b.delta_bytes.len;

        var aw = try Io.Writer.Allocating.initCapacity(allocator, @min(est_bytes, 16 * 1024 * 1024));
        errdefer aw.deinit();

        var sink = CompactSink{
            .writer = &aw.writer,
            .v2_hasher = std.crypto.hash.Blake3.init(.{}),
        };
        try self.streamWriteCompactV2Body(allocator, &sink);

        var checksum: [32]u8 = undefined;
        sink.v2_hasher.final(&checksum);
        try aw.writer.writeAll(&checksum);

        return aw.toOwnedSlice();
    }

    pub fn deserializeFromBytes(allocator: Allocator, data: []const u8) !RepoDb {
        if (data.len < MAGIC_HEADER_V2.len + 32) return error.CorruptDatabase;
        if (!std.mem.eql(u8, data[0..MAGIC_HEADER_V2.len], MAGIC_HEADER_V2)) return error.InvalidMagicHeader;

        const payload = data[0 .. data.len - 32];
        const expected_checksum = data[data.len - 32 ..][0..32].*;
        const actual_checksum = tree_sum.computeBlake3(payload);
        if (!tree_sum.hashEql(expected_checksum, actual_checksum)) return error.ChecksumMismatch;

        var pos: usize = MAGIC_HEADER_V2.len;
        var db = RepoDb{ .allocator = allocator };
        errdefer db.deinit();

        const rc = try allocator.create(RuntimeCache);
        rc.* = .{};
        db.runtime_cache = rc;

        // Blobs
        const num_blobs = try readU32(payload, &pos);
        if (num_blobs > (payload.len - pos) / 37) return error.CorruptDatabase;
        try db.blobs.ensureUnusedCapacity(allocator, num_blobs);
        try rc.blob_index.ensureUnusedCapacity(allocator, num_blobs);
        for (0..num_blobs) |b_idx| {
            const hash = try readHash(payload, &pos);
            if (tree_sum.hashEql(hash, ABSENT_HASH) or rc.blob_index.contains(hash)) {
                return error.CorruptDatabase;
            }
            {
                if (payload.len - pos < 1) return error.CorruptDatabase;
                const is_delta = payload[pos] != 0;
                pos += 1;
                if (is_delta) {
                    const base_idx = try readU32(payload, &pos);
                    if (base_idx >= db.blobs.items.len) return error.CorruptDatabase;
                    const delta_slice = try readSliceView(payload, &pos);
                    if (!delta.hasValidDeltaMagic(delta_slice)) {
                        return error.CorruptDatabase;
                    }
                    const target_len = std.mem.readInt(u32, delta_slice[4..8], .little);
                    if (target_len > 64 * 1024 * 1024) return error.CorruptDatabase;
                    if (!tree_sum.hashEql(delta_slice[8..40].*, hash)) return error.CorruptDatabase;

                    const base_blob = db.blobs.items[base_idx];
                    if (num_blobs > 64 and
                        base_blob.delta_depth + 1 < 32 and
                        @as(u64, base_blob.delta_chain_bytes) + delta_slice.len <= @max(@as(u64, target_len) * 2, 4096))
                    {
                        const delta_copy = try allocator.dupe(u8, delta_slice);
                        errdefer allocator.free(delta_copy);
                        db.blobs.appendAssumeCapacity(.{
                            .hash = hash,
                            .delta_base_idx = base_idx,
                            .delta_bytes = delta_copy,
                            .delta_depth = base_blob.delta_depth + 1,
                            .delta_chain_bytes = base_blob.delta_chain_bytes + @as(u32, @intCast(delta_slice.len)),
                        });
                        db.blobs.items[base_idx].is_anchor_base = true;
                    } else {
                        const base_bytes = db.getBlobByIndex(base_idx) orelse return error.CorruptDatabase;
                        const reconstructed = delta.applyDelta(
                            allocator,
                            base_bytes,
                            delta_slice,
                        ) catch return error.CorruptDatabase;
                        errdefer allocator.free(reconstructed);
                        if (!tree_sum.hashEql(tree_sum.computeBlake3(reconstructed), hash) or
                            diff3.hasInternalVcsConflictMarkers(reconstructed))
                        {
                            return error.CorruptDatabase;
                        }
                        db.blobs.appendAssumeCapacity(.{ .hash = hash, .bytes = reconstructed });
                    }
                } else {
                    const bytes = try readSliceAlloc(allocator, payload, &pos);
                    errdefer allocator.free(bytes);
                    if (!tree_sum.hashEql(tree_sum.computeBlake3(bytes), hash) or
                        diff3.hasInternalVcsConflictMarkers(bytes))
                    {
                        return error.CorruptDatabase;
                    }
                    db.blobs.appendAssumeCapacity(.{ .hash = hash, .bytes = bytes });
                }
            }
            rc.blob_index.putAssumeCapacity(hash, @intCast(b_idx));
        }
        rc.blob_index_populated = db.blobs.items.len;
        if (num_blobs > 64) {
            const FsckDeltaCheck = struct {
                fn visit(_: void, _: u32, bytes: []const u8) !void {
                    if (diff3.hasInternalVcsConflictMarkers(bytes)) return error.CorruptDatabase;
                }
            };
            try @import("sqlite_repo.zig").scanBlobsDfs(&db, allocator, true, {}, FsckDeltaCheck.visit);
        }

        // Trees (tree hashes & `tree_index` are computed lazily on demand via `ensureTreeIndexPopulated`)
        const num_trees = try readU32(payload, &pos);
        if (num_trees > (payload.len - pos) / 4) return error.CorruptDatabase;
        try db.trees.ensureUnusedCapacity(allocator, num_trees);
        try db.tree_deltas.ensureUnusedCapacity(allocator, num_trees);
        for (0..num_trees) |_| {
            var manifest: TreeManifest = .{};
            errdefer manifest.deinit(allocator);
            const header_word = try readU32(payload, &pos);

            if ((header_word & TREE_DELTA_FLAG) != 0) {
                const base_tid = header_word & (~TREE_DELTA_FLAG);
                if (base_tid >= db.trees.items.len) return error.CorruptDatabase;
                const num_upserts = try readU32(payload, &pos);
                const num_deletes = try readU32(payload, &pos);
                if (num_upserts > (payload.len - pos) / 49 or num_deletes > (payload.len - pos) / 5) {
                    return error.CorruptDatabase;
                }

                var upserts: std.ArrayList(UpsertView) = .empty;
                defer upserts.deinit(allocator);
                try upserts.ensureUnusedCapacity(allocator, num_upserts);
                var upserts_has_conflicts = false;
                for (0..num_upserts) |_| {
                    const up_path = try readSliceView(payload, &pos);
                    if (!tree_sum.isValidNormalizedPath(up_path)) return error.CorruptDatabase;
                    if (upserts.items.len > 0 and std.mem.order(u8, upserts.items[upserts.items.len - 1].path, up_path) != .lt) {
                        return error.CorruptDatabase;
                    }
                    const up_mode = FileMode.fromGitOctal(try readU32(payload, &pos));
                    const num_terms = try readU32(payload, &pos);
                    if (num_terms == 0 or num_terms > (payload.len - pos) / 36) return error.CorruptDatabase;
                    if (num_terms != 1) upserts_has_conflicts = true;
                    const terms_byte_len = @as(usize, num_terms) * 36;
                    if (payload.len - pos < terms_byte_len) return error.CorruptDatabase;
                    const terms_pos = pos;
                    var coeff_sum: i64 = 0;
                    var prev_thash: ?ArtifactHash = null;
                    for (0..num_terms) |_| {
                        const thash = try readHash(payload, &pos);
                        const coeff = try readI32(payload, &pos);
                        if (coeff == 0 or @abs(coeff) > 1000) return error.CorruptDatabase;
                        if (prev_thash) |ph| {
                            if (!tree_sum.hashLessThan({}, ph, thash)) return error.CorruptDatabase;
                        }
                        prev_thash = thash;
                        if (num_terms == 1 and tree_sum.hashEql(thash, ABSENT_HASH)) return error.CorruptDatabase;
                        if (!tree_sum.hashEql(thash, ABSENT_HASH) and !rc.blob_index.contains(thash)) {
                            return error.CorruptDatabase;
                        }
                        coeff_sum += coeff;
                    }
                    if (coeff_sum != 1) return error.CorruptDatabase;
                    upserts.appendAssumeCapacity(.{
                        .path = up_path,
                        .mode = up_mode,
                        .num_terms = num_terms,
                        .terms_pos = terms_pos,
                    });
                }

                var deletes: std.ArrayList([]const u8) = .empty;
                defer deletes.deinit(allocator);
                try deletes.ensureUnusedCapacity(allocator, num_deletes);
                for (0..num_deletes) |_| {
                    const del_path = try readSliceView(payload, &pos);
                    if (!tree_sum.isValidNormalizedPath(del_path)) return error.CorruptDatabase;
                    if (deletes.items.len > 0 and std.mem.order(u8, deletes.items[deletes.items.len - 1], del_path) != .lt) {
                        return error.CorruptDatabase;
                    }
                    deletes.appendAssumeCapacity(del_path);
                }

                const base_depth: u16 = if (db.tree_deltas.items[base_tid]) |btd| btd.depth else 0;
                const base_has_conflicts = db.treeHasConflicts(base_tid);
                if (num_trees > 256 and base_depth + 1 < 128 and !base_has_conflicts and !upserts_has_conflicts) {
                    const up_slice = try allocator.alloc(tree_sum.PathEntry, upserts.items.len);
                    var init_up: usize = 0;
                    errdefer {
                        for (up_slice[0..init_up]) |*u| {
                            allocator.free(u.path);
                            u.sum.deinit(allocator);
                        }
                        allocator.free(up_slice);
                    }
                    for (upserts.items) |uv| {
                        up_slice[init_up] = try materializeUpsertView(allocator, payload, uv);
                        init_up += 1;
                    }

                    const del_slice = try allocator.alloc([]u8, deletes.items.len);
                    var init_del: usize = 0;
                    errdefer {
                        for (del_slice[0..init_del]) |d| allocator.free(d);
                        allocator.free(del_slice);
                    }
                    for (deletes.items) |dp| {
                        del_slice[init_del] = try allocator.dupe(u8, dp);
                        init_del += 1;
                    }

                    db.trees.appendAssumeCapacity(.{});
                    db.tree_deltas.appendAssumeCapacity(.{
                        .base_tid = base_tid,
                        .depth = base_depth + 1,
                        .has_conflicts = false,
                        .upserts = up_slice,
                        .deletes = del_slice,
                    });
                    continue;
                }

                const base_items = (try db.getTree(base_tid)).entries.items;
                const up_items = upserts.items;
                const del_items = deletes.items;

                try manifest.entries.ensureUnusedCapacity(allocator, base_items.len + up_items.len);
                var ib: usize = 0;
                var iu: usize = 0;
                var idel: usize = 0;

                while (ib < base_items.len or iu < up_items.len) {
                    const ord: std.math.Order = if (ib < base_items.len and iu < up_items.len)
                        std.mem.order(u8, base_items[ib].path, up_items[iu].path)
                    else if (ib < base_items.len)
                        .lt
                    else
                        .gt;

                    switch (ord) {
                        .lt => {
                            const b_path = base_items[ib].path;
                            while (idel < del_items.len and std.mem.order(u8, del_items[idel], b_path) == .lt) {
                                idel += 1;
                            }
                            if (idel < del_items.len and std.mem.eql(u8, del_items[idel], b_path)) {
                                idel += 1;
                                ib += 1;
                            } else {
                                const path_copy = try allocator.dupe(u8, b_path);
                                errdefer allocator.free(path_copy);
                                const sum_copy = try base_items[ib].sum.clone(allocator);
                                manifest.entries.appendAssumeCapacity(.{
                                    .path = path_copy,
                                    .sum = sum_copy,
                                    .mode = base_items[ib].mode,
                                });
                                ib += 1;
                            }
                        },
                        .gt => {
                            const entry = try materializeUpsertView(allocator, payload, up_items[iu]);
                            manifest.entries.appendAssumeCapacity(entry);
                            iu += 1;
                        },
                        .eq => {
                            const entry = try materializeUpsertView(allocator, payload, up_items[iu]);
                            manifest.entries.appendAssumeCapacity(entry);
                            ib += 1;
                            iu += 1;
                        },
                    }
                }
            } else {
                const num_entries = header_word;
                if (num_entries > (payload.len - pos) / 49) return error.CorruptDatabase;
                try manifest.entries.ensureUnusedCapacity(allocator, num_entries);
                for (0..num_entries) |e_idx| {
                    const path = try readSliceAlloc(allocator, payload, &pos);
                    errdefer allocator.free(path);
                    if (!tree_sum.isValidNormalizedPath(path)) return error.CorruptDatabase;
                    if (e_idx > 0 and std.mem.order(u8, manifest.entries.items[e_idx - 1].path, path) != .lt) {
                        return error.CorruptDatabase;
                    }
                    const mode = FileMode.fromGitOctal(try readU32(payload, &pos));
                    var sum: PathSum = .{};
                    errdefer sum.deinit(allocator);
                    const num_terms = try readU32(payload, &pos);
                    if (num_terms == 0 or num_terms > (payload.len - pos) / 36) return error.CorruptDatabase;
                    try sum.terms.ensureUnusedCapacity(allocator, num_terms);
                    var coeff_sum: i64 = 0;
                    var prev_thash: ?ArtifactHash = null;
                    for (0..num_terms) |_| {
                        const thash = try readHash(payload, &pos);
                        const coeff = try readI32(payload, &pos);
                        if (coeff == 0 or @abs(coeff) > 1000) return error.CorruptDatabase;
                        if (prev_thash) |ph| {
                            if (!tree_sum.hashLessThan({}, ph, thash)) return error.CorruptDatabase;
                        }
                        prev_thash = thash;
                        if (num_terms == 1 and tree_sum.hashEql(thash, ABSENT_HASH)) return error.CorruptDatabase;
                        if (!tree_sum.hashEql(thash, ABSENT_HASH) and !rc.blob_index.contains(thash)) {
                            return error.CorruptDatabase;
                        }
                        coeff_sum += coeff;
                        sum.terms.appendAssumeCapacity(.{ .hash = thash, .coeff = coeff });
                    }
                    if (coeff_sum != 1) return error.CorruptDatabase;
                    manifest.entries.appendAssumeCapacity(.{ .path = path, .sum = sum, .mode = mode });
                }
            }
            db.trees.appendAssumeCapacity(manifest);
            db.tree_deltas.appendAssumeCapacity(null);
        }

        // Commits
        const num_commits = try readU32(payload, &pos);
        if (num_commits > (payload.len - pos) / 18) return error.CorruptDatabase;
        for (0..num_commits) |_| {
            const cid = try readU32(payload, &pos);
            const p1 = try readOptU32(payload, &pos);
            const p2 = try readOptU32(payload, &pos);
            const rtid = try readU32(payload, &pos);
            const author = try readSliceAlloc(allocator, payload, &pos);
            errdefer allocator.free(author);
            const message = try readSliceAlloc(allocator, payload, &pos);
            errdefer allocator.free(message);
            try db.commits.append(allocator, .{
                .id = cid,
                .parent1 = p1,
                .parent2 = p2,
                .root_tree_id = rtid,
                .author = author,
                .message = message,
            });
        }

        // Mutable View
        try readMutableView(allocator, payload, &pos, &db.branches, &db.worktrees, &db.drafts);

        // Oplog
        const num_ops = try readU32(payload, &pos);
        if (num_ops > (payload.len - pos) / 16) return error.CorruptDatabase;
        for (0..num_ops) |_| {
            var op: OplogEntry = .{
                .command_desc = try readSliceAlloc(allocator, payload, &pos),
            };
            errdefer op.deinit(allocator);
            try readMutableView(allocator, payload, &pos, &op.branches, &op.worktrees, &op.drafts);
            try db.oplog.append(allocator, op);
        }

        // Stat Cache
        {
            const num_sc = try readU32(payload, &pos);
            if (num_sc > (payload.len - pos) / 57) return error.CorruptDatabase;
            for (0..num_sc) |_| {
                const wid = try readU32(payload, &pos);
                const path = try readSliceAlloc(allocator, payload, &pos);
                errdefer allocator.free(path);
                const mtime_ns = try readI64(payload, &pos);
                const size_bytes = try readU64(payload, &pos);
                const hash = try readHash(payload, &pos);
                if (payload.len - pos < 1) return error.CorruptDatabase;
                const verified_stable = payload[pos] != 0;
                pos += 1;
                try db.stat_cache.append(allocator, .{
                    .worktree_id = wid,
                    .path = path,
                    .mtime_ns = mtime_ns,
                    .size_bytes = size_bytes,
                    .hash = hash,
                    .verified_stable = verified_stable,
                });
            }
        }

        // 7b. Tags & Oplog Tags
        {
            try readTagsList(allocator, payload, &pos, &db.tags);
            for (db.oplog.items) |*op| {
                {
                    try readTagsList(allocator, payload, &pos, &op.tags);
                }
            }
        }

        // 7c. Commit Timestamps
        {
            const num_ts = try readU32(payload, &pos);
            if (num_ts != db.commits.items.len) return error.CorruptDatabase;
            for (db.commits.items) |*c| {
                c.timestamp_sec = try readI64(payload, &pos);
            }
        }

        // 7d. Remotes & Oplog Remotes
        {
            try readRemotesList(allocator, payload, &pos, &db.remotes);
            for (db.oplog.items) |*op| {
                {
                    try readRemotesList(allocator, payload, &pos, &op.remotes);
                }
            }
        }

        // 7e. Redo Stack
        {
            const num_redo = try readU32(payload, &pos);
            if (num_redo > (payload.len - pos) / 24) return error.CorruptDatabase;
            for (0..num_redo) |_| {
                var op: OplogEntry = .{
                    .command_desc = try readSliceAlloc(allocator, payload, &pos),
                };
                errdefer op.deinit(allocator);
                try readMutableView(allocator, payload, &pos, &op.branches, &op.worktrees, &op.drafts);
                try readTagsList(allocator, payload, &pos, &op.tags);
                try readRemotesList(allocator, payload, &pos, &op.remotes);
                try db.redo_stack.append(allocator, op);
            }
        }

        // 7f. Config Key-Value Pairs
        {
            try readRemotesList(allocator, payload, &pos, &db.configs);
        }

        // 7g. Commit Timezone Offsets
        {
            const num_tz = try readU32(payload, &pos);
            if (num_tz != db.commits.items.len) return error.CorruptDatabase;
            for (db.commits.items) |*c| {
                c.tz_offset_min = try readI16(payload, &pos);
            }
        }
        if (pos != payload.len) return error.CorruptDatabase;

        try db.finalizeAndValidateLoadedDb();
        return db;
    }

    fn finalizeAndValidateLoadedDb(db: *RepoDb) !void {
        return db.validateAndSortLoadedDb(true);
    }

    fn validateAndSortLoadedDb(db: *RepoDb, eager_active_trees: bool) !void {
        // Ensure `stat_cache` is sorted by `(worktree_id, path)` for O(log F) binary search
        if (db.stat_cache.items.len > 1) {
            var is_sorted = true;
            for (1..db.stat_cache.items.len) |i| {
                const prev = db.stat_cache.items[i - 1];
                const curr = db.stat_cache.items[i];
                if (statCacheOrder(prev.worktree_id, prev.path, curr.worktree_id, curr.path) != .lt) {
                    is_sorted = false;
                    break;
                }
            }
            if (!is_sorted) {
                const SortCtx = struct {
                    pub fn lessThan(_: void, a: StatCacheEntry, b: StatCacheEntry) bool {
                        return statCacheOrder(a.worktree_id, a.path, b.worktree_id, b.path) == .lt;
                    }
                };
                std.mem.sort(StatCacheEntry, db.stat_cache.items, {}, SortCtx.lessThan);
            }
        }

        // Validate internal foreign keys and DAG invariants (`INV-2`)
        if (db.commits.items.len == 0 or db.trees.items.len == 0 or db.branches.items.len == 0) {
            return error.CorruptDatabase;
        }
        for (db.commits.items, 0..) |c, idx| {
            if (c.id != idx or c.root_tree_id >= db.trees.items.len) return error.CorruptDatabase;
            if (c.parent1) |p1| if (p1 >= c.id) return error.CorruptDatabase;
            if (c.parent2) |p2| if (p2 >= c.id) return error.CorruptDatabase;
            if (c.tz_offset_min < -14 * 60 or c.tz_offset_min > 14 * 60) return error.CorruptDatabase;
            _ = std.math.add(i64, c.timestamp_sec, @as(i64, c.tz_offset_min) * 60) catch return error.CorruptDatabase;
        }
        for (db.branches.items, 0..) |b, idx| {
            if (b.id != idx or b.name.len == 0 or b.head_commit >= db.commits.items.len) return error.CorruptDatabase;
        }
        for (db.worktrees.items, 0..) |w, idx| {
            if (w.id != idx or w.branch_id >= db.branches.items.len or w.working_tree_id >= db.trees.items.len) {
                return error.CorruptDatabase;
            }
        }
        for (db.stat_cache.items) |sc| {
            if (sc.worktree_id >= db.worktrees.items.len or sc.path.len == 0) return error.CorruptDatabase;
        }
        for (db.drafts.items) |d| {
            if (d.worktree_id >= db.worktrees.items.len or
                d.branch_id >= db.branches.items.len or
                d.tree_id >= db.trees.items.len)
            {
                return error.CorruptDatabase;
            }
        }
        for (db.tags.items) |t| {
            if (t.name.len == 0 or t.target_commit >= db.commits.items.len) {
                return error.CorruptDatabase;
            }
        }
        for ([_][]const OplogEntry{ db.oplog.items, db.redo_stack.items }) |log_slice| {
            for (log_slice) |op| {
                if (op.branches.items.len == 0) return error.CorruptDatabase;
                for (op.branches.items, 0..) |b, idx| {
                    if (b.id != idx or b.name.len == 0 or b.head_commit >= db.commits.items.len) return error.CorruptDatabase;
                }
                for (op.worktrees.items, 0..) |w, idx| {
                    if (w.id != idx or w.branch_id >= op.branches.items.len or w.working_tree_id >= db.trees.items.len) {
                        return error.CorruptDatabase;
                    }
                }
                for (op.drafts.items) |d| {
                    if (d.worktree_id >= op.worktrees.items.len or
                        d.branch_id >= op.branches.items.len or
                        d.tree_id >= db.trees.items.len)
                    {
                        return error.CorruptDatabase;
                    }
                }
                for (op.tags.items) |t| {
                    if (t.name.len == 0 or t.target_commit >= db.commits.items.len) return error.CorruptDatabase;
                }
            }
        }

        if (eager_active_trees) {
            try db.ensureActiveViewTreesMaterialized();
        }
    }

    pub fn saveToFile(self: *const RepoDb, io: Io, path: []const u8) !void {
        return @import("sqlite_repo.zig").save(self, io, path);
    }

    pub fn loadFromFile(allocator: Allocator, io: Io, path: []const u8) !RepoDb {
        const file = try Io.Dir.cwd().openFile(io, path, .{});
        file.close(io);
        return @import("sqlite_repo.zig").load(allocator, path, true);
    }

    pub fn loadFromFileLazy(allocator: Allocator, io: Io, path: []const u8) !RepoDb {
        const file = try Io.Dir.cwd().openFile(io, path, .{});
        file.close(io);
        return @import("sqlite_repo.zig").load(allocator, path, false);
    }

    pub fn inheritSqliteOrigin(self: *RepoDb, source: *const RepoDb) void {
        if (self.runtime_cache) |cache| cache.sqlite_origin = if (source.runtime_cache) |old| old.sqlite_origin else null;
    }

    pub fn finalizeSqliteLoad(self: *RepoDb, eager: bool) !void {
        try self.validateAndSortLoadedDb(eager);
        if (eager) {
            _ = try self.ensureBlobIndexPopulated();
            if (self.runtime_cache) |cache| {
                for (self.blobs.items, 0..) |blob, index| {
                    if (blob.delta_base_idx == null) registerBlobAnchor(cache, @intCast(index), blob.bytes);
                }
            }
        }
    }

    pub fn prepareAsFreshClone(
        self: *RepoDb,
        dst_worktree_path: []const u8,
        origin_url: []const u8,
    ) !void {
        var active_br: BranchId = 0;
        if (self.worktrees.items.len > 0 and self.worktrees.items[0].branch_id < self.branches.items.len) {
            const cand = self.worktrees.items[0].branch_id;
            if (self.branches.items[cand].head_commit > 0) {
                active_br = cand;
            }
        }
        if (self.branches.items[active_br].head_commit == 0) {
            if (self.findBranchByName("main")) |m_id| {
                if (self.branches.items[m_id].head_commit > 0) active_br = m_id;
            }
        }
        if (self.branches.items[active_br].head_commit == 0) {
            for (self.branches.items, 0..) |br, idx| {
                if (br.head_commit > 0) {
                    active_br = @intCast(idx);
                    break;
                }
            }
        }

        const wt_name = try self.allocator.dupe(u8, "main-wt");
        errdefer self.allocator.free(wt_name);
        const wt_path = try self.allocator.dupe(u8, dst_worktree_path);
        errdefer self.allocator.free(wt_path);

        const orig_name = try self.allocator.dupe(u8, "origin");
        errdefer self.allocator.free(orig_name);
        const orig_path = try self.allocator.dupe(u8, origin_url);
        errdefer self.allocator.free(orig_path);

        for (self.worktrees.items) |*w| w.deinit(self.allocator);
        self.worktrees.clearRetainingCapacity();
        self.drafts.clearRetainingCapacity();
        for (self.stat_cache.items) |*sc| sc.deinit(self.allocator);
        self.stat_cache.clearRetainingCapacity();
        for (self.oplog.items) |*op| op.deinit(self.allocator);
        self.oplog.clearRetainingCapacity();
        for (self.redo_stack.items) |*op| op.deinit(self.allocator);
        self.redo_stack.clearRetainingCapacity();
        for (self.remotes.items) |*r| r.deinit(self.allocator);
        self.remotes.clearRetainingCapacity();
        for (self.configs.items) |*cfg| cfg.deinit(self.allocator);
        self.configs.clearRetainingCapacity();

        const head_cid = self.branches.items[active_br].head_commit;
        const head_tid = self.commits.items[head_cid].root_tree_id;
        try self.worktrees.append(self.allocator, .{
            .id = 0,
            .name = wt_name,
            .fs_path = wt_path,
            .branch_id = active_br,
            .working_tree_id = head_tid,
            .is_dirty = false,
            .is_open = true,
        });
        try self.remotes.append(self.allocator, .{
            .name = orig_name,
            .path = orig_path,
        });
        if (origin_url.len > 0) {
            for (self.branches.items) |br| {
                if (isInternalTrackingBranchName(br.name)) continue;
                if (br.head_commit > 0 or self.commits.items.len == 1) {
                    try self.setRemoteTrackingHead("origin", br.name, br.head_commit);
                }
            }
        }
        try self.ensureActiveViewTreesMaterialized();
    }
};

const TreeDeltaCounts = struct {
    upserts: usize,
    deletes: usize,
};

fn countTreeDeltaOps(base: TreeManifest, curr: TreeManifest) TreeDeltaCounts {
    const b_items = base.entries.items;
    const c_items = curr.entries.items;
    var ib: usize = 0;
    var ic: usize = 0;
    var upserts: usize = 0;
    var deletes: usize = 0;

    while (ib < b_items.len or ic < c_items.len) {
        const ord: std.math.Order = if (ib < b_items.len and ic < c_items.len)
            std.mem.order(u8, b_items[ib].path, c_items[ic].path)
        else if (ib < b_items.len)
            .lt
        else
            .gt;

        switch (ord) {
            .lt => {
                deletes += 1;
                ib += 1;
            },
            .gt => {
                upserts += 1;
                ic += 1;
            },
            .eq => {
                const be = b_items[ib];
                const ce = c_items[ic];
                if (be.mode != ce.mode or !be.sum.eql(ce.sum)) {
                    upserts += 1;
                }
                ib += 1;
                ic += 1;
            },
        }
    }
    return .{ .upserts = upserts, .deletes = deletes };
}

fn clonePathEntry(allocator: Allocator, e: tree_sum.PathEntry) !tree_sum.PathEntry {
    const path_copy = try allocator.dupe(u8, e.path);
    errdefer allocator.free(path_copy);
    const sum_copy = try e.sum.clone(allocator);
    return .{
        .path = path_copy,
        .sum = sum_copy,
        .mode = e.mode,
    };
}

fn buildCompactTreeDelta(
    allocator: Allocator,
    base_tid: TreeId,
    depth: u16,
    has_conflicts: bool,
    base: TreeManifest,
    curr: TreeManifest,
) !CompactTreeDelta {
    const counts = countTreeDeltaOps(base, curr);

    const upserts = try allocator.alloc(tree_sum.PathEntry, counts.upserts);
    var init_upserts: usize = 0;
    errdefer {
        for (upserts[0..init_upserts]) |*u| {
            allocator.free(u.path);
            u.sum.deinit(allocator);
        }
        allocator.free(upserts);
    }

    const deletes = try allocator.alloc([]u8, counts.deletes);
    var init_deletes: usize = 0;
    errdefer {
        for (deletes[0..init_deletes]) |d| allocator.free(d);
        allocator.free(deletes);
    }

    const b_items = base.entries.items;
    const c_items = curr.entries.items;
    var ib: usize = 0;
    var ic: usize = 0;

    while (ib < b_items.len or ic < c_items.len) {
        const ord: std.math.Order = if (ib < b_items.len and ic < c_items.len)
            std.mem.order(u8, b_items[ib].path, c_items[ic].path)
        else if (ib < b_items.len)
            .lt
        else
            .gt;

        switch (ord) {
            .lt => {
                deletes[init_deletes] = try allocator.dupe(u8, b_items[ib].path);
                init_deletes += 1;
                ib += 1;
            },
            .gt => {
                upserts[init_upserts] = try clonePathEntry(allocator, c_items[ic]);
                init_upserts += 1;
                ic += 1;
            },
            .eq => {
                const be = b_items[ib];
                const ce = c_items[ic];
                if (be.mode != ce.mode or !be.sum.eql(ce.sum)) {
                    upserts[init_upserts] = try clonePathEntry(allocator, ce);
                    init_upserts += 1;
                }
                ib += 1;
                ic += 1;
            },
        }
    }

    return .{
        .base_tid = base_tid,
        .depth = depth,
        .has_conflicts = has_conflicts,
        .upserts = upserts,
        .deletes = deletes,
    };
}

fn applyCompactTreeDelta(
    allocator: Allocator,
    acc: *TreeManifest,
    td: CompactTreeDelta,
) !void {
    const cloned_upserts = try allocator.alloc(tree_sum.PathEntry, td.upserts.len);
    var init_upserts: usize = 0;
    errdefer {
        for (cloned_upserts[0..init_upserts]) |*u| {
            allocator.free(u.path);
            u.sum.deinit(allocator);
        }
        allocator.free(cloned_upserts);
    }
    for (td.upserts) |u| {
        cloned_upserts[init_upserts] = try clonePathEntry(allocator, u);
        init_upserts += 1;
    }

    var next_entries: std.ArrayList(tree_sum.PathEntry) = .empty;
    errdefer next_entries.deinit(allocator);
    try next_entries.ensureUnusedCapacity(allocator, acc.entries.items.len + td.upserts.len);

    // No fallible operations past this point: merge moves ownership cleanly without OOM risk
    const b_items = acc.entries.items;
    const d_items = td.deletes;
    var ib: usize = 0;
    var iu: usize = 0;
    var idel: usize = 0;

    while (ib < b_items.len or iu < cloned_upserts.len) {
        const ord: std.math.Order = if (ib < b_items.len and iu < cloned_upserts.len)
            std.mem.order(u8, b_items[ib].path, cloned_upserts[iu].path)
        else if (ib < b_items.len)
            .lt
        else
            .gt;

        switch (ord) {
            .lt => {
                while (idel < d_items.len and std.mem.order(u8, d_items[idel], b_items[ib].path) == .lt) {
                    idel += 1;
                }
                if (idel < d_items.len and std.mem.eql(u8, d_items[idel], b_items[ib].path)) {
                    allocator.free(b_items[ib].path);
                    var sum_mut = b_items[ib].sum;
                    sum_mut.deinit(allocator);
                    idel += 1;
                } else {
                    next_entries.appendAssumeCapacity(b_items[ib]);
                }
                ib += 1;
            },
            .gt => {
                next_entries.appendAssumeCapacity(cloned_upserts[iu]);
                iu += 1;
            },
            .eq => {
                allocator.free(b_items[ib].path);
                var sum_mut = b_items[ib].sum;
                sum_mut.deinit(allocator);
                next_entries.appendAssumeCapacity(cloned_upserts[iu]);
                ib += 1;
                iu += 1;
            },
        }
    }

    allocator.free(cloned_upserts);
    acc.entries.deinit(allocator);
    acc.entries = next_entries;
}

const UpsertView = struct {
    path: []const u8,
    mode: FileMode,
    num_terms: u32,
    terms_pos: usize,
};

fn materializeUpsertView(
    allocator: Allocator,
    payload: []const u8,
    uv: UpsertView,
) !tree_sum.PathEntry {
    const path_copy = try allocator.dupe(u8, uv.path);
    errdefer allocator.free(path_copy);
    var sum: PathSum = .{};
    errdefer sum.deinit(allocator);
    try sum.terms.ensureUnusedCapacity(allocator, uv.num_terms);
    var tpos = uv.terms_pos;
    for (0..uv.num_terms) |_| {
        const thash = try readHash(payload, &tpos);
        const coeff = try readI32(payload, &tpos);
        sum.terms.appendAssumeCapacity(.{ .hash = thash, .coeff = coeff });
    }
    return .{
        .path = path_copy,
        .sum = sum,
        .mode = uv.mode,
    };
}

fn writeI16(allocator: Allocator, out: *std.ArrayList(u8), v: i16) !void {
    var buf: [2]u8 = undefined;
    std.mem.writeInt(i16, &buf, v, .little);
    try out.appendSlice(allocator, &buf);
}

fn writeU32(allocator: Allocator, out: *std.ArrayList(u8), v: u32) !void {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, v, .little);
    try out.appendSlice(allocator, &buf);
}

fn writeI32(allocator: Allocator, out: *std.ArrayList(u8), v: i32) !void {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(i32, &buf, v, .little);
    try out.appendSlice(allocator, &buf);
}

fn writeI64(allocator: Allocator, out: *std.ArrayList(u8), v: i64) !void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(i64, &buf, v, .little);
    try out.appendSlice(allocator, &buf);
}

fn writeU64(allocator: Allocator, out: *std.ArrayList(u8), v: u64) !void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, v, .little);
    try out.appendSlice(allocator, &buf);
}

fn writeOptU32(allocator: Allocator, out: *std.ArrayList(u8), v: ?u32) !void {
    if (v) |val| {
        try out.append(allocator, 1);
        try writeU32(allocator, out, val);
    } else {
        try out.append(allocator, 0);
    }
}

fn writeSlice(allocator: Allocator, out: *std.ArrayList(u8), s: []const u8) !void {
    try writeU32(allocator, out, @intCast(s.len));
    try out.appendSlice(allocator, s);
}

fn writeMutableView(
    allocator: Allocator,
    out: *std.ArrayList(u8),
    branches: []const BranchRecord,
    worktrees: []const WorktreeRecord,
    drafts: []const DraftEntry,
) !void {
    try writeU32(allocator, out, @intCast(branches.len));
    for (branches) |b| {
        try writeU32(allocator, out, b.id);
        try writeSlice(allocator, out, b.name);
        try writeU32(allocator, out, b.head_commit);
    }
    try writeU32(allocator, out, @intCast(worktrees.len));
    for (worktrees) |w| {
        try writeU32(allocator, out, w.id);
        try writeSlice(allocator, out, w.name);
        try writeSlice(allocator, out, w.fs_path);
        try writeU32(allocator, out, w.branch_id);
        try writeU32(allocator, out, w.working_tree_id);
        try out.append(allocator, if (w.is_dirty) 1 else 0);
        try out.append(allocator, if (w.is_open) 1 else 0);
    }
    try writeU32(allocator, out, @intCast(drafts.len));
    for (drafts) |d| {
        try writeU32(allocator, out, d.worktree_id);
        try writeU32(allocator, out, d.branch_id);
        try writeU32(allocator, out, d.tree_id);
    }
}

fn writeTagsList(
    allocator: Allocator,
    out: *std.ArrayList(u8),
    tags: []const TagRecord,
) !void {
    try writeU32(allocator, out, @intCast(tags.len));
    for (tags) |t| {
        try writeSlice(allocator, out, t.name);
        try writeU32(allocator, out, t.target_commit);
    }
}

fn readTagsList(
    allocator: Allocator,
    data: []const u8,
    pos: *usize,
    tags: *std.ArrayList(TagRecord),
) !void {
    const num_tags = try readU32(data, pos);
    for (0..num_tags) |_| {
        const name = try readSliceAlloc(allocator, data, pos);
        errdefer allocator.free(name);
        const target = try readU32(data, pos);
        try tags.append(allocator, .{ .name = name, .target_commit = target });
    }
}

fn writeRemotesList(
    allocator: Allocator,
    out: *std.ArrayList(u8),
    remotes: []const RemoteRecord,
) !void {
    try writeU32(allocator, out, @intCast(remotes.len));
    for (remotes) |r| {
        try writeSlice(allocator, out, r.name);
        try writeSlice(allocator, out, r.path);
    }
}

fn readRemotesList(
    allocator: Allocator,
    data: []const u8,
    pos: *usize,
    remotes: *std.ArrayList(RemoteRecord),
) !void {
    const num_remotes = try readU32(data, pos);
    for (0..num_remotes) |_| {
        const name = try readSliceAlloc(allocator, data, pos);
        errdefer allocator.free(name);
        const path = try readSliceAlloc(allocator, data, pos);
        errdefer allocator.free(path);
        try remotes.append(allocator, .{ .name = name, .path = path });
    }
}

fn readI16(data: []const u8, pos: *usize) !i16 {
    if (data.len - pos.* < 2) return error.CorruptDatabase;
    const v = std.mem.readInt(i16, data[pos.*..][0..2], .little);
    pos.* += 2;
    return v;
}

fn readU32(data: []const u8, pos: *usize) !u32 {
    if (data.len - pos.* < 4) return error.CorruptDatabase;
    const v = std.mem.readInt(u32, data[pos.*..][0..4], .little);
    pos.* += 4;
    return v;
}

fn readI32(data: []const u8, pos: *usize) !i32 {
    if (data.len - pos.* < 4) return error.CorruptDatabase;
    const v = std.mem.readInt(i32, data[pos.*..][0..4], .little);
    pos.* += 4;
    return v;
}

fn readI64(data: []const u8, pos: *usize) !i64 {
    if (data.len - pos.* < 8) return error.CorruptDatabase;
    const v = std.mem.readInt(i64, data[pos.*..][0..8], .little);
    pos.* += 8;
    return v;
}

fn readU64(data: []const u8, pos: *usize) !u64 {
    if (data.len - pos.* < 8) return error.CorruptDatabase;
    const v = std.mem.readInt(u64, data[pos.*..][0..8], .little);
    pos.* += 8;
    return v;
}

fn readOptU32(data: []const u8, pos: *usize) !?u32 {
    if (data.len - pos.* < 1) return error.CorruptDatabase;
    const flag = data[pos.*];
    pos.* += 1;
    if (flag == 0) return null;
    return try readU32(data, pos);
}

fn readHash(data: []const u8, pos: *usize) !ArtifactHash {
    if (data.len - pos.* < 32) return error.CorruptDatabase;
    const h = data[pos.*..][0..32].*;
    pos.* += 32;
    return h;
}

fn readSliceView(data: []const u8, pos: *usize) ![]const u8 {
    const len = try readU32(data, pos);
    if (data.len - pos.* < len) return error.CorruptDatabase;
    const out = data[pos.* .. pos.* + len];
    pos.* += len;
    return out;
}

fn readSliceAlloc(allocator: Allocator, data: []const u8, pos: *usize) ![]u8 {
    const slice = try readSliceView(data, pos);
    return allocator.dupe(u8, slice);
}

fn readMutableView(
    allocator: Allocator,
    data: []const u8,
    pos: *usize,
    branches: *std.ArrayList(BranchRecord),
    worktrees: *std.ArrayList(WorktreeRecord),
    drafts: *std.ArrayList(DraftEntry),
) !void {
    const num_branches = try readU32(data, pos);
    for (0..num_branches) |_| {
        const bid = try readU32(data, pos);
        const name = try readSliceAlloc(allocator, data, pos);
        errdefer allocator.free(name);
        const head = try readU32(data, pos);
        try branches.append(allocator, .{ .id = bid, .name = name, .head_commit = head });
    }
    const num_wt = try readU32(data, pos);
    for (0..num_wt) |_| {
        const wid = try readU32(data, pos);
        const name = try readSliceAlloc(allocator, data, pos);
        errdefer allocator.free(name);
        const fs_path = try readSliceAlloc(allocator, data, pos);
        errdefer allocator.free(fs_path);
        const bid = try readU32(data, pos);
        const wtid = try readU32(data, pos);
        if (pos.* + 2 > data.len) return error.CorruptDatabase;
        const is_dirty = data[pos.*] != 0;
        const is_open = data[pos.* + 1] != 0;
        pos.* += 2;
        try worktrees.append(allocator, .{
            .id = wid,
            .name = name,
            .fs_path = fs_path,
            .branch_id = bid,
            .working_tree_id = wtid,
            .is_dirty = is_dirty,
            .is_open = is_open,
        });
    }
    const num_drafts = try readU32(data, pos);
    for (0..num_drafts) |_| {
        const wid = try readU32(data, pos);
        const bid = try readU32(data, pos);
        const tid = try readU32(data, pos);
        try drafts.append(allocator, .{ .worktree_id = wid, .branch_id = bid, .tree_id = tid });
    }
}

test "RepoDb: End-to-End Pillar 1 (Switch/Close Drafts), Pillar 2 (B+C-A Merge/Rebase), Pillar 3 (Oplog Undo & Binary Serialization)" {
    const gpa = std.testing.allocator;
    var db = try RepoDb.initNew(gpa, "/tmp/wt0");
    defer db.deinit();

    // 1. Edit & commit base file on `main`
    try db.editFile(0, "src/app.zig", "const port = 8000;\n// UNIQUE_ANCHOR\nconst workers = 4;\n");
    const c1 = try db.commitWorktree(0, "alice", "Base app config");
    try std.testing.expectEqual(@as(CommitId, 1), c1);

    // 2. Switch to `feat`, edit top region, and commit
    _ = try db.switchBranch(0, "feat");
    try db.editFile(0, "src/app.zig", "const port = 9000;\n// UNIQUE_ANCHOR\nconst workers = 4;\n");
    _ = try db.commitWorktree(0, "bob", "Change port on feat");

    // 3. Make uncommitted dirty edit on `feat`, switch to `main`, and verify `feat` draft is preserved!
    try db.editFile(0, "README.md", "Work in progress on feat");
    try std.testing.expect(db.worktrees.items[0].is_dirty);

    _ = try db.switchBranch(0, "main");
    try std.testing.expect(!db.worktrees.items[0].is_dirty);
    try std.testing.expect(db.trees.items[db.worktrees.items[0].working_tree_id].getPathSum("README.md") == null);

    // Switch back to `feat` -> dirty `README.md` is automatically restored!
    _ = try db.switchBranch(0, "feat");
    try std.testing.expect(db.worktrees.items[0].is_dirty);
    try std.testing.expect(db.trees.items[db.worktrees.items[0].working_tree_id].getPathSum("README.md") != null);

    // Undo the switch back -> returns to `main`!
    try std.testing.expect(try db.undo());
    try std.testing.expectEqual(@as(BranchId, 0), db.worktrees.items[0].branch_id);

    // 4. Edit bottom region on `main` and commit
    try db.editFile(0, "src/app.zig", "const port = 8000;\n// UNIQUE_ANCHOR\nconst workers = 16;\n");
    _ = try db.commitWorktree(0, "alice", "Scale workers on main");

    // 5. Merge `feat` into `main` -> Pierce anchor-separated hunk lifting merges BOTH edits cleanly!
    _ = try db.mergeBranch(0, "feat", "alice", "Merge feat into main");
    const merged_tid = db.worktrees.items[0].working_tree_id;
    try std.testing.expect(!db.trees.items[merged_tid].hasConflicts());
    const merged_sum = db.trees.items[merged_tid].getPathSum("src/app.zig").?;
    const merged_hash = merged_sum.getCleanHash().?;
    try std.testing.expectEqualStrings(
        "const port = 9000;\n// UNIQUE_ANCHOR\nconst workers = 16;\n",
        db.getBlob(merged_hash).?,
    );

    // 6. Test Worktree Close & Reopen preserves uncommitted drafts (fixing Fossil's .fslckout bug)
    const wt1 = try db.addWorktree("wt1", "/tmp/wt1", "feat");
    try db.editFile(wt1, "notes.txt", "Draft inside wt1 before closing");
    try db.closeWorktree(wt1);
    try std.testing.expect(!db.worktrees.items[wt1].is_open);
    try db.reopenWorktree(wt1);
    try std.testing.expect(db.worktrees.items[wt1].is_open);
    try std.testing.expect(db.worktrees.items[wt1].is_dirty);

    // 7. Test Single-File Binary Serialization & BLAKE3 Checksum Verification
    const bytes = try db.serializeToBytes(gpa);
    defer gpa.free(bytes);

    var loaded = try RepoDb.deserializeFromBytes(gpa, bytes);
    defer loaded.deinit();

    try std.testing.expectEqual(db.commits.items.len, loaded.commits.items.len);
    try std.testing.expectEqual(db.branches.items.len, loaded.branches.items.len);
    try std.testing.expectEqual(db.worktrees.items.len, loaded.worktrees.items.len);
    try std.testing.expectEqual(db.oplog.items.len, loaded.oplog.items.len);
}

test "Sequential 25-commit squash chain stays linear O(K) without dead-commit cascade blowup" {
    const gpa = std.testing.allocator;
    var db = try RepoDb.initNew(gpa, "/tmp/zvcs-squash-linear");
    defer db.deinit();

    for (0..25) |i| {
        var buf: [64]u8 = undefined;
        const content = try std.fmt.bufPrint(&buf, "version = {d}\n", .{i});
        try db.editFile(0, "src/lib.zig", content);
        _ = try db.commitWorktree(0, "alice", "step");
    }
    try db.createTag("v0.1.0", 1);

    for (0..24) |_| {
        _ = try db.squashCommit(0, null, "Initial release");
    }

    const final_head = db.branches.items[0].head_commit;
    try std.testing.expectEqual(@as(?CommitId, 0), db.commits.items[final_head].parent1);
    try std.testing.expectEqual(@as(?CommitId, final_head), db.findTagByName("v0.1.0"));
    try std.testing.expect(db.commits.items.len <= 55);
    _ = try db.verifyIntegrity();
}

test "Large 320-commit history uses compact delta blobs, CompactTreeDelta chains, and SQLite file round-trip" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const db_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/large_db.vcs", .{tmp.sub_path});
    defer gpa.free(db_path);

    var db = try RepoDb.initNew(gpa, "/tmp/zvcs-large-delta");
    defer db.deinit();

    // Populate 20 files with repeatable >256B bodies
    const unit = "// Copyright zig-vcs regression test\n";
    const header = unit ++ unit ++ unit ++ unit ++ unit ++ unit ++ unit ++ unit;
    for (0..20) |f_idx| {
        var path_buf: [64]u8 = undefined;
        const p = try std.fmt.bufPrint(&path_buf, "src/mod_{d:0>2}.zig", .{f_idx});
        const body = try std.fmt.allocPrint(gpa, "{s}pub const id = {d};\npub const rev = 0;\n", .{ header, f_idx });
        defer gpa.free(body);
        try db.editFile(0, p, body);
    }
    _ = try db.commitWorktree(0, "alice", "seed modules");

    // 320 incremental commits (> 256 trees and > 64 blobs) to trigger CompactTreeDelta + depth-1 ZDL1 deltas
    for (1..320) |step| {
        const f_idx = step % 20;
        var path_buf: [64]u8 = undefined;
        const p = try std.fmt.bufPrint(&path_buf, "src/mod_{d:0>2}.zig", .{f_idx});
        const body = try std.fmt.allocPrint(gpa, "{s}pub const id = {d};\npub const rev = {d};\n", .{ header, f_idx, step });
        defer gpa.free(body);
        try db.editFile(0, p, body);
        var msg_buf: [64]u8 = undefined;
        const msg = try std.fmt.bufPrint(&msg_buf, "commit #{d}", .{step});
        _ = try db.commitWorktree(0, "alice", msg);
    }

    // Verify in-memory representation compressed blobs cleanly while interactive edits stay materialized
    var mem_delta_blobs: usize = 0;
    for (db.blobs.items) |b| {
        if (b.delta_base_idx != null) mem_delta_blobs += 1;
    }
    try std.testing.expect(mem_delta_blobs > 200);

    // Also verify `internTreeWithBaseHint` (used by git import & fetch) creates CompactTreeDelta in memory >256 trees
    var extra_manifest = try (try db.getTree(db.commits.items[db.commits.items.len - 1].root_tree_id)).clone(gpa);
    try extra_manifest.setCleanFile(gpa, "src/mod_00.zig", db.blobs.items[db.blobs.items.len - 1].hash);
    const hinted_tid = try db.internTreeWithBaseHint(
        extra_manifest,
        db.commits.items[db.commits.items.len - 1].root_tree_id,
    );
    try std.testing.expect(db.tree_deltas.items[hinted_tid] != null);

    try db.saveToFile(io, db_path);

    var reloaded = try RepoDb.loadFromFile(gpa, io, db_path);
    defer reloaded.deinit();

    try std.testing.expectEqual(db.blobs.items.len, reloaded.blobs.items.len);
    try std.testing.expectEqual(db.trees.items.len, reloaded.trees.items.len);
    try std.testing.expectEqual(db.commits.items.len, reloaded.commits.items.len);

    var disk_delta_blobs: usize = 0;
    for (reloaded.blobs.items) |b| {
        if (b.delta_base_idx != null) disk_delta_blobs += 1;
    }
    var disk_delta_trees: usize = 0;
    for (reloaded.tree_deltas.items, 0..) |td_opt, t_i| {
        if (td_opt != null or (t_i < reloaded.tree_stored.items.len and reloaded.tree_stored.items[t_i].base_tid != null)) {
            disk_delta_trees += 1;
        }
    }
    try std.testing.expect(disk_delta_blobs > 200);
    try std.testing.expect(disk_delta_trees > 250);

    // Active worktree / branch head tree must stay directly materialized
    const head_tid = reloaded.commits.items[reloaded.branches.items[0].head_commit].root_tree_id;
    try std.testing.expect(reloaded.tree_deltas.items[head_tid] == null);

    // Verify cold historical operations + integrity + formatting work across delta boundaries
    _ = try reloaded.verifyIntegrity();
    const diff_txt = try reloaded.diffTreesUnifiedFiltered(
        gpa,
        reloaded.commits.items[10].root_tree_id,
        reloaded.commits.items[150].root_tree_id,
        null,
    );
    defer gpa.free(diff_txt);
    try std.testing.expect(diff_txt.len > 0);

    const log_txt = try reloaded.formatCommitLogRange(gpa, null, null, 15, true, null);
    defer gpa.free(log_txt);
    try std.testing.expect(std.mem.indexOf(u8, log_txt, "commit #319") != null);

    try reloaded.saveToFile(io, db_path);
}

test "SQLite lazy historical operations and subsequent commit round-trip" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/db.vcs", .{tmp.sub_path});
    defer a.free(path);
    var db = try RepoDb.initNew(a, "/tmp/sqlite-history");
    defer db.deinit();
    try db.editFile(0, "a", "base");
    const base = try db.commitWorktree(0, "alice", "base");
    _ = try db.switchBranch(0, "side");
    try db.editFile(0, "a", "side");
    const side = try db.commitWorktree(0, "bob", "side");
    _ = try db.switchBranch(0, "main");
    try db.saveToFile(io, path);
    var lazy = try RepoDb.loadFromFileLazy(a, io, path);
    defer lazy.deinit();
    try std.testing.expect(lazy.isCommitAncestor(base, side));
    try std.testing.expect(!lazy.isCommitAncestor(side, base));
    try lazy.editFile(0, "a", "new main");
    _ = try lazy.commitWorktree(0, "alice", "after reload");
    try lazy.saveToFile(io, path);
    var loaded = try RepoDb.loadFromFile(a, io, path);
    defer loaded.deinit();
    _ = try loaded.verifyIntegrity();
    const log = try loaded.formatCommitLogOneline(a, null, null, 2, null);
    defer a.free(log);
    try std.testing.expect(std.mem.indexOf(u8, log, "after reload") != null);
}

test "FlatTreeSlot contiguous span hashing matches TreeManifest.computeTreeHash" {
    const a = std.testing.allocator;
    var db = try RepoDb.initNew(a, "/tmp/flat-tree-test");
    defer db.deinit();

    const h1 = try db.putBlobRaw("one\n");
    const h2 = try db.putBlobRaw("two\n");
    const h3 = try db.putBlobRaw("three\n");

    var m0: TreeManifest = .{};
    var i: usize = 0;
    while (i < 320) : (i += 1) {
        const p = try std.fmt.allocPrint(a, "dir_{d:0>2}/file_{d:0>3}.txt", .{ i / 32, i });
        defer a.free(p);
        try m0.setCleanFileWithMode(a, p, if (i % 2 == 0) h1 else h2, if (i % 10 == 0) .executable else .regular);
    }
    const t0 = try db.internTreeOwned(m0);
    try std.testing.expect(tree_sum.hashEql(db.tree_hashes.items[t0], (try db.getTree(t0)).computeTreeHash()));

    const ops1 = [_]RepoDb.StagedTreeOp{
        .{ .path = "dir_00/file_000.txt", .kind = .clean, .mode = .regular, .clean_hash = h3 },
        .{ .path = "dir_00/file_000_new.txt", .kind = .clean, .mode = .symlink, .clean_hash = h1 },
        .{ .path = "dir_05/file_160.txt", .kind = .delete },
        .{ .path = "dir_09/file_319.txt", .kind = .clean, .mode = .executable, .clean_hash = h3 },
        .{ .path = "zzz/tail_added.txt", .kind = .clean, .mode = .regular, .clean_hash = h2 },
    };
    const t1 = try db.internTreeApplyingOps(t0, &ops1);
    const mat1 = try db.getTree(t1);
    try std.testing.expect(tree_sum.hashEql(db.tree_hashes.items[t1], mat1.computeTreeHash()));
    try std.testing.expectEqual(h3, mat1.getPathSum("dir_00/file_000.txt").?.getCleanHash().?);
    try std.testing.expectEqual(FileMode.symlink, mat1.getPathMode("dir_00/file_000_new.txt").?);
    try std.testing.expect(mat1.getPathSum("dir_05/file_160.txt") == null);

    // Step across 36 commits to exercise both flat_trees and tryBuildSkipTreeDelta!
    var cur = t1;
    var step: usize = 0;
    while (step < 36) : (step += 1) {
        const bh = if (step % 2 == 0) h3 else h1;
        const step_ops = [_]RepoDb.StagedTreeOp{
            .{ .path = "dir_03/file_100.txt", .kind = .clean, .mode = .regular, .clean_hash = bh },
        };
        cur = try db.internTreeApplyingOps(cur, &step_ops);
        const cur_mat = try db.getTree(cur);
        try std.testing.expect(tree_sum.hashEql(db.tree_hashes.items[cur], cur_mat.computeTreeHash()));
    }
}
