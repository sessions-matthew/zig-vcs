//! SQLite is the repository pager and transaction manager. Immutable artifacts
//! and mutable views are stored directly as typed, human-readable SQLite rows
//! via comptime struct bindings; no repository-wide serialized BLOB is used.
const std = @import("std");
const d = @import("repo_db.zig");
const algebra = @import("../algebra/tree_sum.zig");
const delta_mod = @import("delta.zig");
const sql = @import("sqlite.zig");
const A = std.mem.Allocator;
const Hash = [32]u8;
const application_id = 0x5a564352;
const schema_version = 3;

pub const CompactStats = struct {
    before_bytes: u64,
    after_bytes: u64,
    blobs_repacked: usize,
    trees_repacked: usize,
};

pub fn compact(a: A, io: std.Io, path: []const u8) !CompactStats {
    var before_bytes: u64 = 0;
    if (std.Io.Dir.cwd().statFile(io, path, .{})) |st| before_bytes += st.size else |_| {}
    const path_wal = try std.fmt.allocPrint(a, "{s}-wal", .{path});
    defer a.free(path_wal);
    const path_shm = try std.fmt.allocPrint(a, "{s}-shm", .{path});
    defer a.free(path_shm);
    if (std.Io.Dir.cwd().statFile(io, path_wal, .{})) |st| before_bytes += st.size else |_| {}

    var db = try load(a, path, false);
    var db_alive = true;
    defer if (db_alive) db.deinit();
    const rc = db.runtime_cache orelse return error.CorruptDatabase;
    const origin = rc.sqlite_origin orelse return error.CorruptDatabase;
    const backing = rc.blob_backing orelse return error.CorruptDatabase;

    const num_blobs = db.blobs.items.len;
    const max_desc_depth = try a.alloc(u8, num_blobs);
    defer a.free(max_desc_depth);
    @memset(max_desc_depth, 0);
    {
        var i: usize = num_blobs;
        while (i > 0) {
            i -= 1;
            if (db.blobs.items[i].delta_base_idx) |base| {
                const cand_d: u8 = @min(31, max_desc_depth[i] +| 1);
                if (cand_d > max_desc_depth[base]) max_desc_depth[base] = cand_d;
            }
        }
    }

    const parent_tree_hints = try buildParentTreeHints(a, &db);
    defer a.free(parent_tree_hints);

    const prev_blob_by_id = try a.alloc(u32, num_blobs);
    defer a.free(prev_blob_by_id);
    @memset(prev_blob_by_id, std.math.maxInt(u32));
    {
        var last_blob_by_path: std.StringHashMapUnmanaged(u32) = .empty;
        defer {
            var it = last_blob_by_path.keyIterator();
            while (it.next()) |k| a.free(k.*);
            last_blob_by_path.deinit(a);
        }
        var path_scratch = std.heap.ArenaAllocator.init(a);
        defer path_scratch.deinit();
        const tstmt = try backing.conn.prepare("SELECT entries_json FROM trees ORDER BY id;");
        defer tstmt.close();
        while (try tstmt.row()) {
            defer _ = path_scratch.reset(.{ .retain_with_limit = 4 * 1024 * 1024 });
            const temp = path_scratch.allocator();
            const entries_payload = try tstmt.getPayloadBorrowed(0);
            const entries_json = try decodeTreeEntriesJson(temp, entries_payload);
            const parsed = try parseJsonStrict([]const JsonTreeEntry, temp, entries_json);
            for (parsed) |entry| {
                const h_opt: ?Hash = if (entry.blob) |b| b.bytes else if (entry.terms) |terms| blk_t: {
                    for (terms) |t| {
                        if (!equal(t.hash.bytes, d.ABSENT_HASH)) break :blk_t t.hash.bytes;
                    }
                    break :blk_t null;
                } else null;
                const h = h_opt orelse continue;
                const b_idx = db.lookupBlobIndex(h) orelse continue;
                if (last_blob_by_path.getPtr(entry.path.bytes)) |vptr| {
                    const prev_idx = vptr.*;
                    if (prev_idx < b_idx and prev_blob_by_id[b_idx] == std.math.maxInt(u32)) {
                        prev_blob_by_id[b_idx] = prev_idx;
                    }
                    vptr.* = b_idx;
                } else {
                    const kdup = try a.dupe(u8, entry.path.bytes);
                    errdefer a.free(kdup);
                    try last_blob_by_path.put(a, kdup, b_idx);
                }
            }
        }
    }

    const tmp_path = try std.fmt.allocPrint(a, "{s}.compact.tmp", .{path});
    defer a.free(tmp_path);
    const tmp_wal = try std.fmt.allocPrint(a, "{s}.compact.tmp-wal", .{path});
    defer a.free(tmp_wal);
    const tmp_shm = try std.fmt.allocPrint(a, "{s}.compact.tmp-shm", .{path});
    defer a.free(tmp_shm);
    std.Io.Dir.cwd().deleteFile(io, tmp_path) catch {};
    std.Io.Dir.cwd().deleteFile(io, tmp_wal) catch {};
    std.Io.Dir.cwd().deleteFile(io, tmp_shm) catch {};

    {
        const created = try std.Io.Dir.cwd().createFile(io, tmp_path, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        created.close(io);
    }
    var tmp_swapped = false;
    errdefer if (!tmp_swapped) {
        std.Io.Dir.cwd().deleteFile(io, tmp_path) catch {};
        std.Io.Dir.cwd().deleteFile(io, tmp_wal) catch {};
        std.Io.Dir.cwd().deleteFile(io, tmp_shm) catch {};
    };

    const dst_conn = try sql.Connection.openRepo(a, tmp_path);
    var dst_closed = false;
    defer if (!dst_closed) dst_conn.close();
    try dst_conn.exec("PRAGMA page_size=8192; PRAGMA journal_mode=MEMORY; PRAGMA synchronous=OFF; PRAGMA cache_size=-16384; BEGIN IMMEDIATE;");
    try schema(dst_conn);

    var blobs_repacked: usize = 0;
    var trees_repacked: usize = 0;
    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();

    // 1. Stream-repack blobs (ZDL1->ZDZ1, raw->delta respecting max_desc_depth, raw->ZVCZ)
    {
        const meta_stmt = try backing.conn.prepare("SELECT stored_size FROM blobs ORDER BY id;");
        defer meta_stmt.close();
        const insert_blob = try dst_conn.prepare(sql.insertSql("blobs", BlobFullRow));
        defer insert_blob.close();

        for (0..num_blobs) |id| {
            defer _ = scratch.reset(.{ .retain_with_limit = 4 * 1024 * 1024 });
            const temp = scratch.allocator();
            if (!try meta_stmt.row()) return error.CorruptDatabase;
            const old_stored_size: u64 = @intCast(meta_stmt.getInt(0));

            if (db.blobs.items[id].delta_base_idx) |base| {
                const stored = try backing.readStored(temp, @intCast(id));
                var final_payload: []const u8 = stored.payload;
                if (try delta_mod.tryUpgradeZdl1ToZdz1(temp, stored.payload)) |upgraded| {
                    final_payload = upgraded;
                }
                const new_depth = db.blobs.items[base].delta_depth + 1;
                if (new_depth >= 32) return error.CorruptDatabase;
                db.blobs.items[id].delta_depth = new_depth;
                db.blobs.items[id].delta_chain_bytes = try std.math.add(u32, db.blobs.items[base].delta_chain_bytes, @as(u32, @intCast(final_payload.len)));
                const out_row = makeBlobRow(@intCast(id), db.blobs.items[id].hash, base, stored.raw_size, final_payload);
                if (out_row.stored_size < old_stored_size) blobs_repacked += 1;
                try insert_blob.stepStruct(&out_row);
            } else {
                const stored_raw = try backing.readStored(temp, @intCast(id));
                const raw_bytes = stored_raw.payload;
                var wrote_delta = false;

                if (raw_bytes.len >= 64 and raw_bytes.len <= 32 * 1024 * 1024) {
                    var cands: [7]u32 = undefined;
                    var cand_len: usize = 0;
                    const pushCand = struct {
                        fn add(arr: *[7]u32, len: *usize, idx_cand: u32, max_idx: usize) void {
                            if (idx_cand >= max_idx) return;
                            for (arr[0..len.*]) |x| if (x == idx_cand) return;
                            if (len.* < arr.len) {
                                arr[len.*] = idx_cand;
                                len.* += 1;
                            }
                        }
                    }.add;

                    const prev_idx = prev_blob_by_id[id];
                    if (prev_idx != std.math.maxInt(u32) and prev_idx < id) {
                        pushCand(&cands, &cand_len, prev_idx, id);
                        const prev_depth = db.blobs.items[prev_idx].delta_depth;
                        if (prev_depth >= 16) {
                            var mid = prev_idx;
                            var guard: usize = 0;
                            while (guard < 32 and db.blobs.items[mid].delta_depth > 15) : (guard += 1) {
                                mid = db.blobs.items[mid].delta_base_idx orelse break;
                            }
                            pushCand(&cands, &cand_len, mid, id);
                        }
                        var root = prev_idx;
                        var rguard: usize = 0;
                        while (rguard < 32) : (rguard += 1) {
                            root = db.blobs.items[root].delta_base_idx orelse break;
                        }
                        pushCand(&cands, &cand_len, root, id);
                    }
                    if (raw_bytes.len >= 128) {
                        const q1 = raw_bytes.len / 4;
                        const q3 = (raw_bytes.len * 3) / 4 - 16;
                        const h0 = @as(usize, @as(u12, @truncate(std.hash.Wyhash.hash(0, raw_bytes[q1..][0..32]))));
                        const h1 = @as(usize, @as(u12, @truncate(std.hash.Wyhash.hash(1, raw_bytes[q3..][0..32]))));
                        pushCand(&cands, &cand_len, rc.blob_anchors[h0][0], id);
                        pushCand(&cands, &cand_len, rc.blob_anchors[h0][1], id);
                        pushCand(&cands, &cand_len, rc.blob_anchors[h1][0], id);
                        pushCand(&cands, &cand_len, rc.blob_anchors[h1][1], id);
                    }

                    const step_limit = @min((raw_bytes.len * 3) / 5, raw_bytes.len -| 24);
                    for (cands[0..cand_len]) |cand_idx| {
                        const cand_blob = db.blobs.items[cand_idx];
                        if (@as(u16, cand_blob.delta_depth) + 1 + max_desc_depth[id] >= 32) continue;
                        const cand_bytes = db.getBlobByIndexChecked(cand_idx) catch continue;
                        if (cand_bytes.len < 16) continue;
                        if (@max(cand_bytes.len, raw_bytes.len) > @min(cand_bytes.len, raw_bytes.len) * 4) continue;
                        if (!d.RepoDb.hasSampledOverlap(cand_bytes, raw_bytes)) continue;

                        const encoded = try delta_mod.encodeDeltaWithHash(temp, cand_bytes, raw_bytes, db.blobs.items[id].hash);
                        const chain_ok = @as(u64, cand_blob.delta_chain_bytes) + encoded.len <= @max(@as(u64, raw_bytes.len) * 2, 4096);
                        if (encoded.len < step_limit and chain_ok) {
                            const new_depth = cand_blob.delta_depth + 1;
                            db.blobs.items[id].delta_base_idx = cand_idx;
                            db.blobs.items[id].delta_depth = new_depth;
                            db.blobs.items[id].delta_chain_bytes = cand_blob.delta_chain_bytes + @as(u32, @intCast(encoded.len));
                            if (new_depth < 28) d.RepoDb.registerBlobAnchor(rc, @intCast(id), raw_bytes);
                            const out_row = makeBlobRow(@intCast(id), db.blobs.items[id].hash, cand_idx, raw_bytes.len, encoded);
                            if (out_row.stored_size < old_stored_size) blobs_repacked += 1;
                            try insert_blob.stepStruct(&out_row);
                            wrote_delta = true;
                            break;
                        }
                    }
                }

                if (!wrote_delta) {
                    d.RepoDb.registerBlobAnchor(rc, @intCast(id), raw_bytes);
                    const out_row = try makeBlobRowCompressed(temp, @intCast(id), db.blobs.items[id].hash, null, raw_bytes.len, raw_bytes);
                    if (out_row.stored_size < old_stored_size) blobs_repacked += 1;
                    try insert_blob.stepStruct(&out_row);
                }
            }

            if ((id & 4095) == 4095) {
                backing.conn.exec("PRAGMA shrink_memory;") catch {};
                dst_conn.exec("PRAGMA shrink_memory;") catch {};
            }
        }
    }

    // 2. Stream-repack trees (copy existing valid deltas directly; delta-repack excess keyframes)
    {
        const disk_depths = try a.alloc(u16, db.trees.items.len);
        defer a.free(disk_depths);
        const src_t = try backing.conn.prepare("SELECT " ++ sql.columnsCsv(TreeRow) ++ " FROM trees ORDER BY id;");
        defer src_t.close();
        const insert_tree = try dst_conn.prepare(sql.insertSql("trees", TreeRow));
        defer insert_tree.close();

        for (0..db.trees.items.len) |id| {
            defer _ = scratch.reset(.{ .retain_with_limit = 4 * 1024 * 1024 });
            const temp = scratch.allocator();
            if (!try src_t.row()) return error.CorruptDatabase;
            const src_row = try src_t.readStructBorrowed(TreeRow);
            if (src_row.id != id or !sql.binHashEql(src_row.digest, sql.computeRowDigest("tree", src_row))) {
                return error.ChecksumMismatch;
            }
            if (id > 0) {
                if (src_row.base_tree_id) |base| {
                    if (base < id and disk_depths[base] + 1 < d.RepoDb.MAX_TREE_DELTA_DEPTH) {
                        disk_depths[id] = disk_depths[base] + 1;
                        var copy_row = src_row;
                        if (!src_row.entries_json.is_blob and src_row.entries_json.bytes.len >= 512) {
                            if (try delta_mod.tryCompressTreeJson(temp, src_row.entries_json.bytes)) |comp_entries| {
                                copy_row.entries_json = .{ .bytes = comp_entries, .is_blob = true };
                                copy_row.digest = sql.computeRowDigest("tree", copy_row);
                                trees_repacked += 1;
                            }
                        }
                        try insert_tree.stepStruct(&copy_row);
                        continue;
                    }
                }
            }
            const out_row = try encodeTreeRow(&db, temp, @intCast(id), disk_depths, parent_tree_hints);
            if (out_row.base_tree_id != src_row.base_tree_id) trees_repacked += 1;
            try insert_tree.stepStruct(&out_row);

            if (id >= 128) {
                const evict_tid = id - 128;
                if (evict_tid < db.tree_stored.items.len and !db.tree_stored.items[evict_tid].stored) {
                    db.trees.items[evict_tid].deinit(a);
                    db.trees.items[evict_tid] = .{};
                    if (db.tree_deltas.items[evict_tid]) |*td| {
                        td.deinit(a);
                        db.tree_deltas.items[evict_tid] = null;
                    }
                    db.tree_stored.items[evict_tid].stored = true;
                }
            }
            if ((id & 4095) == 4095) {
                backing.conn.exec("PRAGMA shrink_memory;") catch {};
                dst_conn.exec("PRAGMA shrink_memory;") catch {};
            }
        }
    }

    // 3. Stream-copy commits & view tables + repository manifest
    {
        const src_c = try backing.conn.prepare(sql.selectOrderedSql("commits", CommitRow));
        defer src_c.close();
        const dst_c = try dst_conn.prepare(sql.insertSql("commits", CommitRow));
        defer dst_c.close();
        while (try src_c.row()) {
            const crow = try src_c.readStructBorrowed(CommitRow);
            if (!sql.binHashEql(crow.digest, sql.computeRowDigest("commit", crow))) return error.ChecksumMismatch;
            var out_c = crow;
            try dst_c.stepStruct(&out_c);
        }
    }
    inline for (view_specs) |spec| {
        try saveViewTable(dst_conn, a, spec.table, spec.domain, spec.row_type, @field(db, spec.field).items);
    }

    const next_origin: Origin = .{
        .uuid = origin.uuid,
        .generation = try std.math.add(i64, origin.generation, 1),
    };
    const root_hash = try manifest(dst_conn, next_origin, false);
    const repo_stmt = try dst_conn.prepare("INSERT INTO repository(id,uuid,generation,manifest) VALUES(1,?,?,?);");
    defer repo_stmt.close();
    try repo_stmt.hash(1, next_origin.uuid);
    try repo_stmt.int(2, next_origin.generation);
    try repo_stmt.hash(3, root_hash);
    try repo_stmt.done();

    try dst_conn.exec("COMMIT; PRAGMA journal_mode=WAL; PRAGMA wal_checkpoint(TRUNCATE);");
    dst_conn.close();
    dst_closed = true;
    db.deinit();
    db_alive = false;

    // Checkpoint any uncheckpointed frames from `path_wal` into `path` before swapping,
    // so a failure in `rename` never loses committed WAL transactions.
    if (std.Io.Dir.cwd().statFile(io, path_wal, .{})) |_| {
        if (sql.Connection.openRepo(a, path)) |old_conn| {
            old_conn.exec("PRAGMA wal_checkpoint(TRUNCATE);") catch {};
            old_conn.close();
        } else |_| {}
    } else |_| {}

    try std.Io.Dir.cwd().rename(tmp_path, std.Io.Dir.cwd(), path, io);
    tmp_swapped = true;
    std.Io.Dir.cwd().deleteFile(io, path_wal) catch {};
    std.Io.Dir.cwd().deleteFile(io, path_shm) catch {};
    std.Io.Dir.cwd().deleteFile(io, tmp_wal) catch {};
    std.Io.Dir.cwd().deleteFile(io, tmp_shm) catch {};

    const after_st = try std.Io.Dir.cwd().statFile(io, path, .{});
    return .{
        .before_bytes = before_bytes,
        .after_bytes = after_st.size,
        .blobs_repacked = blobs_repacked,
        .trees_repacked = trees_repacked,
    };
}

pub const Origin = struct { uuid: Hash, generation: i64 };

pub const BlobEncoding = enum {
    raw,
    zvcz,
    zdl1_delta,
    zdz1_delta,
};

fn isDeltaEncoding(enc: BlobEncoding) bool {
    return enc == .zdl1_delta or enc == .zdz1_delta;
}

fn decodeTreeEntriesJson(temp: A, payload: sql.SqlPayload) ![]const u8 {
    if (!payload.is_blob) return payload.bytes;
    return delta_mod.decompressTreeJson(temp, payload.bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.CorruptDatabase,
    };
}

pub const StoredBlob = struct {
    hash: Hash,
    base: ?u32,
    raw_size: u64,
    payload: []u8,

    pub fn deinit(self: *StoredBlob, a: A) void {
        a.free(self.payload);
    }
};

const BlobHeaderRow = struct {
    id: u32,
    hash: sql.BinHash,
    delta_base_id: ?u32,
    raw_size: u64,
    stored_size: u64,
    encoding: BlobEncoding,
    digest: sql.BinHash,
};

const BlobFullRow = struct {
    id: u32,
    hash: sql.BinHash,
    delta_base_id: ?u32,
    raw_size: u64,
    stored_size: u64,
    encoding: BlobEncoding,
    digest: sql.BinHash,
    content: sql.SqlPayload,
};

const SpoolBlobRow = struct {
    id: u32,
    hash: sql.SqlPayload,
    delta_base_id: ?u32,
    raw_size: u64,
    content: sql.SqlPayload,
};

const TreeExistingRow = struct {
    hash: sql.BinHash,
    base_tree_id: ?u32,
};

const TreeHeaderRow = struct {
    id: u32,
    hash: sql.BinHash,
    base_tree_id: ?u32,
    has_conflicts: bool,
    entry_count: u32,
    delete_count: u32,
    digest: sql.BinHash,
};

const TreeRow = struct {
    id: u32,
    hash: sql.BinHash,
    base_tree_id: ?u32,
    has_conflicts: bool,
    entry_count: u32,
    delete_count: u32,
    digest: sql.BinHash,
    entries_json: sql.SqlPayload,
    deletes_json: []const u8,
};

const CommitIdentity = struct {
    id: u32,
    parent1: ?u32,
    parent2: ?u32,
    root_tree_id: u32,
    author: []const u8,
    message: []const u8,
    timestamp_sec: i64,
    tz_offset_min: i16,
};

const CommitRow = struct {
    id: u32,
    hash: sql.BinHash,
    parent1: ?u32,
    parent2: ?u32,
    root_tree_id: u32,
    timestamp_sec: i64,
    tz_offset_min: i16,
    digest: sql.BinHash,
    author: []const u8,
    message: []const u8,
};

const BranchRow = struct {
    id: u32,
    head_commit: u32,
    digest: sql.BinHash,
    name: []const u8,
};

const WorktreeRow = struct {
    id: u32,
    branch_id: u32,
    working_tree_id: u32,
    is_dirty: bool,
    is_open: bool,
    digest: sql.BinHash,
    name: []const u8,
    fs_path: []const u8,
};

const DraftRow = struct {
    id: u32,
    worktree_id: u32,
    branch_id: u32,
    tree_id: u32,
    digest: sql.BinHash,
};

const TagRow = struct {
    id: u32,
    target_commit: u32,
    digest: sql.BinHash,
    name: []const u8,
};

const RemoteRow = struct {
    id: u32,
    digest: sql.BinHash,
    name: []const u8,
    url: []const u8,
};

const ConfigRow = struct {
    id: u32,
    digest: sql.BinHash,
    key: []const u8,
    value: []const u8,
};

const StatCacheRow = struct {
    id: u32,
    worktree_id: u32,
    mtime_ns: i64,
    size_bytes: u64,
    hash: sql.BinHash,
    verified_stable: bool,
    digest: sql.BinHash,
    path: []const u8,
};

const OplogRow = struct {
    id: u32,
    digest: sql.BinHash,
    command: []const u8,
    snapshot_json: []const u8,
};

const JsonTerm = struct {
    hash: sql.JsonHexHash,
    coeff: i32,
};

const JsonTreeEntry = struct {
    path: sql.JsonBytes,
    mode: d.FileMode,
    blob: ?sql.JsonHexHash = null,
    terms: ?[]const JsonTerm = null,
};

const JsonBranch = struct {
    id: u32,
    name: sql.JsonBytes,
    head_commit: u32,
};

const JsonWorktree = struct {
    id: u32,
    name: sql.JsonBytes,
    fs_path: sql.JsonBytes,
    branch_id: u32,
    working_tree_id: u32,
    is_dirty: bool,
    is_open: bool,
};

const JsonDraft = struct {
    worktree_id: u32,
    branch_id: u32,
    tree_id: u32,
};

const JsonTag = struct {
    name: sql.JsonBytes,
    target_commit: u32,
};

const JsonRemote = struct {
    name: sql.JsonBytes,
    path: sql.JsonBytes,
};

const JsonSnapshot = struct {
    branches: []const JsonBranch,
    worktrees: []const JsonWorktree,
    drafts: []const JsonDraft,
    tags: []const JsonTag,
    remotes: []const JsonRemote,
};

const ViewSpec = struct {
    table: []const u8,
    domain: []const u8,
    field: []const u8,
    row_type: type,
};

const view_specs = [_]ViewSpec{
    .{ .table = "branches", .domain = "branch", .field = "branches", .row_type = BranchRow },
    .{ .table = "worktrees", .domain = "worktree", .field = "worktrees", .row_type = WorktreeRow },
    .{ .table = "drafts", .domain = "draft", .field = "drafts", .row_type = DraftRow },
    .{ .table = "tags", .domain = "tag", .field = "tags", .row_type = TagRow },
    .{ .table = "remotes", .domain = "remote", .field = "remotes", .row_type = RemoteRow },
    .{ .table = "configs", .domain = "config", .field = "configs", .row_type = ConfigRow },
    .{ .table = "stat_cache", .domain = "stat_cache", .field = "stat_cache", .row_type = StatCacheRow },
    .{ .table = "oplog", .domain = "oplog", .field = "oplog", .row_type = OplogRow },
    .{ .table = "redo_stack", .domain = "redo_stack", .field = "redo_stack", .row_type = OplogRow },
};

/// A pinned repository read transaction, or a disposable disk-backed import spool.
pub const BlobBacking = struct {
    conn: sql.Connection,
    query: sql.Stmt,
    put_stmt: ?sql.Stmt = null,
    tree_query: ?sql.Stmt = null,
    is_spool: bool = false,
    cleanup: ?struct { io: std.Io, path: []u8 } = null,

    pub fn deinit(self: *BlobBacking, a: A) void {
        if (self.tree_query) |tq| tq.close();
        if (self.put_stmt) |put| put.close();
        self.query.close();
        self.conn.close();
        if (self.cleanup) |temp| {
            std.Io.Dir.cwd().deleteFile(temp.io, temp.path) catch {};
            a.free(temp.path);
        }
        a.destroy(self);
    }

    pub fn readStored(self: *BlobBacking, a: A, id: u32) !StoredBlob {
        try self.query.int(1, id);
        defer self.query.resetRebind() catch {};
        if (!try self.query.row()) return error.MissingArtifactBlob;
        if (self.is_spool) {
            const row = try self.query.readStructBorrowed(SpoolBlobRow);
            if (row.id != id or row.hash.bytes.len != 32) return error.CorruptDatabase;
            return .{
                .hash = row.hash.bytes[0..32].*,
                .base = row.delta_base_id,
                .raw_size = row.raw_size,
                .payload = try a.dupe(u8, row.content.bytes),
            };
        }
        const row = try self.query.readStructBorrowed(BlobFullRow);
        if (row.id != id or !sql.binHashEql(row.digest, sql.computeRowDigest("blob", row))) return error.ChecksumMismatch;
        if (isDeltaEncoding(row.encoding) != (row.delta_base_id != null)) return error.CorruptDatabase;
        if (row.stored_size != row.content.bytes.len) return error.CorruptDatabase;
        if (row.encoding == .zvcz) {
            if (row.stored_size > row.raw_size or row.raw_size > 256 * 1024 * 1024) return error.CorruptDatabase;
            if (row.content.bytes.len < 4 or !std.mem.eql(u8, row.content.bytes[0..4], delta_mod.RAW_ZLIB_MAGIC)) {
                return error.CorruptDatabase;
            }
            const raw_buf = try a.alloc(u8, @intCast(row.raw_size));
            errdefer a.free(raw_buf);
            delta_mod.zlibDecompressExact(raw_buf, row.content.bytes[4..]) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptDatabase,
            };
            return .{
                .hash = row.hash.bytes,
                .base = null,
                .raw_size = row.raw_size,
                .payload = raw_buf,
            };
        }
        if (row.encoding == .raw and row.stored_size != row.raw_size) return error.CorruptDatabase;
        return .{
            .hash = row.hash.bytes,
            .base = row.delta_base_id,
            .raw_size = row.raw_size,
            .payload = try a.dupe(u8, row.content.bytes),
        };
    }

    pub fn copyStoredToInsert(self: *BlobBacking, temp: A, id: u32, expected_key: Hash, insert: sql.Stmt) !void {
        try self.query.int(1, id);
        defer self.query.resetRebind() catch {};
        if (!try self.query.row()) return error.MissingArtifactBlob;
        if (self.is_spool) {
            const row = try self.query.readStructBorrowed(SpoolBlobRow);
            if (row.id != id or row.hash.bytes.len != 32) return error.CorruptDatabase;
            if (!equal(row.hash.bytes[0..32].*, expected_key)) return error.CorruptDatabase;
            const out_row = try makeBlobRowCompressed(temp, id, expected_key, row.delta_base_id, row.raw_size, row.content.bytes);
            try insert.stepStruct(&out_row);
        } else {
            const row = try self.query.readStructBorrowed(BlobFullRow);
            if (row.id != id or !sql.binHashEql(row.digest, sql.computeRowDigest("blob", row))) return error.ChecksumMismatch;
            if (isDeltaEncoding(row.encoding) != (row.delta_base_id != null)) return error.CorruptDatabase;
            if (row.stored_size != row.content.bytes.len) return error.CorruptDatabase;
            if (!equal(row.hash.bytes, expected_key)) return error.CorruptDatabase;
            var out_row = row;
            try insert.stepStruct(&out_row);
        }
    }

    fn readChain(self: *BlobBacking, a: A, db_opt: ?*const d.RepoDb, id: u32) ![]u8 {
        var steps: [32]StoredBlob = undefined;
        var step_count: usize = 0;
        errdefer for (steps[0..step_count]) |*s| s.deinit(a);

        var base_owned: ?[]u8 = null;
        errdefer if (base_owned) |bo| a.free(bo);
        var base_borrowed: []const u8 = &.{};

        var curr: u32 = id;
        while (true) {
            if (db_opt) |db| {
                if (curr >= db.blobs.items.len) return error.MissingArtifactBlob;
                if (curr != id) {
                    if (!db.blobs.items[curr].stored) {
                        base_borrowed = try db.getBlobByIndexChecked(curr);
                        break;
                    }
                    if (db.peekCachedBlob(curr)) |cached| {
                        base_borrowed = cached;
                        break;
                    }
                }
            }
            var stored = try self.readStored(a, curr);
            if (db_opt) |db| {
                if (!equal(stored.hash, db.blobs.items[curr].hash)) {
                    stored.deinit(a);
                    return error.CorruptBlobHash;
                }
            }
            if (stored.base) |next_base| {
                if (next_base >= curr or step_count >= 32) {
                    stored.deinit(a);
                    return error.CorruptDatabase;
                }
                steps[step_count] = stored;
                step_count += 1;
                curr = next_base;
                continue;
            }
            if (stored.payload.len != stored.raw_size) {
                stored.deinit(a);
                return error.CorruptBlobHash;
            }
            if (step_count == 0) {
                if (!equal(hash(stored.payload), stored.hash)) {
                    stored.deinit(a);
                    return error.CorruptBlobHash;
                }
                return stored.payload;
            }
            base_owned = stored.payload;
            base_borrowed = stored.payload;
            break;
        }

        var current_owned: ?[]u8 = null;
        errdefer if (current_owned) |co| a.free(co);
        var cur_base: []const u8 = base_borrowed;

        while (step_count > 0) {
            step_count -= 1;
            var step = steps[step_count];
            const res = delta_mod.applyDeltaUnchecked(a, cur_base, step.payload) catch |err| {
                step.deinit(a);
                return err;
            };
            step.deinit(a);
            if (current_owned) |co| {
                a.free(co);
                current_owned = null;
            } else if (base_owned) |bo| {
                a.free(bo);
                base_owned = null;
            }
            current_owned = res.raw;
            cur_base = res.raw;
            if (res.raw.len != step.raw_size or !equal(res.expected_hash, step.hash)) {
                return error.CorruptBlobHash;
            }
            if (step_count == 0) {
                if (!equal(hash(res.raw), res.expected_hash)) {
                    return error.DeltaHashMismatch;
                }
            }
        }

        const final_raw = current_owned.?;
        current_owned = null;
        return final_raw;
    }

    pub fn readRaw(self: *BlobBacking, a: A, id: u32, depth: u8) ![]u8 {
        if (depth >= 32) return error.CorruptDatabase;
        return self.readChain(a, null, id);
    }

    pub fn readCached(self: *BlobBacking, db: *const d.RepoDb, id: u32) ![]u8 {
        return self.readChain(db.allocator, db, id);
    }

    pub fn hydrateTreeChain(self: *BlobBacking, db: *const d.RepoDb, target_tid: u32) !void {
        const a = db.allocator;
        if (target_tid >= db.tree_stored.items.len or !db.tree_stored.items[target_tid].stored) return;
        const tq = self.tree_query orelse return error.InvalidTreeId;

        var chain: [520]u32 = undefined;
        var chain_len: usize = 0;
        var curr: u32 = target_tid;
        while (curr < db.tree_stored.items.len and db.tree_stored.items[curr].stored) {
            if (chain_len == chain.len) return error.CorruptDatabase;
            chain[chain_len] = curr;
            chain_len += 1;
            if (db.tree_stored.items[curr].base_tid) |base| {
                if (base >= curr) return error.CorruptDatabase;
                curr = base;
            } else break;
        }

        var scratch = std.heap.ArenaAllocator.init(a);
        defer scratch.deinit();

        while (chain_len > 0) {
            chain_len -= 1;
            const step_tid = chain[chain_len];
            if (!db.tree_stored.items[step_tid].stored) continue;

            defer _ = scratch.reset(.{ .retain_with_limit = 2 * 1024 * 1024 });
            const temp = scratch.allocator();

            try tq.int(1, step_tid);
            defer tq.resetRebind() catch {};
            if (!try tq.row()) return error.CorruptDatabase;
            const row = try tq.readStructBorrowed(TreeRow);
            if (row.id != step_tid) return error.CorruptDatabase;
            if (!equal(row.hash.bytes, db.tree_hashes.items[step_tid])) return error.CorruptDatabase;
            if (!std.meta.eql(row.base_tree_id, db.tree_stored.items[step_tid].base_tid)) return error.CorruptDatabase;
            if (!sql.binHashEql(row.digest, sql.computeRowDigest("tree", row))) return error.ChecksumMismatch;

            const entries_bytes = try decodeTreeEntriesJson(temp, row.entries_json);
            const parsed_entries = try parseJsonStrict([]const JsonTreeEntry, temp, entries_bytes);
            const parsed_deletes = try parseJsonStrict([]const sql.JsonBytes, temp, row.deletes_json);
            if (parsed_entries.len != row.entry_count or parsed_deletes.len != row.delete_count) return error.CorruptDatabase;
            if (row.base_tree_id == null and parsed_deletes.len != 0) return error.CorruptDatabase;

            var tree = try buildTreeFromJson(a, parsed_entries);
            errdefer tree.deinit(a);
            if (row.base_tree_id) |base| {
                if (base >= step_tid) return error.CorruptDatabase;
                const deletes = try a.alloc([]u8, parsed_deletes.len);
                var n: usize = 0;
                errdefer {
                    for (deletes[0..n]) |item| a.free(item);
                    a.free(deletes);
                }
                for (parsed_deletes, 0..) |item, di| {
                    if (!algebra.isValidNormalizedPath(item.bytes)) return error.CorruptDatabase;
                    if (di > 0 and std.mem.order(u8, parsed_deletes[di - 1].bytes, item.bytes) != .lt) return error.CorruptDatabase;
                    if (tree.findEntryIndex(item.bytes).found) return error.CorruptDatabase;
                    deletes[n] = try a.dupe(u8, item.bytes);
                    n += 1;
                }
                const depth = db.getTreeDepth(base) + 1;
                if (depth >= d.RepoDb.MAX_TREE_DELTA_DEPTH) return error.CorruptDatabase;
                const upserts = try tree.entries.toOwnedSlice(a);
                db.tree_deltas.items[step_tid] = .{
                    .base_tid = base,
                    .depth = depth,
                    .has_conflicts = row.has_conflicts,
                    .upserts = upserts,
                    .deletes = deletes,
                };
            } else {
                if (!equal(tree.computeTreeHash(), row.hash.bytes)) return error.CorruptDatabase;
                if (tree.hasConflicts() != row.has_conflicts) return error.CorruptDatabase;
                db.trees.items[step_tid] = tree;
                tree = .{};
                db.tree_deltas.items[step_tid] = null;
            }
            db.tree_stored.items[step_tid].stored = false;
        }
    }

    fn isPlainAsciiJsonToken(s: []const u8) bool {
        if (s.len == 0) return false;
        for (s) |ch| {
            if (ch < 0x20 or ch >= 0x7f or ch == '"' or ch == '\\') return false;
        }
        return true;
    }

    fn deltaPathMatchesFilter(path: []const u8, filter: []const u8) bool {
        if (filter.len == 0) return true;
        if (std.mem.eql(u8, path, filter)) return true;
        return path.len > filter.len and std.mem.startsWith(u8, path, filter) and path[filter.len] == '/';
    }

    pub fn storedDeltaTouchesPathFilter(
        self: *BlobBacking,
        a: A,
        tid: u32,
        expected_hash: Hash,
        expected_base: u32,
        path_filter_raw: []const u8,
    ) !bool {
        const tq = self.tree_query orelse return error.InvalidTreeId;
        try tq.int(1, tid);
        defer tq.resetRebind() catch {};
        if (!try tq.row()) return error.CorruptDatabase;
        const row = try tq.readStructBorrowed(TreeRow);
        if (row.id != tid or !equal(row.hash.bytes, expected_hash)) return error.CorruptDatabase;
        if (row.base_tree_id == null or row.base_tree_id.? != expected_base) return error.CorruptDatabase;
        if (!sql.binHashEql(row.digest, sql.computeRowDigest("tree", row))) return error.ChecksumMismatch;

        const filter = std.mem.trim(u8, path_filter_raw, "/");
        if (filter.len == 0) return (row.entry_count > 0 or row.delete_count > 0);

        if (!row.entries_json.is_blob and isPlainAsciiJsonToken(filter)) {
            if (std.mem.indexOf(u8, row.entries_json.bytes, filter) == null and
                std.mem.indexOf(u8, row.deletes_json, filter) == null)
            {
                return false;
            }
        }

        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const temp = arena.allocator();

        if (row.entry_count > 0) {
            const entries_bytes = try decodeTreeEntriesJson(temp, row.entries_json);
            const parsed_entries = try parseJsonStrict([]const JsonTreeEntry, temp, entries_bytes);
            if (parsed_entries.len != row.entry_count) return error.CorruptDatabase;
            for (parsed_entries) |e| {
                if (deltaPathMatchesFilter(e.path.bytes, filter)) return true;
            }
        } else if (row.entries_json.is_blob or !std.mem.eql(u8, row.entries_json.bytes, "[]")) {
            return error.CorruptDatabase;
        }
        if (row.delete_count > 0) {
            const parsed_deletes = try parseJsonStrict([]const sql.JsonBytes, temp, row.deletes_json);
            if (parsed_deletes.len != row.delete_count) return error.CorruptDatabase;
            for (parsed_deletes) |del| {
                if (deltaPathMatchesFilter(del.bytes, filter)) return true;
            }
        } else if (!std.mem.eql(u8, row.deletes_json, "[]")) {
            return error.CorruptDatabase;
        }
        return false;
    }

    pub const PathLookupResult = union(enum) {
        absent,
        conflicted,
        clean: Hash,
    };

    pub fn lookupPathInTree(
        self: *BlobBacking,
        db: *const d.RepoDb,
        tid: u32,
        norm_path: []const u8,
    ) !PathLookupResult {
        const a = db.allocator;
        const plain_token = isPlainAsciiJsonToken(norm_path);
        var curr: u32 = tid;
        var guard: usize = 0;

        while (guard < 520) : (guard += 1) {
            if (curr >= db.trees.items.len) return error.InvalidTreeId;
            if (curr >= db.tree_stored.items.len or !db.tree_stored.items[curr].stored) {
                if (curr < db.tree_deltas.items.len) {
                    if (db.tree_deltas.items[curr]) |td| {
                        // Binary search `td.upserts`
                        {
                            var lo: usize = 0;
                            var hi: usize = td.upserts.len;
                            while (lo < hi) {
                                const mid = lo + (hi - lo) / 2;
                                switch (std.mem.order(u8, td.upserts[mid].path, norm_path)) {
                                    .lt => lo = mid + 1,
                                    .gt => hi = mid,
                                    .eq => {
                                        const sum = td.upserts[mid].sum;
                                        if (sum.getCleanHash()) |ch| return .{ .clean = ch };
                                        if (sum.isAbsentClean()) return .absent;
                                        return .conflicted;
                                    },
                                }
                            }
                        }
                        // Binary search `td.deletes`
                        {
                            var lo: usize = 0;
                            var hi: usize = td.deletes.len;
                            while (lo < hi) {
                                const mid = lo + (hi - lo) / 2;
                                switch (std.mem.order(u8, td.deletes[mid], norm_path)) {
                                    .lt => lo = mid + 1,
                                    .gt => hi = mid,
                                    .eq => return .absent,
                                }
                            }
                        }
                        if (td.base_tid >= curr) return error.CorruptDatabase;
                        curr = td.base_tid;
                        continue;
                    }
                }
                const tree = db.trees.items[curr];
                const sum = tree.getPathSum(norm_path) orelse return .absent;
                if (sum.getCleanHash()) |ch| return .{ .clean = ch };
                if (sum.isAbsentClean()) return .absent;
                return .conflicted;
            }

            if (db.tree_stored.items[curr].base_tid) |base| {
                if (base >= curr) return error.CorruptDatabase;
                const tq = self.tree_query orelse return error.InvalidTreeId;
                try tq.int(1, curr);
                defer tq.resetRebind() catch {};
                if (!try tq.row()) return error.CorruptDatabase;
                const row = try tq.readStructBorrowed(TreeRow);
                if (row.id != curr or !equal(row.hash.bytes, db.tree_hashes.items[curr])) return error.CorruptDatabase;
                if (row.base_tree_id == null or row.base_tree_id.? != base) return error.CorruptDatabase;
                if (!sql.binHashEql(row.digest, sql.computeRowDigest("tree", row))) return error.ChecksumMismatch;

                if (!row.entries_json.is_blob and plain_token and
                    std.mem.indexOf(u8, row.entries_json.bytes, norm_path) == null and
                    std.mem.indexOf(u8, row.deletes_json, norm_path) == null)
                {
                    curr = base;
                    continue;
                }

                var arena = std.heap.ArenaAllocator.init(a);
                defer arena.deinit();
                const temp = arena.allocator();

                if (row.entry_count > 0) {
                    const entries_bytes = try decodeTreeEntriesJson(temp, row.entries_json);
                    const parsed_entries = try parseJsonStrict([]const JsonTreeEntry, temp, entries_bytes);
                    if (parsed_entries.len != row.entry_count) return error.CorruptDatabase;
                    for (parsed_entries) |e| {
                        if (std.mem.eql(u8, e.path.bytes, norm_path)) {
                            if (e.blob) |bh| {
                                if (equal(bh.bytes, d.ABSENT_HASH)) return error.CorruptDatabase;
                                return .{ .clean = bh.bytes };
                            }
                            if (e.terms) |terms| {
                                if (terms.len == 1 and terms[0].coeff == 1) {
                                    if (equal(terms[0].hash.bytes, d.ABSENT_HASH)) return error.CorruptDatabase;
                                    return .{ .clean = terms[0].hash.bytes };
                                }
                            }
                            return .conflicted;
                        }
                    }
                } else if (row.entries_json.is_blob or !std.mem.eql(u8, row.entries_json.bytes, "[]")) {
                    return error.CorruptDatabase;
                }
                if (row.delete_count > 0) {
                    const parsed_deletes = try parseJsonStrict([]const sql.JsonBytes, temp, row.deletes_json);
                    if (parsed_deletes.len != row.delete_count) return error.CorruptDatabase;
                    for (parsed_deletes) |del| {
                        if (std.mem.eql(u8, del.bytes, norm_path)) return .absent;
                    }
                } else if (!std.mem.eql(u8, row.deletes_json, "[]")) {
                    return error.CorruptDatabase;
                }
                curr = base;
                continue;
            }

            // Keyframe root (`base_tid == null`): hydrate once and consult via `getTree`
            const kf = try db.getTree(curr);
            const sum = kf.getPathSum(norm_path) orelse return .absent;
            if (sum.getCleanHash()) |ch| return .{ .clean = ch };
            if (sum.isAbsentClean()) return .absent;
            return .conflicted;
        }
        return error.CorruptDatabase;
    }

    pub const DeltaCleanUpsert = struct {
        path: []const u8,
        clean_hash: ?Hash,
    };

    pub fn readStoredDeltaUpserts(
        self: *BlobBacking,
        arena: A,
        tid: u32,
        expected_hash: Hash,
        expected_base: u32,
    ) ![]const DeltaCleanUpsert {
        const tq = self.tree_query orelse return error.InvalidTreeId;
        try tq.int(1, tid);
        defer tq.resetRebind() catch {};
        if (!try tq.row()) return error.CorruptDatabase;
        const row = try tq.readStructBorrowed(TreeRow);
        if (row.id != tid or !equal(row.hash.bytes, expected_hash)) return error.CorruptDatabase;
        if (row.base_tree_id == null or row.base_tree_id.? != expected_base) return error.CorruptDatabase;
        if (!sql.binHashEql(row.digest, sql.computeRowDigest("tree", row))) return error.ChecksumMismatch;
        if (row.entry_count == 0) {
            if (row.entries_json.is_blob or !std.mem.eql(u8, row.entries_json.bytes, "[]")) return error.CorruptDatabase;
            return &.{};
        }

        const entries_bytes = try decodeTreeEntriesJson(arena, row.entries_json);
        const parsed_entries = try parseJsonStrict([]const JsonTreeEntry, arena, entries_bytes);
        if (parsed_entries.len != row.entry_count) return error.CorruptDatabase;
        const out = try arena.alloc(DeltaCleanUpsert, parsed_entries.len);
        for (parsed_entries, out) |e, *dst| {
            var ch: ?Hash = null;
            if (e.blob) |bh| {
                if (!equal(bh.bytes, d.ABSENT_HASH)) ch = bh.bytes;
            } else if (e.terms) |terms| {
                if (terms.len == 1 and terms[0].coeff == 1 and !equal(terms[0].hash.bytes, d.ABSENT_HASH)) {
                    ch = terms[0].hash.bytes;
                }
            }
            dst.* = .{ .path = e.path.bytes, .clean_hash = ch };
        }
        return out;
    }

    fn readStoredOptionalVerify(self: *BlobBacking, a: A, id: u32, verify_digest: bool) !StoredBlob {
        if (verify_digest or self.is_spool) return self.readStored(a, id);
        try self.query.int(1, id);
        defer self.query.resetRebind() catch {};
        if (!try self.query.row()) return error.MissingArtifactBlob;
        const row = try self.query.readStructBorrowed(BlobFullRow);
        if (row.id != id) return error.CorruptDatabase;
        if (isDeltaEncoding(row.encoding) != (row.delta_base_id != null)) return error.CorruptDatabase;
        if (row.stored_size != row.content.bytes.len) return error.CorruptDatabase;
        if (row.encoding == .zvcz) {
            if (row.stored_size > row.raw_size or row.raw_size > 256 * 1024 * 1024) return error.CorruptDatabase;
            if (row.content.bytes.len < 4 or !std.mem.eql(u8, row.content.bytes[0..4], delta_mod.RAW_ZLIB_MAGIC)) {
                return error.CorruptDatabase;
            }
            const raw_buf = try a.alloc(u8, @intCast(row.raw_size));
            errdefer a.free(raw_buf);
            delta_mod.zlibDecompressExact(raw_buf, row.content.bytes[4..]) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptDatabase,
            };
            return .{
                .hash = row.hash.bytes,
                .base = null,
                .raw_size = row.raw_size,
                .payload = raw_buf,
            };
        }
        if (row.encoding == .raw and row.stored_size != row.raw_size) return error.CorruptDatabase;
        return .{
            .hash = row.hash.bytes,
            .base = row.delta_base_id,
            .raw_size = row.raw_size,
            .payload = try a.dupe(u8, row.content.bytes),
        };
    }
};

/// Traverse all repository blobs in 1-step delta-forest DFS order so every delta blob is decoded
/// directly from its already-decoded parent in memory (at most 32 live blobs on the DFS stack!).
pub fn scanBlobsDfs(
    db: *const d.RepoDb,
    a: A,
    verify_blake3: bool,
    ctx: anytype,
    comptime visitFn: fn (@TypeOf(ctx), u32, []const u8) anyerror!void,
) !void {
    const num_blobs = db.blobs.items.len;
    if (num_blobs == 0) return;

    const none = std.math.maxInt(u32);
    const first_child = try a.alloc(u32, num_blobs);
    defer a.free(first_child);
    @memset(first_child, none);
    const next_sibling = try a.alloc(u32, num_blobs);
    defer a.free(next_sibling);
    @memset(next_sibling, none);

    // Link children in reverse so `first_child` visits siblings in ascending `id` order
    {
        var i: usize = num_blobs;
        while (i > 0) {
            i -= 1;
            if (db.blobs.items[i].delta_base_idx) |base| {
                if (base >= i) return error.CorruptDatabase;
                next_sibling[i] = first_child[base];
                first_child[base] = @intCast(i);
            }
        }
    }

    const backing_opt: ?*BlobBacking = if (db.runtime_cache) |rc| rc.blob_backing else null;

    const DfsFrame = struct {
        idx: u32,
        next_child: u32,
        bytes: []const u8,
        owned_buf: ?[]u8,
    };
    var stack: [33]DfsFrame = undefined;
    var stack_len: usize = 0;
    defer {
        for (stack[0..stack_len]) |f| {
            if (f.owned_buf) |ob| a.free(ob);
        }
    }

    var visited_blobs: usize = 0;
    for (0..num_blobs) |root_usize| {
        const root_idx: u32 = @intCast(root_usize);
        const root_blob = db.blobs.items[root_idx];
        if (root_blob.delta_base_idx != null) continue;

        var root_owned: ?[]u8 = null;
        errdefer if (root_owned) |ro| a.free(ro);
        const root_bytes: []const u8 = if (root_blob.stored) blk: {
            const backing = backing_opt orelse return error.MissingArtifactBlob;
            var stored = try backing.readStoredOptionalVerify(a, root_idx, verify_blake3);
            errdefer stored.deinit(a);
            if (stored.base != null or !equal(stored.hash, root_blob.hash)) return error.CorruptBlobHash;
            if (stored.payload.len != stored.raw_size) return error.CorruptBlobHash;
            if (verify_blake3 and !equal(hash(stored.payload), root_blob.hash)) return error.CorruptBlobHash;
            const p = stored.payload;
            root_owned = p;
            break :blk p;
        } else blk: {
            if (verify_blake3 and !equal(hash(root_blob.bytes), root_blob.hash)) return error.CorruptBlobHash;
            break :blk root_blob.bytes;
        };

        try visitFn(ctx, root_idx, root_bytes);

        if (first_child[root_idx] == none) {
            if (root_owned) |ro| a.free(ro);
            continue;
        }

        stack[0] = .{
            .idx = root_idx,
            .next_child = first_child[root_idx],
            .bytes = root_bytes,
            .owned_buf = root_owned,
        };
        root_owned = null;
        stack_len = 1;

        while (stack_len > 0) {
            const top = &stack[stack_len - 1];
            const child_idx = top.next_child;
            if (child_idx == none) {
                if (top.owned_buf) |ob| a.free(ob);
                stack_len -= 1;
                continue;
            }
            top.next_child = next_sibling[child_idx];
            if (stack_len >= 32) return error.CorruptDatabase;

            const child_blob = db.blobs.items[child_idx];
            const child_owned: []u8 = if (child_blob.stored) blk_c: {
                const backing = backing_opt orelse return error.MissingArtifactBlob;
                var stored = try backing.readStoredOptionalVerify(a, child_idx, verify_blake3);
                defer stored.deinit(a);
                if (stored.base == null or stored.base.? != top.idx or !equal(stored.hash, child_blob.hash)) {
                    return error.CorruptDatabase;
                }
                const res = try delta_mod.applyDeltaUnchecked(a, top.bytes, stored.payload);
                errdefer a.free(res.raw);
                if (res.raw.len != stored.raw_size or !equal(res.expected_hash, child_blob.hash)) {
                    return error.CorruptBlobHash;
                }
                if (verify_blake3 and !equal(hash(res.raw), child_blob.hash)) {
                    return error.DeltaHashMismatch;
                }
                break :blk_c res.raw;
            } else blk_mem: {
                const raw = try delta_mod.applyDelta(a, top.bytes, child_blob.delta_bytes);
                errdefer a.free(raw);
                if (verify_blake3 and !equal(hash(raw), child_blob.hash)) {
                    return error.DeltaHashMismatch;
                }
                break :blk_mem raw;
            };

            visitFn(ctx, child_idx, child_owned) catch |err| {
                a.free(child_owned);
                return err;
            };

            if (first_child[child_idx] == none) {
                a.free(child_owned);
            } else {
                stack[stack_len] = .{
                    .idx = child_idx,
                    .next_child = first_child[child_idx],
                    .bytes = child_owned,
                    .owned_buf = child_owned,
                };
                stack_len += 1;
            }
            visited_blobs += 1;
            if ((visited_blobs & 4095) == 4095) {
                if (backing_opt) |b| b.conn.exec("PRAGMA shrink_memory;") catch {};
            }
        }

        visited_blobs += 1;
        if ((visited_blobs & 4095) == 4095) {
            if (backing_opt) |b| b.conn.exec("PRAGMA shrink_memory;") catch {};
        }
    }
}

/// Imported blob bodies spill when the RAM nursery exceeds budget; their IDs/hashes stay in memory.
/// The spool is disposable and never serves as the durable repository database.
pub fn beginImportSpool(db: *d.RepoDb, io: std.Io, directory: []const u8) !void {
    const a = db.allocator;
    const cache = db.runtime_cache orelse return error.CorruptDatabase;
    if (cache.blob_backing != null) return; // Existing snapshots already have a backing store.
    var random: [16]u8 = undefined;
    try io.randomSecure(&random);
    const path = try std.fmt.allocPrint(a, "{s}/import-{s}.sqlite", .{ directory, std.fmt.bytesToHex(random, .lower) });
    errdefer a.free(path);
    const file = try std.Io.Dir.cwd().createFile(io, path, .{ .exclusive = true, .permissions = .fromMode(0o600) });
    file.close(io);
    errdefer std.Io.Dir.cwd().deleteFile(io, path) catch {};
    const conn = try sql.Connection.openRepo(a, path);
    errdefer conn.close();
    try conn.exec(
        \\PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-16384;
        \\CREATE TABLE blobs(id INTEGER PRIMARY KEY,hash BLOB NOT NULL,delta_base_id INTEGER,raw_size INTEGER NOT NULL,content BLOB NOT NULL);
        \\BEGIN;
    );
    const query = try conn.preparePersistent("SELECT " ++ sql.columnsCsv(SpoolBlobRow) ++ " FROM blobs WHERE id=?;");
    errdefer query.close();
    const put_stmt = try conn.preparePersistent(sql.upsertSql("blobs", SpoolBlobRow));
    errdefer put_stmt.close();
    const backing = try a.create(BlobBacking);
    backing.* = .{
        .conn = conn,
        .query = query,
        .put_stmt = put_stmt,
        .is_spool = true,
        .cleanup = .{ .io = io, .path = path },
    };
    cache.blob_backing = backing;
}

fn makeBlobRow(id: u32, blob_hash: Hash, base: ?u32, raw_size: u64, payload: []const u8) BlobFullRow {
    const encoding: BlobEncoding = if (base != null) blk: {
        if (payload.len >= 4 and std.mem.eql(u8, payload[0..4], delta_mod.DELTA_ZLIB_MAGIC)) break :blk .zdz1_delta;
        break :blk .zdl1_delta;
    } else .raw;
    var row: BlobFullRow = .{
        .id = id,
        .hash = sql.BinHash.from(blob_hash),
        .delta_base_id = base,
        .raw_size = raw_size,
        .stored_size = payload.len,
        .encoding = encoding,
        .digest = undefined,
        .content = .{
            .bytes = payload,
            .is_blob = isDeltaEncoding(encoding) or !sql.isSqlTextSafe(payload),
        },
    };
    row.digest = sql.computeRowDigest("blob", row);
    return row;
}

fn makeBlobRowCompressed(temp: A, id: u32, blob_hash: Hash, base: ?u32, raw_size: u64, payload: []const u8) !BlobFullRow {
    if (base == null and payload.len >= 128) {
        if (try delta_mod.tryZlibCompressWithMagic(temp, delta_mod.RAW_ZLIB_MAGIC, payload)) |compressed| {
            var row: BlobFullRow = .{
                .id = id,
                .hash = sql.BinHash.from(blob_hash),
                .delta_base_id = null,
                .raw_size = raw_size,
                .stored_size = compressed.len,
                .encoding = .zvcz,
                .digest = undefined,
                .content = .{ .bytes = compressed, .is_blob = true },
            };
            row.digest = sql.computeRowDigest("blob", row);
            return row;
        }
    }
    return makeBlobRow(id, blob_hash, base, raw_size, payload);
}

pub fn spillBlobByIndex(db: *d.RepoDb, id: u32) !void {
    const rc = db.runtime_cache orelse return;
    const backing = rc.blob_backing orelse return;
    if (backing.cleanup == null) return; // A repository snapshot is immutable.
    if (id >= db.blobs.items.len) return error.MissingArtifactBlob;
    const blob = &db.blobs.items[id];
    if (blob.stored) return;
    const payload = if (blob.delta_base_idx != null) blob.delta_bytes else blob.bytes;
    const raw_size: u64 = if (blob.delta_base_idx != null) blk: {
        if (blob.delta_bytes.len < 8) return error.CorruptDatabase;
        break :blk std.mem.readInt(u32, blob.delta_bytes[4..8], .little);
    } else blob.bytes.len;
    if (backing.is_spool) {
        const row: SpoolBlobRow = .{
            .id = id,
            .hash = .{ .bytes = &blob.hash, .is_blob = true },
            .delta_base_id = blob.delta_base_idx,
            .raw_size = raw_size,
            .content = .{ .bytes = payload, .is_blob = true },
        };
        const put = backing.put_stmt orelse return error.CorruptDatabase;
        try put.stepStruct(&row);
    } else {
        var scratch = std.heap.ArenaAllocator.init(db.allocator);
        defer scratch.deinit();
        const row = try makeBlobRowCompressed(scratch.allocator(), id, blob.hash, blob.delta_base_idx, raw_size, payload);
        const put = try backing.conn.prepare(sql.upsertSql("blobs", BlobFullRow));
        defer put.close();
        try put.stepStruct(&row);
    }
    rc.spool_live_bytes -|= blob.bytes.len + blob.delta_bytes.len;
    blob.deinit(db.allocator);
    blob.bytes = &.{};
    blob.delta_bytes = &.{};
    blob.stored = true;
}

pub fn spillBlob(db: *d.RepoDb, blob_hash: Hash) !void {
    const rc = db.runtime_cache orelse return;
    if (rc.blob_backing == null) return;
    const id = db.lookupBlobIndex(blob_hash) orelse return error.MissingArtifactBlob;
    try spillBlobByIndex(db, id);
}

/// Evict unspilled blobs to the disposable SQLite spool when RAM nursery exceeds `max_bytes`.
pub fn maybeSpillImportNursery(db: *d.RepoDb, max_bytes: usize) !void {
    const rc = db.runtime_cache orelse return;
    const backing = rc.blob_backing orelse return;
    if (backing.cleanup == null) return;
    if (rc.spool_live_bytes <= max_bytes) return;
    while (rc.spool_live_bytes > max_bytes and rc.spool_evict_cursor < db.blobs.items.len) {
        const idx = rc.spool_evict_cursor;
        rc.spool_evict_cursor += 1;
        try spillBlobByIndex(db, idx);
    }
    backing.conn.exec("PRAGMA shrink_memory;") catch {};
}

/// Spill all remaining unspilled blobs to the disposable spool at end of import.
pub fn flushImportSpool(db: *d.RepoDb) !void {
    const rc = db.runtime_cache orelse return;
    const backing = rc.blob_backing orelse return;
    if (backing.cleanup == null) return;
    for (0..db.blobs.items.len) |idx| {
        if (!db.blobs.items[idx].stored) {
            try spillBlobByIndex(db, @intCast(idx));
        }
    }
    rc.spool_evict_cursor = @intCast(db.blobs.items.len);
    rc.spool_live_bytes = 0;
    backing.conn.exec("PRAGMA shrink_memory;") catch {};
}

/// Restore just the current raw target for path-directed delta compression.
pub fn hydrateImportTargetByIndex(db: *d.RepoDb, id: u32) !void {
    const rc = db.runtime_cache orelse return;
    const backing = rc.blob_backing orelse return;
    if (backing.cleanup == null) return;
    if (id >= db.blobs.items.len) return;
    const blob = &db.blobs.items[id];
    if (!blob.stored or blob.delta_base_idx != null or blob.is_anchor_base) return;
    blob.bytes = try backing.readRaw(db.allocator, id, 0);
    blob.stored = false;
    rc.spool_live_bytes += blob.bytes.len;
    rc.spool_evict_cursor = @min(rc.spool_evict_cursor, id);
}

pub fn hydrateImportTarget(db: *d.RepoDb, blob_hash: Hash) !void {
    const id = db.lookupBlobIndex(blob_hash) orelse return;
    try hydrateImportTargetByIndex(db, id);
}

pub fn writeSnapshotStoredBlob(backing: *BlobBacking, a: A, id: usize, depths: []u8, sink: anytype) !void {
    var stored = try backing.readStored(a, @intCast(id));
    defer stored.deinit(a);
    if (stored.base) |base| {
        if (base >= id or depths[base] + 1 >= 32) return error.CorruptDatabase;
        depths[id] = depths[base] + 1;
        try sink.writeByte(1);
        try sink.writeU32(base);
    } else try sink.writeByte(0);
    try sink.writeSlice(stored.payload);
}

/// Page-copy first; subsequent saves change clone metadata without rewriting history.
pub fn copyRepository(a: A, io: std.Io, source_path: []const u8, destination: []const u8) !void {
    const source = try sql.Connection.openRepo(a, source_path);
    defer source.close();
    try validate(source);
    try source.exec("BEGIN;");
    const old = try identity(source); // Pin the exact source snapshot, including WAL.
    _ = old;
    const file = try std.Io.Dir.cwd().createFile(io, destination, .{ .exclusive = true, .permissions = .fromMode(0o600) });
    file.close(io);
    errdefer std.Io.Dir.cwd().deleteFile(io, destination) catch {};
    const target = try sql.Connection.openRepo(a, destination);
    defer target.close();
    try target.copyFrom(source);
    try target.exec("PRAGMA journal_mode=WAL; BEGIN IMMEDIATE;");
    errdefer target.exec("ROLLBACK;") catch {};
    const copied = try identity(target);
    if (!equal(copied.manifest, try manifest(target, copied.origin, true))) return error.ChecksumMismatch;
    var origin: Origin = .{ .uuid = undefined, .generation = 1 };
    try io.randomSecure(&origin.uuid);
    const root = try manifest(target, origin, false);
    const update = try target.prepare("UPDATE repository SET uuid=?,generation=1,manifest=? WHERE id=1;");
    defer update.close();
    try update.hash(1, origin.uuid);
    try update.hash(2, root);
    try update.done();
    try target.exec("COMMIT;");
}

fn hash(bytes: []const u8) Hash {
    return algebra.computeBlake3(bytes);
}

fn equal(a: Hash, b: Hash) bool {
    return std.mem.eql(u8, &a, &b);
}

fn commitIdentityHash(commit: d.CommitRecord) Hash {
    return sql.computeRowDigest("commit_id", CommitIdentity{
        .id = commit.id,
        .parent1 = commit.parent1,
        .parent2 = commit.parent2,
        .root_tree_id = commit.root_tree_id,
        .author = commit.author,
        .message = commit.message,
        .timestamp_sec = commit.timestamp_sec,
        .tz_offset_min = commit.tz_offset_min,
    }).bytes;
}

fn validate(conn: sql.Connection) !void {
    for ([_]struct { query: [:0]const u8, expected: i64 }{
        .{ .query = "PRAGMA application_id;", .expected = application_id },
        .{ .query = "PRAGMA user_version;", .expected = schema_version },
    }) |item| {
        const stmt = try conn.prepare(item.query);
        defer stmt.close();
        if (!try stmt.row() or stmt.getInt(0) != item.expected) return error.InvalidRepositoryDatabase;
    }
}

fn schema(conn: sql.Connection) !void {
    try conn.exec(
        \\PRAGMA application_id=0x5a564352; PRAGMA user_version=3;
        \\CREATE TABLE repository(id INTEGER PRIMARY KEY CHECK(id=1),uuid BLOB NOT NULL CHECK(typeof(uuid)='blob' AND length(uuid)=32),generation INTEGER NOT NULL CHECK(generation>0),manifest BLOB NOT NULL CHECK(typeof(manifest)='blob' AND length(manifest)=32),uuid_hex TEXT GENERATED ALWAYS AS (lower(hex(uuid))) VIRTUAL,manifest_hex TEXT GENERATED ALWAYS AS (lower(hex(manifest))) VIRTUAL);
        \\CREATE TABLE blobs(id INTEGER PRIMARY KEY,hash BLOB NOT NULL UNIQUE CHECK(typeof(hash)='blob' AND length(hash)=32),delta_base_id INTEGER REFERENCES blobs(id),raw_size INTEGER NOT NULL CHECK(raw_size>=0),stored_size INTEGER NOT NULL CHECK(stored_size>=0),encoding TEXT NOT NULL CHECK(encoding IN ('raw','zvcz','zdl1_delta','zdz1_delta')),digest BLOB NOT NULL CHECK(typeof(digest)='blob' AND length(digest)=32),content BLOB NOT NULL);
        \\CREATE TABLE trees(id INTEGER PRIMARY KEY,hash BLOB NOT NULL UNIQUE CHECK(typeof(hash)='blob' AND length(hash)=32),base_tree_id INTEGER REFERENCES trees(id),has_conflicts INTEGER NOT NULL CHECK(has_conflicts IN (0,1)),entry_count INTEGER NOT NULL CHECK(entry_count>=0),delete_count INTEGER NOT NULL CHECK(delete_count>=0),digest BLOB NOT NULL CHECK(typeof(digest)='blob' AND length(digest)=32),entries_json TEXT NOT NULL,deletes_json TEXT NOT NULL);
        \\CREATE TABLE commits(id INTEGER PRIMARY KEY,hash BLOB NOT NULL CHECK(typeof(hash)='blob' AND length(hash)=32),parent1 INTEGER REFERENCES commits(id),parent2 INTEGER REFERENCES commits(id),root_tree_id INTEGER NOT NULL REFERENCES trees(id),timestamp_sec INTEGER NOT NULL,tz_offset_min INTEGER NOT NULL,digest BLOB NOT NULL CHECK(typeof(digest)='blob' AND length(digest)=32),author TEXT NOT NULL,message TEXT NOT NULL,committed_utc TEXT GENERATED ALWAYS AS (datetime(timestamp_sec, 'unixepoch') || ' UTC') VIRTUAL);
        \\CREATE TRIGGER blobs_no_update BEFORE UPDATE ON blobs BEGIN SELECT RAISE(ABORT,'immutable blob'); END;
        \\CREATE TRIGGER blobs_no_delete BEFORE DELETE ON blobs BEGIN SELECT RAISE(ABORT,'immutable blob'); END;
        \\CREATE TRIGGER trees_no_update BEFORE UPDATE ON trees BEGIN SELECT RAISE(ABORT,'immutable tree'); END;
        \\CREATE TRIGGER trees_no_delete BEFORE DELETE ON trees BEGIN SELECT RAISE(ABORT,'immutable tree'); END;
        \\CREATE TRIGGER commits_no_update BEFORE UPDATE ON commits BEGIN SELECT RAISE(ABORT,'immutable commit'); END;
        \\CREATE TRIGGER commits_no_delete BEFORE DELETE ON commits BEGIN SELECT RAISE(ABORT,'immutable commit'); END;
        \\CREATE TABLE branches(id INTEGER PRIMARY KEY CHECK(id>=0),head_commit INTEGER NOT NULL REFERENCES commits(id),digest BLOB NOT NULL CHECK(typeof(digest)='blob' AND length(digest)=32),name TEXT NOT NULL);
        \\CREATE TABLE worktrees(id INTEGER PRIMARY KEY CHECK(id>=0),branch_id INTEGER NOT NULL,working_tree_id INTEGER NOT NULL REFERENCES trees(id),is_dirty INTEGER NOT NULL CHECK(is_dirty IN (0,1)),is_open INTEGER NOT NULL CHECK(is_open IN (0,1)),digest BLOB NOT NULL CHECK(typeof(digest)='blob' AND length(digest)=32),name TEXT NOT NULL,fs_path TEXT NOT NULL);
        \\CREATE TABLE drafts(id INTEGER PRIMARY KEY CHECK(id>=0),worktree_id INTEGER NOT NULL,branch_id INTEGER NOT NULL,tree_id INTEGER NOT NULL REFERENCES trees(id),digest BLOB NOT NULL CHECK(typeof(digest)='blob' AND length(digest)=32));
        \\CREATE TABLE tags(id INTEGER PRIMARY KEY CHECK(id>=0),target_commit INTEGER NOT NULL REFERENCES commits(id),digest BLOB NOT NULL CHECK(typeof(digest)='blob' AND length(digest)=32),name TEXT NOT NULL);
        \\CREATE TABLE remotes(id INTEGER PRIMARY KEY CHECK(id>=0),digest BLOB NOT NULL CHECK(typeof(digest)='blob' AND length(digest)=32),name TEXT NOT NULL,url TEXT NOT NULL);
        \\CREATE TABLE configs(id INTEGER PRIMARY KEY CHECK(id>=0),digest BLOB NOT NULL CHECK(typeof(digest)='blob' AND length(digest)=32),key TEXT NOT NULL,value TEXT NOT NULL);
        \\CREATE TABLE stat_cache(id INTEGER PRIMARY KEY CHECK(id>=0),worktree_id INTEGER NOT NULL,mtime_ns INTEGER NOT NULL,size_bytes INTEGER NOT NULL CHECK(size_bytes>=0),hash BLOB NOT NULL CHECK(typeof(hash)='blob' AND length(hash)=32),verified_stable INTEGER NOT NULL CHECK(verified_stable IN (0,1)),digest BLOB NOT NULL CHECK(typeof(digest)='blob' AND length(digest)=32),path TEXT NOT NULL);
        \\CREATE TABLE oplog(id INTEGER PRIMARY KEY CHECK(id>=0),digest BLOB NOT NULL CHECK(typeof(digest)='blob' AND length(digest)=32),command TEXT NOT NULL,snapshot_json TEXT NOT NULL);
        \\CREATE TABLE redo_stack(id INTEGER PRIMARY KEY CHECK(id>=0),digest BLOB NOT NULL CHECK(typeof(digest)='blob' AND length(digest)=32),command TEXT NOT NULL,snapshot_json TEXT NOT NULL);
        \\CREATE VIEW v_log AS SELECT c.id,lower(hex(substr(c.hash,1,6))) AS short_hash,c.parent1,c.parent2,c.root_tree_id,c.author,c.message,c.committed_utc,c.tz_offset_min,(SELECT group_concat(b.name,', ') FROM branches b WHERE b.head_commit=c.id) AS branches,(SELECT group_concat(t.name,', ') FROM tags t WHERE t.target_commit=c.id) AS tags FROM commits c ORDER BY c.id DESC;
        \\CREATE VIEW v_worktrees AS SELECT w.id,w.name,w.fs_path,b.name AS branch,b.head_commit,w.working_tree_id,w.is_dirty,w.is_open FROM worktrees w LEFT JOIN branches b ON b.id=w.branch_id ORDER BY w.id;
        \\CREATE VIEW v_blobs AS SELECT id,lower(hex(substr(hash,1,6))) AS short_hash,encoding,delta_base_id,raw_size,stored_size,typeof(content) AS content_type FROM blobs ORDER BY id;
        \\CREATE VIEW v_trees AS SELECT id,lower(hex(substr(hash,1,6))) AS short_hash,base_tree_id,has_conflicts,entry_count,delete_count,CASE WHEN typeof(entries_json)='blob' THEN '<ztrz:'||length(entries_json)||'B>' ELSE entries_json END AS entries_preview,deletes_json FROM trees ORDER BY id;
    );
}

fn identity(conn: sql.Connection) !struct { origin: Origin, manifest: Hash } {
    const stmt = try conn.prepare("SELECT uuid,generation,manifest FROM repository WHERE id=1;");
    defer stmt.close();
    if (!try stmt.row() or stmt.getInt(1) <= 0) return error.CorruptDatabase;
    return .{
        .origin = .{ .uuid = try stmt.getBinHash(0), .generation = stmt.getInt(1) },
        .manifest = try stmt.getBinHash(2),
    };
}

fn feed(h: *std.crypto.hash.Blake3, kind: u8, id: i64, digest: Hash) void {
    var number: [8]u8 = undefined;
    std.mem.writeInt(i64, &number, id, .little);
    h.update(&.{kind});
    h.update(&number);
    h.update(&digest);
}

fn initManifestHasher(origin: Origin) std.crypto.hash.Blake3 {
    var h = std.crypto.hash.Blake3.init(.{});
    h.update("ZVCSQL03");
    h.update(&origin.uuid);
    var generation: [8]u8 = undefined;
    std.mem.writeInt(i64, &generation, origin.generation, .little);
    h.update(&generation);
    return h;
}

fn feedManifestTable(
    conn: sql.Connection,
    h: *std.crypto.hash.Blake3,
    kind: u8,
    comptime table: []const u8,
    comptime domain: []const u8,
    comptime Row: type,
    verify_payloads: bool,
) !void {
    if (verify_payloads) {
        const stmt = try conn.prepare(sql.selectOrderedSql(table, Row));
        defer stmt.close();
        var expected: i64 = 0;
        while (try stmt.row()) : (expected += 1) {
            const row = try stmt.readStructBorrowed(Row);
            if (@as(i64, row.id) != expected) return error.CorruptDatabase;
            if (!sql.binHashEql(row.digest, sql.computeRowDigest(domain, row))) return error.ChecksumMismatch;
            feed(h, kind, expected, row.digest.bytes);
        }
    } else {
        const stmt = try conn.prepare("SELECT id,digest FROM " ++ table ++ " ORDER BY id;");
        defer stmt.close();
        var expected: i64 = 0;
        while (try stmt.row()) : (expected += 1) {
            if (stmt.getInt(0) != expected) return error.CorruptDatabase;
            feed(h, kind, expected, try stmt.getBinHash(1));
        }
    }
}

fn manifest(conn: sql.Connection, origin: Origin, verify_payloads: bool) !Hash {
    var h = initManifestHasher(origin);
    try feedManifestTable(conn, &h, 0, "blobs", "blob", BlobFullRow, verify_payloads);
    try feedManifestTable(conn, &h, 1, "trees", "tree", TreeRow, verify_payloads);
    try feedManifestTable(conn, &h, 2, "commits", "commit", CommitRow, verify_payloads);
    inline for (view_specs, 3..) |spec, kind| {
        try feedManifestTable(conn, &h, @intCast(kind), spec.table, spec.domain, spec.row_type, verify_payloads);
    }
    var result: Hash = undefined;
    h.final(&result);
    return result;
}

const EntrySpec = struct { path: []const u8, mode: d.FileMode, terms: []const algebra.Term };
const TreeSpec = struct { hash: Hash, base: ?u32, conflicts: bool, entries: []const EntrySpec, deletes: []const []const u8 };

fn entriesFromTree(a: A, source: []const algebra.PathEntry) ![]EntrySpec {
    const rows = try a.alloc(EntrySpec, source.len);
    for (source, rows) |entry, *row| row.* = .{ .path = entry.path, .mode = entry.mode, .terms = entry.sum.terms.items };
    return rows;
}

fn buildParentTreeHints(a: A, db: *const d.RepoDb) ![]u32 {
    const hints = try a.alloc(u32, db.trees.items.len);
    @memset(hints, std.math.maxInt(u32));
    for (db.commits.items) |c| {
        if (c.parent1) |p1| {
            if (p1 < db.commits.items.len) {
                const ptid = db.commits.items[p1].root_tree_id;
                if (c.root_tree_id < hints.len and ptid < c.root_tree_id and hints[c.root_tree_id] == std.math.maxInt(u32)) {
                    hints[c.root_tree_id] = ptid;
                }
            }
        }
    }
    return hints;
}

fn treeRecord(db: *const d.RepoDb, a: A, id: u32, disk_depths: []const u16, parent_tree_hints: []const u32) !TreeSpec {
    if (id > 0 and id < db.tree_deltas.items.len) {
        if (db.tree_deltas.items[id]) |td| {
            if (td.base_tid < id and disk_depths[td.base_tid] + 1 < d.RepoDb.MAX_TREE_DELTA_DEPTH) {
                return .{
                    .hash = try db.getTreeHash(id),
                    .base = td.base_tid,
                    .conflicts = td.has_conflicts,
                    .entries = try entriesFromTree(a, td.upserts),
                    .deletes = td.deletes,
                };
            }
        }
    }
    // Fixed keyframes bound disk delta chains independently of the memory cache.
    const current = try db.getTree(id);
    const full: TreeSpec = .{
        .hash = try db.getTreeHash(id),
        .base = null,
        .conflicts = current.hasConflicts(),
        .entries = try entriesFromTree(a, current.entries.items),
        .deletes = &.{},
    };
    if (id == 0) return full;
    const cand_base: ?u32 = blk: {
        if (id < parent_tree_hints.len) {
            const ptid = parent_tree_hints[id];
            if (ptid < id and disk_depths[ptid] + 1 < d.RepoDb.MAX_TREE_DELTA_DEPTH) {
                break :blk ptid;
            }
        }
        if (disk_depths[id - 1] + 1 < d.RepoDb.MAX_TREE_DELTA_DEPTH) break :blk id - 1;
        break :blk null;
    };
    const base_tid = cand_base orelse return full;
    const base = try db.getTree(base_tid);
    var upserts: std.ArrayList(EntrySpec) = .empty;
    var deletes: std.ArrayList([]const u8) = .empty;
    for (current.entries.items) |entry| {
        const loc = base.findEntryIndex(entry.path);
        if (loc.found) {
            const old = base.entries.items[loc.index];
            if (old.mode == entry.mode and old.sum.eql(entry.sum)) continue;
        }
        try upserts.append(a, .{ .path = entry.path, .mode = entry.mode, .terms = entry.sum.terms.items });
    }
    for (base.entries.items) |entry| {
        if (!current.findEntryIndex(entry.path).found) try deletes.append(a, entry.path);
    }
    if ((upserts.items.len + deletes.items.len) * 2 >= current.entries.items.len) return full;
    return .{ .hash = full.hash, .base = base_tid, .conflicts = full.conflicts, .entries = upserts.items, .deletes = deletes.items };
}

fn encodeTreeRow(db: *const d.RepoDb, temp: A, id: u32, disk_depths: []u16, parent_tree_hints: []const u32) !TreeRow {
    const spec = try treeRecord(db, temp, id, disk_depths, parent_tree_hints);
    disk_depths[id] = if (spec.base) |b| disk_depths[b] + 1 else 0;
    const json_entries = try temp.alloc(JsonTreeEntry, spec.entries.len);
    for (spec.entries, json_entries) |entry, *out| {
        if (entry.terms.len == 1 and entry.terms[0].coeff == 1) {
            out.* = .{
                .path = .{ .bytes = entry.path },
                .mode = entry.mode,
                .blob = .{ .bytes = entry.terms[0].hash },
                .terms = null,
            };
        } else {
            const terms = try temp.alloc(JsonTerm, entry.terms.len);
            for (entry.terms, terms) |t, *tout| tout.* = .{ .hash = .{ .bytes = t.hash }, .coeff = t.coeff };
            out.* = .{
                .path = .{ .bytes = entry.path },
                .mode = entry.mode,
                .blob = null,
                .terms = terms,
            };
        }
    }
    const json_deletes = try temp.alloc(sql.JsonBytes, spec.deletes.len);
    for (spec.deletes, json_deletes) |del, *out| out.* = .{ .bytes = del };
    const entries_raw = try std.json.Stringify.valueAlloc(temp, json_entries, .{ .emit_null_optional_fields = false });
    const deletes_json = try std.json.Stringify.valueAlloc(temp, json_deletes, .{});
    const entries_payload: sql.SqlPayload = if (try delta_mod.tryCompressTreeJson(temp, entries_raw)) |comp|
        .{ .bytes = comp, .is_blob = true }
    else
        .{ .bytes = entries_raw, .is_blob = false };
    var row: TreeRow = .{
        .id = id,
        .hash = sql.BinHash.from(spec.hash),
        .base_tree_id = spec.base,
        .has_conflicts = spec.conflicts,
        .entry_count = @intCast(spec.entries.len),
        .delete_count = @intCast(spec.deletes.len),
        .digest = undefined,
        .entries_json = entries_payload,
        .deletes_json = deletes_json,
    };
    row.digest = sql.computeRowDigest("tree", row);
    return row;
}

fn saveArtifacts(conn: sql.Connection, db: *const d.RepoDb) !void {
    const a = db.allocator;
    inline for (.{
        .{ .table = "blobs", .row_type = BlobFullRow },
        .{ .table = "trees", .row_type = TreeRow },
        .{ .table = "commits", .row_type = CommitRow },
    }) |spec| {
        const count = @field(db, spec.table).items.len;
        const size = try conn.prepare("SELECT COUNT(*) FROM " ++ spec.table ++ ";");
        defer size.close();
        if (!try size.row() or size.getInt(0) > count) return error.NonMonotonicPersistence;
        const stored: usize = @intCast(size.getInt(0));
        const insert = try conn.prepare(sql.insertSql(spec.table, spec.row_type));
        defer insert.close();
        const disk_depths: []u16 = if (comptime std.mem.eql(u8, spec.table, "trees"))
            try a.alloc(u16, count)
        else
            &.{};
        defer if (comptime std.mem.eql(u8, spec.table, "trees")) a.free(disk_depths);
        const parent_tree_hints: []u32 = if (comptime std.mem.eql(u8, spec.table, "trees"))
            try buildParentTreeHints(a, db)
        else
            &.{};
        defer if (comptime std.mem.eql(u8, spec.table, "trees")) a.free(parent_tree_hints);

        const skip_existing_verify = stored > 512 and
            db.runtime_cache != null and
            db.runtime_cache.?.sqlite_origin != null;
        if (skip_existing_verify) {
            if (comptime std.mem.eql(u8, spec.table, "trees")) {
                const depth_q = try conn.prepare("SELECT id,base_tree_id FROM trees ORDER BY id;");
                defer depth_q.close();
                for (0..stored) |i| {
                    if (!try depth_q.row() or depth_q.getInt(0) != @as(i64, @intCast(i))) return error.ImmutableRecordChanged;
                    const base_opt = try depth_q.readStructBorrowed(struct { id: u32, base_tree_id: ?u32 });
                    disk_depths[i] = if (base_opt.base_tree_id) |b| blk: {
                        if (b >= i) return error.CorruptDatabase;
                        const next_d = std.math.add(u16, disk_depths[b], 1) catch return error.CorruptDatabase;
                        if (next_d >= d.RepoDb.MAX_TREE_DELTA_DEPTH) return error.CorruptDatabase;
                        break :blk next_d;
                    } else 0;
                }
            }
        } else if (stored > 0) {
            const query = if (comptime std.mem.eql(u8, spec.table, "trees"))
                try conn.prepare("SELECT " ++ sql.columnsCsv(TreeExistingRow) ++ " FROM trees ORDER BY id;")
            else
                try conn.prepare("SELECT hash FROM " ++ spec.table ++ " ORDER BY id;");
            defer query.close();
            for (0..stored) |i| {
                const key: Hash = if (comptime std.mem.eql(u8, spec.table, "blobs"))
                    db.blobs.items[i].hash
                else if (comptime std.mem.eql(u8, spec.table, "trees"))
                    try db.getTreeHash(@intCast(i))
                else
                    commitIdentityHash(db.commits.items[i]);
                if (comptime std.mem.eql(u8, spec.table, "trees")) {
                    if (!try query.row()) return error.ImmutableRecordChanged;
                    const existing = try query.readStructBorrowed(TreeExistingRow);
                    if (!equal(key, existing.hash.bytes)) return error.ImmutableRecordChanged;
                    disk_depths[i] = if (existing.base_tree_id) |b| blk: {
                        if (b >= i) return error.CorruptDatabase;
                        break :blk disk_depths[b] + 1;
                    } else 0;
                } else {
                    if (!try query.row() or !equal(key, try query.getBinHash(0))) return error.ImmutableRecordChanged;
                }
            }
        }

        var scratch = std.heap.ArenaAllocator.init(a);
        defer scratch.deinit();
        for (stored..count) |i| {
            defer _ = scratch.reset(.{ .retain_with_limit = 2 * 1024 * 1024 });
            const temp = scratch.allocator();
            const key: Hash = if (comptime std.mem.eql(u8, spec.table, "blobs"))
                db.blobs.items[i].hash
            else if (comptime std.mem.eql(u8, spec.table, "trees"))
                try db.getTreeHash(@intCast(i))
            else
                commitIdentityHash(db.commits.items[i]);
            if (comptime std.mem.eql(u8, spec.table, "blobs")) {
                const blob = db.blobs.items[i];
                if (blob.stored) {
                    const rc_b = db.runtime_cache orelse return error.MissingArtifactBlob;
                    const backing_b = rc_b.blob_backing orelse return error.MissingArtifactBlob;
                    try backing_b.copyStoredToInsert(temp, @intCast(i), key, insert);
                } else if (blob.delta_base_idx != null) {
                    if (!delta_mod.hasValidDeltaMagic(blob.delta_bytes) or
                        !equal(blob.delta_bytes[8..40].*, blob.hash))
                    {
                        return error.CorruptDatabase;
                    }
                    const raw_size: u64 = std.mem.readInt(u32, blob.delta_bytes[4..8], .little);
                    const row = makeBlobRow(@intCast(i), key, blob.delta_base_idx, raw_size, blob.delta_bytes);
                    try insert.stepStruct(&row);
                } else {
                    if (!equal(hash(blob.bytes), blob.hash)) return error.CorruptDatabase;
                    const row = try makeBlobRowCompressed(temp, @intCast(i), key, null, blob.bytes.len, blob.bytes);
                    try insert.stepStruct(&row);
                }
            } else if (comptime std.mem.eql(u8, spec.table, "trees")) {
                const row = try encodeTreeRow(db, temp, @intCast(i), disk_depths, parent_tree_hints);
                try insert.stepStruct(&row);
            } else {
                const commit = db.commits.items[i];
                var row: CommitRow = .{
                    .id = commit.id,
                    .hash = sql.BinHash.from(key),
                    .parent1 = commit.parent1,
                    .parent2 = commit.parent2,
                    .root_tree_id = commit.root_tree_id,
                    .timestamp_sec = commit.timestamp_sec,
                    .tz_offset_min = commit.tz_offset_min,
                    .digest = undefined,
                    .author = commit.author,
                    .message = commit.message,
                };
                row.digest = sql.computeRowDigest("commit", row);
                try insert.stepStruct(&row);
            }
            if ((i & 4095) == 4095) conn.exec("PRAGMA shrink_memory;") catch {};
        }
        if (comptime std.mem.eql(u8, spec.table, "blobs")) {
            if (db.runtime_cache) |rc| {
                if (rc.blob_backing) |backing| backing.conn.exec("PRAGMA shrink_memory;") catch {};
            }
        }
    }
}

fn encodeOplogSnapshotJson(temp: A, op: d.OplogEntry) ![]const u8 {
    const branches = try temp.alloc(JsonBranch, op.branches.items.len);
    for (op.branches.items, branches) |b, *out| out.* = .{ .id = b.id, .name = .{ .bytes = b.name }, .head_commit = b.head_commit };

    const worktrees = try temp.alloc(JsonWorktree, op.worktrees.items.len);
    for (op.worktrees.items, worktrees) |w, *out| out.* = .{
        .id = w.id,
        .name = .{ .bytes = w.name },
        .fs_path = .{ .bytes = w.fs_path },
        .branch_id = w.branch_id,
        .working_tree_id = w.working_tree_id,
        .is_dirty = w.is_dirty,
        .is_open = w.is_open,
    };

    const drafts = try temp.alloc(JsonDraft, op.drafts.items.len);
    for (op.drafts.items, drafts) |dr, *out| out.* = .{ .worktree_id = dr.worktree_id, .branch_id = dr.branch_id, .tree_id = dr.tree_id };

    const tags = try temp.alloc(JsonTag, op.tags.items.len);
    for (op.tags.items, tags) |t, *out| out.* = .{ .name = .{ .bytes = t.name }, .target_commit = t.target_commit };

    const remotes = try temp.alloc(JsonRemote, op.remotes.items.len);
    for (op.remotes.items, remotes) |r, *out| out.* = .{ .name = .{ .bytes = r.name }, .path = .{ .bytes = r.path } };

    return std.json.Stringify.valueAlloc(temp, JsonSnapshot{
        .branches = branches,
        .worktrees = worktrees,
        .drafts = drafts,
        .tags = tags,
        .remotes = remotes,
    }, .{});
}

fn toViewRow(comptime Row: type, temp: A, id: u32, item: anytype) !Row {
    var row: Row = switch (Row) {
        BranchRow => .{ .id = id, .name = item.name, .head_commit = item.head_commit, .digest = undefined },
        WorktreeRow => .{
            .id = id,
            .name = item.name,
            .fs_path = item.fs_path,
            .branch_id = item.branch_id,
            .working_tree_id = item.working_tree_id,
            .is_dirty = item.is_dirty,
            .is_open = item.is_open,
            .digest = undefined,
        },
        DraftRow => .{ .id = id, .worktree_id = item.worktree_id, .branch_id = item.branch_id, .tree_id = item.tree_id, .digest = undefined },
        TagRow => .{ .id = id, .name = item.name, .target_commit = item.target_commit, .digest = undefined },
        RemoteRow => .{ .id = id, .name = item.name, .url = item.path, .digest = undefined },
        ConfigRow => .{ .id = id, .key = item.name, .value = item.path, .digest = undefined },
        StatCacheRow => .{
            .id = id,
            .worktree_id = item.worktree_id,
            .mtime_ns = item.mtime_ns,
            .size_bytes = item.size_bytes,
            .hash = sql.BinHash.from(item.hash),
            .verified_stable = item.verified_stable,
            .digest = undefined,
            .path = item.path,
        },
        OplogRow => .{
            .id = id,
            .digest = undefined,
            .command = item.command_desc,
            .snapshot_json = try encodeOplogSnapshotJson(temp, item),
        },
        else => @compileError("unsupported view row type"),
    };
    _ = &row;
    return row;
}

fn saveViewTable(
    conn: sql.Connection,
    a: A,
    comptime table: []const u8,
    comptime domain: []const u8,
    comptime Row: type,
    rows: anytype,
) !void {
    const query = try conn.prepare("SELECT digest FROM " ++ table ++ " WHERE id=?;");
    defer query.close();
    const put = try conn.prepare(sql.upsertSql(table, Row));
    defer put.close();
    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();
    for (rows, 0..) |item, i| {
        defer _ = scratch.reset(.{ .retain_with_limit = 2 * 1024 * 1024 });
        var row = try toViewRow(Row, scratch.allocator(), @intCast(i), item);
        row.digest = sql.computeRowDigest(domain, row);
        try query.int(1, @intCast(i));
        const unchanged = if (try query.row()) sql.binHashEql(sql.BinHash.from(try query.getBinHash(0)), row.digest) else false;
        try query.resetRebind();
        if (unchanged) continue;
        try put.stepStruct(&row);
    }
    const trim = try conn.prepare("DELETE FROM " ++ table ++ " WHERE id>=?;");
    defer trim.close();
    try trim.int(1, @intCast(rows.len));
    try trim.done();
}

pub fn save(db: *const d.RepoDb, io: std.Io, path: []const u8) !void {
    const cache = db.runtime_cache orelse return error.CorruptDatabase;
    const fresh = blk: {
        const file = std.Io.Dir.cwd().openFile(io, path, .{}) catch |err| switch (err) {
            error.FileNotFound => {
                const created = try std.Io.Dir.cwd().createFile(io, path, .{ .exclusive = true, .permissions = .fromMode(0o600) });
                created.close(io);
                break :blk true;
            },
            else => return err,
        };
        file.close(io);
        break :blk false;
    };
    var committed = false;
    errdefer if (fresh and !committed) {
        std.Io.Dir.cwd().deleteFile(io, path) catch {};
        if (std.fmt.allocPrint(db.allocator, "{s}-wal", .{path})) |wal| {
            defer db.allocator.free(wal);
            std.Io.Dir.cwd().deleteFile(io, wal) catch {};
        } else |_| {}
        if (std.fmt.allocPrint(db.allocator, "{s}-shm", .{path})) |shm| {
            defer db.allocator.free(shm);
            std.Io.Dir.cwd().deleteFile(io, shm) catch {};
        } else |_| {}
    };
    const conn = try sql.Connection.openRepo(db.allocator, path);
    defer conn.close();
    if (fresh) {
        try conn.exec("PRAGMA page_size=8192; PRAGMA journal_mode=WAL; PRAGMA cache_size=-8192;");
    } else {
        try conn.exec("PRAGMA cache_size=-8192;");
        try validate(conn);
    }
    try conn.exec("BEGIN IMMEDIATE;");
    errdefer if (!committed) conn.exec("ROLLBACK;") catch {};
    var origin: Origin = undefined;
    if (fresh) {
        try schema(conn);
        try io.randomSecure(&origin.uuid);
        origin.generation = 1;
    } else {
        const current = try identity(conn);
        const expected = cache.sqlite_origin orelse return error.RepositoryIdentityMismatch;
        if (!equal(expected.uuid, current.origin.uuid)) return error.RepositoryIdentityMismatch;
        if (expected.generation != current.origin.generation) return error.StaleRepository;
        if (!equal(current.manifest, try manifest(conn, current.origin, false))) return error.ChecksumMismatch;
        origin = current.origin;
        origin.generation = try std.math.add(i64, origin.generation, 1);
    }
    try saveArtifacts(conn, db);
    inline for (view_specs) |spec| {
        try saveViewTable(conn, db.allocator, spec.table, spec.domain, spec.row_type, @field(db, spec.field).items);
    }
    const root = try manifest(conn, origin, false);
    const stmt = try conn.prepare("INSERT INTO repository(id,uuid,generation,manifest) VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET generation=excluded.generation,manifest=excluded.manifest;");
    defer stmt.close();
    try stmt.hash(1, origin.uuid);
    try stmt.int(2, origin.generation);
    try stmt.hash(3, root);
    try stmt.done();
    try conn.exec("COMMIT;");
    committed = true;
    cache.sqlite_origin = origin;
}

fn buildTreeFromJson(a: A, rows: []const JsonTreeEntry) !d.TreeManifest {
    var tree: d.TreeManifest = .{};
    errdefer tree.deinit(a);
    try tree.entries.ensureTotalCapacity(a, rows.len);
    for (rows, 0..) |row, i| {
        const path = row.path.bytes;
        if (!algebra.isValidNormalizedPath(path)) return error.CorruptDatabase;
        if (i > 0 and std.mem.order(u8, rows[i - 1].path.bytes, path) != .lt) return error.CorruptDatabase;
        var sum: d.PathSum = .{};
        errdefer sum.deinit(a);
        if (row.blob) |blob_hash| {
            if (row.terms != null) return error.CorruptDatabase;
            if (equal(blob_hash.bytes, d.ABSENT_HASH)) return error.CorruptDatabase;
            try sum.addTermRaw(a, blob_hash.bytes, 1);
        } else if (row.terms) |terms| {
            if (terms.len == 0) return error.CorruptDatabase;
            for (terms, 0..) |term, ti| {
                if (term.coeff == 0 or @abs(term.coeff) > 1000) return error.CorruptDatabase;
                if (ti > 0 and !algebra.hashLessThan({}, terms[ti - 1].hash.bytes, term.hash.bytes)) return error.CorruptDatabase;
                try sum.addTermRaw(a, term.hash.bytes, term.coeff);
            }
        } else return error.CorruptDatabase;
        if (sum.sumCoefficients() != 1 or sum.isAbsentClean()) return error.CorruptDatabase;
        const path_dup = try a.dupe(u8, path);
        const owned = sum;
        sum = .{};
        tree.entries.appendAssumeCapacity(.{
            .path = path_dup,
            .mode = row.mode,
            .sum = owned,
        });
    }
    return tree;
}

fn decodeOplogSnapshot(a: A, command: []const u8, snap: JsonSnapshot, num_commits: usize, num_trees: usize) !d.OplogEntry {
    if (snap.branches.len == 0) return error.CorruptDatabase;
    var op: d.OplogEntry = .{ .command_desc = try a.dupe(u8, command) };
    errdefer op.deinit(a);
    for (snap.branches, 0..) |b, b_idx| {
        if (b.id != b_idx or b.name.bytes.len == 0 or b.head_commit >= num_commits) return error.CorruptDatabase;
        const name = try a.dupe(u8, b.name.bytes);
        errdefer a.free(name);
        try op.branches.append(a, .{ .id = b.id, .name = name, .head_commit = b.head_commit });
    }
    for (snap.worktrees, 0..) |w, w_idx| {
        if (w.id != w_idx or w.branch_id >= snap.branches.len or w.working_tree_id >= num_trees) return error.CorruptDatabase;
        const name = try a.dupe(u8, w.name.bytes);
        errdefer a.free(name);
        const fs_path = try a.dupe(u8, w.fs_path.bytes);
        errdefer a.free(fs_path);
        try op.worktrees.append(a, .{
            .id = w.id,
            .name = name,
            .fs_path = fs_path,
            .branch_id = w.branch_id,
            .working_tree_id = w.working_tree_id,
            .is_dirty = w.is_dirty,
            .is_open = w.is_open,
        });
    }
    for (snap.drafts) |dr| {
        if (dr.worktree_id >= snap.worktrees.len or dr.branch_id >= snap.branches.len or dr.tree_id >= num_trees) {
            return error.CorruptDatabase;
        }
        try op.drafts.append(a, .{ .worktree_id = dr.worktree_id, .branch_id = dr.branch_id, .tree_id = dr.tree_id });
    }
    for (snap.tags) |t| {
        if (t.name.bytes.len == 0 or t.target_commit >= num_commits) return error.CorruptDatabase;
        const name = try a.dupe(u8, t.name.bytes);
        errdefer a.free(name);
        try op.tags.append(a, .{ .name = name, .target_commit = t.target_commit });
    }
    for (snap.remotes) |r| {
        const name = try a.dupe(u8, r.name.bytes);
        errdefer a.free(name);
        const path = try a.dupe(u8, r.path.bytes);
        errdefer a.free(path);
        try op.remotes.append(a, .{ .name = name, .path = path });
    }
    return op;
}

fn parseJsonStrict(comptime T: type, arena: A, bytes: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, arena, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.CorruptDatabase,
    };
}

/// Fuzzing & validation entry point for untrusted SQLite `trees.entries_json` (TEXT or `ZTRZ` BLOB).
pub fn fuzzDecodeTreePayload(a: A, is_blob: bool, payload: []const u8) !d.TreeManifest {
    var arena_inst = std.heap.ArenaAllocator.init(a);
    defer arena_inst.deinit();
    const temp = arena_inst.allocator();
    const raw_json = if (is_blob) try delta_mod.decompressTreeJson(temp, payload) else payload;
    const rows = try parseJsonStrict([]const JsonTreeEntry, temp, raw_json);
    return buildTreeFromJson(a, rows);
}

/// Fuzzing & validation entry point for untrusted SQLite `oplog.snapshot_json`.
pub fn fuzzDecodeOplogSnapshot(
    a: A,
    command: []const u8,
    snapshot_json: []const u8,
    num_commits: usize,
    num_trees: usize,
) !d.OplogEntry {
    var arena_inst = std.heap.ArenaAllocator.init(a);
    defer arena_inst.deinit();
    const snap = try parseJsonStrict(JsonSnapshot, arena_inst.allocator(), snapshot_json);
    return decodeOplogSnapshot(a, command, snap, num_commits, num_trees);
}

pub fn load(a: A, path: []const u8, eager: bool) !d.RepoDb {
    return loadMode(a, path, eager, false);
}

pub fn loadForClone(a: A, path: []const u8) !d.RepoDb {
    // The source's worktrees will be discarded. Materialize only the selected
    // branch head after prepareAsFreshClone has installed the new worktree.
    return loadMode(a, path, false, true);
}

fn loadMode(a: A, path: []const u8, eager: bool, fresh_clone: bool) !d.RepoDb {
    const conn = try sql.Connection.openRepo(a, path);
    var retained = false;
    defer if (!retained) conn.close();
    try validate(conn);
    try conn.exec("BEGIN;");
    errdefer if (!retained) conn.exec("ROLLBACK;") catch {};
    const current = try identity(conn);
    var mh = initManifestHasher(current.origin);
    var db: d.RepoDb = .{ .allocator = a };
    errdefer db.deinit();
    const cache = try a.create(d.RuntimeCache);
    cache.* = .{};
    db.runtime_cache = cache;

    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();

    // 1. Blobs (single-pass local-cell metadata scan + inline manifest feed; content overflow stays lazy)
    {
        const stmt = try conn.prepare(sql.selectOrderedSql("blobs", BlobHeaderRow));
        defer stmt.close();
        while (try stmt.row()) {
            const row = try stmt.readStructBorrowed(BlobHeaderRow);
            const id = db.blobs.items.len;
            if (row.id != id) return error.CorruptDatabase;
            if (isDeltaEncoding(row.encoding) != (row.delta_base_id != null)) return error.CorruptDatabase;
            feed(&mh, 0, @intCast(id), row.digest.bytes);
            var blob: d.ArtifactBlob = .{ .hash = row.hash.bytes, .stored = true };
            if (row.delta_base_id) |base| {
                if (base >= id or db.blobs.items[base].delta_depth >= 31) return error.CorruptDatabase;
                const stored_u32 = std.math.cast(u32, row.stored_size) orelse return error.CorruptDatabase;
                blob.delta_base_idx = base;
                blob.delta_depth = db.blobs.items[base].delta_depth + 1;
                blob.delta_chain_bytes = std.math.add(u32, db.blobs.items[base].delta_chain_bytes, stored_u32) catch return error.CorruptDatabase;
                db.blobs.items[base].is_anchor_base = true;
            }
            try db.blobs.append(a, blob);
        }
    }

    // 2. Trees (single-pass local-cell metadata scan + inline manifest feed; entries_json hydrated lazily)
    {
        const stmt = try conn.prepare(sql.selectOrderedSql("trees", TreeHeaderRow));
        defer stmt.close();
        while (try stmt.row()) {
            const row = try stmt.readStructBorrowed(TreeHeaderRow);
            const id = db.trees.items.len;
            if (row.id != id) return error.CorruptDatabase;
            if (row.base_tree_id == null and row.delete_count != 0) return error.CorruptDatabase;
            feed(&mh, 1, @intCast(id), row.digest.bytes);

            var depth: u16 = 0;
            if (row.base_tree_id) |base| {
                if (base >= id) return error.CorruptDatabase;
                depth = std.math.add(u16, db.tree_stored.items[base].depth, 1) catch return error.CorruptDatabase;
                if (depth >= d.RepoDb.MAX_TREE_DELTA_DEPTH) return error.CorruptDatabase;
            }

            try db.trees.ensureUnusedCapacity(a, 1);
            try db.tree_deltas.ensureUnusedCapacity(a, 1);
            try db.tree_stored.ensureUnusedCapacity(a, 1);
            try db.tree_hashes.ensureUnusedCapacity(a, 1);
            db.trees.appendAssumeCapacity(.{});
            db.tree_deltas.appendAssumeCapacity(null);
            db.tree_stored.appendAssumeCapacity(.{
                .stored = true,
                .base_tid = row.base_tree_id,
                .depth = depth,
                .has_conflicts = row.has_conflicts,
            });
            db.tree_hashes.appendAssumeCapacity(row.hash.bytes);
        }
    }

    // 3. Commits
    {
        const stmt = try conn.prepare(sql.selectOrderedSql("commits", CommitRow));
        defer stmt.close();
        while (try stmt.row()) {
            const row = try stmt.readStructBorrowed(CommitRow);
            const id = db.commits.items.len;
            if (row.id != id) return error.CorruptDatabase;
            if (row.tz_offset_min < -14 * 60 or row.tz_offset_min > 14 * 60) return error.CorruptDatabase;
            _ = std.math.add(i64, row.timestamp_sec, @as(i64, row.tz_offset_min) * 60) catch return error.CorruptDatabase;
            feed(&mh, 2, @intCast(id), row.digest.bytes);
            if (!sql.binHashEql(row.digest, sql.computeRowDigest("commit", row))) return error.ChecksumMismatch;
            const expected_id_hash = sql.computeRowDigest("commit_id", CommitIdentity{
                .id = row.id,
                .parent1 = row.parent1,
                .parent2 = row.parent2,
                .root_tree_id = row.root_tree_id,
                .author = row.author,
                .message = row.message,
                .timestamp_sec = row.timestamp_sec,
                .tz_offset_min = row.tz_offset_min,
            });
            if (!sql.binHashEql(row.hash, sql.BinHash.from(expected_id_hash.bytes))) return error.CorruptDatabase;
            const author = try a.dupe(u8, row.author);
            errdefer a.free(author);
            const message = try a.dupe(u8, row.message);
            errdefer a.free(message);
            try db.commits.append(a, .{
                .id = row.id,
                .parent1 = row.parent1,
                .parent2 = row.parent2,
                .root_tree_id = row.root_tree_id,
                .author = author,
                .message = message,
                .timestamp_sec = row.timestamp_sec,
                .tz_offset_min = row.tz_offset_min,
            });
        }
    }

    // 4. Mutable View Tables
    inline for (view_specs, 3..) |spec, kind| {
        const stmt = try conn.prepare(sql.selectOrderedSql(spec.table, spec.row_type));
        defer stmt.close();
        var expected_id: usize = 0;
        while (try stmt.row()) : (expected_id += 1) {
            const row = try stmt.readStructBorrowed(spec.row_type);
            if (row.id != expected_id) return error.CorruptDatabase;
            if (!sql.binHashEql(row.digest, sql.computeRowDigest(spec.domain, row))) return error.ChecksumMismatch;
            feed(&mh, @intCast(kind), @intCast(expected_id), row.digest.bytes);
            const keep_for_clone = comptime (std.mem.eql(u8, spec.table, "branches") or
                std.mem.eql(u8, spec.table, "worktrees") or
                std.mem.eql(u8, spec.table, "tags"));
            if (fresh_clone and !keep_for_clone) {
                continue;
            }
            switch (spec.row_type) {
                BranchRow => {
                    const name = try a.dupe(u8, row.name);
                    errdefer a.free(name);
                    try db.branches.append(a, .{ .id = row.id, .name = name, .head_commit = row.head_commit });
                },
                WorktreeRow => {
                    const name = try a.dupe(u8, row.name);
                    errdefer a.free(name);
                    const fs_path = try a.dupe(u8, row.fs_path);
                    errdefer a.free(fs_path);
                    try db.worktrees.append(a, .{
                        .id = row.id,
                        .name = name,
                        .fs_path = fs_path,
                        .branch_id = row.branch_id,
                        .working_tree_id = row.working_tree_id,
                        .is_dirty = row.is_dirty,
                        .is_open = row.is_open,
                    });
                },
                DraftRow => try db.drafts.append(a, .{ .worktree_id = row.worktree_id, .branch_id = row.branch_id, .tree_id = row.tree_id }),
                TagRow => {
                    const name = try a.dupe(u8, row.name);
                    errdefer a.free(name);
                    try db.tags.append(a, .{ .name = name, .target_commit = row.target_commit });
                },
                RemoteRow => {
                    const name = try a.dupe(u8, row.name);
                    errdefer a.free(name);
                    const url = try a.dupe(u8, row.url);
                    errdefer a.free(url);
                    try db.remotes.append(a, .{ .name = name, .path = url });
                },
                ConfigRow => {
                    const key = try a.dupe(u8, row.key);
                    errdefer a.free(key);
                    const value = try a.dupe(u8, row.value);
                    errdefer a.free(value);
                    try db.configs.append(a, .{ .name = key, .path = value });
                },
                StatCacheRow => {
                    const sc_path = try a.dupe(u8, row.path);
                    errdefer a.free(sc_path);
                    try db.stat_cache.append(a, .{
                        .worktree_id = row.worktree_id,
                        .path = sc_path,
                        .mtime_ns = row.mtime_ns,
                        .size_bytes = row.size_bytes,
                        .hash = row.hash.bytes,
                        .verified_stable = row.verified_stable,
                    });
                },
                OplogRow => {
                    defer _ = scratch.reset(.{ .retain_with_limit = 2 * 1024 * 1024 });
                    const snap = try parseJsonStrict(JsonSnapshot, scratch.allocator(), row.snapshot_json);
                    var op = try decodeOplogSnapshot(a, row.command, snap, db.commits.items.len, db.trees.items.len);
                    errdefer op.deinit(a);
                    try @field(db, spec.field).append(a, op);
                },
                else => unreachable,
            }
        }
    }

    var computed_manifest: Hash = undefined;
    mh.final(&computed_manifest);
    if (!equal(current.manifest, computed_manifest)) return error.ChecksumMismatch;

    cache.sqlite_origin = current.origin;
    const query = try conn.preparePersistent("SELECT " ++ sql.columnsCsv(BlobFullRow) ++ " FROM blobs WHERE id=?;");
    errdefer if (!retained) query.close();
    const tree_query = try conn.preparePersistent("SELECT " ++ sql.columnsCsv(TreeRow) ++ " FROM trees WHERE id=?;");
    errdefer if (!retained) tree_query.close();
    const backing = try a.create(BlobBacking);
    backing.* = .{ .conn = conn, .query = query, .tree_query = tree_query };
    cache.blob_backing = backing;
    retained = true;
    try db.finalizeSqliteLoad(eager);
    return db;
}

test "SQLite default preserves views, modes and undo; rejects stale and unrelated writers" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/db.vcs", .{tmp.sub_path});
    defer a.free(path);
    var db = try d.RepoDb.initNew(a, "/tmp/sqlite-test");
    defer db.deinit();
    try db.editFileWithMode(0, "script", "echo hi\n", .executable);
    try db.editFileWithMode(0, "link", "script", .symlink);
    _ = try db.commitWorktree(0, "alice", "base");
    try db.editFile(0, "dirty", "keep me");
    _ = try db.switchBranch(0, "side");
    try db.saveToFile(io, path);
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(1024 * 1024));
    defer a.free(bytes);
    try std.testing.expectEqualStrings("SQLite format 3\x00", bytes[0..16]);
    var first = try d.RepoDb.loadFromFile(a, io, path);
    defer first.deinit();
    const committed_tree = try first.getTree(first.commits.items[1].root_tree_id);
    try std.testing.expectEqual(d.FileMode.executable, committed_tree.getPathMode("script").?);
    try std.testing.expectEqual(d.FileMode.symlink, committed_tree.getPathMode("link").?);
    var stale = try d.RepoDb.loadFromFile(a, io, path);
    defer stale.deinit();
    _ = try first.switchBranch(0, "main");
    try std.testing.expectEqualStrings("keep me", first.getBlob((try first.getTree(first.worktrees.items[0].working_tree_id)).getPathSum("dirty").?.getCleanHash().?).?);
    try first.saveToFile(io, path);
    try std.testing.expectError(error.StaleRepository, stale.saveToFile(io, path));
    var unrelated = try d.RepoDb.initNew(a, "/tmp/other");
    defer unrelated.deinit();
    try std.testing.expectError(error.RepositoryIdentityMismatch, unrelated.saveToFile(io, path));
    try std.testing.expect(try first.undo());
    try first.saveToFile(io, path);
    var undone = try d.RepoDb.loadFromFile(a, io, path);
    defer undone.deinit();
    try std.testing.expect(try undone.redo());
    try undone.saveToFile(io, path);
    _ = try undone.verifyIntegrity();
    _ = try compact(a, io, path);
    var compacted = try d.RepoDb.loadFromFile(a, io, path);
    defer compacted.deinit();
    _ = try compacted.verifyIntegrity();
}

test "SQLite immutable artifacts, rollback on failed save, and corruption detection" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/db.vcs", .{tmp.sub_path});
    defer a.free(path);
    var db = try d.RepoDb.initNew(a, "/tmp/sqlite-test");
    defer db.deinit();
    try db.saveToFile(io, path);
    {
        const conn = try sql.Connection.open(a, path);
        defer conn.close();
        try std.testing.expectError(error.SqliteConstraint, conn.exec("DELETE FROM commits;"));
        try std.testing.expectError(error.SqliteConstraint, conn.exec("UPDATE trees SET entries_json='[]';"));
        try conn.exec("CREATE TRIGGER reject_view BEFORE UPDATE ON branches BEGIN SELECT RAISE(ABORT,'injected failure'); END;");
    }
    try db.editFile(0, "new", "new artifact");
    _ = try db.commitWorktree(0, "alice", "new");
    try std.testing.expectError(error.SqliteConstraint, db.saveToFile(io, path));
    var old = try d.RepoDb.loadFromFile(a, io, path);
    defer old.deinit();
    try std.testing.expectEqual(@as(usize, 1), old.commits.items.len);
    {
        const conn = try sql.Connection.open(a, path);
        defer conn.close();
        try conn.exec("DROP TRIGGER reject_view;");
    }
    try db.saveToFile(io, path);
    {
        const conn = try sql.Connection.open(a, path);
        defer conn.close();
        try conn.exec("UPDATE branches SET name='tampered' WHERE id=0;");
    }
    try std.testing.expectError(error.ChecksumMismatch, d.RepoDb.loadFromFile(a, io, path));
}

test "SQLite WAL recovers after process exit before and after commit" {
    if (comptime @import("builtin").os.tag != .macos and @import("builtin").os.tag != .linux) return error.SkipZigTest;
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/db.vcs", .{tmp.sub_path});
    defer a.free(path);
    var db = try d.RepoDb.initNew(a, "/tmp/sqlite-crash");
    defer db.deinit();
    try db.saveToFile(io, path);
    for ([_]bool{ false, true }, 0..) |commit, step_idx| {
        const ready_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/ready_{d}.txt", .{ tmp.sub_path, step_idx });
        defer a.free(ready_path);

        // Spawn an isolated single-threaded `sqlite3` process (`posix_spawn` / `fork`+`exec`,
        // avoiding multi-threaded Darwin `libsystem_trace` post-fork UB), spill WAL pages with
        // `PRAGMA cache_size=1`, confirm completion via `.output`, then `SIGKILL` mid-flight!
        var child = try std.process.spawn(io, .{
            .argv = &.{ "sqlite3", "-batch", "-noheader", path },
            .stdin = .pipe,
            .stdout = .ignore,
            .stderr = .ignore,
        });
        var killed = false;
        defer if (!killed) child.kill(io);

        const script = try std.fmt.allocPrint(
            a,
            "PRAGMA cache_size=1;\nBEGIN IMMEDIATE;\nDELETE FROM branches;\n{s}.output {s}\nSELECT 'READY';\n.output stdout\n",
            .{ if (commit) "COMMIT;\n" else "", ready_path },
        );
        defer a.free(script);
        try child.stdin.?.writeStreamingAll(io, script);

        var attempts: usize = 0;
        while (attempts < 500) : (attempts += 1) {
            if (std.Io.Dir.cwd().readFileAlloc(io, ready_path, a, .limited(64))) |bytes| {
                defer a.free(bytes);
                if (std.mem.indexOf(u8, bytes, "READY") != null) break;
            } else |_| {}
            try io.sleep(.fromMilliseconds(10), .awake);
        } else return error.ChildFailed;

        child.kill(io);
        killed = true;

        const conn = try sql.Connection.open(a, path);
        defer conn.close();
        const stmt = try conn.prepare("SELECT count(*) FROM branches;");
        defer stmt.close();
        try std.testing.expect(try stmt.row());
        if (commit) try std.testing.expectEqual(@as(i64, 0), stmt.getInt(0)) else {
            try std.testing.expect(stmt.getInt(0) > 0);
            var recovered = try d.RepoDb.loadFromFile(a, io, path);
            defer recovered.deinit();
            _ = try recovered.verifyIntegrity();
        }
    }
}

fn allocationLoad(a: A, io: std.Io, path: []const u8) !void {
    var db = try d.RepoDb.loadFromFile(a, io, path);
    defer db.deinit();
    _ = try db.verifyIntegrity();
}
test "SQLite loader releases partial records on allocation failure" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/db.vcs", .{tmp.sub_path});
    defer a.free(path);
    var db = try d.RepoDb.initNew(a, "/tmp/sqlite-oom");
    defer db.deinit();
    try db.editFile(0, "file", "data");
    _ = try db.commitWorktree(0, "alice", "commit");
    try db.saveToFile(io, path);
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
    var det: NoRemap = .{ .backing = a };
    try std.testing.checkAllAllocationFailures(det.allocator(), allocationLoad, .{ io, path });
}

test "SQLite page clone includes uncheckpointed WAL, resets private state and keeps artifact encoding" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const source = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/source.vcs", .{tmp.sub_path});
    defer a.free(source);
    const target = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/clone.vcs", .{tmp.sub_path});
    defer a.free(target);
    var db = try d.RepoDb.initNew(a, "/tmp/source");
    defer db.deinit();
    try db.editFile(0, "file", "first");
    _ = try db.commitWorktree(0, "alice", "first");
    try db.saveToFile(io, source);
    const keeper = try sql.Connection.open(a, source);
    defer keeper.close();
    try keeper.exec("BEGIN;");
    _ = try identity(keeper); // Keep an older reader open so later commits stay in WAL.
    try db.editFileWithMode(0, "file", "latest", .executable);
    _ = try db.commitWorktree(0, "alice", "latest");
    try db.editFile(0, "private", "draft only");
    _ = try db.switchBranch(0, "side");
    try db.setConfig("private.setting", "do not copy");
    try db.saveToFile(io, source);
    try copyRepository(a, io, source, target);
    var clone = try loadForClone(a, target);
    defer clone.deinit();
    try std.testing.expectEqual(db.commits.items.len, clone.commits.items.len);
    try std.testing.expectEqual(@as(usize, 0), clone.oplog.items.len);
    try std.testing.expect(!equal(db.runtime_cache.?.sqlite_origin.?.uuid, clone.runtime_cache.?.sqlite_origin.?.uuid));
    try clone.prepareAsFreshClone("/tmp/clone", "/tmp/source");
    try std.testing.expectEqual(@as(usize, 0), clone.drafts.items.len);
    try std.testing.expect(clone.getConfig("private.setting") == null);
    const tree = try clone.getTree(clone.worktrees.items[0].working_tree_id);
    try std.testing.expect(tree.getPathSum("private") == null);
    try std.testing.expectEqual(d.FileMode.executable, tree.getPathMode("file").?);
    try std.testing.expectEqualStrings("latest", clone.getBlob(tree.getPathSum("file").?.getCleanHash().?).?);
    for (clone.blobs.items) |blob| {
        try std.testing.expect(blob.stored);
        try std.testing.expectEqual(@as(usize, 0), blob.bytes.len + blob.delta_bytes.len);
    }
    try clone.saveToFile(io, target);
    _ = try clone.verifyIntegrity();
    const check = try sql.Connection.open(a, target);
    defer check.close();
    const row = try check.prepare("SELECT digest FROM blobs WHERE id=0;");
    defer row.close();
    try std.testing.expect(try row.row());
    const original = try keeper.prepare("SELECT digest FROM blobs WHERE id=0;");
    defer original.close();
    try std.testing.expect(try original.row());
    try std.testing.expectEqual(try original.getBinHash(0), try row.getBinHash(0));
    try std.testing.expectError(error.PathAlreadyExists, copyRepository(a, io, source, target));
}

fn allocationRead(a: A, backing: *BlobBacking) !void {
    const bytes = try backing.readRaw(a, 0, 0);
    defer a.free(bytes);
}
test "SQLite lazy blob reads release partial allocations" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/db.vcs", .{tmp.sub_path});
    defer a.free(path);
    var db = try d.RepoDb.initNew(a, "/tmp/lazy");
    defer db.deinit();
    _ = try db.putBlobRaw("test bytes");
    try db.saveToFile(io, path);
    var lazy = try load(a, path, true);
    defer lazy.deinit();
    try std.testing.checkAllAllocationFailures(a, allocationRead, .{lazy.runtime_cache.?.blob_backing.?});
}

test "Lazy checkout reports missing spooled data instead of silently skipping a file" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const directory = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer a.free(directory);
    var db = try d.RepoDb.initNew(a, directory);
    defer db.deinit();
    try beginImportSpool(&db, io, directory);
    try db.editFile(0, "must-exist", "important bytes");
    const blob_hash = (try db.getTree(db.worktrees.items[0].working_tree_id)).getPathSum("must-exist").?.getCleanHash().?;
    try spillBlob(&db, blob_hash);
    try db.runtime_cache.?.blob_backing.?.conn.exec("DELETE FROM blobs;");
    try std.testing.expectError(error.MissingArtifactBlob, @import("../worktree/materializer.zig").materializeWorktreeToDir(a, io, &db, 0, directory));
}

test "SQLite human-readable schema exposes columns, JSON, views, and lossless arbitrary bytes" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/readable.vcs", .{tmp.sub_path});
    defer a.free(path);

    var db = try d.RepoDb.initNew(a, "/tmp/readable-wt");
    defer db.deinit();
    try db.editFile(0, "src/hello.zig", "pub fn greet() void {}\n");
    try db.editFile(0, "bin/raw.dat", "HDR\x00\xff\xfeEND");
    const c1 = try db.commitWorktree(0, "Matthew Sessions", "Add greet and binary fixture");
    try db.createTag("v1.0.0", c1);
    try db.setRemote("origin", "https://example.com/repo.git");
    try db.setConfig("user.name", "Matthew Sessions");
    // Arbitrary non-UTF-8 and NUL-containing bytes in configs and commit messages must round-trip losslessly.
    try db.setConfig("raw.bytes", "cfg\x00\xff\xfe");
    try db.editFile(0, "raw\xffpath.txt", "content");
    _ = try db.commitWorktree(0, "bot", "msg\x00\xff");
    try db.saveToFile(io, path);

    {
        const conn = try sql.Connection.open(a, path);
        defer conn.close();

        // Commits & virtual committed_utc column
        const c_stmt = try conn.prepare("SELECT author, message, committed_utc FROM commits WHERE id=1;");
        defer c_stmt.close();
        try std.testing.expect(try c_stmt.row());
        const author = try c_stmt.getText(a, 0);
        defer a.free(author);
        const message = try c_stmt.getText(a, 1);
        defer a.free(message);
        const committed_utc = try c_stmt.getText(a, 2);
        defer a.free(committed_utc);
        try std.testing.expectEqualStrings("Matthew Sessions", author);
        try std.testing.expectEqualStrings("Add greet and binary fixture", message);
        try std.testing.expect(std.mem.endsWith(u8, committed_utc, " UTC"));

        // Text blob stored as SQLITE_TEXT, binary blob stored as SQLITE_BLOB
        const b_stmt = try conn.prepare("SELECT typeof(content), content FROM blobs ORDER BY id;");
        defer b_stmt.close();
        try std.testing.expect(try b_stmt.row());
        const t0 = try b_stmt.getText(a, 0);
        defer a.free(t0);
        const content0 = try b_stmt.getText(a, 1);
        defer a.free(content0);
        try std.testing.expectEqualStrings("text", t0);
        try std.testing.expectEqualStrings("pub fn greet() void {}\n", content0);

        try std.testing.expect(try b_stmt.row());
        const t1 = try b_stmt.getText(a, 0);
        defer a.free(t1);
        try std.testing.expectEqualStrings("blob", t1);

        // Tree JSON inspection via SQLite json_extract
        const t_stmt = try conn.prepare("SELECT json_extract(entries_json, '$[0].path'), json_extract(entries_json, '$[1].path') FROM trees WHERE id=(SELECT root_tree_id FROM commits WHERE id=1);");
        defer t_stmt.close();
        try std.testing.expect(try t_stmt.row());
        const p0 = try t_stmt.getText(a, 0);
        defer a.free(p0);
        const p1 = try t_stmt.getText(a, 1);
        defer a.free(p1);
        try std.testing.expectEqualStrings("bin/raw.dat", p0);
        try std.testing.expectEqualStrings("src/hello.zig", p1);

        // Oplog JSON inspection
        const o_stmt = try conn.prepare("SELECT command, json_extract(snapshot_json, '$.branches[0].name') FROM oplog WHERE command='commit' ORDER BY id LIMIT 1;");
        defer o_stmt.close();
        try std.testing.expect(try o_stmt.row());
        const cmd = try o_stmt.getText(a, 0);
        defer a.free(cmd);
        const br_name = try o_stmt.getText(a, 1);
        defer a.free(br_name);
        try std.testing.expectEqualStrings("commit", cmd);
        try std.testing.expectEqualStrings("main", br_name);

        // Convenience views work under PRAGMA trusted_schema = OFF
        const vl_stmt = try conn.prepare("SELECT id, author, tags FROM v_log WHERE id=1;");
        defer vl_stmt.close();
        try std.testing.expect(try vl_stmt.row());
        const vl_tag = try vl_stmt.getText(a, 2);
        defer a.free(vl_tag);
        try std.testing.expectEqualStrings("v1.0.0", vl_tag);

        const vl2_stmt = try conn.prepare("SELECT branches FROM v_log WHERE id=2;");
        defer vl2_stmt.close();
        try std.testing.expect(try vl2_stmt.row());
        const vl_br = try vl2_stmt.getText(a, 0);
        defer a.free(vl_br);
        try std.testing.expectEqualStrings("main", vl_br);

        const vw_stmt = try conn.prepare("SELECT name, branch, is_open FROM v_worktrees WHERE id=0;");
        defer vw_stmt.close();
        try std.testing.expect(try vw_stmt.row());
        const vw_br = try vw_stmt.getText(a, 1);
        defer a.free(vw_br);
        try std.testing.expectEqualStrings("main", vw_br);

        const vb_stmt = try conn.prepare("SELECT encoding, content_type FROM v_blobs WHERE id=0;");
        defer vb_stmt.close();
        try std.testing.expect(try vb_stmt.row());
        const vb_ct = try vb_stmt.getText(a, 1);
        defer a.free(vb_ct);
        try std.testing.expectEqualStrings("text", vb_ct);
    }

    // Reload and verify lossless arbitrary bytes round-trip
    var reloaded = try d.RepoDb.loadFromFile(a, io, path);
    defer reloaded.deinit();
    try std.testing.expectEqualStrings("cfg\x00\xff\xfe", reloaded.getConfig("raw.bytes").?);
    try std.testing.expectEqualStrings("msg\x00\xff", reloaded.commits.items[2].message);
    const t2 = try reloaded.getTree(reloaded.commits.items[2].root_tree_id);
    try std.testing.expect(t2.getPathSum("raw\xffpath.txt") != null);
}

test "SQLite compact repacks uncompressed raw revisions into deltas while preserving UUID, oplog, and integrity" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/repack.vcs", .{tmp.sub_path});
    defer a.free(path);

    var db = try d.RepoDb.initNew(a, "/tmp/repack-wt");
    defer db.deinit();

    // Generate a 24 KiB high-entropy base body so even after ZVCZ raw compression
    // multiple redundant raw revisions occupy many 8 KiB SQLite pages before compaction.
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(a);
    for (0..384) |i| {
        const w0 = std.hash.Wyhash.hash(@intCast(i), "repack-seed-a");
        const w1 = std.hash.Wyhash.hash(@intCast(i), "repack-seed-b");
        const line = try std.fmt.allocPrint(a, "pub const k_{x:0>16}_{x:0>16}: u64 = 0x{x:0>16};\n", .{ w0, w1, w0 ^ w1 });
        defer a.free(line);
        try body.appendSlice(a, line);
    }

    var hashes: [12]d.ArtifactHash = undefined;
    for (0..12) |rev| {
        if (rev > 0) {
            const tail = try std.fmt.allocPrint(a, "pub const rev_{d}: usize = {d};\n", .{ rev, rev * 13 });
            defer a.free(tail);
            try body.appendSlice(a, tail);
        }
        hashes[rev] = try db.putBlobRaw(body.items);
        var m = try (try db.getTree(db.worktrees.items[0].working_tree_id)).clone(a);
        try m.setCleanFileWithMode(a, "src/big.zig", hashes[rev], .regular);
        const tid = try db.internTreeOwned(m);
        _ = try db.applyWorkingTreeSync(0, tid);
        const msg = try std.fmt.allocPrint(a, "rev-{d}", .{rev});
        defer a.free(msg);
        _ = try db.commitWorktree(0, "alice", msg);
    }

    try db.saveToFile(io, path);
    const uuid_before = db.runtime_cache.?.sqlite_origin.?.uuid;
    const oplog_before = db.oplog.items.len;

    const stats = try compact(a, io, path);
    try std.testing.expect(stats.after_bytes < stats.before_bytes);
    try std.testing.expect(stats.blobs_repacked >= 10);

    var reloaded = try d.RepoDb.loadFromFile(a, io, path);
    defer reloaded.deinit();
    try std.testing.expectEqualSlices(u8, &uuid_before, &reloaded.runtime_cache.?.sqlite_origin.?.uuid);
    try std.testing.expectEqual(oplog_before, reloaded.oplog.items.len);
    _ = try reloaded.verifyIntegrity();
    try std.testing.expectEqualStrings(body.items, reloaded.getBlob(hashes[11]).?);
    try std.testing.expect(try reloaded.undo());
    try std.testing.expect(try reloaded.redo());
}
