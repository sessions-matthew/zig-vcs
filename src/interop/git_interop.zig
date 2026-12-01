//! Milestone 4: Bi-Directional Git Interop (`git fast-export` / `git fast-import` Engine).
//!
//! Enables seamless dogfooding of `zig-vcs` on existing Git repositories (inspired by Fossil's
//! `fossil import --git` and `fossil export --git`):
//! - **`emitFastExportStream`**: Exports all blobs, multi-path trees, commits (including merge
//!   parents), and branches from `RepoDb` into a standard Git `fast-import` stream.
//! - **`importFastExportStream`**: Parses a standard `git fast-export` stream (`blob`, `commit`,
//!   `mark`, `data`, `from`, `merge`, `M`, `D`, `deleteall`, `reset`) into `RepoDb`.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const repo_db = @import("../storage/repo_db.zig");
const tree_sum = @import("../algebra/tree_sum.zig");
const sqlite_repo = @import("../storage/sqlite_repo.zig");
const materializer = @import("../worktree/materializer.zig");
const progress = @import("../ui/progress.zig");

pub const RepoDb = repo_db.RepoDb;
pub const ArtifactHash = repo_db.ArtifactHash;
pub const CommitId = repo_db.CommitId;
pub const TreeId = repo_db.TreeId;
pub const TreeManifest = tree_sum.TreeManifest;

/// Emit a standard `git fast-import` stream representing all blobs, commits, and branches in `db`.
pub fn emitFastExportStream(allocator: Allocator, db: *const RepoDb) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    // 1. Emit all blobs with mark IDs `1 .. db.blobs.items.len`
    for (0..db.blobs.items.len) |idx| {
        const mark_id = idx + 1;
        const blob_bytes = db.getBlobByIndex(idx) orelse return error.CorruptDatabase;
        const header = try std.fmt.allocPrint(
            allocator,
            "blob\nmark :{d}\ndata {d}\n",
            .{ mark_id, blob_bytes.len },
        );
        defer allocator.free(header);
        try out.appendSlice(allocator, header);
        try out.appendSlice(allocator, blob_bytes);
        try out.append(allocator, '\n');
    }

    // Helper offset for commit marks so they never collide with blob marks
    const commit_mark_base: usize = db.blobs.items.len + 1000;

    // Mark commits reachable from any branch head or tag in O(C) reverse topological order (INV-2: parent < cid)
    const reachable = try allocator.alloc(bool, db.commits.items.len);
    defer allocator.free(reachable);
    @memset(reachable, false);
    var any_ref = false;
    for (db.branches.items) |br| {
        if (br.head_commit > 0 and br.head_commit < db.commits.items.len) {
            any_ref = true;
            reachable[br.head_commit] = true;
        }
    }
    for (db.tags.items) |t| {
        if (t.target_commit > 0 and t.target_commit < db.commits.items.len) {
            any_ref = true;
            reachable[t.target_commit] = true;
        }
    }
    if (any_ref) {
        var rev_i: usize = db.commits.items.len;
        while (rev_i > 1) {
            rev_i -= 1;
            if (!reachable[rev_i]) continue;
            const rec = db.commits.items[rev_i];
            if (rec.parent1) |p1| {
                if (p1 < db.commits.items.len) reachable[p1] = true;
            }
            if (rec.parent2) |p2| {
                if (p2 < db.commits.items.len) reachable[p2] = true;
            }
        }
    } else {
        for (1..db.commits.items.len) |i| reachable[i] = true;
    }

    // 2. Emit all reachable commits starting from `c1` (since `c0` is the synthetic empty root commit)
    var emitted_root = false;
    for (db.commits.items, 0..) |c, cid| {
        if (cid == 0 or !reachable[cid]) continue;
        if (c.parent1 == null or c.parent1.? == 0) {
            if (emitted_root) {
                try out.appendSlice(allocator, "reset refs/heads/main\n\n");
            }
            emitted_root = true;
        }

        const c_mark = commit_mark_base + cid;
        const committer_ident = try formatFastExportIdentAlloc(allocator, c.author);
        defer allocator.free(committer_ident);
        var tz_buf: [5]u8 = undefined;
        const tz_str = repo_db.formatTzOffsetBuf(c.tz_offset_min, &tz_buf);
        const hdr = try std.fmt.allocPrint(
            allocator,
            "commit refs/heads/main\nmark :{d}\ncommitter {s} {d} {s}\ndata {d}\n{s}\n",
            .{ c_mark, committer_ident, c.timestamp_sec, tz_str, c.message.len, c.message },
        );
        defer allocator.free(hdr);
        try out.appendSlice(allocator, hdr);

        if (c.parent1) |p1| {
            if (p1 > 0) {
                const p1_line = try std.fmt.allocPrint(allocator, "from :{d}\n", .{commit_mark_base + p1});
                defer allocator.free(p1_line);
                try out.appendSlice(allocator, p1_line);
            }
        }
        if (c.parent2) |p2| {
            if (p2 > 0) {
                const p2_line = try std.fmt.allocPrint(allocator, "merge :{d}\n", .{commit_mark_base + p2});
                defer allocator.free(p2_line);
                try out.appendSlice(allocator, p2_line);
            }
        }

        try out.appendSlice(allocator, "deleteall\n");
        const tree = (try db.getTree(c.root_tree_id)).*;
        for (tree.entries.items) |entry| {
            if (entry.sum.getCleanHash()) |clean_hash| {
                if (findBlobMark(db, clean_hash)) |b_mark| {
                    const m_line = try std.fmt.allocPrint(
                        allocator,
                        "M {o} :{d} {s}\n",
                        .{ @backingInt(entry.mode), b_mark, entry.path },
                    );
                    defer allocator.free(m_line);
                    try out.appendSlice(allocator, m_line);
                }
            } else {
                // Conflicted PathSum in Z[A_bot]:
                // 1. Emit the first positive basis blob as `M` so standard `git fast-import` sees the file.
                for (entry.sum.terms.items) |term| {
                    if (term.coeff > 0) {
                        if (findBlobMark(db, term.hash)) |b_mark| {
                            const m_line = try std.fmt.allocPrint(
                                allocator,
                                "M {o} :{d} {s}\n",
                                .{ @backingInt(entry.mode), b_mark, entry.path },
                            );
                            defer allocator.free(m_line);
                            try out.appendSlice(allocator, m_line);
                            break;
                        }
                    }
                }
                // 2. Emit `# zig-vcs-conflict <mode_octal> <path>\t<coeff>:<mark>,...` comment
                //    (valid `git fast-import` comment syntax) for lossless algebraic PathSum restoration!
                try out.print(
                    allocator,
                    "# zig-vcs-conflict {o} {s}\t",
                    .{ @backingInt(entry.mode), entry.path },
                );
                for (entry.sum.terms.items, 0..) |term, tidx| {
                    if (tidx > 0) try out.append(allocator, ',');
                    const b_mark: usize = if (tree_sum.hashEql(term.hash, repo_db.ABSENT_HASH))
                        0
                    else
                        (findBlobMark(db, term.hash) orelse 0);
                    try out.print(allocator, "{d}:{d}", .{ term.coeff, b_mark });
                }
                try out.append(allocator, '\n');
            }
        }
        try out.append(allocator, '\n');
    }

    // 3. Emit branch ref resets for every branch with head_commit > 0
    for (db.branches.items) |br| {
        if (br.head_commit > 0) {
            const ref_block = try std.fmt.allocPrint(
                allocator,
                "reset refs/heads/{s}\nfrom :{d}\n\n",
                .{ br.name, commit_mark_base + br.head_commit },
            );
            defer allocator.free(ref_block);
            try out.appendSlice(allocator, ref_block);
        }
    }

    // 4. Emit tag ref resets for every tag in `db.tags`
    for (db.tags.items) |t| {
        if (t.target_commit > 0) {
            const tag_block = try std.fmt.allocPrint(
                allocator,
                "reset refs/tags/{s}\nfrom :{d}\n\n",
                .{ t.name, commit_mark_base + t.target_commit },
            );
            defer allocator.free(tag_block);
            try out.appendSlice(allocator, tag_block);
        }
    }

    return out.toOwnedSlice(allocator);
}

fn findBlobMark(db: *const RepoDb, hash: ArtifactHash) ?usize {
    if (db.lookupBlobIndex(hash)) |idx| {
        return @as(usize, idx) + 1;
    }
    for (db.blobs.items, 0..) |b, idx| {
        if (tree_sum.hashEql(b.hash, hash)) return idx + 1;
    }
    return null;
}

fn formatFastExportIdentAlloc(allocator: Allocator, author: []const u8) ![]u8 {
    if (std.mem.indexOfScalar(u8, author, '<') != null and std.mem.indexOfScalar(u8, author, '>') != null) {
        return allocator.dupe(u8, author);
    }
    var has_space = false;
    for (author) |ch| {
        if (ch == ' ' or ch == '\t' or ch == '<' or ch == '>') {
            has_space = true;
            break;
        }
    }
    if (!has_space and author.len > 0) {
        return std.fmt.allocPrint(allocator, "{s} <{s}@zig-vcs.local>", .{ author, author });
    }
    return std.fmt.allocPrint(allocator, "{s} <user@zig-vcs.local>", .{if (author.len > 0) author else "user"});
}

const PipeChunkRing = struct {
    const slot_count = 16;
    const slot_size = 1024 * 1024;

    slots: [slot_count][]u8,
    lens: [slot_count]usize = @splat(0),
    head: usize = 0,
    tail: usize = 0,
    filled: usize = 0,
    has_active: bool = false,
    eof: bool = false,
    aborted: bool = false,
    read_err: ?anyerror = null,
    mutex: Io.Mutex = .init,
    not_empty: Io.Condition = .init,
    not_full: Io.Condition = .init,

    fn init(allocator: Allocator) !PipeChunkRing {
        var slots: [slot_count][]u8 = undefined;
        var n: usize = 0;
        errdefer for (slots[0..n]) |s| allocator.free(s);
        while (n < slot_count) : (n += 1) {
            slots[n] = try allocator.alloc(u8, slot_size);
        }
        return .{ .slots = slots };
    }

    fn deinit(self: *PipeChunkRing, allocator: Allocator) void {
        for (self.slots) |s| allocator.free(s);
    }

    fn abort(self: *PipeChunkRing, io: Io) void {
        self.mutex.lockUncancelable(io);
        self.aborted = true;
        self.not_full.signal(io);
        self.not_empty.signal(io);
        self.mutex.unlock(io);
    }

    fn acquireChunk(self: *PipeChunkRing, io: Io) !?[]const u8 {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (self.has_active) {
            self.head = (self.head + 1) % slot_count;
            self.filled -= 1;
            self.has_active = false;
            self.not_full.signal(io);
        }
        while (self.filled == 0 and !self.eof and !self.aborted) {
            self.not_empty.waitUncancelable(io, &self.mutex);
        }
        if (self.filled == 0) {
            if (self.read_err) |err| return err;
            return null;
        }
        self.has_active = true;
        return self.slots[self.head][0..self.lens[self.head]];
    }
};

const PipeProducerCtx = struct {
    ring: *PipeChunkRing,
    file: Io.File,
    io: Io,

    fn run(self: *PipeProducerCtx) void {
        while (true) {
            var slot_idx: usize = 0;
            {
                self.ring.mutex.lockUncancelable(self.io);
                while (self.ring.filled == PipeChunkRing.slot_count and !self.ring.aborted) {
                    self.ring.not_full.waitUncancelable(self.io, &self.ring.mutex);
                }
                const stop = self.ring.aborted;
                slot_idx = self.ring.tail;
                self.ring.mutex.unlock(self.io);
                if (stop) return;
            }
            var iov = [_][]u8{self.ring.slots[slot_idx]};
            const got = self.file.readStreaming(self.io, &iov) catch |err| {
                self.ring.mutex.lockUncancelable(self.io);
                if (err != error.EndOfStream) self.ring.read_err = err;
                self.ring.eof = true;
                self.ring.not_empty.signal(self.io);
                self.ring.mutex.unlock(self.io);
                return;
            };
            if (got == 0) continue;
            self.ring.mutex.lockUncancelable(self.io);
            self.ring.lens[slot_idx] = got;
            self.ring.tail = (self.ring.tail + 1) % PipeChunkRing.slot_count;
            self.ring.filled += 1;
            self.ring.not_empty.signal(self.io);
            self.ring.mutex.unlock(self.io);
        }
    }
};

const FastExportReader = struct {
    allocator: Allocator,
    reader: ?*Io.Reader = null,
    ring: ?*PipeChunkRing = null,
    io: ?Io = null,
    cur_buf: []const u8 = &.{},
    cur_pos: usize = 0,
    line_buf: std.ArrayList(u8) = .empty,
    pushed_line: std.ArrayList(u8) = .empty,
    has_pushed_line: bool = false,

    fn deinit(self: *FastExportReader) void {
        self.line_buf.deinit(self.allocator);
        self.pushed_line.deinit(self.allocator);
    }

    inline fn buffered(self: *FastExportReader) []const u8 {
        if (self.ring != null) return self.cur_buf[self.cur_pos..];
        return self.reader.?.buffered();
    }

    inline fn toss(self: *FastExportReader, n: usize) void {
        if (self.ring != null) {
            self.cur_pos += n;
        } else {
            self.reader.?.toss(n);
        }
    }

    fn refill(self: *FastExportReader) !bool {
        if (self.ring) |r| {
            if (self.cur_pos < self.cur_buf.len) return true;
            const next = try r.acquireChunk(self.io.?) orelse return false;
            self.cur_buf = next;
            self.cur_pos = 0;
            return true;
        }
        _ = self.reader.?.peekByte() catch |err| switch (err) {
            error.EndOfStream => return false,
            else => return err,
        };
        return true;
    }

    fn readLine(self: *FastExportReader) !?[]const u8 {
        if (self.has_pushed_line) {
            self.has_pushed_line = false;
            return self.pushed_line.items;
        }
        const avail0 = self.buffered();
        if (std.mem.indexOfScalar(u8, avail0, '\n')) |nl_idx| {
            self.toss(nl_idx + 1);
            return std.mem.trimEnd(u8, avail0[0..nl_idx], "\r");
        }
        self.line_buf.clearRetainingCapacity();
        while (true) {
            const avail = self.buffered();
            if (std.mem.indexOfScalar(u8, avail, '\n')) |nl_idx| {
                try self.line_buf.appendSlice(self.allocator, avail[0..nl_idx]);
                self.toss(nl_idx + 1);
                return std.mem.trimEnd(u8, self.line_buf.items, "\r");
            }
            if (avail.len > 0) {
                try self.line_buf.appendSlice(self.allocator, avail);
                self.toss(avail.len);
            }
            if (!try self.refill()) {
                if (self.line_buf.items.len == 0) return null;
                return std.mem.trimEnd(u8, self.line_buf.items, "\r");
            }
        }
    }

    fn unreadLine(self: *FastExportReader, line: []const u8) !void {
        if (self.pushed_line.items.len == line.len and self.pushed_line.items.ptr == line.ptr) {
            self.has_pushed_line = true;
            return;
        }
        self.pushed_line.clearRetainingCapacity();
        try self.pushed_line.appendSlice(self.allocator, line);
        self.has_pushed_line = true;
    }

    fn readExact(self: *FastExportReader, dst: []u8) !void {
        std.debug.assert(!self.has_pushed_line);
        if (dst.len == 0) return;
        if (self.ring == null) {
            self.reader.?.readSliceAll(dst) catch |err| switch (err) {
                error.EndOfStream => return error.UnexpectedEofInFastImport,
                else => return err,
            };
            return;
        }
        var written: usize = 0;
        while (written < dst.len) {
            const avail = self.buffered();
            if (avail.len > 0) {
                const take = @min(avail.len, dst.len - written);
                @memcpy(dst[written..][0..take], avail[0..take]);
                written += take;
                self.toss(take);
            } else if (!try self.refill()) {
                return error.UnexpectedEofInFastImport;
            }
        }
    }

    fn discardExact(self: *FastExportReader, len: usize) !void {
        std.debug.assert(!self.has_pushed_line);
        if (len == 0) return;
        if (self.ring == null) {
            self.reader.?.discardAll(len) catch |err| switch (err) {
                error.EndOfStream => return error.UnexpectedEofInFastImport,
                else => return err,
            };
            return;
        }
        var rem = len;
        while (rem > 0) {
            const avail = self.buffered();
            if (avail.len > 0) {
                const drop = @min(avail.len, rem);
                self.toss(drop);
                rem -= drop;
            } else if (!try self.refill()) {
                return error.UnexpectedEofInFastImport;
            }
        }
    }

    fn consumeOptionalNewline(self: *FastExportReader) !void {
        std.debug.assert(!self.has_pushed_line);
        if (self.ring == null) {
            const b = self.reader.?.peekByte() catch |err| switch (err) {
                error.EndOfStream => return,
                else => return err,
            };
            if (b == '\n') self.reader.?.toss(1);
            return;
        }
        if (!try self.refill()) return;
        const avail = self.buffered();
        if (avail.len > 0 and avail[0] == '\n') self.toss(1);
    }
};

const MarkTable = struct {
    dense: std.ArrayList(u32) = .empty,
    sparse: std.AutoHashMapUnmanaged(u64, u32) = .empty,

    const empty_val = std.math.maxInt(u32);
    const dense_limit: u64 = 65_536;

    fn deinit(self: *MarkTable, a: Allocator) void {
        self.dense.deinit(a);
        self.sparse.deinit(a);
    }

    fn put(self: *MarkTable, a: Allocator, mark: u64, value: u32) !void {
        if (mark < dense_limit) {
            const idx: usize = @intCast(mark);
            if (idx >= self.dense.items.len) {
                const old_len = self.dense.items.len;
                try self.dense.resize(a, idx + 1);
                @memset(self.dense.items[old_len..], empty_val);
            }
            self.dense.items[idx] = value;
            return;
        }
        try self.sparse.put(a, mark, value);
    }

    fn get(self: *const MarkTable, mark: u64) ?u32 {
        if (mark < self.dense.items.len) {
            const v = self.dense.items[@intCast(mark)];
            return if (v == empty_val) null else v;
        }
        if (mark >= dense_limit) return self.sparse.get(mark);
        return null;
    }
};

const LocalStagedOp = struct {
    op: RepoDb.StagedTreeOp,
    seq: usize,
};

/// Parse a `git fast-export` stream into `db`, populating blobs, trees, commits, and branches!
pub fn importFastExportStream(allocator: Allocator, db: *RepoDb, stream: []const u8) !void {
    var fixed: Io.Reader = .fixed(stream);
    return importFastExportReader(allocator, db, &fixed);
}

const IMPORT_NURSERY_BYTES: usize = 32 * 1024 * 1024;

/// Streaming parser for `git fast-export` (`Io.Reader`), avoiding whole-stream RAM buffering!
pub fn importFastExportReader(allocator: Allocator, db: *RepoDb, reader: *Io.Reader) !void {
    return importFastExportWithSource(allocator, db, .{ .allocator = allocator, .reader = reader });
}

fn importFastExportReaderRing(allocator: Allocator, db: *RepoDb, ring: *PipeChunkRing, io: Io) !void {
    return importFastExportWithSource(allocator, db, .{ .allocator = allocator, .ring = ring, .io = io });
}

fn importFastExportWithSource(allocator: Allocator, db: *RepoDb, fr_init: FastExportReader) !void {
    for (db.blobs.items) |*b| b.import_settled = true;

    var blob_marks: MarkTable = .{};
    defer blob_marks.deinit(allocator);

    var commit_marks: MarkTable = .{};
    defer commit_marks.deinit(allocator);

    var last_blob_by_path: std.StringHashMapUnmanaged(u32) = .empty;
    defer {
        var it = last_blob_by_path.keyIterator();
        while (it.next()) |k| allocator.free(k.*);
        last_blob_by_path.deinit(allocator);
    }

    var fr = fr_init;
    defer fr.deinit();

    var blob_buf: std.ArrayList(u8) = .empty;
    defer blob_buf.deinit(allocator);
    var ref_buf: std.ArrayList(u8) = .empty;
    defer ref_buf.deinit(allocator);
    var author_buf: std.ArrayList(u8) = .empty;
    defer author_buf.deinit(allocator);
    var msg_buf: std.ArrayList(u8) = .empty;
    defer msg_buf.deinit(allocator);
    var tag_buf: std.ArrayList(u8) = .empty;
    defer tag_buf.deinit(allocator);

    var commit_arena = std.heap.ArenaAllocator.init(allocator);
    defer commit_arena.deinit();
    var staged_ops: std.ArrayList(LocalStagedOp) = .empty;
    defer staged_ops.deinit(allocator);

    while (try fr.readLine()) |line| {
        if (line.len == 0) continue;

        if (std.mem.eql(u8, line, "blob")) {
            var mark_id: ?u64 = null;
            while (try fr.readLine()) |sub| {
                if (std.mem.startsWith(u8, sub, "mark :")) {
                    mark_id = try std.fmt.parseInt(u64, sub["mark :".len..], 10);
                } else if (std.mem.startsWith(u8, sub, "data ")) {
                    const data_len = try std.fmt.parseInt(usize, sub["data ".len..], 10);
                    if (data_len > 64 * 1024 * 1024) return error.PayloadTooLarge;
                    blob_buf.clearRetainingCapacity();
                    var rem = data_len;
                    var chunk: [64 * 1024]u8 = undefined;
                    while (rem > 0) {
                        const take = @min(rem, chunk.len);
                        try fr.readExact(chunk[0..take]);
                        try blob_buf.appendSlice(allocator, chunk[0..take]);
                        rem -= take;
                    }
                    try fr.consumeOptionalNewline();

                    const ins = try db.putBlobRawIndexed(blob_buf.items);
                    if (mark_id) |m| try blob_marks.put(allocator, m, ins.idx);
                    if (db.blobs.items.len % 64 == 0) {
                        var sbuf: [64]u8 = undefined;
                        const lbl = std.fmt.bufPrint(&sbuf, "Importing Git history ({d} commits, {d} blobs)", .{ db.commits.items.len, db.blobs.items.len }) catch "Importing Git history";
                        progress.reportStageThrottled(lbl);
                    }
                    try sqlite_repo.maybeSpillImportNursery(db, IMPORT_NURSERY_BYTES);
                    if (blob_buf.capacity > 1024 * 1024) {
                        blob_buf.shrinkAndFree(allocator, 256 * 1024);
                    }
                    break;
                }
            }
        } else if (std.mem.startsWith(u8, line, "commit ")) {
            ref_buf.clearRetainingCapacity();
            try ref_buf.appendSlice(allocator, line["commit ".len..]);
            const ref_name = ref_buf.items;
            const is_tag_commit = std.mem.startsWith(u8, ref_name, "refs/tags/");
            const branch_name = if (is_tag_commit) "main" else extractBranchName(ref_name);

            var mark_id: ?u64 = null;
            author_buf.clearRetainingCapacity();
            var commit_ts: i64 = repo_db.currentUnixTimestampSec();
            var commit_tz: i16 = repo_db.currentLocalTzOffsetMin();
            msg_buf.clearRetainingCapacity();
            var parent1_cid: ?CommitId = null;
            var parent2_cid: ?CommitId = null;

            const br_id = try db.getOrCreateBranch(branch_name, 0);
            const current_head = db.branches.items[br_id].head_commit;

            _ = commit_arena.reset(.retain_capacity);
            const temp = commit_arena.allocator();
            staged_ops.clearRetainingCapacity();
            var saw_deleteall = false;
            var parent_tree_opt: ?*const TreeManifest = null;
            var parent_tree_checked = false;

            while (try fr.readLine()) |sub| {
                if (sub.len == 0) break;

                if (std.mem.startsWith(u8, sub, "mark :")) {
                    mark_id = try std.fmt.parseInt(u64, sub["mark :".len..], 10);
                } else if (std.mem.startsWith(u8, sub, "author ")) {
                    const parsed_author = parsePersonName(sub["author ".len..]);
                    author_buf.clearRetainingCapacity();
                    try author_buf.appendSlice(allocator, parsed_author);
                    if (parsePersonTimestamp(sub["author ".len..])) |ts| commit_ts = ts;
                    if (parsePersonTzOffsetMin(sub["author ".len..])) |tz| commit_tz = tz;
                } else if (std.mem.startsWith(u8, sub, "committer ")) {
                    if (author_buf.items.len == 0 or std.mem.eql(u8, author_buf.items, "git-user")) {
                        author_buf.clearRetainingCapacity();
                        try author_buf.appendSlice(allocator, parsePersonName(sub["committer ".len..]));
                    }
                    if (parsePersonTimestamp(sub["committer ".len..])) |ts| commit_ts = ts;
                    if (parsePersonTzOffsetMin(sub["committer ".len..])) |tz| commit_tz = tz;
                } else if (std.mem.startsWith(u8, sub, "data ")) {
                    const data_len = try std.fmt.parseInt(usize, sub["data ".len..], 10);
                    if (data_len > 16 * 1024 * 1024) return error.PayloadTooLarge;
                    msg_buf.clearRetainingCapacity();
                    var rem = data_len;
                    var chunk: [64 * 1024]u8 = undefined;
                    while (rem > 0) {
                        const take = @min(rem, chunk.len);
                        try fr.readExact(chunk[0..take]);
                        try msg_buf.appendSlice(allocator, chunk[0..take]);
                        rem -= take;
                    }
                    const last_is_nl = data_len > 0 and msg_buf.items[data_len - 1] == '\n';
                    if (!last_is_nl) {
                        try fr.consumeOptionalNewline();
                    }
                    const trimmed = std.mem.trimEnd(u8, msg_buf.items, "\r\n");
                    msg_buf.items.len = trimmed.len;
                } else if (std.mem.startsWith(u8, sub, "from :")) {
                    const p_mark = try std.fmt.parseInt(u64, sub["from :".len..], 10);
                    if (commit_marks.get(p_mark)) |p_cid| {
                        parent1_cid = p_cid;
                        staged_ops.clearRetainingCapacity();
                        saw_deleteall = false;
                        parent_tree_opt = null;
                        parent_tree_checked = false;
                    }
                } else if (std.mem.startsWith(u8, sub, "merge :")) {
                    const m_mark = try std.fmt.parseInt(u64, sub["merge :".len..], 10);
                    if (commit_marks.get(m_mark)) |m_cid| {
                        parent2_cid = m_cid;
                    }
                } else if (std.mem.eql(u8, sub, "deleteall")) {
                    staged_ops.clearRetainingCapacity();
                    saw_deleteall = true;
                } else if (std.mem.startsWith(u8, sub, "M ")) {
                    // Format: `M <mode> :<mark> <path>`
                    const rest = sub["M ".len..];
                    const sp1 = std.mem.indexOfScalar(u8, rest, ' ') orelse continue;
                    const mode_str = rest[0..sp1];
                    const mode_octal = std.fmt.parseInt(u32, mode_str, 8) catch 0o100644;
                    const file_mode = tree_sum.FileMode.fromGitOctal(mode_octal);
                    const after_mode = rest[sp1 + 1 ..];
                    const sp2 = std.mem.indexOfScalar(u8, after_mode, ' ') orelse continue;
                    const dataref = after_mode[0..sp2];
                    const raw_path = std.mem.trim(u8, after_mode[sp2 + 1 ..], "\"");

                    if (std.mem.startsWith(u8, dataref, ":")) {
                        const b_mark = try std.fmt.parseInt(u64, dataref[1..], 10);
                        if (blob_marks.get(b_mark)) |b_idx| {
                            const norm_path = if (tree_sum.isValidNormalizedPath(raw_path))
                                try temp.dupe(u8, raw_path)
                            else
                                tree_sum.validateAndNormalizePath(temp, raw_path) catch continue;

                            const b_hash = db.blobs.items[b_idx].hash;
                            if (!db.blobs.items[b_idx].import_settled) {
                                var prev_idx_opt: ?u32 = last_blob_by_path.get(norm_path);
                                if (prev_idx_opt == null and !saw_deleteall) {
                                    if (!parent_tree_checked) {
                                        parent_tree_checked = true;
                                        const base_cid = parent1_cid orelse current_head;
                                        if (base_cid > 0) {
                                            parent_tree_opt = db.getTree(db.commits.items[base_cid].root_tree_id) catch null;
                                        }
                                    }
                                    if (parent_tree_opt) |pt| {
                                        if (pt.getPathSum(norm_path)) |ps| {
                                            if (ps.getCleanHash()) |ch| {
                                                prev_idx_opt = db.lookupBlobIndex(ch);
                                            }
                                        }
                                    }
                                }
                                try sqlite_repo.hydrateImportTargetByIndex(db, b_idx);
                                try db.tryDeltaCompressBlobByIndex(b_idx, prev_idx_opt);
                                db.blobs.items[b_idx].import_settled = true;
                            }

                            if (last_blob_by_path.getPtr(norm_path)) |vptr| {
                                vptr.* = b_idx;
                            } else {
                                const k_dup = try allocator.dupe(u8, norm_path);
                                errdefer allocator.free(k_dup);
                                try last_blob_by_path.put(allocator, k_dup, b_idx);
                            }

                            try staged_ops.append(allocator, .{
                                .op = .{
                                    .path = norm_path,
                                    .kind = .clean,
                                    .mode = file_mode,
                                    .clean_hash = b_hash,
                                },
                                .seq = staged_ops.items.len,
                            });
                        }
                    }
                } else if (std.mem.startsWith(u8, sub, "# zig-vcs-conflict ")) {
                    // Format: `# zig-vcs-conflict <mode_octal> <path>\t<coeff>:<mark>,...`
                    const rest = sub["# zig-vcs-conflict ".len..];
                    const sp1 = std.mem.indexOfScalar(u8, rest, ' ') orelse continue;
                    const mode_octal = std.fmt.parseInt(u32, rest[0..sp1], 8) catch 0o100644;
                    const file_mode = tree_sum.FileMode.fromGitOctal(mode_octal);
                    const after_mode = rest[sp1 + 1 ..];
                    const tab_idx = std.mem.indexOfScalar(u8, after_mode, '\t') orelse continue;
                    const raw_path = after_mode[0..tab_idx];
                    const terms_str = after_mode[tab_idx + 1 ..];

                    const norm_path = if (tree_sum.isValidNormalizedPath(raw_path))
                        try temp.dupe(u8, raw_path)
                    else
                        tree_sum.validateAndNormalizePath(temp, raw_path) catch continue;

                    var sum: tree_sum.PathSum = .{};
                    var term_it = std.mem.splitScalar(u8, terms_str, ',');
                    while (term_it.next()) |t_tok| {
                        if (t_tok.len == 0) continue;
                        const colon = std.mem.indexOfScalar(u8, t_tok, ':') orelse return error.InvalidFastImportConflictSum;
                        const coeff = try std.fmt.parseInt(i32, t_tok[0..colon], 10);
                        if (coeff == 0 or @abs(coeff) > 1000) return error.InvalidFastImportConflictSum;
                        const b_mark = try std.fmt.parseInt(u64, t_tok[colon + 1 ..], 10);
                        const thash: ArtifactHash = if (b_mark == 0)
                            repo_db.ABSENT_HASH
                        else if (blob_marks.get(b_mark)) |b_idx|
                            db.blobs.items[b_idx].hash
                        else
                            return error.InvalidFastImportConflictSum;
                        try sum.addTermRaw(temp, thash, coeff);
                    }
                    sum.normalize();
                    if (sum.sumCoefficients() != 1) return error.InvalidFastImportConflictSum;
                    if (sum.isAbsentClean()) {
                        try staged_ops.append(allocator, .{
                            .op = .{ .path = norm_path, .kind = .delete },
                            .seq = staged_ops.items.len,
                        });
                    } else if (sum.terms.items.len > 0) {
                        try staged_ops.append(allocator, .{
                            .op = .{
                                .path = norm_path,
                                .kind = .conflict,
                                .mode = file_mode,
                                .conflict_terms = sum.terms.items,
                            },
                            .seq = staged_ops.items.len,
                        });
                    }
                } else if (std.mem.startsWith(u8, sub, "D ")) {
                    const raw_path = std.mem.trim(u8, sub["D ".len..], "\"");
                    const norm_path = if (tree_sum.isValidNormalizedPath(raw_path))
                        try temp.dupe(u8, raw_path)
                    else
                        tree_sum.validateAndNormalizePath(temp, raw_path) catch continue;
                    try staged_ops.append(allocator, .{
                        .op = .{ .path = norm_path, .kind = .delete },
                        .seq = staged_ops.items.len,
                    });
                } else if (std.mem.eql(u8, sub, "blob") or
                    std.mem.startsWith(u8, sub, "commit ") or
                    std.mem.startsWith(u8, sub, "reset ") or
                    std.mem.startsWith(u8, sub, "tag "))
                {
                    try fr.unreadLine(sub);
                    break;
                }
            }

            if (staged_ops.items.len > 1) {
                const SortCtx = struct {
                    pub fn lessThan(_: void, a: LocalStagedOp, b: LocalStagedOp) bool {
                        return switch (std.mem.order(u8, a.op.path, b.op.path)) {
                            .lt => true,
                            .gt => false,
                            .eq => a.seq < b.seq,
                        };
                    }
                };
                std.mem.sort(LocalStagedOp, staged_ops.items, {}, SortCtx.lessThan);
            }

            var deduped = try temp.alloc(RepoDb.StagedTreeOp, staged_ops.items.len);
            var deduped_len: usize = 0;
            for (staged_ops.items) |entry| {
                if (deduped_len > 0 and std.mem.eql(u8, deduped[deduped_len - 1].path, entry.op.path)) {
                    deduped[deduped_len - 1] = entry.op;
                } else {
                    deduped[deduped_len] = entry.op;
                    deduped_len += 1;
                }
            }
            const final_ops = deduped[0..deduped_len];

            const actual_p1 = parent1_cid orelse current_head;
            const base_tid = db.commits.items[actual_p1].root_tree_id;
            const tree_id: TreeId = if (!saw_deleteall and final_ops.len == 0)
                base_tid
            else if (saw_deleteall or base_tid == 0) blk_tid: {
                var manifest: TreeManifest = .{};
                errdefer manifest.deinit(allocator);
                try manifest.entries.ensureTotalCapacity(allocator, final_ops.len);
                for (final_ops) |op| {
                    switch (op.kind) {
                        .delete => continue,
                        .clean => {
                            if (tree_sum.hashEql(op.clean_hash, repo_db.ABSENT_HASH)) continue;
                            const p_dup = try allocator.dupe(u8, op.path);
                            errdefer allocator.free(p_dup);
                            var sum = try tree_sum.PathSum.fromClean(allocator, op.clean_hash);
                            errdefer sum.deinit(allocator);
                            manifest.entries.appendAssumeCapacity(.{ .path = p_dup, .sum = sum, .mode = op.mode });
                        },
                        .conflict => {
                            const p_dup = try allocator.dupe(u8, op.path);
                            errdefer allocator.free(p_dup);
                            var sum: tree_sum.PathSum = .{};
                            errdefer sum.deinit(allocator);
                            for (op.conflict_terms) |t| try sum.addTermRaw(allocator, t.hash, t.coeff);
                            sum.normalize();
                            if (sum.isAbsentClean()) {
                                sum.deinit(allocator);
                                allocator.free(p_dup);
                                continue;
                            }
                            manifest.entries.appendAssumeCapacity(.{ .path = p_dup, .sum = sum, .mode = op.mode });
                        },
                    }
                }
                const hint: ?TreeId = if (saw_deleteall and base_tid != 0) base_tid else null;
                break :blk_tid try db.internTreeWithBaseHint(manifest, hint);
            } else try db.internTreeApplyingOps(base_tid, final_ops);

            const cid: CommitId = @intCast(db.commits.items.len);
            const author_name = if (author_buf.items.len > 0) author_buf.items else "git-user";
            const author_dup = try allocator.dupe(u8, author_name);
            errdefer allocator.free(author_dup);
            const msg_dup = try allocator.dupe(u8, msg_buf.items);
            errdefer allocator.free(msg_dup);
            try db.commits.append(allocator, .{
                .id = cid,
                .parent1 = actual_p1,
                .parent2 = parent2_cid,
                .root_tree_id = tree_id,
                .author = author_dup,
                .message = msg_dup,
                .timestamp_sec = commit_ts,
                .tz_offset_min = commit_tz,
            });

            if (mark_id) |m| try commit_marks.put(allocator, m, cid);
            if (is_tag_commit) {
                try db.putTagNoOplog(ref_name["refs/tags/".len..], cid);
            } else {
                db.branches.items[br_id].head_commit = cid;
            }
            {
                var sbuf: [64]u8 = undefined;
                const lbl = std.fmt.bufPrint(&sbuf, "Importing Git history ({d} commits, {d} blobs)", .{ db.commits.items.len, db.blobs.items.len }) catch "Importing Git history";
                progress.reportStageThrottled(lbl);
            }
            try sqlite_repo.maybeSpillImportNursery(db, IMPORT_NURSERY_BYTES);
        } else if (std.mem.startsWith(u8, line, "reset ")) {
            ref_buf.clearRetainingCapacity();
            try ref_buf.appendSlice(allocator, line["reset ".len..]);
            const ref_name = ref_buf.items;
            const is_tag = std.mem.startsWith(u8, ref_name, "refs/tags/");
            const short_name = if (is_tag)
                ref_name["refs/tags/".len..]
            else
                extractBranchName(ref_name);

            if (try fr.readLine()) |sub| {
                if (std.mem.startsWith(u8, sub, "from :")) {
                    const c_mark = try std.fmt.parseInt(u64, sub["from :".len..], 10);
                    if (commit_marks.get(c_mark)) |cid| {
                        if (is_tag) {
                            try db.putTagNoOplog(short_name, cid);
                        } else {
                            const br_id = try db.getOrCreateBranch(short_name, 0);
                            db.branches.items[br_id].head_commit = cid;
                        }
                    }
                } else {
                    try fr.unreadLine(sub);
                    if (!is_tag) {
                        _ = try db.getOrCreateBranch(short_name, 0);
                    }
                }
            } else if (!is_tag) {
                _ = try db.getOrCreateBranch(short_name, 0);
            }
        } else if (std.mem.startsWith(u8, line, "tag ")) {
            tag_buf.clearRetainingCapacity();
            try tag_buf.appendSlice(allocator, line["tag ".len..]);
            const tag_name = tag_buf.items;
            while (try fr.readLine()) |sub| {
                if (sub.len == 0) break;
                if (std.mem.startsWith(u8, sub, "from :")) {
                    const c_mark = try std.fmt.parseInt(u64, sub["from :".len..], 10);
                    if (commit_marks.get(c_mark)) |cid| {
                        try db.putTagNoOplog(tag_name, cid);
                    }
                } else if (std.mem.startsWith(u8, sub, "data ")) {
                    const data_len = try std.fmt.parseInt(usize, sub["data ".len..], 10);
                    if (data_len == 0) {
                        try fr.consumeOptionalNewline();
                    } else {
                        if (data_len > 1) try fr.discardExact(data_len - 1);
                        var last_b: [1]u8 = undefined;
                        try fr.readExact(&last_b);
                        if (last_b[0] != '\n') try fr.consumeOptionalNewline();
                    }
                    break;
                }
            }
        }
    }

    try sqlite_repo.flushImportSpool(db);

    // If the repository was initialized with a synthetic empty `main` branch (`head_commit == 0`),
    // and the imported stream populated other branch(es) (e.g. `master`), remove the unused empty `main`.
    if (db.branches.items.len > 1 and db.branches.items[0].head_commit == 0) {
        var has_non_empty = false;
        for (db.branches.items[1..]) |br| {
            if (br.head_commit > 0) {
                has_non_empty = true;
                break;
            }
        }
        if (has_non_empty) {
            var removed = db.branches.orderedRemove(0);
            removed.deinit(allocator);
            for (db.branches.items, 0..) |*b, idx| {
                b.id = @intCast(idx);
            }
            for (db.worktrees.items) |*wt| {
                if (wt.branch_id > 0) wt.branch_id -= 1;
            }
        }
    }

    // Sync primary worktree `wt0` to its checked-out branch's new head commit
    if (db.worktrees.items.len > 0) {
        const wt0 = &db.worktrees.items[0];
        if (wt0.branch_id >= db.branches.items.len) wt0.branch_id = 0;
        if (db.branches.items[wt0.branch_id].head_commit == 0) {
            for (db.branches.items, 0..) |br, idx| {
                if (br.head_commit > 0) {
                    wt0.branch_id = @intCast(idx);
                    break;
                }
            }
        }
        const head_cid = db.branches.items[wt0.branch_id].head_commit;
        wt0.working_tree_id = db.commits.items[head_cid].root_tree_id;
        wt0.is_dirty = false;
    }

    try db.ensureActiveViewTreesMaterialized();
}

fn extractBranchName(ref_name: []const u8) []const u8 {
    if (std.mem.startsWith(u8, ref_name, "refs/heads/")) {
        return ref_name["refs/heads/".len..];
    }
    return ref_name;
}

fn parsePersonName(s: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, s, '<')) |lt_idx| {
        const name_only = std.mem.trim(u8, s[0..lt_idx], " ");
        if (std.mem.indexOfScalarPos(u8, s, lt_idx, '>')) |gt_idx| {
            const email = s[lt_idx + 1 .. gt_idx];
            const suffix = "@zig-vcs.local";
            if (std.mem.endsWith(u8, email, suffix)) {
                const local_part = email[0 .. email.len - suffix.len];
                if (std.mem.eql(u8, local_part, name_only) or std.mem.eql(u8, local_part, "user")) {
                    return name_only;
                }
            }
            return std.mem.trim(u8, s[0 .. gt_idx + 1], " ");
        }
        return name_only;
    }
    return s;
}

fn parsePersonTimestamp(s: []const u8) ?i64 {
    if (std.mem.indexOfScalar(u8, s, '>')) |gt_idx| {
        const after_gt = std.mem.trim(u8, s[gt_idx + 1 ..], " \t");
        if (after_gt.len == 0) return null;
        const ts_slice = if (std.mem.indexOfScalar(u8, after_gt, ' ')) |sp|
            after_gt[0..sp]
        else
            after_gt;
        return std.fmt.parseInt(i64, ts_slice, 10) catch null;
    }
    return null;
}

fn parsePersonTzOffsetMin(s: []const u8) ?i16 {
    if (std.mem.indexOfScalar(u8, s, '>')) |gt_idx| {
        const after_gt = std.mem.trim(u8, s[gt_idx + 1 ..], " \t");
        if (after_gt.len == 0) return null;
        if (std.mem.indexOfScalar(u8, after_gt, ' ')) |sp| {
            const tz_slice = std.mem.trim(u8, after_gt[sp + 1 ..], " \t");
            return repo_db.parseTzOffsetMin(tz_slice);
        }
    }
    return null;
}

/// Detect whether `spec` is a network or SCP-style Git URL (`https://`, `http://`, `ssh://`, `git://`,
/// `file://`, or `user@host:path`).
pub fn isRemoteGitUrl(spec: []const u8) bool {
    if (std.mem.startsWith(u8, spec, "https://") or
        std.mem.startsWith(u8, spec, "http://") or
        std.mem.startsWith(u8, spec, "ssh://") or
        std.mem.startsWith(u8, spec, "git://") or
        std.mem.startsWith(u8, spec, "file://") or
        std.mem.startsWith(u8, spec, "git@"))
    {
        return true;
    }
    // Check SCP-style `user@host:org/repo.git` (`:` appears before any `/`)
    if (std.mem.indexOfScalar(u8, spec, ':')) |colon_idx| {
        if (colon_idx > 0) {
            const slash_idx = std.mem.indexOfScalar(u8, spec, '/');
            if (slash_idx == null or colon_idx < slash_idx.?) {
                return true;
            }
        }
    }
    return false;
}

/// Infer the default destination directory name from a clone URL or path (e.g.,
/// `"https://github.com/sessions-matthew/zig-vcs.git"` -> `"zig-vcs"`).
pub fn inferCloneDirName(src_arg: []const u8) []const u8 {
    var s = std.mem.trimEnd(u8, src_arg, "/");
    if (std.mem.endsWith(u8, s, ".git")) {
        s = s[0 .. s.len - ".git".len];
    } else if (std.mem.endsWith(u8, s, ".vcs")) {
        s = s[0 .. s.len - ".vcs".len];
    }
    if (std.mem.lastIndexOfAny(u8, s, "/:")) |idx| {
        const tail = s[idx + 1 ..];
        if (tail.len > 0) return tail;
    }
    return if (s.len > 0) s else "repo";
}

/// Detect whether `path` is a local native Git repository (either a working tree with `.git` or a bare repo
/// with `HEAD` and `objects`), rather than a `.vcs` repository.
pub fn isNativeGitRepo(allocator: Allocator, io: Io, path: []const u8) bool {
    if (std.mem.endsWith(u8, path, ".vcs")) return false;
    const vcs_db = std.fmt.allocPrint(allocator, "{s}/.vcs/db.vcs", .{path}) catch return false;
    defer allocator.free(vcs_db);
    if (Io.Dir.cwd().statFile(io, vcs_db, .{})) |_| return false else |_| {}

    const dot_git_head = std.fmt.allocPrint(allocator, "{s}/.git/HEAD", .{path}) catch return false;
    defer allocator.free(dot_git_head);
    if (Io.Dir.cwd().statFile(io, dot_git_head, .{})) |_| return true else |_| {}

    const bare_head = std.fmt.allocPrint(allocator, "{s}/HEAD", .{path}) catch return false;
    defer allocator.free(bare_head);
    if (Io.Dir.cwd().statFile(io, bare_head, .{})) |_| return true else |_| {}

    return false;
}

/// Detect whether `spec` is either a network Git URL (`https://...`, `git@...`) or a local `.git` repository.
pub fn isGitRemote(allocator: Allocator, io: Io, spec: []const u8) bool {
    return isRemoteGitUrl(spec) or isNativeGitRepo(allocator, io, spec);
}

/// Load a local native Git repository at `git_repo_path` into an in-memory `RepoDb` by running
/// `git -c core.quotePath=false -C <git_repo_path> fast-export --all --signed-tags=strip`
/// and parsing the stream via `importFastExportStream`.
pub fn loadRepoDbFromNativeGit(allocator: Allocator, io: Io, git_repo_path: []const u8) !RepoDb {
    return loadNativeGit(allocator, io, git_repo_path, null);
}
fn loadNativeGit(allocator: Allocator, io: Io, git_repo_path: []const u8, spool_directory: ?[]const u8) !RepoDb {
    var db = try RepoDb.initNew(allocator, git_repo_path);
    errdefer db.deinit();
    if (spool_directory) |directory| {
        try Io.Dir.cwd().createDirPath(io, directory);
        try sqlite_repo.beginImportSpool(&db, io, directory);
    }

    var child = try std.process.spawn(io, .{
        .argv = &.{
            "git",
            "-c",
            "core.quotePath=false",
            "-c",
            "core.packedGitWindowSize=32m",
            "-c",
            "core.packedGitLimit=256m",
            "-c",
            "core.deltaBaseCacheLimit=64m",
            "-C",
            git_repo_path,
            "fast-export",
            "--all",
            "--signed-tags=strip",
            "--reencode=yes",
            "--tag-of-filtered-object=drop",
        },
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .ignore,
    });
    defer child.kill(io);

    var ring = try PipeChunkRing.init(allocator);
    defer ring.deinit(allocator);
    var producer_ctx: PipeProducerCtx = .{ .ring = &ring, .file = child.stdout.?, .io = io };
    const producer = try std.Thread.spawn(.{}, PipeProducerCtx.run, .{&producer_ctx});
    var producer_joined = false;
    defer if (!producer_joined) {
        ring.abort(io);
        child.kill(io);
        producer.join();
    };
    try importFastExportReaderRing(allocator, &db, &ring, io);
    producer.join();
    producer_joined = true;

    const term = try child.wait(io);
    if (term != .exited or term.exited != 0) {
        if (db.commits.items.len > 1) return error.GitFastExportFailed;
        // Distinguish a valid unborn 0-commit Git repo from a broken/corrupt Git invocation
        const git_dir_chk = std.process.run(allocator, io, .{
            .argv = &.{ "git", "-C", git_repo_path, "rev-parse", "--git-dir" },
        }) catch return error.GitFastExportFailed;
        defer allocator.free(git_dir_chk.stdout);
        defer allocator.free(git_dir_chk.stderr);
        if (git_dir_chk.term != .exited or git_dir_chk.term.exited != 0) return error.GitFastExportFailed;
        const head_chk = std.process.run(allocator, io, .{
            .argv = &.{ "git", "-C", git_repo_path, "rev-parse", "--verify", "HEAD" },
        }) catch return error.GitFastExportFailed;
        defer allocator.free(head_chk.stdout);
        defer allocator.free(head_chk.stderr);
        if (head_chk.term == .exited and head_chk.term.exited == 0) return error.GitFastExportFailed;
    }

    // Bind `wt0` to the Git repository's `HEAD` branch if `symbolic-ref --short HEAD` resolves
    if (std.process.run(allocator, io, .{
        .argv = &.{ "git", "-C", git_repo_path, "symbolic-ref", "--short", "HEAD" },
    })) |head_res| {
        defer allocator.free(head_res.stdout);
        defer allocator.free(head_res.stderr);
        if (head_res.term == .exited and head_res.term.exited == 0) {
            const head_br_name = std.mem.trim(u8, head_res.stdout, " \t\r\n");
            if (db.findBranchByName(head_br_name)) |br_id| {
                if (db.worktrees.items.len > 0) {
                    db.worktrees.items[0].branch_id = br_id;
                    const hcid = db.branches.items[br_id].head_commit;
                    db.worktrees.items[0].working_tree_id = db.commits.items[hcid].root_tree_id;
                    db.worktrees.items[0].is_dirty = false;
                    try db.ensureActiveViewTreesMaterialized();
                }
            }
        }
    } else |_| {}

    return db;
}

/// Load a remote or local Git repository (`https://...`, `git@...`, or local `.git` path) into an
/// in-memory `RepoDb`. For remote URLs, maintains a bare Git transport mirror inside `<vcs_dir>/git-remote-cache`.
pub fn loadRepoDbFromGitRemote(
    allocator: Allocator,
    io: Io,
    vcs_dir: []const u8,
    remote_spec: []const u8,
) !RepoDb {
    if (isNativeGitRepo(allocator, io, remote_spec)) {
        return loadNativeGit(allocator, io, remote_spec, vcs_dir);
    }

    const cache_dir = try std.fmt.allocPrint(allocator, "{s}/git-remote-cache", .{vcs_dir});
    defer allocator.free(cache_dir);
    const cache_head = try std.fmt.allocPrint(allocator, "{s}/HEAD", .{cache_dir});
    defer allocator.free(cache_head);

    const has_cache = if (Io.Dir.cwd().statFile(io, cache_head, .{})) |_| true else |_| false;
    if (!has_cache) {
        try Io.Dir.cwd().createDirPath(io, vcs_dir);
        progress.reportStage("Cloning remote Git repository...");
        const clone_res = try std.process.run(allocator, io, .{
            .argv = &.{ "git", "clone", "--bare", "--", remote_spec, cache_dir },
        });
        defer allocator.free(clone_res.stdout);
        defer allocator.free(clone_res.stderr);
        if (clone_res.term != .exited or clone_res.term.exited != 0) {
            return error.GitCloneFailed;
        }
    } else {
        progress.reportStage("Fetching remote Git refs...");
        const fetch_res = try std.process.run(allocator, io, .{
            .argv = &.{
                "git",
                "-C",
                cache_dir,
                "fetch",
                "--prune",
                "--",
                remote_spec,
                "+refs/heads/*:refs/heads/*",
                "+refs/tags/*:refs/tags/*",
            },
        });
        defer allocator.free(fetch_res.stdout);
        defer allocator.free(fetch_res.stderr);
        if (fetch_res.term != .exited or fetch_res.term.exited != 0) {
            return error.GitFetchFailed;
        }
    }

    return loadNativeGit(allocator, io, cache_dir, vcs_dir);
}

/// Export an in-memory `RepoDb` back to a local `.git` repository OR a remote Git URL (`https://...`, `git@...`).
pub fn exportRepoDbToGitRemote(
    allocator: Allocator,
    io: Io,
    vcs_dir: []const u8,
    db: *const RepoDb,
    remote_spec: []const u8,
    branch_opt: ?[]const u8,
    force: bool,
) !void {
    if (isNativeGitRepo(allocator, io, remote_spec)) {
        return exportRepoDbToNativeGit(allocator, io, db, remote_spec, branch_opt);
    }

    const cache_dir = try std.fmt.allocPrint(allocator, "{s}/git-remote-cache", .{vcs_dir});
    defer allocator.free(cache_dir);
    const cache_head = try std.fmt.allocPrint(allocator, "{s}/HEAD", .{cache_dir});
    defer allocator.free(cache_head);

    if (Io.Dir.cwd().statFile(io, cache_head, .{})) |_| {} else |_| {
        try Io.Dir.cwd().createDirPath(io, cache_dir);
        const init_res = try std.process.run(allocator, io, .{
            .argv = &.{ "git", "init", "--bare", cache_dir },
        });
        defer allocator.free(init_res.stdout);
        defer allocator.free(init_res.stderr);
    }

    try exportRepoDbToNativeGit(allocator, io, db, cache_dir, branch_opt);

    const br = branch_opt orelse "main";
    const refspec = try std.fmt.allocPrint(allocator, "refs/heads/{s}:refs/heads/{s}", .{ br, br });
    defer allocator.free(refspec);

    progress.reportStage("Pushing to Git remote...");
    const push_res = if (force)
        try std.process.run(allocator, io, .{
            .argv = &.{ "git", "-C", cache_dir, "push", "--force", "--", remote_spec, refspec },
        })
    else
        try std.process.run(allocator, io, .{
            .argv = &.{ "git", "-C", cache_dir, "push", "--", remote_spec, refspec },
        });
    defer allocator.free(push_res.stdout);
    defer allocator.free(push_res.stderr);
    if (push_res.term != .exited or push_res.term.exited != 0) {
        return error.GitPushFailed;
    }
}

/// Export an in-memory `RepoDb` back into a native Git repository at `git_repo_path` via
/// `git fast-import --force --quiet`, and if the target Git repository is a non-bare working
/// tree, update its checkout for `branch_opt`.
pub fn exportRepoDbToNativeGit(
    allocator: Allocator,
    io: Io,
    db: *const RepoDb,
    git_repo_path: []const u8,
    branch_opt: ?[]const u8,
) !void {
    const stream = try emitFastExportStream(allocator, db);
    defer allocator.free(stream);

    const dot_git_head = try std.fmt.allocPrint(allocator, "{s}/.git/HEAD", .{git_repo_path});
    defer allocator.free(dot_git_head);
    const is_non_bare = if (Io.Dir.cwd().statFile(io, dot_git_head, .{})) |_| true else |_| false;

    var import_child = try std.process.spawn(io, .{
        .argv = &.{ "git", "-C", git_repo_path, "fast-import", "--force", "--quiet" },
        .stdin = .pipe,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    errdefer import_child.kill(io);

    if (import_child.stdin) |stdin_file| {
        const write_res = stdin_file.writeStreamingAll(io, stream);
        stdin_file.close(io);
        import_child.stdin = null;
        try write_res;
    }
    const import_term = try import_child.wait(io);
    if (import_term != .exited or import_term.exited != 0) {
        return error.GitFastImportFailed;
    }

    if (is_non_bare) {
        const target_br = branch_opt orelse "main";
        const co_res = try std.process.run(allocator, io, .{
            .argv = &.{ "git", "-C", git_repo_path, "checkout", "-f", target_br },
        });
        defer allocator.free(co_res.stdout);
        defer allocator.free(co_res.stderr);
    }
}

test "Git Bi-Directional Interop: round-trips commits, branches, merges, and multi-path trees via fast-export stream" {
    const gpa = std.testing.allocator;

    // 1. Build a multi-branch repository with a merge commit in `db1`
    var db1 = try RepoDb.initNew(gpa, "/tmp/git-interop-1");
    defer db1.deinit();

    try db1.editFile(0, "src/lib.zig", "pub const version = 1;\n// ANCHOR\npub const port = 8080;\n");
    try db1.editFile(0, "README.md", "# Project\n");
    _ = try db1.commitWorktree(0, "alice", "Initial project structure");

    _ = try db1.switchBranch(0, "feat");
    try db1.editFile(0, "src/lib.zig", "pub const version = 2;\n// ANCHOR\npub const port = 8080;\n");
    _ = try db1.commitWorktree(0, "bob", "Bump version on feat");

    _ = try db1.switchBranch(0, "main");
    try db1.editFile(0, "src/lib.zig", "pub const version = 1;\n// ANCHOR\npub const port = 9090;\n");
    _ = try db1.commitWorktree(0, "alice", "Update port on main");

    _ = try db1.mergeBranch(0, "feat", "alice", "Merge feat into main");

    // 2. Emit standard `git fast-export` stream from `db1`
    const stream = try emitFastExportStream(gpa, &db1);
    defer gpa.free(stream);

    // 3. Import the stream into a brand-new `db2`
    var db2 = try RepoDb.initNew(gpa, "/tmp/git-interop-2");
    defer db2.deinit();

    try importFastExportStream(gpa, &db2, stream);

    // 4. Verify `db2` has the exact same commits, branches, merge parent links, and merged file content!
    try std.testing.expectEqual(db1.commits.items.len, db2.commits.items.len);
    try std.testing.expectEqual(db1.branches.items.len, db2.branches.items.len);

    const main_br2 = db2.findBranchByName("main").?;
    const feat_br2 = db2.findBranchByName("feat").?;
    const main_head2 = db2.branches.items[main_br2].head_commit;
    try std.testing.expectEqual(@as(CommitId, 4), main_head2);
    try std.testing.expect(db2.commits.items[main_head2].parent2 != null);
    try std.testing.expectEqual(db2.branches.items[feat_br2].head_commit, db2.commits.items[main_head2].parent2.?);

    const merged_tree2 = (try db2.getTree(db2.commits.items[main_head2].root_tree_id)).*;
    const lib_hash2 = merged_tree2.getPathSum("src/lib.zig").?.getCleanHash().?;
    try std.testing.expectEqualStrings(
        "pub const version = 2;\n// ANCHOR\npub const port = 9090;\n",
        db2.getBlob(lib_hash2).?,
    );
}

test "Disk-spooled Git import preserves history, deltas, modes and cleans up" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const directory = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer a.free(directory);
    var original = try RepoDb.initNew(a, "/tmp/original");
    defer original.deinit();
    const shared = try a.alloc(u8, 2048);
    defer a.free(shared);
    @memset(shared, 97);
    for (0..20) |rev| {
        const bytes = try std.fmt.allocPrint(a, "{s}revision={d}\n", .{ shared, rev });
        defer a.free(bytes);
        try original.editFileWithMode(0, "script", bytes, .executable);
        _ = try original.commitWorktree(0, "alice", "revision");
    }
    const stream = try emitFastExportStream(a, &original);
    defer a.free(stream);
    const snapshot_path = try std.fmt.allocPrint(a, "{s}/imported.vcs", .{directory});
    defer a.free(snapshot_path);
    var imported = try RepoDb.initNew(a, "/tmp/imported");
    var owned = true;
    defer if (owned) imported.deinit();
    try sqlite_repo.beginImportSpool(&imported, io, directory);
    const spool_path = try a.dupe(u8, imported.runtime_cache.?.blob_backing.?.cleanup.?.path);
    defer a.free(spool_path);
    try importFastExportStream(a, &imported, stream);
    try std.testing.expectEqual(original.commits.items.len, imported.commits.items.len);
    for (original.commits.items, imported.commits.items) |old, new| {
        try std.testing.expectEqual((try original.getTree(old.root_tree_id)).computeTreeHash(), (try imported.getTree(new.root_tree_id)).computeTreeHash());
    }
    for (imported.blobs.items) |blob| {
        try std.testing.expect(blob.stored);
        try std.testing.expectEqual(@as(usize, 0), blob.bytes.len + blob.delta_bytes.len);
    }
    try imported.saveToFile(io, snapshot_path);
    var loaded = try RepoDb.loadFromFile(a, io, snapshot_path);
    defer loaded.deinit();
    _ = try loaded.verifyIntegrity();
    const portable = try loaded.serializeToBytes(a);
    defer a.free(portable);
    var restored = try RepoDb.deserializeFromBytes(a, portable);
    defer restored.deinit();
    _ = try restored.verifyIntegrity();
    imported.deinit();
    owned = false;
    try std.testing.expectError(error.FileNotFound, Io.Dir.cwd().statFile(io, spool_path, .{}));
}

test "Incremental fast-export import handles M/D, deleteall, duplicate paths, tags without oplog bloat, and D/F conflicts" {
    const gpa = std.testing.allocator;

    const stream =
        \\blob
        \\mark :1
        \\data 4
        \\one
        \\
        \\blob
        \\mark :2
        \\data 4
        \\two
        \\
        \\blob
        \\mark :3
        \\data 6
        \\three
        \\
        \\commit refs/heads/main
        \\mark :10
        \\committer Alice <alice@example.com> 1700000001 +0000
        \\data 4
        \\c1
        \\
        \\M 100644 :1 a.txt
        \\M 100644 :2 b.txt
        \\M 100755 :3 b.txt
        \\M 100644 :1 dir/sub.txt
        \\
        \\commit refs/heads/main
        \\mark :11
        \\committer Alice <alice@example.com> 1700000002 +0000
        \\data 4
        \\c2
        \\
        \\from :10
        \\D a.txt
        \\M 100644 :1 a.txt
        \\D b.txt
        \\M 100644 :2 dir
        \\
        \\commit refs/heads/main
        \\mark :12
        \\committer Alice <alice@example.com> 1700000003 +0000
        \\data 4
        \\c3
        \\
        \\from :11
        \\deleteall
        \\M 100644 :3 final.txt
        \\
        \\tag v0.1
        \\from :11
        \\tagger Alice <alice@example.com> 1700000002 +0000
        \\data 4
        \\tag
        \\
        \\reset refs/tags/v0.2
        \\from :12
        \\
    ;

    var db = try RepoDb.initNew(gpa, "/tmp/git-interop-inc");
    defer db.deinit();

    try importFastExportStream(gpa, &db, stream);

    // Tags during bulk import must not emit per-tag oplog snapshots
    try std.testing.expectEqual(@as(usize, 0), db.oplog.items.len);
    try std.testing.expectEqual(@as(?CommitId, 2), db.findTagByName("v0.1"));
    try std.testing.expectEqual(@as(?CommitId, 3), db.findTagByName("v0.2"));

    // c1: b.txt latest M won (mark :3, executable)
    const t1 = try db.getTree(db.commits.items[1].root_tree_id);
    try std.testing.expectEqual(tree_sum.FileMode.executable, t1.getPathMode("b.txt").?);
    try std.testing.expectEqualStrings("three\n", db.getBlob(t1.getPathSum("b.txt").?.getCleanHash().?).?);

    // c2: a.txt survived (D then M), b.txt deleted, dir vs dir/sub.txt flagged as D/F conflict
    const t2_id = db.commits.items[2].root_tree_id;
    try std.testing.expect(db.treeHasConflicts(t2_id));
    const t2 = try db.getTree(t2_id);
    try std.testing.expect(t2.getPathSum("a.txt") != null);
    try std.testing.expect(t2.getPathSum("b.txt") == null);
    try std.testing.expect(t2.getPathSum("dir") != null);
    try std.testing.expect(t2.getPathSum("dir/sub.txt") != null);

    // c3: deleteall cleared everything except final.txt
    const t3 = try db.getTree(db.commits.items[3].root_tree_id);
    try std.testing.expectEqual(@as(usize, 1), t3.entries.items.len);
    try std.testing.expect(!db.treeHasConflicts(db.commits.items[3].root_tree_id));
    try std.testing.expectEqualStrings("three\n", db.getBlob(t3.getPathSum("final.txt").?.getCleanHash().?).?);

    _ = try db.verifyIntegrity();
}
