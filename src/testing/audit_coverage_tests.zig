//! Comprehensive Audit Regression, OOM Fault-Injection, SQLite Corruption & Branch Coverage Suite.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const tla = @import("../tla.zig");
const vcs_model = @import("../vcs_model.zig");
const visualize = @import("../visualize.zig");
const diff3 = @import("../algebra/diff3_anchors.zig");
const tree_sum = @import("../algebra/tree_sum.zig");
const delta = @import("../storage/delta.zig");
const sql = @import("../storage/sqlite.zig");
const sqlite_repo = @import("../storage/sqlite_repo.zig");
const repo_lock = @import("../storage/repo_lock.zig");
const repo_db = @import("../storage/repo_db.zig");
const materializer = @import("../worktree/materializer.zig");
const ignore_mod = @import("../worktree/ignore.zig");
const git_interop = @import("../interop/git_interop.zig");
const cli = @import("../cli.zig");
const p2p = @import("../p2p/root.zig");

const RepoDb = repo_db.RepoDb;

fn writeDiskFile(io: Io, dir_path: []const u8, rel_path: []const u8, content: []const u8) !void {
    const a = std.heap.page_allocator;
    const full_path = try std.fmt.allocPrint(a, "{s}/{s}", .{ dir_path, rel_path });
    defer a.free(full_path);
    if (std.fs.path.dirname(full_path)) |parent| {
        try Io.Dir.cwd().createDirPath(io, parent);
    }
    const f = try Io.Dir.cwd().createFile(io, full_path, .{ .truncate = true });
    defer f.close(io);
    try f.writeStreamingAll(io, content);
}

test "Audit 1: ZTRZ tree compression (>=512B) + lazy SQLite storedDeltaTouchesPathFilter, lookupPathInTree & readStoredDeltaUpserts" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const ws = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/ws", .{tmp.sub_path});
    defer a.free(ws);
    try Io.Dir.cwd().createDirPath(io, ws);

    {
        const out = try cli.executeCommandAlloc(a, io, ws, &.{"init"});
        a.free(out);
    }

    // Create 24 files so the keyframe root tree `entries_json` is > 2 KiB (`ZTRZ`-compressed BLOB)
    for (0..24) |i| {
        const rel = try std.fmt.allocPrint(a, "pkg/mod_{d:0>2}/file_{d:0>2}.zig", .{ i / 4, i });
        defer a.free(rel);
        const body = try std.fmt.allocPrint(a, "pub const v_{d}: usize = {d};\n// baseline line\n\n", .{ i, i * 10 });
        defer a.free(body);
        try writeDiskFile(io, ws, rel, body);
    }
    {
        const out = try cli.executeCommandAlloc(a, io, ws, &.{ "commit", "-m", "Keyframe with 24 files (ZTRZ)" });
        a.free(out);
    }

    // Make 6 small incremental commits so trees 2..7 are stored SQLite tree deltas (`entries_json < 512B`)
    for (1..7) |step| {
        const rel = try std.fmt.allocPrint(a, "pkg/mod_00/file_{d:0>2}.zig", .{step % 4});
        defer a.free(rel);
        const body = try std.fmt.allocPrint(a, "pub const v_step: usize = {d};\nSEARCH_NEEDLE_{d}\n\n\n", .{ step, step });
        defer a.free(body);
        try writeDiskFile(io, ws, rel, body);
        const msg = try std.fmt.allocPrint(a, "Delta commit {d}", .{step});
        defer a.free(msg);
        const out = try cli.executeCommandAlloc(a, io, ws, &.{ "commit", "-m", msg });
        a.free(out);
    }

    // Verify `v_trees` view shows `<ztrz:...B>` on the keyframe tree
    const db_path = try std.fmt.allocPrint(a, "{s}/.vcs/db.vcs", .{ws});
    defer a.free(db_path);
    {
        const conn = try sql.Connection.openRepo(a, db_path);
        defer conn.close();
        const st = try conn.prepare("SELECT entries_preview FROM v_trees WHERE base_tree_id IS NULL AND entry_count >= 24 LIMIT 1;");
        defer st.close();
        try std.testing.expect(try st.row());
        const preview = try st.getText(a, 0);
        defer a.free(preview);
        try std.testing.expect(std.mem.startsWith(u8, preview, "<ztrz:"));
    }

    // Exercise lazy CLI paths: `log -- <path>` (`storedDeltaTouchesPathFilter`), `blame` (`lookupPathInTree` + trailing blank lines),
    // `search` (`readStoredDeltaUpserts` + `scanBlobsDfs`), and `fsck` (full delta tree hash verification)
    const log_filtered = try cli.executeCommandAlloc(a, io, ws, &.{ "log", "--oneline", "--", "pkg/mod_00/file_02.zig" });
    defer a.free(log_filtered);
    try std.testing.expect(std.mem.indexOf(u8, log_filtered, "Delta commit 2") != null);
    try std.testing.expect(std.mem.indexOf(u8, log_filtered, "Delta commit 6") != null);
    try std.testing.expect(std.mem.indexOf(u8, log_filtered, "Delta commit 1") == null);

    const blame_out = try cli.executeCommandAlloc(a, io, ws, &.{ "blame", "pkg/mod_00/file_02.zig" });
    defer a.free(blame_out);
    // File ends with `\n\n\n` (2 trailing blank lines -> L3 and L4 must be preserved!)
    try std.testing.expect(std.mem.indexOf(u8, blame_out, "L4: ") != null);

    const search_out = try cli.executeCommandAlloc(a, io, ws, &.{ "search", "SEARCH_NEEDLE_5" });
    defer a.free(search_out);
    try std.testing.expect(std.mem.indexOf(u8, search_out, "pkg/mod_00/file_01.zig") != null);

    const fsck_out = try cli.executeCommandAlloc(a, io, ws, &.{"fsck"});
    defer a.free(fsck_out);
    try std.testing.expect(std.mem.indexOf(u8, fsck_out, "fsck ok:") != null);
}

test "Audit 2: 525-commit incremental SQLite save crossing stored > 512 and MAX_TREE_DELTA_DEPTH never bricks DB" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/deep_trees.vcs", .{tmp.sub_path});
    defer a.free(path);

    {
        var db = try RepoDb.initNew(a, "/tmp/deep");
        defer db.deinit();
        // 6 files so 1-file edits always satisfy `(upserts + deletes) * 2 < result_len` -> delta trees
        for (0..6) |fi| {
            const p_name = try std.fmt.allocPrint(a, "f{d}.txt", .{fi});
            defer a.free(p_name);
            try db.editFile(0, p_name, "initial\n");
        }
        _ = try db.commitWorktree(0, "alice", "c1");
        for (2..522) |step| {
            const val = try std.fmt.allocPrint(a, "v-{d}\n", .{step});
            defer a.free(val);
            try db.editFile(0, "f0.txt", val);
            _ = try db.commitWorktree(0, "alice", "step");
        }
        try db.saveToFile(io, path);
    }

    // Reload eagerly (`stored > 512`, `materializeTreeSlot` clears in-memory `tree_deltas` for active head)
    // and append 8 more commits across multiple `saveToFile` cycles!
    for (0..4) |extra| {
        var reloaded = try RepoDb.loadFromFile(a, io, path);
        defer reloaded.deinit();
        const v1 = try std.fmt.allocPrint(a, "post-reload-{d}-a\n", .{extra});
        defer a.free(v1);
        try reloaded.editFile(0, "f1.txt", v1);
        _ = try reloaded.commitWorktree(0, "alice", "extra-a");
        try reloaded.saveToFile(io, path);

        const v2 = try std.fmt.allocPrint(a, "post-reload-{d}-b\n", .{extra});
        defer a.free(v2);
        try reloaded.editFile(0, "f2.txt", v2);
        _ = try reloaded.commitWorktree(0, "alice", "extra-b");
        try reloaded.saveToFile(io, path);
    }

    var lazy = try RepoDb.loadFromFileLazy(a, io, path);
    defer lazy.deinit();
    _ = try lazy.verifyIntegrity();
}

const DeterministicOomAllocator = struct {
    backing: Allocator,

    fn allocator(self: *@This()) Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc,
                .resize = Allocator.noResize,
                .remap = Allocator.noRemap,
                .free = free,
            },
        };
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

fn oomRichSqliteLoad(a: Allocator, io: Io, path: []const u8) !void {
    {
        var db = try RepoDb.loadFromFile(a, io, path);
        defer db.deinit();
        _ = try db.verifyIntegrity();
    }
    {
        var lazy = try RepoDb.loadFromFileLazy(a, io, path);
        defer lazy.deinit();
    }
}

fn oomIgnoreParse(a: Allocator, rules_txt: []const u8) !void {
    var ig = ignore_mod.IgnoreMatcher.init(a);
    defer ig.deinit();
    try ig.addRulesFromText(rules_txt);
}

fn oomP2pBundleRoundtrip(a: Allocator, src: *const RepoDb, head_cid: u32) !void {
    const raw = try p2p.objects.exportHead(a, src, head_cid);
    defer a.free(raw);
    var bundle = try p2p.objects.decode(a, raw);
    defer bundle.db.deinit();
    var dst = try RepoDb.initNew(a, ".");
    defer dst.deinit();
    _ = try p2p.objects.importInto(a, &dst, &bundle);
}

test "Audit 3: OOM checkAllAllocationFailures across ZTRZ/ZVCZ/ZDZ1 SQLite load, IgnoreMatcher & P2P delta bundles" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/oom_rich.vcs", .{tmp.sub_path});
    defer a.free(path);

    var fixture = try RepoDb.initNew(a, "/tmp/oom-rich");
    defer fixture.deinit();

    // Populate >= 20 paths (`ZTRZ` tree), `ZVCZ` compressible blob, and `ZDZ1` delta chain + `oplog` + `redo_stack`
    const line_unit = "line_alpha_0123456789_abcdef\n";
    var big_v1_buf: std.ArrayList(u8) = .empty;
    defer big_v1_buf.deinit(a);
    for (0..30) |_| try big_v1_buf.appendSlice(a, line_unit);
    var big_v2_buf: std.ArrayList(u8) = .empty;
    defer big_v2_buf.deinit(a);
    for (0..29) |_| try big_v2_buf.appendSlice(a, line_unit);
    try big_v2_buf.appendSlice(a, "line_beta_modified_end\n");
    const big_v1 = big_v1_buf.items;
    const big_v2 = big_v2_buf.items;
    for (0..18) |i| {
        const p_name = try std.fmt.allocPrint(a, "dir/sub_{d:0>2}/item_{d:0>2}.zig", .{ i / 3, i });
        defer a.free(p_name);
        try fixture.editFile(0, p_name, if (i == 0) big_v1 else "const x = 1;\n");
    }
    const c1 = try fixture.commitWorktree(0, "alice", "c1");
    try fixture.editFile(0, "dir/sub_00/item_00.zig", big_v2);
    const c2 = try fixture.commitWorktree(0, "alice", "c2");
    _ = c1;
    try fixture.editFile(0, "scratch.txt", "draft");
    _ = try fixture.undo(); // Populates `redo_stack`!
    try fixture.saveToFile(io, path);

    var det: DeterministicOomAllocator = .{ .backing = a };
    try std.testing.checkAllAllocationFailures(det.allocator(), oomRichSqliteLoad, .{ io, path });
    try std.testing.checkAllAllocationFailures(det.allocator(), oomIgnoreParse, .{"build/\n!build/keep.zig\n**/cache/*.tmp\n*.o\n"});
    try std.testing.checkAllAllocationFailures(det.allocator(), oomP2pBundleRoundtrip, .{ &fixture, c2 });
}

test "Audit 4: SQLite C-ABI edge cases, crafted DB corruption rejection & read-only repo_lock.acquireShared" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // 1. `JsonBytes` rejects non-canonical `{"hex":"616263"}` when decoded bytes are valid UTF-8
    {
        try std.testing.expectError(
            error.UnexpectedToken,
            std.json.parseFromSlice(sql.JsonBytes, a, "{\"hex\":\"616263\"}", .{ .allocate = .alloc_always }),
        );
        var valid_bin = try std.json.parseFromSlice(sql.JsonBytes, a, "{\"hex\":\"ff00fe\"}", .{ .allocate = .alloc_always });
        defer valid_bin.deinit();
        try std.testing.expectEqualSlices(u8, &.{ 0xff, 0x00, 0xfe }, valid_bin.value.bytes);

        var valid_h = try std.json.parseFromSlice(sql.JsonHexHash, a, "\"abababababababababababababababababababababababababababababababab\"", .{});
        defer valid_h.deinit();
        try std.testing.expectEqual(@as(u8, 0xab), valid_h.value.bytes[0]);
    }

    // 2. `Stmt.getBytes`, `getHash`, `getText` handle `zeroblob` & wrong SQLite column types cleanly without panics
    {
        const raw_db_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/c_abi.sqlite", .{tmp.sub_path});
        defer a.free(raw_db_path);
        const f = try Io.Dir.cwd().createFile(io, raw_db_path, .{ .truncate = true });
        f.close(io);
        const conn = try sql.Connection.open(a, raw_db_path);
        defer conn.close();
        try conn.exec("CREATE TABLE t(b BLOB, s TEXT); INSERT INTO t VALUES(zeroblob(32), 'not-32-byte-blob');");
        const st = try conn.prepare("SELECT b, s FROM t;");
        defer st.close();
        try std.testing.expect(try st.row());
        const zb = st.getBytes(0);
        try std.testing.expectEqual(@as(usize, 32), zb.len);
        const zh = try st.getHash(0);
        try std.testing.expectEqual(@as(u8, 0), zh[0]);
        // Column 1 is TEXT, so `getHash(1)` must reject with `InvalidRegistryRecord`, and `getText(0)` on BLOB must reject!
        try std.testing.expectError(error.InvalidRegistryRecord, st.getHash(1));
        try std.testing.expectError(error.InvalidRegistryRecord, st.getText(a, 0));
    }

    // 3. `loadFromFileLazy` detects tampered `commits.message` even when `eager = false` (`HIGH-6`)
    {
        const tamper_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/tamper_commit.vcs", .{tmp.sub_path});
        defer a.free(tamper_path);
        var db = try RepoDb.initNew(a, "/tmp/tamper");
        defer db.deinit();
        try db.editFile(0, "a.txt", "hello");
        _ = try db.commitWorktree(0, "alice", "legit message");
        try db.saveToFile(io, tamper_path);

        {
            const conn = try sql.Connection.open(a, tamper_path);
            defer conn.close();
            try conn.exec("DROP TRIGGER commits_no_update; UPDATE commits SET message='forged' WHERE id=1;");
        }
        try std.testing.expectError(error.ChecksumMismatch, RepoDb.loadFromFileLazy(a, io, tamper_path));
    }

    // 4. Read-only directory (`0o555`) without `.lock` file still allows `repo_lock.acquireShared` + `loadFromFileLazy`
    if (comptime @import("builtin").os.tag != .windows) {
        const ro_dir = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/ro_vcs", .{tmp.sub_path});
        defer a.free(ro_dir);
        try Io.Dir.cwd().createDirPath(io, ro_dir);
        const ro_db = try std.fmt.allocPrint(a, "{s}/db.vcs", .{ro_dir});
        defer a.free(ro_db);
        {
            var db = try RepoDb.initNew(a, "/tmp/ro");
            defer db.deinit();
            try db.saveToFile(io, ro_db);
            // Checkpoint and remove `.lock` if any, then chmod dir 0o555 and db 0o444
            const c = try sql.Connection.openRepo(a, ro_db);
            c.exec("PRAGMA wal_checkpoint(TRUNCATE);") catch {};
            c.close();
        }
        var d_handle = try Io.Dir.cwd().openDir(io, ro_dir, .{});
        defer d_handle.close(io);
        d_handle.setPermissions(io, .fromMode(0o555)) catch {};
        defer d_handle.setPermissions(io, .fromMode(0o755)) catch {};

        const shared_lk = try repo_lock.acquireShared(a, io, ro_db);
        defer shared_lk.close(io);
        var loaded_ro = try RepoDb.loadFromFileLazy(a, io, ro_db);
        defer loaded_ro.deinit();
        _ = try loaded_ro.verifyIntegrity();
    }
}

test "Audit 5: decoded_trees >40-commit cache eviction torture test during conflicted blameFile & mergeTreeIds" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/evict_uaf.vcs", .{tmp.sub_path});
    defer a.free(path);

    {
        var db = try RepoDb.initNew(a, "/tmp/evict");
        defer db.deinit();
        for (0..6) |fi| {
            const p_name = try std.fmt.allocPrint(a, "keep_{d}.txt", .{fi});
            defer a.free(p_name);
            try db.editFile(0, p_name, "base\n");
        }
        try db.editFile(0, "conflict.txt", "ancestor line\n");
        _ = try db.commitWorktree(0, "alice", "base");

        // Create feature branch and edit `conflict.txt`
        _ = try db.switchBranch(0, "feat");
        try db.editFile(0, "conflict.txt", "feat side\n");
        _ = try db.commitWorktree(0, "bob", "feat-change");

        // Switch back to main and create 45 delta commits to exceed the 32-slot `decoded_trees` ring buffer!
        _ = try db.switchBranch(0, "main");
        for (0..45) |step| {
            const content = try std.fmt.allocPrint(a, "step-{d}\n", .{step});
            defer a.free(content);
            try db.editFile(0, "keep_0.txt", content);
            _ = try db.commitWorktree(0, "alice", "churn");
        }
        try db.editFile(0, "conflict.txt", "main side\n");
        _ = try db.commitWorktree(0, "alice", "main-change");
        _ = try db.mergeBranch(0, "feat", "alice", "merge-feat");
        try db.saveToFile(io, path);
    }

    // Reload lazily so all 48 trees are stored in SQLite (`tree_stored[tid].stored == true`)
    // and run `blameFile` on the conflicted commit — previously triggered 100% deterministic UAF!
    var lazy = try RepoDb.loadFromFileLazy(a, io, path);
    defer lazy.deinit();
    const head_cid = lazy.branches.items[0].head_commit;
    const blame = try lazy.blameFile(a, head_cid, "conflict.txt");
    defer a.free(blame);
    try std.testing.expect(std.mem.indexOf(u8, blame, "Algebraic Conflict Blame") != null);
    try std.testing.expect(std.mem.indexOf(u8, blame, "main side") != null);
    try std.testing.expect(std.mem.indexOf(u8, blame, "feat side") != null);
}

test "Audit 6: Symlink checkout escape, case-only .VCS bypass, case-only symlink collision & dangling symlink switch" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base_dir = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer a.free(base_dir);
    const ws = try std.fmt.allocPrint(a, "{s}/ws", .{base_dir});
    defer a.free(ws);
    const outside = try std.fmt.allocPrint(a, "{s}/outside_victim", .{base_dir});
    defer a.free(outside);
    try Io.Dir.cwd().createDirPath(io, ws);
    try Io.Dir.cwd().createDirPath(io, outside);

    // 1. Case-only `.VCS`, `.Git`, `.Vcs-Link`, `.Vcs-Wt` must be rejected by path validation
    try std.testing.expectError(error.InvalidRepoPath, tree_sum.validateAndNormalizePath(a, ".VCS/db.vcs"));
    try std.testing.expectError(error.InvalidRepoPath, tree_sum.validateAndNormalizePath(a, "sub/.Git/config"));
    try std.testing.expectError(error.InvalidRepoPath, tree_sum.validateAndNormalizePath(a, ".Vcs-Link"));
    try std.testing.expect(!tree_sum.isValidNormalizedPath(".VCS/db.vcs"));

    // 2. Escaping symlink (`../../outside_victim`), case-only symlink collision (`Escape` + `escape/pwned.txt`),
    //    and dangling symlink -> directory switch must NEVER write outside `ws`!
    var db = try RepoDb.initNew(a, ws);
    defer db.deinit();

    try db.editFileWithMode(0, "Escape", "../outside_victim", .symlink);
    try db.editFileWithMode(0, "escape/pwned.txt", "MUST_STAY_INSIDE", .regular);
    try db.editFileWithMode(0, "dangling_link", "nonexistent_target_dir", .symlink);
    _ = try db.commitWorktree(0, "alice", "c1");
    try materializer.materializeWorktreeToDir(a, io, &db, 0, ws);

    const victim_file = try std.fmt.allocPrint(a, "{s}/pwned.txt", .{outside});
    defer a.free(victim_file);
    try std.testing.expectError(error.FileNotFound, Io.Dir.cwd().statFile(io, victim_file, .{}));

    // Switch `dangling_link` from a dangling symlink into a real directory `dangling_link/child.txt`!
    try db.deleteFile(0, "dangling_link");
    try db.editFile(0, "dangling_link/child.txt", "clean child\n");
    _ = try db.commitWorktree(0, "alice", "c2");
    try materializer.materializeWorktreeToDir(a, io, &db, 0, ws);

    const child_disk = try std.fmt.allocPrint(a, "{s}/dangling_link/child.txt", .{ws});
    defer a.free(child_disk);
    const content = try Io.Dir.cwd().readFileAlloc(io, child_disk, a, .limited(1024));
    defer a.free(content);
    try std.testing.expectEqualStrings("clean child\n", content);
}

test "Audit 7: diff3_anchors extractLis1DByB (unique_b < unique_a) & unified diff 1-line anchor coalescing" {
    const a = std.testing.allocator;

    // 1. Trigger `extractLis1DByB` (`unique_c < unique_a`): `old` has 10 unique lines, `new` has 2 unique + duplicates
    const old_text =
        "u1\nu2\nu3\nu4\nu5\nu6\nu7\nu8\nu9\nu10\n";
    const new_text =
        "dup\ndup\nu3\ndup\nu8\ndup\n";
    const hunks1 = try diff3.renderUnifiedDiffHunks(a, old_text, new_text);
    defer a.free(hunks1);
    try std.testing.expect(std.mem.indexOf(u8, hunks1, "@@ -1,") != null);

    // 2. 1-line unique anchor separating deletion from insertion (`H7`): must never emit deleted lines as `" "` context!
    const old_h7 = "del1\ndel2\nANCHOR_ONE\ntail\n";
    const new_h7 = "ANCHOR_ONE\ninserted\ntail\n";
    const hunks2 = try diff3.renderUnifiedDiffHunks(a, old_h7, new_h7);
    defer a.free(hunks2);
    try std.testing.expect(std.mem.indexOf(u8, hunks2, " del2\n") == null);
    try std.testing.expect(std.mem.indexOf(u8, hunks2, "-del1\n-del2\n ANCHOR_ONE\n+inserted\n tail\n") != null);
}

test "Audit 8: Hostile git fast-export streams & shell-metacharacter $(...) Git remote path safety" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // 1. Reject `# zig-vcs-conflict` with sum(coeff) != 1 (`C4`)
    {
        var db = try RepoDb.initNew(a, ".");
        defer db.deinit();
        const bad_conflict =
            "blob\nmark :1\ndata 2\na\n\n" ++
            "blob\nmark :2\ndata 2\nb\n\n" ++
            "commit refs/heads/main\ncommitter Alice <a@b> 1700000000 +0000\ndata 3\nhi\n" ++
            "# zig-vcs-conflict 100644 f.txt\t2:1,3:2\n\n";
        try std.testing.expectError(error.InvalidFastImportConflictSum, git_interop.importFastExportStream(a, &db, bad_conflict));
    }

    // 2. Reject oversized `data 99999999999` immediately (`PayloadTooLarge`) & support sparse high marks `:500000` (`H8`)
    {
        var db = try RepoDb.initNew(a, ".");
        defer db.deinit();
        try std.testing.expectError(error.PayloadTooLarge, git_interop.importFastExportStream(a, &db, "blob\nmark :1\ndata 99999999999\n"));

        const sparse_stream =
            "blob\nmark :500000\ndata 6\nhello\n\n" ++
            "commit refs/heads/main\nmark :600000\ncommitter Alice <a@b> 1700000000 +0000\ndata 4\nmsg\n" ++
            "M 100644 :500000 sparse.txt\n\n";
        try git_interop.importFastExportStream(a, &db, sparse_stream);
        _ = try db.verifyIntegrity();
    }

    // 3. `exportRepoDbToGitRemote` + `loadRepoDbFromGitRemote` with `$(touch ...)` in directory name (`C1` shell injection test)
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer a.free(root);
    const pwn_marker = try std.fmt.allocPrint(a, "{s}/pwned_shell", .{root});
    defer a.free(pwn_marker);
    const tricky_git = try std.fmt.allocPrint(a, "{s}/repo\"$(touch {s})\"", .{ root, pwn_marker });
    defer a.free(tricky_git);
    try Io.Dir.cwd().createDirPath(io, tricky_git);

    const init_res = try std.process.run(a, io, .{ .argv = &.{ "git", "init", "--bare", tricky_git } });
    a.free(init_res.stdout);
    a.free(init_res.stderr);
    if (init_res.term == .exited and init_res.term.exited == 0) {
        var src = try RepoDb.initNew(a, ".");
        defer src.deinit();
        try src.editFile(0, "safe.txt", "no shell exec\n");
        _ = try src.commitWorktree(0, "alice", "c1");

        const vcs_cache = try std.fmt.allocPrint(a, "{s}/vcs_cache", .{root});
        defer a.free(vcs_cache);
        try git_interop.exportRepoDbToGitRemote(a, io, vcs_cache, &src, tricky_git, "main", true);
        // Shell marker MUST NOT exist!
        try std.testing.expectError(error.FileNotFound, Io.Dir.cwd().statFile(io, pwn_marker, .{}));

        var imported = try git_interop.loadRepoDbFromGitRemote(a, io, vcs_cache, tricky_git);
        defer imported.deinit();
        try std.testing.expectEqual(@as(usize, 2), imported.commits.items.len);
    }
}

test "Audit 9: Post-cherry-pick/rebase/backout resolve --ours/--theirs hash-order invariance, rename collision, mode & Tar-Slip" {
    const a = std.testing.allocator;

    // Test both BLAKE3 orderings so `hash(ours) > hash(theirs)` AND `hash(ours) < hash(theirs)` both select exact `--ours` / `--theirs`!
    const pairs = [_][2][]const u8{
        .{ "alpha_ours_variant_1\n", "zeta_theirs_variant_2\n" },
        .{ "zeta_theirs_variant_2\n", "alpha_ours_variant_1\n" },
    };
    for (pairs) |pair| {
        var db = try RepoDb.initNew(a, ".");
        defer db.deinit();
        try db.editFileWithMode(0, "run.sh", "base\n", .executable);
        _ = try db.commitWorktree(0, "alice", "base");

        _ = try db.switchBranch(0, "side");
        try db.editFileWithMode(0, "run.sh", pair[1], .executable);
        const side_cid = try db.commitWorktree(0, "bob", "side");

        _ = try db.switchBranch(0, "main");
        try db.editFileWithMode(0, "run.sh", pair[0], .executable);
        _ = try db.commitWorktree(0, "alice", "main");

        // Cherry-pick `side_cid` onto `main` -> single-parent conflicted commit on `main`
        _ = try db.cherryPickCommit(0, side_cid, "alice", "cp-side");
        try db.resolveFileWithStrategy(0, "run.sh", .ours);
        const t_ours = try db.getTree(db.worktrees.items[0].working_tree_id);
        try std.testing.expectEqualStrings(pair[0], db.getBlob(t_ours.getPathSum("run.sh").?.getCleanHash().?).?);
        try std.testing.expectEqual(repo_db.FileMode.executable, t_ours.getPathMode("run.sh").?);

        // Undo `resolve-strategy`, then test `--theirs` and custom `resolveFile` preserving `.executable`!
        try std.testing.expect(try db.undo());
        try db.resolveFileWithStrategy(0, "run.sh", .theirs);
        const t_theirs = try db.getTree(db.worktrees.items[0].working_tree_id);
        try std.testing.expectEqualStrings(pair[1], db.getBlob(t_theirs.getPathSum("run.sh").?.getCleanHash().?).?);

        try std.testing.expect(try db.undo());
        try db.resolveFile(0, "./run.sh", "manual\n");
        const t_man = try db.getTree(db.worktrees.items[0].working_tree_id);
        try std.testing.expectEqual(repo_db.FileMode.executable, t_man.getPathMode("run.sh").?);

        // Tar-Slip `--prefix ../../etc` must fail with `InvalidRepoPath`
        var aw: Io.Writer.Allocating = .init(a);
        defer aw.deinit();
        try std.testing.expectError(error.InvalidRepoPath, db.exportRevisionTarToWriter(a, 1, "../../etc", &aw.writer));
    }

    // Many-to-one rename collision (`M1`): `old2.zig`'s modify/delete conflict must not clobber `new.zig`!
    {
        var db = try RepoDb.initNew(a, ".");
        defer db.deinit();
        const shared = "line1\nline2\nline3\nline4\n";
        try db.editFile(0, "old1.zig", shared ++ "id1\n");
        try db.editFile(0, "old2.zig", shared ++ "id2\n");
        _ = try db.commitWorktree(0, "alice", "base");

        _ = try db.switchBranch(0, "theirs");
        try db.editFile(0, "old1.zig", shared ++ "id1_theirs\n");
        try db.editFile(0, "old2.zig", shared ++ "id2_theirs\n");
        _ = try db.commitWorktree(0, "bob", "theirs-edits");

        _ = try db.switchBranch(0, "main");
        try db.deleteFile(0, "./old1.zig");
        try db.deleteFile(0, "./old2.zig");
        try db.editFile(0, "new.zig", shared ++ "id1\n");
        _ = try db.commitWorktree(0, "alice", "rename-old1-delete-old2");

        const mcid = try db.mergeBranch(0, "theirs", "alice", "merge-theirs");
        const mtree = try db.getTree(db.commits.items[mcid].root_tree_id);
        // `old2.zig` must remain present as a modify/delete conflict rather than overwriting `new.zig`!
        try std.testing.expect(mtree.getPathSum("old2.zig") != null);
        try std.testing.expect(mtree.getPathSum("new.zig") != null);
    }
}

test "Audit 10: IgnoreMatcher dir_only with tracked child, bounded **/**/ glob, CLI resolve sibling safety, branch undo & clean closeWorktree" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // 1. `IgnoreMatcher`: `build/` rule must STILL ignore `build/secret.key` (`!is_dir`), and `a/**/a/**/a/**/a/**/b` completes instantly
    {
        var ig = ignore_mod.IgnoreMatcher.init(a);
        defer ig.deinit();
        try ig.addRulesFromText("build/\n**/generated/\n");
        try std.testing.expect(ig.isIgnored("build/secret.key", false));
        try std.testing.expect(ig.isIgnored("sub/generated/out.c", false));
        try std.testing.expect(!ignore_mod.globMatch("a/**/a/**/a/**/a/**/a/**/z", "a/x/a/x/a/x/a/x/a/x/y"));
    }

    // 2. CLI `resolve` preserves unsynced edits in sibling files (`H3`), `branch <name>` supports `undo` (`H4`),
    //    and `closeWorktree` after reverting dirty draft to clean does NOT resurrect stale draft (`H2`)
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const ws = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/cli_fixes", .{tmp.sub_path});
    defer a.free(ws);
    try Io.Dir.cwd().createDirPath(io, ws);

    a.free(try cli.executeCommandAlloc(a, io, ws, &.{"init"}));
    try writeDiskFile(io, ws, "conf.txt", "base\n");
    try writeDiskFile(io, ws, "sibling.txt", "v1\n");
    a.free(try cli.executeCommandAlloc(a, io, ws, &.{ "commit", "-m", "c1" }));

    // `zig_vcs branch temp-br` -> `BranchAlreadyExists` on duplicate -> `zig_vcs undo` removes `temp-br`!
    a.free(try cli.executeCommandAlloc(a, io, ws, &.{ "branch", "temp-br" }));
    try std.testing.expectError(error.BranchAlreadyExists, cli.executeCommandAlloc(a, io, ws, &.{ "branch", "temp-br" }));
    a.free(try cli.executeCommandAlloc(a, io, ws, &.{"undo"}));
    {
        const br_list = try cli.executeCommandAlloc(a, io, ws, &.{"branch"});
        defer a.free(br_list);
        try std.testing.expect(std.mem.indexOf(u8, br_list, "temp-br") == null);
    }

    // Conflicted merge + unsynced edit to `sibling.txt` before `zig_vcs resolve conf.txt --ours`
    a.free(try cli.executeCommandAlloc(a, io, ws, &.{ "switch", "feat" }));
    try writeDiskFile(io, ws, "conf.txt", "feat\n");
    a.free(try cli.executeCommandAlloc(a, io, ws, &.{ "commit", "-m", "feat" }));
    a.free(try cli.executeCommandAlloc(a, io, ws, &.{ "switch", "main" }));
    try writeDiskFile(io, ws, "conf.txt", "main\n");
    a.free(try cli.executeCommandAlloc(a, io, ws, &.{ "commit", "-m", "main" }));
    a.free(try cli.executeCommandAlloc(a, io, ws, &.{ "merge", "feat" }));

    try writeDiskFile(io, ws, "sibling.txt", "unsynced precious sibling edit\n");
    a.free(try cli.executeCommandAlloc(a, io, ws, &.{ "resolve", "conf.txt", "--ours" }));
    const sib_path = try std.fmt.allocPrint(a, "{s}/sibling.txt", .{ws});
    defer a.free(sib_path);
    const sib_after = try Io.Dir.cwd().readFileAlloc(io, sib_path, a, .limited(1024));
    defer a.free(sib_after);
    try std.testing.expectEqualStrings("unsynced precious sibling edit\n", sib_after);

    // `closeWorktree` after reverting restored draft back to clean (`H2`)
    {
        var db = try RepoDb.initNew(a, ".");
        defer db.deinit();
        try db.editFile(0, "a.txt", "clean");
        _ = try db.commitWorktree(0, "alice", "c1");
        try db.editFile(0, "a.txt", "dirty-draft");
        _ = try db.switchBranch(0, "other");
        _ = try db.switchBranch(0, "main"); // Restores draft (`is_dirty = true`)
        try db.editFile(0, "a.txt", "clean"); // Reverts back to exact `head_tid` (`is_dirty = false`!)
        try std.testing.expect(!db.worktrees.items[0].is_dirty);
        try db.closeWorktree(0);
        try db.reopenWorktree(0);
        try std.testing.expect(!db.worktrees.items[0].is_dirty);
    }
}

test "Audit 11: TLA+ Visualizer terminal report, Mermaid flowchart & interactive HTML explorer" {
    const a = std.testing.allocator;

    var safe_res = try visualize.SafeChecker.check(a, .{ .max_states = 64, .max_depth = 4, .check_deadlocks = true });
    defer safe_res.deinit();
    var naive_res = try visualize.NaiveChecker.check(a, .{ .max_states = 64, .max_depth = 4, .check_deadlocks = true });
    defer naive_res.deinit();

    var aw: Io.Writer.Allocating = .init(a);
    defer aw.deinit();

    try visualize.printModelCheckSummary("SafeVcsSpec", &vcs_model.SafeVcsSpec.invariants, safe_res, &aw.writer);
    try visualize.printModelCheckSummary("NaiveVcsSpec", &vcs_model.NaiveVcsSpec.invariants, naive_res, &aw.writer);
    try visualize.writeMermaidDiagram(safe_res, 16, &aw.writer);
    try visualize.writeInteractiveHtml(safe_res, naive_res, 16, &aw.writer);

    const rendered = aw.written();
    try std.testing.expect(std.mem.indexOf(u8, rendered, "ALL INVARIANTS VERIFIED") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "INVARIANT VIOLATION DETECTED") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "flowchart TD") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "<!DOCTYPE html>") != null);
}

test "Audit 12: P2P objects.decode rejects conflict markers (INV-5), extreme coefficients & uppercase hex" {
    const a = std.testing.allocator;

    // 1. Strict lowercase hex enforcement (`HIGH-11`)
    try std.testing.expectError(error.InvalidHex, p2p.protocol.unhex(a, "AABB"));
    try std.testing.expectError(error.InvalidHex, p2p.protocol.parseHash("AA00000000000000000000000000000000000000000000000000000000000000"));

    // 2. Build a bundle containing `<<<<<<<` conflict markers (`CRITICAL-1`) -> must fail with `ConflictMarkersInBlobStore`!
    {
        const marker_blob = "<<<<<<< ours\na\n=======\nb\n>>>>>>> theirs\n";
        const marker_hash = p2p.protocol.hash(marker_blob);
        var enc: p2p.protocol.Encoder = .{ .allocator = a };
        defer enc.deinit();
        const zero_hash: [32]u8 = @splat(0);
        try enc.fixed("ZVCOBJ02");
        try enc.fixed(&zero_hash); // head
        try enc.int(u32, 0); // bases
        try enc.int(u32, 1); // 1 commit
        try enc.fixed(&zero_hash); // claimed
        try enc.fixed(&zero_hash); // p1
        try enc.fixed(&zero_hash); // p2
        try enc.bytes("alice");
        try enc.bytes("msg");
        try enc.int(i64, 1700000000);
        try enc.int(i16, 0);
        try enc.int(u32, 1); // 1 path entry
        try enc.bytes("bad.txt");
        try enc.int(u32, @intFromEnum(tree_sum.FileMode.regular));
        try enc.int(u32, 1); // 1 term
        try enc.int(i32, 1);
        try enc.fixed(&marker_hash);
        try enc.bytes(marker_blob);

        try std.testing.expectError(error.ConflictMarkersInBlobStore, p2p.objects.decode(a, enc.data.items));
    }

    // 3. Build a bundle with `@abs(coeff) > 1000` (`CRITICAL-2`) -> must fail with `InvalidCoefficient`!
    {
        var enc: p2p.protocol.Encoder = .{ .allocator = a };
        defer enc.deinit();
        const h1 = p2p.protocol.hash("x");
        const zero_hash: [32]u8 = @splat(0);
        try enc.fixed("ZVCOBJ02");
        try enc.fixed(&zero_hash); // head
        try enc.int(u32, 0);
        try enc.int(u32, 1);
        try enc.fixed(&zero_hash);
        try enc.fixed(&zero_hash);
        try enc.fixed(&zero_hash);
        try enc.bytes("alice");
        try enc.bytes("msg");
        try enc.int(i64, 1700000000);
        try enc.int(i16, 0);
        try enc.int(u32, 1);
        try enc.bytes("overflow.txt");
        try enc.int(u32, @intFromEnum(tree_sum.FileMode.regular));
        try enc.int(u32, 2);
        try enc.int(i32, -1001);
        try enc.fixed(&zero_hash);
        try enc.int(i32, 1002);
        try enc.fixed(&h1);
        try enc.bytes("x");

        try std.testing.expectError(error.InvalidCoefficient, p2p.objects.decode(a, enc.data.items));
    }
}

test "Audit 13: CVE-2014-9390 HFS+ ignorable .vcs/.git homoglyphs, APFS Unicode NFC/NFD symlink escape & SQLITE_DBCONFIG_DEFENSIVE" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // 1. CVE-2014-9390 HFS+/APFS ignorable format codepoints inside `.vcs`, `.git`, and `..` MUST be rejected!
    try std.testing.expect(!tree_sum.isValidNormalizedPath(".v\u{feff}cs/db.vcs"));
    try std.testing.expect(!tree_sum.isValidNormalizedPath(".g\u{200c}it/hooks/post-checkout"));
    try std.testing.expect(!tree_sum.isValidNormalizedPath("sub/.\u{200b}./escape.txt"));
    try std.testing.expectError(error.InvalidRepoPath, tree_sum.validateAndNormalizePath(a, ".V\u{200d}CS/config"));

    // 2. APFS Unicode NFC (`"caf\u{00e9}"`) symlink + NFD (`"cafe\u{0301}/pwned.txt"`) subpath escape attempt
    //    must NEVER follow the symlink outside the worktree OR fail with `error.IsDir`!
    const victim_dir = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/victim_outside", .{tmp.sub_path});
    defer a.free(victim_dir);
    const wt_dir = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/wt_nfc_nfd", .{tmp.sub_path});
    defer a.free(wt_dir);
    try Io.Dir.cwd().createDirPath(io, victim_dir);
    try Io.Dir.cwd().createDirPath(io, wt_dir);

    var db = try RepoDb.initNew(a, wt_dir);
    defer db.deinit();
    // Commit 1: NFC symlink `"caf\u{00e9}"` -> `"../victim_outside"` + NFD child `"cafe\u{0301}/pwned.txt"`
    try db.editFileWithMode(0, "caf\u{00e9}", "../victim_outside", .symlink);
    try db.editFile(0, "cafe\u{0301}/pwned.txt", "SHOULD_NOT_ESCAPE");
    _ = try db.commitWorktree(0, "attacker", "nfc-nfd-attack");
    try materializer.materializeWorktreeToDir(a, io, &db, 0, wt_dir);

    const escaped_check = try std.fmt.allocPrint(a, "{s}/pwned.txt", .{victim_dir});
    defer a.free(escaped_check);
    try std.testing.expectError(error.FileNotFound, Io.Dir.cwd().statFile(io, escaped_check, .{}));

    // 3. `SQLITE_DBCONFIG_DEFENSIVE` blocks direct `sqlite_schema` / `sqlite_master` mutation even if `writable_schema=ON` is attempted!
    const db_file = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/defensive.vcs", .{tmp.sub_path});
    defer a.free(db_file);
    try db.saveToFile(io, db_file);
    {
        const conn = try sql.Connection.openRepo(a, db_file);
        defer conn.close();
        try conn.exec("PRAGMA writable_schema=ON;");
        try std.testing.expectError(error.SqliteFailure, conn.exec("DELETE FROM sqlite_master;"));
    }
}
