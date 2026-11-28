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


// ============================================================================
// Audit 14: Multi-Actor CLI Onboarding, Mid-Chunk Interrupted Transfer Resume,
//           Protected-Branch CI Proposal Merge, Seed Replica & Standby Failover
// ============================================================================

test "Audit 14: Multi-actor CLI onboarding, mid-chunk interrupted sync-publish resume, CI proposal merge & standby failover" {
    if (comptime !@import("p2p_options").iroh) return error.SkipZigTest;
    const a = std.testing.allocator;
    const io = std.testing.io;
    const p2p_host = @import("../p2p/host.zig");
    const p2p_life = @import("../p2p/lifecycle.zig");
    const p2p_proto = @import("../p2p/protocol.zig");
    const p2p_obj = @import("../p2p/objects.zig");
    const collab_cli = @import("../collab/cli.zig");
    const collab_sync = @import("../collab/sync.zig");
    const collab_types = @import("../collab/types.zig");
    const collab_store = @import("../collab/store.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);

    // Put private keys outside any `.vcs` workspace in `/private/tmp` (`0o600` custody rule)
    var nonce: [12]u8 = undefined;
    try io.randomSecure(&nonce);
    const key_dir = try std.fmt.allocPrint(a, "/private/tmp/zig-vcs-audit14-{s}", .{std.fmt.bytesToHex(nonce, .lower)});
    defer a.free(key_dir);
    try Io.Dir.cwd().createDirPath(io, key_dir);
    defer Io.Dir.cwd().deleteTree(io, key_dir) catch {};

    const owner_key_file = try std.fmt.allocPrint(a, "{s}/owner.key", .{key_dir});
    defer a.free(owner_key_file);
    const owner_dev_file = try std.fmt.allocPrint(a, "{s}/owner.dev", .{key_dir});
    defer a.free(owner_dev_file);
    const contrib_key_file = try std.fmt.allocPrint(a, "{s}/contrib.key", .{key_dir});
    defer a.free(contrib_key_file);
    const contrib_dev_file = try std.fmt.allocPrint(a, "{s}/contrib.dev", .{key_dir});
    defer a.free(contrib_dev_file);
    const seed_key_file = try std.fmt.allocPrint(a, "{s}/seed.key", .{key_dir});
    defer a.free(seed_key_file);
    const seed_dev_file = try std.fmt.allocPrint(a, "{s}/seed.dev", .{key_dir});
    defer a.free(seed_dev_file);
    const next_owner_key_file = try std.fmt.allocPrint(a, "{s}/next_owner.key", .{key_dir});
    defer a.free(next_owner_key_file);
    const backup_file = try std.fmt.allocPrint(a, "{s}/failover.bak", .{key_dir});
    defer a.free(backup_file);

    const server_dir = try std.fmt.allocPrint(a, "{s}/server", .{key_dir});
    defer a.free(server_dir);
    const repos_dir = try std.fmt.allocPrint(a, "{s}/repos", .{key_dir});
    defer a.free(repos_dir);
    const owner_ws = try std.fmt.allocPrint(a, "{s}/owner_ws", .{root});
    defer a.free(owner_ws);
    const contrib_ws = try std.fmt.allocPrint(a, "{s}/contrib_ws", .{root});
    defer a.free(contrib_ws);
    const seed_ws = try std.fmt.allocPrint(a, "{s}/seed_ws", .{root});
    defer a.free(seed_ws);
    const seed_replica_dir = try std.fmt.allocPrint(a, "{s}/seed_replica", .{root});
    defer a.free(seed_replica_dir);
    const standby_dir = try std.fmt.allocPrint(a, "{s}/standby_promoted", .{root});
    defer a.free(standby_dir);
    const srv_log = try std.fmt.allocPrint(a, "{s}/server.jsonl", .{root});
    defer a.free(srv_log);

    for ([_][]const u8{ owner_ws, contrib_ws, seed_ws }) |ws| {
        try Io.Dir.cwd().createDirPath(io, ws);
        const out = try cli.executeCommandAlloc(a, io, ws, &.{"init"});
        a.free(out);
    }

    // 1. Provision all 4 actors' Ed25519 user keys & delegated device certificates purely via CLI!
    const parsePubHex = struct {
        fn get(text: []const u8) ![]const u8 {
            const idx = std.mem.indexOf(u8, text, ": ") orelse return error.UnexpectedOutput;
            return std.mem.trim(u8, text[idx + 2 ..], " \r\n\t");
        }
    }.get;

    const owner_id_out = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "identity", owner_key_file });
    defer a.free(owner_id_out);
    const owner_pub_hex = try parsePubHex(owner_id_out);
    {
        const d = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "device", owner_key_file, owner_dev_file, "4000000000" });
        a.free(d);
    }

    const contrib_id_out = try cli.executeCommandAlloc(a, io, contrib_ws, &.{ "peer", "identity", contrib_key_file });
    defer a.free(contrib_id_out);
    const contrib_pub_hex = try parsePubHex(contrib_id_out);
    {
        const d = try cli.executeCommandAlloc(a, io, contrib_ws, &.{ "peer", "device", contrib_key_file, contrib_dev_file, "4000000000" });
        a.free(d);
    }

    const seed_id_out = try cli.executeCommandAlloc(a, io, seed_ws, &.{ "peer", "identity", seed_key_file });
    defer a.free(seed_id_out);
    const seed_pub_hex = try parsePubHex(seed_id_out);
    {
        const d = try cli.executeCommandAlloc(a, io, seed_ws, &.{ "peer", "device", seed_key_file, seed_dev_file, "4000000000" });
        a.free(d);
    }

    const next_owner_id_out = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "identity", next_owner_key_file });
    defer a.free(next_owner_id_out);
    const next_owner_pub_hex = try parsePubHex(next_owner_id_out);

    // 2. Initialize Multi-Tenant Server & create `"core"` repository via CLI, then launch live 4-worker QUIC host
    {
        const s_init = try cli.executeCommandAlloc(a, io, root, &.{ "peer", "server", "init", server_dir, repos_dir, owner_pub_hex, "--json" });
        defer a.free(s_init);
        const s_create = try cli.executeCommandAlloc(a, io, root, &.{ "peer", "server", "repo", "create", server_dir, "core", owner_pub_hex, "--json" });
        defer a.free(s_create);
    }
    const server_repo_ws = try std.fmt.allocPrint(a, "{s}/core", .{repos_dir});
    defer a.free(server_repo_ws);
    {
        const g_owner = try cli.executeCommandAlloc(a, io, server_repo_ws, &.{ "peer", "grant", owner_key_file, owner_pub_hex, "maintainer", "main", "4000000000" });
        defer a.free(g_owner);
    }
    const server_registry_db = try std.fmt.allocPrint(a, "{s}/manager.sqlite", .{server_dir});
    defer a.free(server_registry_db);

    const ServerThread = struct {
        fn run(alloc: std.mem.Allocator, io_h: std.Io, reg_p: []const u8, log_p: []const u8, err_out: *?anyerror) void {
            var f = Io.Dir.cwd().createFile(io_h, log_p, .{}) catch |e| {
                err_out.* = e;
                return;
            };
            defer f.close(io_h);
            var wbuf: [4096]u8 = undefined;
            var fw = f.writer(io_h, &wbuf);
            p2p_host.serveManagerOutput(alloc, io_h, reg_p, @splat(0xa5), true, false, &fw.interface, true) catch |e| {
                err_out.* = e;
                return;
            };
            fw.interface.flush() catch {};
        }
    };
    var srv_err: ?anyerror = null;
    const srv_th = try std.Thread.spawn(.{}, ServerThread.run, .{ a, io, server_registry_db, srv_log, &srv_err });
    var srv_stopped = false;
    defer if (!srv_stopped) {
        p2p_life.stopping.store(true, .release);
        srv_th.join();
    };

    var server_link: ?[]u8 = null;
    defer if (server_link) |l| a.free(l);
    for (0..200) |_| {
        if (Io.Dir.cwd().readFileAlloc(io, srv_log, a, .limited(65536))) |bytes| {
            defer a.free(bytes);
            var lines = std.mem.splitScalar(u8, bytes, '\n');
            while (lines.next()) |line| {
                if (std.mem.indexOf(u8, line, "\"event\":\"repository\"") != null) {
                    const RepoEvt = struct { link: []const u8 };
                    const parsed = try std.json.parseFromSlice(RepoEvt, a, line, .{ .ignore_unknown_fields = true });
                    defer parsed.deinit();
                    server_link = try a.dupe(u8, parsed.value.link);
                    break;
                }
            }
            if (server_link != null) break;
        } else |_| {}
        io.sleep(.fromMilliseconds(15), .awake) catch {};
    }
    try std.testing.expect(server_link != null);
    const link_str = server_link.?;
    const parsed_link = try @import("../collab/link.zig").Link.parse(link_str);
    const project_hex = std.fmt.bytesToHex(parsed_link.project, .lower);

    // 3. Owner publishes initial `main`, then locks `main` behind 1-approval + `"ci"` check policy;
    //    Contributor requests access via `join_request` and Owner approves via `join_approve`!
    const engine_file = try std.fmt.allocPrint(a, "{s}/engine.zig", .{owner_ws});
    defer a.free(engine_file);
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = engine_file, .data = "pub const version = 1;\n" });
    {
        const o1 = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "commit", "-m", "bootstrap main" });
        defer a.free(o1);
        const o2 = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "add", "origin", link_str, owner_dev_file });
        defer a.free(o2);
        const o3 = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "publish", "origin", "--local", "--json" });
        defer a.free(o3);
        try std.testing.expect(std.mem.indexOf(u8, o3, "\"ok\":true") != null);
    }

    const policy_cmd = try std.fmt.allocPrint(
        a,
        "{{\"action\":\"policy_set\",\"expected_version\":0,\"policy\":{{\"approvals\":1,\"allow_author_approval\":false,\"required_checks\":[\"ci\"],\"trusted_verifiers\":[\"{s}\"],\"protected_branches\":[\"main\"]}}}}",
        .{owner_pub_hex},
    );
    defer a.free(policy_cmd);
    {
        const pol_out = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "call", link_str, owner_dev_file, "00000000000000000000000000000001", policy_cmd, "--local" });
        defer a.free(pol_out);
        try std.testing.expect(std.mem.indexOf(u8, pol_out, "\"ok\":true") != null);
    }

    // Contributor submits `join_request` for `"proposals/feat-big"`
    {
        const j_out = try cli.executeCommandAlloc(
            a,
            io,
            contrib_ws,
            &.{ "peer", "call", link_str, contrib_dev_file, "00000000000000000000000000000002", "{\"action\":\"join_request\",\"id\":\"join-contrib\",\"target\":\"proposals/feat-big\",\"text\":\"ready to contribute\"}", "--local" },
        );
        defer a.free(j_out);
        try std.testing.expect(std.mem.indexOf(u8, j_out, "\"ok\":true") != null);
    }

    // Owner mints signed grant tokens (`contributor` on `proposals/feat-big`, `reader` on `main`, `seed` on `project`) via CLI
    const contrib_grant_raw = try cli.executeCommandAlloc(a, io, server_repo_ws, &.{ "peer", "grant-token", owner_key_file, contrib_pub_hex, "contributor", "proposals/feat-big", "4000000000" });
    defer a.free(contrib_grant_raw);
    const contrib_grant_hex = std.mem.trim(u8, contrib_grant_raw, " \r\n\t");

    const reader_grant_raw = try cli.executeCommandAlloc(a, io, server_repo_ws, &.{ "peer", "grant-token", owner_key_file, contrib_pub_hex, "reader", "main", "4000000000" });
    defer a.free(reader_grant_raw);
    const reader_grant_hex = std.mem.trim(u8, reader_grant_raw, " \r\n\t");

    const seed_grant_raw = try cli.executeCommandAlloc(a, io, server_repo_ws, &.{ "peer", "grant-token", owner_key_file, seed_pub_hex, "seed", "project", "4000000000" });
    defer a.free(seed_grant_raw);
    const seed_grant_hex = std.mem.trim(u8, seed_grant_raw, " \r\n\t");

    {
        const approve_json = try std.fmt.allocPrint(a, "{{\"action\":\"join_approve\",\"id\":\"join-contrib\",\"grant\":\"{s}\"}}", .{contrib_grant_hex});
        defer a.free(approve_json);
        const ap_out = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "call", link_str, owner_dev_file, "00000000000000000000000000000003", approve_json, "--local" });
        defer a.free(ap_out);

        const rgrant_json = try std.fmt.allocPrint(a, "{{\"action\":\"grant\",\"grant\":\"{s}\"}}", .{reader_grant_hex});
        defer a.free(rgrant_json);
        const rg_out = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "call", link_str, owner_dev_file, "00000000000000000000000000000004", rgrant_json, "--local" });
        defer a.free(rg_out);

        const sgrant_json = try std.fmt.allocPrint(a, "{{\"action\":\"grant\",\"grant\":\"{s}\"}}", .{seed_grant_hex});
        defer a.free(sgrant_json);
        const sg_out = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "call", link_str, owner_dev_file, "00000000000000000000000000000005", sgrant_json, "--local" });
        defer a.free(sg_out);
    }

    // 4. Contributor fetches `main`, creates a >150 KiB multi-chunk commit on `proposals/feat-big`,
    //    simulates a mid-chunk crash right after Chunk 0 (`65536` bytes), and resumes cleanly via `peer publish`!
    {
        const c1 = try cli.executeCommandAlloc(a, io, contrib_ws, &.{ "peer", "add", "origin", link_str, contrib_dev_file });
        defer a.free(c1);
        const c2 = try cli.executeCommandAlloc(a, io, contrib_ws, &.{ "peer", "fetch", "origin", "--local" });
        defer a.free(c2);
        const tracking_main = try std.fmt.allocPrint(a, "peers/{s}/main", .{project_hex});
        defer a.free(tracking_main);
        const c3 = try cli.executeCommandAlloc(a, io, contrib_ws, &.{ "merge", tracking_main });
        defer a.free(c3);
        const c4 = try cli.executeCommandAlloc(a, io, contrib_ws, &.{ "switch", "proposals/feat-big" });
        defer a.free(c4);
    }

    // Generate 160 KiB deterministic pseudo-random bytes so ZDL1/zlib cannot compress below 2 * 64 KiB chunks!
    const big_payload = try a.alloc(u8, 160 * 1024);
    defer a.free(big_payload);
    {
        var prng = std.Random.DefaultPrng.init(0xdead_beef_cafe_1234);
        prng.random().bytes(big_payload);
    }
    const big_file = try std.fmt.allocPrint(a, "{s}/assets.bin", .{contrib_ws});
    defer a.free(big_file);
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = big_file, .data = big_payload });
    {
        const cm = try cli.executeCommandAlloc(a, io, contrib_ws, &.{ "commit", "-m", "add 160 KiB asset" });
        a.free(cm);
    }

    // Stage local `.pending-*` journal + send `transfer_begin` + ONLY Chunk 0 (`0..65536`), then stop (mid-transfer crash!)
    const contrib_db_path = try std.fmt.allocPrint(a, "{s}/.vcs/db.vcs", .{contrib_ws});
    defer a.free(contrib_db_path);
    const interrupted_id = "11223344556677889900aabbccddeeff";
    var proposal_head_hex: [64]u8 = undefined;
    {
        var stage_arena = std.heap.ArenaAllocator.init(a);
        defer stage_arena.deinit();
        const sa = stage_arena.allocator();

        const contrib_creds = try @import("../p2p/cli.zig").readDevice(sa, io, contrib_dev_file);
        const caller: collab_cli.Caller = .{ .a = sa, .io = io, .path = contrib_db_path, .address = link_str, .credentials = contrib_creds, .local_network = true };
        const Ref = struct { name: []const u8, head: []const u8 };
        const remote_refs = try caller.result(.{ .action = .branches }, null, []Ref);
        var known: std.ArrayList([]const u8) = .empty;
        for (remote_refs) |r| try known.append(sa, r.head);

        var cdb = try RepoDb.loadFromFile(sa, io, contrib_db_path);
        defer cdb.deinit();
        const bid = cdb.findBranchByName("proposals/feat-big").?;
        const cid = cdb.branches.items[bid].head_commit;
        const bundle_bytes = try p2p_obj.exportMissing(sa, &cdb, cid, known.items);
        try std.testing.expect(bundle_bytes.len > 2 * 65536); // Guaranteed >= 3 chunks!

        const head_h = try p2p_obj.headHash(sa, &cdb, cid);
        proposal_head_hex = std.fmt.bytesToHex(head_h, .lower);
        const dev_hex = try p2p_proto.hex(sa, &contrib_creds.certificate.device);
        const scope = try p2p_proto.hex(sa, &p2p_proto.hash(try std.fmt.allocPrint(sa, "{s}:proposals/feat-big:{s}:{s}::", .{ link_str, dev_hex, interrupted_id })));
        const pend_key = try std.fmt.allocPrint(sa, "local.pending.{s}", .{scope});
        const pend_file = try std.fmt.allocPrint(sa, "{s}.pending-{s}", .{ contrib_db_path, scope });

        const pend: collab_sync.Pending = .{
            .id = interrupted_id,
            .address = link_str,
            .branch = "proposals/feat-big",
            .base = try p2p_proto.hex(sa, &@as(p2p_proto.Hash, @splat(0))),
            .head = &proposal_head_hex,
            .device = dev_hex,
            .hash = try p2p_proto.hex(sa, &p2p_proto.hash(bundle_bytes)),
            .size = bundle_bytes.len,
            .creating = true,
            .download = false,
            .seed = false,
            .known = known.items,
        };
        {
            const f = try Io.Dir.cwd().createFile(io, pend_file, .{ .permissions = .fromMode(0o600) });
            defer f.close(io);
            try f.writeStreamingAll(io, bundle_bytes);
            try f.sync(io);
        }
        try cdb.setConfig(pend_key, try collab_store.json(sa, pend));
        try cdb.saveToFile(io, contrib_db_path);

        const deriveReqId = struct {
            fn get(id: []const u8, action: []const u8, off: u64) [16]u8 {
                var h = std.crypto.hash.Blake3.init(.{});
                h.update(id);
                h.update(action);
                var bytes: [8]u8 = undefined;
                std.mem.writeInt(u64, &bytes, off, .little);
                h.update(&bytes);
                var out: [32]u8 = undefined;
                h.final(&out);
                return out[0..16].*;
            }
        }.get;

        _ = try caller.result(.{
            .action = .transfer_begin,
            .id = interrupted_id,
            .target = pend.branch,
            .base = pend.base,
            .head = pend.head,
            .hash = pend.hash,
            .size = pend.size,
            .creating = true,
            .known = pend.known,
        }, deriveReqId(interrupted_id, "begin", 0), collab_types.Transfer);

        // Upload ONLY Chunk 0 (`0..65536`) and stop!
        const chunk0 = bundle_bytes[0..65536];
        const Prog = struct { offset: u64, size: u64 };
        const prog = try caller.result(.{
            .action = .transfer_chunk,
            .id = interrupted_id,
            .offset = 0,
            .data = try p2p_proto.hex(sa, chunk0),
            .hash = try p2p_proto.hex(sa, &p2p_proto.hash(chunk0)),
        }, deriveReqId(interrupted_id, "chunk", 0), Prog);
        try std.testing.expectEqual(@as(u64, 65536), prog.offset);
    }

    // Verify `peer pending` CLI sees the interrupted transfer, then run `peer publish origin proposals/feat-big`
    // to automatically discover the journal and resume from `offset = 65536`!
    {
        const pend_before = try cli.executeCommandAlloc(a, io, contrib_ws, &.{ "peer", "pending" });
        defer a.free(pend_before);
        try std.testing.expect(std.mem.indexOf(u8, pend_before, interrupted_id) != null);

        const resumed_pub = try cli.executeCommandAlloc(a, io, contrib_ws, &.{ "peer", "publish", "origin", "proposals/feat-big", "--local", "--json" });
        defer a.free(resumed_pub);
        try std.testing.expect(std.mem.indexOf(u8, resumed_pub, "\"ok\":true") != null);

        const pend_after = try cli.executeCommandAlloc(a, io, contrib_ws, &.{ "peer", "pending" });
        defer a.free(pend_after);
        try std.testing.expectEqualStrings("[]\n", pend_after);
    }

    // 5. Open Proposal -> Prepare Candidate -> Approve -> Record `"ci"` Check -> Merge -> Seed Replica!
    {
        const open_json = try std.fmt.allocPrint(
            a,
            "{{\"action\":\"proposal_create\",\"id\":\"prop-1\",\"source\":\"proposals/feat-big\",\"target\":\"main\",\"head\":\"{s}\",\"title\":\"Ship 160 KiB asset\"}}",
            .{proposal_head_hex},
        );
        defer a.free(open_json);
        const p_open = try cli.executeCommandAlloc(a, io, contrib_ws, &.{ "peer", "call", link_str, contrib_dev_file, "00000000000000000000000000000006", open_json, "--local" });
        defer a.free(p_open);

        const p_prep = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "call", link_str, owner_dev_file, "00000000000000000000000000000007", "{\"action\":\"proposal_prepare\",\"id\":\"prop-1\",\"expected_version\":1}", "--local" });
        defer a.free(p_prep);

        // Extract `candidate` commit hash from `proposal_prepare` response
        const PrepEnv = struct { result: struct { candidate: []const u8, version: u64 } };
        const prep_parsed = try std.json.parseFromSlice(PrepEnv, a, std.mem.trim(u8, p_prep, " \r\n\t"), .{ .ignore_unknown_fields = true });
        defer prep_parsed.deinit();
        try std.testing.expectEqual(@as(u64, 2), prep_parsed.value.result.version);

        // Merging BEFORE approval & CI check MUST be rejected!
        try std.testing.expectError(
            error.ApprovalsRequired,
            cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "call", link_str, owner_dev_file, "00000000000000000000000000000008", "{\"action\":\"proposal_merge\",\"id\":\"prop-1\",\"expected_version\":2}", "--local" }),
        );

        const rev_json = try std.fmt.allocPrint(a, "{{\"action\":\"proposal_approve\",\"id\":\"prop-1\",\"head\":\"{s}\",\"expected_version\":2}}", .{proposal_head_hex});
        defer a.free(rev_json);
        const p_rev = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "call", link_str, owner_dev_file, "00000000000000000000000000000009", rev_json, "--local" });
        defer a.free(p_rev);

        const chk_json = try std.fmt.allocPrint(
            a,
            "{{\"action\":\"proposal_check\",\"id\":\"prop-1\",\"name\":\"ci\",\"head\":\"{s}\",\"passed\":true,\"command\":\"zig build ci\",\"environment\":\"darwin-arm64\"}}",
            .{prep_parsed.value.result.candidate},
        );
        defer a.free(chk_json);
        const p_chk = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "call", link_str, owner_dev_file, "0000000000000000000000000000000a", chk_json, "--local" });
        defer a.free(p_chk);

        const p_merge = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "call", link_str, owner_dev_file, "0000000000000000000000000000000b", "{\"action\":\"proposal_merge\",\"id\":\"prop-1\",\"expected_version\":2}", "--local" });
        defer a.free(p_merge);
        try std.testing.expect(std.mem.indexOf(u8, p_merge, "\"merged\"") != null);

        // `.seed` role mirrors the >160 KiB merged `main` via multi-chunk `sync-fetch`, while admin exports full `seed` replica!
        const sf_out = try cli.executeCommandAlloc(a, io, seed_ws, &.{ "peer", "sync-fetch", link_str, "main", seed_dev_file, "--local" });
        defer a.free(sf_out);
        try std.testing.expect(std.mem.indexOf(u8, sf_out, "Fetched") != null);

        const s_out = try cli.executeCommandAlloc(a, io, seed_ws, &.{ "peer", "seed", link_str, owner_dev_file, seed_replica_dir, "--local" });
        defer a.free(s_out);
        try std.testing.expect(std.mem.indexOf(u8, s_out, "Seed created") != null);
    }

    // 6. Standby Failover: `handover_fence` freezes primary writes -> `backup` -> `restore` -> `activate-handover` -> `owner-rotate`!
    const fence_raw = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "call", link_str, owner_dev_file, "0000000000000000000000000000000c", "{\"action\":\"handover_fence\"}", "--local" });
    defer a.free(fence_raw);
    const FenceEnv = struct { result: struct { token: []const u8 } };
    const fence_parsed = try std.json.parseFromSlice(FenceEnv, a, std.mem.trim(u8, fence_raw, " \r\n\t"), .{ .ignore_unknown_fields = true });
    defer fence_parsed.deinit();

    // Old primary MUST now reject any new mutation (`AuthorityFenced`)!
    try std.testing.expectError(
        error.AuthorityFenced,
        cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "call", link_str, owner_dev_file, "0000000000000000000000000000000d", "{\"action\":\"task_create\",\"id\":\"stale-write\",\"title\":\"must fail\"}", "--local" }),
    );

    // Stop server cleanly so admin can snapshot & promote standby replica
    p2p_life.stopping.store(true, .release);
    srv_th.join();
    srv_stopped = true;
    if (srv_err) |e| return e;

    {
        const b_out = try cli.executeCommandAlloc(a, io, server_repo_ws, &.{ "peer", "backup", backup_file });
        defer a.free(b_out);
        const r_out = try cli.executeCommandAlloc(a, io, root, &.{ "peer", "restore", backup_file, standby_dir });
        defer a.free(r_out);
        const act_out = try cli.executeCommandAlloc(a, io, standby_dir, &.{ "peer", "activate-handover", owner_key_file, fence_parsed.value.result.token, "--security-current" });
        defer a.free(act_out);
        const rot_out = try cli.executeCommandAlloc(a, io, standby_dir, &.{ "peer", "owner-rotate", owner_key_file, next_owner_key_file });
        defer a.free(rot_out);
        try std.testing.expect(std.mem.indexOf(u8, rot_out, next_owner_pub_hex) != null);

        const fsck_standby = try cli.executeCommandAlloc(a, io, standby_dir, &.{"fsck"});
        defer a.free(fsck_standby);
        try std.testing.expect(std.mem.indexOf(u8, fsck_standby, "fsck ok") != null);

        const fsck_seed = try cli.executeCommandAlloc(a, io, seed_replica_dir, &.{"fsck"});
        defer a.free(fsck_seed);
        try std.testing.expect(std.mem.indexOf(u8, fsck_seed, "fsck ok") != null);

        // Materialize `assets.bin` from `main` HEAD (`@`) in the promoted standby checkout and verify byte-for-byte parity!
        const co_asset = try cli.executeCommandAlloc(a, io, standby_dir, &.{ "restore", "assets.bin", "main" });
        defer a.free(co_asset);
        const promoted_asset = try std.fmt.allocPrint(a, "{s}/assets.bin", .{standby_dir});
        defer a.free(promoted_asset);
        const disk_bytes = try Io.Dir.cwd().readFileAlloc(io, promoted_asset, a, .limited(256 * 1024));
        defer a.free(disk_bytes);
        try std.testing.expectEqualSlices(u8, big_payload, disk_bytes);
    }
}


// ============================================================================
// Audit 15: Unified CLI UX — `zigvcs://` clone/pull/push, `<peer>/<branch>` refs,
//           `pr`/`task`/`join`/`invite` subcommands, human durations, flag & config polish
// ============================================================================

test "Audit 15: Unified CLI UX — zigvcs:// clone/pull/push, origin/main refs, pr/task/join/invite, durations & guards" {
    if (comptime !@import("p2p_options").iroh) return error.SkipZigTest;
    const a = std.testing.allocator;
    const io = std.testing.io;
    const p2p_host = @import("../p2p/host.zig");
    const p2p_life = @import("../p2p/lifecycle.zig");
    const p2p_cli = @import("../p2p/cli.zig");
    const collab_link = @import("../collab/link.zig");
    const human_cli = @import("../collab/human_cli.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);

    var nonce: [12]u8 = undefined;
    try io.randomSecure(&nonce);
    const key_dir = try std.fmt.allocPrint(a, "/private/tmp/zig-vcs-audit15-{s}", .{std.fmt.bytesToHex(nonce, .lower)});
    defer a.free(key_dir);
    try Io.Dir.cwd().createDirPath(io, key_dir);
    defer Io.Dir.cwd().deleteTree(io, key_dir) catch {};

    const owner_home = try std.fmt.allocPrint(a, "{s}/owner_home", .{key_dir});
    defer a.free(owner_home);
    const contrib_home = try std.fmt.allocPrint(a, "{s}/contrib_home", .{key_dir});
    defer a.free(contrib_home);
    try Io.Dir.cwd().createDirPath(io, owner_home);
    try Io.Dir.cwd().createDirPath(io, contrib_home);

    const owner_key_file = try std.fmt.allocPrint(a, "{s}/user.key", .{owner_home});
    defer a.free(owner_key_file);
    const owner_dev_file = try std.fmt.allocPrint(a, "{s}/device.key", .{owner_home});
    defer a.free(owner_dev_file);
    const contrib_key_file = try std.fmt.allocPrint(a, "{s}/user.key", .{contrib_home});
    defer a.free(contrib_key_file);
    const contrib_dev_file = try std.fmt.allocPrint(a, "{s}/device.key", .{contrib_home});
    defer a.free(contrib_dev_file);

    const server_dir = try std.fmt.allocPrint(a, "{s}/server", .{key_dir});
    defer a.free(server_dir);
    const repos_dir = try std.fmt.allocPrint(a, "{s}/repos", .{key_dir});
    defer a.free(repos_dir);
    const owner_ws = try std.fmt.allocPrint(a, "{s}/owner_ws", .{root});
    defer a.free(owner_ws);
    const clone_dir = try std.fmt.allocPrint(a, "{s}/contrib_clone", .{root});
    defer a.free(clone_dir);
    const review_dir = try std.fmt.allocPrint(a, "{s}/review_wt", .{root});
    defer a.free(review_dir);
    const srv_log = try std.fmt.allocPrint(a, "{s}/srv.jsonl", .{root});
    defer a.free(srv_log);

    try Io.Dir.cwd().createDirPath(io, owner_ws);
    {
        const init_out = try cli.executeCommandAlloc(a, io, owner_ws, &.{"init"});
        defer a.free(init_out);
    }

    const parsePubHex = struct {
        fn get(text: []const u8) ![]const u8 {
            const idx = std.mem.indexOf(u8, text, ": ") orelse return error.UnexpectedOutput;
            return std.mem.trim(u8, text[idx + 2 ..], " \r\n\t");
        }
    }.get;

    // 1. Human duration parsing (`30d`, `90d`, `1y`, `+3600`) & short key/device commands
    const id_o = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "identity", owner_key_file });
    defer a.free(id_o);
    const owner_pub = try parsePubHex(id_o);
    const dev_o = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "device", owner_key_file, owner_dev_file, "1y" });
    defer a.free(dev_o);

    const id_c = try cli.executeCommandAlloc(a, io, root, &.{ "peer", "identity", contrib_key_file });
    defer a.free(id_c);
    const contrib_pub = try parsePubHex(id_c);
    const dev_c = try cli.executeCommandAlloc(a, io, root, &.{ "peer", "device", contrib_key_file, contrib_dev_file, "90d" });
    defer a.free(dev_c);

    // Verify `peer init` auto-grants owner `maintainer` on `main`
    {
        const auto_ws = try std.fmt.allocPrint(a, "{s}/auto_owner", .{root});
        defer a.free(auto_ws);
        try Io.Dir.cwd().createDirPath(io, auto_ws);
        const init_local = try cli.executeCommandAlloc(a, io, auto_ws, &.{"init"});
        defer a.free(init_local);
        const init_peer = try cli.executeCommandAlloc(a, io, auto_ws, &.{ "peer", "init", owner_key_file });
        defer a.free(init_peer);
        const auto_db_path = try std.fmt.allocPrint(a, "{s}/.vcs/db.vcs", .{auto_ws});
        defer a.free(auto_db_path);
        var adb = try RepoDb.loadFromFile(a, io, auto_db_path);
        defer adb.deinit();
        const expected_grant_key = try std.fmt.allocPrint(a, "p2p.grant.{s}.maintainer.main", .{owner_pub});
        defer a.free(expected_grant_key);
        try std.testing.expect(adb.getConfig(expected_grant_key) != null);
        // Test short `peer grant` duration parsing (`30d`) on same repo!
        const g30 = try cli.executeCommandAlloc(a, io, auto_ws, &.{ "peer", "grant", owner_key_file, contrib_pub, "reader", "main", "30d" });
        defer a.free(g30);

        // Exercise `--peer local --device <dev>` on `human_cli` + `--unset`/`--all` config/help paths
        var loc_aw = Io.Writer.Allocating.init(a);
        defer loc_aw.deinit();
        try human_cli.executeWithHome(a, io, auto_ws, &.{ "pr", "list", "--peer=local", "--device", owner_dev_file }, &loc_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, auto_ws, &.{ "task", "list", "--peer", "local", "--device", owner_dev_file }, &loc_aw.writer, owner_home);
        try std.testing.expect(cli.parseColorFlag("--no-color") == false);
        try std.testing.expect(cli.parseColorFlag("--color=always") == true);
    }

    // 2. Start server & create repo (using `server/cli.zig` `executeWithHome` so `user.key` auto-grants `main`!)
    {
        var server_out = Io.Writer.Allocating.init(a);
        defer server_out.deinit();
        try @import("../server/cli.zig").executeWithHome(a, io, &.{ "init", server_dir, repos_dir, owner_pub }, &server_out.writer, owner_home);
        try @import("../server/cli.zig").executeWithHome(a, io, &.{ "repo", "create", server_dir, "uxapp" }, &server_out.writer, owner_home);
    }
    const server_registry_db = try std.fmt.allocPrint(a, "{s}/manager.sqlite", .{server_dir});
    defer a.free(server_registry_db);

    const ServerRunner = struct {
        fn run(alloc: std.mem.Allocator, io_h: std.Io, reg_p: []const u8, log_p: []const u8, err_out: *?anyerror) void {
            var f = Io.Dir.cwd().createFile(io_h, log_p, .{}) catch |e| {
                err_out.* = e;
                return;
            };
            defer f.close(io_h);
            var wbuf: [4096]u8 = undefined;
            var fw = f.writer(io_h, &wbuf);
            p2p_host.serveManagerOutput(alloc, io_h, reg_p, @splat(0xb7), true, false, &fw.interface, true) catch |e| {
                err_out.* = e;
                return;
            };
            fw.interface.flush() catch {};
        }
    };
    var srv_err: ?anyerror = null;
    const srv_th = try std.Thread.spawn(.{}, ServerRunner.run, .{ a, io, server_registry_db, srv_log, &srv_err });
    var srv_stopped = false;
    defer if (!srv_stopped) {
        p2p_life.stopping.store(true, .release);
        srv_th.join();
    };

    var server_link: ?[]u8 = null;
    defer if (server_link) |l| a.free(l);
    for (0..200) |_| {
        if (Io.Dir.cwd().readFileAlloc(io, srv_log, a, .limited(65536))) |bytes| {
            defer a.free(bytes);
            var lines = std.mem.splitScalar(u8, bytes, '\n');
            while (lines.next()) |line| {
                if (std.mem.indexOf(u8, line, "\"event\":\"repository\"") != null) {
                    const RepoEvt = struct { link: []const u8 };
                    const parsed = try std.json.parseFromSlice(RepoEvt, a, line, .{ .ignore_unknown_fields = true });
                    defer parsed.deinit();
                    server_link = try a.dupe(u8, parsed.value.link);
                    break;
                }
            }
            if (server_link != null) break;
        } else |_| {}
        io.sleep(.fromMilliseconds(15), .awake) catch {};
    }
    try std.testing.expect(server_link != null);
    const link_str = server_link.?;

    // 3. Owner adds `zigvcs://` via unified `remote add origin`, publishes via unified `push origin`,
    //    sets custom `user.name`, checks filtered `config list` (hiding internal `local.peer.*` unless `--all`),
    //    and uses short `peer call '{...}'` + `task`/`invite` human subcommands!
    const app_file = try std.fmt.allocPrint(a, "{s}/app.zig", .{owner_ws});
    defer a.free(app_file);
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = app_file, .data = "pub const v = 1;\n" });
    {
        const o1 = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "config", "set", "user.name", "Alice UX" });
        defer a.free(o1);
        const o2 = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "commit", "-m", "initial commit" });
        defer a.free(o2);
        const o3 = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "remote", "add", "origin", link_str, owner_dev_file, "main" });
        defer a.free(o3);
        const o4 = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "remote", "-v" });
        defer a.free(o4);
        try std.testing.expect(std.mem.indexOf(u8, o4, "(peer, branch: main)") != null);
        const o5 = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "push", "origin", "--local", "--json" });
        defer a.free(o5);
        try std.testing.expect(std.mem.indexOf(u8, o5, "\"ok\":true") != null);

        // `--force` on P2P push must fail clearly
        try std.testing.expectError(error.PeerForcePushUnsupported, cli.executeCommandAlloc(a, io, owner_ws, &.{ "push", "origin", "--force", "--local" }));

        // `config list` hides `local.peer.*` by default; `config list --all` reveals it!
        const cfg_clean = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "config", "list" });
        defer a.free(cfg_clean);
        try std.testing.expect(std.mem.indexOf(u8, cfg_clean, "user.name=Alice UX") != null);
        try std.testing.expect(std.mem.indexOf(u8, cfg_clean, "local.peer.origin") == null);

        const cfg_all = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "config", "list", "--all" });
        defer a.free(cfg_all);
        try std.testing.expect(std.mem.indexOf(u8, cfg_all, "local.peer.origin") != null);

        // Short `peer call '<JSON>' --local` + owner `invite create` + `task create`
        const sc_out = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "call", "{\"action\":\"status\"}", "--local" });
        defer a.free(sc_out);
        try std.testing.expect(std.mem.indexOf(u8, sc_out, "\"ok\":true") != null);

        var h_aw = Io.Writer.Allocating.init(a);
        defer h_aw.deinit();
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "invite", "create", contrib_pub, "reader", "main", "--id", "inv-ux", "--expires", "90d", "--local" }, &h_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "task", "create", "t-ux", "Polish CLI", "--local" }, &h_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "task", "list", "--local" }, &h_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "task", "handoff", "t-ux", contrib_pub, "--local" }, &h_aw.writer, owner_home);
        try std.testing.expect(std.mem.indexOf(u8, h_aw.written(), "t-ux") != null);
    }

    // 4. Contributor clones directly via `zig_vcs clone <zigvcs://link&invite=inv-ux> <dir> --device <dev> --local`!
    const parsed_link = try collab_link.Link.parse(link_str);
    const invite_link = try (collab_link.Link{
        .project = parsed_link.project,
        .endpoint = parsed_link.endpoint,
        .address = parsed_link.address,
        .invite = "inv-ux",
    }).format(a);
    defer a.free(invite_link);

    {
        const cl_out = try cli.executeCommandAlloc(a, io, root, &.{ "clone", invite_link, clone_dir, "--device", contrib_dev_file, "--local" });
        defer a.free(cl_out);
        try std.testing.expect(std.mem.indexOf(u8, cl_out, "Cloned zigvcs://") != null);

        const cloned_app = try std.fmt.allocPrint(a, "{s}/app.zig", .{clone_dir});
        defer a.free(cloned_app);
        const app_bytes = try Io.Dir.cwd().readFileAlloc(io, cloned_app, a, .limited(4096));
        defer a.free(app_bytes);
        try std.testing.expectEqualStrings("pub const v = 1;\n", app_bytes);

        // `branch` hides `peers/<64-hex>/main` by default; `branch -a` shows friendly `origin/main`;
        // `log origin/main` & `diff origin/main..main` resolve `<peer>/<branch>`!
        const br_clean = try cli.executeCommandAlloc(a, io, clone_dir, &.{"branch"});
        defer a.free(br_clean);
        try std.testing.expect(std.mem.indexOf(u8, br_clean, "peers/") == null);
        try std.testing.expect(std.mem.indexOf(u8, br_clean, "origin/main") == null);

        const br_all = try cli.executeCommandAlloc(a, io, clone_dir, &.{ "branch", "-a" });
        defer a.free(br_all);
        try std.testing.expect(std.mem.indexOf(u8, br_all, "origin/main") != null);

        const log_ref = try cli.executeCommandAlloc(a, io, clone_dir, &.{ "log", "--oneline", "origin/main" });
        defer a.free(log_ref);
        try std.testing.expect(std.mem.indexOf(u8, log_ref, "initial commit") != null);
    }

    // 5. Contributor submits `join request` -> Owner approves with `join approve` (`--role contributor --expires 30d`) ->
    //    Contributor commits on `proposals/feat-ux` & runs `pr create` (auto-pushes + opens PR!) ->
    //    Owner runs `pr review` + `pr approve` + `pr check` + `pr merge` -> Contributor runs unified `pull origin main`!
    {
        var j_req_aw = Io.Writer.Allocating.init(a);
        defer j_req_aw.deinit();
        try human_cli.executeWithHome(a, io, clone_dir, &.{ "join", "request", "proposals/feat-ux", "add v2", "--id", "j-ux", "--local" }, &j_req_aw.writer, contrib_home);

        var j_app_aw = Io.Writer.Allocating.init(a);
        defer j_app_aw.deinit();
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "join", "list", "--local" }, &j_app_aw.writer, owner_home);
        try std.testing.expect(std.mem.indexOf(u8, j_app_aw.written(), "j-ux") != null);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "join", "approve", "j-ux", "--role", "contributor", "--expires", "30d", "--local" }, &j_app_aw.writer, owner_home);

        const sw_out = try cli.executeCommandAlloc(a, io, clone_dir, &.{ "switch", "proposals/feat-ux" });
        defer a.free(sw_out);
        const clone_app_path = try std.fmt.allocPrint(a, "{s}/app.zig", .{clone_dir});
        defer a.free(clone_app_path);
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = clone_app_path, .data = "pub const v = 2;\n" });
        const cm_out = try cli.executeCommandAlloc(a, io, clone_dir, &.{ "commit", "-m", "feat: upgrade v2" });
        defer a.free(cm_out);

        var pr_c_aw = Io.Writer.Allocating.init(a);
        defer pr_c_aw.deinit();
        try human_cli.executeWithHome(a, io, clone_dir, &.{ "pr", "create", "--local" }, &pr_c_aw.writer, contrib_home);
        try std.testing.expect(std.mem.indexOf(u8, pr_c_aw.written(), "Opened proposal 'feat-ux'") != null);

        // Configure 1 approval + ci check on server via owner, then use clean `pr` commands without version/hash ceremony!
        const pol_json = try std.fmt.allocPrint(
            a,
            "{{\"action\":\"policy_set\",\"expected_version\":0,\"policy\":{{\"approvals\":1,\"allow_author_approval\":false,\"required_checks\":[\"ci\"],\"trusted_verifiers\":[\"{s}\"],\"protected_branches\":[\"main\"]}}}}",
            .{owner_pub},
        );
        defer a.free(pol_json);
        const pol_out = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "call", pol_json, "--local" });
        defer a.free(pol_out);

        var pr_o_aw = Io.Writer.Allocating.init(a);
        defer pr_o_aw.deinit();
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "pr", "list", "--local" }, &pr_o_aw.writer, owner_home);
        try std.testing.expect(std.mem.indexOf(u8, pr_o_aw.written(), "feat-ux") != null);
        // Merge before approval fails with exact `error.ProposalNotPrepared` -> prepare + approve + check -> merge!
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "pr", "prepare", "feat-ux", "--local" }, &pr_o_aw.writer, owner_home);
        try std.testing.expectError(error.ApprovalsRequired, human_cli.executeWithHome(a, io, owner_ws, &.{ "pr", "merge", "feat-ux", "--local" }, &pr_o_aw.writer, owner_home));
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "pr", "comment", "feat-ux", "looks solid", "--local" }, &pr_o_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "pr", "approve", "feat-ux", "--local" }, &pr_o_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "pr", "check", "feat-ux", "ci", "--pass", "--local" }, &pr_o_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "pr", "merge", "feat-ux", "--local" }, &pr_o_aw.writer, owner_home);
        try std.testing.expect(std.mem.indexOf(u8, pr_o_aw.written(), "Proposal 'feat-ux' -> merged") != null);

        // Owner pulls merged `origin/main` via unified `zig_vcs pull origin main --local` + tests `pr review`!
        const sw_m = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "pull", "origin", "main", "--local" });
        defer a.free(sw_m);
        try std.testing.expect(std.mem.indexOf(u8, sw_m, "Pulled origin/main") != null);
        const merged_disk = try Io.Dir.cwd().readFileAlloc(io, app_file, a, .limited(4096));
        defer a.free(merged_disk);
        try std.testing.expectEqualStrings("pub const v = 2;\n", merged_disk);

        // Contributor switches back to `main`, pulls, and tests `merge origin/main` alias directly
        const c_sw = try cli.executeCommandAlloc(a, io, clone_dir, &.{ "switch", "main" });
        defer a.free(c_sw);
        const c_pull = try cli.executeCommandAlloc(a, io, clone_dir, &.{ "pull", "--local" });
        defer a.free(c_pull);
        const cloned_v2 = try Io.Dir.cwd().readFileAlloc(io, clone_app_path, a, .limited(4096));
        defer a.free(cloned_v2);
        try std.testing.expectEqualStrings("pub const v = 2;\n", cloned_v2);

        // Owner exercises `pr show`, `pr review` -> `review_dir`, `task show`/`comment`/`close`, `--help`, and unknown flags.
        const f_out = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "fetch", "origin", "--local" });
        defer a.free(f_out);
        try std.testing.expect(p2p_cli.parseExpiryOrDuration("1y", 1000) catch 0 == 1000 + 31536000);
        try std.testing.expectError(error.UnknownFlag, cli.executeCommandAlloc(a, io, owner_ws, &.{ "status", "--bogus-flag" }));

        var extra_aw = Io.Writer.Allocating.init(a);
        defer extra_aw.deinit();
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "pr", "show", "feat-ux", "--local" }, &extra_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "pr", "review", "feat-ux", review_dir, "--local" }, &extra_aw.writer, owner_home);
        const rev_app = try std.fmt.allocPrint(a, "{s}/app.zig", .{review_dir});
        defer a.free(rev_app);
        const rev_bytes = try Io.Dir.cwd().readFileAlloc(io, rev_app, a, .limited(4096));
        defer a.free(rev_bytes);
        try std.testing.expectEqualStrings("pub const v = 2;\n", rev_bytes);

        try human_cli.executeWithHome(a, io, owner_ws, &.{ "task", "show", "t-ux", "--local" }, &extra_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "task", "comment", "t-ux", "shipped", "--local" }, &extra_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "task", "close", "t-ux", "--local" }, &extra_aw.writer, owner_home);
        for ([_][]const u8{ "pr", "task", "join", "invite" }) |topic| {
            try human_cli.executeWithHome(a, io, owner_ws, &.{ topic, "--help" }, &extra_aw.writer, owner_home);
        }
        try std.testing.expect(std.mem.indexOf(u8, extra_aw.written(), "Review worktree") != null);
        try std.testing.expect(std.mem.indexOf(u8, extra_aw.written(), "Task t-ux") != null);

        // Additional coverage for JSON modes, flags, `pr request-changes`/`close`, `join reject`, `invite redeem`,
        // `branch --internal`/`-d`, `remote add/set-url/rm`, `peer` inspection & CLI error formatting!
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "pr", "list", "--json", "--local" }, &extra_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "pr", "show", "feat-ux", "--json", "--local" }, &extra_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "task", "list", "--json", "--local" }, &extra_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "task", "show", "t-ux", "--json", "--local" }, &extra_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "join", "list", "--json", "--local" }, &extra_aw.writer, owner_home);

        try human_cli.executeWithHome(a, io, clone_dir, &.{ "pr", "create", "p2", "-t", "Followup", "-d", "details", "--source", "proposals/feat-ux", "--target", "main", "--no-push", "--json", "--local" }, &extra_aw.writer, contrib_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "pr", "request-changes", "p2", "--local" }, &extra_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "pr", "comment", "p2", "needs work", "--json", "--local" }, &extra_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "pr", "close", "p2", "--json", "--local" }, &extra_aw.writer, owner_home);

        try human_cli.executeWithHome(a, io, owner_ws, &.{ "task", "create", "t-ux2", "Second task", "-d", "body", "--branch", "main", "--json", "--local" }, &extra_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "task", "comment", "t-ux2", "note", "--json", "--local" }, &extra_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "task", "handoff", "t-ux2", owner_pub, "--version", "1", "--json", "--local" }, &extra_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "task", "close", "t-ux2", "--json", "--local" }, &extra_aw.writer, owner_home);

        try human_cli.executeWithHome(a, io, clone_dir, &.{ "join", "request", "main", "more access", "--id", "j-rej", "--json", "--local" }, &extra_aw.writer, contrib_home);
        try human_cli.executeWithHome(a, io, clone_dir, &.{ "join", "request", "main", "auto-id access", "--local" }, &extra_aw.writer, contrib_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "join", "reject", "j-rej", "--json", "--local" }, &extra_aw.writer, owner_home);

        try human_cli.executeWithHome(a, io, owner_ws, &.{ "invite", "create", contrib_pub, "reader", "main", "--id", "inv-ux2", "--owner-key", owner_key_file, "--expires", "+3600", "--json", "--local" }, &extra_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, owner_ws, &.{ "invite", "create", contrib_pub, "reader", "main", "--local" }, &extra_aw.writer, owner_home);
        try human_cli.executeWithHome(a, io, clone_dir, &.{ "invite", "redeem", "inv-ux2", "--device", contrib_dev_file, "--peer", "origin", "--local" }, &extra_aw.writer, contrib_home);

        const br_int = try cli.executeCommandAlloc(a, io, clone_dir, &.{ "branch", "--internal" });
        defer a.free(br_int);
        try std.testing.expect(std.mem.indexOf(u8, br_int, "peers/") != null);
        const br_new = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "branch", "tmp-ux" });
        defer a.free(br_new);
        const br_del = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "branch", "-d", "tmp-ux" });
        defer a.free(br_del);

        const rem_add = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "remote", "add", "tmppeer", link_str, owner_dev_file, "main" });
        defer a.free(rem_add);
        const rem_set = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "remote", "set-url", "tmppeer", link_str, owner_dev_file, "main" });
        defer a.free(rem_set);
        const rem_rm = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "remote", "rm", "tmppeer" });
        defer a.free(rem_rm);

        const ps_out = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "status" });
        defer a.free(ps_out);
        const pc_out = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "config", "origin" });
        defer a.free(pc_out);
        const pl_out = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "list" });
        defer a.free(pl_out);
        const sc2_out = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "peer", "call", "{\"action\":\"status\"}", "--peer", "origin", "--device", owner_dev_file, "--local" });
        defer a.free(sc2_out);

        for ([_]anyerror{
            error.UnknownCommand,
            error.UnknownFlag,
            error.ApprovalsRequired,
            error.AuthorityFenced,
            error.PeerForcePushUnsupported,
            error.MissingCommitMessage,
        }) |cli_err| {
            const msg = try cli.formatCliErrorAlloc(a, cli_err, &.{"stauts"});
            defer a.free(msg);
            try std.testing.expect(msg.len > 0);
        }
    }

    p2p_life.stopping.store(true, .release);
    srv_th.join();
    srv_stopped = true;
    if (srv_err) |e| return e;
}
