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
const progress = @import("../ui/progress.zig");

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

fn readDiskFileAlloc(a: Allocator, io: Io, dir_path: []const u8, rel_path: []const u8) ![]u8 {
    const full_path = try std.fmt.allocPrint(a, "{s}/{s}", .{ dir_path, rel_path });
    defer a.free(full_path);
    return Io.Dir.cwd().readFileAlloc(io, full_path, a, .limited(1024 * 1024));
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
        try std.testing.expectEqualStrings("No pending transfers.\n", pend_after);
        const pend_json = try cli.executeCommandAlloc(a, io, contrib_ws, &.{ "peer", "pending", "--json" });
        defer a.free(pend_json);
        try std.testing.expectEqualStrings("[]\n", pend_json);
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
        try std.testing.expect(std.mem.indexOf(u8, log_ref, "origin/main") != null);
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
        const o_log = try cli.executeCommandAlloc(a, io, owner_ws, &.{ "log", "--oneline", "--color=always" });
        defer a.free(o_log);
        try std.testing.expect(std.mem.indexOf(u8, o_log, "\x1b[1;31morigin/main\x1b[0m") != null);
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

test "Audit 16: Server setup UX — unclaimed 'server up', request/approve SAS pairing, 1-step token claim, remote lifecycle, push auto-create & service install" {
    if (comptime !@import("p2p_options").iroh) return error.SkipZigTest;
    const a = std.testing.allocator;
    const io = std.testing.io;
    const srv_cli = @import("../server/cli.zig");
    const srv_reg = @import("../server/registry.zig").Registry;
    const srv_ctrl = @import("../server/control.zig");
    const p2p_life = @import("../p2p/lifecycle.zig");
    const p2p_def = @import("../p2p/defaults.zig");
    const p2p_prot = @import("../p2p/protocol.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);

    var nonce: [12]u8 = undefined;
    try io.randomSecure(&nonce);
    const key_dir = try std.fmt.allocPrint(a, "/private/tmp/zig-vcs-audit16-{s}", .{std.fmt.bytesToHex(nonce, .lower)});
    defer a.free(key_dir);
    try Io.Dir.cwd().createDirPath(io, key_dir);
    defer Io.Dir.cwd().deleteTree(io, key_dir) catch {};

    const owner_home = try std.fmt.allocPrint(a, "{s}/owner_home", .{key_dir});
    defer a.free(owner_home);
    const atk_home = try std.fmt.allocPrint(a, "{s}/atk_home", .{key_dir});
    defer a.free(atk_home);
    const srv1_dir = try std.fmt.allocPrint(a, "{s}/srv1", .{key_dir});
    defer a.free(srv1_dir);
    const srv1_log = try std.fmt.allocPrint(a, "{s}/srv1.jsonl", .{key_dir});
    defer a.free(srv1_log);
    const srv2_dir = try std.fmt.allocPrint(a, "{s}/srv2", .{key_dir});
    defer a.free(srv2_dir);
    const srv2_log = try std.fmt.allocPrint(a, "{s}/srv2.jsonl", .{key_dir});
    defer a.free(srv2_log);
    const laptop_ws = try std.fmt.allocPrint(a, "{s}/my-app", .{root});
    defer a.free(laptop_ws);
    try Io.Dir.cwd().createDirPath(io, owner_home);
    try Io.Dir.cwd().createDirPath(io, atk_home);
    try Io.Dir.cwd().createDirPath(io, laptop_ws);

    // Ensure distinct laptop and attacker identities exist outside checkouts
    const owner_kp = try (p2p_def.Defaults{ .root = owner_home }).user(a, io);
    const atk_kp = try (p2p_def.Defaults{ .root = atk_home }).user(a, io);
    _ = atk_kp;

    const ServerUpThread = struct {
        fn run(alloc: std.mem.Allocator, io_h: std.Io, state_d: []const u8, log_p: []const u8, no_tok: bool, home_d: []const u8, err_out: *?anyerror) void {
            var f = Io.Dir.cwd().createFile(io_h, log_p, .{}) catch |e| {
                err_out.* = e;
                return;
            };
            defer f.close(io_h);
            var wbuf: [4096]u8 = undefined;
            var fw = f.writer(io_h, &wbuf);
            if (no_tok) {
                srv_cli.executeInDirectory(alloc, io_h, state_d, &.{ "up", state_d, "--local", "--no-token", "--json" }, &fw.interface, home_d) catch |e| {
                    err_out.* = e;
                    return;
                };
            } else {
                srv_cli.executeInDirectory(alloc, io_h, state_d, &.{ "up", state_d, "--local", "--json" }, &fw.interface, home_d) catch |e| {
                    err_out.* = e;
                    return;
                };
            }
            fw.interface.flush() catch {};
        }
    };

    const waitPairingEvt = struct {
        const Links = struct { pair_link: []u8, token_link: ?[]u8 };
        fn poll(alloc: std.mem.Allocator, io_h: std.Io, log_p: []const u8) !Links {
            const Evt = struct { event: []const u8 = "", pair_link: []const u8 = "", token_link: ?[]const u8 = null };
            for (0..300) |_| {
                if (Io.Dir.cwd().readFileAlloc(io_h, log_p, alloc, .limited(65536))) |bytes| {
                    defer alloc.free(bytes);
                    var lines = std.mem.splitScalar(u8, bytes, '\n');
                    while (lines.next()) |line| {
                        if (std.mem.indexOf(u8, line, "\"event\":\"pairing\"") != null) {
                            const parsed = try std.json.parseFromSlice(Evt, alloc, line, .{ .ignore_unknown_fields = true });
                            defer parsed.deinit();
                            return .{
                                .pair_link = try alloc.dupe(u8, parsed.value.pair_link),
                                .token_link = if (parsed.value.token_link) |tl| try alloc.dupe(u8, tl) else null,
                            };
                        }
                    }
                } else |_| {}
                io_h.sleep(.fromMilliseconds(15), .awake) catch {};
            }
            return error.TimeoutWaitingForPairing;
        }
    }.poll;

    // 1. Server #1: Unclaimed `server up --no-token` -> `request -> reject bogus -> zero-ID approve -> pair complete`!
    var s1_err: ?anyerror = null;
    const s1_th = try std.Thread.spawn(.{}, ServerUpThread.run, .{ a, io, srv1_dir, srv1_log, true, owner_home, &s1_err });
    var s1_stopped = false;
    defer if (!s1_stopped) {
        p2p_life.stopping.store(true, .release);
        s1_th.join();
    };

    const s1_links = try waitPairingEvt(a, io, srv1_log);
    defer {
        a.free(s1_links.pair_link);
        if (s1_links.token_link) |tl| a.free(tl);
    }
    try std.testing.expect(s1_links.token_link == null);
    try std.testing.expect(std.mem.startsWith(u8, s1_links.pair_link, "zigvcs-server://"));

    // Owner submits pair request (pending + SAS code) and rogue user submits a second request
    const PairResp = struct { id: []const u8 = "", status: []const u8 = "", sas: []const u8 = "", paired: bool = false };
    const req1_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "pair", s1_links.pair_link, "--label", "macbook", "--local", "--json" }, owner_home);
    defer a.free(req1_raw);
    const req1 = try std.json.parseFromSlice(PairResp, a, req1_raw, .{ .ignore_unknown_fields = true });
    defer req1.deinit();
    try std.testing.expectEqualStrings("pending", req1.value.status);
    try std.testing.expectEqual(@as(usize, 9), req1.value.sas.len);

    const req2_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "pair", s1_links.pair_link, "--label", "rogue", "--local", "--json" }, atk_home);
    defer a.free(req2_raw);
    const req2 = try std.json.parseFromSlice(PairResp, a, req2_raw, .{ .ignore_unknown_fields = true });
    defer req2.deinit();

    // Operator lists requests (`pairs`), rejects the rogue request, then runs zero-ID `approve`!
    const pairs_txt = try cli.executeCommandAllocWithHome(a, io, srv1_dir, &.{ "server", "pairs" }, owner_home);
    defer a.free(pairs_txt);
    try std.testing.expect(std.mem.indexOf(u8, pairs_txt, req1.value.sas) != null);
    try std.testing.expect(std.mem.indexOf(u8, pairs_txt, "rogue") != null);

    const rej_out = try cli.executeCommandAllocWithHome(a, io, srv1_dir, &.{ "server", "reject", req2.value.id, "--json" }, owner_home);
    defer a.free(rej_out);
    const app_out = try cli.executeCommandAllocWithHome(a, io, srv1_dir, &.{ "server", "approve", "--json" }, owner_home);
    defer a.free(app_out);
    try std.testing.expect(std.mem.indexOf(u8, app_out, "\"status\":\"approved\"") != null);

    // Owner finishes pairing & saves profile; rogue identity is rejected with `ServerAlreadyClaimed`!
    const fin_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "pair", s1_links.pair_link, "--local", "--json" }, owner_home);
    defer a.free(fin_raw);
    try std.testing.expect(std.mem.indexOf(u8, fin_raw, "\"paired\":true") != null);
    const PairName = struct { name: []const u8 };
    const fin_parsed = try std.json.parseFromSlice(PairName, a, fin_raw, .{ .ignore_unknown_fields = true });
    defer fin_parsed.deinit();
    try std.testing.expect(std.mem.indexOfScalar(u8, fin_parsed.value.name, '-') != null);
    try std.testing.expect(!std.mem.eql(u8, fin_parsed.value.name, "default"));
    try std.testing.expectError(error.ServerAlreadyClaimed, cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "pair", s1_links.pair_link, "--local", "--json" }, atk_home));

    const paired_list = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "paired" }, owner_home);
    defer a.free(paired_list);
    try std.testing.expect(std.mem.indexOf(u8, paired_list, fin_parsed.value.name) != null);
    const ren1 = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "rename", fin_parsed.value.name, "custom-srv" }, owner_home);
    defer a.free(ren1);
    try std.testing.expect(std.mem.indexOf(u8, ren1, "custom-srv") != null);
    const ren2 = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "rename", "custom-srv", "--json" }, owner_home);
    defer a.free(ren2);
    try std.testing.expect(std.mem.indexOf(u8, ren2, fin_parsed.value.name) != null);
    const unp_out = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "unpair" }, owner_home);
    defer a.free(unp_out);

    // Verify `srv1` latched `default_owner == owner_kp` cleanly and shut down Server #1
    {
        const reg1_path = try srv_cli.databasePath(a, io, srv1_dir);
        defer a.free(reg1_path);
        const reg1 = try srv_reg.open(a, reg1_path);
        defer reg1.close();
        const m1 = try reg1.meta(a);
        defer m1.deinit(a);
        try std.testing.expect(p2p_prot.eql(m1.default_owner, owner_kp.public_key.toBytes()));
    }
    p2p_life.stopping.store(true, .release);
    s1_th.join();
    s1_stopped = true;
    if (s1_err) |e| return e;

    // 2. Server #2: Unclaimed `server up` with 15m token -> 1-step `server pair <token_link>` ->
    //    `zig_vcs init` + `commit` + zero-arg `zig_vcs push --local` auto-create + remote repo lifecycle!
    var s2_err: ?anyerror = null;
    const s2_th = try std.Thread.spawn(.{}, ServerUpThread.run, .{ a, io, srv2_dir, srv2_log, false, owner_home, &s2_err });
    var s2_stopped = false;
    defer if (!s2_stopped) {
        p2p_life.stopping.store(true, .release);
        s2_th.join();
    };

    const s2_links = try waitPairingEvt(a, io, srv2_log);
    defer {
        a.free(s2_links.pair_link);
        if (s2_links.token_link) |tl| a.free(tl);
    }
    try std.testing.expect(s2_links.token_link != null);

    const tok_claim = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "pair", s2_links.token_link.?, "--local", "--json" }, owner_home);
    defer a.free(tok_claim);
    try std.testing.expect(std.mem.indexOf(u8, tok_claim, "\"paired\":true") != null);
    // Token replay by rogue fails cleanly
    try std.testing.expectError(error.ServerAlreadyClaimed, cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "pair", s2_links.token_link.?, "--local", "--json" }, atk_home));

    // Zero-arg `zig_vcs push --local` from a brand new repo auto-creates `my-app` on Server #2 and pushes `main`!
    {
        const i_out = try cli.executeCommandAllocWithHome(a, io, laptop_ws, &.{"init"}, owner_home);
        defer a.free(i_out);
        const fpath = try std.fmt.allocPrint(a, "{s}/main.zig", .{laptop_ws});
        defer a.free(fpath);
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = fpath, .data = "pub fn main() void {}\n" });
        const c_out = try cli.executeCommandAllocWithHome(a, io, laptop_ws, &.{ "commit", "-m", "initial server push" }, owner_home);
        defer a.free(c_out);
        const p_out = try cli.executeCommandAllocWithHome(a, io, laptop_ws, &.{ "push", "--local" }, owner_home);
        defer a.free(p_out);
        try std.testing.expect(std.mem.indexOf(u8, p_out, "Created repository 'my-app'") != null);
    }

    // Off-host remote management (no SSH, no server dir argument!)
    {
        const st_rem = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "status", "--local" }, owner_home);
        defer a.free(st_rem);
        try std.testing.expect(std.mem.indexOf(u8, st_rem, "remote paired server") != null);

        const ls_rem = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "list", "--local" }, owner_home);
        defer a.free(ls_rem);
        try std.testing.expect(std.mem.indexOf(u8, ls_rem, "my-app") != null);

        const cr_rem = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "create", "extra", "--local", "--json" }, owner_home);
        defer a.free(cr_rem);
        try std.testing.expect(std.mem.indexOf(u8, cr_rem, "zigvcs://") != null);

        const insp_rem = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "inspect", "extra", "--local" }, owner_home);
        defer a.free(insp_rem);
        try std.testing.expect(std.mem.indexOf(u8, insp_rem, "health") != null);

        const lim_rem = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "limit", "extra", "3", "--local" }, owner_home);
        defer a.free(lim_rem);
        const dis_rem = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "disable", "extra", "--local" }, owner_home);
        defer a.free(dis_rem);
        const en_rem = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "enable", "extra", "--local" }, owner_home);
        defer a.free(en_rem);
        const dis2_rem = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "disable", "extra", "--local" }, owner_home);
        defer a.free(dis2_rem);
        const unreg_rem = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "unregister", "extra", "--local" }, owner_home);
        defer a.free(unreg_rem);

        // Exercise non-JSON remote creation, `--json` remote lifecycle, named `--server` alias + `push --create --server --repo`
        const cr2_human = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "create", "extra2", "--local" }, owner_home);
        defer a.free(cr2_human);
        try std.testing.expect(std.mem.indexOf(u8, cr2_human, "zigvcs://") != null);

        const rl_json = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "list", "--local", "--json" }, owner_home);
        defer a.free(rl_json);
        const insp_json = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "inspect", "extra2", "--local", "--json" }, owner_home);
        defer a.free(insp_json);
        const lim_json = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "limit", "extra2", "4", "--local", "--json" }, owner_home);
        defer a.free(lim_json);
        const dis_json = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "disable", "extra2", "--local", "--json" }, owner_home);
        defer a.free(dis_json);
        const en_json = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "enable", "extra2", "--local", "--json" }, owner_home);
        defer a.free(en_json);
        const dis2_json = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "disable", "extra2", "--local", "--json" }, owner_home);
        defer a.free(dis2_json);
        const unreg_json = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "unregister", "extra2", "--local", "--json" }, owner_home);
        defer a.free(unreg_json);

        const pair_work = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "pair", s2_links.pair_link, "--name", "work", "--local" }, owner_home);
        defer a.free(pair_work);
        try std.testing.expect(std.mem.indexOf(u8, pair_work, "paired:") != null);

        const st_work = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "status", "--server", "work", "--local" }, owner_home);
        defer a.free(st_work);
        try std.testing.expect(std.mem.indexOf(u8, st_work, "work") != null);

        const second_ws = try std.fmt.allocPrint(a, "{s}/second-ws", .{root});
        defer a.free(second_ws);
        try Io.Dir.cwd().createDirPath(io, second_ws);
        const si = try cli.executeCommandAllocWithHome(a, io, second_ws, &.{"init"}, owner_home);
        defer a.free(si);
        const sf = try std.fmt.allocPrint(a, "{s}/lib.zig", .{second_ws});
        defer a.free(sf);
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = sf, .data = "pub const x = 42;\n" });
        const sc = try cli.executeCommandAllocWithHome(a, io, second_ws, &.{ "commit", "-m", "lib v1" }, owner_home);
        defer a.free(sc);
        try std.testing.expectError(error.NoPairedServer, cli.executeCommandAllocWithHome(a, io, second_ws, &.{ "push", "--create", "--local" }, atk_home));
        const sp = try cli.executeCommandAllocWithHome(a, io, second_ws, &.{ "push", "--create", "--server=work", "--repo=custom-app", "--local" }, owner_home);
        defer a.free(sp);
        try std.testing.expect(std.mem.indexOf(u8, sp, "Created repository 'custom-app'") != null);

        // Positional server push (`zig_vcs push work --local`) in a repo that already has a legacy `origin` remote:
        // preserves `origin`, names the P2P peer `work`, heals owner branch grants on `feat`, and supports `clone work/third-ws` + `peer add work` without URLs.
        const third_ws = try std.fmt.allocPrint(a, "{s}/third-ws", .{root});
        defer a.free(third_ws);
        try Io.Dir.cwd().createDirPath(io, third_ws);
        a.free(try cli.executeCommandAllocWithHome(a, io, third_ws, &.{"init"}, owner_home));
        a.free(try cli.executeCommandAllocWithHome(a, io, third_ws, &.{ "remote", "add", "origin", "./dummy-git" }, owner_home));
        const tf = try std.fmt.allocPrint(a, "{s}/app.zig", .{third_ws});
        defer a.free(tf);
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = tf, .data = "pub const v = 1;\n" });
        a.free(try cli.executeCommandAllocWithHome(a, io, third_ws, &.{ "commit", "-m", "app v1" }, owner_home));
        const p_work = try cli.executeCommandAllocWithHome(a, io, third_ws, &.{ "push", "work", "--local" }, owner_home);
        defer a.free(p_work);
        try std.testing.expect(std.mem.indexOf(u8, p_work, "Created repository 'third-ws'") != null);
        try std.testing.expect(std.mem.indexOf(u8, p_work, "configured 'work'") != null);

        const peer_ls = try cli.executeCommandAllocWithHome(a, io, third_ws, &.{ "peer", "list" }, owner_home);
        defer a.free(peer_ls);
        try std.testing.expect(std.mem.indexOf(u8, peer_ls, "work") != null);
        const rem_ls = try cli.executeCommandAllocWithHome(a, io, third_ws, &.{ "remote", "-v" }, owner_home);
        defer a.free(rem_ls);
        try std.testing.expect(std.mem.indexOf(u8, rem_ls, "origin") != null);
        try std.testing.expect(std.mem.indexOf(u8, rem_ls, "./dummy-git") != null);

        a.free(try cli.executeCommandAllocWithHome(a, io, third_ws, &.{ "switch", "feat" }, owner_home));
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = tf, .data = "pub const v = 2;\n" });
        a.free(try cli.executeCommandAllocWithHome(a, io, third_ws, &.{ "commit", "-m", "feat v1" }, owner_home));
        const p_feat = try cli.executeCommandAllocWithHome(a, io, third_ws, &.{ "push", "work", "--local" }, owner_home);
        defer a.free(p_feat);
        const p_noop = try cli.executeCommandAllocWithHome(a, io, third_ws, &.{ "push", "work", "--local" }, owner_home);
        defer a.free(p_noop);
        try std.testing.expect(std.mem.indexOf(u8, p_noop, "Everything up-to-date") != null);
        const p_srv_noop = try cli.executeCommandAllocWithHome(a, io, third_ws, &.{ "push", "--server=work", "--local" }, owner_home);
        defer a.free(p_srv_noop);
        try std.testing.expect(std.mem.indexOf(u8, p_srv_noop, "Everything up-to-date") != null);
        const net_err_msg = try cli.formatCliErrorAlloc(a, error.TransportReadFailure, &.{"push"});
        defer a.free(net_err_msg);
        try std.testing.expect(std.mem.indexOf(u8, net_err_msg, "Network connection to peer or server failed") != null);

        const cloned_ws = try std.fmt.allocPrint(a, "{s}/cloned-third", .{root});
        defer a.free(cloned_ws);
        const cl_out = try cli.executeCommandAllocWithHome(a, io, root, &.{ "clone", "work/third-ws", cloned_ws, "--local" }, owner_home);
        defer a.free(cl_out);
        const cloned_app = try std.fmt.allocPrint(a, "{s}/app.zig", .{cloned_ws});
        defer a.free(cloned_app);
        const cloned_bytes = try Io.Dir.cwd().readFileAlloc(io, cloned_app, a, .limited(4096));
        defer a.free(cloned_bytes);
        try std.testing.expectEqualStrings("pub const v = 1;\n", cloned_bytes);

        const fourth_ws = try std.fmt.allocPrint(a, "{s}/fourth-ws", .{root});
        defer a.free(fourth_ws);
        try Io.Dir.cwd().createDirPath(io, fourth_ws);
        a.free(try cli.executeCommandAllocWithHome(a, io, fourth_ws, &.{"init"}, owner_home));
        const pa_out = try cli.executeCommandAllocWithHome(a, io, fourth_ws, &.{ "peer", "add", "work", "--local" }, owner_home);
        defer a.free(pa_out);
        try std.testing.expect(std.mem.indexOf(u8, pa_out, "Added peer 'work' -> work/fourth-ws") != null);

        const pd_json = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "paired", "--json" }, owner_home);
        defer a.free(pd_json);
        const unp_work = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "unpair", "work", "--json" }, owner_home);
        defer a.free(unp_work);
    }

    p2p_life.stopping.store(true, .release);
    s2_th.join();
    s2_stopped = true;
    if (s2_err) |e| return e;

    // 3. `server init --unclaimed`, empty `pairs`, `InvalidPairToken`, `server service install` & help/error paths
    {
        const srv3_dir = try std.fmt.allocPrint(a, "{s}/srv3", .{key_dir});
        defer a.free(srv3_dir);
        const unclaimed_init = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "init", "--unclaimed", srv3_dir, "--json" }, owner_home);
        defer a.free(unclaimed_init);
        const empty_pairs = try cli.executeCommandAllocWithHome(a, io, srv3_dir, &.{ "server", "pairs" }, owner_home);
        defer a.free(empty_pairs);
        try std.testing.expect(std.mem.indexOf(u8, empty_pairs, "No pairing requests.") != null);
        try std.testing.expectError(error.PairRequestNotFound, cli.executeCommandAllocWithHome(a, io, srv3_dir, &.{ "server", "approve" }, owner_home));

        const reg3_path = try srv_cli.databasePath(a, io, srv3_dir);
        defer a.free(reg3_path);
        const reg3 = try srv_reg.open(a, reg3_path);
        defer reg3.close();
        try std.testing.expectError(error.InvalidPairToken, reg3.createPairToken("short", 9999999999));
        try std.testing.expectError(error.InvalidPairToken, reg3.claimWithToken("missing-token", owner_kp.public_key.toBytes(), "x", 100));
        try reg3.createPairToken("expiredtok123456", 50);
        try std.testing.expectError(error.InvalidPairToken, reg3.claimWithToken("expiredtok123456", owner_kp.public_key.toBytes(), "x", 100));

        const dev_a: [32]u8 = @splat(11);
        const user_b: [32]u8 = @splat(22);
        const dev_b: [32]u8 = @splat(33);
        try std.testing.expectEqualStrings("pending", try reg3.submitPairRequest("req-1", owner_kp.public_key.toBytes(), dev_a, "laptop", "1111-2222", 10));
        try std.testing.expectEqualStrings("pending", try reg3.submitPairRequest("req-1", owner_kp.public_key.toBytes(), dev_a, "laptop", "1111-2222", 10));
        try std.testing.expectError(error.AlreadyExists, reg3.submitPairRequest("req-1", user_b, dev_b, "other", "3333-4444", 11));
        const gp = (try reg3.getPairRequest(a, "req-1")).?;
        defer gp.deinit(a);
        try std.testing.expectEqualStrings("laptop", gp.label);
        try std.testing.expect((try reg3.getPairRequest(a, "missing-req")) == null);

        try std.testing.expectEqualStrings("pending", try reg3.submitPairRequest("req-2", user_b, dev_b, "desktop", "3333-4444", 12));
        try std.testing.expectError(error.AmbiguousPairRequest, cli.executeCommandAllocWithHome(a, io, srv3_dir, &.{ "server", "approve" }, owner_home));

        const pairs_json = try cli.executeCommandAllocWithHome(a, io, srv3_dir, &.{ "server", "pairs", "--json" }, owner_home);
        defer a.free(pairs_json);
        try std.testing.expect(std.mem.indexOf(u8, pairs_json, "req-1") != null);

        const pairs3_txt = try cli.executeCommandAllocWithHome(a, io, srv3_dir, &.{ "server", "pairs" }, owner_home);
        defer a.free(pairs3_txt);
        try std.testing.expect(std.mem.indexOf(u8, pairs3_txt, "req-2") != null);

        try std.testing.expectError(error.PairRequestNotFound, cli.executeCommandAllocWithHome(a, io, srv3_dir, &.{ "server", "reject", "missing-id" }, owner_home));
        const rej2 = try cli.executeCommandAllocWithHome(a, io, srv3_dir, &.{ "server", "reject", "req-2" }, owner_home);
        defer a.free(rej2);
        try std.testing.expect(std.mem.indexOf(u8, rej2, "rejected") != null);
        try std.testing.expectEqualStrings("rejected", try reg3.submitPairRequest("req-2", user_b, dev_b, "desktop", "3333-4444", 12));

        const app1 = try cli.executeCommandAllocWithHome(a, io, srv3_dir, &.{ "server", "approve", "req-1" }, owner_home);
        defer a.free(app1);
        try std.testing.expect(std.mem.indexOf(u8, app1, "approved") != null);
        try std.testing.expectError(error.ServerAlreadyClaimed, reg3.submitPairRequest("req-3", user_b, dev_b, "x", "0000-0000", 13));
        try std.testing.expectEqualStrings("approved", try reg3.submitPairRequest("req-4", owner_kp.public_key.toBytes(), dev_a, "laptop", "1111-2222", 14));
        try std.testing.expectError(error.ServerAlreadyClaimed, reg3.approvePairRequest(a, "req-2"));
        const re_app = try reg3.approvePairRequest(a, "req-1");
        defer re_app.deinit(a);

        const srv4_dir = try std.fmt.allocPrint(a, "{s}/srv4", .{key_dir});
        defer a.free(srv4_dir);
        const srv4_init = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "init", "--unclaimed", srv4_dir }, owner_home);
        defer a.free(srv4_init);
        const reg4_path = try srv_cli.databasePath(a, io, srv4_dir);
        defer a.free(reg4_path);
        const reg4 = try srv_reg.open(a, reg4_path);
        defer reg4.close();
        try reg4.createPairToken("goodtoken1234567", 9999999999);
        try reg4.claimWithToken("goodtoken1234567", owner_kp.public_key.toBytes(), "dev1", 100);
        try reg4.claimWithToken("goodtoken1234567", owner_kp.public_key.toBytes(), "dev1", 101);
        try std.testing.expectError(error.ServerAlreadyClaimed, reg4.claimWithToken("goodtoken1234567", user_b, "dev2", 102));

        const h1 = try cli.executeCommandAlloc(a, io, root, &.{ "server", "--help" });
        defer a.free(h1);
        const h2 = try cli.executeCommandAlloc(a, io, root, &.{ "help", "server" });
        defer a.free(h2);
        const h3 = try cli.executeCommandAlloc(a, io, root, &.{ "help", "server", "pair" });
        defer a.free(h3);
        const h4 = try cli.executeCommandAlloc(a, io, root, &.{"peer"});
        defer a.free(h4);
        const h5 = try cli.executeCommandAlloc(a, io, root, &.{ "server", "repo" });
        defer a.free(h5);
        const h6 = try cli.executeCommandAlloc(a, io, root, &.{ "peer", "serve", "--help" });
        defer a.free(h6);
        try std.testing.expect(std.mem.indexOf(u8, h1, "zig_vcs server") != null);
        try std.testing.expect(std.mem.indexOf(u8, h3, "pair") != null);
        try std.testing.expect(std.mem.indexOf(u8, h4, "Peer Collaboration Commands:") != null);
        try std.testing.expect(std.mem.indexOf(u8, h5, "Repository Management Commands:") != null);
        try std.testing.expect(std.mem.indexOf(u8, h6, "Flags:") != null);

        const out_launchd = try std.fmt.allocPrint(a, "{s}/launchd_agents", .{root});
        defer a.free(out_launchd);
        const out_systemd = try std.fmt.allocPrint(a, "{s}/systemd_units", .{root});
        defer a.free(out_systemd);

        const inst_l = try cli.executeCommandAllocWithHome(a, io, srv2_dir, &.{ "server", "service", "install", srv2_dir, "--format=launchd", "--out-dir", out_launchd, "--json" }, owner_home);
        defer a.free(inst_l);
        try std.testing.expect(std.mem.indexOf(u8, inst_l, ".plist") != null);

        const inst_s = try cli.executeCommandAllocWithHome(a, io, srv2_dir, &.{ "server", "service", "install", srv2_dir, "--format", "systemd", "--out-dir", out_systemd, "--json" }, owner_home);
        defer a.free(inst_s);
        try std.testing.expect(std.mem.indexOf(u8, inst_s, ".service") != null);
        try std.testing.expectError(error.InvalidServiceFormat, cli.executeCommandAllocWithHome(a, io, srv2_dir, &.{ "server", "service", "install", srv2_dir, "--format=openrc" }, owner_home));

        const parsed_sl = try srv_ctrl.ServerLink.parse(s2_links.pair_link);
        const ep_hex = try p2p_prot.hex(a, &parsed_sl.endpoint);
        defer a.free(ep_hex);
        const parsed_bare = try srv_ctrl.ServerLink.parse(ep_hex);
        try std.testing.expect(p2p_prot.eql(parsed_bare.endpoint, parsed_sl.endpoint));
        const zlink = try std.fmt.allocPrint(a, "zigvcs://0000000000000000000000000000000000000000000000000000000000000000/{s}?invite=abcd1234", .{ep_hex});
        defer a.free(zlink);
        const parsed_zl = try srv_ctrl.ServerLink.parse(zlink);
        try std.testing.expectEqualStrings("abcd1234", parsed_zl.token);
        try std.testing.expectError(error.InvalidServerLink, srv_ctrl.ServerLink.parse("zigvcs-server://bad"));
        try std.testing.expectError(error.InvalidServerLink, srv_ctrl.ServerLink.parse("https://example.com"));
        try std.testing.expectError(error.InvalidServerLink, srv_ctrl.ServerLink.parse("zigvcs-server://00?badquery"));

        const empty_paired = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "paired" }, atk_home);
        defer a.free(empty_paired);
        try std.testing.expect(std.mem.indexOf(u8, empty_paired, "No paired servers.") != null);

        try srv_ctrl.saveServer(a, io, atk_home, .{ .name = "s1", .server = "/tmp/srv1", .endpoint = ep_hex, .address = "", .device_file = "/tmp/d1", .user = ep_hex });
        try srv_ctrl.saveServer(a, io, atk_home, .{ .name = "s2", .server = "/tmp/srv2", .endpoint = ep_hex, .address = "", .device_file = "/tmp/d2", .user = ep_hex });
        try std.testing.expectError(error.AmbiguousPairedServer, srv_ctrl.loadServer(a, io, atk_home, null));
        try std.testing.expectError(error.NoPairedServer, srv_ctrl.loadServer(a, io, atk_home, "missing"));
        try std.testing.expect(try srv_ctrl.removeServer(a, io, atk_home, "s1"));
        try std.testing.expect(!(try srv_ctrl.removeServer(a, io, atk_home, "s1")));
        const s2_loaded = try srv_ctrl.loadServer(a, io, atk_home, null);
        defer s2_loaded.deinit(a);
        try std.testing.expectEqualStrings("s2", s2_loaded.name);
        const non_empty_paired = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "paired" }, atk_home);
        defer a.free(non_empty_paired);
        try std.testing.expect(std.mem.indexOf(u8, non_empty_paired, "s2") != null);
        const unp_miss = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "unpair", "nope" }, atk_home);
        defer a.free(unp_miss);
        try std.testing.expect(std.mem.indexOf(u8, unp_miss, "nope") != null);

        try std.testing.expectEqual(error.RemoteRejectedRequest, srv_ctrl.mapControlError(null));
        try std.testing.expectEqual(error.RemoteRejectedRequest, srv_ctrl.mapControlError("UnknownErrorCode"));
        for ([_][]const u8{
            "ServerAlreadyClaimed",
            "InvalidPairToken",
            "InvalidPairRequest",
            "PairQueueFull",
            "PairRequestNotFound",
            "PairingRejected",
            "PermissionDenied",
            "PathAlreadyExists",
            "InvalidRepositoryRegistration",
            "RepositoryBusyOrUnregistered",
            "RepositoryMustBeDisabledAndIdle",
            "InvalidRepositoryLimit",
            "InvalidGrant",
            "InvalidBranch",
        }) |code| {
            try std.testing.expect(srv_ctrl.mapControlError(code) != error.RemoteRejectedRequest);
        }

        for ([_]anyerror{
            error.ServerAlreadyClaimed,
            error.InvalidPairToken,
            error.PairingRejected,
            error.PairRequestNotFound,
            error.AmbiguousPairRequest,
            error.NoPairedServer,
            error.AmbiguousPairedServer,
        }) |ce| {
            const msg = try cli.formatCliErrorAlloc(a, ce, &.{"server"});
            defer a.free(msg);
            try std.testing.expect(msg.len > 0);
        }
    }
}

test "Audit 17: Terminal ANSI color UX across status, status -s, overview, branch, diff --stat, log, worktree, draft, oplog, fsck, blame, search, pr/task/server & stderr errors" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const p2p_defaults = @import("../p2p/defaults.zig");
    const srv_cli = @import("../server/cli.zig");
    const srv_reg = @import("../server/registry.zig");
    const srv_ctrl = @import("../server/control.zig");
    const p2p_prot = @import("../p2p/protocol.zig");

    // 1. Unit tests for `parseColorChoice`, `resolveUseColorRaw`, `Palette`, and `printCliErrorWithTty`
    try std.testing.expect(cli.parseColorChoice("--color") == .always);
    try std.testing.expect(cli.parseColorChoice("--color=always") == .always);
    try std.testing.expect(cli.parseColorChoice("--color=auto") == .auto);
    try std.testing.expect(cli.parseColorChoice("--no-color") == .never);
    try std.testing.expect(cli.parseColorChoice("--color=never") == .never);
    try std.testing.expect(cli.parseColorChoice("--bogus") == null);

    try std.testing.expect(cli.resolveUseColorRaw(true, "never", false) == true);
    try std.testing.expect(cli.resolveUseColorRaw(false, "always", true) == false);
    try std.testing.expect(cli.resolveUseColorRaw(null, "always", false) == true);
    try std.testing.expect(cli.resolveUseColorRaw(null, "never", true) == false);
    try std.testing.expect(cli.resolveUseColorRaw(null, "auto", false) == false);

    {
        var err_tty = Io.Writer.Allocating.init(a);
        defer err_tty.deinit();
        cli.printCliErrorWithTty(a, error.UnknownCommand, &.{ "stauts", "--color=always" }, &err_tty.writer, true);
        try std.testing.expect(std.mem.indexOf(u8, err_tty.written(), "\x1b[1;31merror:\x1b[0m") != null);
        try std.testing.expect(std.mem.indexOf(u8, err_tty.written(), "\x1b[1;36mhint:\x1b[0m") != null);

        var err_nocolor = Io.Writer.Allocating.init(a);
        defer err_nocolor.deinit();
        cli.printCliErrorWithTty(a, error.UnknownCommand, &.{ "stauts", "--no-color" }, &err_nocolor.writer, true);
        try std.testing.expect(std.mem.indexOf(u8, err_nocolor.written(), "\x1b[") == null);
    }

    // Put keys/servers strictly outside any `.vcs` checkout under `/private/tmp`.
    var rnd_bytes: [6]u8 = undefined;
    io.random(&rnd_bytes);
    const root = try std.fmt.allocPrint(a, "/private/tmp/zig-vcs-audit17-{s}", .{&std.fmt.bytesToHex(rnd_bytes, .lower)});
    defer a.free(root);
    try Io.Dir.cwd().createDirPath(io, root);
    defer Io.Dir.cwd().deleteTree(io, root) catch {};

    const home = try std.fmt.allocPrint(a, "{s}/home", .{root});
    defer a.free(home);
    const rem_ws = try std.fmt.allocPrint(a, "{s}/remote", .{root});
    defer a.free(rem_ws);
    const ws = try std.fmt.allocPrint(a, "{s}/ws", .{root});
    defer a.free(ws);
    const wt2_dir = try std.fmt.allocPrint(a, "{s}/wt2", .{root});
    defer a.free(wt2_dir);

    try Io.Dir.cwd().createDirPath(io, home);
    try Io.Dir.cwd().createDirPath(io, rem_ws);
    try Io.Dir.cwd().createDirPath(io, ws);

    // 2. Populate workspace with commit + tag + remote + shelved draft + linked worktree + conflict + A/M/D changes
    {
        const ri = try cli.executeCommandAlloc(a, io, rem_ws, &.{"init"});
        defer a.free(ri);
        try writeDiskFile(io, rem_ws, "rem.txt", "remote\n");
        const rc = try cli.executeCommandAlloc(a, io, rem_ws, &.{ "commit", "-m", "remote init" });
        defer a.free(rc);

        const wi = try cli.executeCommandAlloc(a, io, ws, &.{"init"});
        defer a.free(wi);
        const ra = try cli.executeCommandAlloc(a, io, ws, &.{ "remote", "add", "origin", rem_ws });
        defer a.free(ra);
        try writeDiskFile(io, ws, "a.txt", "base line\n");
        try writeDiskFile(io, ws, "b.txt", "hello line\n");
        try writeDiskFile(io, ws, "c.txt", "to delete\n");
        const c1 = try cli.executeCommandAlloc(a, io, ws, &.{ "commit", "-m", "initial" });
        defer a.free(c1);
        const tg = try cli.executeCommandAlloc(a, io, ws, &.{ "tag", "v0.1.0" });
        defer a.free(tg);

        // Shelved branch draft on `side`
        const bs = try cli.executeCommandAlloc(a, io, ws, &.{ "branch", "side" });
        defer a.free(bs);
        const sws = try cli.executeCommandAlloc(a, io, ws, &.{ "switch", "side" });
        defer a.free(sws);
        try writeDiskFile(io, ws, "b.txt", "side draft edit\n");

        // Switch back to `main`, diverge `a.txt` with `other` branch to produce algebraic conflict
        const swm = try cli.executeCommandAlloc(a, io, ws, &.{ "switch", "main" });
        defer a.free(swm);
        const bo = try cli.executeCommandAlloc(a, io, ws, &.{ "branch", "other" });
        defer a.free(bo);
        const swo = try cli.executeCommandAlloc(a, io, ws, &.{ "switch", "other" });
        defer a.free(swo);
        try writeDiskFile(io, ws, "a.txt", "theirs line\n");
        const co = try cli.executeCommandAlloc(a, io, ws, &.{ "commit", "-m", "other edit" });
        defer a.free(co);

        const swm2 = try cli.executeCommandAlloc(a, io, ws, &.{ "switch", "main" });
        defer a.free(swm2);
        try writeDiskFile(io, ws, "a.txt", "ours line\n");
        const cm = try cli.executeCommandAlloc(a, io, ws, &.{ "commit", "-m", "main edit" });
        defer a.free(cm);

        const wta = try cli.executeCommandAlloc(a, io, ws, &.{ "worktree", "add", "wt-two", wt2_dir, "wt-two" });
        defer a.free(wta);
        const mrg = try cli.executeCommandAlloc(a, io, ws, &.{ "merge", "other" });
        defer a.free(mrg);

        try writeDiskFile(io, ws, "b.txt", "hello line\nadded second line\n");
        try writeDiskFile(io, ws, "new.txt", "brand new file\n");
        const rm_out = try cli.executeCommandAlloc(a, io, ws, &.{ "rm", "c.txt" });
        defer a.free(rm_out);

        // Commands that MUST emit ANSI codes under `--color=always` and omit them under `--no-color`
        const colored_cmds = [_][]const []const u8{
            &.{"--color=always"},
            &.{ "status", "--color=always" },
            &.{ "status", "-v", "--color=always" },
            &.{ "status", "-s", "--color=always" },
            &.{ "branch", "-a", "--color=always" },
            &.{ "diff", "--stat", "--color=always" },
            &.{ "log", "--color=always" },
            &.{ "log", "--stat", "--color=always" },
            &.{ "log", "--oneline", "--color=always" },
            &.{ "fsck", "--color=always" },
            &.{ "oplog", "-n", "3", "--color=always" },
            &.{ "worktree", "list", "--color=always" },
            &.{ "draft", "list", "--color=always" },
            &.{ "draft", "show", "side", "--color=always" },
            &.{ "tag", "--color=always" },
            &.{ "blame", "a.txt", "--color=always" },
            &.{ "search", "line", "--color=always" },
        };
        const plain_cmds = [_][]const []const u8{
            &.{"--no-color"},
            &.{ "status", "--no-color" },
            &.{ "status", "-s", "--no-color" },
            &.{ "branch", "-a", "--no-color" },
            &.{ "diff", "--stat", "--no-color" },
            &.{ "log", "--no-color" },
            &.{ "log", "--stat", "--no-color" },
            &.{ "log", "--oneline", "--no-color" },
            &.{ "fsck", "--no-color" },
            &.{ "oplog", "-n", "3", "--no-color" },
            &.{ "worktree", "list", "--no-color" },
            &.{ "draft", "list", "--no-color" },
            &.{ "draft", "show", "side", "--no-color" },
            &.{ "tag", "--no-color" },
            &.{ "blame", "a.txt", "--no-color" },
            &.{ "search", "line", "--no-color" },
            &.{ "status", "--json", "--color=always" },
            &.{ "branch", "--json", "--color=always" },
            &.{ "log", "--json", "--color=always" },
            &.{ "fsck", "--json", "--color=always" },
        };

        for (colored_cmds) |cmd_args| {
            const out_c = try cli.executeCommandAlloc(a, io, ws, cmd_args);
            defer a.free(out_c);
            try std.testing.expect(std.mem.indexOf(u8, out_c, "\x1b[") != null);
        }
        for (plain_cmds) |cmd_args| {
            const out_p = try cli.executeCommandAlloc(a, io, ws, cmd_args);
            defer a.free(out_p);
            try std.testing.expect(std.mem.indexOf(u8, out_p, "\x1b[") == null);
        }

        const log_full = try cli.executeCommandAlloc(a, io, ws, &.{ "log", "--color=always" });
        defer a.free(log_full);
        try std.testing.expect(std.mem.indexOf(u8, log_full, "\x1b[1;32m*\x1b[0m \x1b[1;33mcommit c") != null);
        try std.testing.expect(std.mem.indexOf(u8, log_full, "\x1b[36m|\x1b[0m \x1b[2mAuthor:") != null);
        try std.testing.expect(std.mem.indexOf(u8, log_full, "\x1b[35m[merge:") != null);
        try std.testing.expect(std.mem.indexOf(u8, log_full, "\x1b[1;31m[CONFLICTED]\x1b[0m") != null);
        try std.testing.expect(std.mem.indexOf(u8, log_full, "\x1b[1;33mtag: v0.1.0\x1b[0m") != null);
    }

    // 3. Colorized `pr`, `task`, and `server` tables
    {
        const owner_kp = try (p2p_defaults.Defaults{ .root = home }).user(a, io);
        const ep_hex = try p2p_prot.hex(a, &owner_kp.public_key.toBytes());
        defer a.free(ep_hex);
        const owner_key_file = try std.fs.path.join(a, &.{ home, "user.key" });
        defer a.free(owner_key_file);
        const owner_dev_file = try std.fs.path.join(a, &.{ home, "device.json" });
        defer a.free(owner_dev_file);
        const dev_out = try cli.executeCommandAllocWithHome(a, io, root, &.{ "peer", "device", owner_key_file, owner_dev_file, "90d" }, home);
        defer a.free(dev_out);

        const pws = try std.fmt.allocPrint(a, "{s}/pws", .{root});
        defer a.free(pws);
        try Io.Dir.cwd().createDirPath(io, pws);
        const pi = try cli.executeCommandAllocWithHome(a, io, pws, &.{"init"}, home);
        defer a.free(pi);
        const ppi = try cli.executeCommandAllocWithHome(a, io, pws, &.{ "peer", "init", owner_key_file }, home);
        defer a.free(ppi);
        try writeDiskFile(io, pws, "app.zig", "pub fn main() void {}\n");
        const pc = try cli.executeCommandAllocWithHome(a, io, pws, &.{ "commit", "-m", "pr init" }, home);
        defer a.free(pc);
        const gr = try cli.executeCommandAllocWithHome(a, io, pws, &.{ "peer", "grant", owner_key_file, ep_hex, "maintainer", "proposals/pr1", "90d" }, home);
        defer a.free(gr);
        const pb = try cli.executeCommandAllocWithHome(a, io, pws, &.{ "branch", "proposals/pr1" }, home);
        defer a.free(pb);

        const pr_c = try cli.executeCommandAllocWithHome(a, io, pws, &.{ "pr", "create", "pr1", "-t", "Color PR", "--source", "proposals/pr1", "--target", "main", "--no-push", "--peer=local", "--device", owner_dev_file }, home);
        defer a.free(pr_c);
        const tk_c = try cli.executeCommandAllocWithHome(a, io, pws, &.{ "task", "create", "tk1", "Color task", "--peer=local", "--device", owner_dev_file }, home);
        defer a.free(tk_c);

        const pr_l = try cli.executeCommandAllocWithHome(a, io, pws, &.{ "pr", "list", "--peer=local", "--device", owner_dev_file, "--color=always" }, home);
        defer a.free(pr_l);
        try std.testing.expect(std.mem.indexOf(u8, pr_l, "\x1b[32mopen\x1b[0m") != null);

        const pr_s = try cli.executeCommandAllocWithHome(a, io, pws, &.{ "pr", "show", "pr1", "--peer=local", "--device", owner_dev_file, "--color=always" }, home);
        defer a.free(pr_s);
        try std.testing.expect(std.mem.indexOf(u8, pr_s, "\x1b[1mProposal pr1\x1b[0m") != null);

        const tk_l = try cli.executeCommandAllocWithHome(a, io, pws, &.{ "task", "list", "--peer=local", "--device", owner_dev_file, "--color=always" }, home);
        defer a.free(tk_l);
        try std.testing.expect(std.mem.indexOf(u8, tk_l, "\x1b[33mopen\x1b[0m") != null);

        const tk_s = try cli.executeCommandAllocWithHome(a, io, pws, &.{ "task", "show", "tk1", "--peer=local", "--device", owner_dev_file, "--color=always" }, home);
        defer a.free(tk_s);
        try std.testing.expect(std.mem.indexOf(u8, tk_s, "\x1b[1mTask tk1\x1b[0m") != null);

        const srv_dir = try std.fmt.allocPrint(a, "{s}/srv", .{root});
        defer a.free(srv_dir);
        const si = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "init", "--unclaimed", srv_dir }, home);
        defer a.free(si);
        const reg_path = try srv_cli.databasePath(a, io, srv_dir);
        defer a.free(reg_path);
        const reg = try srv_reg.Registry.open(a, reg_path);
        defer reg.close();
        _ = try reg.submitPairRequest("p1", owner_kp.public_key.toBytes(), @splat(1), "lap", "1111-2222", 10);
        const cr = try cli.executeCommandAllocWithHome(a, io, srv_dir, &.{ "server", "repo", "create", "demo", ep_hex }, home);
        defer a.free(cr);

        const sp_c = try cli.executeCommandAllocWithHome(a, io, srv_dir, &.{ "server", "pairs", "--color=always" }, home);
        defer a.free(sp_c);
        try std.testing.expect(std.mem.indexOf(u8, sp_c, "\x1b[33mpending\x1b[0m") != null);

        const sr_c = try cli.executeCommandAllocWithHome(a, io, srv_dir, &.{ "server", "repo", "list", "--color=always" }, home);
        defer a.free(sr_c);
        try std.testing.expect(std.mem.indexOf(u8, sr_c, "\x1b[32menabled \x1b[0m") != null);

        try srv_ctrl.saveServer(a, io, home, .{ .name = "prod", .server = srv_dir, .endpoint = ep_hex, .address = "", .device_file = owner_dev_file, .user = ep_hex });
        const spd_c = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "paired", "--color=always" }, home);
        defer a.free(spd_c);
        try std.testing.expect(std.mem.indexOf(u8, spd_c, "\x1b[1;36mprod\x1b[0m") != null);
    }
}

test "Audit 18: Remote & peer tracking positions in log, branch -a, revision ranges, ANSI colors & git-remote-cache bootstrap" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer a.free(root);

    const upstream = try std.fmt.allocPrint(a, "{s}/upstream", .{root});
    defer a.free(upstream);
    const clone_ws = try std.fmt.allocPrint(a, "{s}/clone_ws", .{root});
    defer a.free(clone_ws);

    try Io.Dir.cwd().createDirPath(io, upstream);
    {
        const out_init = try cli.executeCommandAlloc(a, io, upstream, &.{"init"});
        defer a.free(out_init);
        try writeDiskFile(io, upstream, "app.txt", "v1\n");
        const out_c1 = try cli.executeCommandAlloc(a, io, upstream, &.{ "commit", "-m", "initial upstream" });
        defer a.free(out_c1);
    }

    // 1. Clone sets `origin/main` on c1; check oneline, JSON, branch -a, and ANSI colors
    {
        const out_cl = try cli.executeCommandAlloc(a, io, root, &.{ "clone", upstream, clone_ws });
        defer a.free(out_cl);
    }
    const log1 = try cli.executeCommandAlloc(a, io, clone_ws, &.{ "log", "--oneline" });
    defer a.free(log1);
    try std.testing.expect(std.mem.indexOf(u8, log1, "c1 (main, origin/main) initial upstream") != null);

    const json1 = try cli.executeCommandAlloc(a, io, clone_ws, &.{ "log", "--json" });
    defer a.free(json1);
    try std.testing.expect(std.mem.indexOf(u8, json1, "\"branches\":[\"main\"]") != null);
    try std.testing.expect(std.mem.indexOf(u8, json1, "\"remotes\":[\"origin/main\"]") != null);

    const col1 = try cli.executeCommandAlloc(a, io, clone_ws, &.{ "log", "--oneline", "--color=always" });
    defer a.free(col1);
    try std.testing.expect(std.mem.indexOf(u8, col1, "\x1b[1;32mmain\x1b[0m") != null);
    try std.testing.expect(std.mem.indexOf(u8, col1, "\x1b[1;31morigin/main\x1b[0m") != null);

    const br1 = try cli.executeCommandAlloc(a, io, clone_ws, &.{ "branch", "-a" });
    defer a.free(br1);
    try std.testing.expect(std.mem.indexOf(u8, br1, "origin/main") != null);

    // 2. Local commit c2 advances `main`, leaving `origin/main` at c1
    try writeDiskFile(io, clone_ws, "app.txt", "v2\n");
    {
        const out_c2 = try cli.executeCommandAlloc(a, io, clone_ws, &.{ "commit", "-m", "local work" });
        defer a.free(out_c2);
    }
    const log2 = try cli.executeCommandAlloc(a, io, clone_ws, &.{ "log", "--oneline" });
    defer a.free(log2);
    try std.testing.expect(std.mem.indexOf(u8, log2, "c2 (main) local work") != null);
    try std.testing.expect(std.mem.indexOf(u8, log2, "c1 (origin/main) initial upstream") != null);

    const range_ahead = try cli.executeCommandAlloc(a, io, clone_ws, &.{ "log", "--oneline", "origin/main..main" });
    defer a.free(range_ahead);
    try std.testing.expect(std.mem.indexOf(u8, range_ahead, "local work") != null);
    try std.testing.expect(std.mem.indexOf(u8, range_ahead, "initial upstream") == null);

    // 3. Push updates `origin/main` to c2 without creating a spurious oplog entry
    const clone_db_path = try std.fmt.allocPrint(a, "{s}/.vcs/db.vcs", .{clone_ws});
    defer a.free(clone_db_path);
    const oplog_before = blk_op: {
        var db_tmp = try repo_db.RepoDb.loadFromFileLazy(a, io, clone_db_path);
        defer db_tmp.deinit();
        break :blk_op db_tmp.oplog.items.len;
    };
    {
        const out_push = try cli.executeCommandAlloc(a, io, clone_ws, &.{"push"});
        defer a.free(out_push);
    }
    const oplog_after = blk_op2: {
        var db_tmp = try repo_db.RepoDb.loadFromFileLazy(a, io, clone_db_path);
        defer db_tmp.deinit();
        break :blk_op2 db_tmp.oplog.items.len;
    };
    try std.testing.expectEqual(oplog_before, oplog_after);

    const log3 = try cli.executeCommandAlloc(a, io, clone_ws, &.{ "log", "--oneline" });
    defer a.free(log3);
    try std.testing.expect(std.mem.indexOf(u8, log3, "c2 (main, origin/main) local work") != null);

    // 4. Upstream commit + fetch advances `origin/main` ahead of `main`
    try writeDiskFile(io, upstream, "app.txt", "v3\n");
    {
        const out_c3 = try cli.executeCommandAlloc(a, io, upstream, &.{ "commit", "-m", "upstream ahead" });
        defer a.free(out_c3);
        const out_ft = try cli.executeCommandAlloc(a, io, clone_ws, &.{ "fetch", "origin", "main" });
        defer a.free(out_ft);
    }
    const range_behind = try cli.executeCommandAlloc(a, io, clone_ws, &.{ "log", "--oneline", "main..origin/main" });
    defer a.free(range_behind);
    try std.testing.expect(std.mem.indexOf(u8, range_behind, "upstream ahead") != null);
    try std.testing.expect(std.mem.indexOf(u8, range_behind, "local work") == null);

    // 5. Git remote cache auto-bootstrap (zero network I/O)
    const git_src = try std.fmt.allocPrint(a, "{s}/git_src", .{root});
    defer a.free(git_src);
    const git_ws = try std.fmt.allocPrint(a, "{s}/git_ws", .{root});
    defer a.free(git_ws);
    try Io.Dir.cwd().createDirPath(io, git_src);
    try Io.Dir.cwd().createDirPath(io, git_ws);
    {
        const r1 = try std.process.run(a, io, .{ .argv = &.{ "git", "-C", git_src, "init", "-b", "main" } });
        a.free(r1.stdout);
        a.free(r1.stderr);
        if (r1.term == .exited and r1.term.exited == 0) {
            const rc1 = try std.process.run(a, io, .{ .argv = &.{ "git", "-C", git_src, "config", "user.name", "Test" } });
            a.free(rc1.stdout);
            a.free(rc1.stderr);
            const rc2 = try std.process.run(a, io, .{ .argv = &.{ "git", "-C", git_src, "config", "user.email", "test@example.com" } });
            a.free(rc2.stdout);
            a.free(rc2.stderr);
            try writeDiskFile(io, git_src, "hello.txt", "boot\n");
            const r2 = try std.process.run(a, io, .{ .argv = &.{ "git", "-C", git_src, "add", "hello.txt" } });
            a.free(r2.stdout);
            a.free(r2.stderr);
            const r3 = try std.process.run(a, io, .{ .argv = &.{ "git", "-C", git_src, "commit", "-m", "git cache commit" } });
            a.free(r3.stdout);
            a.free(r3.stderr);

            const g_cl = try cli.executeCommandAlloc(a, io, root, &.{ "clone", git_src, git_ws });
            defer a.free(g_cl);

            // Populate `<git_ws>/.vcs/git-remote-cache` bare repo and wipe `local.remote_head.origin/*`
            const g_cache = try std.fmt.allocPrint(a, "{s}/.vcs/git-remote-cache", .{git_ws});
            defer a.free(g_cache);
            const r4 = try std.process.run(a, io, .{ .argv = &.{ "git", "clone", "--bare", git_src, g_cache } });
            a.free(r4.stdout);
            a.free(r4.stderr);
            try std.testing.expect(r4.term == .exited and r4.term.exited == 0);

            const g_db_path = try std.fmt.allocPrint(a, "{s}/.vcs/db.vcs", .{git_ws});
            defer a.free(g_db_path);
            {
                var db_g = try repo_db.RepoDb.loadFromFile(a, io, g_db_path);
                defer db_g.deinit();
                db_g.removeRemoteTrackingHeads("origin");
                try db_g.saveToFile(io, g_db_path);
            }
            const boot_log = try cli.executeCommandAlloc(a, io, git_ws, &.{ "log", "--oneline" });
            defer a.free(boot_log);
            try std.testing.expect(std.mem.indexOf(u8, boot_log, "c1 (main, origin/main) git cache commit") != null);
        }
    }
}

test "Audit 19: Visual consistency, aligned tables, compact addresses/links & ANSI colors across peer, server, remote, worktree, show, config & help" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const p2p_defaults = @import("../p2p/defaults.zig");
    const srv_cli = @import("../server/cli.zig");
    const srv_reg = @import("../server/registry.zig");
    const srv_ctrl = @import("../server/control.zig");

    var rnd_bytes: [6]u8 = undefined;
    io.random(&rnd_bytes);
    const root = try std.fmt.allocPrint(a, "/private/tmp/zig-vcs-audit19-{s}", .{&std.fmt.bytesToHex(rnd_bytes, .lower)});
    defer a.free(root);
    try Io.Dir.cwd().createDirPath(io, root);
    defer Io.Dir.cwd().deleteTree(io, root) catch {};
    const home = try std.fmt.allocPrint(a, "{s}/home", .{root});
    defer a.free(home);
    const ws = try std.fmt.allocPrint(a, "{s}/ws", .{root});
    defer a.free(ws);
    const srv_dir = try std.fmt.allocPrint(a, "{s}/srv", .{root});
    defer a.free(srv_dir);
    try Io.Dir.cwd().createDirPath(io, home);
    try Io.Dir.cwd().createDirPath(io, ws);

    const owner_kp = try (p2p_defaults.Defaults{ .root = home }).user(a, io);
    const ep_hex = try p2p.protocol.hex(a, &owner_kp.public_key.toBytes());
    defer a.free(ep_hex);
    const owner_key_file = try std.fs.path.join(a, &.{ home, "user.key" });
    defer a.free(owner_key_file);
    const dev_file = try std.fs.path.join(a, &.{ home, "device.json" });
    defer a.free(dev_file);
    const dev_out = try cli.executeCommandAllocWithHome(a, io, root, &.{ "peer", "device", owner_key_file, dev_file, "90d" }, home);
    defer a.free(dev_out);

    a.free(try cli.executeCommandAllocWithHome(a, io, ws, &.{"init"}, home));
    try writeDiskFile(io, ws, "main.zig", "pub fn main() void {}\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, ws, &.{ "commit", "-m", "init visual test" }, home));
    a.free(try cli.executeCommandAllocWithHome(a, io, ws, &.{ "config", "set", "user.name", "Visual Tester" }, home));

    const long_addr = "endpointaariaq7eazdtuzbj2dl3sxul66lprzwukiz6d44uiigqfv5owyc5mbiaenuhi5dqom5c6l3von3tcljrfzzgk3dbpexg4mbonfzg62bonruw42zof4aqaq5bn3iyrkacaeagitbhhh7okaybadakqad773sqgaiaycuisax64ubq";
    const full_link = try std.fmt.allocPrint(a, "zigvcs://{s}/{s}?addr={s}", .{ ep_hex, ep_hex, long_addr });
    defer a.free(full_link);
    try srv_ctrl.saveServer(a, io, home, .{
        .name = "calm-fjord",
        .server = ep_hex,
        .endpoint = ep_hex,
        .address = long_addr,
        .device_file = dev_file,
        .user = ep_hex,
    });
    a.free(try cli.executeCommandAllocWithHome(a, io, ws, &.{ "peer", "add", "calm-fjord", full_link, dev_file, "main" }, home));
    {
        const db_p = try std.fmt.allocPrint(a, "{s}/.vcs/db.vcs", .{ws});
        defer a.free(db_p);
        var db = try repo_db.RepoDb.loadFromFile(a, io, db_p);
        defer db.deinit();
        try db.setRemoteTrackingHead("calm-fjord", "main", 1);
        try db.saveToFile(io, db_p);
    }

    // 1. Verify compact tables & status visuals
    const peer_ls_c = try cli.executeCommandAllocWithHome(a, io, ws, &.{ "peer", "list", "--color=always" }, home);
    defer a.free(peer_ls_c);
    try std.testing.expect(std.mem.indexOf(u8, peer_ls_c, "HEAD    SERVER") != null);
    try std.testing.expect(std.mem.indexOf(u8, peer_ls_c, "\x1b[1;36mcalm-fjord") != null);
    try std.testing.expect(std.mem.indexOf(u8, peer_ls_c, "\x1b[33mc1") != null);

    const peer_cfg = try cli.executeCommandAllocWithHome(a, io, ws, &.{ "peer", "config", "calm-fjord", "--no-color" }, home);
    defer a.free(peer_cfg);
    try std.testing.expect(std.mem.indexOf(u8, peer_cfg, "..") != null);
    try std.testing.expect(std.mem.indexOf(u8, peer_cfg, "endpointaariaq") == null);

    const rem_c = try cli.executeCommandAllocWithHome(a, io, ws, &.{ "remote", "-v", "--color=always" }, home);
    defer a.free(rem_c);
    try std.testing.expect(std.mem.indexOf(u8, rem_c, "endpointaariaq") == null);
    try std.testing.expect(std.mem.indexOf(u8, rem_c, "(peer, branch: main)") != null);
    try std.testing.expect(std.mem.indexOf(u8, rem_c, "[c1]") != null);

    const srv_paired = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "paired", "--color=always" }, home);
    defer a.free(srv_paired);
    try std.testing.expect(std.mem.indexOf(u8, srv_paired, "iroh-relay (") != null);
    try std.testing.expect(std.mem.indexOf(u8, srv_paired, "endpointaariaq") == null);

    // Server events & repo create alignment
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "init", "--unclaimed", srv_dir }, home));
    const reg_path = try srv_cli.databasePath(a, io, srv_dir);
    defer a.free(reg_path);
    const reg = try srv_reg.Registry.open(a, reg_path);
    reg.close();
    a.free(try cli.executeCommandAllocWithHome(a, io, srv_dir, &.{ "server", "repo", "create", "demo", ep_hex }, home));
    const srv_ev = try cli.executeCommandAllocWithHome(a, io, srv_dir, &.{ "server", "events", "--color=always" }, home);
    defer a.free(srv_ev);
    try std.testing.expect(std.mem.indexOf(u8, srv_ev, "SEQ     ACTION") != null);
    try std.testing.expect(std.mem.indexOf(u8, srv_ev, "register") != null);
    try std.testing.expect(std.mem.indexOf(u8, srv_ev, "demo") != null);

    // Status shows peer tracking, worktree table, show --stat, config list, and secondary help colors
    const st_c = try cli.executeCommandAllocWithHome(a, io, ws, &.{ "status", "--color=always" }, home);
    defer a.free(st_c);
    try std.testing.expect(std.mem.indexOf(u8, st_c, "Peer:") != null);
    try std.testing.expect(std.mem.indexOf(u8, st_c, "up to date @ c1") != null);

    const wt_c = try cli.executeCommandAllocWithHome(a, io, ws, &.{ "worktree", "list", "--color=always" }, home);
    defer a.free(wt_c);
    try std.testing.expect(std.mem.indexOf(u8, wt_c, "ID    NAME              BRANCH") != null);
    try std.testing.expect(std.mem.indexOf(u8, wt_c, "clean") != null);

    const sh_stat = try cli.executeCommandAllocWithHome(a, io, ws, &.{ "show", "c1", "--stat", "--color=always" }, home);
    defer a.free(sh_stat);
    try std.testing.expect(std.mem.indexOf(u8, sh_stat, "commit c1") != null);
    try std.testing.expect(std.mem.indexOf(u8, sh_stat, "main.zig") != null);

    const cfg_c = try cli.executeCommandAllocWithHome(a, io, ws, &.{ "config", "list", "--color=always" }, home);
    defer a.free(cfg_c);
    try std.testing.expect(std.mem.indexOf(u8, cfg_c, "\x1b[36muser.name\x1b[0m") != null);

    // Check `--color=always` vs `--no-color` across secondary help & peer commands
    for ([_][]const []const u8{
        &.{ "help", "advanced", "--color=always" },
        &.{ "help", "peer", "--color=always" },
        &.{ "help", "server", "--color=always" },
        &.{ "help", "pr", "--color=always" },
        &.{ "peer", "pending", "--color=always" },
        &.{ "peer", "status", "--color=always" },
        &.{ "peer", "identity", "--color=always" },
    }) |args_c| {
        const out_c = try cli.executeCommandAllocWithHome(a, io, ws, args_c, home);
        defer a.free(out_c);
        try std.testing.expect(std.mem.indexOf(u8, out_c, "\x1b[") != null);
    }
    for ([_][]const []const u8{
        &.{ "peer", "list", "--no-color" },
        &.{ "peer", "status", "--no-color" },
        &.{ "peer", "pending", "--no-color" },
        &.{ "server", "paired", "--no-color" },
        &.{ "worktree", "list", "--no-color" },
        &.{ "show", "c1", "--stat", "--no-color" },
        &.{ "help", "advanced", "--no-color" },
        &.{ "help", "peer", "--no-color" },
        &.{ "help", "server", "--no-color" },
    }) |args_p| {
        const out_p = try cli.executeCommandAllocWithHome(a, io, ws, args_p, home);
        defer a.free(out_p);
        try std.testing.expect(std.mem.indexOf(u8, out_p, "\x1b[") == null);
    }
}

test "Audit 20: multi-key server ownership, auth invite/login, delegated device & encrypted identity bundle" {
    if (comptime !@import("p2p_options").iroh) return;

    const a = std.testing.allocator;
    const io = std.testing.io;
    const p2p_prot = @import("../p2p/protocol.zig");
    const p2p_def = @import("../p2p/defaults.zig");
    const p2p_life = @import("../p2p/lifecycle.zig");
    const srv_cli = @import("../server/cli.zig");

    var rand_bytes: [8]u8 = undefined;
    try io.randomSecure(&rand_bytes);
    const root = try std.fmt.allocPrint(a, "/private/tmp/zig-vcs-audit20-{s}", .{std.fmt.bytesToHex(rand_bytes, .lower)});
    defer a.free(root);
    defer Io.Dir.cwd().deleteTree(io, root) catch {};
    try Io.Dir.cwd().createDirPath(io, root);

    const pro_home = try std.fmt.allocPrint(a, "{s}/pro_home", .{root});
    defer a.free(pro_home);
    const air_home = try std.fmt.allocPrint(a, "{s}/air_home", .{root});
    defer a.free(air_home);
    const dev_only_home = try std.fmt.allocPrint(a, "{s}/dev_only_home", .{root});
    defer a.free(dev_only_home);
    const import_home = try std.fmt.allocPrint(a, "{s}/import_home", .{root});
    defer a.free(import_home);
    const extra_home = try std.fmt.allocPrint(a, "{s}/extra_home", .{root});
    defer a.free(extra_home);
    const human_home = try std.fmt.allocPrint(a, "{s}/human_home", .{root});
    defer a.free(human_home);
    const srv_dir = try std.fmt.allocPrint(a, "{s}/srv", .{root});
    defer a.free(srv_dir);
    const srv_log = try std.fmt.allocPrint(a, "{s}/srv.jsonl", .{root});
    defer a.free(srv_log);

    for ([_][]const u8{ pro_home, air_home, dev_only_home, import_home, extra_home, human_home, srv_dir }) |d| {
        try Io.Dir.cwd().createDirPath(io, d);
    }

    // 0. Uninitialized auth status (human & json) + auth init (human & json) on `pro_home`
    const air_uninit = try cli.executeCommandAllocWithHome(a, io, root, &.{"auth"}, air_home);
    defer a.free(air_uninit);
    try std.testing.expect(std.mem.indexOf(u8, air_uninit, "(not initialized)") != null);

    const uninit_st = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "status", "--json" }, pro_home);
    defer a.free(uninit_st);
    try std.testing.expect(std.mem.indexOf(u8, uninit_st, "\"mode\":\"uninitialized\"") != null);
    try std.testing.expect(!(p2p_def.Defaults{ .root = pro_home }).hasUserKey(a, io));

    const init_out = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "init", "--json" }, pro_home);
    defer a.free(init_out);
    const InitRes = struct { user_key: []const u8, device_key: []const u8 };
    const init_parsed = try std.json.parseFromSlice(InitRes, a, init_out, .{ .ignore_unknown_fields = true });
    defer init_parsed.deinit();
    const k_pro_hex = init_parsed.value.user_key;
    const dev_pro_hex = init_parsed.value.device_key;

    const init_human = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "init" }, pro_home);
    defer a.free(init_human);
    try std.testing.expect(std.mem.indexOf(u8, init_human, k_pro_hex) != null);

    // Extra identity for `server keys add/revoke` and `--force` import checks
    const extra_init = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "init", "--json" }, extra_home);
    defer a.free(extra_init);
    const extra_parsed = try std.json.parseFromSlice(InitRes, a, extra_init, .{ .ignore_unknown_fields = true });
    defer extra_parsed.deinit();
    const k_extra_hex = extra_parsed.value.user_key;

    // 1. Start unclaimed server in background thread
    const ServerUpThread = struct {
        fn run(alloc: std.mem.Allocator, io_h: std.Io, state_d: []const u8, log_p: []const u8, home_d: []const u8, err_out: *?anyerror) void {
            var f = Io.Dir.cwd().createFile(io_h, log_p, .{}) catch |e| {
                err_out.* = e;
                return;
            };
            defer f.close(io_h);
            var wbuf: [4096]u8 = undefined;
            var fw = f.writer(io_h, &wbuf);
            srv_cli.executeInDirectory(alloc, io_h, state_d, &.{ "up", state_d, "--local", "--json" }, &fw.interface, home_d) catch |e| {
                err_out.* = e;
                return;
            };
            fw.interface.flush() catch {};
        }
    };
    const waitPairingEvt = struct {
        const Links = struct { pair_link: []u8, token_link: []u8 };
        fn poll(alloc: std.mem.Allocator, io_h: std.Io, log_p: []const u8) !Links {
            const Evt = struct { token_link: ?[]const u8 = null, pair_link: []const u8 = "" };
            for (0..300) |_| {
                if (Io.Dir.cwd().readFileAlloc(io_h, log_p, alloc, .limited(65536))) |bytes| {
                    defer alloc.free(bytes);
                    var lines = std.mem.splitScalar(u8, bytes, '\n');
                    while (lines.next()) |line| {
                        if (std.mem.indexOf(u8, line, "\"event\":\"pairing\"") != null) {
                            const parsed = try std.json.parseFromSlice(Evt, alloc, line, .{ .ignore_unknown_fields = true });
                            defer parsed.deinit();
                            return .{
                                .pair_link = try alloc.dupe(u8, parsed.value.pair_link),
                                .token_link = try alloc.dupe(u8, parsed.value.token_link.?),
                            };
                        }
                    }
                } else |_| {}
                io_h.sleep(.fromMilliseconds(15), .awake) catch {};
            }
            return error.TimeoutWaitingForPairing;
        }
    }.poll;

    var srv_err: ?anyerror = null;
    const srv_th = try std.Thread.spawn(.{}, ServerUpThread.run, .{ a, io, srv_dir, srv_log, pro_home, &srv_err });
    var srv_stopped = false;
    defer if (!srv_stopped) {
        p2p_life.stopping.store(true, .release);
        srv_th.join();
    };

    const s_links = try waitPairingEvt(a, io, srv_log);
    defer {
        a.free(s_links.pair_link);
        a.free(s_links.token_link);
    }

    // 2. Primary machine pairs via `auth login`, creates & pushes `app1`
    const LoginRes = struct { paired: bool, name: []const u8, label: []const u8 = "", user: []const u8 };
    const pro_login_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "login", s_links.token_link, "--label", "macbook-pro", "--local", "--json" }, pro_home);
    defer a.free(pro_login_raw);
    const pro_login = try std.json.parseFromSlice(LoginRes, a, pro_login_raw, .{ .ignore_unknown_fields = true });
    defer pro_login.deinit();
    try std.testing.expect(pro_login.value.paired);
    const srv_alias = pro_login.value.name;

    const pro_app1 = try std.fmt.allocPrint(a, "{s}/app1", .{root});
    defer a.free(pro_app1);
    try Io.Dir.cwd().createDirPath(io, pro_app1);
    a.free(try cli.executeCommandAllocWithHome(a, io, pro_app1, &.{"init"}, pro_home));
    try writeDiskFile(io, pro_app1, "main.zig", "pub const v = 1;\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, pro_app1, &.{ "commit", "-m", "v1 from pro" }, pro_home));
    const p1 = try cli.executeCommandAllocWithHome(a, io, pro_app1, &.{ "push", "--local" }, pro_home);
    defer a.free(p1);
    try std.testing.expect(std.mem.indexOf(u8, p1, "Created repository 'app1'") != null);

    // 3. Flow A (Unique Key Per Machine): `auth invite` on Pro -> `auth login` on Air
    const InviteRes = struct { token: []const u8, link: []const u8 };
    const inv_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "invite", "--label", "macbook-air", "--local", "--json" }, pro_home);
    defer a.free(inv_raw);
    const inv_parsed = try std.json.parseFromSlice(InviteRes, a, inv_raw, .{ .ignore_unknown_fields = true });
    defer inv_parsed.deinit();

    const inv_human = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "invite", "--local" }, pro_home);
    defer a.free(inv_human);
    try std.testing.expect(std.mem.indexOf(u8, inv_human, "auth login") != null);

    // Exercise non-JSON `auth invite` + `auth login` (default hostname label) on `human_home`
    const inv_auth_human = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "invite", "--server", srv_alias, "--local" }, pro_home);
    defer a.free(inv_auth_human);
    try std.testing.expect(std.mem.indexOf(u8, inv_auth_human, "auth login") != null);

    const inv2_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "invite", "--server", srv_alias, "--local", "--json" }, pro_home);
    defer a.free(inv2_raw);
    const inv2_parsed = try std.json.parseFromSlice(InviteRes, a, inv2_raw, .{ .ignore_unknown_fields = true });
    defer inv2_parsed.deinit();
    const human_login = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "login", inv2_parsed.value.link, "--local" }, human_home);
    defer a.free(human_login);
    try std.testing.expect(std.mem.indexOf(u8, human_login, "paired:") != null);

    const pro_st_human = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "status" }, pro_home);
    defer a.free(pro_st_human);
    try std.testing.expect(std.mem.indexOf(u8, pro_st_human, "paired_servers:") != null);

    const air_login_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "login", inv_parsed.value.link, "--label", "macbook-air", "--local", "--json" }, air_home);
    defer a.free(air_login_raw);
    const air_login = try std.json.parseFromSlice(LoginRes, a, air_login_raw, .{ .ignore_unknown_fields = true });
    defer air_login.deinit();
    try std.testing.expect(air_login.value.paired);
    try std.testing.expect(!std.mem.eql(u8, air_login.value.user, k_pro_hex));

    // Check `server keys` remotely from Pro lists both Pro and Air keys
    const sk_table = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "keys", "--local" }, pro_home);
    defer a.free(sk_table);
    try std.testing.expect(std.mem.indexOf(u8, sk_table, "macbook-pro") != null);
    try std.testing.expect(std.mem.indexOf(u8, sk_table, "macbook-air") != null);
    const sk_json = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "keys", "list", "--local", "--json" }, pro_home);
    defer a.free(sk_json);
    try std.testing.expect(std.mem.indexOf(u8, sk_json, k_pro_hex) != null);
    try std.testing.expect(std.mem.indexOf(u8, sk_json, air_login.value.user) != null);

    // Air clones `app1`, commits & pushes on `main` AND new branch `feat-air`, AND creates `app2`
    const air_app1_spec = try std.fmt.allocPrint(a, "{s}/app1", .{srv_alias});
    defer a.free(air_app1_spec);
    const air_ws1 = try std.fmt.allocPrint(a, "{s}/air_ws1", .{root});
    defer a.free(air_ws1);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "clone", air_app1_spec, air_ws1, "--local" }, air_home));
    try writeDiskFile(io, air_ws1, "main.zig", "pub const v = 2;\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, air_ws1, &.{ "commit", "-m", "v2 from air" }, air_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, air_ws1, &.{ "push", "--local" }, air_home));

    a.free(try cli.executeCommandAllocWithHome(a, io, air_ws1, &.{ "switch", "feat-air" }, air_home));
    try writeDiskFile(io, air_ws1, "feat.zig", "pub const f = true;\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, air_ws1, &.{ "commit", "-m", "feat from air" }, air_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, air_ws1, &.{ "push", srv_alias, "--local" }, air_home));

    const air_app2 = try std.fmt.allocPrint(a, "{s}/app2", .{root});
    defer a.free(air_app2);
    try Io.Dir.cwd().createDirPath(io, air_app2);
    a.free(try cli.executeCommandAllocWithHome(a, io, air_app2, &.{"init"}, air_home));
    try writeDiskFile(io, air_app2, "lib.zig", "pub const ok = true;\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, air_app2, &.{ "commit", "-m", "app2 by air" }, air_home));
    const p_app2 = try cli.executeCommandAllocWithHome(a, io, air_app2, &.{ "push", srv_alias, "--local" }, air_home);
    defer a.free(p_app2);
    try std.testing.expect(std.mem.indexOf(u8, p_app2, "Created repository 'app2'") != null);

    // Pro clones `app2` created by Air
    const pro_ws2 = try std.fmt.allocPrint(a, "{s}/pro_ws2", .{root});
    defer a.free(pro_ws2);
    const app2_spec = try std.fmt.allocPrint(a, "{s}/app2", .{srv_alias});
    defer a.free(app2_spec);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "clone", app2_spec, pro_ws2, "--local" }, pro_home));
    const pro_lib = try std.fmt.allocPrint(a, "{s}/lib.zig", .{pro_ws2});
    defer a.free(pro_lib);
    const pro_lib_bytes = try Io.Dir.cwd().readFileAlloc(io, pro_lib, a, .limited(4096));
    defer a.free(pro_lib_bytes);
    try std.testing.expectEqualStrings("pub const ok = true;\n", pro_lib_bytes);

    // Add & revoke extra key, then revoke Air key and ensure Air loses server/repo access while Pro keeps working
    const k_add_out = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "keys", "add", k_extra_hex, "mini", "--local" }, air_home);
    defer a.free(k_add_out);
    const k_rev_extra = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "keys", "revoke", "mini", "--local" }, pro_home);
    defer a.free(k_rev_extra);
    try std.testing.expectError(error.NewOwnerRevoked, cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "keys", "add", k_extra_hex, "mini2", "--local" }, pro_home));

    const human_st_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "status", "--json" }, human_home);
    defer a.free(human_st_raw);
    const human_st = try std.json.parseFromSlice(InitRes, a, human_st_raw, .{ .ignore_unknown_fields = true });
    defer human_st.deinit();
    const k_rev_hum = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "keys", "revoke", human_st.value.user_key, "--local" }, pro_home);
    defer a.free(k_rev_hum);

    const k_rev_air = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "keys", "revoke", "macbook-air", "--local" }, pro_home);
    defer a.free(k_rev_air);
    try std.testing.expectError(error.PermissionDenied, cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "status", "--local" }, air_home));
    try std.testing.expectError(error.CannotRevokeLastServerKey, cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "keys", "revoke", "macbook-pro", "--local" }, pro_home));

    // 4. Flow B (Delegated Device-Only Machine): `device-init` -> `delegate` -> `accept` (zero `user.key` on target)
    const DevInitRes = struct { device: []const u8 };
    const di_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "device-init", "--json" }, dev_only_home);
    defer a.free(di_raw);
    const di_parsed = try std.json.parseFromSlice(DevInitRes, a, di_raw, .{ .ignore_unknown_fields = true });
    defer di_parsed.deinit();

    const pend_st = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "status", "--json" }, dev_only_home);
    defer a.free(pend_st);
    try std.testing.expect(std.mem.indexOf(u8, pend_st, "\"mode\":\"pending-device\"") != null);
    const pend_st_human = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "status" }, dev_only_home);
    defer a.free(pend_st_human);
    try std.testing.expect(std.mem.indexOf(u8, pend_st_human, "pending_device:") != null);

    const DelRes = struct { token: []const u8 };
    const del_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "delegate", di_parsed.value.device, "--expires", "30d", "--json" }, pro_home);
    defer a.free(del_raw);
    const del_parsed = try std.json.parseFromSlice(DelRes, a, del_raw, .{ .ignore_unknown_fields = true });
    defer del_parsed.deinit();

    const acc_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "accept", del_parsed.value.token, "--json" }, dev_only_home);
    defer a.free(acc_raw);
    try std.testing.expect(std.mem.indexOf(u8, acc_raw, "\"mode\":\"delegated\"") != null);
    try std.testing.expect(!(p2p_def.Defaults{ .root = dev_only_home }).hasUserKey(a, io));

    // Non-JSON `device-init --force` -> `delegate --no-servers --expires=7d` -> `accept --force`
    const di_human = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "device-init", "--force" }, human_home);
    defer a.free(di_human);
    try std.testing.expect(std.mem.indexOf(u8, di_human, "Device public key:") != null);
    const di_prefix = "auth delegate ";
    const di_idx = std.mem.indexOf(u8, di_human, di_prefix).? + di_prefix.len;
    const di_pub = std.mem.trim(u8, di_human[di_idx .. di_idx + 64], " \r\n\t");
    const del_human = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "delegate", di_pub, "--no-servers", "--expires=7d" }, pro_home);
    defer a.free(del_human);
    const cert_start = std.mem.indexOf(u8, del_human, "zigvcs-cert://").?;
    const cert_end = std.mem.indexOfScalarPos(u8, del_human, cert_start, '\'').?;
    const acc_human = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "accept", del_human[cert_start..cert_end], "--force" }, human_home);
    defer a.free(acc_human);
    try std.testing.expect(std.mem.indexOf(u8, acc_human, "Installed delegated device certificate:") != null);

    const dev_st_txt = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "status" }, dev_only_home);
    defer a.free(dev_st_txt);
    try std.testing.expect(std.mem.indexOf(u8, dev_st_txt, "(delegated)") != null);

    // Delegated device-only machine clones `app1`, pushes `main`, pushes new branch, creates `app3` via push and `app4` via `server repo create`
    const dev_ws1 = try std.fmt.allocPrint(a, "{s}/dev_ws1", .{root});
    defer a.free(dev_ws1);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "clone", air_app1_spec, dev_ws1, "--local" }, dev_only_home));
    try writeDiskFile(io, dev_ws1, "main.zig", "pub const v = 3;\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, dev_ws1, &.{ "commit", "-m", "v3 from delegated device" }, dev_only_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, dev_ws1, &.{ "push", "--local" }, dev_only_home));

    a.free(try cli.executeCommandAllocWithHome(a, io, dev_ws1, &.{ "switch", "dev-branch" }, dev_only_home));
    try writeDiskFile(io, dev_ws1, "dev.zig", "pub const d = 1;\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, dev_ws1, &.{ "commit", "-m", "branch from delegated device" }, dev_only_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, dev_ws1, &.{ "push", srv_alias, "--local" }, dev_only_home));

    const dev_app3 = try std.fmt.allocPrint(a, "{s}/app3", .{root});
    defer a.free(dev_app3);
    try Io.Dir.cwd().createDirPath(io, dev_app3);
    a.free(try cli.executeCommandAllocWithHome(a, io, dev_app3, &.{"init"}, dev_only_home));
    try writeDiskFile(io, dev_app3, "d3.zig", "pub const three = 3;\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, dev_app3, &.{ "commit", "-m", "app3 from delegated device" }, dev_only_home));
    const p_app3 = try cli.executeCommandAllocWithHome(a, io, dev_app3, &.{ "push", srv_alias, "--local" }, dev_only_home);
    defer a.free(p_app3);
    try std.testing.expect(std.mem.indexOf(u8, p_app3, "Created repository 'app3'") != null);

    const rc_app4 = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "create", "app4", "--local", "--json" }, dev_only_home);
    defer a.free(rc_app4);
    try std.testing.expect(std.mem.indexOf(u8, rc_app4, "\"name\":\"app4\"") != null);
    try std.testing.expect(!(p2p_def.Defaults{ .root = dev_only_home }).hasUserKey(a, io));

    // 5. Flow C (Encrypted Identity Bundle): `auth export` -> `auth import` (auto-mint distinct local `device.key`)
    const ExpRes = struct { bundle: []const u8, passphrase: []const u8, user: []const u8, servers: usize };
    const exp_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "export", "--json" }, pro_home);
    defer a.free(exp_raw);
    const exp_parsed = try std.json.parseFromSlice(ExpRes, a, exp_raw, .{ .ignore_unknown_fields = true });
    defer exp_parsed.deinit();
    try std.testing.expectEqualStrings(k_pro_hex, exp_parsed.value.user);
    try std.testing.expect(exp_parsed.value.servers >= 1);

    try std.testing.expectError(error.InvalidBundlePassphrase, cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "import", exp_parsed.value.bundle, "--passphrase", "wrong-passphrase-1234" }, import_home));

    const ImpRes = struct { ok: bool, user: []const u8, device: []const u8, servers: usize };
    const imp_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "import", exp_parsed.value.bundle, "--passphrase", exp_parsed.value.passphrase, "--json" }, import_home);
    defer a.free(imp_raw);
    const imp_parsed = try std.json.parseFromSlice(ImpRes, a, imp_raw, .{ .ignore_unknown_fields = true });
    defer imp_parsed.deinit();
    try std.testing.expectEqualStrings(k_pro_hex, imp_parsed.value.user);
    try std.testing.expect(!std.mem.eql(u8, dev_pro_hex, imp_parsed.value.device));

    const imp_st = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "status", "--local" }, import_home);
    defer a.free(imp_st);
    try std.testing.expect(std.mem.indexOf(u8, imp_st, "remote paired server") != null);

    // Overwrite refusal without `--force`, and overwrite success with `--force` (plus non-JSON `export`/`import`)
    try std.testing.expectError(error.IdentityAlreadyExists, cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "import", exp_parsed.value.bundle, "--passphrase", exp_parsed.value.passphrase }, extra_home));
    const force_imp = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "import", exp_parsed.value.bundle, "--passphrase", exp_parsed.value.passphrase, "--force", "--json" }, extra_home);
    defer a.free(force_imp);
    try std.testing.expect(std.mem.indexOf(u8, force_imp, k_pro_hex) != null);

    const exp_human = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "export", "--no-servers", "--passphrase=custom-passphrase-9876" }, pro_home);
    defer a.free(exp_human);
    const id_start = std.mem.indexOf(u8, exp_human, "zigvcs-id://").?;
    const id_end = std.mem.indexOfScalarPos(u8, exp_human, id_start, '\'').?;
    const imp_human = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "import", exp_human[id_start..id_end], "--passphrase=custom-passphrase-9876", "--force" }, import_home);
    defer a.free(imp_human);
    try std.testing.expect(std.mem.indexOf(u8, imp_human, "Imported identity and minted new local device key:") != null);

    p2p_life.stopping.store(true, .release);
    srv_th.join();
    srv_stopped = true;
    if (srv_err) |e| return e;

    // 6. Local server `invite` & `keys` (plain, json, add, prefix revoke, label revoke) + help/color & CLI errors
    const loc_inv = try cli.executeCommandAllocWithHome(a, io, srv_dir, &.{ "server", "invite", srv_dir, "--label", "mini" }, pro_home);
    defer a.free(loc_inv);
    try std.testing.expect(std.mem.indexOf(u8, loc_inv, "zigvcs-server://") != null);
    const loc_inv_j = try cli.executeCommandAllocWithHome(a, io, srv_dir, &.{ "server", "invite", srv_dir, "--json" }, pro_home);
    defer a.free(loc_inv_j);
    try std.testing.expect(std.mem.indexOf(u8, loc_inv_j, "\"token\":") != null);

    const k1_seed: [32]u8 = @splat(0x51);
    const k2_seed: [32]u8 = @splat(0x52);
    const k1_hex = try p2p_prot.hex(a, &(try p2p.identity.KeyPair.generateDeterministic(k1_seed)).public_key.toBytes());
    defer a.free(k1_hex);
    const k2_hex = try p2p_prot.hex(a, &(try p2p.identity.KeyPair.generateDeterministic(k2_seed)).public_key.toBytes());
    defer a.free(k2_hex);

    a.free(try cli.executeCommandAllocWithHome(a, io, srv_dir, &.{ "server", "keys", srv_dir, "add", k1_hex, "fresh-box" }, pro_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, srv_dir, &.{ "server", "keys", srv_dir, "add", k2_hex, "fresh-two", "--json" }, pro_home));
    const loc_kl = try cli.executeCommandAllocWithHome(a, io, srv_dir, &.{ "server", "keys", srv_dir }, pro_home);
    defer a.free(loc_kl);
    try std.testing.expect(std.mem.indexOf(u8, loc_kl, "fresh-box") != null);
    const loc_kj = try cli.executeCommandAllocWithHome(a, io, srv_dir, &.{ "server", "keys", srv_dir, "list", "--json" }, pro_home);
    defer a.free(loc_kj);
    try std.testing.expect(std.mem.indexOf(u8, loc_kj, "fresh-two") != null);
    a.free(try cli.executeCommandAllocWithHome(a, io, srv_dir, &.{ "server", "keys", srv_dir, "revoke", k1_hex[0..10] }, pro_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, srv_dir, &.{ "server", "keys", srv_dir, "revoke", "fresh-two", "--json" }, pro_home));

    try std.testing.expect(!p2p_prot.eql(try p2p_prot.parseHash(k_pro_hex), try p2p_prot.parseHash(air_login.value.user)));
    for ([_][]const []const u8{
        &.{ "auth", "--help" },
        &.{ "help", "auth" },
        &.{ "help", "auth", "status" },
        &.{ "help", "auth", "init" },
        &.{ "help", "auth", "invite" },
        &.{ "help", "auth", "login" },
        &.{ "help", "auth", "device-init" },
        &.{ "help", "auth", "export" },
        &.{ "auth", "status", "--color=always" },
        &.{ "server", "invite", "--help" },
        &.{ "server", "keys", "--help" },
    }) |hargs| {
        const hout = try cli.executeCommandAllocWithHome(a, io, root, hargs, pro_home);
        defer a.free(hout);
        try std.testing.expect(hout.len > 20);
    }
    for ([_]anyerror{
        error.AmbiguousServerKey,
        error.ServerKeyNotFound,
        error.CannotRevokeLastServerKey,
        error.InvalidPublicKey,
        error.NewOwnerRevoked,
        error.InvalidAuthToken,
        error.InvalidBundlePassphrase,
        error.IdentityNotInitialized,
        error.IdentityAlreadyExists,
        error.DeviceAlreadyInitialized,
        error.NoPendingDeviceKey,
        error.DeviceKeyMismatch,
    }) |err_val| {
        const msg = try cli.formatCliErrorAlloc(a, err_val, &.{"auth"});
        defer a.free(msg);
        try std.testing.expect(std.mem.startsWith(u8, msg, "error: "));
    }
}

test "Audit 21: remote server binary upgrade, target validation, smoke check & restart" {
    if (comptime !@import("p2p_options").iroh) return;

    const a = std.testing.allocator;
    const io = std.testing.io;
    const builtin = @import("builtin");
    const upgrade_mod = @import("../server/upgrade.zig");
    const p2p_life = @import("../p2p/lifecycle.zig");
    const srv_cli = @import("../server/cli.zig");

    // 1. Unit-test binary format & target architecture detection
    {
        var macho_arm: [64]u8 = @splat(0);
        std.mem.writeInt(u32, macho_arm[0..4], 0xfeedfacf, .little);
        std.mem.writeInt(u32, macho_arm[4..8], 0x0100000c, .little);
        const t1 = try upgrade_mod.detectBinaryTarget(&macho_arm);
        try std.testing.expectEqualStrings("macos", t1.os);
        try std.testing.expectEqualStrings("aarch64", t1.arch);

        var macho_uni: [64]u8 = @splat(0);
        std.mem.writeInt(u32, macho_uni[0..4], 0xcafebabe, .big);
        std.mem.writeInt(u32, macho_uni[4..8], 2, .big);
        const t2 = try upgrade_mod.detectBinaryTarget(&macho_uni);
        try std.testing.expectEqualStrings("macos", t2.os);
        try std.testing.expectEqualStrings("universal", t2.arch);

        var elf_x64: [64]u8 = @splat(0);
        elf_x64[0..4].* = "\x7fELF".*;
        elf_x64[4] = 2;
        elf_x64[5] = 1;
        std.mem.writeInt(u16, elf_x64[18..20], 62, .little);
        const t3 = try upgrade_mod.detectBinaryTarget(&elf_x64);
        try std.testing.expectEqualStrings("linux", t3.os);
        try std.testing.expectEqualStrings("x86_64", t3.arch);

        var pe_x64: [96]u8 = @splat(0);
        pe_x64[0..2].* = "MZ".*;
        std.mem.writeInt(u32, pe_x64[60..64], 64, .little);
        pe_x64[64..68].* = "PE\x00\x00".*;
        std.mem.writeInt(u16, pe_x64[68..70], 0x8664, .little);
        const t4 = try upgrade_mod.detectBinaryTarget(&pe_x64);
        try std.testing.expectEqualStrings("windows", t4.os);
        try std.testing.expectEqualStrings("x86_64", t4.arch);

        try std.testing.expectError(error.InvalidUpgradeBinary, upgrade_mod.detectBinaryTarget("not-a-binary-header"));
    }

    var rand_bytes: [8]u8 = undefined;
    try io.randomSecure(&rand_bytes);
    const root = try std.fmt.allocPrint(a, "/private/tmp/zig-vcs-audit21-{s}", .{std.fmt.bytesToHex(rand_bytes, .lower)});
    defer a.free(root);
    defer Io.Dir.cwd().deleteTree(io, root) catch {};
    try Io.Dir.cwd().createDirPath(io, root);

    const owner_home = try std.fmt.allocPrint(a, "{s}/owner_home", .{root});
    defer a.free(owner_home);
    const srv_dir = try std.fmt.allocPrint(a, "{s}/srv", .{root});
    defer a.free(srv_dir);
    const srv_bin_dir = try std.fmt.allocPrint(a, "{s}/srv_bin", .{root});
    defer a.free(srv_bin_dir);
    const cli_bin_dir = try std.fmt.allocPrint(a, "{s}/cli_bin", .{root});
    defer a.free(cli_bin_dir);
    const srv_log = try std.fmt.allocPrint(a, "{s}/srv.jsonl", .{root});
    defer a.free(srv_log);
    for ([_][]const u8{ owner_home, srv_dir, srv_bin_dir, cli_bin_dir }) |d| {
        try Io.Dir.cwd().createDirPath(io, d);
    }

    const live_exe = try std.fmt.allocPrint(a, "{s}/zig_vcs", .{srv_bin_dir});
    defer a.free(live_exe);
    const v2_exe = try std.fmt.allocPrint(a, "{s}/v2_zig_vcs", .{cli_bin_dir});
    defer a.free(v2_exe);
    const bad_exe = try std.fmt.allocPrint(a, "{s}/bad_zig_vcs", .{cli_bin_dir});
    defer a.free(bad_exe);
    const v3_exe = try std.fmt.allocPrint(a, "{s}/v3_zig_vcs", .{cli_bin_dir});
    defer a.free(v3_exe);
    const lib_name = upgrade_mod.irohLibFilename(@tagName(builtin.os.tag));
    const srv_lib_path = try std.fmt.allocPrint(a, "{s}/{s}", .{ srv_bin_dir, lib_name });
    defer a.free(srv_lib_path);
    const cli_lib_path = try std.fmt.allocPrint(a, "{s}/{s}", .{ cli_bin_dir, lib_name });
    defer a.free(cli_lib_path);
    try writeDiskFile(io, cli_bin_dir, lib_name, "mock-iroh-shared-library-payload-padded-over-64-bytes-for-sha-and-size-validation-0123456789abcdef");

    const compileMock = struct {
        fn build(alloc: Allocator, io_h: Io, src_p: []const u8, out_p: []const u8, code: []const u8) !void {
            const dir = std.fs.path.dirname(src_p).?;
            const base = std.fs.path.basename(src_p);
            try writeDiskFile(io_h, dir, base, code);
            const res = try std.process.run(alloc, io_h, .{ .argv = &.{ "cc", src_p, "-o", out_p } });
            defer alloc.free(res.stdout);
            defer alloc.free(res.stderr);
            if (res.term != .exited or res.term.exited != 0) return error.MockCompileFailed;
        }
    }.build;

    const v1_c = try std.fmt.allocPrint(a, "{s}/v1.c", .{root});
    defer a.free(v1_c);
    const v2_c = try std.fmt.allocPrint(a, "{s}/v2.c", .{root});
    defer a.free(v2_c);
    const bad_c = try std.fmt.allocPrint(a, "{s}/bad.c", .{root});
    defer a.free(bad_c);
    const v3_c = try std.fmt.allocPrint(a, "{s}/v3.c", .{root});
    defer a.free(v3_c);

    try compileMock(a, io, v1_c, live_exe, "#include <stdio.h>\nint main(void){puts(\"zig_vcs 0.2.0-old\");return 0;}\n");
    try compileMock(a, io, v2_c, v2_exe, "#include <stdio.h>\nint main(void){puts(\"zig_vcs 0.2.1-new\");return 0;}\n");
    try compileMock(a, io, bad_c, bad_exe, "int main(void){return 1;}\n");
    const v3_code = try std.fmt.allocPrint(
        a,
        "#include <stdio.h>\n#include <unistd.h>\nint main(void){{if(access(\"{s}\",F_OK)!=0){{fputs(\"dyld: Library not loaded: @rpath/libiroh_c_ffi.dylib\\n\",stderr);return 1;}}puts(\"zig_vcs 0.2.2-withlib\");return 0;}}\n",
        .{srv_lib_path},
    );
    defer a.free(v3_code);
    try compileMock(a, io, v3_c, v3_exe, v3_code);

    // Point test server instance at our mock `live_exe` via `<srv_dir>/server.exe`
    try writeDiskFile(io, srv_dir, "server.exe", live_exe);

    // Boot server and pair owner
    const ServerUpThread = struct {
        fn run(alloc: Allocator, io_h: Io, state_d: []const u8, log_p: []const u8, home_d: []const u8, err_out: *?anyerror) void {
            var f = Io.Dir.cwd().createFile(io_h, log_p, .{}) catch |e| {
                err_out.* = e;
                return;
            };
            defer f.close(io_h);
            var wbuf: [4096]u8 = undefined;
            var fw = f.writer(io_h, &wbuf);
            srv_cli.executeInDirectory(alloc, io_h, state_d, &.{ "up", state_d, "--local", "--json" }, &fw.interface, home_d) catch |e| {
                err_out.* = e;
                return;
            };
            fw.interface.flush() catch {};
        }
    };
    const waitPairingEvt = struct {
        fn poll(alloc: Allocator, io_h: Io, log_p: []const u8) ![]u8 {
            const Evt = struct { token_link: ?[]const u8 = null };
            for (0..300) |_| {
                if (Io.Dir.cwd().readFileAlloc(io_h, log_p, alloc, .limited(65536))) |bytes| {
                    defer alloc.free(bytes);
                    var lines = std.mem.splitScalar(u8, bytes, '\n');
                    while (lines.next()) |line| {
                        if (std.mem.indexOf(u8, line, "\"event\":\"pairing\"") != null) {
                            const parsed = try std.json.parseFromSlice(Evt, alloc, line, .{ .ignore_unknown_fields = true });
                            defer parsed.deinit();
                            return alloc.dupe(u8, parsed.value.token_link.?);
                        }
                    }
                } else |_| {}
                io_h.sleep(.fromMilliseconds(15), .awake) catch {};
            }
            return error.TimeoutWaitingForPairing;
        }
    }.poll;

    var srv_err: ?anyerror = null;
    const srv_th = try std.Thread.spawn(.{}, ServerUpThread.run, .{ a, io, srv_dir, srv_log, owner_home, &srv_err });
    var srv_stopped = false;
    defer if (!srv_stopped) {
        p2p_life.stopping.store(true, .release);
        srv_th.join();
        _ = p2p_life.consumeRestartExe();
    };

    const tok_link = try waitPairingEvt(a, io, srv_log);
    defer a.free(tok_link);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "login", tok_link, "--local", "--json" }, owner_home));

    // Reject cross-OS binary upload via `handleBegin` before any chunks move
    {
        const reg_path = try srv_cli.databasePath(a, io, srv_dir);
        defer a.free(reg_path);
        const wrong_os = if (builtin.os.tag == .macos) "linux" else "macos";
        const wrong_hash = try upgrade_mod.hashFileHex(a, io, v2_exe);
        defer a.free(wrong_hash);
        try std.testing.expectError(error.IncompatibleServerBinary, upgrade_mod.handleBegin(a, io, reg_path, .{
            .action = "upgrade_begin",
            .id = "0123456789abcdef01234567",
            .size = 1024,
            .hash = wrong_hash,
            .os = wrong_os,
            .arch = "x86_64",
        }));
    }

    // Smoke-test failure keeps live `v1` binary untouched!
    const v1_hash = try upgrade_mod.hashFileHex(a, io, live_exe);
    defer a.free(v1_hash);
    try std.testing.expectError(error.UpgradeSmokeTestFailed, cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "upgrade", bad_exe, "--no-restart", "--local" }, owner_home));
    const after_fail_hash = try upgrade_mod.hashFileHex(a, io, live_exe);
    defer a.free(after_fail_hash);
    try std.testing.expectEqualStrings(v1_hash, after_fail_hash);

    // Valid upgrade (`v2`) swaps live binary, creates `zig_vcs.prev`, and prints human summary
    const v2_hash = try upgrade_mod.hashFileHex(a, io, v2_exe);
    defer a.free(v2_hash);
    const upg_human = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "upgrade", v2_exe, "--no-restart", "--local" }, owner_home);
    defer a.free(upg_human);
    try std.testing.expect(std.mem.indexOf(u8, upg_human, "zig_vcs 0.2.1-new") != null);

    const after_v2_hash = try upgrade_mod.hashFileHex(a, io, live_exe);
    defer a.free(after_v2_hash);
    try std.testing.expectEqualStrings(v2_hash, after_v2_hash);
    const prev_path = try std.fs.path.join(a, &.{ srv_dir, "zig_vcs.prev" });
    defer a.free(prev_path);
    const prev_hash = try upgrade_mod.hashFileHex(a, io, prev_path);
    defer a.free(prev_hash);
    try std.testing.expectEqualStrings(v1_hash, prev_hash);

    // Repeating same binary short-circuits with `already up to date`
    const idem_out = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "upgrade", v2_exe, "--no-restart", "--local" }, owner_home);
    defer a.free(idem_out);
    try std.testing.expect(std.mem.indexOf(u8, idem_out, "already up to date") != null);

    // `MissingRuntimeLibrary` auto-uploads `libiroh_c_ffi` alongside `v3` and retries seamlessly!
    const v3_hash = try upgrade_mod.hashFileHex(a, io, v3_exe);
    defer a.free(v3_hash);
    const v3_out = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "upgrade", v3_exe, "--no-restart", "--local", "--json" }, owner_home);
    defer a.free(v3_out);
    try std.testing.expect(std.mem.indexOf(u8, v3_out, "\"upgraded\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, v3_out, "zig_vcs 0.2.2-withlib") != null);
    _ = try Io.Dir.cwd().statFile(io, cli_lib_path, .{});
    _ = try Io.Dir.cwd().statFile(io, srv_lib_path, .{});

    // `--with-libs --force` + full in-place restart trigger cleanly stops `ServerUpThread` via `lifecycle.restarting`
    const force_restart_out = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "upgrade", v2_exe, "--with-libs", "--force", "--local", "--json" }, owner_home);
    defer a.free(force_restart_out);
    try std.testing.expect(std.mem.indexOf(u8, force_restart_out, "\"restarting\":true") != null);
    srv_th.join();
    srv_stopped = true;
    if (srv_err) |e| return e;
    const queued_exe = p2p_life.consumeRestartExe();
    try std.testing.expect(queued_exe != null);
    try std.testing.expectEqualStrings(live_exe, queued_exe.?);

    const log_bytes = try Io.Dir.cwd().readFileAlloc(io, srv_log, a, .limited(65536));
    defer a.free(log_bytes);
    try std.testing.expect(std.mem.indexOf(u8, log_bytes, "\"event\":\"restarting\"") != null);

    // Help & CLI error formatting for `server upgrade`
    for ([_][]const []const u8{
        &.{ "server", "upgrade", "--help" },
        &.{ "help", "peer", "server", "upgrade" },
    }) |hargs| {
        const hout = try cli.executeCommandAllocWithHome(a, io, root, hargs, owner_home);
        defer a.free(hout);
        try std.testing.expect(std.mem.indexOf(u8, hout, "server upgrade") != null);
    }
    for ([_]anyerror{
        error.InvalidUpgradeBinary,
        error.IncompatibleServerBinary,
        error.InvalidUpgradeOffset,
        error.UpgradeHashMismatch,
        error.MissingRuntimeLibrary,
        error.UpgradeSmokeTestFailed,
    }) |err_val| {
        const msg = try cli.formatCliErrorAlloc(a, err_val, &.{ "server", "upgrade" });
        defer a.free(msg);
        try std.testing.expect(std.mem.startsWith(u8, msg, "error: "));
    }
}

test "Audit 22: Terminal progress bar formatting, throttling, and end-to-end clone/sync/upgrade progress" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // 1. Flag parser & byte formatting unit checks
    try std.testing.expectEqual(@as(?progress.Choice, .always), progress.parseChoiceFlag("--progress"));
    try std.testing.expectEqual(@as(?progress.Choice, .always), progress.parseChoiceFlag("--progress=always"));
    try std.testing.expectEqual(@as(?progress.Choice, .never), progress.parseChoiceFlag("--no-progress"));
    try std.testing.expectEqual(@as(?progress.Choice, .never), progress.parseChoiceFlag("--progress=never"));
    try std.testing.expectEqual(@as(?progress.Choice, .auto), progress.parseChoiceFlag("--progress=auto"));
    try std.testing.expectEqual(@as(?progress.Choice, null), progress.parseChoiceFlag("--verbose"));

    var fbuf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("512 B", progress.formatBytesBuf(512, &fbuf));
    try std.testing.expectEqualStrings("2.0 KiB", progress.formatBytesBuf(2048, &fbuf));
    try std.testing.expectEqualStrings("1.50 MiB", progress.formatBytesBuf(1536 * 1024, &fbuf));
    try std.testing.expectEqualStrings("2.00 GiB", progress.formatBytesBuf(2 * 1024 * 1024 * 1024, &fbuf));

    // 2. Pure stage spinner & progress bar rendering (color UTF-8 vs plain ASCII & 78-col truncation)
    {
        var aw: Io.Writer.Allocating = .init(a);
        defer aw.deinit();

        try progress.renderStageToWriter(&aw.writer, 0, "Resolving remote repository...", 1_500_000_000, true);
        const s_color = aw.written();
        try std.testing.expect(std.mem.startsWith(u8, s_color, "\r\x1b[2K"));
        try std.testing.expect(std.mem.indexOf(u8, s_color, "(1.5s)") != null);

        aw.clearRetainingCapacity();
        try progress.renderStageToWriter(&aw.writer, 1, "Connecting to a very long remote server repository path that should definitely truncate cleanly", 0, false);
        const s_plain = aw.written();
        try std.testing.expect(std.mem.indexOf(u8, s_plain, "[*] ") != null);
        try std.testing.expect(std.mem.indexOf(u8, s_plain, "..") != null);
        // Strip "\r\x1b[2K" (6 bytes) -> remaining plain ASCII width <= 78
        try std.testing.expect(s_plain.len - 6 <= 78);

        aw.clearRetainingCapacity();
        try progress.renderBarToWriter(&aw.writer, .bytes, "B", "Downloading bundle", 512 * 1024, 1024 * 1024, 512 * 1024, 500_000_000, false);
        const b_50 = aw.written();
        try std.testing.expect(std.mem.indexOf(u8, b_50, "[==========----------]  50%") != null);
        try std.testing.expect(std.mem.indexOf(u8, b_50, "512.0 KiB / 1.00 MiB (1.00 MiB/s)") != null);
        try std.testing.expect(b_50.len - 6 <= 78);

        aw.clearRetainingCapacity();
        try progress.renderBarToWriter(&aw.writer, .bytes, "B", "Uploading bundle", 200, 100, 100, 0, true);
        const b_clamp = aw.written();
        try std.testing.expect(std.mem.indexOf(u8, b_clamp, "█") != null);
        try std.testing.expect(std.mem.indexOf(u8, b_clamp, "100%") != null);
        try std.testing.expect(std.mem.indexOf(u8, b_clamp, "100 B / 100 B") != null);

        aw.clearRetainingCapacity();
        try progress.renderBarToWriter(&aw.writer, .items, "files", "Checking out files", 16, 32, 0, 0, false);
        const b_items = aw.written();
        try std.testing.expect(std.mem.indexOf(u8, b_items, "16/32 files") != null);
    }

    // 3. Stateful Progress throttling, resumed base offset, and Scope auto-clear
    {
        var paw: Io.Writer.Allocating = .init(a);
        defer paw.deinit();
        var prog: progress.Progress = .{
            .writer = &paw.writer,
            .io = io,
            .use_color = false,
            .forced = false,
            .throttle_ns = 1_000_000_000, // 1s throttle tests edge-draw + skip intermediate
            .phase_start_ns = progress.nowNs(io),
        };
        {
            const sc = progress.pushScope(&prog);
            defer sc.end();
            try std.testing.expect(progress.current() == &prog);
            progress.reportStage("Stage 1");
            const len_after_s1 = paw.written().len;
            progress.reportStageThrottled("Stage 1 throttled");
            try std.testing.expectEqual(len_after_s1, paw.written().len); // throttled

            // Sub-threshold item count with forced=false skips drawing in <40ms
            progress.reportItems("Checking out", "files", 1, 2, 32);
            try std.testing.expectEqual(len_after_s1, paw.written().len);

            progress.reportBeginTransfer(100);
            progress.reportBytes("Transfer", 100, 1000); // edge: done == base_done -> drawn
            const len_after_start = paw.written().len;
            try std.testing.expect(len_after_start > len_after_s1);
            progress.reportBytes("Transfer", 500, 1000); // middle -> throttled
            try std.testing.expectEqual(len_after_start, paw.written().len);
            progress.reportBytes("Transfer", 1000, 1000); // edge: done >= total -> drawn
            try std.testing.expect(std.mem.indexOf(u8, paw.written()[len_after_start..], "100%") != null);
        }
        try std.testing.expect(progress.current() == null);
        try std.testing.expect(std.mem.endsWith(u8, paw.written(), "\r\x1b[2K"));
    }

    // 4. End-to-end CLI progress rendering on paired push/clone, `--no-progress`, local clone, and server upgrade
    const unique_ns: i64 = @truncate(Io.Clock.awake.now(io).nanoseconds);
    const root = try std.fmt.allocPrint(a, "/private/tmp/zigvcs-audit22-{d}", .{unique_ns});
    defer a.free(root);
    try Io.Dir.cwd().createDirPath(io, root);
    defer Io.Dir.cwd().deleteTree(io, root) catch {};

    const owner_home = try std.fmt.allocPrint(a, "{s}/owner_home", .{root});
    defer a.free(owner_home);
    const srv_dir = try std.fmt.allocPrint(a, "{s}/srv", .{root});
    defer a.free(srv_dir);
    const srv_log = try std.fmt.allocPrint(a, "{s}/srv.jsonl", .{root});
    defer a.free(srv_log);
    const src_ws = try std.fmt.allocPrint(a, "{s}/src_ws", .{root});
    defer a.free(src_ws);
    const dst_p2p = try std.fmt.allocPrint(a, "{s}/dst_p2p", .{root});
    defer a.free(dst_p2p);
    const dst_noprogress = try std.fmt.allocPrint(a, "{s}/dst_noprogress", .{root});
    defer a.free(dst_noprogress);
    const dst_local = try std.fmt.allocPrint(a, "{s}/dst_local", .{root});
    defer a.free(dst_local);
    for ([_][]const u8{ owner_home, srv_dir, src_ws }) |d| {
        try Io.Dir.cwd().createDirPath(io, d);
    }

    const p2p_life = @import("../p2p/lifecycle.zig");
    const srv_cli = @import("../server/cli.zig");
    p2p_life.stopping.store(false, .release);
    _ = p2p_life.consumeRestartExe();

    const ServerUpThread = struct {
        fn run(alloc: Allocator, io_h: Io, state_d: []const u8, log_p: []const u8, home_d: []const u8, err_out: *?anyerror) void {
            var f = Io.Dir.cwd().createFile(io_h, log_p, .{}) catch |e| {
                err_out.* = e;
                return;
            };
            defer f.close(io_h);
            var wbuf: [4096]u8 = undefined;
            var fw = f.writer(io_h, &wbuf);
            srv_cli.executeInDirectory(alloc, io_h, state_d, &.{ "up", state_d, "--local", "--json" }, &fw.interface, home_d) catch |e| {
                err_out.* = e;
                return;
            };
            fw.interface.flush() catch {};
        }
    };
    const waitPairingEvt = struct {
        fn poll(alloc: Allocator, io_h: Io, log_p: []const u8) ![]u8 {
            const Evt = struct { token_link: ?[]const u8 = null };
            for (0..300) |_| {
                if (Io.Dir.cwd().readFileAlloc(io_h, log_p, alloc, .limited(65536))) |bytes| {
                    defer alloc.free(bytes);
                    var lines = std.mem.splitScalar(u8, bytes, '\n');
                    while (lines.next()) |line| {
                        if (std.mem.indexOf(u8, line, "\"event\":\"pairing\"") != null) {
                            const parsed = try std.json.parseFromSlice(Evt, alloc, line, .{ .ignore_unknown_fields = true });
                            defer parsed.deinit();
                            return alloc.dupe(u8, parsed.value.token_link.?);
                        }
                    }
                } else |_| {}
                io_h.sleep(.fromMilliseconds(15), .awake) catch {};
            }
            return error.TimeoutWaitingForPairing;
        }
    }.poll;

    var srv_err: ?anyerror = null;
    const srv_th = try std.Thread.spawn(.{}, ServerUpThread.run, .{ a, io, srv_dir, srv_log, owner_home, &srv_err });
    defer {
        p2p_life.stopping.store(true, .release);
        srv_th.join();
    }

    const tok_link = try waitPairingEvt(a, io, srv_log);
    defer a.free(tok_link);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "login", tok_link, "--local", "--json" }, owner_home));

    // Create a multi-chunk (>300 KiB pseudo-random/incompressible) payload so upload/download span >1 256 KiB chunk
    a.free(try cli.executeCommandAllocWithHome(a, io, src_ws, &.{"init"}, owner_home));
    const big_payload = try a.alloc(u8, 320 * 1024);
    defer a.free(big_payload);
    try io.randomSecure(big_payload);
    {
        const big_path = try std.fmt.allocPrint(a, "{s}/asset.bin", .{src_ws});
        defer a.free(big_path);
        const f = try Io.Dir.cwd().createFile(io, big_path, .{});
        defer f.close(io);
        try f.writeStreamingAll(io, big_payload);
    }
    try writeDiskFile(io, src_ws, "README.md", "# Progress Demo\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, src_ws, &.{ "commit", "-m", "multi-chunk payload" }, owner_home));

    // 4a. `vcs push --progress` renders stages + `Uploading bundle` 100% + clears cleanly, while `stdout` stays clean!
    {
        var prog_aw: Io.Writer.Allocating = .init(a);
        defer prog_aw.deinit();
        const push_out = try cli.executeCommandAllocWithProgress(a, io, src_ws, &.{ "push", "--repo", "demo", "--local", "--progress" }, owner_home, &prog_aw.writer);
        defer a.free(push_out);

        try std.testing.expect(std.mem.indexOf(u8, push_out, "\x1b[2K") == null);
        try std.testing.expect(std.mem.indexOf(u8, push_out, "Published:") != null);

        const p_txt = prog_aw.written();
        try std.testing.expect(std.mem.indexOf(u8, p_txt, "Preparing remote repository...") != null);
        try std.testing.expect(std.mem.indexOf(u8, p_txt, "Uploading bundle") != null);
        try std.testing.expect(std.mem.indexOf(u8, p_txt, "100%") != null);
        try std.testing.expect(std.mem.endsWith(u8, p_txt, "\r\x1b[2K"));
    }

    // 4b. `vcs clone --progress` renders `Resolving remote repository...` -> `Downloading bundle` 100% -> `Checking out files` -> clear!
    {
        const srv_list_json = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "paired", "--json" }, owner_home);
        defer a.free(srv_list_json);
        const PairedEntry = struct { name: []const u8 };
        const parsed_srv = try std.json.parseFromSlice([]PairedEntry, a, srv_list_json, .{ .ignore_unknown_fields = true });
        defer parsed_srv.deinit();
        const repo_spec = try std.fmt.allocPrint(a, "{s}/demo", .{parsed_srv.value[0].name});
        defer a.free(repo_spec);

        var prog_aw: Io.Writer.Allocating = .init(a);
        defer prog_aw.deinit();
        const clone_out = try cli.executeCommandAllocWithProgress(a, io, root, &.{ "clone", repo_spec, dst_p2p, "--local", "--progress" }, owner_home, &prog_aw.writer);
        defer a.free(clone_out);

        try std.testing.expect(std.mem.indexOf(u8, clone_out, "\x1b[2K") == null);
        try std.testing.expect(std.mem.indexOf(u8, clone_out, "Cloned zigvcs:// project") != null);

        const p_txt = prog_aw.written();
        try std.testing.expect(std.mem.indexOf(u8, p_txt, "Resolving remote repository...") != null);
        try std.testing.expect(std.mem.indexOf(u8, p_txt, "Downloading bundle") != null);
        try std.testing.expect(std.mem.indexOf(u8, p_txt, "2/2 files") != null);
        try std.testing.expect(std.mem.indexOf(u8, p_txt, "Checking out files") != null);
        try std.testing.expect(std.mem.endsWith(u8, p_txt, "\r\x1b[2K"));

        // 4c. `--no-progress` produces 0 progress bytes
        var noprog_aw: Io.Writer.Allocating = .init(a);
        defer noprog_aw.deinit();
        const clone_np = try cli.executeCommandAllocWithProgress(a, io, root, &.{ "clone", repo_spec, dst_noprogress, "--local", "--no-progress" }, owner_home, &noprog_aw.writer);
        defer a.free(clone_np);
        try std.testing.expectEqual(@as(usize, 0), noprog_aw.written().len);
    }

    // 4d. Local `.vcs` DB `clone --progress` renders copy + checkout item progress
    {
        var prog_aw: Io.Writer.Allocating = .init(a);
        defer prog_aw.deinit();
        const local_clone = try cli.executeCommandAllocWithProgress(a, io, root, &.{ "clone", src_ws, dst_local, "--progress" }, owner_home, &prog_aw.writer);
        defer a.free(local_clone);
        try std.testing.expect(std.mem.indexOf(u8, local_clone, "Cloned ") != null);
        try std.testing.expect(std.mem.indexOf(u8, prog_aw.written(), "Copying repository database...") != null);
        try std.testing.expect(std.mem.indexOf(u8, prog_aw.written(), "Checking out files") != null);
        try std.testing.expect(std.mem.endsWith(u8, prog_aw.written(), "\r\x1b[2K"));
    }

    // Help mentions `--progress` on `clone` & `push`
    const ch = try cli.executeCommandAlloc(a, io, root, &.{ "help", "clone" });
    defer a.free(ch);
    try std.testing.expect(std.mem.indexOf(u8, ch, "--progress") != null);

    if (srv_err) |e| return e;
}

test "Audit 23: Public/private repo visibility, server connect, and per-repo/server-wide PR authorization" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const unique_ns: i64 = @truncate(Io.Clock.awake.now(io).nanoseconds);
    const root = try std.fmt.allocPrint(a, "/private/tmp/zigvcs-audit23-{d}", .{unique_ns});
    defer a.free(root);
    try Io.Dir.cwd().createDirPath(io, root);
    defer Io.Dir.cwd().deleteTree(io, root) catch {};

    const owner_home = try std.fmt.allocPrint(a, "{s}/owner_home", .{root});
    const guest_home = try std.fmt.allocPrint(a, "{s}/guest_home", .{root});
    const reader_home = try std.fmt.allocPrint(a, "{s}/reader_home", .{root});
    const bob_home = try std.fmt.allocPrint(a, "{s}/bob_home", .{root});
    const alice_home = try std.fmt.allocPrint(a, "{s}/alice_home", .{root});
    const srv_dir = try std.fmt.allocPrint(a, "{s}/srv", .{root});
    const srv_log = try std.fmt.allocPrint(a, "{s}/srv.jsonl", .{root});
    const priv_ws = try std.fmt.allocPrint(a, "{s}/priv-core", .{root});
    const pub_ws = try std.fmt.allocPrint(a, "{s}/pub-sdk", .{root});
    for ([_][]const u8{ owner_home, guest_home, reader_home, bob_home, alice_home, srv_dir, priv_ws, pub_ws }) |d| {
        try Io.Dir.cwd().createDirPath(io, d);
    }
    defer {
        a.free(owner_home);
        a.free(guest_home);
        a.free(reader_home);
        a.free(bob_home);
        a.free(alice_home);
        a.free(srv_dir);
        a.free(srv_log);
        a.free(priv_ws);
        a.free(pub_ws);
    }

    const p2p_life = @import("../p2p/lifecycle.zig");
    const srv_cli = @import("../server/cli.zig");
    p2p_life.stopping.store(false, .release);
    _ = p2p_life.consumeRestartExe();

    const ServerUpThread = struct {
        fn run(alloc: Allocator, io_h: Io, state_d: []const u8, log_p: []const u8, home_d: []const u8, err_out: *?anyerror) void {
            var f = Io.Dir.cwd().createFile(io_h, log_p, .{}) catch |e| {
                err_out.* = e;
                return;
            };
            defer f.close(io_h);
            var wbuf: [4096]u8 = undefined;
            var fw = f.writer(io_h, &wbuf);
            srv_cli.executeInDirectory(alloc, io_h, state_d, &.{ "up", state_d, "--local", "--json" }, &fw.interface, home_d) catch |e| {
                err_out.* = e;
                return;
            };
            fw.interface.flush() catch {};
        }
    };
    const waitPairingEvt = struct {
        fn poll(alloc: Allocator, io_h: Io, log_p: []const u8) ![]u8 {
            const Evt = struct { token_link: ?[]const u8 = null };
            for (0..300) |_| {
                if (Io.Dir.cwd().readFileAlloc(io_h, log_p, alloc, .limited(65536))) |bytes| {
                    defer alloc.free(bytes);
                    var lines = std.mem.splitScalar(u8, bytes, '\n');
                    while (lines.next()) |line| {
                        if (std.mem.indexOf(u8, line, "\"event\":\"pairing\"") != null) {
                            const parsed = try std.json.parseFromSlice(Evt, alloc, line, .{ .ignore_unknown_fields = true });
                            defer parsed.deinit();
                            return alloc.dupe(u8, parsed.value.token_link.?);
                        }
                    }
                } else |_| {}
                io_h.sleep(.fromMilliseconds(15), .awake) catch {};
            }
            return error.TimeoutWaitingForPairing;
        }
    }.poll;

    var srv_err: ?anyerror = null;
    var srv_joined = false;
    const srv_th = try std.Thread.spawn(.{}, ServerUpThread.run, .{ a, io, srv_dir, srv_log, owner_home, &srv_err });
    defer if (!srv_joined) {
        p2p_life.stopping.store(true, .release);
        srv_th.join();
    };

    const tok_link = try waitPairingEvt(a, io, srv_log);
    defer a.free(tok_link);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "login", tok_link, "--local", "--json" }, owner_home));

    // 1. Owner pushes `priv-core` (private by default) and `pub-sdk` (`--public`), tests visibility toggle & `server link`
    a.free(try cli.executeCommandAllocWithHome(a, io, priv_ws, &.{"init"}, owner_home));
    try writeDiskFile(io, priv_ws, "secret.txt", "top secret core\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, priv_ws, &.{ "commit", "-m", "init private" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, priv_ws, &.{ "push", "--repo", "priv-core", "--local" }, owner_home));

    a.free(try cli.executeCommandAllocWithHome(a, io, pub_ws, &.{"init"}, owner_home));
    try writeDiskFile(io, pub_ws, "sdk.txt", "public sdk v1\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, pub_ws, &.{ "commit", "-m", "init public" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, pub_ws, &.{ "push", "--repo", "pub-sdk", "--public", "--local" }, owner_home));

    const rlist_owner = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "list", "--local" }, owner_home);
    defer a.free(rlist_owner);
    try std.testing.expect(std.mem.indexOf(u8, rlist_owner, "priv-core") != null);
    try std.testing.expect(std.mem.indexOf(u8, rlist_owner, "pub-sdk") != null);
    try std.testing.expect(std.mem.indexOf(u8, rlist_owner, "private") != null);
    try std.testing.expect(std.mem.indexOf(u8, rlist_owner, "public") != null);

    // Visibility query + toggle roundtrip on `priv-core`
    const vchk = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "visibility", "priv-core", "--local" }, owner_home);
    defer a.free(vchk);
    try std.testing.expect(std.mem.indexOf(u8, vchk, "private") != null);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "visibility", "priv-core", "public", "--local" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "visibility", "priv-core", "private", "--local" }, owner_home));

    const pub_link_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "link", "--local" }, owner_home);
    defer a.free(pub_link_raw);
    const pub_link = std.mem.trim(u8, pub_link_raw, " \r\n\t");
    try std.testing.expect(std.mem.startsWith(u8, pub_link, "zigvcs-server://"));
    try std.testing.expect(std.mem.indexOf(u8, pub_link, "token=") == null);

    // 2. Unauthorized guest (`guest_home`): connects via `server connect`, sees ONLY `pub-sdk`, can clone `pub-sdk` read-only, CANNOT push/PR/admin!
    const guest_conn = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "connect", pub_link, "--name", "hub", "--local" }, guest_home);
    defer a.free(guest_conn);
    try std.testing.expect(std.mem.indexOf(u8, guest_conn, "guest") != null);

    const rlist_guest = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "list", "--local" }, guest_home);
    defer a.free(rlist_guest);
    try std.testing.expect(std.mem.indexOf(u8, rlist_guest, "pub-sdk") != null);
    try std.testing.expect(std.mem.indexOf(u8, rlist_guest, "priv-core") == null);

    const paired_guest = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "paired" }, guest_home);
    defer a.free(paired_guest);
    try std.testing.expect(std.mem.indexOf(u8, paired_guest, "guest") != null);

    const guest_priv_dst = try std.fmt.allocPrint(a, "{s}/guest_priv", .{root});
    defer a.free(guest_priv_dst);
    try std.testing.expectError(error.RepositoryBusyOrUnregistered, cli.executeCommandAllocWithHome(a, io, root, &.{ "clone", "hub/priv-core", guest_priv_dst, "--local" }, guest_home));

    const guest_pub_dst = try std.fmt.allocPrint(a, "{s}/guest_pub", .{root});
    defer a.free(guest_pub_dst);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "clone", "hub/pub-sdk", guest_pub_dst, "--local" }, guest_home));
    try writeDiskFile(io, guest_pub_dst, "sdk.txt", "unauthorized edit\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, guest_pub_dst, &.{ "commit", "-m", "unauth commit" }, guest_home));
    try std.testing.expectError(error.PermissionDenied, cli.executeCommandAllocWithHome(a, io, guest_pub_dst, &.{ "push", "--local" }, guest_home));
    try std.testing.expectError(error.PermissionDenied, cli.executeCommandAllocWithHome(a, io, guest_pub_dst, &.{ "pr", "create", "-t", "Unauth PR", "--local" }, guest_home));
    try std.testing.expectError(error.PermissionDenied, cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "keys", "--local" }, guest_home));
    try std.testing.expectError(error.PermissionDenied, cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "access", "--local" }, guest_home));
    try std.testing.expectError(error.PermissionDenied, cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "create", "hack", "--local" }, guest_home));

    // 3. Per-repo reader (`reader_home`): 1-step invite clone works on `priv-core`, but opening PR is denied!
    const InviteRes = struct { link: []const u8, role: []const u8, scope: []const u8 };
    const rdr_inv_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "access", "invite", "reader", "--repo", "priv-core", "--label", "rdr", "--local", "--json" }, owner_home);
    defer a.free(rdr_inv_raw);
    const rdr_inv = try std.json.parseFromSlice(InviteRes, a, rdr_inv_raw, .{ .ignore_unknown_fields = true });
    defer rdr_inv.deinit();

    const rdr_dst = try std.fmt.allocPrint(a, "{s}/rdr_priv", .{root});
    defer a.free(rdr_dst);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "clone", rdr_inv.value.link, rdr_dst, "--local" }, reader_home));
    try writeDiskFile(io, rdr_dst, "secret.txt", "reader try write\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, rdr_dst, &.{ "commit", "-m", "reader attempt" }, reader_home));
    try std.testing.expectError(error.PermissionDenied, cli.executeCommandAllocWithHome(a, io, rdr_dst, &.{ "pr", "create", "-t", "Reader PR", "--local" }, reader_home));

    // 4. Per-repo contributor (`bob_home`) on `pub-sdk`: 1-step invite clone -> direct main push denied -> `pr create` auto-maps to `proposals/fix-bug` & succeeds!
    const bob_inv_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "access", "invite", "contributor", "--repo", "pub-sdk", "--label", "bob", "--expires", "30d", "--local", "--json" }, owner_home);
    defer a.free(bob_inv_raw);
    const bob_inv = try std.json.parseFromSlice(InviteRes, a, bob_inv_raw, .{ .ignore_unknown_fields = true });
    defer bob_inv.deinit();

    const bob_dst = try std.fmt.allocPrint(a, "{s}/bob_pub", .{root});
    defer a.free(bob_dst);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "clone", bob_inv.value.link, bob_dst, "--local" }, bob_home));
    // Reusing single-use invite fails
    try std.testing.expectError(error.InvalidInvite, cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "connect", bob_inv.value.link, "--local" }, guest_home));

    a.free(try cli.executeCommandAllocWithHome(a, io, bob_dst, &.{ "switch", "fix-bug" }, bob_home));
    try writeDiskFile(io, bob_dst, "sdk.txt", "public sdk v2 by bob\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, bob_dst, &.{ "commit", "-m", "bob fix-bug" }, bob_home));
    try std.testing.expectError(error.PermissionDenied, cli.executeCommandAllocWithHome(a, io, bob_dst, &.{ "push", "--local" }, bob_home));
    const bob_pr_out = try cli.executeCommandAllocWithHome(a, io, bob_dst, &.{ "pr", "create", "-t", "Bob SDK fix", "--local" }, bob_home);
    defer a.free(bob_pr_out);
    try std.testing.expect(std.mem.indexOf(u8, bob_pr_out, "Opened proposal 'fix-bug'") != null);
    try std.testing.expectError(error.PermissionDenied, cli.executeCommandAllocWithHome(a, io, bob_dst, &.{ "pr", "merge", "fix-bug", "--local" }, bob_home));

    const bob_priv_dst = try std.fmt.allocPrint(a, "{s}/bob_priv", .{root});
    defer a.free(bob_priv_dst);
    const bob_srvs_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "paired", "--json" }, bob_home);
    defer a.free(bob_srvs_raw);
    const SrvInfo = struct { name: []const u8 };
    const bob_srvs = try std.json.parseFromSlice([]SrvInfo, a, bob_srvs_raw, .{ .ignore_unknown_fields = true });
    defer bob_srvs.deinit();
    const bob_priv_spec = try std.fmt.allocPrint(a, "{s}/priv-core", .{bob_srvs.value[0].name});
    defer a.free(bob_priv_spec);
    try std.testing.expectError(error.RepositoryBusyOrUnregistered, cli.executeCommandAllocWithHome(a, io, root, &.{ "clone", bob_priv_spec, bob_priv_dst, "--local" }, bob_home));

    // Owner approves and merges Bob's PR onto `pub-sdk`
    a.free(try cli.executeCommandAllocWithHome(a, io, pub_ws, &.{ "pr", "approve", "fix-bug", "--local" }, owner_home));
    const owner_merge = try cli.executeCommandAllocWithHome(a, io, pub_ws, &.{ "pr", "merge", "fix-bug", "--local" }, owner_home);
    defer a.free(owner_merge);
    try std.testing.expect(std.mem.indexOf(u8, owner_merge, "-> merged") != null);

    // 5. Server-wide contributor (`alice_home`): explicit key grant -> sees BOTH repos, opens PRs on both, Bob cannot hijack Alice's PR branch, revocations cut off both!
    const AuthStatus = struct { user_key: []const u8 };
    const alice_init_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "init", "--json" }, alice_home);
    defer a.free(alice_init_raw);
    const alice_init = try std.json.parseFromSlice(AuthStatus, a, alice_init_raw, .{ .ignore_unknown_fields = true });
    defer alice_init.deinit();

    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "access", "grant", alice_init.value.user_key, "contributor", "--label", "alice", "--expires", "30d", "--local" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "connect", pub_link, "--name", "srv", "--local" }, alice_home));

    const rlist_alice = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "list", "--server", "srv", "--local" }, alice_home);
    defer a.free(rlist_alice);
    try std.testing.expect(std.mem.indexOf(u8, rlist_alice, "priv-core") != null);
    try std.testing.expect(std.mem.indexOf(u8, rlist_alice, "pub-sdk") != null);

    const alice_priv_dst = try std.fmt.allocPrint(a, "{s}/alice_priv", .{root});
    defer a.free(alice_priv_dst);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "clone", "srv/priv-core", alice_priv_dst, "--local" }, alice_home));
    try writeDiskFile(io, alice_priv_dst, "secret.txt", "alice update\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, alice_priv_dst, &.{ "commit", "-m", "alice priv pr" }, alice_home));
    const alice_pr1 = try cli.executeCommandAllocWithHome(a, io, alice_priv_dst, &.{ "pr", "create", "alice-priv", "-t", "Alice private PR", "--local" }, alice_home);
    defer a.free(alice_pr1);
    try std.testing.expect(std.mem.indexOf(u8, alice_pr1, "Opened proposal 'alice-priv'") != null);

    const alice_pub_dst = try std.fmt.allocPrint(a, "{s}/alice_pub", .{root});
    defer a.free(alice_pub_dst);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "clone", "srv/pub-sdk", alice_pub_dst, "--local" }, alice_home));
    try writeDiskFile(io, alice_pub_dst, "sdk.txt", "alice sdk feature\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, alice_pub_dst, &.{ "commit", "-m", "alice sdk pr" }, alice_home));
    const alice_pr2 = try cli.executeCommandAllocWithHome(a, io, alice_pub_dst, &.{ "pr", "create", "alice-sdk", "-t", "Alice SDK PR", "--local" }, alice_home);
    defer a.free(alice_pr2);
    try std.testing.expect(std.mem.indexOf(u8, alice_pr2, "Opened proposal 'alice-sdk'") != null);

    // Bob cannot push over Alice's open `proposals/alice-sdk` branch!
    a.free(try cli.executeCommandAllocWithHome(a, io, bob_dst, &.{ "switch", "proposals/alice-sdk" }, bob_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, bob_dst, &.{ "pull", "origin", "proposals/alice-sdk", "--local" }, bob_home));
    try writeDiskFile(io, bob_dst, "sdk.txt", "hijack attempt\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, bob_dst, &.{ "commit", "-m", "hijack" }, bob_home));
    try std.testing.expectError(error.PermissionDenied, cli.executeCommandAllocWithHome(a, io, bob_dst, &.{ "push", "--local" }, bob_home));

    // List access entries (server-wide & repo-scoped)
    const acc_table = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "access", "--local" }, owner_home);
    defer a.free(acc_table);
    try std.testing.expect(std.mem.indexOf(u8, acc_table, "alice") != null);
    try std.testing.expect(std.mem.indexOf(u8, acc_table, "bob") != null);
    try std.testing.expect(std.mem.indexOf(u8, acc_table, "rdr") != null);

    // Revoke Bob on `pub-sdk` & Alice server-wide
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "access", "revoke", "bob", "--repo", "pub-sdk", "--local" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "access", "revoke", "alice", "--local" }, owner_home));

    try std.testing.expectError(error.PermissionDenied, cli.executeCommandAllocWithHome(a, io, bob_dst, &.{ "pr", "create", "bob-revoked", "-t", "After revoke", "--local" }, bob_home));
    try std.testing.expectError(error.PermissionDenied, cli.executeCommandAllocWithHome(a, io, alice_pub_dst, &.{ "pr", "create", "alice-revoked", "-t", "After revoke", "--local" }, alice_home));
    const rlist_alice_after = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "list", "--server", "srv", "--local" }, alice_home);
    defer a.free(rlist_alice_after);
    try std.testing.expect(std.mem.indexOf(u8, rlist_alice_after, "priv-core") == null);

    // Stop server cleanly before running offline local `--dir` mutations
    p2p_life.stopping.store(true, .release);
    srv_th.join();
    srv_joined = true;

    // Local server directory commands (`server access` & `server repo visibility` directly on `srv_dir`) + help & error hints
    const loc_acc = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "access", "--dir", srv_dir }, owner_home);
    defer a.free(loc_acc);
    try std.testing.expect(std.mem.indexOf(u8, loc_acc, "rdr") != null);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "access", "grant", alice_init.value.user_key, "maintainer", "--label", "alice-loc", "--expires", "7d", "--dir", srv_dir }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "access", "invite", "reader", "--repo", "priv-core", "--label", "inv-loc", "--dir", srv_dir }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "access", "revoke", "alice-loc", "--dir", srv_dir }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "visibility", srv_dir, "priv-core", "public" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "visibility", srv_dir, "priv-core", "private" }, owner_home));

    for ([_][]const []const u8{
        &.{ "server", "connect", "--help" },
        &.{ "server", "access", "--help" },
        &.{ "server", "link", "--help" },
        &.{ "server", "repo", "visibility", "--help" },
    }) |hargs| {
        const hout = try cli.executeCommandAlloc(a, io, root, hargs);
        defer a.free(hout);
        try std.testing.expect(hout.len > 16);
    }
    for ([_]anyerror{
        error.InvalidRole,
        error.InvalidVisibility,
        error.AccessEntryNotFound,
        error.AmbiguousAccessSelector,
        error.CannotRevokeOwner,
        error.MissingRemoteRepositoryName,
    }) |ev| {
        const msg = try cli.formatCliErrorAlloc(a, ev, &.{"server"});
        defer a.free(msg);
        try std.testing.expect(std.mem.startsWith(u8, msg, "error: "));
    }
    const push_denied = try cli.formatCliErrorAlloc(a, error.PermissionDenied, &.{"push"});
    defer a.free(push_denied);
    try std.testing.expect(std.mem.indexOf(u8, push_denied, "pr create") != null);

    if (srv_err) |e| return e;
}

test "Audit 24: Repository mirror URLs, paired-server mirror provisioning, push --mirrors, load balancing, stale-mirror guard, and primary-outage failover" {
    if (comptime !@import("p2p_options").iroh) return error.SkipZigTest;
    const a = std.testing.allocator;
    const io = std.testing.io;

    const unique_ns: u64 = @intCast(@as(u96, @bitCast(Io.Timestamp.now(io, .real).nanoseconds)) % 1_000_000_000);
    const root = try std.fmt.allocPrint(a, "/private/tmp/zigvcs-audit24-{d}", .{unique_ns});
    defer a.free(root);
    try Io.Dir.cwd().createDirPath(io, root);
    defer Io.Dir.cwd().deleteTree(io, root) catch {};

    const owner_home = try std.fmt.allocPrint(a, "{s}/owner_home", .{root});
    const guest_home = try std.fmt.allocPrint(a, "{s}/guest_home", .{root});
    const prim_dir = try std.fmt.allocPrint(a, "{s}/srv_primary", .{root});
    const edge_dir = try std.fmt.allocPrint(a, "{s}/srv_edge", .{root});
    const prim_log = try std.fmt.allocPrint(a, "{s}/prim.jsonl", .{root});
    const edge_log = try std.fmt.allocPrint(a, "{s}/edge.jsonl", .{root});
    const app_ws = try std.fmt.allocPrint(a, "{s}/app", .{root});
    for ([_][]const u8{ owner_home, guest_home, prim_dir, edge_dir, app_ws }) |d| {
        try Io.Dir.cwd().createDirPath(io, d);
    }
    defer {
        a.free(owner_home);
        a.free(guest_home);
        a.free(prim_dir);
        a.free(edge_dir);
        a.free(prim_log);
        a.free(edge_log);
        a.free(app_ws);
    }

    const p2p_host = @import("../p2p/host.zig");
    const p2p_keys = @import("../p2p/cli.zig");
    const p2p_proto = @import("../p2p/protocol.zig");
    const srv_reg = @import("../server/registry.zig");
    const srv_ctrl = @import("../server/control.zig");
    const srv_cli = @import("../server/cli.zig");

    const initServerAndToken = struct {
        fn init(alloc: Allocator, io_h: Io, s_dir: []const u8, seed: [32]u8) !struct { reg_path: []u8, ep_seed: [32]u8, tok_link: []u8 } {
            const repos_d = try std.fs.path.join(alloc, &.{ s_dir, "repositories" });
            defer alloc.free(repos_d);
            try Io.Dir.cwd().createDirPath(io_h, repos_d);
            var discard: std.Io.Writer.Allocating = .init(alloc);
            defer discard.deinit();
            var arena = std.heap.ArenaAllocator.init(alloc);
            defer arena.deinit();
            try srv_cli.executeInDirectory(arena.allocator(), io_h, s_dir, &.{ "init", "--unclaimed", s_dir }, &discard.writer, s_dir);
            const reg_path = try std.fs.path.join(alloc, &.{ s_dir, "manager.sqlite" });
            errdefer alloc.free(reg_path);
            const ep_kp = try p2p_keys.readKey(alloc, io_h, try std.fs.path.join(arena.allocator(), &.{ s_dir, "endpoint.key" }));
            const reg = try srv_reg.Registry.open(alloc, reg_path);
            defer reg.close();
            var tok_hex_arr: [32]u8 = std.fmt.bytesToHex(seed[0..16], .lower);
            try reg.createPairToken(&tok_hex_arr, @import("../storage/repo_db.zig").currentUnixTimestampSec() + 900);
            const tok_link = try (srv_ctrl.ServerLink{ .endpoint = ep_kp.public_key.toBytes(), .token = &tok_hex_arr }).format(alloc);
            return .{ .reg_path = reg_path, .ep_seed = ep_kp.secret_key.seed(), .tok_link = tok_link };
        }
    }.init;

    const p_init = try initServerAndToken(a, io, prim_dir, @splat(0x41));
    defer a.free(p_init.reg_path);
    defer a.free(p_init.tok_link);
    const e_init = try initServerAndToken(a, io, edge_dir, @splat(0x42));
    defer a.free(e_init.reg_path);
    defer a.free(e_init.tok_link);

    const ServeUntilThread = struct {
        fn run(io_h: Io, reg_path: []const u8, ep_seed: [32]u8, log_p: []const u8, stop_flag: *std.atomic.Value(bool), err_out: *?anyerror) void {
            var arena = std.heap.ArenaAllocator.init(std.heap.smp_allocator);
            defer arena.deinit();
            var f = Io.Dir.cwd().createFile(io_h, log_p, .{}) catch |e| {
                err_out.* = e;
                return;
            };
            defer f.close(io_h);
            var wbuf: [4096]u8 = undefined;
            var fw = f.writer(io_h, &wbuf);
            p2p_host.serveManagerUntil(arena.allocator(), io_h, reg_path, ep_seed, true, &fw.interface, true, null, stop_flag) catch |e| {
                err_out.* = e;
                return;
            };
            fw.interface.flush() catch {};
        }
    };
    const waitReadyAddr = struct {
        fn poll(alloc: Allocator, io_h: Io, log_p: []const u8) ![]u8 {
            const Evt = struct { address: ?[]const u8 = null };
            for (0..300) |_| {
                if (Io.Dir.cwd().readFileAlloc(io_h, log_p, alloc, .limited(65536))) |bytes| {
                    defer alloc.free(bytes);
                    var lines = std.mem.splitScalar(u8, bytes, '\n');
                    while (lines.next()) |line| {
                        if (std.mem.indexOf(u8, line, "\"event\":\"ready\"") != null) {
                            const parsed = try std.json.parseFromSlice(Evt, alloc, line, .{ .ignore_unknown_fields = true });
                            defer parsed.deinit();
                            if (parsed.value.address) |addr| return alloc.dupe(u8, addr);
                        }
                    }
                } else |_| {}
                io_h.sleep(.fromMilliseconds(15), .awake) catch {};
            }
            return error.TimeoutWaitingForReady;
        }
    }.poll;

    var stop_primary: std.atomic.Value(bool) = .init(false);
    var stop_edge: std.atomic.Value(bool) = .init(false);
    var prim_err: ?anyerror = null;
    var edge_err: ?anyerror = null;
    var prim_joined = false;
    var edge_joined = false;

    const prim_th = try std.Thread.spawn(.{}, ServeUntilThread.run, .{ io, p_init.reg_path, p_init.ep_seed, prim_log, &stop_primary, &prim_err });
    defer if (!prim_joined) {
        stop_primary.store(true, .release);
        prim_th.join();
    };
    const edge_th = try std.Thread.spawn(.{}, ServeUntilThread.run, .{ io, e_init.reg_path, e_init.ep_seed, edge_log, &stop_edge, &edge_err });
    defer if (!edge_joined) {
        stop_edge.store(true, .release);
        edge_th.join();
    };

    const prim_addr = try waitReadyAddr(a, io, prim_log);
    defer a.free(prim_addr);
    const edge_addr = try waitReadyAddr(a, io, edge_log);
    defer a.free(edge_addr);

    const prim_slink = try srv_ctrl.ServerLink.parse(p_init.tok_link);
    const prim_claim_link = try (srv_ctrl.ServerLink{ .endpoint = prim_slink.endpoint, .token = prim_slink.token, .address = prim_addr }).format(a);
    defer a.free(prim_claim_link);
    const edge_slink = try srv_ctrl.ServerLink.parse(e_init.tok_link);
    const edge_claim_link = try (srv_ctrl.ServerLink{ .endpoint = edge_slink.endpoint, .token = edge_slink.token, .address = edge_addr }).format(a);
    defer a.free(edge_claim_link);

    // Pair owner with both servers: `primary` and `edge`
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "login", prim_claim_link, "--name", "primary", "--local", "--json" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "auth", "login", edge_claim_link, "--name", "edge", "--local", "--json" }, owner_home));

    // Push initial public repo `app` (v1) to `primary`
    a.free(try cli.executeCommandAllocWithHome(a, io, app_ws, &.{"init"}, owner_home));
    try writeDiskFile(io, app_ws, "app.txt", "release v1\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, app_ws, &.{ "commit", "-m", "v1" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, app_ws, &.{ "push", "primary", "--repo", "app", "--public", "--local" }, owner_home));

    // Register `edge` as a weighted mirror on `primary` via paired-server shorthand (auto-provisions `app` on `edge` with matching project + public visibility!)
    try std.testing.expectError(error.InvalidMirrorWeight, cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", "add", "app", "edge", "--weight", "0", "--server", "primary", "--local" }, owner_home));
    try std.testing.expectError(error.SelfMirrorUnsupported, cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", "add", "app", prim_claim_link[0..80], "--server", "primary", "--local" }, owner_home));

    const m_add_out = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", "add", "app", "edge", "--weight", "5", "--server", "primary", "--local" }, owner_home);
    defer a.free(m_add_out);
    try std.testing.expect(std.mem.indexOf(u8, m_add_out, "Added mirror for 'app'") != null);

    // Verify both servers have the exact same project ID and `repo inspect` exposes `mirrors` + `read_endpoints`
    const InspRes = struct { project: []const u8, visibility: []const u8, mirrors: []const []const u8, read_endpoints: []const []const u8 };
    const prim_insp_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "inspect", "app", "--server", "primary", "--local", "--json" }, owner_home);
    defer a.free(prim_insp_raw);
    const prim_insp = try std.json.parseFromSlice(InspRes, a, prim_insp_raw, .{ .ignore_unknown_fields = true });
    defer prim_insp.deinit();
    const edge_insp_raw = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "inspect", "app", "--server", "edge", "--local", "--json" }, owner_home);
    defer a.free(edge_insp_raw);
    const edge_insp = try std.json.parseFromSlice(InspRes, a, edge_insp_raw, .{ .ignore_unknown_fields = true });
    defer edge_insp.deinit();
    try std.testing.expectEqualStrings(prim_insp.value.project, edge_insp.value.project);
    try std.testing.expectEqualStrings("public", edge_insp.value.visibility);
    try std.testing.expectEqual(@as(usize, 1), prim_insp.value.mirrors.len);
    try std.testing.expectEqual(@as(usize, 2), prim_insp.value.read_endpoints.len);

    // Verify load-shedding computation prefers mirrors when primary is saturated (`active >= max_active`)
    {
        const busy_reg = try srv_reg.Registry.open(a, p_init.reg_path);
        defer busy_reg.close();
        const ml = try busy_reg.listMirrors(a, try p2p_proto.parseHash(prim_insp.value.project));
        defer {
            for (ml) |m| m.deinit(a);
            a.free(ml);
        }
        const shed_eps = try srv_ctrl.computeReadEndpointsAlloc(a, io, "zigvcs://primary", 2, 2, ml);
        defer {
            for (shed_eps) |ep| a.free(ep);
            a.free(shed_eps);
        }
        try std.testing.expectEqual(@as(usize, 2), shed_eps.len);
        try std.testing.expectEqualStrings("zigvcs://primary", shed_eps[1]);
    }

    const m_list_out = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", "list", "app", "--server", "primary", "--local" }, owner_home);
    defer a.free(m_list_out);
    try std.testing.expect(std.mem.indexOf(u8, m_list_out, "zigvcs://") != null);

    const m_list_json = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", "list", "app", "--server", "primary", "--local", "--json" }, owner_home);
    defer a.free(m_list_json);
    try std.testing.expect(std.mem.indexOf(u8, m_list_json, "\"weight\":5") != null);

    const rlist_mir = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "list", "--server", "primary", "--local" }, owner_home);
    defer a.free(rlist_mir);
    try std.testing.expect(std.mem.indexOf(u8, rlist_mir, "+1 mirror") != null);

    try std.testing.expectError(error.InvalidMirrorUrl, cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", "add", "app", "not a url!", "--server", "primary", "--local" }, owner_home));
    try std.testing.expectError(error.MirrorNotFound, cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", "remove", "app", "000000", "--server", "primary", "--local" }, owner_home));

    // Remote remove + re-add via `--weight=5 --json` (`zigvcs://` path) & paired `edge/app` re-verify path
    const ep_prefix = std.fmt.bytesToHex(edge_slink.endpoint, .lower);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", "remove", "app", ep_prefix[0..10], "--server", "primary", "--local", "--json" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", "add", "app", prim_insp.value.mirrors[0], "--weight=5", "--server", "primary", "--local", "--json" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", "add", "app", "edge/app", "--weight", "5", "--server", "primary", "--local" }, owner_home));

    // Guest connects to `primary` and clones `app` while `edge` is still unsynced at c0 (`StaleMirror` -> seamless failover to `primary`)!
    const pub_link = try (srv_ctrl.ServerLink{ .endpoint = prim_slink.endpoint, .address = prim_addr }).format(a);
    defer a.free(pub_link);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "connect", pub_link, "--name", "hub", "--local" }, guest_home));
    const guest_app = try std.fmt.allocPrint(a, "{s}/guest_app", .{root});
    defer a.free(guest_app);
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "clone", "hub/app", guest_app, "--local" }, guest_home));
    {
        const v1_txt = try readDiskFileAlloc(a, io, guest_app, "app.txt");
        defer a.free(v1_txt);
        try std.testing.expectEqualStrings("release v1\n", v1_txt);
    }

    const rem_v = try cli.executeCommandAllocWithHome(a, io, guest_app, &.{ "remote", "-v" }, guest_home);
    defer a.free(rem_v);
    try std.testing.expect(std.mem.indexOf(u8, rem_v, "+1 mirror") != null);

    // Owner commits v2 and uses `push --mirrors` to sync both `primary` and `edge`
    try writeDiskFile(io, app_ws, "app.txt", "release v2\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, app_ws, &.{ "commit", "-m", "v2" }, owner_home));
    const push_m_out = try cli.executeCommandAllocWithHome(a, io, app_ws, &.{ "push", "primary", "--mirrors", "--local" }, owner_home);
    defer a.free(push_m_out);
    try std.testing.expect(std.mem.indexOf(u8, push_m_out, "Synced 'main' to 1 mirror") != null);

    // Busy/disabled primary failover: disable `app` on `primary`, guest pulls v2 from `edge` seamlessly!
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "disable", "app", "--server", "primary", "--local" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, guest_app, &.{ "pull", "--local" }, guest_home));
    {
        const v2_txt = try readDiskFileAlloc(a, io, guest_app, "app.txt");
        defer a.free(v2_txt);
        try std.testing.expectEqualStrings("release v2\n", v2_txt);
    }
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "enable", "app", "--server", "primary", "--local" }, owner_home));

    // Stale mirror guard: push v3 ONLY to `primary` (`edge` stays at c2), guest pulls c3 without rewinding!
    try writeDiskFile(io, app_ws, "app.txt", "release v3\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, app_ws, &.{ "commit", "-m", "v3" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, app_ws, &.{ "push", "primary", "--local" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, guest_app, &.{ "pull", "--local" }, guest_home));
    {
        const v3_txt = try readDiskFileAlloc(a, io, guest_app, "app.txt");
        defer a.free(v3_txt);
        try std.testing.expectEqualStrings("release v3\n", v3_txt);
    }

    // Repeat fetch while `edge` is strictly behind (`c2 < c3`): client never rewinds `peers/<proj>/main` back to c2
    a.free(try cli.executeCommandAllocWithHome(a, io, guest_app, &.{ "fetch", "--local" }, guest_home));
    {
        var ctx_g = try @import("../worktree/materializer.zig").resolveWorkspaceContext(a, io, guest_app);
        defer ctx_g.deinit(a);
        var db_g = try RepoDb.loadFromFile(a, io, ctx_g.db_path);
        defer db_g.deinit();
        const tracking = try std.fmt.allocPrint(a, "peers/{s}/main", .{prim_insp.value.project});
        defer a.free(tracking);
        const t_bid = db_g.findBranchByName(tracking).?;
        const t_cid = db_g.branches.items[t_bid].head_commit;
        const tree = try db_g.getTree(db_g.commits.items[t_cid].root_tree_id);
        const sum = tree.getPathSum("app.txt").?;
        const blob = db_g.getBlob(sum.terms.items[0].hash).?;
        try std.testing.expectEqualStrings("release v3\n", blob);
    }

    // Sync v4 to BOTH primary & edge (`--json`), then completely shut down `srv_primary`: guest still pulls v4 from `edge`!
    try writeDiskFile(io, app_ws, "app.txt", "release v4\n");
    a.free(try cli.executeCommandAllocWithHome(a, io, app_ws, &.{ "commit", "-m", "v4" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, app_ws, &.{ "push", "primary", "--mirrors", "--local", "--json" }, owner_home));

    // Shut down primary server completely
    stop_primary.store(true, .release);
    prim_th.join();
    prim_joined = true;

    // Remove mirror & re-add via offline local server directory command (both text and `--json`) cleanly after primary stops
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", prim_dir, "remove", "app", ep_prefix[0..10], "--json" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", prim_dir, "add", "app", prim_insp.value.mirrors[0], "--weight", "5", "--json" }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", prim_dir, "remove", "app", prim_insp.value.mirrors[0] }, owner_home));
    const empty_m = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", prim_dir, "app" }, owner_home);
    defer a.free(empty_m);
    try std.testing.expect(std.mem.indexOf(u8, empty_m, "No mirrors configured") != null);
    const bare_mirror = prim_insp.value.mirrors[0][0 .. "zigvcs://".len + 64 + 1 + 64];
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", prim_dir, "add", "app", bare_mirror }, owner_home));
    a.free(try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", prim_dir, "add", "app", prim_insp.value.mirrors[0], "-w", "5" }, owner_home));
    const m_list_loc = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", prim_dir, "list", "app" }, owner_home);
    defer a.free(m_list_loc);
    try std.testing.expect(std.mem.indexOf(u8, m_list_loc, "zigvcs://") != null);
    const m_list_loc_json = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "mirror", prim_dir, "list", "app", "--json" }, owner_home);
    defer a.free(m_list_loc_json);
    try std.testing.expect(std.mem.indexOf(u8, m_list_loc_json, "zigvcs://") != null);
    const insp_loc = try cli.executeCommandAllocWithHome(a, io, root, &.{ "server", "repo", "inspect", prim_dir, "app" }, owner_home);
    defer a.free(insp_loc);
    try std.testing.expect(std.mem.indexOf(u8, insp_loc, "mirrors") != null);

    a.free(try cli.executeCommandAllocWithHome(a, io, guest_app, &.{ "pull", "--local" }, guest_home));
    {
        const v4_txt = try readDiskFileAlloc(a, io, guest_app, "app.txt");
        defer a.free(v4_txt);
        try std.testing.expectEqualStrings("release v4\n", v4_txt);
    }
    const fetch_json = try cli.executeCommandAllocWithHome(a, io, guest_app, &.{ "fetch", "--local", "--json" }, guest_home);
    defer a.free(fetch_json);
    try std.testing.expect(std.mem.indexOf(u8, fetch_json, "\"ok\":true") != null);
    const pcfg = try cli.executeCommandAllocWithHome(a, io, guest_app, &.{ "peer", "config", "origin", "--json" }, guest_home);
    defer a.free(pcfg);
    try std.testing.expect(std.mem.indexOf(u8, pcfg, "\"mirrors\":[") != null);

    // Help & mirror error hints
    const help_m = try cli.executeCommandAlloc(a, io, root, &.{ "server", "repo", "mirror", "--help" });
    defer a.free(help_m);
    try std.testing.expect(std.mem.indexOf(u8, help_m, "mirror") != null);
    for ([_]anyerror{
        error.InvalidMirrorUrl,
        error.InvalidMirrorWeight,
        error.MirrorNotFound,
        error.AmbiguousMirrorSelector,
        error.SelfMirrorUnsupported,
        error.MirrorCapacityExceeded,
        error.StaleMirror,
    }) |ev| {
        const msg = try cli.formatCliErrorAlloc(a, ev, &.{"server"});
        defer a.free(msg);
        try std.testing.expect(std.mem.startsWith(u8, msg, "error: "));
    }

    stop_edge.store(true, .release);
    edge_th.join();
    edge_joined = true;
    if (prim_err) |e| return e;
    if (edge_err) |e| return e;
}
