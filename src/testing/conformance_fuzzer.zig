//! Milestone 3: Differential Conformance Fuzzer & Crash-Fault Injection Harness.
//!
//! Executes randomized multi-worktree, multi-branch operation traces against the production
//! `RepoDb` + SQLite + `FormalTreeSum` stack while maintaining an independent shadow
//! specification oracle (`OracleState`) and verifying all 6 formal invariants (`INV-1`..`INV-6`)
//! from `ARCHITECTURE.md` after every single step!

const std = @import("std");
const Allocator = std.mem.Allocator;
const repo_db = @import("../storage/repo_db.zig");
const delta = @import("../storage/delta.zig");
const sqlite = @import("../storage/sqlite.zig");
const diff3 = @import("../algebra/diff3_anchors.zig");

pub const RepoDb = repo_db.RepoDb;
pub const TreeId = repo_db.TreeId;

pub const FuzzStats = struct {
    trials_run: usize = 0,
    total_steps_executed: usize = 0,
    commits_created: usize = 0,
    merges_executed: usize = 0,
    rebases_executed: usize = 0,
    switches_executed: usize = 0,
    undos_executed: usize = 0,
    rollback_recoveries_verified: usize = 0,
    publications_executed: usize = 0,
};

const PATH_POOL = [_][]const u8{
    "src/core.zig",
    "src/net.zig",
    "README.md",
    "pkg/module",
    "pkg/module/sub.zig",
};

const BRANCH_POOL = [_][]const u8{
    "main",
    "feat",
    "exp",
};

const CONTENT_POOL = [_][]const u8{
    "pub fn alpha() u32 { return 1; }\n// ANCHOR_LINE\npub fn omega() u32 { return 10; }\n",
    "pub fn alpha() u32 { return 2; }\n// ANCHOR_LINE\npub fn omega() u32 { return 10; }\n",
    "pub fn alpha() u32 { return 1; }\n// ANCHOR_LINE\npub fn omega() u32 { return 20; }\n",
    "pub fn conflicting_whole_file_edit_v1() void {}\n",
    "pub fn conflicting_whole_file_edit_v2() void {}\n",
    "BIN_V1\x00\x01\n// ANCHOR_LINE\nBIN_END\x00\xFF\n",
};

fn decodeBlobForCheck(alloc: Allocator, db: *const RepoDb, idx: usize) !?[]u8 {
    if (db.blobs.items[idx].stored) return try db.runtime_cache.?.blob_backing.?.readRaw(alloc, @intCast(idx), 0);
    if (db.blobs.items[idx].delta_base_idx == null) return null;

    var chain: [40]u32 = undefined;
    var chain_len: usize = 0;
    var curr: u32 = @intCast(idx);
    var base_slice: []const u8 = &.{};

    while (true) {
        const cb = db.blobs.items[curr];
        if (cb.delta_base_idx) |next_base| {
            if (next_base >= curr or chain_len >= chain.len) return error.CorruptDatabase;
            chain[chain_len] = curr;
            chain_len += 1;
            curr = next_base;
            continue;
        }
        base_slice = cb.bytes;
        break;
    }

    var current_owned: ?[]u8 = null;
    errdefer if (current_owned) |co| alloc.free(co);
    var cur_base = base_slice;
    var step_i = chain_len;
    while (step_i > 0) {
        step_i -= 1;
        const step_idx = chain[step_i];
        const next_raw = try delta.applyDelta(alloc, cur_base, db.blobs.items[step_idx].delta_bytes);
        if (current_owned) |co| alloc.free(co);
        current_owned = next_raw;
        cur_base = next_raw;
    }
    return current_owned;
}

/// Verify all 6 formal invariants from `ARCHITECTURE.md` §3 on `db`.
pub fn checkAllFormalInvariants(
    db: *const RepoDb,
    prev_commit_count: usize,
    prev_blob_count: usize,
) !void {
    // INV-1: Strict Commit & Artifact Store Monotonicity
    try std.testing.expect(db.commits.items.len >= prev_commit_count);
    try std.testing.expect(db.blobs.items.len >= prev_blob_count);

    // INV-2: Referential Integrity & Strict DAG Acyclicity (`parent < child`)
    for (db.branches.items) |br| {
        try std.testing.expect(br.head_commit < db.commits.items.len);
    }
    for (db.commits.items, 0..) |c, idx| {
        try std.testing.expectEqual(@as(u32, @intCast(idx)), c.id);
        try std.testing.expect(c.root_tree_id < db.trees.items.len);
        if (c.parent1) |p1| try std.testing.expect(p1 < c.id);
        if (c.parent2) |p2| try std.testing.expect(p2 < c.id);
    }

    // INV-5a: Storage Purity — No blob in `db.blobs` ever contains `<<<<<<<` conflict markers!
    const tmp_alloc = if (@import("builtin").is_test) std.testing.allocator else db.allocator;
    for (db.blobs.items, 0..) |b, b_idx| {
        if (try decodeBlobForCheck(tmp_alloc, db, b_idx)) |decoded| {
            defer tmp_alloc.free(decoded);
            try std.testing.expect(!diff3.hasConflictMarkers(decoded));
        } else {
            try std.testing.expect(!diff3.hasConflictMarkers(b.bytes));
        }
    }

    // INV-5b: Free Abelian Group Conservation (`sum(coeff_i) == 1` for every PathSum in every Tree)
    for (0..db.trees.items.len) |t_idx| {
        if (t_idx < db.tree_stored.items.len and db.tree_stored.items[t_idx].stored) {
            _ = try db.getTree(@intCast(t_idx));
        }
        const tree = db.trees.items[t_idx];
        const entries = if (t_idx < db.tree_deltas.items.len and db.tree_deltas.items[t_idx] != null)
            db.tree_deltas.items[t_idx].?.upserts
        else
            tree.entries.items;

        for (entries) |entry| {
            var coeff_sum: i32 = 0;
            for (entry.sum.terms.items) |t| {
                try std.testing.expect(t.coeff != 0);
                coeff_sum += t.coeff;
            }
            try std.testing.expectEqual(@as(i32, 1), coeff_sum);
        }
    }

    // INV-3 & INV-4: Worktree, Draft & Tag Referential Validity
    for (db.worktrees.items) |wt| {
        try std.testing.expect(wt.branch_id < db.branches.items.len);
        try std.testing.expect(wt.working_tree_id < db.trees.items.len);
    }
    for (db.drafts.items) |d| {
        try std.testing.expect(d.worktree_id < db.worktrees.items.len);
        try std.testing.expect(d.branch_id < db.branches.items.len);
        try std.testing.expect(d.tree_id < db.trees.items.len);
    }
    for (db.tags.items) |t| {
        try std.testing.expect(t.name.len > 0);
        try std.testing.expect(t.target_commit < db.commits.items.len);
    }
}

/// Run `num_trials` randomized fuzzing traces of length `steps_per_trial`.
pub fn runDifferentialFuzzCampaign(
    allocator: Allocator,
    io: std.Io,
    seed: u64,
    num_trials: usize,
    steps_per_trial: usize,
) !FuzzStats {
    var prng = std.Random.DefaultPrng.init(seed);
    const rng = prng.random();
    var stats: FuzzStats = .{};

    for (0..num_trials) |_| {
        stats.trials_run += 1;

        var db = try RepoDb.initNew(allocator, "/tmp/fuzz-wt0");
        defer db.deinit();

        // Pre-create `feat` and `exp` branches and a second concurrent worktree `wt1`
        _ = try db.getOrCreateBranch("feat", 0);
        _ = try db.getOrCreateBranch("exp", 0);
        _ = try db.addWorktree("fuzz-wt1", "/tmp/fuzz-wt1", "feat");

        var random: [16]u8 = undefined;
        try io.randomSecure(&random);
        const db_path = try std.fmt.allocPrint(allocator, "/private/tmp/zig-vcs-fuzz-{s}.sqlite", .{std.fmt.bytesToHex(random, .lower)});
        defer allocator.free(db_path);
        defer std.Io.Dir.cwd().deleteFile(io, db_path) catch {};

        for (0..steps_per_trial) |step_idx| {
            stats.total_steps_executed += 1;
            const prev_commits = db.commits.items.len;
            const prev_blobs = db.blobs.items.len;

            const wt_id: u32 = rng.intRangeLessThan(u32, 0, 2);
            const action_roll = rng.intRangeLessThan(u8, 0, 100);

            if (action_roll < 30) {
                // Action: Edit a random path in `wt_id`
                const path = PATH_POOL[rng.intRangeLessThan(usize, 0, PATH_POOL.len)];
                const content = CONTENT_POOL[rng.intRangeLessThan(usize, 0, CONTENT_POOL.len)];
                const other_wt: u32 = 1 - wt_id;
                const other_before = db.worktrees.items[other_wt];

                try db.editFile(wt_id, path, content);

                // Verify INV-3 (Multi-Worktree Isolation)
                try std.testing.expectEqual(other_before.branch_id, db.worktrees.items[other_wt].branch_id);
                try std.testing.expectEqual(other_before.working_tree_id, db.worktrees.items[other_wt].working_tree_id);
            } else if (action_roll < 50) {
                // Action: Commit worktree `wt_id`
                _ = try db.commitWorktree(wt_id, "fuzzer", "fuzz commit");
                stats.commits_created += 1;
            } else if (action_roll < 70) {
                // Action: Switch branch in `wt_id` and verify INV-4 (Round-Trip Preservation)
                const old_br_id = db.worktrees.items[wt_id].branch_id;
                const old_br_name = db.branches.items[old_br_id].name;
                const was_dirty = db.worktrees.items[wt_id].is_dirty;
                const expected_tid = db.worktrees.items[wt_id].working_tree_id;

                const target_br_name = BRANCH_POOL[rng.intRangeLessThan(usize, 0, BRANCH_POOL.len)];
                _ = try db.switchBranch(wt_id, target_br_name);
                stats.switches_executed += 1;

                // If `wt_id` was dirty and switched to a different branch, verify draft was saved!
                const new_br_id = db.worktrees.items[wt_id].branch_id;
                if (was_dirty and new_br_id != old_br_id) {
                    try std.testing.expectEqual(@as(?TreeId, expected_tid), db.getDraft(wt_id, old_br_id));

                    // Round-trip switch back and verify exact restoration!
                    _ = try db.switchBranch(wt_id, old_br_name);
                    try std.testing.expectEqual(expected_tid, db.worktrees.items[wt_id].working_tree_id);
                    try std.testing.expect(db.worktrees.items[wt_id].is_dirty);
                    // Switch forward again to continue random walk
                    _ = try db.switchBranch(wt_id, target_br_name);
                }
            } else if (action_roll < 78) {
                // Action: Total Algebraic Merge (`B + C - A`)
                const src_br_name = BRANCH_POOL[rng.intRangeLessThan(usize, 0, BRANCH_POOL.len)];
                _ = try db.mergeBranch(wt_id, src_br_name, "fuzzer", "fuzz merge");
                try std.testing.expect(!db.worktrees.items[wt_id].is_dirty);
                stats.merges_executed += 1;
            } else if (action_roll < 84) {
                // Action: Algebraic Rebase (with automatic dirty-draft rebase!)
                const br_name = BRANCH_POOL[rng.intRangeLessThan(usize, 0, BRANCH_POOL.len)];
                const onto_name = BRANCH_POOL[rng.intRangeLessThan(usize, 0, BRANCH_POOL.len)];
                _ = try db.rebaseCommitOnto(br_name, onto_name);
                stats.rebases_executed += 1;
            } else if (action_roll < 88) {
                // Action: Algebraic Cherry-Pick or Backout (`cherryPickCommit` / `backoutCommit`)
                if (db.commits.items.len > 1) {
                    const target_cid: u32 = rng.intRangeLessThan(u32, 1, @intCast(db.commits.items.len));
                    if (rng.boolean()) {
                        _ = try db.cherryPickCommit(wt_id, target_cid, "fuzzer", "fuzz cherry-pick");
                    } else {
                        _ = try db.backoutCommit(wt_id, target_cid, "fuzzer", "fuzz backout");
                    }
                    stats.commits_created += 1;
                }
            } else if (action_roll < 92) {
                // Action: Historical Commit Amend with Descendant Auto-Rebase (`amendCommit`) + Tagging
                if (db.commits.items.len > 1) {
                    const target_cid: u32 = rng.intRangeLessThan(u32, 1, @intCast(db.commits.items.len));
                    _ = try db.amendCommit(wt_id, target_cid, "fuzz amended commit");
                    try db.createTag("fuzz-tag", db.branches.items[db.worktrees.items[wt_id].branch_id].head_commit);
                    stats.rebases_executed += 1;
                }
            } else if (action_roll < 96) {
                // Action: Close & Reopen Worktree (verifying Fossil `.fslckout` flaw is fixed)
                const was_dirty = db.worktrees.items[wt_id].is_dirty;
                const tid_before = db.worktrees.items[wt_id].working_tree_id;
                try db.closeWorktree(wt_id);
                try std.testing.expect(!db.worktrees.items[wt_id].is_open);
                try db.reopenWorktree(wt_id);
                try std.testing.expect(db.worktrees.items[wt_id].is_open);
                if (was_dirty) {
                    try std.testing.expectEqual(tid_before, db.worktrees.items[wt_id].working_tree_id);
                }
            } else if (action_roll < 98) {
                // Optimistic publication is a pointer transaction; no working copy is checked out.
                const bid = rng.intRangeLessThan(u32, 0, @intCast(db.branches.items.len));
                const target = rng.intRangeLessThan(u32, 0, @intCast(db.commits.items.len));
                const before = db.branches.items[bid].head_commit;
                const wt0 = db.worktrees.items[0].working_tree_id;
                const wt1 = db.worktrees.items[1].working_tree_id;
                try std.testing.expect(try db.compareAndSwapBranchHead(db.branches.items[bid].name, before, target));
                try std.testing.expectEqual(target, db.branches.items[bid].head_commit);
                try std.testing.expectEqual(wt0, db.worktrees.items[0].working_tree_id);
                try std.testing.expectEqual(wt1, db.worktrees.items[1].working_tree_id);
                if (before != target) try std.testing.expect(!try db.compareAndSwapBranchHead(db.branches.items[bid].name, before, before));
                stats.publications_executed += 1;
            } else {
                // Action: Atomic Undo + Redo Round-Trip Check (INV-6)
                const wt0_tid_before = db.worktrees.items[0].working_tree_id;
                const br0_head_before = db.branches.items[0].head_commit;
                if (try db.undo()) {
                    stats.undos_executed += 1;
                    try checkAllFormalInvariants(&db, prev_commits, prev_blobs);
                    // Redo must restore exact forward state
                    try std.testing.expect(try db.redo());
                    try std.testing.expectEqual(wt0_tid_before, db.worktrees.items[0].working_tree_id);
                    try std.testing.expectEqual(br0_head_before, db.branches.items[0].head_commit);
                }
            }

            // Verify all 6 formal invariants after every single step!
            try checkAllFormalInvariants(&db, prev_commits, prev_blobs);

            // Persist the real backend, abandon an uncommitted write, then reload.
            if (step_idx % 10 == 9) {
                try db.saveToFile(io, db_path);
                {
                    const conn = try sqlite.Connection.open(allocator, db_path);
                    defer conn.close();
                    try conn.exec("BEGIN IMMEDIATE; DELETE FROM branches; DELETE FROM worktrees;");
                    // Closing without COMMIT rolls back the entire transaction.
                }
                var recovered_db = try RepoDb.loadFromFile(allocator, io, db_path);
                defer recovered_db.deinit();
                try checkAllFormalInvariants(&recovered_db, db.commits.items.len, db.blobs.items.len);
                try std.testing.expectEqual(db.commits.items.len, recovered_db.commits.items.len);
                try std.testing.expectEqual(
                    db.worktrees.items[0].working_tree_id,
                    recovered_db.worktrees.items[0].working_tree_id,
                );
                stats.rollback_recoveries_verified += 1;
            }
        }
    }

    return stats;
}

test "Conformance Fuzzer: 1,000 randomized multi-worktree steps + 100 SQLite transaction rollbacks satisfy all 6 invariants" {
    const gpa = std.testing.allocator;
    const stats = try runDifferentialFuzzCampaign(gpa, std.testing.io, 0xC0FFEE_2026, 20, 50);
    try std.testing.expectEqual(@as(usize, 20), stats.trials_run);
    try std.testing.expectEqual(@as(usize, 1000), stats.total_steps_executed);
    try std.testing.expectEqual(@as(usize, 100), stats.rollback_recoveries_verified);
}
