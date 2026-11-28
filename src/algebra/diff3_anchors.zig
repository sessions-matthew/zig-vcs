//! Anchor-Separated 3-Way Line Merger & Conflict Marker Renderer/Parser.
//!
//! Implements Khanna, Kunal, & Pierce (FSTTCS 2007), "A Formal Investigation of Diff3":
//! - **Theorem 4 (Anchor Separation)**: Unique anchor lines (occurring exactly once in Base A,
//!   Ours B, and Theirs C in monotonically increasing order) partition files into independent
//!   regions that can be merged locally without false alignments.
//! - **Same-Change Idempotence (`B + C - A`)**: Within each region between anchors:
//!   - If `B_i == A_i`, result is cleanly `C_i` (`A + C - A = C`).
//!   - If `C_i == A_i`, result is cleanly `B_i` (`B + A - A = B`).
//!   - If `B_i == C_i`, result is cleanly `B_i` (both branches made the exact same edit).
//!   - Otherwise, the region is a true conflict (`has_conflict = true`).
//! - **Storage Purity**: `<<<<<<<` markers are NEVER stored in the artifact table; they are
//!   only materialized when rendering a conflicted `FormalTreeSum` to a worktree on disk.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const MergeOutcome = struct {
    /// True if all anchor-separated regions resolved cleanly into `merged_bytes`.
    is_clean: bool,
    /// If `is_clean == true`, contains the clean merged file content.
    /// If `is_clean == false`, contains the rendered diff3 conflict markers for checkout display.
    bytes: []u8,
};

const AnchorMatch = struct {
    idx_a: usize,
    idx_b: usize,
    idx_c: usize,
};

/// Split text into lines (preserving empty trailing semantics cleanly via line slices).
pub fn splitLines(allocator: Allocator, text: []const u8) ![][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    errdefer list.deinit(allocator);

    if (text.len == 0) return list.toOwnedSlice(allocator);

    var start: usize = 0;
    var i: usize = 0;
    while (i < text.len) : (i += 1) {
        if (text[i] == '\n') {
            try list.append(allocator, text[start .. i + 1]);
            start = i + 1;
        }
    }
    if (start < text.len) {
        try list.append(allocator, text[start..text.len]);
    }
    return list.toOwnedSlice(allocator);
}

fn linesEqual(a: []const []const u8, b: []const []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |la, lb| {
        if (!std.mem.eql(u8, la, lb)) return false;
    }
    return true;
}

/// Find unique anchor lines occurring once in `lines_a`, `lines_b`, and `lines_c`,
/// and extract their longest common monotonically increasing subsequence in B and C
/// in O(|A| + |B| + |C|) hashing + O(N log N) patience LIS / diagonal-run coalescing.
fn findMonotonicUniqueAnchors(
    allocator: Allocator,
    lines_a: []const []const u8,
    lines_b: []const []const u8,
    lines_c: []const []const u8,
) ![]AnchorMatch {
    if (lines_a.len == 0 or lines_b.len == 0 or lines_c.len == 0) {
        return allocator.alloc(AnchorMatch, 0);
    }

    const is_two_way = (lines_a.ptr == lines_b.ptr and lines_a.len == lines_b.len);

    const LineInfo = struct {
        idx_a: u32,
        idx_b: u32 = 0,
        idx_c: u32 = 0,
        count_a: u8,
        count_b: u8 = 0,
        count_c: u8 = 0,
    };

    var map: std.StringHashMapUnmanaged(LineInfo) = .empty;
    defer map.deinit(allocator);
    try map.ensureTotalCapacity(allocator, @intCast(lines_a.len));

    for (lines_a, 0..) |line, ia| {
        const gop = map.getOrPutAssumeCapacity(line);
        if (!gop.found_existing) {
            gop.value_ptr.* = .{
                .idx_a = @intCast(ia),
                .idx_b = if (is_two_way) @intCast(ia) else 0,
                .count_a = 1,
                .count_b = if (is_two_way) 1 else 0,
            };
        } else {
            gop.value_ptr.count_a = 2;
            if (is_two_way) gop.value_ptr.count_b = 2;
        }
    }

    if (!is_two_way) {
        for (lines_b, 0..) |line, ib| {
            if (map.getPtr(line)) |info| {
                if (info.count_a == 1) {
                    if (info.count_b == 0) {
                        info.idx_b = @intCast(ib);
                        info.count_b = 1;
                    } else {
                        info.count_b = 2;
                    }
                }
            }
        }
    }

    for (lines_c, 0..) |line, ic| {
        if (map.getPtr(line)) |info| {
            if (info.count_a == 1 and info.count_b == 1) {
                if (info.count_c == 0) {
                    info.idx_c = @intCast(ic);
                    info.count_c = 1;
                } else {
                    info.count_c = 2;
                }
            }
        }
    }

    var candidates: std.ArrayList(AnchorMatch) = .empty;
    defer candidates.deinit(allocator);

    for (lines_a, 0..) |line, ia| {
        if (map.get(line)) |info| {
            if (info.count_a == 1 and info.count_b == 1 and info.count_c == 1) {
                try candidates.append(allocator, .{
                    .idx_a = ia,
                    .idx_b = info.idx_b,
                    .idx_c = info.idx_c,
                });
            }
        }
    }

    const n = candidates.items.len;
    if (n == 0) {
        return allocator.alloc(AnchorMatch, 0);
    }

    // Fast Path 1: 2-way diff (`idx_b == idx_a` is already strictly increasing) -> exact O(n log n) Patience LIS on `idx_c`!
    if (is_two_way) {
        return extractLis1DByC(allocator, candidates.items);
    }

    // Fast Path 2: Coalesce maximal contiguous 3D diagonal runs `(ia + t, ib + t, ic + t)`.
    // Because all candidate coordinates are unique in A, B, and C, no candidate outside a contiguous
    // run can have a coordinate strictly inside `[start .. start + len - 1]`, so every optimal LIS
    // includes either the entire run or none of it!
    const AnchorRun = struct {
        start_a: usize,
        start_b: usize,
        start_c: usize,
        len: usize,
    };
    var runs: std.ArrayList(AnchorRun) = .empty;
    defer runs.deinit(allocator);

    for (candidates.items) |cand| {
        if (runs.items.len > 0) {
            const last = &runs.items[runs.items.len - 1];
            if (cand.idx_a == last.start_a + last.len and
                cand.idx_b == last.start_b + last.len and
                cand.idx_c == last.start_c + last.len)
            {
                last.len += 1;
                continue;
            }
        }
        try runs.append(allocator, .{
            .start_a = cand.idx_a,
            .start_b = cand.idx_b,
            .start_c = cand.idx_c,
            .len = 1,
        });
    }

    const num_runs = runs.items.len;
    if (num_runs <= 4096) {
        const dp = try allocator.alloc(usize, num_runs);
        defer allocator.free(dp);
        const prev = try allocator.alloc(?usize, num_runs);
        defer allocator.free(prev);

        var best_weight: usize = 0;
        var best_end: usize = 0;

        for (0..num_runs) |i| {
            const r_i = runs.items[i];
            dp[i] = r_i.len;
            prev[i] = null;
            for (0..i) |j| {
                const r_j = runs.items[j];
                if (r_j.start_b + r_j.len <= r_i.start_b and
                    r_j.start_c + r_j.len <= r_i.start_c)
                {
                    if (dp[j] + r_i.len > dp[i]) {
                        dp[i] = dp[j] + r_i.len;
                        prev[i] = j;
                    }
                }
            }
            if (dp[i] > best_weight) {
                best_weight = dp[i];
                best_end = i;
            }
        }

        const result = try allocator.alloc(AnchorMatch, best_weight);
        var curr: ?usize = best_end;
        var out_idx: usize = best_weight;
        while (curr) |r_idx| {
            const r = runs.items[r_idx];
            var k: usize = r.len;
            while (k > 0) {
                k -= 1;
                out_idx -= 1;
                result[out_idx] = .{
                    .idx_a = r.start_a + k,
                    .idx_b = r.start_b + k,
                    .idx_c = r.start_c + k,
                };
            }
            curr = prev[r_idx];
        }
        return result;
    }

    // Fallback for >4,096 non-contiguous scrambled runs: O(n log n) 1D LIS on `idx_b` then `idx_c`
    const b_monotonic = try extractLis1DByB(allocator, candidates.items);
    defer allocator.free(b_monotonic);
    return extractLis1DByC(allocator, b_monotonic);
}

fn extractLis1DByC(allocator: Allocator, items: []const AnchorMatch) ![]AnchorMatch {
    if (items.len == 0) return allocator.alloc(AnchorMatch, 0);
    const tails_idx = try allocator.alloc(usize, items.len);
    defer allocator.free(tails_idx);
    const prev = try allocator.alloc(?usize, items.len);
    defer allocator.free(prev);

    var length: usize = 0;
    for (items, 0..) |item, i| {
        var lo: usize = 0;
        var hi: usize = length;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (items[tails_idx[mid]].idx_c < item.idx_c) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        prev[i] = if (lo > 0) tails_idx[lo - 1] else null;
        tails_idx[lo] = i;
        if (lo == length) length += 1;
    }

    const result = try allocator.alloc(AnchorMatch, length);
    var curr: ?usize = tails_idx[length - 1];
    var out_idx: usize = length;
    while (curr) |idx| {
        out_idx -= 1;
        result[out_idx] = items[idx];
        curr = prev[idx];
    }
    return result;
}

fn extractLis1DByB(allocator: Allocator, items: []const AnchorMatch) ![]AnchorMatch {
    if (items.len == 0) return allocator.alloc(AnchorMatch, 0);
    const tails_idx = try allocator.alloc(usize, items.len);
    defer allocator.free(tails_idx);
    const prev = try allocator.alloc(?usize, items.len);
    defer allocator.free(prev);

    var length: usize = 0;
    for (items, 0..) |item, i| {
        var lo: usize = 0;
        var hi: usize = length;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (items[tails_idx[mid]].idx_b < item.idx_b) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        prev[i] = if (lo > 0) tails_idx[lo - 1] else null;
        tails_idx[lo] = i;
        if (lo == length) length += 1;
    }

    const result = try allocator.alloc(AnchorMatch, length);
    var curr: ?usize = tails_idx[length - 1];
    var out_idx: usize = length;
    while (curr) |idx| {
        out_idx -= 1;
        result[out_idx] = items[idx];
        curr = prev[idx];
    }
    return result;
}

fn appendLines(allocator: Allocator, out: *std.ArrayList(u8), slice: []const []const u8) !void {
    for (slice) |line| {
        try out.appendSlice(allocator, line);
    }
}

fn ensureTrailingNewline(allocator: Allocator, out: *std.ArrayList(u8)) !void {
    if (out.items.len > 0 and out.items[out.items.len - 1] != '\n') {
        try out.append(allocator, '\n');
    }
}

/// Detect whether a blob is binary (contains NUL `\x00` bytes or invalid UTF-8).
/// Line-based diff3 splicing must never be applied to binary blobs!
pub fn isBinaryBlob(bytes: []const u8) bool {
    const check_len = @min(bytes.len, 8192);
    if (std.mem.indexOfScalar(u8, bytes[0..check_len], 0) != null) return true;
    return !std.unicode.utf8ValidateSlice(bytes);
}

/// Perform Pierce anchor-separated 3-way text merge of `ours` (B) and `theirs` (C) over `base` (A).
/// - If all regions between unique anchors resolve via `B + C - A`, returns `.is_clean = true`
///   and the clean merged text.
/// - If any region conflicts (or if any input is a binary blob), returns `.is_clean = false`
///   and renders diff3 markers for checkout.
pub fn mergeTextAnchorDiff3(
    allocator: Allocator,
    base: []const u8,
    ours: []const u8,
    theirs: []const u8,
    ours_label: []const u8,
    base_label: []const u8,
    theirs_label: []const u8,
) !MergeOutcome {
    // Fast-path exact blob algebraic cancellations (safe for both text and binary!)
    if (std.mem.eql(u8, ours, base)) {
        return .{ .is_clean = true, .bytes = try allocator.dupe(u8, theirs) };
    }
    if (std.mem.eql(u8, theirs, base) or std.mem.eql(u8, ours, theirs)) {
        return .{ .is_clean = true, .bytes = try allocator.dupe(u8, ours) };
    }

    // Never splice binary blobs line-by-line!
    if (isBinaryBlob(base) or isBinaryBlob(ours) or isBinaryBlob(theirs)) {
        const msg = try std.fmt.allocPrint(
            allocator,
            "<<<<<<< {s} (binary blob, {d} bytes)\n||||||| {s} (binary blob, {d} bytes)\n=======\n>>>>>>> {s} (binary blob, {d} bytes)\n",
            .{ ours_label, ours.len, base_label, base.len, theirs_label, theirs.len },
        );
        return .{ .is_clean = false, .bytes = msg };
    }

    const lines_a = try splitLines(allocator, base);
    defer allocator.free(lines_a);
    const lines_b = try splitLines(allocator, ours);
    defer allocator.free(lines_b);
    const lines_c = try splitLines(allocator, theirs);
    defer allocator.free(lines_c);

    var prefix: usize = 0;
    while (prefix < lines_a.len and prefix < lines_b.len and prefix < lines_c.len and
        std.mem.eql(u8, lines_a[prefix], lines_b[prefix]) and
        std.mem.eql(u8, lines_a[prefix], lines_c[prefix]))
    {
        prefix += 1;
    }

    var suffix: usize = 0;
    while (suffix < (lines_a.len - prefix) and
        suffix < (lines_b.len - prefix) and
        suffix < (lines_c.len - prefix) and
        std.mem.eql(u8, lines_a[lines_a.len - 1 - suffix], lines_b[lines_b.len - 1 - suffix]) and
        std.mem.eql(u8, lines_a[lines_a.len - 1 - suffix], lines_c[lines_c.len - 1 - suffix]))
    {
        suffix += 1;
    }

    const mid_a = lines_a[prefix .. lines_a.len - suffix];
    const mid_b = lines_b[prefix .. lines_b.len - suffix];
    const mid_c = lines_c[prefix .. lines_c.len - suffix];

    const anchors = try findMonotonicUniqueAnchors(allocator, mid_a, mid_b, mid_c);
    defer allocator.free(anchors);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    try appendLines(allocator, &out, lines_a[0..prefix]);

    var has_conflict = false;
    var pos_a: usize = 0;
    var pos_b: usize = 0;
    var pos_c: usize = 0;

    for (anchors) |anchor| {
        const reg_a = mid_a[pos_a..anchor.idx_a];
        const reg_b = mid_b[pos_b..anchor.idx_b];
        const reg_c = mid_c[pos_c..anchor.idx_c];

        try mergeRegion(
            allocator,
            &out,
            &has_conflict,
            reg_a,
            reg_b,
            reg_c,
            ours_label,
            base_label,
            theirs_label,
        );

        // Emit the shared unique anchor line itself
        try out.appendSlice(allocator, mid_a[anchor.idx_a]);

        pos_a = anchor.idx_a + 1;
        pos_b = anchor.idx_b + 1;
        pos_c = anchor.idx_c + 1;
    }

    // Merge trailing region after the final anchor
    try mergeRegion(
        allocator,
        &out,
        &has_conflict,
        mid_a[pos_a..],
        mid_b[pos_b..],
        mid_c[pos_c..],
        ours_label,
        base_label,
        theirs_label,
    );

    try appendLines(allocator, &out, lines_a[lines_a.len - suffix ..]);

    return .{
        .is_clean = !has_conflict,
        .bytes = try out.toOwnedSlice(allocator),
    };
}

fn mergeRegion(
    allocator: Allocator,
    out: *std.ArrayList(u8),
    has_conflict: *bool,
    reg_a: []const []const u8,
    reg_b: []const []const u8,
    reg_c: []const []const u8,
    ours_label: []const u8,
    base_label: []const u8,
    theirs_label: []const u8,
) !void {
    if (linesEqual(reg_b, reg_a)) {
        // B == A => A + C - A = C
        try appendLines(allocator, out, reg_c);
    } else if (linesEqual(reg_c, reg_a) or linesEqual(reg_b, reg_c)) {
        // C == A or B == C => B
        try appendLines(allocator, out, reg_b);
    } else {
        // True conflict in this region: render diff3 markers for working-copy checkout
        has_conflict.* = true;
        try ensureTrailingNewline(allocator, out);
        try out.appendSlice(allocator, "<<<<<<< ");
        try out.appendSlice(allocator, ours_label);
        try out.append(allocator, '\n');
        try appendLines(allocator, out, reg_b);
        try ensureTrailingNewline(allocator, out);

        try out.appendSlice(allocator, "||||||| ");
        try out.appendSlice(allocator, base_label);
        try out.append(allocator, '\n');
        try appendLines(allocator, out, reg_a);
        try ensureTrailingNewline(allocator, out);

        try out.appendSlice(allocator, "=======\n");
        try appendLines(allocator, out, reg_c);
        try ensureTrailingNewline(allocator, out);

        try out.appendSlice(allocator, ">>>>>>> ");
        try out.appendSlice(allocator, theirs_label);
        try out.append(allocator, '\n');
    }
}

/// Check whether a working-copy file still contains unresolved conflict markers.
pub fn hasConflictMarkers(content: []const u8) bool {
    var has_open = false;
    var has_sep = false;
    var has_close = false;

    var start: usize = 0;
    var i: usize = 0;
    while (i <= content.len) : (i += 1) {
        if (i == content.len or content[i] == '\n') {
            const line = content[start..i];
            if (std.mem.startsWith(u8, line, "<<<<<<< ")) has_open = true;
            if (std.mem.eql(u8, line, "=======") or std.mem.eql(u8, line, "=======\r")) has_sep = true;
            if (std.mem.startsWith(u8, line, ">>>>>>> ")) has_close = true;
            start = i + 1;
        }
    }
    return has_open and has_sep and has_close;
}

/// Check whether `content` contains `zig_vcs`-generated diff3/algebraic conflict marker blocks
/// (as opposed to third-party test fixtures or documentation imported from external repositories).
pub fn hasInternalVcsConflictMarkers(content: []const u8) bool {
    var has_two_open = false;
    var has_two_base = false;
    var has_sep = false;
    var has_two_close = false;
    var has_alg_open = false;
    var has_alg_close = false;

    var start: usize = 0;
    var i: usize = 0;
    while (i <= content.len) : (i += 1) {
        if (i == content.len or content[i] == '\n') {
            const line = std.mem.trimEnd(u8, content[start..i], "\r");
            if (std.mem.eql(u8, line, "<<<<<<< side-1")) has_two_open = true;
            if (std.mem.eql(u8, line, "||||||| base")) has_two_base = true;
            if (std.mem.eql(u8, line, "=======")) has_sep = true;
            if (std.mem.eql(u8, line, ">>>>>>> side-2")) has_two_close = true;
            if (std.mem.eql(u8, line, "<<<<<<< algebraic-conflict")) has_alg_open = true;
            if (std.mem.eql(u8, line, ">>>>>>> end-conflict")) has_alg_close = true;
            start = i + 1;
        }
    }
    return (has_two_open and has_two_base and has_sep and has_two_close) or
        (has_alg_open and has_sep and has_alg_close);
}

/// Render minimal unified diff hunks (`@@ -old_start,old_len +new_start,new_len @@` with context lines)
/// between `old_bytes` and `new_bytes` using unique-anchor LCS partitioning + common prefix/suffix trimming.
pub fn renderUnifiedDiffHunks(
    allocator: Allocator,
    old_bytes: []const u8,
    new_bytes: []const u8,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    if (std.mem.eql(u8, old_bytes, new_bytes)) return out.toOwnedSlice(allocator);

    const lines_old = try splitLines(allocator, old_bytes);
    defer allocator.free(lines_old);
    const lines_new = try splitLines(allocator, new_bytes);
    defer allocator.free(lines_new);

    var prefix: usize = 0;
    while (prefix < lines_old.len and prefix < lines_new.len and
        std.mem.eql(u8, lines_old[prefix], lines_new[prefix]))
    {
        prefix += 1;
    }

    var suffix: usize = 0;
    while (suffix < (lines_old.len - prefix) and suffix < (lines_new.len - prefix) and
        std.mem.eql(u8, lines_old[lines_old.len - 1 - suffix], lines_new[lines_new.len - 1 - suffix]))
    {
        suffix += 1;
    }

    const mid_old = lines_old[prefix .. lines_old.len - suffix];
    const mid_new = lines_new[prefix .. lines_new.len - suffix];

    const anchors = try findMonotonicUniqueAnchors(allocator, mid_old, mid_old, mid_new);
    defer allocator.free(anchors);

    var raw_spans: std.ArrayList(DiffSpan) = .empty;
    defer raw_spans.deinit(allocator);

    var pos_o: usize = prefix;
    var pos_n: usize = prefix;

    for (anchors) |anc| {
        const abs_o = prefix + anc.idx_a;
        const abs_n = prefix + anc.idx_c;
        if (trimDiffSpan(lines_old, lines_new, pos_o, abs_o, pos_n, abs_n)) |sp| {
            try raw_spans.append(allocator, sp);
        }
        pos_o = abs_o + 1;
        pos_n = abs_n + 1;
    }
    if (trimDiffSpan(lines_old, lines_new, pos_o, lines_old.len - suffix, pos_n, lines_new.len - suffix)) |sp| {
        try raw_spans.append(allocator, sp);
    }

    // Coalesce adjacent spans separated by <= 4 identical lines (standard unified-diff U=2 coalescing)
    // so context lines never cross into adjacent deletions/insertions.
    var grp_start: usize = 0;
    while (grp_start < raw_spans.items.len) {
        var grp_end: usize = grp_start + 1;
        while (grp_end < raw_spans.items.len and
            (raw_spans.items[grp_end].o0 - raw_spans.items[grp_end - 1].o1) <= 4)
        {
            grp_end += 1;
        }
        try emitCoalescedHunk(allocator, &out, lines_old, lines_new, raw_spans.items[grp_start..grp_end]);
        grp_start = grp_end;
    }

    return out.toOwnedSlice(allocator);
}

const DiffSpan = struct {
    o0: usize,
    o1: usize,
    n0: usize,
    n1: usize,
};

fn trimDiffSpan(
    lines_old: []const []const u8,
    lines_new: []const []const u8,
    o_start: usize,
    o_end: usize,
    n_start: usize,
    n_end: usize,
) ?DiffSpan {
    var o0 = o_start;
    var o1 = o_end;
    var n0 = n_start;
    var n1 = n_end;

    while (o0 < o1 and n0 < n1 and std.mem.eql(u8, lines_old[o0], lines_new[n0])) {
        o0 += 1;
        n0 += 1;
    }
    while (o1 > o0 and n1 > n0 and std.mem.eql(u8, lines_old[o1 - 1], lines_new[n1 - 1])) {
        o1 -= 1;
        n1 -= 1;
    }
    if (o0 == o1 and n0 == n1) return null;
    return .{ .o0 = o0, .o1 = o1, .n0 = n0, .n1 = n1 };
}

fn emitCoalescedHunk(
    allocator: Allocator,
    out: *std.ArrayList(u8),
    lines_old: []const []const u8,
    lines_new: []const []const u8,
    group: []const DiffSpan,
) !void {
    const first = group[0];
    const last = group[group.len - 1];

    const ctx_before = @min(@as(usize, 2), @min(first.o0, first.n0));
    const ctx_after = @min(@as(usize, 2), @min(lines_old.len - last.o1, lines_new.len - last.n1));

    const hunk_o_start = (first.o0 - ctx_before) + 1;
    const hunk_o_len = (last.o1 - first.o0) + ctx_before + ctx_after;
    const hunk_n_start = (first.n0 - ctx_before) + 1;
    const hunk_n_len = (last.n1 - first.n0) + ctx_before + ctx_after;

    try out.print(
        allocator,
        "@@ -{d},{d} +{d},{d} @@\n",
        .{ hunk_o_start, hunk_o_len, hunk_n_start, hunk_n_len },
    );

    for ((first.o0 - ctx_before)..first.o0) |idx| {
        const clean_line = std.mem.trimEnd(u8, lines_old[idx], "\r\n");
        try out.print(allocator, " {s}\n", .{clean_line});
    }

    for (group, 0..) |sp, gi| {
        for (sp.o0..sp.o1) |idx| {
            const clean_line = std.mem.trimEnd(u8, lines_old[idx], "\r\n");
            try out.print(allocator, "-{s}\n", .{clean_line});
        }
        for (sp.n0..sp.n1) |idx| {
            const clean_line = std.mem.trimEnd(u8, lines_new[idx], "\r\n");
            try out.print(allocator, "+{s}\n", .{clean_line});
        }
        if (gi + 1 < group.len) {
            const next_sp = group[gi + 1];
            for (sp.o1..next_sp.o0) |idx| {
                const clean_line = std.mem.trimEnd(u8, lines_old[idx], "\r\n");
                try out.print(allocator, " {s}\n", .{clean_line});
            }
        }
    }

    for (last.o1..(last.o1 + ctx_after)) |idx| {
        const clean_line = std.mem.trimEnd(u8, lines_old[idx], "\r\n");
        try out.print(allocator, " {s}\n", .{clean_line});
    }
}

test "Anchor-Separated Diff3: merges non-overlapping edits cleanly across unique anchor" {
    const gpa = std.testing.allocator;
    const base =
        "fn header() u32 { return 1; }\n" ++
        "// UNIQUE_ANCHOR_SEPARATOR\n" ++
        "fn footer() u32 { return 10; }\n";
    const ours =
        "fn header() u32 { return 2; }\n" ++
        "// UNIQUE_ANCHOR_SEPARATOR\n" ++
        "fn footer() u32 { return 10; }\n";
    const theirs =
        "fn header() u32 { return 1; }\n" ++
        "// UNIQUE_ANCHOR_SEPARATOR\n" ++
        "fn footer() u32 { return 20; }\n";

    const res = try mergeTextAnchorDiff3(gpa, base, ours, theirs, "ours", "base", "theirs");
    defer gpa.free(res.bytes);

    try std.testing.expect(res.is_clean);
    try std.testing.expect(!hasConflictMarkers(res.bytes));
    try std.testing.expectEqualStrings(
        "fn header() u32 { return 2; }\n" ++
            "// UNIQUE_ANCHOR_SEPARATOR\n" ++
            "fn footer() u32 { return 20; }\n",
        res.bytes,
    );
}

test "Anchor-Separated Diff3: detects overlapping conflict and renders diff3 markers" {
    const gpa = std.testing.allocator;
    const base = "timeout = 1000\n";
    const ours = "timeout = 5000\n";
    const theirs = "timeout = 2500\n";

    const res = try mergeTextAnchorDiff3(gpa, base, ours, theirs, "main", "base", "feat");
    defer gpa.free(res.bytes);

    try std.testing.expect(!res.is_clean);
    try std.testing.expect(hasConflictMarkers(res.bytes));
}
