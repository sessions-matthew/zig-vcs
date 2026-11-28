//! `.vcsignore` & Built-in Ignore Pattern Matcher.
//!
//! Supports standard gitignore-style rules for worktree scanning:
//! - Built-in ignores: `.vcs`, `.vcs-wt`, `.git`, `.jj`, `.hg`, `.svn`, `.DS_Store`.
//! - Blank lines and `#` comments are skipped.
//! - Trailing `/` matches directories only (e.g., `zig-out/`, `.zig-cache/`).
//! - Patterns without `/` match the basename at any directory depth (e.g., `*.o`, `*.tmp`).
//! - Patterns containing `/` match relative to the worktree root (e.g., `/build`, `ref/papers/*`).
//! - Leading `!` negates a previous ignore rule (e.g., `!important.o`).

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const BuiltinIgnoreDirs = [_][]const u8{
    ".vcs",
    ".vcs-wt",
    ".git",
    ".jj",
    ".hg",
    ".svn",
    "zig-out",
    ".zig-cache",
};

pub const BuiltinIgnoreFiles = [_][]const u8{
    ".vcs-wt",
    ".vcs-link",
    ".DS_Store",
};

pub const Rule = struct {
    pattern: []u8,
    negated: bool,
    dir_only: bool,
    anchored: bool,
};

pub const IgnoreMatcher = struct {
    allocator: Allocator,
    rules: std.ArrayList(Rule) = .empty,

    pub fn init(allocator: Allocator) IgnoreMatcher {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *IgnoreMatcher) void {
        for (self.rules.items) |r| self.allocator.free(r.pattern);
        self.rules.deinit(self.allocator);
    }

    /// Parse multi-line `.vcsignore` content and append rules.
    pub fn addRulesFromText(self: *IgnoreMatcher, text: []const u8) !void {
        var it = std.mem.splitScalar(u8, text, '\n');
        while (it.next()) |raw_line| {
            const line = std.mem.trim(u8, raw_line, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;

            var slice = line;
            var negated = false;
            if (slice[0] == '!') {
                negated = true;
                slice = slice[1..];
                if (slice.len == 0) continue;
            }

            var dir_only = false;
            if (slice[slice.len - 1] == '/') {
                dir_only = true;
                slice = slice[0 .. slice.len - 1];
                if (slice.len == 0) continue;
            }

            var anchored = false;
            if (slice[0] == '/') {
                anchored = true;
                slice = slice[1..];
                if (slice.len == 0) continue;
            } else if (std.mem.indexOfScalar(u8, slice, '/') != null) {
                anchored = true;
            }

            const pat = try self.allocator.dupe(u8, slice);
            errdefer self.allocator.free(pat);
            try self.rules.append(self.allocator, .{
                .pattern = pat,
                .negated = negated,
                .dir_only = dir_only,
                .anchored = anchored,
            });
        }
    }

    /// Check whether `rel_path` (normalized with `/` separators, no leading `/`) is ignored.
    pub fn isIgnored(self: *const IgnoreMatcher, rel_path: []const u8, is_dir: bool) bool {
        const basename = std.fs.path.basename(rel_path);

        // 1. Always ignore internal VCS directories and metadata files (case-insensitive for APFS/NTFS safety)
        for (BuiltinIgnoreDirs) |bdir| {
            if (std.ascii.eqlIgnoreCase(basename, bdir) or std.ascii.eqlIgnoreCase(rel_path, bdir)) {
                return true;
            }
            if (rel_path.len > bdir.len and
                rel_path[bdir.len] == '/' and
                std.ascii.eqlIgnoreCase(rel_path[0..bdir.len], bdir))
            {
                return true;
            }
            var seg_it = std.mem.splitScalar(u8, rel_path, '/');
            while (seg_it.next()) |seg| {
                if (std.ascii.eqlIgnoreCase(seg, bdir)) return true;
            }
        }
        if (!is_dir) {
            for (BuiltinIgnoreFiles) |bfile| {
                if (std.ascii.eqlIgnoreCase(basename, bfile)) return true;
            }
        }

        // 2. Evaluate user `.vcsignore` rules in order (last matching rule wins)
        var ignored = false;
        for (self.rules.items) |rule| {
            if (rule.dir_only) {
                var matched_dir = false;
                if (is_dir) {
                    const target = if (rule.anchored) rel_path else basename;
                    matched_dir = globMatch(rule.pattern, target);
                }
                if (!matched_dir) {
                    var slash_pos: usize = 0;
                    while (std.mem.indexOfScalarPos(u8, rel_path, slash_pos, '/')) |s_idx| {
                        const anc_dir = rel_path[0..s_idx];
                        const target = if (rule.anchored) anc_dir else std.fs.path.basename(anc_dir);
                        if (globMatch(rule.pattern, target)) {
                            matched_dir = true;
                            break;
                        }
                        slash_pos = s_idx + 1;
                    }
                }
                if (matched_dir) ignored = !rule.negated;
                continue;
            }
            const target = if (rule.anchored) rel_path else basename;
            if (globMatch(rule.pattern, target)) {
                ignored = !rule.negated;
            }
        }
        return ignored;
    }
};

/// Simple, fast glob matcher supporting `*`, `?`, and `**/` recursive directory wildcards.
pub fn globMatch(pattern: []const u8, text: []const u8) bool {
    return globMatchBounded(pattern, text, 0);
}

fn globMatchBounded(raw_pattern: []const u8, text: []const u8, depth: usize) bool {
    var pattern = raw_pattern;
    while (std.mem.startsWith(u8, pattern, "**/") and std.mem.startsWith(u8, pattern[3..], "**/")) {
        pattern = pattern[3..];
    }
    if (depth > 16) return false;
    if (std.mem.indexOf(u8, pattern, "**/")) |ds_idx| {
        const prefix = pattern[0..ds_idx];
        var suffix = pattern[ds_idx + 3 ..];
        while (std.mem.startsWith(u8, suffix, "**/")) {
            suffix = suffix[3..];
        }

        var p_end: usize = 0;
        while (p_end <= text.len) : (p_end += 1) {
            if (prefix.len == 0 and p_end > 0) break;
            if (p_end > 0 and text[p_end - 1] != '/') continue;
            if (prefix.len == 0 or globMatchSingleSegmentOrPath(prefix, text[0..p_end])) {
                if (globMatchBounded(suffix, text[p_end..], depth + 1)) return true;
                for (p_end..text.len) |s_idx| {
                    if (text[s_idx] == '/') {
                        if (globMatchBounded(suffix, text[s_idx + 1 ..], depth + 1)) return true;
                    }
                }
            }
        }
        return false;
    }

    return globMatchFlat(pattern, text);
}

fn globMatchSingleSegmentOrPath(prefix: []const u8, text_with_slash: []const u8) bool {
    return globMatchFlat(prefix, text_with_slash);
}

fn globMatchFlat(pattern: []const u8, text: []const u8) bool {

    var p_idx: usize = 0;
    var t_idx: usize = 0;
    var star_idx: ?usize = null;
    var match_idx: usize = 0;

    while (t_idx < text.len) {
        if (p_idx < pattern.len and (pattern[p_idx] == '?' or pattern[p_idx] == text[t_idx])) {
            p_idx += 1;
            t_idx += 1;
        } else if (p_idx < pattern.len and pattern[p_idx] == '*') {
            star_idx = p_idx;
            match_idx = t_idx;
            p_idx += 1;
        } else if (star_idx) |s_idx| {
            p_idx = s_idx + 1;
            match_idx += 1;
            t_idx = match_idx;
        } else {
            return false;
        }
    }

    while (p_idx < pattern.len and pattern[p_idx] == '*') : (p_idx += 1) {}
    return p_idx == pattern.len;
}

test "IgnoreMatcher: matches built-in VCS dirs, globs, anchored paths, and negation rules" {
    const gpa = std.testing.allocator;
    var matcher = IgnoreMatcher.init(gpa);
    defer matcher.deinit();

    try matcher.addRulesFromText(
        \\# Build artifacts and logs
        \\*.o
        \\*.log
        \\!keep.log
        \\build/
        \\/root_only.txt
    );

    try std.testing.expect(matcher.isIgnored(".vcs", true));
    try std.testing.expect(matcher.isIgnored(".vcs/db.vcs", false));
    try std.testing.expect(matcher.isIgnored(".DS_Store", false));
    try std.testing.expect(matcher.isIgnored("src/foo.o", false));
    try std.testing.expect(matcher.isIgnored("debug.log", false));
    try std.testing.expect(!matcher.isIgnored("keep.log", false));
    try std.testing.expect(matcher.isIgnored("build", true));
    try std.testing.expect(!matcher.isIgnored("build", false));
    try std.testing.expect(matcher.isIgnored("root_only.txt", false));
    try std.testing.expect(!matcher.isIgnored("sub/root_only.txt", false));
    try std.testing.expect(!matcher.isIgnored("src/main.zig", false));
}
