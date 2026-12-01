//! SanitizerCoverage-Guided Parser, Wire-Protocol, Delta, Storage & Algebra Fuzz Targets.
//!
//! Compatible with both:
//! - `zig build fuzz-cov` (in-process SanitizerCoverage evolutionary mutation fuzzer + live edge telemetry)
//! - `zig build test-fuzz -- --fuzz=10s` (Zig 0.17 built-in `libfuzzer` runner)
//! - `zig build test` / `zig build coverage` (deterministic seed & regression corpus verification)

const std = @import("std");
const Allocator = std.mem.Allocator;
const Smith = std.testing.Smith;

const diff3 = @import("../algebra/diff3_anchors.zig");
const tree_sum = @import("../algebra/tree_sum.zig");
const delta = @import("../storage/delta.zig");
const sqlite_repo = @import("../storage/sqlite_repo.zig");
const repo_db = @import("../storage/repo_db.zig");
const ignore_mod = @import("../worktree/ignore.zig");
const git_interop = @import("../interop/git_interop.zig");
const p2p = @import("../p2p/root.zig");
const link_mod = @import("../collab/link.zig");
const collab_service = @import("../collab/service.zig");
const collab_store = @import("../collab/store.zig");
const collab_types = @import("../collab/types.zig");

const RepoDb = repo_db.RepoDb;
const TreeManifest = tree_sum.TreeManifest;

/// Wrap a raw byte payload with the 4-byte little-endian `u32` length header expected by `Smith.slice`.
fn packSmithSlice(arena: Allocator, raw: []const u8) ![]const u8 {
    const out = try arena.alloc(u8, 4 + raw.len);
    std.mem.writeInt(u32, out[0..4], @intCast(raw.len), .little);
    @memcpy(out[4..], raw);
    return out;
}

// ============================================================================
// fuzz.1 — P2P Wire Protocol, Opener, Grant, Certificate & Link Decoders
// ============================================================================

fn fuzzOneP2pProtocol(_: void, smith: *Smith) !void {
    const a = std.testing.allocator;
    var buf: [8192]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];

    // 1. Request wire frame: canonical decode -> encode bijection check!
    if (p2p.protocol.Request.decode(input)) |req| {
        const reencoded = try req.encode(a);
        defer a.free(reencoded);
        try std.testing.expectEqualSlices(u8, input, reencoded);
        _ = try req.digest(a);
    } else |_| {}

    // 2. Opener wire frame: canonical 40-byte bijection check!
    if (p2p.protocol.Opener.decode(input)) |op| {
        const re = op.encode();
        try std.testing.expectEqualSlices(u8, input, &re);
    } else |_| {}

    // 3. Signed Grant wire frame: canonical decode -> encode bijection + verify rejection check!
    if (p2p.policy.Grant.decode(input)) |grant| {
        const re = try grant.encode(a);
        defer a.free(re);
        try std.testing.expectEqualSlices(u8, input, re);
        _ = grant.verify(a, grant.project) catch {};
    } else |_| {}

    // 4. Delegated Device Certificate (136-byte fixed frame) + Ed25519 strict verification
    if (input.len >= p2p.identity.Certificate.encoded_length) {
        const raw_cert = input[0..p2p.identity.Certificate.encoded_length].*;
        const cert = p2p.identity.Certificate.decode(raw_cert);
        try std.testing.expectEqualSlices(u8, &raw_cert, &cert.encode());
        _ = cert.verify(1_700_000_000) catch {};
    }

    // 5. Durable `zigvcs://` project locator parsing & formatting round-trip
    if (link_mod.Link.parse(input)) |lnk| {
        const formatted = try lnk.format(a);
        defer a.free(formatted);
        const reparsed = try link_mod.Link.parse(formatted);
        try std.testing.expectEqual(lnk.project, reparsed.project);
        try std.testing.expectEqual(lnk.endpoint, reparsed.endpoint);
        try std.testing.expectEqualStrings(lnk.invite, reparsed.invite);
        try std.testing.expectEqualStrings(lnk.address, reparsed.address);
    } else |_| {}
}

test "fuzz.1: P2P wire protocol, opener, grant, certificate & link decoders" {
    var seed_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer seed_arena.deinit();
    const sa = seed_arena.allocator();

    const owner = try p2p.identity.KeyPair.generateDeterministic(@splat(7));
    const device = try p2p.identity.KeyPair.generateDeterministic(@splat(8));

    const req_rpc = try (p2p.protocol.Request{
        .project = @splat(0x11),
        .id = @splat(0x22),
        .operation = .rpc,
        .create_branch = false,
        .branch = "project",
        .expected = @splat(0),
        .proposed = @splat(0),
        .payload = "{\"action\":\"status\"}",
    }).encode(sa);

    const req_fetch = try (p2p.protocol.Request{
        .project = @splat(0x33),
        .id = @splat(0x44),
        .operation = .fetch,
        .create_branch = false,
        .branch = "main",
        .expected = @splat(0),
        .proposed = @splat(0),
        .payload = "",
    }).encode(sa);

    const opener = (p2p.protocol.Opener{ .project = @splat(0x55) }).encode();

    var grant: p2p.policy.Grant = .{
        .project = @splat(0x11),
        .user = device.public_key.toBytes(),
        .role = .contributor,
        .branch = "proposals/fuzz",
        .expires = 1_900_000_000,
    };
    try grant.sign(sa, owner);
    const grant_bytes = try grant.encode(sa);

    const cert = try p2p.identity.Certificate.issue(owner, device.public_key.toBytes(), 1_900_000_000);
    const cert_bytes = cert.encode();

    const link_bytes = try (link_mod.Link{
        .project = @splat(0xaa),
        .endpoint = @splat(0xbb),
        .invite = "alice-1",
        .address = "relay-01",
    }).format(sa);

    const seeds = [_][]const u8{
        try packSmithSlice(sa, req_rpc),
        try packSmithSlice(sa, req_fetch),
        try packSmithSlice(sa, &opener),
        try packSmithSlice(sa, grant_bytes),
        try packSmithSlice(sa, &cert_bytes),
        try packSmithSlice(sa, link_bytes),
    };
    try std.testing.fuzz({}, fuzzOneP2pProtocol, .{ .corpus = &seeds });
}

// ============================================================================
// fuzz.2 — P2P Object Bundle Decoder (`ZVCOBJ02`) & INV-5 Import Validator
// ============================================================================

fn fuzzOneP2pBundle(_: void, smith: *Smith) !void {
    const a = std.testing.allocator;
    var buf: [16384]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];

    if (p2p.objects.decode(a, input)) |bundle_val| {
        var bundle = bundle_val;
        defer bundle.db.deinit();
        // Every accepted P2P bundle MUST satisfy all formal invariants (INV-1..INV-5)!
        _ = try bundle.db.verifyIntegrity();
        var dst = try RepoDb.initNew(a, ".");
        defer dst.deinit();
        _ = try p2p.objects.importInto(a, &dst, &bundle);
        _ = try dst.verifyIntegrity();
    } else |_| {}
}

test "fuzz.2: P2P object bundle decoder (ZVCOBJ02) & INV-5 import validator" {
    var seed_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer seed_arena.deinit();
    const sa = seed_arena.allocator();

    var db = try RepoDb.initNew(sa, ".");
    defer db.deinit();
    try db.editFile(0, "src/main.zig", "pub fn main() void {}\n");
    const c1 = try db.commitWorktree(0, "alice", "c1");
    const b1 = try p2p.objects.exportHead(sa, &db, c1);

    _ = try db.switchBranch(0, "side");
    try db.editFile(0, "src/main.zig", "pub fn main() void { side(); }\n");
    _ = try db.commitWorktree(0, "bob", "side");
    _ = try db.switchBranch(0, "main");
    try db.editFile(0, "src/main.zig", "pub fn main() void { ours(); }\n");
    _ = try db.commitWorktree(0, "alice", "ours");
    const c_merge = try db.mergeBranch(0, "side", "alice", "merge conflicted");
    const b2 = try p2p.objects.exportHead(sa, &db, c_merge);

    const h1_hex = try p2p.protocol.hex(sa, &try p2p.objects.headHash(sa, &db, c1));
    const b3_incremental = try p2p.objects.exportMissing(sa, &db, c_merge, &.{h1_hex});

    const seeds = [_][]const u8{
        try packSmithSlice(sa, b1),
        try packSmithSlice(sa, b2),
        try packSmithSlice(sa, b3_incremental),
    };
    try std.testing.fuzz({}, fuzzOneP2pBundle, .{ .corpus = &seeds });
}

// ============================================================================
// fuzz.3 — Fossil/Zlib Byte & Tree Delta Decoders (`ZDL1`, `ZDZ1`, `ZTRZ`)
// ============================================================================

fn fuzzOneDelta(_: void, smith: *Smith) !void {
    const a = std.testing.allocator;
    var buf: [8192]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];

    const fixed_base = "pub const version: usize = 1;\n// shared rolling fingerprint anchor block 0123456789abcdef\npub fn run() void {}\n";

    // 1. Untrusted `ZDL1` / `ZDZ1` delta application (bound synthetic `target_len` in fuzzed headers to <= 256 KiB for speed)
    if (input.len >= 8) {
        const claimed_len = std.mem.readInt(u32, input[4..8], .little);
        if (claimed_len <= 256 * 1024) {
            if (delta.applyDelta(a, fixed_base, input)) |raw| {
                a.free(raw);
            } else |_| {}
        }
    } else {
        if (delta.applyDelta(a, fixed_base, input)) |raw| a.free(raw) else |_| {}
    }

    // 2. Untrusted `ZTRZ` tree JSON zlib decompression
    if (input.len >= 8) {
        const raw_len = std.mem.readInt(u32, input[4..8], .little);
        if (raw_len <= 256 * 1024) {
            if (delta.decompressTreeJson(a, input)) |json| a.free(json) else |_| {}
        }
    } else {
        if (delta.decompressTreeJson(a, input)) |json| a.free(json) else |_| {}
    }

    // 3. Differential Round-Trip Property: split `input` into `(base, target)` and verify exact BLAKE3 reconstruction!
    if (input.len >= 2) {
        const split = (@as(usize, input[0]) * (input.len - 1)) / 256;
        const base = input[1 .. 1 + split];
        const target = input[1 + split ..];
        const target_hash = tree_sum.computeBlake3(target);
        const encoded = try delta.encodeDeltaWithHash(a, base, target, target_hash);
        defer a.free(encoded);
        const decoded = try delta.applyDelta(a, base, encoded);
        defer a.free(decoded);
        try std.testing.expectEqualSlices(u8, target, decoded);
    }
}

test "fuzz.3: Fossil/Zlib byte & tree delta decoders (ZDL1, ZDZ1, ZTRZ) & round-trip" {
    var seed_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer seed_arena.deinit();
    const sa = seed_arena.allocator();

    const base = "pub const version: usize = 1;\n// shared rolling fingerprint anchor block 0123456789abcdef\npub fn run() void {}\n";
    const target_small = "pub const version: usize = 2;\n// shared rolling fingerprint anchor block 0123456789abcdef\npub fn run() void { ok(); }\n";
    const zdl1 = try delta.encodeDeltaWithHash(sa, base, target_small, tree_sum.computeBlake3(target_small));

    var big_target: std.ArrayList(u8) = .empty;
    for (0..24) |i| try big_target.print(sa, "// repeated compressible line {d:0>2} abcdefghijklmnopqrstuvwxyz\n", .{i % 3});
    const zdz1 = try delta.encodeDeltaWithHash(sa, base, big_target.items, tree_sum.computeBlake3(big_target.items));

    var big_json: std.ArrayList(u8) = .empty;
    try big_json.append(sa, '[');
    for (0..12) |i| {
        if (i > 0) try big_json.append(sa, ',');
        try big_json.print(sa, "{{\"path\":\"pkg/f{d}.zig\",\"mode\":\"regular\",\"blob\":\"1111111111111111111111111111111111111111111111111111111111111111\"}}", .{i});
    }
    try big_json.append(sa, ']');
    const ztrz = (try delta.tryCompressTreeJson(sa, big_json.items)).?;

    const seeds = [_][]const u8{
        try packSmithSlice(sa, zdl1),
        try packSmithSlice(sa, zdz1),
        try packSmithSlice(sa, ztrz),
    };
    try std.testing.fuzz({}, fuzzOneDelta, .{ .corpus = &seeds });
}

// ============================================================================
// fuzz.4 — SQLite Tree & Oplog JSON Snapshot Decoders
// ============================================================================

fn fuzzOneSqliteJson(_: void, smith: *Smith) !void {
    const a = std.testing.allocator;
    var buf: [8192]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];

    const is_ztrz = input.len >= 4 and std.mem.eql(u8, input[0..4], delta.TREE_ZLIB_MAGIC);
    if (is_ztrz and input.len >= 8 and std.mem.readInt(u32, input[4..8], .little) > 256 * 1024) {
        return;
    }

    if (sqlite_repo.fuzzDecodeTreePayload(a, is_ztrz, input)) |tree_val| {
        var tree = tree_val;
        defer tree.deinit(a);
        // Verify INV-5 & strict normalized path ordering on every accepted SQLite tree!
        for (tree.entries.items, 0..) |entry, idx| {
            try std.testing.expect(tree_sum.isValidNormalizedPath(entry.path));
            if (idx > 0) {
                try std.testing.expectEqual(std.math.Order.lt, std.mem.order(u8, tree.entries.items[idx - 1].path, entry.path));
            }
            try std.testing.expectEqual(@as(i64, 1), entry.sum.sumCoefficients());
            try std.testing.expect(!entry.sum.isAbsentClean());
        }
    } else |_| {}

    if (sqlite_repo.fuzzDecodeOplogSnapshot(a, "fuzz-op", input, 16, 16)) |op_val| {
        var op = op_val;
        defer op.deinit(a);
        try std.testing.expect(op.branches.items.len > 0);
    } else |_| {}
}

test "fuzz.4: SQLite tree & oplog JSON snapshot decoders" {
    var seed_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer seed_arena.deinit();
    const sa = seed_arena.allocator();

    const clean_tree_json =
        "[{\"path\":\"a.zig\",\"mode\":\"regular\",\"blob\":\"1111111111111111111111111111111111111111111111111111111111111111\"}," ++
        "{\"path\":{\"hex\":\"ff80\"},\"mode\":\"executable\",\"blob\":\"2222222222222222222222222222222222222222222222222222222222222222\"}]";
    const conflicted_tree_json =
        "[{\"path\":\"src/lib.zig\",\"mode\":\"regular\",\"terms\":[" ++
        "{\"hash\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"coeff\":-1}," ++
        "{\"hash\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"coeff\":1}," ++
        "{\"hash\":\"3333333333333333333333333333333333333333333333333333333333333333\",\"coeff\":1}]}]";
    const oplog_json =
        "{\"branches\":[{\"id\":0,\"name\":\"main\",\"head_commit\":1}]," ++
        "\"worktrees\":[{\"id\":0,\"name\":\"main-wt\",\"fs_path\":\"/tmp/ws\",\"branch_id\":0,\"working_tree_id\":1,\"is_dirty\":false,\"is_open\":true}]," ++
        "\"drafts\":[{\"worktree_id\":0,\"branch_id\":0,\"tree_id\":1}]," ++
        "\"tags\":[{\"name\":\"v1.0\",\"target_commit\":1}]," ++
        "\"remotes\":[{\"name\":\"origin\",\"path\":\"/tmp/orig\"}]}";

    const seeds = [_][]const u8{
        try packSmithSlice(sa, clean_tree_json),
        try packSmithSlice(sa, conflicted_tree_json),
        try packSmithSlice(sa, oplog_json),
    };
    try std.testing.fuzz({}, fuzzOneSqliteJson, .{ .corpus = &seeds });
}

// ============================================================================
// fuzz.5 — Git Fast-Export Stream Importer (`importFastExportStream`)
// ============================================================================

fn fuzzOneGitFastExport(_: void, smith: *Smith) !void {
    const a = std.testing.allocator;
    var buf: [8192]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];

    var db = try RepoDb.initNew(a, "/tmp/fuzz-git");
    defer db.deinit();

    if (git_interop.importFastExportStream(a, &db, input)) |_| {
        // Verify structural DAG, branch, worktree, and Z[A_bot] PathSum invariants!
        for (db.branches.items, 0..) |br, idx| {
            try std.testing.expectEqual(@as(u32, @intCast(idx)), br.id);
            try std.testing.expect(br.name.len > 0);
            try std.testing.expect(br.head_commit < db.commits.items.len);
        }
        for (db.commits.items, 0..) |c, cid| {
            try std.testing.expectEqual(@as(u32, @intCast(cid)), c.id);
            try std.testing.expect(c.root_tree_id < db.trees.items.len);
            if (c.parent1) |p1| try std.testing.expect(p1 < cid);
            if (c.parent2) |p2| try std.testing.expect(p2 < cid);
        }
        for (0..db.trees.items.len) |tid| {
            const t = try db.getTree(@intCast(tid));
            for (t.entries.items) |e| {
                try std.testing.expect(tree_sum.isValidNormalizedPath(e.path));
                try std.testing.expectEqual(@as(i64, 1), e.sum.sumCoefficients());
                try std.testing.expect(!e.sum.isAbsentClean());
            }
        }
    } else |_| {}
}

test "fuzz.5: Git fast-export stream importer & structural DAG/tree validator" {
    var seed_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer seed_arena.deinit();
    const sa = seed_arena.allocator();

    var db = try RepoDb.initNew(sa, "/tmp/git-seed");
    defer db.deinit();
    try db.editFileWithMode(0, "bin/run.sh", "#!/bin/sh\necho ok\n", .executable);
    try db.editFileWithMode(0, "latest", "bin/run.sh", .symlink);
    _ = try db.commitWorktree(0, "alice", "initial");
    _ = try db.switchBranch(0, "feat");
    try db.editFile(0, "src/a.txt", "feat-line\n");
    _ = try db.commitWorktree(0, "bob", "feat commit");
    _ = try db.switchBranch(0, "main");
    try db.editFile(0, "src/a.txt", "main-line\n");
    _ = try db.commitWorktree(0, "alice", "main commit");
    _ = try db.mergeBranch(0, "feat", "alice", "merge feat");
    try db.createTag("v0.1", 1);

    const stream1 = try git_interop.emitFastExportStream(sa, &db);
    const stream2 =
        "blob\nmark :1\ndata 6\nhello\n\n" ++
        "commit refs/heads/main\nmark :2\ncommitter Alice <a@b.c> 1700000000 -0800\ndata 3\nhi\nM 100644 :1 dir/f.txt\n\n" ++
        "commit refs/heads/main\nmark :3\nfrom :2\ncommitter Alice <a@b.c> 1700000010 +0000\ndata 4\ndel\nD dir/f.txt\n\n";

    const seeds = [_][]const u8{
        try packSmithSlice(sa, stream1),
        try packSmithSlice(sa, stream2),
    };
    try std.testing.fuzz({}, fuzzOneGitFastExport, .{ .corpus = &seeds });
}

// ============================================================================
// fuzz.6 — Algebraic TreeManifest (`B + C - A`) & Pierce Anchor Diff3 Laws
// ============================================================================

fn fuzzOneAlgebraAndDiff3(_: void, smith: *Smith) !void {
    const a = std.testing.allocator;
    var buf: [4096]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];
    if (input.len < 3) return;

    const s1 = (@as(usize, input[0]) * (input.len - 2)) / 256;
    const s2_span = (input.len - 2) - s1;
    const s2 = s1 + (@as(usize, input[1]) * s2_span) / 256;
    const body = input[2..];
    const text_a = body[0..s1];
    const text_b = body[s1..s2];
    const text_c = body[s2..];

    // 1. Sub-file Pierce unique-anchor 3-way text merge + unifiedDiff
    {
        const m_bc = try diff3.mergeTextAnchorDiff3(a, text_a, text_b, text_c, "ours", "base", "theirs");
        defer a.free(m_bc.bytes);
        const m_cb = try diff3.mergeTextAnchorDiff3(a, text_a, text_c, text_b, "theirs", "base", "ours");
        defer a.free(m_cb.bytes);
        // Clean-vs-conflicted classification MUST be symmetric under B <-> C swap!
        try std.testing.expectEqual(m_bc.is_clean, m_cb.is_clean);

        // False-convergence law: merge(A, B, A) is ALWAYS clean and equals B!
        const m_ba = try diff3.mergeTextAnchorDiff3(a, text_a, text_b, text_a, "ours", "base", "theirs");
        defer a.free(m_ba.bytes);
        try std.testing.expect(m_ba.is_clean);
        try std.testing.expectEqualSlices(u8, text_b, m_ba.bytes);

        const udiff = try diff3.renderUnifiedDiffHunks(a, text_a, text_b);
        defer a.free(udiff);
    }

    // 2. Free Abelian Group Z[A_bot] TreeManifest (B + C - A) Commutativity & Cancellation Laws
    {
        const ha = tree_sum.computeBlake3(text_a);
        const hb = tree_sum.computeBlake3(text_b);
        const hc = tree_sum.computeBlake3(text_c);

        var ta: TreeManifest = .{};
        defer ta.deinit(a);
        var tb: TreeManifest = .{};
        defer tb.deinit(a);
        var tc: TreeManifest = .{};
        defer tc.deinit(a);

        if (text_a.len > 0) try ta.setCleanFile(a, "p/shared.txt", ha);
        if (text_b.len > 0) try tb.setCleanFile(a, "p/shared.txt", hb);
        if (text_c.len > 0) try tc.setCleanFile(a, "p/shared.txt", hc);
        if ((input[0] & 1) != 0) try tb.setCleanFileWithMode(a, "p/only_b.sh", hb, .executable);
        if ((input[1] & 1) != 0) try tc.setCleanFileWithMode(a, "p/only_c.lnk", hc, .symlink);

        var m_bc = try tree_sum.threeWayMergeTrees(a, ta, tb, tc);
        defer m_bc.deinit(a);
        var m_cb = try tree_sum.threeWayMergeTrees(a, ta, tc, tb);
        defer m_cb.deinit(a);

        // Exact algebraic commutativity: B + C - A == C + B - A!
        try std.testing.expect(tree_sum.hashEql(m_bc.computeTreeHash(), m_cb.computeTreeHash()));
        for (m_bc.entries.items) |e| {
            try std.testing.expectEqual(@as(i64, 1), e.sum.sumCoefficients());
        }

        // Exact backout/cancellation modulo Same-Change Collapse (`2*H - A -> 1*H` when `B == C != A`):
        var cancelled = try tree_sum.threeWayMergeTrees(a, tc, m_bc, ta);
        defer cancelled.deinit(a);
        const eff_a = if (text_a.len > 0) ha else tree_sum.ABSENT_HASH;
        const eff_b = if (text_b.len > 0) hb else tree_sum.ABSENT_HASH;
        const eff_c = if (text_c.len > 0) hc else tree_sum.ABSENT_HASH;
        if (!tree_sum.hashEql(eff_b, eff_c) or tree_sum.hashEql(eff_b, eff_a)) {
            try std.testing.expect(tree_sum.hashEql(tb.computeTreeHash(), cancelled.computeTreeHash()));
        } else {
            var expected_collapsed = try tb.clone(a);
            defer expected_collapsed.deinit(a);
            if (text_a.len > 0) {
                try expected_collapsed.setCleanFile(a, "p/shared.txt", ha);
            } else {
                expected_collapsed.removePath(a, "p/shared.txt");
            }
            try std.testing.expect(tree_sum.hashEql(expected_collapsed.computeTreeHash(), cancelled.computeTreeHash()));
        }
    }
}

test "fuzz.6: Algebraic TreeManifest (B + C - A) & Pierce anchor diff3 laws" {
    var seed_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer seed_arena.deinit();
    const sa = seed_arena.allocator();

    const s1 = "\x40\x90line1\nANCHOR_A\nline2\nANCHOR_B\nline3\n" ++
        "ours1\nANCHOR_A\nline2\nANCHOR_B\nline3\n" ++
        "line1\nANCHOR_A\nline2\nANCHOR_B\ntheirs3\n";
    const s2 = "\x55\xaaalpha\nbeta\ngamma\ndelta\nalpha\nBETA_OURS\ngamma\ndelta\nalpha\nbeta\ngamma\nDELTA_THEIRS\n";

    const seeds = [_][]const u8{
        try packSmithSlice(sa, s1),
        try packSmithSlice(sa, s2),
        try packSmithSlice(sa, "\x56\xff\x0f\x00\x00"),
    };
    try std.testing.fuzz({}, fuzzOneAlgebraAndDiff3, .{ .corpus = &seeds });
}

// ============================================================================
// fuzz.7 — Ignore Glob & Recursive `**/` Matcher (`IgnoreMatcher`)
// ============================================================================

fn fuzzOneIgnoreMatcher(_: void, smith: *Smith) !void {
    const a = std.testing.allocator;
    var buf: [4096]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];
    if (input.len < 2) return;

    const split = (@as(usize, input[0]) * (input.len - 1)) / 256;
    const rules_text = input[1 .. 1 + split];
    const query_raw = input[1 + split ..];

    var matcher = ignore_mod.IgnoreMatcher.init(a);
    defer matcher.deinit();
    try matcher.addRulesFromText(rules_text);

    var lines = std.mem.splitScalar(u8, query_raw, '\n');
    var checks: usize = 0;
    while (lines.next()) |q| {
        if (checks >= 16) break;
        checks += 1;
        _ = matcher.isIgnored(q, false);
        _ = matcher.isIgnored(q, true);
    }
}

test "fuzz.7: Ignore glob & recursive **/ matcher" {
    var seed_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer seed_arena.deinit();
    const sa = seed_arena.allocator();

    const s1 = "\x80*.o\n!keep.o\nbuild/\n**/cache/**/[a-z]*.tmp\n\\#literal\n\nsrc/main.o\nkeep.o\nbuild/out\na/b/cache/x/foo.tmp\n#literal";
    const s2 = "\x60/**/**/**/deep/*.zig\n!/**/deep/keep.zig\n\nx/y/z/deep/test.zig\nx/deep/keep.zig";

    const seeds = [_][]const u8{
        try packSmithSlice(sa, s1),
        try packSmithSlice(sa, s2),
    };
    try std.testing.fuzz({}, fuzzOneIgnoreMatcher, .{ .corpus = &seeds });
}

// ============================================================================
// fuzz.8 — RepoDb Binary Snapshot Deserializer (`ZIGVCS02`)
// ============================================================================

fn fuzzOneRepoSnapshot(_: void, smith: *Smith) !void {
    const a = std.testing.allocator;
    var buf: [16384]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];

    if (RepoDb.deserializeFromBytes(a, input)) |db_val| {
        var db = db_val;
        defer db.deinit();
        _ = try db.verifyIntegrity();
    } else |_| {}
}

test "fuzz.8: RepoDb binary snapshot deserializer (ZIGVCS02) & integrity oracle" {
    var seed_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer seed_arena.deinit();
    const sa = seed_arena.allocator();

    var db = try RepoDb.initNew(sa, "/tmp/snap-seed");
    defer db.deinit();
    try db.editFile(0, "src/app.zig", "pub const ok = true;\n");
    _ = try db.commitWorktree(0, "alice", "c1");
    try db.editFile(0, "draft.txt", "shelved draft");
    _ = try db.switchBranch(0, "feat");
    try db.createTag("v1", 1);
    const snap = try db.serializeToBytes(sa);

    const seeds = [_][]const u8{
        try packSmithSlice(sa, snap),
    };
    try std.testing.fuzz({}, fuzzOneRepoSnapshot, .{ .corpus = &seeds });
}

// ============================================================================
// fuzz.9 — Collaboration RPC JSON Command & Policy Engine (`collab/service.zig`)
// ============================================================================

const CollabFuzzCtx = struct {
    base_snapshot: []const u8,
    owner_pub: p2p.protocol.Hash,
    creds: [4]p2p.identity.Credentials,
    grants: []const p2p.policy.Grant,
};

fn fuzzOneCollabRpc(fctx: CollabFuzzCtx, smith: *Smith) !void {
    const a = std.testing.allocator;
    var buf: [4096]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];
    if (input.len < 2) return;

    const actor_sel = input[0] & 3;
    const json_slice = input[1..];

    var arena_inst = std.heap.ArenaAllocator.init(a);
    defer arena_inst.deinit();
    const temp = arena_inst.allocator();

    const cmd = std.json.parseFromSliceLeaky(collab_types.Command, temp, json_slice, .{ .allocate = .alloc_always }) catch return;

    var db = try RepoDb.deserializeFromBytes(a, fctx.base_snapshot);
    defer db.deinit();

    const req: p2p.protocol.Request = .{
        .project = @splat(0x42),
        .id = @splat(0x77),
        .operation = .rpc,
        .branch = "project",
        .expected = @splat(0),
        .proposed = @splat(0),
        .payload = json_slice,
    };
    const proof = try p2p.identity.Proof.create(
        fctx.creds[actor_sel],
        @splat(0),
        @splat(1),
        try req.digest(temp),
    );
    const policy: p2p.policy.Policy = .{
        .project = @splat(0x42),
        .owner = fctx.owner_pub,
        .fresh_until = 2_000_000_000,
        .grants = fctx.grants,
    };
    const ctx: collab_service.Context = .{
        .db = &db,
        .allocator = temp,
        .io = std.testing.io,
        .path = null,
        .policy = policy,
        .proof = proof,
        .request = req,
        .now = 1_750_000_000,
    };

    if (collab_service.execute(ctx, cmd)) |_| {
        // Every accepted collaboration transition MUST preserve tamper-evident hash-chained events & RepoDb integrity!
        try (collab_store.Store{ .db = &db, .allocator = temp }).verifyEvents();
        _ = try db.verifyIntegrity();
    } else |_| {}
}

test "fuzz.9: Collaboration RPC JSON command parser, RBAC policy & event-chain oracle" {
    var seed_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer seed_arena.deinit();
    const sa = seed_arena.allocator();

    const owner_kp = try p2p.identity.KeyPair.generateDeterministic(@splat(1));
    const contrib_kp = try p2p.identity.KeyPair.generateDeterministic(@splat(2));
    const seed_kp = try p2p.identity.KeyPair.generateDeterministic(@splat(3));
    const outsider_kp = try p2p.identity.KeyPair.generateDeterministic(@splat(4));
    const dev_kp = try p2p.identity.KeyPair.generateDeterministic(@splat(9));
    const project_id: p2p.protocol.Hash = @splat(0x42);

    const makeCreds = struct {
        fn build(user_kp: p2p.identity.KeyPair, device_kp: p2p.identity.KeyPair) !p2p.identity.Credentials {
            return .{
                .key = device_kp,
                .certificate = try p2p.identity.Certificate.issue(user_kp, device_kp.public_key.toBytes(), 2_000_000_000),
            };
        }
    }.build;

    var db = try RepoDb.initNew(sa, "/tmp/collab-fuzz");
    defer db.deinit();
    try db.editFile(0, "README.md", "# zig-vcs\n");
    const c1 = try db.commitWorktree(0, "owner", "init");
    _ = try db.switchBranch(0, "proposals/fix-1");
    try db.editFile(0, "README.md", "# zig-vcs\nfixed\n");
    const c2 = try db.commitWorktree(0, "contrib", "fix");
    _ = try db.switchBranch(0, "main");
    try @import("../p2p/repo_adapter.zig").initialize(&db, project_id, owner_kp.public_key.toBytes());

    const c1_hex = try p2p.protocol.hex(sa, &try p2p.objects.headHash(sa, &db, c1));
    const c2_hex = try p2p.protocol.hex(sa, &try p2p.objects.headHash(sa, &db, c2));

    var g1: p2p.policy.Grant = .{ .project = project_id, .user = contrib_kp.public_key.toBytes(), .role = .contributor, .branch = "proposals/fix-1", .expires = 2_000_000_000 };
    try g1.sign(sa, owner_kp);
    var g2: p2p.policy.Grant = .{ .project = project_id, .user = contrib_kp.public_key.toBytes(), .role = .reader, .branch = "main", .expires = 2_000_000_000 };
    try g2.sign(sa, owner_kp);
    var g3: p2p.policy.Grant = .{ .project = project_id, .user = seed_kp.public_key.toBytes(), .role = .seed, .branch = "project", .expires = 2_000_000_000 };
    try g3.sign(sa, owner_kp);
    const grants = try sa.dupe(p2p.policy.Grant, &.{ g1, g2, g3 });

    const snap = try db.serializeToBytes(sa);
    const fctx: CollabFuzzCtx = .{
        .base_snapshot = snap,
        .owner_pub = owner_kp.public_key.toBytes(),
        .creds = .{
            try makeCreds(owner_kp, dev_kp),
            try makeCreds(contrib_kp, dev_kp),
            try makeCreds(seed_kp, dev_kp),
            try makeCreds(outsider_kp, dev_kp),
        },
        .grants = grants,
    };

    const s_task = "\x00{\"action\":\"task_create\",\"id\":\"t-1\",\"title\":\"fuzz\",\"target\":\"main\"}";
    const s_prop = try std.fmt.allocPrint(sa, "\x01{{\"action\":\"proposal_open\",\"id\":\"p-1\",\"source\":\"proposals/fix-1\",\"target\":\"main\",\"head\":\"{s}\",\"base\":\"{s}\",\"title\":\"fix\"}}", .{ c2_hex, c1_hex });
    const s_join = "\x03{\"action\":\"join_request\",\"id\":\"j-1\",\"target\":\"main\",\"text\":\"hello\"}";
    const s_stat = "\x02{\"action\":\"status\"}";
    const s_pol = "\x00{\"action\":\"policy_set\",\"approvals\":2,\"required_checks\":[\"ci\"],\"expected_version\":0}";

    const seeds = [_][]const u8{
        try packSmithSlice(sa, s_task),
        try packSmithSlice(sa, s_prop),
        try packSmithSlice(sa, s_join),
        try packSmithSlice(sa, s_stat),
        try packSmithSlice(sa, s_pol),
    };
    try std.testing.fuzz(fctx, fuzzOneCollabRpc, .{ .corpus = &seeds });
}

// ============================================================================
// Attacker Amplification Guard (`BoundedAmplificationAllocator`)
// ============================================================================

/// Wraps `std.testing.allocator` with a hard 8 MiB ceiling for <= 8 KiB untrusted packets.
/// If a small crafted packet induces > 8 MiB (>1,000x) heap allocation, sets `exceeded = true`
/// and returns `null` (verifying clean OOM teardown without swapping host RAM), then fails the test!
const BoundedAmplificationAllocator = struct {
    backing: Allocator,
    limit_bytes: usize = 8 * 1024 * 1024,
    live_bytes: usize = 0,
    peak_bytes: usize = 0,
    exceeded: bool = false,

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
        if (len > self.limit_bytes or self.live_bytes > self.limit_bytes - len) {
            self.exceeded = true;
            return null;
        }
        const ptr = self.backing.rawAlloc(len, alignment, ra) orelse return null;
        self.live_bytes += len;
        if (self.live_bytes > self.peak_bytes) self.peak_bytes = self.live_bytes;
        return ptr;
    }

    fn free(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.live_bytes -|= buf.len;
        self.backing.rawFree(buf, alignment, ra);
    }
};

// ============================================================================
// fuzz.10 — Hash-Patching `ZIGVCS02` Attacker Fuzzer (Bypasses Outer BLAKE3 Wall)
// ============================================================================

fn fuzzOneHashPatchedSnapshot(_: void, smith: *Smith) !void {
    const a = std.testing.allocator;
    var body_buf: [8192]u8 = undefined;
    const body_len = smith.slice(&body_buf);

    // Construct `"ZIGVCS02" + mutated_body + valid_BLAKE3("ZIGVCS02" + mutated_body)`
    // so 100% of inputs walk straight past the outer BLAKE3 superblock gate!
    var packet = try a.alloc(u8, 8 + body_len + 32);
    defer a.free(packet);
    @memcpy(packet[0..8], repo_db.MAGIC_HEADER_V2);
    @memcpy(packet[8 .. 8 + body_len], body_buf[0..body_len]);
    const valid_digest = tree_sum.computeBlake3(packet[0 .. 8 + body_len]);
    @memcpy(packet[8 + body_len ..][0..32], &valid_digest);

    var amp: BoundedAmplificationAllocator = .{ .backing = a };
    if (RepoDb.deserializeFromBytes(amp.allocator(), packet)) |db_val| {
        var db = db_val;
        defer db.deinit();
        // Any snapshot accepted by `deserializeFromBytes` MUST pass `verifyIntegrity()`!
        // (Otherwise callers like `peer seed` that install deserialized snapshots directly
        // could accept forged blob hashes or INV-5 conflict markers!)
        _ = try db.verifyIntegrity();
    } else |_| {}

    if (amp.exceeded) return error.MemoryAmplificationBomb;
}

test "fuzz.10: Hash-patching ZIGVCS02 snapshot attacker (8 MiB amplification cap + integrity oracle)" {
    var seed_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer seed_arena.deinit();
    const sa = seed_arena.allocator();

    var db = try RepoDb.initNew(sa, "/tmp/atk-snap");
    defer db.deinit();
    try db.editFile(0, "src/lib.zig", "pub const x = 1;\n");
    _ = try db.commitWorktree(0, "alice", "c1");
    try db.editFile(0, "src/lib.zig", "pub const x = 2;\n");
    _ = try db.commitWorktree(0, "alice", "c2");
    try db.editFile(0, "draft.zig", "dirty");
    _ = try db.switchBranch(0, "side");
    try db.createTag("v1", 1);
    const full_snap = try db.serializeToBytes(sa);
    // Strip leading `"ZIGVCS02"` (8B) and trailing checksum (32B) so mutator mutates pure inner tables!
    const inner_body = full_snap[8 .. full_snap.len - 32];

    const seeds = [_][]const u8{
        try packSmithSlice(sa, inner_body),
    };
    try std.testing.fuzz({}, fuzzOneHashPatchedSnapshot, .{ .corpus = &seeds });
}

// ============================================================================
// fuzz.11 — Hash-Signing `ZVCOBJ02` Bundle Attacker Fuzzer (Valid Per-Blob & Commit Hashes)
// ============================================================================

fn fuzzOneHashSignedBundle(_: void, smith: *Smith) !void {
    const a = std.testing.allocator;
    var raw: [4096]u8 = undefined;
    const raw_len = smith.slice(&raw);
    if (raw_len < 12) return;

    // Synthesize a wire-framed `ZVCOBJ02` bundle from fuzzer-chosen structural fields
    // WITH valid BLAKE3 blob & commit content hashes so `p2p.objects.decode` must rely
    // on its structural, canonical, ancestry, and INV-5 defenses!
    var arena_inst = std.heap.ArenaAllocator.init(a);
    defer arena_inst.deinit();
    const temp = arena_inst.allocator();

    var e: p2p.protocol.Encoder = .{ .allocator = temp, .limit = p2p.objects.max_bundle };
    try e.fixed("ZVCOBJ02");

    var cursor: usize = 0;
    const nextByte = struct {
        fn get(buf: []const u8, pos: *usize) u8 {
            if (pos.* >= buf.len) return 0;
            const v = buf[pos.*];
            pos.* += 1;
            return v;
        }
    }.get;

    const n_commits: u32 = (nextByte(raw[0..raw_len], &cursor) % 4);
    const head_pick: usize = nextByte(raw[0..raw_len], &cursor);
    const inject_bad_count = (nextByte(raw[0..raw_len], &cursor) & 0x1f) == 0x1f;
    const spoof_count: u32 = if (inject_bad_count) 0x7fff_ffff else n_commits;

    var commit_hashes: [4]p2p.protocol.Hash = @splat(tree_sum.ABSENT_HASH);
    const CommitWire = struct {
        hash: p2p.protocol.Hash,
        p1: p2p.protocol.Hash,
        p2: p2p.protocol.Hash,
        author: []const u8,
        msg: []const u8,
        ts: i64,
        tz: i16,
        entries: []const struct {
            path: []const u8,
            mode_raw: u32,
            coeff1: i32,
            coeff2: i32,
            two_terms: bool,
            blob1: []const u8,
            blob2: []const u8,
        },
    };
    var commits = try temp.alloc(CommitWire, n_commits);

    for (0..n_commits) |ci| {
        const p1_sel = nextByte(raw[0..raw_len], &cursor) % 5;
        const p2_sel = nextByte(raw[0..raw_len], &cursor) % 6;
        const p1 = if (p1_sel < ci) commit_hashes[p1_sel] else tree_sum.ABSENT_HASH;
        const p2 = if (p2_sel < ci) commit_hashes[p2_sel] else tree_sum.ABSENT_HASH;

        const auth_len = nextByte(raw[0..raw_len], &cursor) % 12;
        const author = raw[@min(cursor, raw_len)..@min(cursor + auth_len, raw_len)];
        cursor = @min(cursor + auth_len, raw_len);

        const msg_len = nextByte(raw[0..raw_len], &cursor) % 16;
        const msg = raw[@min(cursor, raw_len)..@min(cursor + msg_len, raw_len)];
        cursor = @min(cursor + msg_len, raw_len);

        const ts: i64 = @as(i64, @as(i8, @bitCast(nextByte(raw[0..raw_len], &cursor)))) * 1000;
        const tz: i16 = @as(i16, @as(i8, @bitCast(nextByte(raw[0..raw_len], &cursor)))) * 15;

        const n_entries = nextByte(raw[0..raw_len], &cursor) % 4;
        const EntryType = @typeInfo(@FieldType(CommitWire, "entries")).pointer.child;
        const entries = try temp.alloc(EntryType, n_entries);

        var tree_for_hash: TreeManifest = .{};
        var can_hash_tree = true;

        for (0..n_entries) |ei| {
            const plen = (nextByte(raw[0..raw_len], &cursor) % 16) + 1;
            const pslice = raw[@min(cursor, raw_len)..@min(cursor + plen, raw_len)];
            cursor = @min(cursor + plen, raw_len);

            const mode_raw: u32 = nextByte(raw[0..raw_len], &cursor) % 5; // 0..2 valid, 3..4 invalid!
            const two_terms = (nextByte(raw[0..raw_len], &cursor) & 3) == 3;
            const c1_raw: i32 = @as(i8, @bitCast(nextByte(raw[0..raw_len], &cursor)));
            const coeff1: i32 = if (!two_terms and (c1_raw != 1 and (c1_raw & 3) != 0)) 1 else c1_raw;
            const coeff2: i32 = 1 -% coeff1;

            const b1_len = nextByte(raw[0..raw_len], &cursor) % 24;
            const b1 = raw[@min(cursor, raw_len)..@min(cursor + b1_len, raw_len)];
            cursor = @min(cursor + b1_len, raw_len);

            const b2_len = nextByte(raw[0..raw_len], &cursor) % 24;
            const b2 = raw[@min(cursor, raw_len)..@min(cursor + b2_len, raw_len)];
            cursor = @min(cursor + b2_len, raw_len);

            entries[ei] = .{
                .path = pslice,
                .mode_raw = mode_raw,
                .coeff1 = coeff1,
                .coeff2 = coeff2,
                .two_terms = two_terms,
                .blob1 = b1,
                .blob2 = b2,
            };

            if (tree_sum.isValidNormalizedPath(pslice)) {
                if (std.enums.fromInt(tree_sum.FileMode, mode_raw)) |m_valid| {
                    var sum: tree_sum.PathSum = .{};
                    try sum.addTermRaw(temp, p2p.protocol.hash(b1), coeff1);
                    if (two_terms) try sum.addTermRaw(temp, p2p.protocol.hash(b2), coeff2);
                    sum.normalize();
                    if (sum.terms.items.len > 0) {
                        try tree_for_hash.setPathSumWithModeOwned(temp, pslice, sum, m_valid);
                    } else can_hash_tree = false;
                } else can_hash_tree = false;
            } else can_hash_tree = false;
        }

        const tree_hash = if (can_hash_tree) tree_for_hash.computeTreeHash() else @as(p2p.protocol.Hash, @splat(0xee));
        const chash = RepoDb.computeCommitContentHash(p1, p2, tree_hash, author, msg);
        commit_hashes[ci] = chash;
        commits[ci] = .{
            .hash = chash,
            .p1 = p1,
            .p2 = p2,
            .author = author,
            .msg = msg,
            .ts = ts,
            .tz = tz,
            .entries = entries,
        };
    }

    const head_hash = if (n_commits > 0) commit_hashes[head_pick % n_commits] else tree_sum.ABSENT_HASH;
    try e.fixed(&head_hash);
    try e.int(u32, 0); // 0 prerequisites
    try e.int(u32, spoof_count);

    for (commits) |cw| {
        try e.fixed(&cw.hash);
        try e.fixed(&cw.p1);
        try e.fixed(&cw.p2);
        try e.bytes(cw.author);
        try e.bytes(cw.msg);
        try e.int(i64, cw.ts);
        try e.int(i16, cw.tz);
        try e.int(u32, @intCast(cw.entries.len));
        for (cw.entries) |ent| {
            try e.bytes(ent.path);
            try e.int(u32, ent.mode_raw);
            if (!ent.two_terms) {
                try e.int(u32, 1);
                try e.int(i32, ent.coeff1);
                const h1 = p2p.protocol.hash(ent.blob1);
                try e.fixed(&h1);
                try e.bytes(ent.blob1);
            } else {
                const h1 = p2p.protocol.hash(ent.blob1);
                const h2 = p2p.protocol.hash(ent.blob2);
                try e.int(u32, 2);
                if (std.mem.order(u8, &h1, &h2) == .lt) {
                    try e.int(i32, ent.coeff1);
                    try e.fixed(&h1);
                    try e.bytes(ent.blob1);
                    try e.int(i32, ent.coeff2);
                    try e.fixed(&h2);
                    try e.bytes(ent.blob2);
                } else {
                    try e.int(i32, ent.coeff2);
                    try e.fixed(&h2);
                    try e.bytes(ent.blob2);
                    try e.int(i32, ent.coeff1);
                    try e.fixed(&h1);
                    try e.bytes(ent.blob1);
                }
            }
        }
    }

    const wire = try e.owned();
    var amp: BoundedAmplificationAllocator = .{ .backing = a };
    if (p2p.objects.decode(amp.allocator(), wire)) |bundle_val| {
        var bundle = bundle_val;
        defer bundle.db.deinit();
        _ = try bundle.db.verifyIntegrity();
    } else |_| {}

    if (amp.exceeded) return error.MemoryAmplificationBomb;
}

test "fuzz.11: Hash-signing ZVCOBJ02 bundle attacker (valid BLAKE3 hashes + 8 MiB amplification cap)" {
    var seed_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer seed_arena.deinit();
    const sa = seed_arena.allocator();

    const s1 = "\x01\x00\x00\x00\x00\x05alice\x03msg\x01\x00\x01\x05a.txt\x00\x00\x01\x04data";
    const s2 = "\x02\x01\x00\x00\x00\x03bob\x02c1\x01\x00\x01\x08<<<<<<< \x00\x00\x01\x08<<<<<<< \x00\x05\x03bob\x02c2\x02\x00\x01\x05b.txt\x01\x03\x02\x03one\x03two";

    const seeds = [_][]const u8{
        try packSmithSlice(sa, s1),
        try packSmithSlice(sa, s2),
    };
    try std.testing.fuzz({}, fuzzOneHashSignedBundle, .{ .corpus = &seeds });
}

// ============================================================================
// fuzz.12 — Stateful Multi-Role Attacker Non-Interference Fuzzer (AuthZ + Secret Canary)
// ============================================================================

const SECRET_CANARY = "TOP_SECRET_CANARY_99182736";

const NonInterferenceCtx = struct {
    base_snapshot: []const u8,
    project: p2p.protocol.Hash,
    owner_pub: p2p.protocol.Hash,
    main_head_cid: u32,
    secret_head_cid: u32,
    secret_head_hex: []const u8,
    main_head_hex: []const u8,
    atk_bundle: []const u8,
    atk_bundle_head: p2p.protocol.Hash,
    steal_bundle: []const u8,
    steal_bundle_head: p2p.protocol.Hash,
    /// Attacker credentials:
    /// [0]=outsider, [1]=revoked_device, [2]=expired_owner_cert, [3]=reader(main), [4]=contributor(proposals/atk), [5]=seed(project)
    attacker_creds: [6]p2p.identity.Credentials,
};

fn fuzzOneAttackerNonInterference(nctx: NonInterferenceCtx, smith: *Smith) !void {
    const a = std.testing.allocator;
    var buf: [2048]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];
    if (input.len < 6) return;

    var db = try RepoDb.deserializeFromBytes(a, nctx.base_snapshot);
    defer db.deinit();

    var arena_inst = std.heap.ArenaAllocator.init(a);
    defer arena_inst.deinit();
    const temp = arena_inst.allocator();

    var adapter: @import("../p2p/repo_adapter.zig").Adapter = .{ .db = &db, .io = std.testing.io };
    const repo = adapter.repository();

    const role_idx = input[0] % nctx.attacker_creds.len;
    const is_seed_mirror = (role_idx == 5);
    const op_sel = input[1] % 4;
    const branch_sel = input[2] % 5;
    const create_flag = (input[3] & 1) != 0;
    const creds = nctx.attacker_creds[role_idx];

    const target_branch: []const u8 = switch (branch_sel) {
        0 => "main",
        1 => "secret",
        2 => "project",
        3 => "proposals/atk",
        else => input[4..@min(input.len, 20)],
    };

    var req_id: [16]u8 = @splat(input[4]);
    req_id[0] = input[5];

    const req: p2p.protocol.Request = switch (op_sel) {
        0 => .{ // Attempt `fetch` (e.g. trying to exfiltrate `secret`!)
            .project = nctx.project,
            .id = req_id,
            .operation = .fetch,
            .branch = target_branch,
            .expected = @splat(0),
            .proposed = @splat(0),
            .payload = "",
        },
        1 => .{ // Attempt `publish` with normal attacker bundle onto `main`, `secret`, or `proposals/atk`
            .project = nctx.project,
            .id = req_id,
            .operation = .publish,
            .create_branch = create_flag,
            .branch = target_branch,
            .expected = @splat(0),
            .proposed = nctx.atk_bundle_head,
            .payload = nctx.atk_bundle,
        },
        2 => .{ // Known-hash probing attack: claim `secret`'s hash as a prerequisite to smuggle `secret` into `proposals/atk`!
            .project = nctx.project,
            .id = req_id,
            .operation = .publish,
            .create_branch = true,
            .branch = target_branch,
            .expected = @splat(0),
            .proposed = nctx.steal_bundle_head,
            .payload = nctx.steal_bundle,
        },
        else => .{ // Attempt arbitrary RPC JSON command as low-privilege role
            .project = nctx.project,
            .id = req_id,
            .operation = .rpc,
            .branch = "project",
            .expected = @splat(0),
            .proposed = @splat(0),
            .payload = input[6..],
        },
    };

    const challenge: p2p.session.Challenge = .{
        .project = nctx.project,
        .endpoint = @splat(0x99),
        .nonce = @splat(input[3]),
    };

    if (p2p.session.envelope(temp, challenge, creds, req)) |env_bytes| {
        if (p2p.session.verify(challenge, env_bytes, 1_750_000_000)) |verified| {
            if (p2p.session.dispatch(temp, repo, verified, 1_750_000_000)) |response| {
                // CONFIDENTIALITY ORACLE: `SECRET_CANARY` must NEVER appear in any response to any
                // non-seed unauthorized/branch-scoped role (outsider, revoked, expired_owner, reader(main), contributor(proposals/atk))!
                if (!is_seed_mirror) {
                    try std.testing.expect(std.mem.indexOf(u8, response, SECRET_CANARY) == null);
                }
            } else |_| {}
        } else |_| {}
    } else |_| {}

    // INTEGRITY NON-INTERFERENCE ORACLE:
    // 1. Protected `main` and `secret` heads MUST NEVER change!
    const main_bid = db.findBranchByName("main").?;
    const secret_bid = db.findBranchByName("secret").?;
    try std.testing.expectEqual(nctx.main_head_cid, db.branches.items[main_bid].head_commit);
    try std.testing.expectEqual(nctx.secret_head_cid, db.branches.items[secret_bid].head_commit);
    // 2. `.seed` role MUST NEVER create or mutate `proposals/atk` either (strict read-only mirror)!
    if (is_seed_mirror) {
        try std.testing.expect(db.findBranchByName("proposals/atk") == null);
    }
    // 2. Project owner MUST NEVER change!
    try std.testing.expectEqual(nctx.owner_pub, try @import("../p2p/repo_adapter.zig").ownerId(&db));
    // 3. Even if `proposals/atk` was created/updated by `contributor`, exporting `proposals/atk` MUST NOT leak `SECRET_CANARY`!
    if (db.findBranchByName("proposals/atk")) |atk_bid| {
        const exp = try p2p.objects.exportHead(temp, &db, db.branches.items[atk_bid].head_commit);
        try std.testing.expect(std.mem.indexOf(u8, exp, SECRET_CANARY) == null);
    }
    _ = try db.verifyIntegrity();
}

test "fuzz.12: Stateful multi-role attacker non-interference (confidentiality & integrity oracle)" {
    var seed_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer seed_arena.deinit();
    const sa = seed_arena.allocator();
    const adapter_mod = @import("../p2p/repo_adapter.zig");

    const owner_kp = try p2p.identity.KeyPair.generateDeterministic(@splat(11));
    const outsider_kp = try p2p.identity.KeyPair.generateDeterministic(@splat(12));
    const revoked_kp = try p2p.identity.KeyPair.generateDeterministic(@splat(13));
    const seed_kp = try p2p.identity.KeyPair.generateDeterministic(@splat(14));
    const reader_kp = try p2p.identity.KeyPair.generateDeterministic(@splat(15));
    const contrib_kp = try p2p.identity.KeyPair.generateDeterministic(@splat(16));

    const dev_normal = try p2p.identity.KeyPair.generateDeterministic(@splat(21));
    const dev_revoked = try p2p.identity.KeyPair.generateDeterministic(@splat(22));
    const project_id: p2p.protocol.Hash = @splat(0x5a);

    var db = try RepoDb.initNew(sa, "/tmp/ni-fuzz");
    defer db.deinit();
    try db.editFile(0, "public.txt", "hello world\n");
    const main_cid = try db.commitWorktree(0, "owner", "public main");

    _ = try db.switchBranch(0, "secret");
    try db.editFile(0, "vault.txt", SECRET_CANARY);
    const secret_cid = try db.commitWorktree(0, "owner", "classified");
    _ = try db.switchBranch(0, "main");

    try adapter_mod.initialize(&db, project_id, owner_kp.public_key.toBytes());
    try adapter_mod.grant(&db, owner_kp, revoked_kp.public_key.toBytes(), .maintainer, "main", 2_000_000_000);
    try adapter_mod.revoke(&db, owner_kp, dev_revoked.public_key.toBytes(), true);
    try adapter_mod.grant(&db, owner_kp, seed_kp.public_key.toBytes(), .seed, "project", 2_000_000_000);
    try adapter_mod.grant(&db, owner_kp, reader_kp.public_key.toBytes(), .reader, "main", 2_000_000_000);
    try adapter_mod.grant(&db, owner_kp, contrib_kp.public_key.toBytes(), .contributor, "proposals/atk", 2_000_000_000);
    try adapter_mod.grant(&db, owner_kp, contrib_kp.public_key.toBytes(), .reader, "main", 2_000_000_000);

    const main_hex = try p2p.protocol.hex(sa, &try p2p.objects.headHash(sa, &db, main_cid));
    const secret_hex = try p2p.protocol.hex(sa, &try p2p.objects.headHash(sa, &db, secret_cid));

    // Normal attacker bundle
    var atk_repo = try RepoDb.initNew(sa, ".");
    defer atk_repo.deinit();
    try atk_repo.editFile(0, "atk.txt", "attacker proposal\n");
    const atk_cid = try atk_repo.commitWorktree(0, "atk", "atk");
    const atk_bundle = try p2p.objects.exportHead(sa, &atk_repo, atk_cid);
    const atk_head = try p2p.objects.headHash(sa, &atk_repo, atk_cid);

    // Known-hash smuggling bundle: omits `secret_cid` as a claimed prerequisite!
    const steal_bundle = try p2p.objects.exportMissing(sa, &db, secret_cid, &.{secret_hex});
    const steal_head = try p2p.objects.headHash(sa, &db, secret_cid);

    const makeCreds = struct {
        fn build(u: p2p.identity.KeyPair, d: p2p.identity.KeyPair, exp: i64) !p2p.identity.Credentials {
            return .{
                .key = d,
                .certificate = try p2p.identity.Certificate.issue(u, d.public_key.toBytes(), exp),
            };
        }
    }.build;

    const nctx: NonInterferenceCtx = .{
        .base_snapshot = try db.serializeToBytes(sa),
        .project = project_id,
        .owner_pub = owner_kp.public_key.toBytes(),
        .main_head_cid = main_cid,
        .secret_head_cid = secret_cid,
        .secret_head_hex = secret_hex,
        .main_head_hex = main_hex,
        .atk_bundle = atk_bundle,
        .atk_bundle_head = atk_head,
        .steal_bundle = steal_bundle,
        .steal_bundle_head = steal_head,
        .attacker_creds = .{
            try makeCreds(outsider_kp, dev_normal, 2_000_000_000),
            try makeCreds(revoked_kp, dev_revoked, 2_000_000_000),
            try makeCreds(owner_kp, dev_normal, 1_700_000_000), // expired owner device!
            try makeCreds(reader_kp, dev_normal, 2_000_000_000),
            try makeCreds(contrib_kp, dev_normal, 2_000_000_000),
            try makeCreds(seed_kp, dev_normal, 2_000_000_000),
        },
    };

    const s_fetch_secret = "\x04\x00\x01\x01\x11\x22";
    const s_pub_main = "\x04\x01\x00\x00\x33\x44";
    const s_steal = "\x04\x02\x03\x01\x55\x66";
    const s_rpc_fence = "\x04\x03\x02\x00\x77\x88{\"action\":\"handover_fence\"}";
    const s_rpc_merge = try std.fmt.allocPrint(sa, "\x04\x03\x02\x00\x99\xaa{{\"action\":\"proposal_open\",\"id\":\"p1\",\"source\":\"proposals/atk\",\"target\":\"main\",\"head\":\"{s}\",\"base\":\"{s}\",\"title\":\"x\"}}", .{ secret_hex, main_hex });

    const seeds = [_][]const u8{
        try packSmithSlice(sa, s_fetch_secret),
        try packSmithSlice(sa, s_pub_main),
        try packSmithSlice(sa, s_steal),
        try packSmithSlice(sa, s_rpc_fence),
        try packSmithSlice(sa, s_rpc_merge),
    };
    try std.testing.fuzz(nctx, fuzzOneAttackerNonInterference, .{ .corpus = &seeds });
}
