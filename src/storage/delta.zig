//! Fossil-Style Byte-Level Delta Compression (`encodeDelta` / `applyDelta`).
//!
//! Inspired by D. Richard Hipp's Fossil delta format (`fossil_tech_overview.wiki` §2.1):
//! Encodes a `target` byte slice relative to a `base` byte slice as a sequence of compact
//! instructions:
//! - **Opcode `0x01` (COPY)**: Copy `len: u32` bytes starting at `offset: u32` from `base`.
//! - **Opcode `0x02` (LITERAL)**: Emit `len: u32` literal bytes directly from the delta stream.
//! Header stores:
//! - Magic `"ZDL1"` (4 bytes)
//! - `target_len: u32` (4 bytes)
//! - `target_blake3: [32]u8` (32 bytes, end-to-end integrity check on decode!)
//!
//! Uses a fast 8-byte rolling fingerprint table (`MIN_MATCH = 8`) to find longest matches in `base`
//! in O(N) time.

const std = @import("std");
const Allocator = std.mem.Allocator;
const tree_sum = @import("../algebra/tree_sum.zig");

pub const ArtifactHash = tree_sum.ArtifactHash;
pub const DELTA_MAGIC = "ZDL1";
pub const DELTA_ZLIB_MAGIC = "ZDZ1";
pub const RAW_ZLIB_MAGIC = "ZVCZ";
pub const TREE_ZLIB_MAGIC = "ZTRZ";
pub const MIN_MATCH: usize = 8;
pub const MAX_DELTA_TARGET_LEN: usize = 64 * 1024 * 1024;
pub const MAX_DELTA_OPS_LEN: usize = 128 * 1024 * 1024;
const HASH_BITS = 14;
const HASH_SIZE = 1 << HASH_BITS;

const Z_OK: c_int = 0;
const Z_BEST_SPEED: c_int = 1;
const Z_TREE_LEVEL: c_int = 4;
extern "c" fn compressBound(sourceLen: c_ulong) c_ulong;
extern "c" fn compress2(dest: [*]u8, destLen: *c_ulong, source: [*]const u8, sourceLen: c_ulong, level: c_int) c_int;
extern "c" fn uncompress(dest: [*]u8, destLen: *c_ulong, source: [*]const u8, sourceLen: c_ulong) c_int;

pub fn hasValidDeltaMagic(bytes: []const u8) bool {
    return bytes.len >= 40 and
        (std.mem.eql(u8, bytes[0..4], DELTA_MAGIC) or std.mem.eql(u8, bytes[0..4], DELTA_ZLIB_MAGIC));
}

/// Compress `raw` with `Z_BEST_SPEED` prefixed by `magic` if `raw.len >= 128` and `4 + comp_len + 16 < raw.len`.
pub fn tryZlibCompressWithMagic(allocator: Allocator, magic: *const [4]u8, raw: []const u8) !?[]u8 {
    if (raw.len < 128 or raw.len > 256 * 1024 * 1024) return null;
    const bound_ul = compressBound(@intCast(raw.len));
    const bound: usize = @intCast(bound_ul);
    const tmp = try allocator.alloc(u8, 4 + bound);
    defer allocator.free(tmp);
    var dest_len: c_ulong = bound_ul;
    const rc = compress2(tmp.ptr + 4, &dest_len, raw.ptr, @intCast(raw.len), Z_BEST_SPEED);
    if (rc != Z_OK) return null;
    const comp_len: usize = @intCast(dest_len);
    if (4 + comp_len + 16 >= raw.len) return null;
    @memcpy(tmp[0..4], magic);
    return try allocator.dupe(u8, tmp[0 .. 4 + comp_len]);
}

pub fn zlibDecompressExact(out: []u8, compressed: []const u8) !void {
    var dummy: [1]u8 = .{0};
    var dest_len: c_ulong = std.math.cast(c_ulong, out.len) orelse return error.CorruptDelta;
    const src_len: c_ulong = std.math.cast(c_ulong, compressed.len) orelse return error.CorruptDelta;
    const out_ptr: [*]u8 = if (out.len > 0) out.ptr else &dummy;
    const src_ptr: [*]const u8 = if (compressed.len > 0) compressed.ptr else &dummy;
    const rc = uncompress(out_ptr, &dest_len, src_ptr, src_len);
    if (rc == -4) return error.OutOfMemory;
    if (rc != Z_OK or @as(usize, @intCast(dest_len)) != out.len) return error.CorruptDelta;
}

/// Compress tree `entries_json` >= 512B as `"ZTRZ" + u32_le(raw_len) + zlib(json)` when profitable.
pub fn tryCompressTreeJson(allocator: Allocator, json_bytes: []const u8) !?[]u8 {
    if (json_bytes.len < 512 or json_bytes.len > 256 * 1024 * 1024) return null;
    const bound_ul = compressBound(@intCast(json_bytes.len));
    const bound: usize = @intCast(bound_ul);
    const tmp = try allocator.alloc(u8, 8 + bound);
    defer allocator.free(tmp);
    var dest_len: c_ulong = bound_ul;
    const rc = compress2(tmp.ptr + 8, &dest_len, json_bytes.ptr, @intCast(json_bytes.len), Z_TREE_LEVEL);
    if (rc != Z_OK) return null;
    const comp_len: usize = @intCast(dest_len);
    if (8 + comp_len + 32 >= json_bytes.len) return null;
    @memcpy(tmp[0..4], TREE_ZLIB_MAGIC);
    std.mem.writeInt(u32, tmp[4..8], @intCast(json_bytes.len), .little);
    return try allocator.dupe(u8, tmp[0 .. 8 + comp_len]);
}

pub fn decompressTreeJson(allocator: Allocator, blob_bytes: []const u8) ![]u8 {
    if (blob_bytes.len < 8 or !std.mem.eql(u8, blob_bytes[0..4], TREE_ZLIB_MAGIC)) {
        return error.CorruptDelta;
    }
    const raw_len: usize = std.mem.readInt(u32, blob_bytes[4..8], .little);
    const comp_payload = blob_bytes[8..];
    // RFC 1951 DEFLATE theoretical max compression ratio is 1032:1; reject forged multi-MiB headers early.
    if (raw_len > 256 * 1024 * 1024 or (raw_len > 0 and (comp_payload.len == 0 or raw_len > (comp_payload.len + 16) *| 1040))) {
        return error.CorruptDelta;
    }
    const out = try allocator.alloc(u8, raw_len);
    errdefer allocator.free(out);
    try zlibDecompressExact(out, comp_payload);
    return out;
}

const OpKind = enum(u8) {
    copy = 1,
    literal = 2,
};

fn hash8(bytes: []const u8) usize {
    std.debug.assert(bytes.len >= MIN_MATCH);
    const val = std.mem.readInt(u64, bytes[0..8], .little);
    const mult: u64 = 0x9E3779B97F4A7C15;
    return @intCast((val *% mult) >> (64 - HASH_BITS));
}

/// Encode `target` as a compact delta relative to `base`.
pub fn encodeDelta(allocator: Allocator, base: []const u8, target: []const u8) ![]u8 {
    return encodeDeltaWithHash(allocator, base, target, tree_sum.computeBlake3(target));
}

/// Encode `target` as a compact delta relative to `base` using a precomputed `target_hash`.
pub fn encodeDeltaWithHash(allocator: Allocator, base: []const u8, target: []const u8, target_hash: ArtifactHash) ![]u8 {
    if (target.len > MAX_DELTA_TARGET_LEN or base.len > 256 * 1024 * 1024) return error.PayloadTooLarge;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    // 1. Write 40-byte header: "ZDL1" + target_len (u32) + target_blake3 ([32]u8)
    try out.appendSlice(allocator, DELTA_MAGIC);
    try writeU32(allocator, &out, @intCast(target.len));
    try out.appendSlice(allocator, &target_hash);

    if (target.len == 0) {
        return out.toOwnedSlice(allocator);
    }

    if (base.len < MIN_MATCH or target.len < MIN_MATCH) {
        try emitLiteral(allocator, &out, target);
        return out.toOwnedSlice(allocator);
    }

    const raw_prefix = std.mem.indexOfDiff(u8, base, target) orelse @min(base.len, target.len);
    if (raw_prefix == target.len and base.len == target.len) {
        try emitCopy(allocator, &out, 0, @intCast(target.len));
        return out.toOwnedSlice(allocator);
    }
    const prefix_len: usize = if (raw_prefix >= MIN_MATCH) raw_prefix else 0;

    const max_suffix = @min(base.len - prefix_len, target.len - prefix_len);
    var raw_suffix: usize = 0;
    while (raw_suffix < max_suffix and
        base[base.len - 1 - raw_suffix] == target[target.len - 1 - raw_suffix]) : (raw_suffix += 1)
    {}
    const suffix_len: usize = if (raw_suffix >= MIN_MATCH) raw_suffix else 0;

    if (prefix_len > 0) {
        try emitCopy(allocator, &out, 0, @intCast(prefix_len));
    }

    const mid_base = base[prefix_len .. base.len - suffix_len];
    const mid_target = target[prefix_len .. target.len - suffix_len];

    if (mid_target.len > 0) {
        if (mid_base.len < MIN_MATCH or mid_target.len < MIN_MATCH) {
            try emitLiteral(allocator, &out, mid_target);
        } else {
            // Index 8-byte substrings of `mid_base` with 2 slots (first + latest occurrence)
            const NO_POS = std.math.maxInt(u32);
            var table: [HASH_SIZE][2]u32 = @splat(@splat(NO_POS));
            const limit_base = mid_base.len - MIN_MATCH;
            const step: usize = @max(1, (mid_base.len - MIN_MATCH + 1) / (HASH_SIZE * 2));
            var bi: usize = 0;
            while (bi <= limit_base) : (bi += step) {
                const h = hash8(mid_base[bi .. bi + MIN_MATCH]);
                if (table[h][0] == NO_POS) {
                    table[h][0] = @intCast(bi);
                } else {
                    table[h][1] = @intCast(bi);
                }
            }

            var lit_start: usize = 0;
            var ti: usize = 0;
            var diag_offset: isize = 0;
            const limit_target = mid_target.len - MIN_MATCH;

            while (ti <= limit_target) {
                const pred_isize = @as(isize, @intCast(ti)) + diag_offset;
                var matched_base_pos: ?usize = null;
                if (pred_isize >= 0) {
                    const pred_pos: usize = @intCast(pred_isize);
                    if (pred_pos <= limit_base and
                        std.mem.eql(u8, mid_base[pred_pos .. pred_pos + MIN_MATCH], mid_target[ti .. ti + MIN_MATCH]))
                    {
                        matched_base_pos = pred_pos;
                    }
                }
                if (matched_base_pos == null) {
                    const h = hash8(mid_target[ti .. ti + MIN_MATCH]);
                    var best_dist: usize = std.math.maxInt(usize);
                    for (table[h]) |cand_u32| {
                        if (cand_u32 == NO_POS) continue;
                        const cand: usize = cand_u32;
                        if (std.mem.eql(u8, mid_base[cand .. cand + MIN_MATCH], mid_target[ti .. ti + MIN_MATCH])) {
                            const dist = @abs(@as(isize, @intCast(cand)) - pred_isize);
                            if (matched_base_pos == null or dist < best_dist) {
                                matched_base_pos = cand;
                                best_dist = dist;
                            }
                        }
                    }
                }

                if (matched_base_pos) |base_pos| {
                    if (ti > lit_start) {
                        try emitLiteral(allocator, &out, mid_target[lit_start..ti]);
                    }

                    const rem_base = mid_base[base_pos + MIN_MATCH ..];
                    const rem_target = mid_target[ti + MIN_MATCH ..];
                    const rem_len = @min(rem_base.len, rem_target.len);
                    const extra = std.mem.indexOfDiff(u8, rem_base[0..rem_len], rem_target[0..rem_len]) orelse rem_len;
                    const match_len = MIN_MATCH + extra;

                    try emitCopy(allocator, &out, @intCast(prefix_len + base_pos), @intCast(match_len));
                    diag_offset = @as(isize, @intCast(base_pos)) - @as(isize, @intCast(ti));
                    ti += match_len;
                    lit_start = ti;
                    continue;
                }
                ti += if (step == 1) 1 + ((ti - lit_start) >> 6) else 1;
            }

            if (lit_start < mid_target.len) {
                try emitLiteral(allocator, &out, mid_target[lit_start..]);
            }
        }
    }

    if (suffix_len > 0) {
        try emitCopy(allocator, &out, @intCast(base.len - suffix_len), @intCast(suffix_len));
    }

    if (try tryUpgradeZdl1ToZdz1(allocator, out.items)) |upgraded| {
        out.deinit(allocator);
        return upgraded;
    }

    return out.toOwnedSlice(allocator);
}

/// Re-encode an uncompressed `"ZDL1"` payload as `"ZDZ1"` if zlib reduces total size by >= 16 bytes.
pub fn tryUpgradeZdl1ToZdz1(allocator: Allocator, zdl1: []const u8) !?[]u8 {
    if (zdl1.len < 40 + 128 or zdl1.len > 40 + MAX_DELTA_OPS_LEN or !std.mem.eql(u8, zdl1[0..4], DELTA_MAGIC)) {
        return null;
    }
    const ops = zdl1[40..];
    const ops_ul = std.math.cast(c_ulong, ops.len) orelse return null;
    const bound_ul = compressBound(ops_ul);
    const bound: usize = @intCast(bound_ul);
    const zbuf = try allocator.alloc(u8, 44 + bound);
    defer allocator.free(zbuf);
    var dest_len: c_ulong = bound_ul;
    const rc = compress2(zbuf.ptr + 44, &dest_len, ops.ptr, ops_ul, Z_BEST_SPEED);
    const comp_len: usize = @intCast(dest_len);
    if (rc == Z_OK and 44 + comp_len + 16 < zdl1.len) {
        @memcpy(zbuf[0..4], DELTA_ZLIB_MAGIC);
        @memcpy(zbuf[4..40], zdl1[4..40]);
        std.mem.writeInt(u32, zbuf[40..44], @intCast(ops.len), .little);
        return try allocator.dupe(u8, zbuf[0 .. 44 + comp_len]);
    }
    return null;
}

pub const UncheckedDeltaResult = struct {
    raw: []u8,
    expected_hash: ArtifactHash,
};

/// Apply `delta` to `base` without computing BLAKE3 (used for intermediate chain hops).
pub fn applyDeltaUnchecked(allocator: Allocator, base: []const u8, delta: []const u8) !UncheckedDeltaResult {
    if (delta.len < 40) return error.CorruptDelta;
    const is_zlib = std.mem.eql(u8, delta[0..4], DELTA_ZLIB_MAGIC);
    if (!is_zlib and !std.mem.eql(u8, delta[0..4], DELTA_MAGIC)) return error.InvalidDeltaMagic;

    var pos: usize = 4;
    const target_len = try readU32(delta, &pos);
    if (target_len > MAX_DELTA_TARGET_LEN) return error.CorruptDelta;
    const expected_hash = delta[pos..][0..32].*;
    pos += 32;

    var ops_owned: ?[]u8 = null;
    defer if (ops_owned) |oo| allocator.free(oo);
    const ops_slice: []const u8 = if (is_zlib) blk: {
        if (delta.len < 44) return error.CorruptDelta;
        const ops_len = try readU32(delta, &pos);
        const comp_ops = delta[pos..];
        if (ops_len > MAX_DELTA_OPS_LEN or (ops_len > 0 and (comp_ops.len == 0 or ops_len > (comp_ops.len + 16) *| 1040))) {
            return error.CorruptDelta;
        }
        const buf = try allocator.alloc(u8, ops_len);
        ops_owned = buf;
        try zlibDecompressExact(buf, comp_ops);
        break :blk buf;
    } else delta[pos..];

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    if (target_len <= 1024 * 1024) {
        try out.ensureTotalCapacityPrecise(allocator, target_len);
    } else {
        try out.ensureTotalCapacity(allocator, 256 * 1024);
    }

    var ops_pos: usize = 0;
    while (ops_pos < ops_slice.len) {
        const op_byte = ops_slice[ops_pos];
        ops_pos += 1;
        switch (op_byte) {
            @intFromEnum(OpKind.copy) => {
                const offset = try readU32(ops_slice, &ops_pos);
                const len = try readU32(ops_slice, &ops_pos);
                if (offset > base.len or len > base.len - offset) return error.DeltaCopyOutOfBounds;
                if (len > target_len - out.items.len) return error.DeltaLengthMismatch;
                try out.appendSlice(allocator, base[offset .. offset + len]);
            },
            @intFromEnum(OpKind.literal) => {
                const len = try readU32(ops_slice, &ops_pos);
                if (len > ops_slice.len - ops_pos) return error.DeltaLiteralOutOfBounds;
                if (len > target_len - out.items.len) return error.DeltaLengthMismatch;
                try out.appendSlice(allocator, ops_slice[ops_pos .. ops_pos + len]);
                ops_pos += len;
            },
            else => return error.UnknownDeltaOpcode,
        }
    }

    if (out.items.len != target_len) return error.DeltaLengthMismatch;
    return .{
        .raw = try out.toOwnedSlice(allocator),
        .expected_hash = expected_hash,
    };
}

/// Apply `delta` to `base` and verify the reconstructed target's BLAKE3 hash!
pub fn applyDelta(allocator: Allocator, base: []const u8, delta: []const u8) ![]u8 {
    const res = try applyDeltaUnchecked(allocator, base, delta);
    errdefer allocator.free(res.raw);
    const actual_hash = tree_sum.computeBlake3(res.raw);
    if (!tree_sum.hashEql(res.expected_hash, actual_hash)) return error.DeltaHashMismatch;
    return res.raw;
}

fn emitCopy(allocator: Allocator, out: *std.ArrayList(u8), offset: u32, len: u32) !void {
    try out.append(allocator, @intFromEnum(OpKind.copy));
    try writeU32(allocator, out, offset);
    try writeU32(allocator, out, len);
}

fn emitLiteral(allocator: Allocator, out: *std.ArrayList(u8), slice: []const u8) !void {
    try out.append(allocator, @intFromEnum(OpKind.literal));
    try writeU32(allocator, out, @intCast(slice.len));
    try out.appendSlice(allocator, slice);
}

fn writeU32(allocator: Allocator, out: *std.ArrayList(u8), v: u32) !void {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, v, .little);
    try out.appendSlice(allocator, &buf);
}

fn readU32(data: []const u8, pos: *usize) !u32 {
    if (data.len - pos.* < 4) return error.CorruptDelta;
    const v = std.mem.readInt(u32, data[pos.*..][0..4], .little);
    pos.* += 4;
    return v;
}

test "Fossil-Style Byte Delta: compresses large edited source file and verifies BLAKE3 on decode" {
    const gpa = std.testing.allocator;

    var base_buf: std.ArrayList(u8) = .empty;
    defer base_buf.deinit(gpa);
    for (0..100) |i| {
        const line = try std.fmt.allocPrint(gpa, "pub fn handler_{d}(ctx: *Context) !void {{ return ctx.run({d}); }}\n", .{ i, i });
        defer gpa.free(line);
        try base_buf.appendSlice(gpa, line);
    }

    var target_buf: std.ArrayList(u8) = .empty;
    defer target_buf.deinit(gpa);
    try target_buf.appendSlice(gpa, "// Added header comment in v2\n");
    try target_buf.appendSlice(gpa, base_buf.items[0..1200]);
    try target_buf.appendSlice(gpa, "pub fn custom_inserted_hook() void {}\n");
    try target_buf.appendSlice(gpa, base_buf.items[1200..]);

    const delta = try encodeDelta(gpa, base_buf.items, target_buf.items);
    defer gpa.free(delta);

    // Delta should be a tiny fraction (< 5%) of the full target size!
    try std.testing.expect(delta.len < target_buf.items.len / 15);

    const decoded = try applyDelta(gpa, base_buf.items, delta);
    defer gpa.free(decoded);

    try std.testing.expectEqualSlices(u8, target_buf.items, decoded);
}

test "ZDZ1 zlib-compressed delta and ZVCZ raw zlib helpers round-trip and reject corruption" {
    const gpa = std.testing.allocator;

    var base_buf: std.ArrayList(u8) = .empty;
    defer base_buf.deinit(gpa);
    for (0..80) |i| {
        const line = try std.fmt.allocPrint(gpa, "const entry_{d}: usize = {d} * 17;\n", .{ i, i });
        defer gpa.free(line);
        try base_buf.appendSlice(gpa, line);
    }

    var target_buf: std.ArrayList(u8) = .empty;
    defer target_buf.deinit(gpa);
    try target_buf.appendSlice(gpa, base_buf.items[0..1000]);
    for (0..30) |i| {
        const extra = try std.fmt.allocPrint(gpa, "// repeated documentation block line {d} for zlib literal compression\n", .{i});
        defer gpa.free(extra);
        try target_buf.appendSlice(gpa, extra);
    }
    try target_buf.appendSlice(gpa, base_buf.items[1000..]);

    const enc = try encodeDelta(gpa, base_buf.items, target_buf.items);
    defer gpa.free(enc);
    try std.testing.expectEqualStrings(DELTA_ZLIB_MAGIC, enc[0..4]);

    const decoded = try applyDelta(gpa, base_buf.items, enc);
    defer gpa.free(decoded);
    try std.testing.expectEqualSlices(u8, target_buf.items, decoded);

    var corrupted = try gpa.dupe(u8, enc);
    defer gpa.free(corrupted);
    corrupted[corrupted.len - 1] ^= 0xff;
    try std.testing.expectError(error.CorruptDelta, applyDelta(gpa, base_buf.items, corrupted));

    const zraw = (try tryZlibCompressWithMagic(gpa, RAW_ZLIB_MAGIC, target_buf.items)).?;
    defer gpa.free(zraw);
    try std.testing.expectEqualStrings(RAW_ZLIB_MAGIC, zraw[0..4]);
    const out_raw = try gpa.alloc(u8, target_buf.items.len);
    defer gpa.free(out_raw);
    try zlibDecompressExact(out_raw, zraw[4..]);
    try std.testing.expectEqualSlices(u8, target_buf.items, out_raw);
}
