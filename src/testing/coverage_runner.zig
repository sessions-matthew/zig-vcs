//! Zig 0.17 SanitizerCoverage (`__sancov_cntrs` + `__sancov_pcs1`) + DWARF (`SelfInfo`)
//! test runner producing exact basic-block (branch), line, and function coverage reports
//! (terminal table + `.zig-cache/coverage/lcov.info` + `.zig-cache/coverage/coverage.json`).
const builtin = @import("builtin");
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const testing = std.testing;
const fuzz_abi = std.Build.abi.fuzz;

// Link-time stubs required by Zig's `libfuzzer.a` runtime when compiled with `.fuzz = true`.
export fn runner_test_run(_: u32) void {}
export fn runner_test_name(_: u32) fuzz_abi.Slice {
    return .fromSlice("");
}
export fn runner_broadcast_input(_: u32, _: fuzz_abi.Slice) void {}
export fn runner_start_input_poller() void {}
export fn runner_stop_input_poller() void {}
export fn runner_futex_wait(_: *const u32, _: u32) bool {
    return true;
}
export fn runner_futex_wake(_: *const u32, _: u32) void {}

pub const panic = std.debug.FullPanic(onRunnerPanic);

var fuzz_max_runs: u64 = 0;
var fuzz_max_ms: u64 = 0;
var fuzz_corpus_root: []const u8 = ".zig-cache/fuzz-corpus";
var fuzz_crash_root: []const u8 = ".zig-cache/fuzz-crashes";
var current_test_label: []const u8 = "unknown";
var current_init_args: std.process.Args = undefined;
var current_init_environ: std.process.Environ = undefined;

var live_sancov_counters: []u8 = &.{};
var cumulative_sancov_counters: []u8 = &.{};

var in_flight_active: bool = false;
var in_flight_buf: [65536]u8 = undefined;
var in_flight_len: usize = 0;

const FuzzTargetStat = struct {
    name: []const u8,
    runs: u64,
    elapsed_ms: u64,
    seed_edges: u32,
    final_edges: u32,
    features: u32,
    seed_corpus: u32,
    final_corpus: u32,
};

var fuzz_stats: std.ArrayList(FuzzTargetStat) = .empty;

const fuzz_dictionary = [_][]const u8{
    "ZVCOBJ02",
    "ZVCP\x03\x00",
    "ZVCOPEN3",
    "ZVCGRT01",
    "ZVCDEV01",
    "ZVCAUT02",
    "ZDL1",
    "ZDZ1",
    "ZVCZ",
    "ZTRZ",
    "ZIGVCS02",
    "zigvcs://",
    "<<<<<<< ",
    "||||||| ",
    "=======\n",
    ">>>>>>> ",
    "# zig-vcs-conflict ",
    "commit refs/heads/",
    "commit refs/tags/",
    "mark :1\n",
    "data 0\n",
    "from :1\n",
    "merge :2\n",
    "deleteall\n",
    "M 100644 :1 ",
    "M 100755 :1 ",
    "M 120000 :1 ",
    "D ",
    "reset refs/heads/",
    ".vcs",
    ".VCS",
    ".git",
    ".vcs-link",
    "../",
    "/**/",
    "\"terms\":",
    "\"hex\":\"",
    "\"branches\":",
    "proposals/",
};

const interesting_u32 = [_]u32{
    0,          1,          2,          7,          8,          16,
    32,         64,         127,        128,        255,        256,
    511,        512,        1000,       1001,       4095,       4096,
    65535,      65536,      0x7fff_ffff, 0x8000_0000, 0xffff_fffe, 0xffff_ffff,
};

fn monotonicNs() u64 {
    @disableInstrumentation();
    var ts: std.posix.timespec = undefined;
    switch (std.posix.errno(std.posix.system.clock_gettime(.MONOTONIC, &ts))) {
        .SUCCESS => return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec)),
        else => return 0,
    }
}

fn sanitizeLabelAlloc(gpa: Allocator, label: []const u8) ![]u8 {
    @disableInstrumentation();
    const out = try gpa.alloc(u8, label.len);
    for (label, out) |ch, *dst| {
        dst.* = if (std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_' or ch == '.') ch else '_';
    }
    return out;
}

fn saveCrashReproducer(reason: []const u8, smith_bytes: []const u8) void {
    @disableInstrumentation();
    const gpa = std.heap.page_allocator;
    Io.Dir.cwd().createDirPath(runner_io, fuzz_crash_root) catch return;
    const raw_payload = if (smith_bytes.len >= 4) smith_bytes[4..] else smith_bytes;
    var digest: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(raw_payload, &digest, .{});
    const hex_digest = std.fmt.bytesToHex(digest[0..8].*, .lower);
    const clean_name = sanitizeLabelAlloc(gpa, current_test_label) catch return;
    defer gpa.free(clean_name);
    const path = std.fmt.allocPrint(gpa, "{s}/{s}-{s}.bin", .{ fuzz_crash_root, clean_name, hex_digest }) catch return;
    defer gpa.free(path);
    if (Io.Dir.cwd().createFile(runner_io, path, .{ .truncate = true })) |f| {
        defer f.close(runner_io);
        f.writeStreamingAll(runner_io, raw_payload) catch {};
    } else |_| {}
    std.debug.print("\n[FUZZ CRASH REPRODUCER] ({s}) saved {d} bytes -> {s}\n", .{ reason, raw_payload.len, path });
}

fn onRunnerPanic(msg: []const u8, first_trace_addr: ?usize) noreturn {
    @disableInstrumentation();
    if (in_flight_active) {
        in_flight_active = false;
        saveCrashReproducer(msg, in_flight_buf[0..in_flight_len]);
    }
    std.debug.defaultPanic(msg, first_trace_addr);
}

inline fn hitCountBucketMask(cnt: u8) u8 {
    @disableInstrumentation();
    return switch (cnt) {
        0 => 0,
        1 => 1 << 0,
        2 => 1 << 1,
        3 => 1 << 2,
        4...7 => 1 << 3,
        8...15 => 1 << 4,
        16...31 => 1 << 5,
        32...127 => 1 << 6,
        128...255 => 1 << 7,
    };
}

const ScanFeedback = struct {
    new_edges: u32 = 0,
    new_features: u32 = 0,
};

fn harvestRunFeedback(feature_map: []u8) ScanFeedback {
    @disableInstrumentation();
    var fb: ScanFeedback = .{};
    const n = live_sancov_counters.len;
    var i: usize = 0;
    while (i + 8 <= n) : (i += 8) {
        const word = std.mem.readInt(u64, live_sancov_counters[i..][0..8], .little);
        if (word == 0) continue;
        inline for (0..8) |k| {
            const c = live_sancov_counters[i + k];
            if (c != 0) {
                cumulative_sancov_counters[i + k] |= 1;
                const mask = hitCountBucketMask(c);
                const prev = feature_map[i + k];
                if ((prev & mask) != mask) {
                    if (prev == 0) fb.new_edges += 1;
                    fb.new_features += @popCount(mask & ~prev);
                    feature_map[i + k] = prev | mask;
                }
            }
        }
    }
    while (i < n) : (i += 1) {
        const c = live_sancov_counters[i];
        if (c != 0) {
            cumulative_sancov_counters[i] |= 1;
            const mask = hitCountBucketMask(c);
            const prev = feature_map[i];
            if ((prev & mask) != mask) {
                if (prev == 0) fb.new_edges += 1;
                fb.new_features += @popCount(mask & ~prev);
                feature_map[i] = prev | mask;
            }
        }
    }
    return fb;
}

const CorpusEntry = struct {
    payload: []u8,
    energy: u32 = 4,
};

fn mutatePayload(
    rng: std.Random,
    base: []const u8,
    corpus: []const CorpusEntry,
    out_buf: []u8,
) usize {
    @disableInstrumentation();
    const max_len: usize = @min(out_buf.len, 8192);
    var len: usize = @min(base.len, max_len);
    if (len > 0) @memcpy(out_buf[0..len], base[0..len]);

    // Stack 1..6 AFL++/libFuzzer havoc mutations per candidate
    const stacks: usize = rng.intRangeAtMost(usize, 1, 6);
    for (0..stacks) |_| {
        const op = rng.intRangeLessThan(u8, 0, 10);
        switch (op) {
            0 => { // Single-bit flip
                if (len == 0) {
                    out_buf[0] = rng.int(u8);
                    len = 1;
                } else {
                    const pos = rng.uintLessThan(usize, len);
                    out_buf[pos] ^= @as(u8, 1) << rng.int(u3);
                }
            },
            1 => { // Byte XOR / overwrite
                if (len > 0) {
                    const pos = rng.uintLessThan(usize, len);
                    out_buf[pos] = if (rng.boolean()) out_buf[pos] ^ 0xff else rng.int(u8);
                }
            },
            2 => { // u8 / u16 / u32 arithmetic delta (+/- 1..35)
                const delta_val: i32 = rng.intRangeAtMost(i32, 1, 35) * (if (rng.boolean()) @as(i32, 1) else -1);
                if (len >= 4 and rng.boolean()) {
                    const pos = rng.uintLessThan(usize, len - 3);
                    const cur = std.mem.readInt(u32, out_buf[pos..][0..4], .little);
                    const next: u32 = @bitCast(@as(i32, @bitCast(cur)) +% delta_val);
                    if (rng.boolean()) {
                        std.mem.writeInt(u32, out_buf[pos..][0..4], next, .little);
                    } else {
                        std.mem.writeInt(u32, out_buf[pos..][0..4], @byteSwap(next), .little);
                    }
                } else if (len >= 2 and rng.boolean()) {
                    const pos = rng.uintLessThan(usize, len - 1);
                    const cur = std.mem.readInt(u16, out_buf[pos..][0..2], .little);
                    const next: u16 = @bitCast(@as(i16, @bitCast(cur)) +% @as(i16, @intCast(delta_val)));
                    std.mem.writeInt(u16, out_buf[pos..][0..2], next, .little);
                } else if (len > 0) {
                    const pos = rng.uintLessThan(usize, len);
                    out_buf[pos] = @bitCast(@as(i8, @bitCast(out_buf[pos])) +% @as(i8, @intCast(delta_val)));
                }
            },
            3 => { // Interesting boundary integer overwrite
                const val = interesting_u32[rng.uintLessThan(usize, interesting_u32.len)];
                if (len >= 4 and rng.boolean()) {
                    const pos = rng.uintLessThan(usize, len - 3);
                    std.mem.writeInt(u32, out_buf[pos..][0..4], val, .little);
                } else if (len > 0) {
                    const pos = rng.uintLessThan(usize, len);
                    out_buf[pos] = @truncate(val);
                }
            },
            4, 5 => { // Dictionary token overwrite or insertion
                const tok = fuzz_dictionary[rng.uintLessThan(usize, fuzz_dictionary.len)];
                if (rng.boolean() and len >= tok.len) {
                    const pos = rng.uintLessThan(usize, len - tok.len + 1);
                    @memcpy(out_buf[pos .. pos + tok.len], tok);
                } else if (len + tok.len <= max_len) {
                    const pos = if (len == 0) 0 else rng.uintLessThan(usize, len + 1);
                    std.mem.copyBackwards(u8, out_buf[pos + tok.len .. len + tok.len], out_buf[pos..len]);
                    @memcpy(out_buf[pos .. pos + tok.len], tok);
                    len += tok.len;
                }
            },
            6 => { // Delete byte span
                if (len > 2) {
                    const del_len = rng.intRangeAtMost(usize, 1, @min(len - 1, 64));
                    const pos = rng.uintLessThan(usize, len - del_len + 1);
                    std.mem.copyForwards(u8, out_buf[pos .. len - del_len], out_buf[pos + del_len .. len]);
                    len -= del_len;
                }
            },
            7 => { // Duplicate / insert random span
                const ins_len = rng.intRangeAtMost(usize, 1, 48);
                if (len + ins_len <= max_len) {
                    const dst = if (len == 0) 0 else rng.uintLessThan(usize, len + 1);
                    if (len >= ins_len and rng.boolean()) {
                        const src = rng.uintLessThan(usize, len - ins_len + 1);
                        var tmp: [48]u8 = undefined;
                        @memcpy(tmp[0..ins_len], out_buf[src .. src + ins_len]);
                        std.mem.copyBackwards(u8, out_buf[dst + ins_len .. len + ins_len], out_buf[dst..len]);
                        @memcpy(out_buf[dst .. dst + ins_len], tmp[0..ins_len]);
                    } else {
                        std.mem.copyBackwards(u8, out_buf[dst + ins_len .. len + ins_len], out_buf[dst..len]);
                        const fill = rng.int(u8);
                        @memset(out_buf[dst .. dst + ins_len], fill);
                    }
                    len += ins_len;
                }
            },
            8 => { // Crossover / splice with another corpus entry
                if (corpus.len > 1 and len > 0) {
                    const donor = corpus[rng.uintLessThan(usize, corpus.len)].payload;
                    if (donor.len > 0) {
                        const split_a = rng.uintLessThan(usize, len);
                        const split_b = rng.uintLessThan(usize, donor.len);
                        const tail_len = @min(donor.len - split_b, max_len - split_a);
                        @memcpy(out_buf[split_a .. split_a + tail_len], donor[split_b .. split_b + tail_len]);
                        len = split_a + tail_len;
                    }
                }
            },
            else => { // ASCII digit / hex / newline perturbation for text protocols (JSON, fast-export, globs)
                if (len > 0) {
                    const pos = rng.uintLessThan(usize, len);
                    const chars = "019afAF\n\r:/.-_*![]\"{}";
                    out_buf[pos] = chars[rng.uintLessThan(usize, chars.len)];
                }
            },
        }
    }
    return len;
}

pub fn fuzz(
    context: anytype,
    comptime testOne: fn (context: @TypeOf(context), *std.testing.Smith) anyerror!void,
    options: testing.FuzzInputOptions,
) anyerror!void {
    @disableInstrumentation();
    if (fuzz_max_runs == 0 and fuzz_max_ms == 0) {
        for (options.corpus) |input| {
            var smith: testing.Smith = .{ .in = input };
            try testOne(context, &smith);
        }
        var smith: testing.Smith = .{ .in = "" };
        try testOne(context, &smith);

        // Replay persisted high-coverage corpus inputs discovered by `zig build fuzz-cov`!
        const gpa_replay = std.heap.page_allocator;
        if (sanitizeLabelAlloc(gpa_replay, current_test_label)) |clean_lbl| {
            defer gpa_replay.free(clean_lbl);
            if (std.fmt.allocPrint(gpa_replay, "{s}/{s}", .{ fuzz_corpus_root, clean_lbl })) |cdir_path| {
                defer gpa_replay.free(cdir_path);
                if (Io.Dir.cwd().openDir(runner_io, cdir_path, .{ .iterate = true })) |dir_val| {
                    var dir = dir_val;
                    defer dir.close(runner_io);
                    var it = dir.iterate();
                    while (it.next(runner_io) catch null) |ent| {
                        if (ent.kind != .file or !std.mem.endsWith(u8, ent.name, ".bin")) continue;
                        const raw = dir.readFileAlloc(runner_io, ent.name, gpa_replay, .limited(16384)) catch continue;
                        defer gpa_replay.free(raw);
                        const framed = gpa_replay.alloc(u8, 4 + raw.len) catch continue;
                        defer gpa_replay.free(framed);
                        std.mem.writeInt(u32, framed[0..4], @intCast(raw.len), .little);
                        @memcpy(framed[4..], raw);
                        var replay_smith: testing.Smith = .{ .in = framed };
                        try testOne(context, &replay_smith);
                    }
                } else |_| {}
            } else |_| {}
        } else |_| {}

        if (live_sancov_counters.len == cumulative_sancov_counters.len) {
            for (live_sancov_counters, cumulative_sancov_counters) |c, *cum| {
                if (c != 0) cum.* = 1;
            }
        }
        return;
    }

    const gpa = std.heap.page_allocator;
    const prev_alloc = testing.allocator_instance;
    const prev_io = testing.io_instance;
    defer {
        testing.allocator_instance = prev_alloc;
        testing.io_instance = prev_io;
    }

    const feature_map = try gpa.alloc(u8, live_sancov_counters.len);
    defer gpa.free(feature_map);
    @memset(feature_map, 0);

    var corpus: std.ArrayList(CorpusEntry) = .empty;
    defer {
        for (corpus.items) |item| gpa.free(item.payload);
        corpus.deinit(gpa);
    }

    const clean_label = try sanitizeLabelAlloc(gpa, current_test_label);
    defer gpa.free(clean_label);
    const target_corpus_dir = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ fuzz_corpus_root, clean_label });
    defer gpa.free(target_corpus_dir);
    Io.Dir.cwd().createDirPath(runner_io, target_corpus_dir) catch {};

    const execOne = struct {
        fn run(ctx: @TypeOf(context), smith_slice: []const u8) !void {
            @disableInstrumentation();
            @memset(live_sancov_counters, 0);
            const copy_len = @min(smith_slice.len, in_flight_buf.len);
            @memcpy(in_flight_buf[0..copy_len], smith_slice[0..copy_len]);
            in_flight_len = copy_len;
            in_flight_active = true;
            defer in_flight_active = false;

            testing.allocator_instance = .init(std.heap.page_allocator, .{
                .canary = 0xc3a701ba,
                .check_write_after_free = true,
            });
            testing.io_instance = .init(testing.allocator, .{
                .argv0 = .init(current_init_args),
                .environ = current_init_environ,
            });
            log_err_count = 0;

            var smith: testing.Smith = .{ .in = smith_slice };
            const call_res = testOne(ctx, &smith);
            testing.io_instance.deinit();
            const leaked = testing.allocator_instance.deinit() != 0;

            if (call_res) |_| {} else |err| switch (err) {
                error.SkipZigTest => return,
                else => {
                    saveCrashReproducer(@errorName(err), smith_slice);
                    return err;
                },
            }
            if (leaked) {
                saveCrashReproducer("MemoryLeak", smith_slice);
                return error.FuzzMemoryLeak;
            }
            if (log_err_count != 0) {
                saveCrashReproducer("UnexpectedErrorLog", smith_slice);
                return error.FuzzUnexpectedErrorLog;
            }
        }
    }.run;

    const start_ns = monotonicNs();
    var total_runs: u64 = 0;
    var total_edges: u32 = 0;
    var total_features: u32 = 0;

    // 1. Evaluate provided in-memory seed corpus
    for (options.corpus) |seed_smith| {
        const raw = if (seed_smith.len >= 4) seed_smith[4..] else seed_smith;
        var framed = try gpa.alloc(u8, 4 + raw.len);
        defer gpa.free(framed);
        std.mem.writeInt(u32, framed[0..4], @intCast(raw.len), .little);
        @memcpy(framed[4..], raw);

        try execOne(context, framed);
        total_runs += 1;
        const fb = harvestRunFeedback(feature_map);
        total_edges += fb.new_edges;
        total_features += fb.new_features;
        try corpus.append(gpa, .{ .payload = try gpa.dupe(u8, raw), .energy = 4 });
    }

    // 2. Load any previously persisted disk corpus entries for warm-start resumption
    if (Io.Dir.cwd().openDir(runner_io, target_corpus_dir, .{ .iterate = true })) |dir_val| {
        var dir = dir_val;
        defer dir.close(runner_io);
        var it = dir.iterate();
        while (it.next(runner_io) catch null) |ent| {
            if (ent.kind != .file or !std.mem.endsWith(u8, ent.name, ".bin")) continue;
            const raw = dir.readFileAlloc(runner_io, ent.name, gpa, .limited(16384)) catch continue;
            var framed = try gpa.alloc(u8, 4 + raw.len);
            defer gpa.free(framed);
            std.mem.writeInt(u32, framed[0..4], @intCast(raw.len), .little);
            @memcpy(framed[4..], raw);

            try execOne(context, framed);
            total_runs += 1;
            const fb = harvestRunFeedback(feature_map);
            total_edges += fb.new_edges;
            total_features += fb.new_features;
            if (fb.new_features > 0) {
                try corpus.append(gpa, .{ .payload = raw, .energy = 6 });
            } else {
                gpa.free(raw);
            }
        }
    } else |_| {}

    if (corpus.items.len == 0) {
        try corpus.append(gpa, .{ .payload = try gpa.dupe(u8, ""), .energy = 4 });
    }

    const seed_edges = total_edges;
    const seed_corpus_len: u32 = @intCast(corpus.items.len);

    // 3. Evolutionary SanitizerCoverage-guided mutation loop
    const seed_u64: u64 = (@as(u64, testing.random_seed) << 32) ^ std.hash.Wyhash.hash(0, current_test_label) ^ 0x9e3779b97f4a7c15;
    var prng = std.Random.DefaultPrng.init(seed_u64);
    const rng = prng.random();

    var smith_scratch: [4 + 8192]u8 = undefined;
    var cursor: usize = 0;
    const deadline_ns: u64 = if (fuzz_max_ms > 0) start_ns + fuzz_max_ms * 1_000_000 else std.math.maxInt(u64);
    const run_cap: u64 = if (fuzz_max_runs > 0) fuzz_max_runs else std.math.maxInt(u64);

    while (total_runs < run_cap) {
        if ((total_runs & 31) == 0 and monotonicNs() >= deadline_ns) break;

        const idx = cursor % corpus.items.len;
        cursor += 1;
        const parent_energy = corpus.items[idx].energy;
        var e_step: u32 = 0;
        while (e_step < parent_energy and total_runs < run_cap) : (e_step += 1) {
            if ((total_runs & 31) == 0 and monotonicNs() >= deadline_ns) break;

            const parent_slice = corpus.items[idx].payload;
            const mut_len = mutatePayload(rng, parent_slice, corpus.items, smith_scratch[4..]);
            std.mem.writeInt(u32, smith_scratch[0..4], @intCast(mut_len), .little);
            const candidate_smith = smith_scratch[0 .. 4 + mut_len];

            try execOne(context, candidate_smith);
            total_runs += 1;
            const fb = harvestRunFeedback(feature_map);
            if (fb.new_features > 0) {
                total_edges += fb.new_edges;
                total_features += fb.new_features;
                const saved = try gpa.dupe(u8, smith_scratch[4 .. 4 + mut_len]);
                const boost: u32 = if (fb.new_edges > 0) 12 else 6;
                try corpus.append(gpa, .{ .payload = saved, .energy = boost });
                // Jump cursor to explore freshly discovered branch immediately!
                cursor = corpus.items.len - 1;

                if (fb.new_edges > 0 and corpus.items.len <= 256) {
                    var digest: [32]u8 = undefined;
                    std.crypto.hash.Blake3.hash(saved, &digest, .{});
                    const hex8 = std.fmt.bytesToHex(digest[0..8].*, .lower);
                    if (std.fmt.allocPrint(gpa, "{s}/{s}.bin", .{ target_corpus_dir, hex8 })) |disk_p| {
                        defer gpa.free(disk_p);
                        if (Io.Dir.cwd().createFile(runner_io, disk_p, .{ .truncate = true })) |f| {
                            defer f.close(runner_io);
                            f.writeStreamingAll(runner_io, saved) catch {};
                        } else |_| {}
                    } else |_| {}
                }
            }
        }
        if (corpus.items[idx].energy > 2) corpus.items[idx].energy -= 1;
    }

    const elapsed_ns = monotonicNs() -| start_ns;
    const elapsed_ms: u64 = @max(1, elapsed_ns / 1_000_000);
    try fuzz_stats.append(gpa, .{
        .name = try gpa.dupe(u8, current_test_label),
        .runs = total_runs,
        .elapsed_ms = elapsed_ms,
        .seed_edges = seed_edges,
        .final_edges = total_edges,
        .features = total_features,
        .seed_corpus = seed_corpus_len,
        .final_corpus = @intCast(corpus.items.len),
    });
}

pub const std_options: std.Options = .{
    .logFn = log,
};

var log_err_count: usize = 0;
const runner_io: Io = Io.Threaded.global_single_threaded.io();

pub fn log(
    comptime message_level: std.log.Level,
    comptime scope: @EnumLiteral(),
    comptime format: []const u8,
    args: anytype,
) void {
    @disableInstrumentation();
    if (@intFromEnum(message_level) <= @intFromEnum(testing.log_level)) {
        if (message_level == .err) log_err_count += 1;
        const prefix2 = if (scope == .default) ": " else "(" ++ @tagName(scope) ++ "): ";
        std.debug.print("[" ++ message_level.asText() ++ "]" ++ prefix2 ++ format ++ "\n", args);
    }
}

const BlockStat = struct {
    total: u32 = 0,
    hit: u32 = 0,
};

const FuncStat = struct {
    name: []const u8,
    first_line: u32 = std.math.maxInt(u32),
    blocks_total: u32 = 0,
    blocks_hit: u32 = 0,
};

const FileCov = struct {
    rel_path: []const u8,
    is_test_harness: bool,
    blocks_total: u32 = 0,
    blocks_hit: u32 = 0,
    lines: std.AutoHashMapUnmanaged(u32, BlockStat) = .empty,
    funcs: std.StringHashMapUnmanaged(FuncStat) = .empty,

    fn deinit(self: *FileCov, gpa: Allocator) void {
        @disableInstrumentation();
        gpa.free(self.rel_path);
        self.lines.deinit(gpa);
        var fit = self.funcs.valueIterator();
        while (fit.next()) |fn_stat| gpa.free(fn_stat.name);
        self.funcs.deinit(gpa);
    }
};

fn isTestSymbol(sym_name: []const u8) bool {
    @disableInstrumentation();
    return std.mem.indexOf(u8, sym_name, ".test.") != null or
        std.mem.indexOf(u8, sym_name, ".decltest") != null or
        std.mem.startsWith(u8, sym_name, "test.");
}

fn extractWorkspaceSrcRel(file_path: []const u8) ?[]const u8 {
    @disableInstrumentation();
    if (std.mem.indexOf(u8, file_path, "/lib/zig/") != null) return null;
    if (std.mem.indexOf(u8, file_path, ".cache/zig") != null) return null;
    if (std.mem.indexOf(u8, file_path, ".zig-cache/") != null) return null;
    if (std.mem.startsWith(u8, file_path, "src/")) return file_path;
    var search_pos: usize = 0;
    var last_match: ?[]const u8 = null;
    while (std.mem.indexOfPos(u8, file_path, search_pos, "/src/")) |idx| {
        last_match = file_path[idx + 1 ..];
        search_pos = idx + 4;
    }
    return last_match;
}

pub fn main(init: std.process.Init.Minimal) void {
    @disableInstrumentation();
    runMain(init) catch |err| {
        std.debug.panic("coverage_runner failed: {t}", .{err});
    };
}

fn runMain(init: std.process.Init.Minimal) !void {
    @disableInstrumentation();
    const gpa = std.heap.page_allocator;
    const args = try init.args.toSlice(gpa);
    current_init_args = init.args;
    current_init_environ = init.environ;

    const ofmt = builtin.object_format;
    const section_start_prefix, const section_end_prefix = switch (ofmt) {
        .elf => .{ "__start_", "__stop_" },
        .macho => .{ "\x01section$start$__DATA$", "\x01section$end$__DATA$" },
        else => @compileError("coverage_runner requires Mach-O or ELF"),
    };
    const cntrs_start = @extern([*]u8, .{
        .name = section_start_prefix ++ "__sancov_cntrs",
        .linkage = .weak,
    }) orelse return error.MissingSanCovCounters;
    const cntrs_end = @extern([*]u8, .{
        .name = section_end_prefix ++ "__sancov_cntrs",
        .linkage = .weak,
    }) orelse return error.MissingSanCovCounters;
    live_sancov_counters = cntrs_start[0 .. @intFromPtr(cntrs_end) - @intFromPtr(cntrs_start)];
    cumulative_sancov_counters = try gpa.alloc(u8, live_sancov_counters.len);
    defer gpa.free(cumulative_sancov_counters);
    @memset(cumulative_sancov_counters, 0);

    var opt_filter: ?[]const u8 = null;
    var lcov_path: []const u8 = ".zig-cache/coverage/lcov.info";
    var json_path: []const u8 = ".zig-cache/coverage/coverage.json";
    var min_line_pct: f64 = 0.0;

    for (args[1..]) |arg| {
        if (std.mem.startsWith(u8, arg, "--filter=")) {
            opt_filter = arg["--filter=".len..];
        } else if (std.mem.startsWith(u8, arg, "--lcov=")) {
            lcov_path = arg["--lcov=".len..];
        } else if (std.mem.startsWith(u8, arg, "--json=")) {
            json_path = arg["--json=".len..];
        } else if (std.mem.startsWith(u8, arg, "--min-line-pct=")) {
            min_line_pct = try std.fmt.parseFloat(f64, arg["--min-line-pct=".len..]);
        } else if (std.mem.startsWith(u8, arg, "--seed=")) {
            testing.random_seed = try std.fmt.parseUnsigned(u32, arg["--seed=".len..], 0);
        } else if (std.mem.startsWith(u8, arg, "--fuzz-runs=")) {
            fuzz_max_runs = try std.fmt.parseUnsigned(u64, arg["--fuzz-runs=".len..], 0);
        } else if (std.mem.startsWith(u8, arg, "--fuzz-ms=")) {
            fuzz_max_ms = try std.fmt.parseUnsigned(u64, arg["--fuzz-ms=".len..], 0);
        } else if (std.mem.startsWith(u8, arg, "--corpus-dir=")) {
            fuzz_corpus_root = arg["--corpus-dir=".len..];
        }
    }

    const test_fn_list = builtin.test_functions;
    var ok_count: usize = 0;
    var skip_count: usize = 0;
    var fail_count: usize = 0;
    var leaks: usize = 0;

    std.debug.print("\n=== Zig-VCS Instrumented Test Execution ({d} registered tests) ===\n", .{test_fn_list.len});

    // Pass 0 runs `fork()` and `checkAllAllocationFailures` tests while the process is strictly
    // single-threaded (avoiding macOS `libsystem_trace` post-fork multithreaded crashes) and before
    // large tests fragment the process virtual address space.
    for (0..2) |pass| {
        for (test_fn_list, 0..) |test_fn, i| {
            if (opt_filter) |flt| {
                if (std.mem.indexOf(u8, test_fn.name, flt) == null) continue;
            }
            const is_early_isolated = std.mem.indexOf(u8, test_fn.name, "WAL recovers") != null or
                std.mem.indexOf(u8, test_fn.name, "allocation") != null or
                std.mem.indexOf(u8, test_fn.name, "OOM") != null;
            if ((pass == 0) != is_early_isolated) continue;

            current_test_label = test_fn.name;
            testing.allocator_instance = .init(std.heap.page_allocator, .{
                .canary = 0xc3a701ba,
                .check_write_after_free = true,
            });
            testing.io_instance = .init(testing.allocator, .{
                .argv0 = .init(init.args),
                .environ = init.environ,
            });
            testing.log_level = .warn;
            testing.environ = init.environ;

            if (test_fn.func()) |_| {
                ok_count += 1;
            } else |err| switch (err) {
                error.SkipZigTest => {
                    skip_count += 1;
                },
                else => {
                    fail_count += 1;
                    std.debug.print("FAIL [{d}/{d}] {s}: {t}\n", .{ i + 1, test_fn_list.len, test_fn.name, err });
                    if (@errorReturnTrace()) |trace| {
                        std.debug.dumpErrorReturnTrace(trace);
                    }
                },
            }

            testing.io_instance.deinit();
            if (testing.allocator_instance.deinit() != 0) {
                leaks += 1;
                std.debug.print("LEAK [{d}/{d}] {s}\n", .{ i + 1, test_fn_list.len, test_fn.name });
            }
            for (live_sancov_counters, cumulative_sancov_counters) |c, *cum| {
                if (c != 0) cum.* = 1;
            }
        }
    }

    std.debug.print("Tests complete: {d} passed, {d} skipped, {d} failed, {d} leaked (log_errs={d})\n", .{
        ok_count, skip_count, fail_count, leaks, log_err_count,
    });

    if (fuzz_stats.items.len > 0) {
        std.debug.print("\n=== SanitizerCoverage Evolutionary Fuzzing Telemetry ===\n", .{});
        std.debug.print("{s:<58} | {s:>8} | {s:>8} | {s:>19} | {s:>8} | {s:>11}\n", .{
            "Fuzz Target", "Runs", "Exec/s", "Edges (Seed->Final)", "Features", "Corpus",
        });
        std.debug.print("{s:-<58}-+-{s:-<8}-+-{s:-<8}-+-{s:-<19}-+-{s:-<8}-+-{s:-<11}\n", .{
            "", "", "", "", "", "",
        });
        var sum_runs: u64 = 0;
        var sum_ms: u64 = 0;
        var sum_new_edges: u64 = 0;
        var sum_corpus: u64 = 0;
        for (fuzz_stats.items) |st| {
            const short_name = if (std.mem.indexOf(u8, st.name, ".test.")) |idx| st.name[idx + 6 ..] else st.name;
            const disp = if (short_name.len > 58) short_name[0..58] else short_name;
            const exec_per_sec: u64 = (st.runs * 1000) / @max(@as(u64, 1), st.elapsed_ms);
            const gained = st.final_edges -| st.seed_edges;
            var edge_str_buf: [32]u8 = undefined;
            const edge_str = std.fmt.bufPrint(&edge_str_buf, "{d}->{d} (+{d})", .{ st.seed_edges, st.final_edges, gained }) catch "?";
            var corp_str_buf: [24]u8 = undefined;
            const corp_str = std.fmt.bufPrint(&corp_str_buf, "{d}->{d}", .{ st.seed_corpus, st.final_corpus }) catch "?";
            std.debug.print("{s:<58} | {d:>8} | {d:>8} | {s:>19} | {d:>8} | {s:>11}\n", .{
                disp, st.runs, exec_per_sec, edge_str, st.features, corp_str,
            });
            sum_runs += st.runs;
            sum_ms += st.elapsed_ms;
            sum_new_edges += gained;
            sum_corpus += st.final_corpus;
        }
        std.debug.print("{s:-<58}-+-{s:-<8}-+-{s:-<8}-+-{s:-<19}-+-{s:-<8}-+-{s:-<11}\n", .{
            "", "", "", "", "", "",
        });
        std.debug.print("TOTAL FUZZ CAMPAIGN: {d} executions in {d} ms ({d} exec/s), +{d} new edges discovered, {d} corpus inputs\n", .{
            sum_runs,
            sum_ms,
            (sum_runs * 1000) / @max(@as(u64, 1), sum_ms),
            sum_new_edges,
            sum_corpus,
        });
    }

    // Restore cumulative hit union into `live_sancov_counters` for DWARF coverage reporting
    @memcpy(live_sancov_counters, cumulative_sancov_counters);
    try harvestAndReportCoverage(gpa, lcov_path, json_path, min_line_pct);

    if (fail_count != 0 or leaks != 0 or log_err_count != 0) {
        std.process.exit(1);
    }
}

fn harvestAndReportCoverage(
    gpa: Allocator,
    lcov_path: []const u8,
    json_path: []const u8,
    min_line_pct: f64,
) !void {
    @disableInstrumentation();
    const ofmt = builtin.object_format;
    const section_start_prefix, const section_end_prefix = switch (ofmt) {
        .elf => .{ "__start_", "__stop_" },
        .macho => .{ "\x01section$start$__DATA$", "\x01section$end$__DATA$" },
        else => @compileError("coverage_runner requires Mach-O or ELF"),
    };

    const cntrs_start = @extern([*]const u8, .{
        .name = section_start_prefix ++ "__sancov_cntrs",
        .linkage = .weak,
    }) orelse return error.MissingSanCovCounters;
    const cntrs_end = @extern([*]const u8, .{
        .name = section_end_prefix ++ "__sancov_cntrs",
        .linkage = .weak,
    }) orelse return error.MissingSanCovCounters;
    const pc_counters = cntrs_start[0 .. @intFromPtr(cntrs_end) - @intFromPtr(cntrs_start)];

    const pcs_start = @extern([*]const usize, .{
        .name = section_start_prefix ++ "__sancov_pcs1",
        .linkage = .weak,
    }) orelse return error.MissingSanCovPcs;
    const pcs_end = @extern([*]const usize, .{
        .name = section_end_prefix ++ "__sancov_pcs1",
        .linkage = .weak,
    }) orelse return error.MissingSanCovPcs;
    const pcs = pcs_start[0 .. (@intFromPtr(pcs_end) - @intFromPtr(pcs_start)) / @sizeOf(usize)];

    const stride: usize = if (pcs.len == pc_counters.len) 1 else if (pcs.len == pc_counters.len * 2) 2 else return error.SanCovTableMismatch;

    const si = try std.debug.getSelfDebugInfo();

    var files: std.StringHashMapUnmanaged(FileCov) = .empty;
    defer {
        var it = files.valueIterator();
        while (it.next()) |fc| fc.deinit(gpa);
        files.deinit(gpa);
    }
    var verified_paths: std.StringHashMapUnmanaged(bool) = .empty;
    defer {
        var kit = verified_paths.keyIterator();
        while (kit.next()) |k| gpa.free(k.*);
        verified_paths.deinit(gpa);
    }

    var text_arena_inst = std.heap.ArenaAllocator.init(gpa);
    defer text_arena_inst.deinit();
    var syms: std.ArrayList(std.debug.Symbol) = .empty;
    defer syms.deinit(gpa);

    for (pc_counters, 0..) |cnt, idx| {
        const pc = pcs[idx * stride];
        if (pc <= 1) continue;

        defer _ = text_arena_inst.reset(.{ .retain_with_limit = 512 * 1024 });
        syms.clearRetainingCapacity();

        si.getSymbols(runner_io, gpa, text_arena_inst.allocator(), pc, false, &syms) catch continue;
        if (syms.items.len == 0) continue;
        const sym = syms.items[syms.items.len - 1];
        const loc = sym.source_location orelse continue;
        if (loc.line == 0 or loc.file_name.len == 0) continue;

        const fn_name = sym.name orelse "<anonymous>";
        if (isTestSymbol(fn_name)) continue;

        const rel = extractWorkspaceSrcRel(loc.file_name) orelse continue;
        if (std.mem.eql(u8, rel, "src/testing/coverage_runner.zig")) continue;

        const exists = if (verified_paths.get(rel)) |ok| ok else blk: {
            const ok = if (Io.Dir.cwd().access(runner_io, rel, .{})) |_| true else |_| false;
            const kdup = try gpa.dupe(u8, rel);
            try verified_paths.put(gpa, kdup, ok);
            break :blk ok;
        };
        if (!exists) continue;

        const gop = try files.getOrPut(gpa, rel);
        if (!gop.found_existing) {
            const rdup = try gpa.dupe(u8, rel);
            gop.key_ptr.* = rdup;
            gop.value_ptr.* = .{
                .rel_path = rdup,
                .is_test_harness = std.mem.startsWith(u8, rdup, "src/testing/") or
                    std.mem.endsWith(u8, rdup, "/tests.zig"),
            };
        }
        const fc = gop.value_ptr;
        const hit: u32 = @intFromBool(cnt != 0);
        fc.blocks_total += 1;
        fc.blocks_hit += hit;

        const line_u32: u32 = @intCast(@min(loc.line, std.math.maxInt(u32) - 1));
        const lgop = try fc.lines.getOrPut(gpa, line_u32);
        if (!lgop.found_existing) lgop.value_ptr.* = .{};
        lgop.value_ptr.total += 1;
        lgop.value_ptr.hit += hit;

        const fgop = try fc.funcs.getOrPut(gpa, fn_name);
        if (!fgop.found_existing) {
            const fdup = try gpa.dupe(u8, fn_name);
            fgop.key_ptr.* = fdup;
            fgop.value_ptr.* = .{ .name = fdup, .first_line = line_u32 };
        } else if (line_u32 < fgop.value_ptr.first_line) {
            fgop.value_ptr.first_line = line_u32;
        }
        fgop.value_ptr.blocks_total += 1;
        fgop.value_ptr.blocks_hit += hit;
    }

    var sorted_files: std.ArrayList(*FileCov) = .empty;
    defer sorted_files.deinit(gpa);
    var fit = files.valueIterator();
    while (fit.next()) |fc| try sorted_files.append(gpa, fc);

    std.mem.sort(*FileCov, sorted_files.items, {}, struct {
        fn lessThan(_: void, a: *FileCov, b: *FileCov) bool {
            @disableInstrumentation();
            if (a.is_test_harness != b.is_test_harness) return !a.is_test_harness;
            const pa = if (a.blocks_total == 0) 1.0 else @as(f64, @floatFromInt(a.blocks_hit)) / @as(f64, @floatFromInt(a.blocks_total));
            const pb = if (b.blocks_total == 0) 1.0 else @as(f64, @floatFromInt(b.blocks_hit)) / @as(f64, @floatFromInt(b.blocks_total));
            if (pa != pb) return pa < pb;
            return std.mem.order(u8, a.rel_path, b.rel_path) == .lt;
        }
    }.lessThan);

    var prod_blocks_total: u64 = 0;
    var prod_blocks_hit: u64 = 0;
    var prod_lines_total: u64 = 0;
    var prod_lines_hit: u64 = 0;
    var prod_funcs_total: u64 = 0;
    var prod_funcs_hit: u64 = 0;

    std.debug.print("\n=== Production Source Coverage (SanitizerCoverage Basic-Blocks, Lines & Functions) ===\n", .{});
    std.debug.print("{s:<38} | {s:>17} | {s:>17} | {s:>15}\n", .{
        "Module", "Blocks (Branch)", "Lines", "Functions",
    });
    std.debug.print("{s:-<38}-+-{s:-<17}-+-{s:-<17}-+-{s:-<15}\n", .{ "", "", "", "" });

    for (sorted_files.items) |fc| {
        if (fc.is_test_harness) continue;
        var l_tot: u32 = 0;
        var l_hit: u32 = 0;
        var lit = fc.lines.valueIterator();
        while (lit.next()) |ls| {
            l_tot += 1;
            if (ls.hit > 0) l_hit += 1;
        }
        var f_tot: u32 = 0;
        var f_hit: u32 = 0;
        var fnit = fc.funcs.valueIterator();
        while (fnit.next()) |fs| {
            f_tot += 1;
            if (fs.blocks_hit > 0) f_hit += 1;
        }

        prod_blocks_total += fc.blocks_total;
        prod_blocks_hit += fc.blocks_hit;
        prod_lines_total += l_tot;
        prod_lines_hit += l_hit;
        prod_funcs_total += f_tot;
        prod_funcs_hit += f_hit;

        const b_pct = if (fc.blocks_total == 0) 100.0 else (@as(f64, @floatFromInt(fc.blocks_hit)) * 100.0) / @as(f64, @floatFromInt(fc.blocks_total));
        const l_pct = if (l_tot == 0) 100.0 else (@as(f64, @floatFromInt(l_hit)) * 100.0) / @as(f64, @floatFromInt(l_tot));
        const f_pct = if (f_tot == 0) 100.0 else (@as(f64, @floatFromInt(f_hit)) * 100.0) / @as(f64, @floatFromInt(f_tot));

        std.debug.print("{s:<38} | {d:>5}/{d:<5} {d:>4.1}% | {d:>5}/{d:<5} {d:>4.1}% | {d:>3}/{d:<3} {d:>5.1}%\n", .{
            fc.rel_path,
            fc.blocks_hit,
            fc.blocks_total,
            b_pct,
            l_hit,
            l_tot,
            l_pct,
            f_hit,
            f_tot,
            f_pct,
        });
    }

    const tot_b_pct = if (prod_blocks_total == 0) 100.0 else (@as(f64, @floatFromInt(prod_blocks_hit)) * 100.0) / @as(f64, @floatFromInt(prod_blocks_total));
    const tot_l_pct = if (prod_lines_total == 0) 100.0 else (@as(f64, @floatFromInt(prod_lines_hit)) * 100.0) / @as(f64, @floatFromInt(prod_lines_total));
    const tot_f_pct = if (prod_funcs_total == 0) 100.0 else (@as(f64, @floatFromInt(prod_funcs_hit)) * 100.0) / @as(f64, @floatFromInt(prod_funcs_total));

    std.debug.print("{s:-<38}-+-{s:-<17}-+-{s:-<17}-+-{s:-<15}\n", .{ "", "", "", "" });
    std.debug.print("{s:<38} | {d:>5}/{d:<5} {d:>4.1}% | {d:>5}/{d:<5} {d:>4.1}% | {d:>3}/{d:<3} {d:>5.1}%\n\n", .{
        "TOTAL PRODUCTION (excl. tests)",
        prod_blocks_hit,
        prod_blocks_total,
        tot_b_pct,
        prod_lines_hit,
        prod_lines_total,
        tot_l_pct,
        prod_funcs_hit,
        prod_funcs_total,
        tot_f_pct,
    });

    try writeLcovAndJson(gpa, sorted_files.items, lcov_path, json_path, .{
        .blocks_hit = prod_blocks_hit,
        .blocks_total = prod_blocks_total,
        .lines_hit = prod_lines_hit,
        .lines_total = prod_lines_total,
        .funcs_hit = prod_funcs_hit,
        .funcs_total = prod_funcs_total,
    });
    std.debug.print("Wrote LCOV -> {s}\nWrote JSON -> {s}\n", .{ lcov_path, json_path });

    if (min_line_pct > 0.0 and tot_l_pct < min_line_pct) {
        std.debug.print("Coverage gate failed: line coverage {d:.2}% < required {d:.2}%\n", .{ tot_l_pct, min_line_pct });
        std.process.exit(2);
    }
}

const Totals = struct {
    blocks_hit: u64,
    blocks_total: u64,
    lines_hit: u64,
    lines_total: u64,
    funcs_hit: u64,
    funcs_total: u64,
};

fn writeLcovAndJson(
    gpa: Allocator,
    sorted_files: []const *FileCov,
    lcov_path: []const u8,
    json_path: []const u8,
    totals: Totals,
) !void {
    @disableInstrumentation();
    if (std.fs.path.dirname(lcov_path)) |dir| try Io.Dir.cwd().createDirPath(runner_io, dir);
    if (std.fs.path.dirname(json_path)) |dir| try Io.Dir.cwd().createDirPath(runner_io, dir);

    // 1. Write LCOV
    {
        const lf = try Io.Dir.cwd().createFile(runner_io, lcov_path, .{ .truncate = true });
        defer lf.close(runner_io);
        var buf: [8192]u8 = undefined;
        var fw = lf.writer(runner_io, &buf);
        const w = &fw.interface;

        var line_nums: std.ArrayList(u32) = .empty;
        defer line_nums.deinit(gpa);

        for (sorted_files) |fc| {
            if (fc.is_test_harness) continue;
            try w.print("TN:\nSF:{s}\n", .{fc.rel_path});

            var fn_hit: u32 = 0;
            var fnit = fc.funcs.valueIterator();
            while (fnit.next()) |fs| {
                try w.print("FN:{d},{s}\n", .{ fs.first_line, fs.name });
                try w.print("FNDA:{d},{s}\n", .{ @intFromBool(fs.blocks_hit > 0), fs.name });
                if (fs.blocks_hit > 0) fn_hit += 1;
            }
            try w.print("FNF:{d}\nFNH:{d}\n", .{ fc.funcs.count(), fn_hit });

            line_nums.clearRetainingCapacity();
            var lkit = fc.lines.keyIterator();
            while (lkit.next()) |ln| try line_nums.append(gpa, ln.*);
            std.mem.sort(u32, line_nums.items, {}, std.sort.asc(u32));

            var lh: u32 = 0;
            for (line_nums.items) |ln| {
                const st = fc.lines.get(ln).?;
                if (st.hit > 0) lh += 1;
                try w.print("DA:{d},{d}\n", .{ ln, st.hit });
            }
            try w.print("LF:{d}\nLH:{d}\nend_of_record\n", .{ line_nums.items.len, lh });
        }
        try w.flush();
    }

    // 2. Write detailed JSON with uncovered functions & uncovered line ranges per file
    {
        const jf = try Io.Dir.cwd().createFile(runner_io, json_path, .{ .truncate = true });
        defer jf.close(runner_io);
        var buf: [8192]u8 = undefined;
        var fw = jf.writer(runner_io, &buf);
        const w = &fw.interface;

        try w.print(
            "{{\"totals\":{{\"blocks_hit\":{d},\"blocks_total\":{d},\"lines_hit\":{d},\"lines_total\":{d},\"funcs_hit\":{d},\"funcs_total\":{d}}},\"files\":[",
            .{ totals.blocks_hit, totals.blocks_total, totals.lines_hit, totals.lines_total, totals.funcs_hit, totals.funcs_total },
        );

        var line_nums: std.ArrayList(u32) = .empty;
        defer line_nums.deinit(gpa);
        var uncov_fns: std.ArrayList(FuncStat) = .empty;
        defer uncov_fns.deinit(gpa);

        var first_file = true;
        for (sorted_files) |fc| {
            if (fc.is_test_harness) continue;
            if (!first_file) try w.writeAll(",");
            first_file = false;

            line_nums.clearRetainingCapacity();
            var lkit = fc.lines.keyIterator();
            while (lkit.next()) |ln| try line_nums.append(gpa, ln.*);
            std.mem.sort(u32, line_nums.items, {}, std.sort.asc(u32));

            var lh: u32 = 0;
            for (line_nums.items) |ln| {
                if (fc.lines.get(ln).?.hit > 0) lh += 1;
            }

            uncov_fns.clearRetainingCapacity();
            var fh: u32 = 0;
            var fnit = fc.funcs.valueIterator();
            while (fnit.next()) |fs| {
                if (fs.blocks_hit > 0) fh += 1 else try uncov_fns.append(gpa, fs.*);
            }
            std.mem.sort(FuncStat, uncov_fns.items, {}, struct {
                fn lt(_: void, a: FuncStat, b: FuncStat) bool {
                    @disableInstrumentation();
                    return a.first_line < b.first_line;
                }
            }.lt);

            try w.print(
                "\n  {{\"path\":\"{s}\",\"blocks_hit\":{d},\"blocks_total\":{d},\"lines_hit\":{d},\"lines_total\":{d},\"funcs_hit\":{d},\"funcs_total\":{d},\"uncovered_funcs\":[",
                .{ fc.rel_path, fc.blocks_hit, fc.blocks_total, lh, line_nums.items.len, fh, fc.funcs.count() },
            );
            for (uncov_fns.items, 0..) |ufs, ui| {
                if (ui > 0) try w.writeAll(",");
                try w.print("{{\"line\":{d},\"name\":{f}}}", .{ ufs.first_line, std.json.fmt(ufs.name, .{}) });
            }
            try w.writeAll("],\"uncovered_lines\":[");

            var range_start: ?u32 = null;
            var range_prev: u32 = 0;
            var wrote_range = false;
            for (line_nums.items) |ln| {
                const st = fc.lines.get(ln).?;
                if (st.hit == 0) {
                    if (range_start == null) {
                        range_start = ln;
                        range_prev = ln;
                    } else if (ln <= range_prev + 2) {
                        range_prev = ln;
                    } else {
                        if (wrote_range) try w.writeAll(",");
                        wrote_range = true;
                        if (range_start.? == range_prev) {
                            try w.print("\"{d}\"", .{range_start.?});
                        } else {
                            try w.print("\"{d}-{d}\"", .{ range_start.?, range_prev });
                        }
                        range_start = ln;
                        range_prev = ln;
                    }
                } else if (range_start) |rs| {
                    if (wrote_range) try w.writeAll(",");
                    wrote_range = true;
                    if (rs == range_prev) {
                        try w.print("\"{d}\"", .{rs});
                    } else {
                        try w.print("\"{d}-{d}\"", .{ rs, range_prev });
                    }
                    range_start = null;
                }
            }
            if (range_start) |rs| {
                if (wrote_range) try w.writeAll(",");
                if (rs == range_prev) {
                    try w.print("\"{d}\"", .{rs});
                } else {
                    try w.print("\"{d}-{d}\"", .{ rs, range_prev });
                }
            }
            try w.writeAll("]}");
        }
        try w.writeAll("\n]}\n");
        try w.flush();
    }
}
