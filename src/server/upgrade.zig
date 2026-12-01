//! Owner-authenticated remote server binary upgrade over Iroh QUIC.
//! Stages chunks in `<state_dir>/upgrades`, verifies BLAKE3 digest & target OS/arch,
//! smoke-tests `<staged> version` on a fresh inode before atomic swap, and triggers
//! an in-process `std.process.replace` (`execve`) restart once the RPC completes.
const std = @import("std");
const builtin = @import("builtin");
const p = @import("../p2p/protocol.zig");
const keys = @import("../p2p/cli.zig");
const client = @import("../p2p/client.zig");
const lifecycle = @import("../p2p/lifecycle.zig");
const collab_store = @import("../collab/store.zig");
const control = @import("control.zig");
const Registry = @import("registry.zig").Registry;
const progress = @import("../ui/progress.zig");
const A = std.mem.Allocator;

pub const max_upgrade_bytes: u64 = 128 * 1024 * 1024;
pub const chunk_size: usize = 2 * 1024 * 1024;
pub const upload_chunk_size: usize = 512 * 1024;

pub const BinaryTarget = struct {
    os: []const u8,
    arch: []const u8,
};

pub fn detectBinaryTarget(bytes: []const u8) !BinaryTarget {
    if (bytes.len < 64) return error.InvalidUpgradeBinary;
    const magic_le = std.mem.readInt(u32, bytes[0..4], .little);
    const magic_be = std.mem.readInt(u32, bytes[0..4], .big);

    // Mach-O 64-bit little-endian (macOS arm64 / x86_64)
    if (magic_le == 0xfeedfacf) {
        const cputype = std.mem.readInt(u32, bytes[4..8], .little);
        const arch = switch (cputype) {
            0x0100000c => "aarch64",
            0x01000007 => "x86_64",
            else => return error.InvalidUpgradeBinary,
        };
        return .{ .os = "macos", .arch = arch };
    }
    // Mach-O Universal / Fat binary (guard nfat_arch against Java .class files sharing 0xCAFEBABE)
    if (magic_be == 0xcafebabe or magic_be == 0xcafebabf) {
        const nfat = std.mem.readInt(u32, bytes[4..8], .big);
        if (nfat >= 1 and nfat <= 32) {
            return .{ .os = "macos", .arch = "universal" };
        }
    }
    // ELF 64-bit (Linux)
    if (std.mem.eql(u8, bytes[0..4], "\x7fELF") and bytes[4] == 2) {
        const machine: u16 = if (bytes[5] == 1)
            std.mem.readInt(u16, bytes[18..20], .little)
        else if (bytes[5] == 2)
            std.mem.readInt(u16, bytes[18..20], .big)
        else
            return error.InvalidUpgradeBinary;
        const arch = switch (machine) {
            183 => "aarch64",
            62 => "x86_64",
            243 => "riscv64",
            else => return error.InvalidUpgradeBinary,
        };
        return .{ .os = "linux", .arch = arch };
    }
    // PE 64-bit (Windows)
    if (bytes[0] == 'M' and bytes[1] == 'Z') {
        const pe_off = std.mem.readInt(u32, bytes[60..64], .little);
        if (pe_off <= bytes.len - 6 and std.mem.eql(u8, bytes[pe_off .. pe_off + 4], "PE\x00\x00")) {
            const machine = std.mem.readInt(u16, bytes[pe_off + 4 ..][0..2], .little);
            const arch = switch (machine) {
                0xaa64 => "aarch64",
                0x8664 => "x86_64",
                else => return error.InvalidUpgradeBinary,
            };
            return .{ .os = "windows", .arch = arch };
        }
    }
    return error.InvalidUpgradeBinary;
}

pub fn irohLibFilename(os_name: []const u8) []const u8 {
    if (std.mem.eql(u8, os_name, "macos")) return "libiroh_c_ffi.dylib";
    if (std.mem.eql(u8, os_name, "windows")) return "iroh_c_ffi.dll";
    return "libiroh_c_ffi.so";
}

fn validUpgradeId(id: []const u8) bool {
    if (id.len < 16 or id.len > 64) return false;
    for (id) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
    return true;
}

pub fn resolveServerExecutable(a: A, io: std.Io, state_dir: []const u8) ![]u8 {
    const override_path = try std.fs.path.join(a, &.{ state_dir, "server.exe" });
    defer a.free(override_path);
    if (std.Io.Dir.cwd().readFileAlloc(io, override_path, a, .limited(4096))) |raw| {
        defer a.free(raw);
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        if (trimmed.len != 0) return a.dupe(u8, trimmed);
    } else |err| switch (err) {
        error.FileNotFound, error.NotDir => {},
        else => return err,
    }
    const self_path = try std.process.executablePathAlloc(io, a);
    const del_suffix = " (deleted)";
    if (std.mem.endsWith(u8, self_path, del_suffix)) {
        const trimmed = try a.dupe(u8, self_path[0 .. self_path.len - del_suffix.len]);
        a.free(self_path);
        return trimmed;
    }
    return self_path;
}

pub fn hashFileHex(a: A, io: std.Io, path: []const u8) ![]u8 {
    const f = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer f.close(io);
    var hasher = std.crypto.hash.Blake3.init(.{});
    var buf: [65536]u8 = undefined;
    var offset: u64 = 0;
    while (true) {
        const n = try f.readPositionalAll(io, &buf, offset);
        if (n == 0) break;
        hasher.update(buf[0..n]);
        offset += n;
        if (n < buf.len) break;
    }
    var digest: p.Hash = undefined;
    hasher.final(&digest);
    return p.hex(a, &digest);
}

fn stagingPath(a: A, state_dir: []const u8, id: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "{s}/upgrades/{s}.part", .{ state_dir, id });
}

fn targetInstallPath(a: A, io: std.Io, state_dir: []const u8, is_lib: bool) !struct { live_exe: []u8, dest: []u8 } {
    const live_exe = try resolveServerExecutable(a, io, state_dir);
    errdefer a.free(live_exe);
    const dest = if (is_lib) blk: {
        const dir = std.fs.path.dirname(live_exe) orelse ".";
        break :blk try std.fs.path.join(a, &.{ dir, irohLibFilename(@tagName(builtin.os.tag)) });
    } else try a.dupe(u8, live_exe);
    return .{ .live_exe = live_exe, .dest = dest };
}

pub fn handleBegin(a: A, io: std.Io, registry_path: []const u8, cmd: control.ServerCommand) ![]u8 {
    if (!validUpgradeId(cmd.id)) return error.InvalidUpgradeBinary;
    if (cmd.size < 64 or cmd.size > max_upgrade_bytes) return error.InvalidUpgradeBinary;
    _ = p.parseHash(cmd.hash) catch return error.InvalidUpgradeBinary;

    const is_lib = std.mem.eql(u8, cmd.target, "lib");
    const server_os = @tagName(builtin.os.tag);
    const server_arch = @tagName(builtin.cpu.arch);
    if (!is_lib) {
        const arch_ok = std.mem.eql(u8, cmd.arch, server_arch) or
            (builtin.os.tag == .macos and std.mem.eql(u8, cmd.arch, "universal"));
        if (!std.mem.eql(u8, cmd.os, server_os) or !arch_ok) {
            return error.IncompatibleServerBinary;
        }
    }

    const state_dir = std.fs.path.dirname(registry_path) orelse ".";
    const paths = try targetInstallPath(a, io, state_dir, is_lib);
    defer a.free(paths.live_exe);
    defer a.free(paths.dest);

    const prev_hash = hashFileHex(a, io, paths.dest) catch try a.dupe(u8, "");
    defer a.free(prev_hash);

    if (!cmd.force and prev_hash.len == 64 and std.ascii.eqlIgnoreCase(prev_hash, cmd.hash)) {
        return collab_store.json(a, .{
            .already_current = true,
            .id = cmd.id,
            .executable = paths.dest,
            .hash = prev_hash,
            .os = server_os,
            .arch = server_arch,
        });
    }

    const upg_dir = try std.fs.path.join(a, &.{ state_dir, "upgrades" });
    defer a.free(upg_dir);
    try std.Io.Dir.cwd().createDirPath(io, upg_dir);
    const part = try stagingPath(a, state_dir, cmd.id);
    defer a.free(part);
    std.Io.Dir.cwd().deleteFile(io, part) catch {};
    const perms: std.Io.File.Permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600);
    const f = try std.Io.Dir.cwd().createFile(io, part, .{ .exclusive = true, .permissions = perms });
    f.close(io);

    return collab_store.json(a, .{
        .already_current = false,
        .id = cmd.id,
        .executable = paths.dest,
        .previous_hash = prev_hash,
        .os = server_os,
        .arch = server_arch,
    });
}

pub fn handleChunk(a: A, io: std.Io, registry_path: []const u8, cmd: control.ServerCommand) ![]u8 {
    if (!validUpgradeId(cmd.id)) return error.InvalidUpgradeOffset;
    const dec_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(cmd.data) catch return error.InvalidUpgradeOffset;
    if (dec_len > chunk_size + 4096) return error.InvalidUpgradeOffset;
    const decoded = try a.alloc(u8, dec_len);
    defer a.free(decoded);
    std.base64.url_safe_no_pad.Decoder.decode(decoded, cmd.data) catch return error.InvalidUpgradeOffset;

    const state_dir = std.fs.path.dirname(registry_path) orelse ".";
    const part = try stagingPath(a, state_dir, cmd.id);
    defer a.free(part);
    const f = std.Io.Dir.cwd().openFile(io, part, .{ .mode = .read_write }) catch return error.InvalidUpgradeOffset;
    defer f.close(io);
    const stat = try f.stat(io);
    if (stat.size == cmd.offset + decoded.len) {
        return collab_store.json(a, .{ .ok = true, .received = stat.size });
    }
    if (stat.size != cmd.offset or stat.size + decoded.len > max_upgrade_bytes) {
        return error.InvalidUpgradeOffset;
    }
    try f.writePositionalAll(io, decoded, cmd.offset);
    try f.sync(io);
    return collab_store.json(a, .{ .ok = true, .received = stat.size + decoded.len });
}

fn writeExecutableFile(io: std.Io, path: []const u8, bytes: []const u8) !void {
    std.Io.Dir.cwd().deleteFile(io, path) catch {};
    const perms: std.Io.File.Permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o755);
    const f = try std.Io.Dir.cwd().createFile(io, path, .{ .exclusive = true, .permissions = perms });
    defer f.close(io);
    try f.writeStreamingAll(io, bytes);
    try f.sync(io);
}

pub fn handleApply(a: A, io: std.Io, registry_path: []const u8, registry: Registry, cmd: control.ServerCommand) ![]u8 {
    if (!validUpgradeId(cmd.id)) return error.InvalidUpgradeBinary;
    _ = p.parseHash(cmd.hash) catch return error.UpgradeHashMismatch;

    const state_dir = std.fs.path.dirname(registry_path) orelse ".";
    const part = try stagingPath(a, state_dir, cmd.id);
    defer a.free(part);

    const staged_hash = hashFileHex(a, io, part) catch return error.UpgradeHashMismatch;
    defer a.free(staged_hash);
    if (!std.ascii.eqlIgnoreCase(staged_hash, cmd.hash)) {
        std.Io.Dir.cwd().deleteFile(io, part) catch {};
        return error.UpgradeHashMismatch;
    }

    const is_lib = std.mem.eql(u8, cmd.target, "lib");
    const paths = try targetInstallPath(a, io, state_dir, is_lib);
    defer a.free(paths.live_exe);
    defer a.free(paths.dest);

    const staged_bytes = try std.Io.Dir.cwd().readFileAlloc(io, part, a, .limited(@intCast(max_upgrade_bytes)));
    defer a.free(staged_bytes);

    if (!is_lib) {
        const target = try detectBinaryTarget(staged_bytes);
        const arch_ok = std.mem.eql(u8, target.arch, @tagName(builtin.cpu.arch)) or
            (builtin.os.tag == .macos and std.mem.eql(u8, target.arch, "universal"));
        if (!std.mem.eql(u8, target.os, @tagName(builtin.os.tag)) or !arch_ok) {
            return error.IncompatibleServerBinary;
        }
    }

    const staged_dest = try std.fmt.allocPrint(a, "{s}.upgrade.{s}", .{ paths.dest, cmd.id[0..@min(8, cmd.id.len)] });
    defer a.free(staged_dest);
    if (std.fs.path.dirname(staged_dest)) |parent| {
        try std.Io.Dir.cwd().createDirPath(io, parent);
    }
    // Write to a fresh inode so Apple Silicon vnode signature caches stay valid.
    // Keep uploaded bytes intact (preserve client==server BLAKE3) unless AMFI kills an unsigned binary.
    try writeExecutableFile(io, staged_dest, staged_bytes);

    var version_trimmed: []const u8 = "libiroh_c_ffi";
    if (!is_lib) {
        var smoke = std.process.run(a, io, .{ .argv = &.{ staged_dest, "version" } }) catch {
            std.Io.Dir.cwd().deleteFile(io, staged_dest) catch {};
            std.Io.Dir.cwd().deleteFile(io, part) catch {};
            return error.UpgradeSmokeTestFailed;
        };
        if (builtin.os.tag == .macos and smoke.term == .signal) {
            a.free(smoke.stdout);
            a.free(smoke.stderr);
            if (std.process.run(a, io, .{ .argv = &.{ "/usr/bin/codesign", "-s", "-", "-f", staged_dest } })) |cs| {
                a.free(cs.stdout);
                a.free(cs.stderr);
                smoke = std.process.run(a, io, .{ .argv = &.{ staged_dest, "version" } }) catch {
                    std.Io.Dir.cwd().deleteFile(io, staged_dest) catch {};
                    std.Io.Dir.cwd().deleteFile(io, part) catch {};
                    return error.UpgradeSmokeTestFailed;
                };
            } else |_| {}
        }
        defer a.free(smoke.stdout);
        defer a.free(smoke.stderr);

        const ok_exit = smoke.term == .exited and smoke.term.exited == 0;
        const out_trimmed = std.mem.trim(u8, smoke.stdout, " \t\r\n");
        if (!ok_exit or !std.mem.startsWith(u8, out_trimmed, "zig_vcs")) {
            std.Io.Dir.cwd().deleteFile(io, staged_dest) catch {};
            if (std.mem.indexOf(u8, smoke.stderr, "iroh_c_ffi") != null) {
                return error.MissingRuntimeLibrary;
            }
            std.Io.Dir.cwd().deleteFile(io, part) catch {};
            return error.UpgradeSmokeTestFailed;
        }
        const nl = std.mem.indexOfScalar(u8, out_trimmed, '\n') orelse out_trimmed.len;
        version_trimmed = try a.dupe(u8, out_trimmed[0..nl]);

        if (std.Io.Dir.cwd().readFileAlloc(io, paths.dest, a, .limited(@intCast(max_upgrade_bytes)))) |old_bytes| {
            defer a.free(old_bytes);
            const prev_path = try std.fs.path.join(a, &.{ state_dir, "zig_vcs.prev" });
            defer a.free(prev_path);
            writeExecutableFile(io, prev_path, old_bytes) catch {};
        } else |_| {}
    } else if (builtin.os.tag == .macos) {
        if (std.process.run(a, io, .{ .argv = &.{ "/usr/bin/codesign", "-s", "-", "-f", staged_dest } })) |cs| {
            a.free(cs.stdout);
            a.free(cs.stderr);
        } else |_| {}
    }

    try std.Io.Dir.cwd().rename(staged_dest, std.Io.Dir.cwd(), paths.dest, io);
    std.Io.Dir.cwd().deleteFile(io, part) catch {};

    if (!is_lib) {
        try registry.recordUpgradeEvent(cmd.hash[0..12], version_trimmed);
        if (cmd.restart) {
            lifecycle.requestRestart(paths.live_exe);
        }
    }

    return collab_store.json(a, .{
        .ok = true,
        .upgraded = true,
        .restarting = !is_lib and cmd.restart,
        .executable = paths.dest,
        .hash = cmd.hash,
        .version = version_trimmed,
    });
}

fn findLocalIrohLib(a: A, io: std.Io, bin_path: []const u8, os_name: []const u8) ![]const u8 {
    const lib_name = irohLibFilename(os_name);
    const bin_dir = std.fs.path.dirname(bin_path) orelse ".";
    const candidates = [_][]const u8{
        try std.fs.path.join(a, &.{ bin_dir, lib_name }),
        try std.fs.path.join(a, &.{ bin_dir, "..", "lib", lib_name }),
        try std.fs.path.join(a, &.{ ".zig-cache", "iroh", "source", "target", "release", lib_name }),
    };
    for (candidates) |cand| {
        if (std.Io.Dir.cwd().openFile(io, cand, .{})) |f| {
            f.close(io);
            return cand;
        } else |_| {}
    }
    return error.MissingRuntimeLibrary;
}

const BeginRes = struct {
    already_current: bool = false,
    id: []const u8 = "",
    executable: []const u8 = "",
    previous_hash: []const u8 = "",
    hash: []const u8 = "",
    os: []const u8 = "",
    arch: []const u8 = "",
};

const ChunkRes = struct {
    ok: bool = true,
    received: u64 = 0,
};

const ApplyRes = struct {
    ok: bool = true,
    upgraded: bool = true,
    restarting: bool = false,
    executable: []const u8 = "",
    hash: []const u8 = "",
    version: []const u8 = "",
};

fn uploadArtifact(
    a: A,
    io: std.Io,
    srv: control.SavedServer,
    endpoint: p.Hash,
    creds: keys_types_cred,
    sess: *client.Session,
    target_kind: []const u8,
    art_bytes: []const u8,
    art_hash: []const u8,
    target: BinaryTarget,
    force: bool,
    restart: bool,
    local_network: bool,
) !struct { already_current: bool, executable: []const u8, version: []const u8, restarting: bool } {
    var id_raw: [12]u8 = undefined;
    try io.randomSecure(&id_raw);
    const upg_id = try p.hex(a, &id_raw);

    progress.reportStage("Checking server binary...");
    const begin = try control.callServerResultWithSession(a, io, srv.targetAddress(), endpoint, creds, .{
        .action = "upgrade_begin",
        .id = upg_id,
        .size = art_bytes.len,
        .hash = art_hash,
        .os = target.os,
        .arch = target.arch,
        .target = target_kind,
        .force = force,
    }, local_network, sess, BeginRes);

    if (begin.already_current) {
        return .{ .already_current = true, .executable = begin.executable, .version = "", .restarting = false };
    }

    const bar_label = if (std.mem.eql(u8, target_kind, "lib")) "Uploading runtime lib" else "Uploading server binary";
    var offset: usize = 0;
    progress.reportBeginTransfer(0);
    progress.reportBytes(bar_label, 0, art_bytes.len);
    while (offset < art_bytes.len) {
        const end = @min(offset + upload_chunk_size, art_bytes.len);
        const slice = art_bytes[offset..end];
        const enc_len = std.base64.url_safe_no_pad.Encoder.calcSize(slice.len);
        const enc = try a.alloc(u8, enc_len);
        _ = std.base64.url_safe_no_pad.Encoder.encode(enc, slice);
        _ = try control.callServerResultWithSession(a, io, srv.targetAddress(), endpoint, creds, .{
            .action = "upgrade_chunk",
            .id = upg_id,
            .offset = offset,
            .data = enc,
        }, local_network, sess, ChunkRes);
        offset = end;
        progress.reportBytes(bar_label, offset, art_bytes.len);
    }

    progress.reportStage("Verifying & staging on server...");
    const applied = try control.callServerResultWithSession(a, io, srv.targetAddress(), endpoint, creds, .{
        .action = "upgrade_apply",
        .id = upg_id,
        .hash = art_hash,
        .target = target_kind,
        .restart = restart,
    }, local_network, sess, ApplyRes);

    return .{
        .already_current = false,
        .executable = applied.executable,
        .version = applied.version,
        .restarting = applied.restarting,
    };
}

const keys_types_cred = @import("../p2p/identity.zig").Credentials;

pub fn executeClientUpgrade(
    backing: A,
    io: std.Io,
    srv: control.SavedServer,
    home: []const u8,
    bin_path_opt: ?[]const u8,
    force: bool,
    restart: bool,
    with_libs: bool,
    local_network: bool,
    json: bool,
    use_color: bool,
    out: *std.Io.Writer,
) !void {
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();

    const local_bin = if (bin_path_opt) |bp| try a.dupe(u8, bp) else try std.process.executablePathAlloc(io, a);
    const exe_bytes = try std.Io.Dir.cwd().readFileAlloc(io, local_bin, a, .limited(@intCast(max_upgrade_bytes)));
    const target = try detectBinaryTarget(exe_bytes);
    const exe_hash = try hashFileHex(a, io, local_bin);

    const endpoint = try p.parseHash(srv.endpoint);
    const creds = try keys.readDevice(a, io, srv.device_file);

    var sess_seed: p.Hash = undefined;
    try io.randomSecure(&sess_seed);
    defer @memset(&sess_seed, 0);
    progress.reportStage("Connecting to server...");
    var sess = try client.Session.open(io, sess_seed, local_network);
    defer sess.deinit();

    var uploaded_lib = false;
    if (with_libs) {
        const lib_path = try findLocalIrohLib(a, io, local_bin, target.os);
        const lib_bytes = try std.Io.Dir.cwd().readFileAlloc(io, lib_path, a, .limited(@intCast(max_upgrade_bytes)));
        const lib_hash = try hashFileHex(a, io, lib_path);
        _ = try uploadArtifact(a, io, srv, endpoint, creds, &sess, "lib", lib_bytes, lib_hash, target, force, false, local_network);
        uploaded_lib = true;
    }

    const res = uploadArtifact(a, io, srv, endpoint, creds, &sess, "exe", exe_bytes, exe_hash, target, force, restart, local_network) catch |err| blk: {
        if (err == error.MissingRuntimeLibrary and !uploaded_lib) {
            const lib_path = try findLocalIrohLib(a, io, local_bin, target.os);
            const lib_bytes = try std.Io.Dir.cwd().readFileAlloc(io, lib_path, a, .limited(@intCast(max_upgrade_bytes)));
            const lib_hash = try hashFileHex(a, io, lib_path);
            _ = try uploadArtifact(a, io, srv, endpoint, creds, &sess, "lib", lib_bytes, lib_hash, target, false, false, local_network);
            break :blk try uploadArtifact(a, io, srv, endpoint, creds, &sess, "exe", exe_bytes, exe_hash, target, force, restart, local_network);
        }
        return err;
    };

    var reconnected = false;
    if (res.restarting) {
        progress.reportStage("Waiting for server restart...");
        io.sleep(.fromMilliseconds(250), .awake) catch {};
        const StatusRes = struct { running: bool = true, address: []const u8 = "" };
        const probe_addr = if (local_network) srv.targetAddress() else srv.endpoint;
        const max_probes: usize = if (local_network) 3 else 20;
        for (0..max_probes) |_| {
            progress.reportStageThrottled("Waiting for server restart...");
            if (control.callServerResult(a, io, probe_addr, endpoint, creds, .{ .action = "server_status" }, local_network, StatusRes)) |st| {
                reconnected = st.running;
                if (st.address.len != 0 and !std.mem.eql(u8, st.address, srv.address)) {
                    control.saveServer(a, io, home, .{
                        .name = srv.name,
                        .server = srv.server,
                        .endpoint = srv.endpoint,
                        .address = st.address,
                        .device_file = srv.device_file,
                        .user = srv.user,
                        .role = srv.role,
                    }) catch {};
                }
                break;
            } else |_| {
                io.sleep(.fromMilliseconds(150), .awake) catch {};
            }
        }
    }

    progress.clearCurrent();
    if (json) {
        try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, .{
            .ok = true,
            .server = srv.name,
            .already_current = res.already_current,
            .upgraded = !res.already_current,
            .restarting = res.restarting,
            .reconnected = reconnected,
            .executable = res.executable,
            .hash = exe_hash,
            .version = res.version,
            .size = exe_bytes.len,
        }, .{})});
        return;
    }

    const c_bold = if (use_color) "\x1b[1m" else "";
    const c_dim = if (use_color) "\x1b[2m" else "";
    const c_cyan = if (use_color) "\x1b[1;36m" else "";
    const c_green = if (use_color) "\x1b[32m" else "";
    const c_rst = if (use_color) "\x1b[0m" else "";
    const status_txt = if (res.already_current)
        "already up to date (use --force to reinstall)"
    else if (reconnected)
        "upgraded and restarted online"
    else if (res.restarting)
        "upgraded and restarting in-place"
    else
        "upgraded (restart skipped via --no-restart)";

    try out.print("{s}Server upgrade ({s}{s}{s}{s}):{s}\n", .{ c_bold, c_cyan, srv.name, c_rst, c_bold, c_rst });
    try out.print("  {s}status:{s}      {s}{s}{s}\n", .{ c_dim, c_rst, c_green, status_txt, c_rst });
    try out.print("  {s}platform:{s}    {s}-{s}\n", .{ c_dim, c_rst, target.os, target.arch });
    try out.print("  {s}size:{s}        {d} bytes\n", .{ c_dim, c_rst, exe_bytes.len });
    try out.print("  {s}blake3:{s}      {s}\n", .{ c_dim, c_rst, exe_hash });
    if (res.executable.len != 0) try out.print("  {s}executable:{s}  {s}\n", .{ c_dim, c_rst, res.executable });
    if (res.version.len != 0) try out.print("  {s}version:{s}     {s}\n", .{ c_dim, c_rst, res.version });
}
