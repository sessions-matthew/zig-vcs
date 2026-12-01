//! Top-level `zig_vcs auth` workflows for single-key per-machine onboarding,
//! delegated device-only certificates, and encrypted identity bundle migration.
const std = @import("std");
const p = @import("protocol.zig");
const identity = @import("identity.zig");
const keys = @import("cli.zig");
const defaults_mod = @import("defaults.zig");
const control = @import("../server/control.zig");
const validName = @import("../server/registry.zig").validName;
const db_mod = @import("../storage/repo_db.zig");
const A = std.mem.Allocator;
const Cipher = std.crypto.aead.chacha_poly.XChaCha20Poly1305;

const BundledServer = struct {
    name: []const u8,
    server: []const u8,
    endpoint: []const u8,
    address: []const u8 = "",
    user: []const u8,
};

const CertBundle = struct {
    v: u32 = 1,
    cert: []const u8,
    servers: []const BundledServer = &.{},
};

const IdBundle = struct {
    v: u32 = 1,
    seed: []const u8,
    servers: []const BundledServer = &.{},
};

fn defaultMachineLabel(a: A) ![]u8 {
    var host_buf: [std.posix.HOST_NAME_MAX]u8 = undefined;
    const raw_host: []const u8 = blk: {
        if (std.c.getenv("HOSTNAME")) |ptr| {
            const span = std.mem.span(ptr);
            if (span.len != 0) break :blk span;
        }
        break :blk std.posix.gethostname(&host_buf) catch "workstation";
    };
    var clean: std.ArrayList(u8) = .empty;
    defer clean.deinit(a);
    for (raw_host) |ch| {
        if (clean.items.len >= 32) break;
        if (ch == '.') break;
        if (std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_') {
            try clean.append(a, std.ascii.toLower(ch));
        }
    }
    if (clean.items.len == 0) return a.dupe(u8, "workstation");
    return clean.toOwnedSlice(a);
}

fn formatRemainingDaysAlloc(a: A, expires: i64, now: i64) ![]u8 {
    const diff = expires - now;
    if (diff <= 0) return a.dupe(u8, "expired");
    const days = @divFloor(diff, 86400);
    if (days >= 1) return std.fmt.allocPrint(a, "expires in {d}d", .{days});
    const hours = @max(@as(i64, 1), @divFloor(diff, 3600));
    return std.fmt.allocPrint(a, "expires in {d}h", .{hours});
}

fn generateRandomPassphrase(a: A, io: std.Io) ![]u8 {
    var rnd: [6]u8 = undefined;
    try io.randomSecure(&rnd);
    const suffix = std.fmt.bytesToHex(rnd[4..6], .lower);
    return std.fmt.allocPrint(a, "{s}-{s}-{s}-{s}-{s}", .{
        control.petname_adjectives[rnd[0] & 63],
        control.petname_nouns[rnd[1] & 63],
        control.petname_adjectives[rnd[2] & 63],
        control.petname_nouns[rnd[3] & 63],
        &suffix,
    });
}

fn collectBundledServers(a: A, io: std.Io, home: []const u8, user_hex: []const u8) ![]BundledServer {
    const srvs = try control.listServers(a, io, home);
    var out: std.ArrayList(BundledServer) = .empty;
    for (srvs) |s| {
        if (!std.mem.eql(u8, s.user, user_hex)) continue;
        try out.append(a, .{
            .name = s.name,
            .server = s.server,
            .endpoint = s.endpoint,
            .address = s.address,
            .user = s.user,
        });
    }
    return out.toOwnedSlice(a);
}

fn base64UrlEncodeAlloc(a: A, raw: []const u8) ![]u8 {
    const enc_len = std.base64.url_safe_no_pad.Encoder.calcSize(raw.len);
    const buf = try a.alloc(u8, enc_len);
    _ = std.base64.url_safe_no_pad.Encoder.encode(buf, raw);
    return buf;
}

fn base64UrlDecodeAlloc(a: A, encoded: []const u8) ![]u8 {
    const dec_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(encoded) catch return error.InvalidAuthToken;
    const buf = try a.alloc(u8, dec_len);
    errdefer a.free(buf);
    std.base64.url_safe_no_pad.Decoder.decode(buf, encoded) catch return error.InvalidAuthToken;
    return buf;
}

pub fn printHelpWithColor(out: *std.Io.Writer, topic_opt: ?[]const u8, use_color: bool) !void {
    const c_bold = if (use_color) "\x1b[1m" else "";
    const c_cyan = if (use_color) "\x1b[1;36m" else "";
    const c_cat = if (use_color) "\x1b[36m" else "";
    const c_dim = if (use_color) "\x1b[2m" else "";
    const c_rst = if (use_color) "\x1b[0m" else "";

    if (topic_opt) |topic| {
        if (std.mem.eql(u8, topic, "status")) {
            try out.print("{s}Usage:{s} zig_vcs auth [status] [--json]\n\nInspects local user/device keys and paired servers without modifying or creating keys.\n", .{ c_bold, c_rst });
            return;
        } else if (std.mem.eql(u8, topic, "init")) {
            try out.print("{s}Usage:{s} zig_vcs auth init [--json]\n\nCreates ~/.config/zig-vcs/user.key and a local device.key if not already present.\n", .{ c_bold, c_rst });
            return;
        } else if (std.mem.eql(u8, topic, "invite")) {
            try out.print("{s}Usage:{s} zig_vcs auth invite [--server <alias>] [--label <name>] [--local] [--json]\n\nMints a 15-minute enrollment token on a paired server so another machine can log in\nwith its own unique keypair.\n", .{ c_bold, c_rst });
            return;
        } else if (std.mem.eql(u8, topic, "login")) {
            try out.print("{s}Usage:{s} zig_vcs auth login <zigvcs-server://...> [--name <alias>] [--label <name>] [--wait] [--local] [--json]\n\nPairs this workstation (using its own unique user.key + device.key) with a server.\n", .{ c_bold, c_rst });
            return;
        } else if (std.mem.eql(u8, topic, "device-init") or std.mem.eql(u8, topic, "delegate") or std.mem.eql(u8, topic, "accept")) {
            try out.print(
                "{s}Usage:{s}\n  zig_vcs auth device-init [--force] [--json]\n  zig_vcs auth delegate <device-pub-hex> [--expires <dur>] [--no-servers] [--json]\n  zig_vcs auth accept '<zigvcs-cert://...>' [--force] [--json]\n\nAuthorizes a secondary machine with only a delegated device.key (keeping user.key\non your primary machine).\n",
                .{ c_bold, c_rst },
            );
            return;
        } else if (std.mem.eql(u8, topic, "export") or std.mem.eql(u8, topic, "import")) {
            try out.print(
                "{s}Usage:{s}\n  zig_vcs auth export [--passphrase <phrase>] [--no-servers] [--json]\n  zig_vcs auth import '<zigvcs-id://...>' --passphrase <phrase> [--force] [--json]\n\nExports and imports your user.key + paired server profiles inside an Argon2id +\nXChaCha20-Poly1305 encrypted token, automatically minting a fresh device.key.\n",
                .{ c_bold, c_rst },
            );
            return;
        }
    }

    try out.print("{s}Usage:{s} zig_vcs auth <subcommand> [args...]\n\n{s}Identity & Multi-Machine Authentication:{s}\n", .{ c_bold, c_rst, c_bold, c_rst });
    try out.print("  {s}Status & Setup:{s}\n", .{ c_cat, c_rst });
    try out.print("    {s}status{s}                           Show local user/device keys & paired servers\n", .{ c_cyan, c_rst });
    try out.print("    {s}init{s}                             Initialize this machine's unique user & device keys\n", .{ c_cyan, c_rst });
    try out.print("\n  {s}Option 1 — Unique Key Per Machine (Recommended for Multi-Key Servers):{s}\n", .{ c_cat, c_rst });
    try out.print("    {s}invite{s} [--server S] [--label L]  Mint a 15m invite link from a paired server\n", .{ c_cyan, c_rst });
    try out.print("    {s}login{s} <zigvcs-server://...>      Enroll this machine's unique key onto the server\n", .{ c_cyan, c_rst });
    try out.print("\n  {s}Option 2 — Encrypted Identity Bundle (Share One User Identity):{s}\n", .{ c_cat, c_rst });
    try out.print("    {s}export{s} [--passphrase P]          Encrypt user.key + server profiles into zigvcs-id://\n", .{ c_cyan, c_rst });
    try out.print("    {s}import{s} <zigvcs-id://...>         Decrypt identity & mint fresh local device.key\n", .{ c_cyan, c_rst });
    try out.print("\n  {s}Option 3 — Delegated Device-Only Machine (Keep user.key Offline):{s}\n", .{ c_cat, c_rst });
    try out.print("    {s}device-init{s}                      Generate a pending device public key offline\n", .{ c_cyan, c_rst });
    try out.print("    {s}delegate{s} <device-pub-hex>        Sign a device certificate zigvcs-cert:// token\n", .{ c_cyan, c_rst });
    try out.print("    {s}accept{s} <zigvcs-cert://...>       Install signed device.key + paired servers\n", .{ c_cyan, c_rst });
    try out.print("\n{s}Tip: Use 'zig_vcs server keys' to inspect or revoke machine owner keys on a server.{s}\n", .{ c_dim, c_rst });
}

pub fn executeWithHomeAndColor(
    backing: A,
    io: std.Io,
    workspace: []const u8,
    raw_args: []const []const u8,
    out: *std.Io.Writer,
    home: []const u8,
    use_color: bool,
) !void {
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();

    for (raw_args) |arg| {
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            const topic: ?[]const u8 = if (raw_args.len > 0 and !std.mem.startsWith(u8, raw_args[0], "-")) raw_args[0] else null;
            try printHelpWithColor(out, topic, use_color);
            return;
        }
    }
    if (raw_args.len > 0 and std.mem.eql(u8, raw_args[0], "help")) {
        const topic: ?[]const u8 = if (raw_args.len > 1) raw_args[1] else null;
        try printHelpWithColor(out, topic, use_color);
        return;
    }

    const subcmd = if (raw_args.len == 0 or std.mem.startsWith(u8, raw_args[0], "-")) "status" else raw_args[0];
    const sub_args = if (raw_args.len == 0 or std.mem.startsWith(u8, raw_args[0], "-")) raw_args else raw_args[1..];
    const defaults: defaults_mod.Defaults = .{ .root = home };

    const c_bold = if (use_color) "\x1b[1m" else "";
    const c_dim = if (use_color) "\x1b[2m" else "";
    const c_green = if (use_color) "\x1b[32m" else "";
    const c_yellow = if (use_color) "\x1b[33m" else "";
    const c_cyan = if (use_color) "\x1b[1;36m" else "";
    const c_rst = if (use_color) "\x1b[0m" else "";

    if (std.mem.eql(u8, subcmd, "status")) {
        var json = false;
        for (sub_args) |arg| {
            if (std.mem.eql(u8, arg, "--json")) {
                json = true;
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else return error.InvalidPeerArguments;
        }
        const now = db_mod.currentUnixTimestampSec();
        const has_user = defaults.hasUserKey(a, io);
        const user_path = try std.fs.path.join(a, &.{ home, "user.key" });
        const user_kp_opt: ?identity.KeyPair = if (has_user) try keys.readKey(a, io, user_path) else null;

        const dev_path = try std.fs.path.join(a, &.{ home, "device.key" });
        var dev_creds_opt: ?identity.Credentials = null;
        var dev_err_label: ?[]const u8 = null;
        if (keys.readDevice(a, io, dev_path)) |dc| {
            dev_creds_opt = dc;
        } else |err| switch (err) {
            error.FileNotFound, error.NotDir => {},
            error.ExpiredDevice => dev_err_label = "expired",
            else => return err,
        }

        const pend_path = try std.fs.path.join(a, &.{ home, "device.pending" });
        const pend_kp_opt: ?identity.KeyPair = keys.readKey(a, io, pend_path) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => null,
            else => return err,
        };

        const mode: []const u8 = if (user_kp_opt != null)
            "full"
        else if (dev_creds_opt != null)
            "delegated"
        else if (pend_kp_opt != null)
            "pending-device"
        else
            "uninitialized";

        const user_hex: ?[]const u8 = if (user_kp_opt) |uk|
            try p.hex(a, &uk.public_key.toBytes())
        else if (dev_creds_opt) |dc|
            try p.hex(a, &dc.certificate.user)
        else
            null;
        const dev_hex: ?[]const u8 = if (dev_creds_opt) |dc|
            try p.hex(a, &dc.certificate.device)
        else
            null;
        const dev_exp: ?i64 = if (dev_creds_opt) |dc| dc.certificate.expires else null;
        const pend_hex: ?[]const u8 = if (pend_kp_opt) |pk| try p.hex(a, &pk.public_key.toBytes()) else null;

        const servers = try control.listServers(a, io, home);
        if (json) {
            const SrvRow = struct { name: []const u8, endpoint: []const u8, user: []const u8 };
            var srv_rows: std.ArrayList(SrvRow) = .empty;
            for (servers) |s| try srv_rows.append(a, .{ .name = s.name, .endpoint = s.endpoint, .user = s.user });
            try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, .{
                .mode = mode,
                .user_key = user_hex,
                .device_key = dev_hex,
                .device_expires = dev_exp,
                .pending_device_key = pend_hex,
                .config_dir = home,
                .paired_servers = srv_rows.items,
            }, .{})});
        } else {
            const mode_c = if (!use_color) "" else if (std.mem.eql(u8, mode, "full") or std.mem.eql(u8, mode, "delegated")) c_green else c_yellow;
            try out.print("  {s}mode:{s}                 {s}{s}{s}\n", .{ c_dim, c_rst, mode_c, mode, c_rst });
            if (user_hex) |uh| {
                const suffix = if (user_kp_opt == null) " (delegated)" else "";
                try out.print("  {s}user_key:{s}             {s}{s}{s}{s}{s}\n", .{ c_dim, c_rst, c_cyan, uh, c_rst, c_dim, suffix });
            } else {
                try out.print("  {s}user_key:{s}             {s}(not initialized){s}\n", .{ c_dim, c_rst, c_dim, c_rst });
            }
            if (dev_hex) |dh| {
                const rem = try formatRemainingDaysAlloc(a, dev_exp.?, now);
                try out.print("  {s}device_key:{s}           {s} ({s}{s}{s})\n", .{ c_dim, c_rst, dh, c_dim, rem, c_rst });
            } else if (dev_err_label) |lbl| {
                try out.print("  {s}device_key:{s}           {s}({s}){s}\n", .{ c_dim, c_rst, c_yellow, lbl, c_rst });
            } else if (pend_hex) |ph| {
                try out.print("  {s}pending_device:{s}       {s} (awaiting 'auth accept'){s}\n", .{ c_dim, c_rst, ph, c_rst });
            } else {
                try out.print("  {s}device_key:{s}           {s}(none){s}\n", .{ c_dim, c_rst, c_dim, c_rst });
            }
            try out.print("  {s}config_dir:{s}           {s}\n", .{ c_dim, c_rst, home });
            if (servers.len == 0) {
                try out.print("  {s}paired_servers:{s}       {s}(none){s}\n", .{ c_dim, c_rst, c_dim, c_rst });
            } else {
                for (servers, 0..) |s, idx| {
                    const hdr = if (idx == 0) "paired_servers:" else "               ";
                    try out.print("  {s}{s}{s}       {s}{s}{s} {s}({s}..){s}\n", .{
                        c_dim,
                        hdr,
                        c_rst,
                        c_cyan,
                        s.name,
                        c_rst,
                        c_dim,
                        s.endpoint[0..@min(12, s.endpoint.len)],
                        c_rst,
                    });
                }
            }
        }
        return;
    }

    if (std.mem.eql(u8, subcmd, "init")) {
        var json = false;
        for (sub_args) |arg| {
            if (std.mem.eql(u8, arg, "--json")) json = true else if (std.mem.startsWith(u8, arg, "-")) return error.UnknownFlag else return error.InvalidPeerArguments;
        }
        const uk = try defaults.user(a, io);
        const dev_path = try defaults.deviceFile(a, io);
        const creds = try keys.readDevice(a, io, dev_path);
        const uhex = try p.hex(a, &uk.public_key.toBytes());
        const dhex = try p.hex(a, &creds.certificate.device);
        if (json) {
            try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, .{ .ok = true, .user_key = uhex, .device_key = dhex, .config_dir = home }, .{})});
        } else {
            try out.print("  {s}user_key:{s}    {s}{s}{s}\n", .{ c_dim, c_rst, c_cyan, uhex, c_rst });
            try out.print("  {s}device_key:{s}  {s}\n", .{ c_dim, c_rst, dhex });
            try out.print("  {s}config_dir:{s}  {s}\n", .{ c_dim, c_rst, home });
        }
        return;
    }

    if (std.mem.eql(u8, subcmd, "invite")) {
        var fwd: std.ArrayList([]const u8) = .empty;
        try fwd.append(a, "invite");
        try fwd.appendSlice(a, sub_args);
        return @import("../server/cli.zig").executeInDirectoryWithColor(a, io, workspace, fwd.items, out, home, use_color);
    }

    if (std.mem.eql(u8, subcmd, "login")) {
        var has_label = false;
        for (sub_args) |arg| {
            if (std.mem.eql(u8, arg, "--label") or std.mem.startsWith(u8, arg, "--label=")) has_label = true;
        }
        var fwd: std.ArrayList([]const u8) = .empty;
        try fwd.append(a, "pair");
        if (!has_label) {
            try fwd.append(a, "--label");
            try fwd.append(a, try defaultMachineLabel(a));
        }
        try fwd.appendSlice(a, sub_args);
        return @import("../server/cli.zig").executeInDirectoryWithColor(a, io, workspace, fwd.items, out, home, use_color);
    }

    if (std.mem.eql(u8, subcmd, "device-init")) {
        var force = false;
        var json = false;
        for (sub_args) |arg| {
            if (std.mem.eql(u8, arg, "--force")) force = true else if (std.mem.eql(u8, arg, "--json")) json = true else if (std.mem.startsWith(u8, arg, "-")) return error.UnknownFlag else return error.InvalidPeerArguments;
        }
        const dev_path = try std.fs.path.join(a, &.{ home, "device.key" });
        if (!force) {
            if (std.Io.Dir.cwd().openFile(io, dev_path, .{})) |existing| {
                existing.close(io);
                return error.DeviceAlreadyInitialized;
            } else |err| switch (err) {
                error.FileNotFound, error.NotDir => {},
                else => return err,
            }
        }
        const priv_home = try defaults_mod.privateDirectory(a, io, home);
        const pend_path = try std.fs.path.join(a, &.{ priv_home, "device.pending" });
        std.Io.Dir.cwd().deleteFile(io, pend_path) catch {};
        var seed: [32]u8 = undefined;
        defer @memset(&seed, 0);
        try io.randomSecure(&seed);
        try keys.writePrivate(a, io, pend_path, &seed);
        const dev_kp = try identity.KeyPair.generateDeterministic(seed);
        const dev_hex = try p.hex(a, &dev_kp.public_key.toBytes());
        if (json) {
            try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, .{ .device = dev_hex, .pending_file = pend_path }, .{})});
        } else {
            try out.print("{s}Device public key:{s} {s}{s}{s}\n", .{ c_bold, c_rst, c_cyan, dev_hex, c_rst });
            try out.print("  {s}Run on your primary machine:{s}\n    zig_vcs auth delegate {s}\n", .{ c_dim, c_rst, dev_hex });
        }
        return;
    }

    if (std.mem.eql(u8, subcmd, "delegate")) {
        var json = false;
        var include_servers = true;
        var expires_spec: ?[]const u8 = null;
        var dev_arg: ?[]const u8 = null;
        var i: usize = 0;
        while (i < sub_args.len) : (i += 1) {
            const arg = sub_args[i];
            if (std.mem.eql(u8, arg, "--json")) {
                json = true;
            } else if (std.mem.eql(u8, arg, "--no-servers")) {
                include_servers = false;
            } else if (std.mem.eql(u8, arg, "--expires") and i + 1 < sub_args.len) {
                i += 1;
                expires_spec = sub_args[i];
            } else if (std.mem.startsWith(u8, arg, "--expires=")) {
                expires_spec = arg["--expires=".len..];
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (dev_arg == null) {
                dev_arg = arg;
            } else return error.InvalidPeerArguments;
        }
        const dev_hex_arg = dev_arg orelse return error.InvalidPeerArguments;
        const dev_pub = p.parseHash(dev_hex_arg) catch return error.InvalidPublicKey;
        _ = identity.Ed25519.PublicKey.fromBytes(dev_pub) catch return error.InvalidPublicKey;
        const user_kp = try defaults.user(a, io);
        const now = db_mod.currentUnixTimestampSec();
        const expires = if (expires_spec) |es| try keys.parseExpiryOrDuration(es, now) else now + 365 * 86400;
        if (expires <= now) return error.ExpiredDevice;
        const cert = try identity.Certificate.issue(user_kp, dev_pub, expires);
        const user_hex = try p.hex(a, &user_kp.public_key.toBytes());
        const bundled = if (include_servers) try collectBundledServers(a, io, home, user_hex) else &.{};
        const payload = try std.json.Stringify.valueAlloc(a, CertBundle{
            .v = 1,
            .cert = try p.hex(a, &cert.encode()),
            .servers = bundled,
        }, .{});
        const tok = try std.fmt.allocPrint(a, "zigvcs-cert://{s}", .{try base64UrlEncodeAlloc(a, payload)});
        if (json) {
            try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, .{
                .token = tok,
                .user = user_hex,
                .device = try p.hex(a, &dev_pub),
                .expires = expires,
                .servers = bundled.len,
            }, .{})});
        } else {
            try out.print("{s}Delegated certificate ready (valid until {d}; servers: {d}):{s}\n", .{ c_bold, expires, bundled.len, c_rst });
            try out.print("  {s}Run on the target device:{s}\n    zig_vcs auth accept '{s}'\n", .{ c_dim, c_rst, tok });
        }
        return;
    }

    if (std.mem.eql(u8, subcmd, "accept")) {
        var json = false;
        var force = false;
        var tok_arg: ?[]const u8 = null;
        for (sub_args) |arg| {
            if (std.mem.eql(u8, arg, "--json")) {
                json = true;
            } else if (std.mem.eql(u8, arg, "--force")) {
                force = true;
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (tok_arg == null) {
                tok_arg = arg;
            } else return error.InvalidPeerArguments;
        }
        const raw_tok = tok_arg orelse return error.InvalidPeerArguments;
        if (!std.mem.startsWith(u8, raw_tok, "zigvcs-cert://")) return error.InvalidAuthToken;
        const json_bytes = try base64UrlDecodeAlloc(a, raw_tok["zigvcs-cert://".len..]);
        const bundle = std.json.parseFromSliceLeaky(CertBundle, a, json_bytes, .{ .ignore_unknown_fields = true }) catch return error.InvalidAuthToken;
        if (bundle.v != 1 or bundle.cert.len != identity.Certificate.encoded_length * 2) return error.InvalidAuthToken;
        const cert_raw = p.unhex(a, bundle.cert) catch return error.InvalidAuthToken;
        if (cert_raw.len != identity.Certificate.encoded_length) return error.InvalidAuthToken;
        const cert = identity.Certificate.decode(cert_raw[0..identity.Certificate.encoded_length].*);
        try cert.verify(db_mod.currentUnixTimestampSec());

        const pend_path = try std.fs.path.join(a, &.{ home, "device.pending" });
        const pend_seed_raw = keys.readPrivate(a, io, pend_path) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => return error.NoPendingDeviceKey,
            else => return err,
        };
        defer {
            @memset(pend_seed_raw, 0);
            a.free(pend_seed_raw);
        }
        if (pend_seed_raw.len != 32) return error.InvalidKeyFile;
        const dev_kp = try identity.KeyPair.generateDeterministic(pend_seed_raw[0..32].*);
        if (!p.eql(cert.device, dev_kp.public_key.toBytes())) return error.DeviceKeyMismatch;

        if (defaults.hasUserKey(a, io)) {
            const existing_uk = try keys.readKey(a, io, try std.fs.path.join(a, &.{ home, "user.key" }));
            if (!p.eql(existing_uk.public_key.toBytes(), cert.user) and !force) return error.PeerCredentialChanged;
        }

        const priv_home = try defaults_mod.privateDirectory(a, io, home);
        const dev_path = try std.fs.path.join(a, &.{ priv_home, "device.key" });
        if (std.Io.Dir.cwd().openFile(io, dev_path, .{})) |existing| {
            existing.close(io);
            if (!force) return error.DeviceAlreadyInitialized;
            try std.Io.Dir.cwd().deleteFile(io, dev_path);
        } else |err| switch (err) {
            error.FileNotFound, error.NotDir => {},
            else => return err,
        }

        var full: [168]u8 = undefined;
        defer @memset(&full, 0);
        full[0..32].* = pend_seed_raw[0..32].*;
        full[32..].* = cert.encode();
        try keys.writePrivate(a, io, dev_path, &full);
        std.Io.Dir.cwd().deleteFile(io, pend_path) catch {};

        const user_hex = try p.hex(a, &cert.user);
        for (bundle.servers) |srv| {
            if (!validName(srv.name)) continue;
            try control.saveServer(a, io, priv_home, .{
                .name = srv.name,
                .server = srv.server,
                .endpoint = srv.endpoint,
                .address = srv.address,
                .device_file = dev_path,
                .user = user_hex,
            });
        }
        const dev_hex = try p.hex(a, &cert.device);
        if (json) {
            try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, .{
                .ok = true,
                .mode = "delegated",
                .user = user_hex,
                .device = dev_hex,
                .servers = bundle.servers.len,
            }, .{})});
        } else {
            try out.print("{s}Installed delegated device certificate:{s}\n", .{ c_bold, c_rst });
            try out.print("  {s}user_key:{s}    {s} (delegated)\n", .{ c_dim, c_rst, user_hex });
            try out.print("  {s}device_key:{s}  {s}\n", .{ c_dim, c_rst, dev_hex });
            try out.print("  {s}servers:{s}     {d} saved\n", .{ c_dim, c_rst, bundle.servers.len });
        }
        return;
    }

    if (std.mem.eql(u8, subcmd, "export")) {
        var json = false;
        var include_servers = true;
        var passphrase_opt: ?[]const u8 = null;
        var i: usize = 0;
        while (i < sub_args.len) : (i += 1) {
            const arg = sub_args[i];
            if (std.mem.eql(u8, arg, "--json")) {
                json = true;
            } else if (std.mem.eql(u8, arg, "--no-servers")) {
                include_servers = false;
            } else if (std.mem.eql(u8, arg, "--passphrase") and i + 1 < sub_args.len) {
                i += 1;
                passphrase_opt = sub_args[i];
            } else if (std.mem.startsWith(u8, arg, "--passphrase=")) {
                passphrase_opt = arg["--passphrase=".len..];
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else return error.InvalidPeerArguments;
        }
        if (!defaults.hasUserKey(a, io)) return error.IdentityNotInitialized;
        const uk = try defaults.user(a, io);
        var seed = uk.secret_key.seed();
        defer @memset(&seed, 0);
        const user_hex = try p.hex(a, &uk.public_key.toBytes());
        const passphrase = if (passphrase_opt) |pp| pp else try generateRandomPassphrase(a, io);
        if (passphrase.len < 12 or passphrase.len > 4096) return error.InvalidRecoveryPassphrase;

        const bundled = if (include_servers) try collectBundledServers(a, io, home, user_hex) else &.{};
        const seed_hex = try p.hex(a, &seed);
        defer @memset(seed_hex, 0);
        const plain = try std.json.Stringify.valueAlloc(a, IdBundle{
            .v = 1,
            .seed = seed_hex,
            .servers = bundled,
        }, .{});
        defer @memset(plain, 0);

        var salt: [16]u8 = undefined;
        var nonce: [24]u8 = undefined;
        try io.randomSecure(&salt);
        try io.randomSecure(&nonce);
        var derived: [32]u8 = undefined;
        defer @memset(&derived, 0);
        try std.crypto.pwhash.argon2.kdf(a, &derived, passphrase, &salt, .interactive_2id, .argon2id, io);

        const sealed = try a.alloc(u8, 48 + plain.len + 16);
        sealed[0..8].* = "ZVCIDB01".*;
        sealed[8..24].* = salt;
        sealed[24..48].* = nonce;
        var tag: [16]u8 = undefined;
        Cipher.encrypt(sealed[48 .. 48 + plain.len], &tag, plain, sealed[0..48], nonce, derived);
        @memcpy(sealed[48 + plain.len ..], &tag);

        const bundle_tok = try std.fmt.allocPrint(a, "zigvcs-id://{s}", .{try base64UrlEncodeAlloc(a, sealed)});
        if (json) {
            try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, .{
                .bundle = bundle_tok,
                .passphrase = passphrase,
                .user = user_hex,
                .servers = bundled.len,
            }, .{})});
        } else {
            try out.print("{s}Encrypted identity bundle ready (servers: {d}):{s}\n", .{ c_bold, bundled.len, c_rst });
            try out.print("  {s}passphrase:{s}  {s}{s}{s}\n", .{ c_dim, c_rst, c_cyan, passphrase, c_rst });
            try out.print("  {s}Run on your other machine:{s}\n    zig_vcs auth import '{s}' --passphrase '{s}'\n", .{ c_dim, c_rst, bundle_tok, passphrase });
        }
        return;
    }

    if (std.mem.eql(u8, subcmd, "import")) {
        var json = false;
        var force = false;
        var passphrase_opt: ?[]const u8 = null;
        var tok_arg: ?[]const u8 = null;
        var i: usize = 0;
        while (i < sub_args.len) : (i += 1) {
            const arg = sub_args[i];
            if (std.mem.eql(u8, arg, "--json")) {
                json = true;
            } else if (std.mem.eql(u8, arg, "--force")) {
                force = true;
            } else if (std.mem.eql(u8, arg, "--passphrase") and i + 1 < sub_args.len) {
                i += 1;
                passphrase_opt = sub_args[i];
            } else if (std.mem.startsWith(u8, arg, "--passphrase=")) {
                passphrase_opt = arg["--passphrase=".len..];
            } else if (std.mem.startsWith(u8, arg, "-")) {
                return error.UnknownFlag;
            } else if (tok_arg == null) {
                tok_arg = arg;
            } else return error.InvalidPeerArguments;
        }
        const raw_tok = tok_arg orelse return error.InvalidPeerArguments;
        const passphrase = passphrase_opt orelse return error.InvalidRecoveryPassphrase;
        if (passphrase.len < 12 or passphrase.len > 4096) return error.InvalidRecoveryPassphrase;
        if (!std.mem.startsWith(u8, raw_tok, "zigvcs-id://")) return error.InvalidAuthToken;

        const sealed = try base64UrlDecodeAlloc(a, raw_tok["zigvcs-id://".len..]);
        if (sealed.len <= 64 or !std.mem.eql(u8, sealed[0..8], "ZVCIDB01")) return error.InvalidAuthToken;
        var derived: [32]u8 = undefined;
        defer @memset(&derived, 0);
        try std.crypto.pwhash.argon2.kdf(a, &derived, passphrase, sealed[8..24], .interactive_2id, .argon2id, io);

        const ct_len = sealed.len - 64;
        const plain = try a.alloc(u8, ct_len);
        defer @memset(plain, 0);
        Cipher.decrypt(
            plain,
            sealed[48 .. 48 + ct_len],
            sealed[48 + ct_len .. sealed.len][0..16].*,
            sealed[0..48],
            sealed[24..48].*,
            derived,
        ) catch return error.InvalidBundlePassphrase;

        const bundle = std.json.parseFromSliceLeaky(IdBundle, a, plain, .{ .ignore_unknown_fields = true }) catch return error.InvalidAuthToken;
        if (bundle.v != 1 or bundle.seed.len != 64) return error.InvalidAuthToken;
        const seed_slice = p.unhex(a, bundle.seed) catch return error.InvalidAuthToken;
        if (seed_slice.len != 32) return error.InvalidAuthToken;
        var seed: [32]u8 = seed_slice[0..32].*;
        defer {
            @memset(seed_slice, 0);
            @memset(&seed, 0);
        }
        const imported_kp = try identity.KeyPair.generateDeterministic(seed);

        const priv_home = try defaults_mod.privateDirectory(a, io, home);
        const user_path = try std.fs.path.join(a, &.{ priv_home, "user.key" });
        const dev_path_probe = try std.fs.path.join(a, &.{ priv_home, "device.key" });
        if (defaults.hasUserKey(a, io)) {
            const cur_uk = try keys.readKey(a, io, user_path);
            if (!p.eql(cur_uk.public_key.toBytes(), imported_kp.public_key.toBytes())) {
                if (!force) return error.IdentityAlreadyExists;
                try std.Io.Dir.cwd().deleteFile(io, user_path);
                std.Io.Dir.cwd().deleteFile(io, dev_path_probe) catch {};
            }
        }
        if (!defaults.hasUserKey(a, io)) {
            try keys.writePrivate(a, io, user_path, &seed);
        }
        // Clear any existing device.key bound to a different user (e.g. stale or delegated).
        if (keys.readDevice(a, io, dev_path_probe)) |existing_dev| {
            if (!p.eql(existing_dev.certificate.user, imported_kp.public_key.toBytes())) {
                std.Io.Dir.cwd().deleteFile(io, dev_path_probe) catch {};
            }
        } else |err| switch (err) {
            error.FileNotFound, error.NotDir => {},
            error.ExpiredDevice => std.Io.Dir.cwd().deleteFile(io, dev_path_probe) catch {},
            else => return err,
        }

        const dev_path = try defaults.deviceFile(a, io);
        const creds = try keys.readDevice(a, io, dev_path);
        const user_hex = try p.hex(a, &imported_kp.public_key.toBytes());
        const dev_hex = try p.hex(a, &creds.certificate.device);
        for (bundle.servers) |srv| {
            if (!validName(srv.name)) continue;
            try control.saveServer(a, io, priv_home, .{
                .name = srv.name,
                .server = srv.server,
                .endpoint = srv.endpoint,
                .address = srv.address,
                .device_file = dev_path,
                .user = user_hex,
            });
        }
        if (json) {
            try out.print("{s}\n", .{try std.json.Stringify.valueAlloc(a, .{
                .ok = true,
                .user = user_hex,
                .device = dev_hex,
                .servers = bundle.servers.len,
            }, .{})});
        } else {
            try out.print("{s}Imported identity and minted new local device key:{s}\n", .{ c_bold, c_rst });
            try out.print("  {s}user_key:{s}    {s}{s}{s}\n", .{ c_dim, c_rst, c_cyan, user_hex, c_rst });
            try out.print("  {s}device_key:{s}  {s}\n", .{ c_dim, c_rst, dev_hex });
            try out.print("  {s}servers:{s}     {d} saved\n", .{ c_dim, c_rst, bundle.servers.len });
        }
        return;
    }

    return error.InvalidPeerArguments;
}
