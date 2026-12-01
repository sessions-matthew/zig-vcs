//! Multi-repository server control plane over Iroh QUIC (`CONTROL_PROJECT = 0`).
//! Keeps user master keys off the server while allowing hybrid owner pairing
//! (`request -> approve` with SAS verification OR one-time pairing token) and
//! full owner-authenticated remote repository lifecycle management.
const std = @import("std");
const builtin = @import("builtin");
const p = @import("../p2p/protocol.zig");
const identity = @import("../p2p/identity.zig");
const policy_mod = @import("../p2p/policy.zig");
const session = @import("../p2p/session.zig");
const client = @import("../p2p/client.zig");
const keys = @import("../p2p/cli.zig");
const defaults_mod = @import("../p2p/defaults.zig");
const adapter = @import("../p2p/repo_adapter.zig");
const host = @import("../p2p/host.zig");
const db_mod = @import("../storage/repo_db.zig");
const collab_store = @import("../collab/store.zig");
const collab_link = @import("../collab/link.zig");
const Registry = @import("registry.zig").Registry;
const validName = @import("registry.zig").validName;
const repo_lock = @import("../storage/repo_lock.zig");
const A = std.mem.Allocator;

pub const CONTROL_PROJECT: p.Hash = @splat(0);

pub const ServerLink = struct {
    endpoint: p.Hash,
    token: []const u8 = "",
    invite: []const u8 = "",
    repo: []const u8 = "",
    address: []const u8 = "",

    pub fn parse(text: []const u8) !ServerLink {
        if (std.mem.startsWith(u8, text, "zigvcs-server://")) {
            const rest = text["zigvcs-server://".len..];
            if (rest.len < 64) return error.InvalidServerLink;
            const endpoint = p.parseHash(rest[0..64]) catch return error.InvalidServerLink;
            var value: ServerLink = .{ .endpoint = endpoint };
            if (rest.len == 64) return value;
            if (rest[64] != '?' or rest.len > 4096) return error.InvalidServerLink;
            var query = std.mem.splitScalar(u8, rest[65..], '&');
            while (query.next()) |part| {
                if (std.mem.startsWith(u8, part, "token=") and value.token.len == 0) {
                    value.token = part["token=".len..];
                    if (!validToken(value.token)) return error.InvalidServerLink;
                } else if (std.mem.startsWith(u8, part, "invite=") and value.invite.len == 0) {
                    value.invite = part["invite=".len..];
                    if (!validToken(value.invite)) return error.InvalidServerLink;
                } else if (std.mem.startsWith(u8, part, "repo=") and value.repo.len == 0) {
                    value.repo = part["repo=".len..];
                    if (!validName(value.repo)) return error.InvalidServerLink;
                } else if (std.mem.startsWith(u8, part, "addr=") and value.address.len == 0) {
                    value.address = part["addr=".len..];
                    if (!validAddress(value.address)) return error.InvalidServerLink;
                } else return error.InvalidServerLink;
            }
            if (value.token.len != 0 and value.invite.len != 0) return error.InvalidServerLink;
            return value;
        }
        if (std.mem.startsWith(u8, text, "zigvcs://")) {
            const link = collab_link.Link.parse(text) catch return error.InvalidServerLink;
            if (!p.eql(link.project, CONTROL_PROJECT)) return error.InvalidServerLink;
            return .{ .endpoint = link.endpoint, .token = link.invite, .address = link.address };
        }
        if (text.len == 64) {
            return .{ .endpoint = p.parseHash(text) catch return error.InvalidServerLink };
        }
        return error.InvalidServerLink;
    }

    pub fn format(self: ServerLink, a: A) ![]u8 {
        if (self.token.len != 0 and self.invite.len != 0) return error.InvalidServerLink;
        if (self.token.len != 0 and !validToken(self.token)) return error.InvalidServerLink;
        if (self.invite.len != 0 and !validToken(self.invite)) return error.InvalidServerLink;
        if (self.repo.len != 0 and !validName(self.repo)) return error.InvalidServerLink;
        if (self.address.len != 0 and !validAddress(self.address)) return error.InvalidServerLink;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(a);
        try out.print(a, "zigvcs-server://{s}", .{std.fmt.bytesToHex(self.endpoint, .lower)});
        var has_q = false;
        const appendParam = struct {
            fn add(alloc: A, list: *std.ArrayList(u8), q: *bool, k: []const u8, v: []const u8) !void {
                if (v.len == 0) return;
                try list.append(alloc, if (!q.*) '?' else '&');
                q.* = true;
                try list.print(alloc, "{s}={s}", .{ k, v });
            }
        }.add;
        try appendParam(a, &out, &has_q, "token", self.token);
        try appendParam(a, &out, &has_q, "invite", self.invite);
        try appendParam(a, &out, &has_q, "repo", self.repo);
        try appendParam(a, &out, &has_q, "addr", self.address);
        return out.toOwnedSlice(a);
    }
};

fn validToken(tok: []const u8) bool {
    if (tok.len < 8 or tok.len > 128) return false;
    for (tok) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
    return true;
}

fn validAddress(address: []const u8) bool {
    if (address.len == 0 or address.len > 2048) return false;
    for (address) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
    return true;
}

/// Deterministic short authentication string (`XXXX-XXXX`) bound to server
/// endpoint identity, claiming user's public key, and request ID.
pub fn computeSasCode(endpoint: p.Hash, user: p.Hash, req_id: []const u8) [9]u8 {
    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update("zig-vcs-sas-v1");
    hasher.update(&endpoint);
    hasher.update(&user);
    hasher.update(req_id);
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    var out: [9]u8 = undefined;
    const hex_hi = std.fmt.bytesToHex(digest[0..2], .upper);
    const hex_lo = std.fmt.bytesToHex(digest[2..4], .upper);
    out[0..4].* = hex_hi;
    out[4] = '-';
    out[5..9].* = hex_lo;
    return out;
}

pub const SavedServer = struct {
    name: []const u8,
    server: []const u8,
    endpoint: []const u8,
    address: []const u8 = "",
    device_file: []const u8,
    user: []const u8,
    role: []const u8 = "owner",

    pub fn deinit(self: SavedServer, a: A) void {
        a.free(self.name);
        a.free(self.server);
        a.free(self.endpoint);
        a.free(self.address);
        a.free(self.device_file);
        a.free(self.user);
        a.free(self.role);
    }

    pub fn clone(self: SavedServer, a: A) !SavedServer {
        const name_d = try a.dupe(u8, self.name);
        errdefer a.free(name_d);
        const server_d = try a.dupe(u8, self.server);
        errdefer a.free(server_d);
        const endpoint_d = try a.dupe(u8, self.endpoint);
        errdefer a.free(endpoint_d);
        const addr_d = try a.dupe(u8, self.address);
        errdefer a.free(addr_d);
        const dev_d = try a.dupe(u8, self.device_file);
        errdefer a.free(dev_d);
        const user_d = try a.dupe(u8, self.user);
        errdefer a.free(user_d);
        const role_d = try a.dupe(u8, self.role);
        return .{
            .name = name_d,
            .server = server_d,
            .endpoint = endpoint_d,
            .address = addr_d,
            .device_file = dev_d,
            .user = user_d,
            .role = role_d,
        };
    }

    pub fn targetAddress(self: SavedServer) []const u8 {
        return if (self.address.len != 0) self.address else self.endpoint;
    }

    pub fn isOwnerProfile(self: SavedServer) bool {
        return self.role.len == 0 or std.mem.eql(u8, self.role, "owner");
    }
};

fn serversDir(a: A, home: []const u8) ![]u8 {
    return std.fs.path.join(a, &.{ home, "servers" });
}

pub fn saveServer(a: A, io: std.Io, home: []const u8, value: SavedServer) !void {
    if (!validName(value.name)) return error.InvalidPeerName;
    const home_priv = try defaults_mod.privateDirectory(a, io, home);
    defer a.free(home_priv);
    const dir_raw = try serversDir(a, home_priv);
    defer a.free(dir_raw);
    const dir_priv = try defaults_mod.privateDirectory(a, io, dir_raw);
    defer a.free(dir_priv);
    const path = try std.fmt.allocPrint(a, "{s}/{s}.json", .{ dir_priv, value.name });
    defer a.free(path);
    const payload = try std.json.Stringify.valueAlloc(a, value, .{});
    defer a.free(payload);

    std.Io.Dir.cwd().deleteFile(io, path) catch {};
    const f = try std.Io.Dir.cwd().createFile(io, path, .{ .exclusive = true, .permissions = .fromMode(0o600) });
    defer f.close(io);
    try f.writeStreamingAll(io, payload);
    try f.sync(io);
}

fn readSavedServerFile(a: A, io: std.Io, path: []const u8) !SavedServer {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(65536));
    defer a.free(bytes);
    const parsed = try std.json.parseFromSlice(SavedServer, a, bytes, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    return try parsed.value.clone(a);
}

pub const ServerRepoSpec = struct {
    server: []const u8,
    repo: []const u8,
};

pub fn parseServerRepoSpec(spec: []const u8) ?ServerRepoSpec {
    if (spec.len == 0) return null;
    if (spec[0] == '/' or spec[0] == '~' or std.mem.startsWith(u8, spec, "./") or std.mem.startsWith(u8, spec, "../")) return null;
    if (std.mem.indexOf(u8, spec, "://") != null or std.mem.indexOfScalar(u8, spec, '@') != null) return null;
    const slash_idx = std.mem.indexOfScalar(u8, spec, '/');
    const colon_idx = std.mem.indexOfScalar(u8, spec, ':');
    const sep_idx: usize = if (slash_idx != null and colon_idx == null)
        slash_idx.?
    else if (colon_idx != null and slash_idx == null)
        colon_idx.?
    else
        return null;
    const left = spec[0..sep_idx];
    const right = spec[sep_idx + 1 ..];
    const sep_char = spec[sep_idx];
    if (std.mem.indexOfScalar(u8, right, sep_char) != null) return null;
    if (!validName(left) or !validName(right)) return null;
    return .{ .server = left, .repo = right };
}

pub fn defaultRepoNameFromWorkspace(a: A, io: std.Io, workspace_dir: []const u8) ![]u8 {
    const abs_wt: [:0]u8 = std.Io.Dir.cwd().realPathFileAlloc(io, workspace_dir, a) catch try a.dupeSentinel(u8, workspace_dir, 0);
    defer a.free(abs_wt);
    const trimmed = std.mem.trimEnd(u8, abs_wt, "/\\");
    const base_name = std.fs.path.basename(if (trimmed.len != 0) trimmed else abs_wt);
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    for (base_name) |ch| {
        if (buf.items.len >= 64) break;
        try buf.append(a, if (std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_') ch else '-');
    }
    if (!validName(buf.items)) return try a.dupe(u8, "project");
    return buf.toOwnedSlice(a);
}

pub const petname_adjectives = [64][]const u8{
    "amber",  "brisk",  "calm",   "clear",  "coral",  "crisp",  "dawn",   "deep",
    "eager",  "elder",  "ember",  "fair",   "fast",   "fern",   "fine",   "firm",
    "fresh",  "frost",  "gale",   "gentle", "glad",   "gold",   "grand",  "green",
    "hardy",  "hazel",  "iron",   "ivory",  "jade",   "keen",   "kind",   "late",
    "light",  "lively", "lucky",  "maple",  "mellow", "misty",  "moss",   "noble",
    "north",  "oak",    "olive",  "opal",   "pearl",  "pine",   "plain",  "proud",
    "quick",  "quiet",  "rapid",  "red",    "river",  "sage",   "sharp",  "silver",
    "slate",  "solar",  "solid",  "south",  "steady", "still",  "stone",  "swift",
};

pub const petname_nouns = [64][]const u8{
    "anchor", "arch",   "atlas",  "basin",  "beacon", "birch",  "bridge", "brook",
    "cairn",  "canyon", "cedar",  "cliff",  "cloud",  "coast",  "comet",  "cove",
    "crag",   "creek",  "crest",  "crown",  "delta",  "dune",   "echo",   "elm",
    "fjord",  "forge",  "fort",   "frost",  "glade",  "grove",  "harbor", "haven",
    "hearth", "heath",  "hill",   "horizon", "island", "knoll",  "lagoon", "larch",
    "ledge",  "meadow", "mesa",   "mill",   "orbit",  "outpost", "pass",   "peak",
    "pier",   "plain",  "point",  "pond",   "port",   "prairie", "prism",  "ridge",
    "shore",  "spire",  "spring", "star",   "summit", "trail",  "vale",   "vault",
};

pub fn serverPetnameAlloc(a: A, endpoint: p.Hash) ![]u8 {
    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update("zig-vcs-server-petname-v1");
    hasher.update(&endpoint);
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    return std.fmt.allocPrint(a, "{s}-{s}", .{
        petname_adjectives[digest[0] & 63],
        petname_nouns[digest[1] & 63],
    });
}

pub fn loadServer(a: A, io: std.Io, home: []const u8, name_opt: ?[]const u8) !SavedServer {
    const dir_path = try serversDir(a, home);
    defer a.free(dir_path);

    if (name_opt) |name| {
        if (!validName(name)) return error.InvalidPeerName;
        const path = try std.fmt.allocPrint(a, "{s}/{s}.json", .{ dir_path, name });
        defer a.free(path);
        return readSavedServerFile(a, io, path) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => {
                const list = try listServers(a, io, home);
                defer {
                    for (list) |it| it.deinit(a);
                    a.free(list);
                }
                for (list) |it| {
                    const ep = p.parseHash(it.endpoint) catch continue;
                    const pet = try serverPetnameAlloc(a, ep);
                    defer a.free(pet);
                    if (std.mem.eql(u8, pet, name)) return try it.clone(a);
                }
                return error.NoPairedServer;
            },
            else => return err,
        };
    }

    const def_path = try std.fmt.allocPrint(a, "{s}/default.json", .{dir_path});
    defer a.free(def_path);
    if (readSavedServerFile(a, io, def_path)) |srv| {
        return srv;
    } else |err| switch (err) {
        error.FileNotFound, error.NotDir => {},
        else => return err,
    }

    const list = try listServers(a, io, home);
    defer {
        for (list) |it| it.deinit(a);
        a.free(list);
    }
    if (list.len == 0) return error.NoPairedServer;
    if (list.len > 1) return error.AmbiguousPairedServer;
    return try list[0].clone(a);
}

pub fn renameServer(a: A, io: std.Io, home: []const u8, old_name: []const u8, new_name_opt: ?[]const u8) !SavedServer {
    var srv = try loadServer(a, io, home, old_name);
    defer srv.deinit(a);
    const ep = try p.parseHash(srv.endpoint);
    const owned_target: []u8 = if (new_name_opt) |nn| try a.dupe(u8, nn) else try serverPetnameAlloc(a, ep);
    defer a.free(owned_target);
    if (!validName(owned_target)) return error.InvalidPeerName;
    if (!std.mem.eql(u8, srv.name, owned_target)) {
        const updated: SavedServer = .{
            .name = owned_target,
            .server = srv.server,
            .endpoint = srv.endpoint,
            .address = srv.address,
            .device_file = srv.device_file,
            .user = srv.user,
            .role = srv.role,
        };
        try saveServer(a, io, home, updated);
        _ = try removeServer(a, io, home, srv.name);
        return try updated.clone(a);
    }
    return try srv.clone(a);
}

pub fn listServers(a: A, io: std.Io, home: []const u8) ![]SavedServer {
    const dir_path = try serversDir(a, home);
    defer a.free(dir_path);
    var dir = std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return try a.alloc(SavedServer, 0),
        else => return err,
    };
    defer dir.close(io);

    var items: std.ArrayList(SavedServer) = .empty;
    errdefer {
        for (items.items) |it| it.deinit(a);
        items.deinit(a);
    }
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file or !std.mem.endsWith(u8, entry.name, ".json")) continue;
        const fpath = try std.fs.path.join(a, &.{ dir_path, entry.name });
        defer a.free(fpath);
        if (readSavedServerFile(a, io, fpath)) |srv| {
            errdefer srv.deinit(a);
            try items.append(a, srv);
        } else |_| {}
    }
    std.mem.sort(SavedServer, items.items, {}, struct {
        fn less(_: void, x: SavedServer, y: SavedServer) bool {
            return std.mem.order(u8, x.name, y.name) == .lt;
        }
    }.less);
    return items.toOwnedSlice(a);
}

pub fn removeServer(a: A, io: std.Io, home: []const u8, name: []const u8) !bool {
    if (!validName(name)) return error.InvalidPeerName;
    const dir_path = try serversDir(a, home);
    defer a.free(dir_path);
    const path = try std.fmt.allocPrint(a, "{s}/{s}.json", .{ dir_path, name });
    defer a.free(path);
    std.Io.Dir.cwd().deleteFile(io, path) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return false,
        else => return err,
    };
    return true;
}

pub const ServerCommand = struct {
    action: []const u8,
    id: []const u8 = "",
    token: []const u8 = "",
    label: []const u8 = "",
    name: []const u8 = "",
    project: []const u8 = "",
    grant: []const u8 = "",
    user: []const u8 = "",
    branch: []const u8 = "",
    offset: u64 = 0,
    size: u64 = 0,
    hash: []const u8 = "",
    os: []const u8 = "",
    arch: []const u8 = "",
    data: []const u8 = "",
    target: []const u8 = "exe",
    visibility: []const u8 = "",
    role: []const u8 = "",
    scope: []const u8 = "",
    url: []const u8 = "",
    weight: u32 = 1,
    expires: i64 = 0,
    force: bool = false,
    restart: bool = true,
    limit: u32 = 2,
};

fn errorCode(err: anyerror) []const u8 {
    return switch (err) {
        error.SqliteConstraint => "PathAlreadyExists",
        error.InvalidJson, error.UnexpectedEndOfInput, error.UnknownField, error.SyntaxError => "InvalidServerCommand",
        else => @errorName(err),
    };
}

pub fn mapControlError(err_opt: ?[]const u8) anyerror {
    const code = err_opt orelse return error.RemoteRejectedRequest;
    const Map = [_]struct { k: []const u8, e: anyerror }{
        .{ .k = "ServerAlreadyClaimed", .e = error.ServerAlreadyClaimed },
        .{ .k = "InvalidPairToken", .e = error.InvalidPairToken },
        .{ .k = "InvalidPairRequest", .e = error.InvalidPairRequest },
        .{ .k = "PairQueueFull", .e = error.PairQueueFull },
        .{ .k = "PairRequestNotFound", .e = error.PairRequestNotFound },
        .{ .k = "PairingRejected", .e = error.PairingRejected },
        .{ .k = "PermissionDenied", .e = error.PermissionDenied },
        .{ .k = "PathAlreadyExists", .e = error.PathAlreadyExists },
        .{ .k = "InvalidRepositoryRegistration", .e = error.InvalidRepositoryRegistration },
        .{ .k = "RepositoryBusyOrUnregistered", .e = error.RepositoryBusyOrUnregistered },
        .{ .k = "RepositoryMustBeDisabledAndIdle", .e = error.RepositoryMustBeDisabledAndIdle },
        .{ .k = "InvalidRepositoryLimit", .e = error.InvalidRepositoryLimit },
        .{ .k = "InvalidGrant", .e = error.InvalidGrant },
        .{ .k = "InvalidBranch", .e = error.InvalidBranch },
        .{ .k = "InvalidRole", .e = error.InvalidRole },
        .{ .k = "InvalidVisibility", .e = error.InvalidVisibility },
        .{ .k = "InvalidInvite", .e = error.InvalidInvite },
        .{ .k = "AccessEntryNotFound", .e = error.AccessEntryNotFound },
        .{ .k = "AmbiguousAccessSelector", .e = error.AmbiguousAccessSelector },
        .{ .k = "CannotRevokeOwner", .e = error.CannotRevokeOwner },
        .{ .k = "AmbiguousServerKey", .e = error.AmbiguousServerKey },
        .{ .k = "ServerKeyNotFound", .e = error.ServerKeyNotFound },
        .{ .k = "CannotRevokeLastServerKey", .e = error.CannotRevokeLastServerKey },
        .{ .k = "InvalidPublicKey", .e = error.InvalidPublicKey },
        .{ .k = "NewOwnerRevoked", .e = error.NewOwnerRevoked },
        .{ .k = "InvalidUpgradeBinary", .e = error.InvalidUpgradeBinary },
        .{ .k = "IncompatibleServerBinary", .e = error.IncompatibleServerBinary },
        .{ .k = "InvalidUpgradeOffset", .e = error.InvalidUpgradeOffset },
        .{ .k = "UpgradeHashMismatch", .e = error.UpgradeHashMismatch },
        .{ .k = "MissingRuntimeLibrary", .e = error.MissingRuntimeLibrary },
        .{ .k = "UpgradeSmokeTestFailed", .e = error.UpgradeSmokeTestFailed },
        .{ .k = "InvalidMirrorUrl", .e = error.InvalidMirrorUrl },
        .{ .k = "InvalidMirrorWeight", .e = error.InvalidMirrorWeight },
        .{ .k = "MirrorNotFound", .e = error.MirrorNotFound },
        .{ .k = "AmbiguousMirrorSelector", .e = error.AmbiguousMirrorSelector },
        .{ .k = "SelfMirrorUnsupported", .e = error.SelfMirrorUnsupported },
        .{ .k = "MirrorCapacityExceeded", .e = error.MirrorCapacityExceeded },
    };
    for (Map) |entry| if (std.mem.eql(u8, code, entry.k)) return entry.e;
    return error.RemoteRejectedRequest;
}

/// Server-side control dispatcher invoked by `src/p2p/host.zig` when
/// `request.project == CONTROL_PROJECT` (`@splat(0)`).
pub fn dispatch(
    a: A,
    io: std.Io,
    registry_path: []const u8,
    endpoint_id: p.Hash,
    endpoint_addr_text: []const u8,
    verified: session.Verified,
    now: i64,
) ![]u8 {
    const body = if (dispatchInner(a, io, registry_path, endpoint_id, endpoint_addr_text, verified, now)) |res_json|
        try collab_store.json(a, .{ .ok = true, .result = try std.json.parseFromSliceLeaky(std.json.Value, a, res_json, .{}) })
    else |err|
        try std.json.Stringify.valueAlloc(a, .{ .ok = false, .err = errorCode(err) }, .{});
    const out = try a.alloc(u8, 1 + body.len);
    out[0] = @backingInt(p.Status.accepted);
    @memcpy(out[1..], body);
    return out;
}

fn dispatchInner(
    a: A,
    io: std.Io,
    registry_path: []const u8,
    endpoint_id: p.Hash,
    endpoint_addr_text: []const u8,
    verified: session.Verified,
    now: i64,
) ![]u8 {
    const cmd = try std.json.parseFromSliceLeaky(ServerCommand, a, verified.request.payload, .{ .ignore_unknown_fields = true });
    const registry = try Registry.open(a, registry_path);
    defer registry.close();
    const meta = try registry.meta(a);
    defer meta.deinit(a);

    const server_hex = try p.hex(a, &meta.id);
    const endpoint_hex = try p.hex(a, &endpoint_id);
    const caller_user = verified.proof.certificate.user;
    const caller_device = verified.proof.certificate.device;

    if (std.mem.eql(u8, cmd.action, "pair_claim")) {
        if (!validToken(cmd.token)) return error.InvalidPairToken;
        try registry.claimWithToken(cmd.token, caller_user, cmd.label, now);
        return collab_store.json(a, .{ .claimed = true, .server = server_hex, .endpoint = endpoint_hex, .address = endpoint_addr_text });
    }
    if (std.mem.eql(u8, cmd.action, "pair_request")) {
        if (cmd.id.len == 0 or cmd.id.len > 64) return error.InvalidPairRequest;
        for (cmd.id) |ch| if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_') return error.InvalidPairRequest;
        const sas = computeSasCode(endpoint_id, caller_user, cmd.id);
        const status = try registry.submitPairRequest(cmd.id, caller_user, caller_device, cmd.label, &sas, now);
        return collab_store.json(a, .{ .id = cmd.id, .status = status, .sas = sas, .server = server_hex, .endpoint = endpoint_hex, .address = endpoint_addr_text });
    }
    if (std.mem.eql(u8, cmd.action, "pair_status")) {
        if (Registry.isClaimed(meta)) {
            if (try registry.isAuthorizedOwner(caller_user)) {
                return collab_store.json(a, .{ .id = cmd.id, .status = "approved", .sas = "0000-0000", .server = server_hex, .endpoint = endpoint_hex, .address = endpoint_addr_text });
            }
            return error.ServerAlreadyClaimed;
        }
        const req = (try registry.getPairRequest(a, cmd.id)) orelse return error.PairRequestNotFound;
        defer req.deinit(a);
        if (!p.eql(req.user, caller_user)) return error.PermissionDenied;
        return collab_store.json(a, .{ .id = req.id, .status = req.status, .sas = req.sas, .server = server_hex, .endpoint = endpoint_hex, .address = endpoint_addr_text });
    }

    // All operations below require the server to be claimed; read discovery allows unprivileged callers,
    // while administrative actions require an authorized owner key in `server_keys`.
    if (!Registry.isClaimed(meta)) {
        return error.PermissionDenied;
    }
    const is_owner = try registry.isAuthorizedOwner(caller_user);

    if (std.mem.eql(u8, cmd.action, "server_connect")) {
        if (cmd.token.len != 0) {
            if (!validToken(cmd.token)) return error.InvalidInvite;
            const red = try registry.redeemAccessToken(a, cmd.token, caller_user, now);
            defer red.deinit(a);
            if (!std.mem.eql(u8, red.scope, "*")) {
                const proj = try registry.resolveProject(red.scope);
                const ent = try registry.lookup(a, proj);
                defer ent.deinit(a);
                const lock = try host.lockRepository(a, io, ent.path);
                defer lock.close(io);
                var db = try db_mod.RepoDb.loadFromFile(a, io, ent.path);
                defer db.deinit();
                const caller_hex = try p.hex(a, &caller_user);
                const rev_key = try std.fmt.allocPrint(a, "p2p.revoke.user.{s}", .{caller_hex});
                if (db.getConfig(rev_key) != null) return error.PermissionDenied;
                const acc_key = try std.fmt.allocPrint(a, "p2p.access.{s}", .{caller_hex});
                const acc_json = try std.json.Stringify.valueAlloc(a, adapter.StoredAccess{
                    .role = red.role,
                    .branch = "project",
                    .label = red.label,
                    .expires = red.grant_expires,
                }, .{});
                try db.setConfig(acc_key, acc_json);
                try db.saveToFile(io, ent.path);
            }
            return collab_store.json(a, .{
                .connected = true,
                .server = server_hex,
                .endpoint = endpoint_hex,
                .address = endpoint_addr_text,
                .role = red.role,
                .scope = red.scope,
            });
        }
        const role_str: []const u8 = if (is_owner)
            "owner"
        else if (try registry.lookupServerRole(caller_user, now)) |sr|
            @tagName(sr.role)
        else
            "guest";
        return collab_store.json(a, .{
            .connected = true,
            .server = server_hex,
            .endpoint = endpoint_hex,
            .address = endpoint_addr_text,
            .role = role_str,
            .scope = "*",
        });
    }

    if (std.mem.eql(u8, cmd.action, "repo_list")) {
        const entries = try registry.list(a);
        defer {
            for (entries) |e| e.deinit(a);
            a.free(entries);
        }
        const sr_opt = if (!is_owner) try registry.lookupServerRole(caller_user, now) else null;
        const Item = struct { project: []const u8, name: []const u8, visibility: []const u8, enabled: bool, active: u32, max_active: u32, mirrors: u32 };
        var rows: std.ArrayList(Item) = .empty;
        for (entries) |e| {
            if (!is_owner) {
                if (!e.enabled) continue;
                if (!(try canCallerReadRepo(a, io, e, verified, now, sr_opt))) continue;
            }
            try rows.append(a, .{
                .project = try p.hex(a, &e.project),
                .name = try a.dupe(u8, e.name),
                .visibility = if (e.is_public) "public" else "private",
                .enabled = e.enabled,
                .active = e.active,
                .max_active = e.max_active,
                .mirrors = try registry.countMirrors(e.project),
            });
        }
        return collab_store.json(a, .{ .items = rows.items });
    }

    if (!is_owner) {
        if (!std.mem.eql(u8, cmd.action, "repo_inspect")) return error.PermissionDenied;
        if (cmd.grant.len != 0 or cmd.branch.len != 0) return error.PermissionDenied;
        const proj = registry.resolveProject(cmd.name) catch return error.RepositoryBusyOrUnregistered;
        const entry = registry.lookup(a, proj) catch return error.RepositoryBusyOrUnregistered;
        defer entry.deinit(a);
        if (!entry.enabled) return error.RepositoryBusyOrUnregistered;
        const sr_opt = try registry.lookupServerRole(caller_user, now);
        if (!(try canCallerReadRepo(a, io, entry, verified, now, sr_opt))) {
            return error.RepositoryBusyOrUnregistered;
        }
        const link = try (collab_link.Link{ .project = proj, .endpoint = endpoint_id, .address = endpoint_addr_text }).format(a);
        const mlist = try registry.listMirrors(a, proj);
        defer {
            for (mlist) |m| m.deinit(a);
            a.free(mlist);
        }
        var mirror_urls: std.ArrayList([]const u8) = .empty;
        for (mlist) |m| try mirror_urls.append(a, m.url);
        const read_eps = try computeReadEndpointsAlloc(a, io, link, entry.active, entry.max_active, mlist);
        defer {
            for (read_eps) |ep| a.free(ep);
            a.free(read_eps);
        }
        return collab_store.json(a, .{
            .project = try p.hex(a, &proj),
            .name = entry.name,
            .visibility = if (entry.is_public) "public" else "private",
            .enabled = entry.enabled,
            .active = entry.active,
            .max_active = entry.max_active,
            .link = link,
            .mirrors = mirror_urls.items,
            .read_endpoints = read_eps,
        });
    }

    if (std.mem.eql(u8, cmd.action, "pair_token_create")) {
        var tok_bytes: [16]u8 = undefined;
        try io.randomSecure(&tok_bytes);
        const tok_hex = try p.hex(a, &tok_bytes);
        const expires = now + 900;
        try registry.createPairToken(tok_hex, expires);
        const link = try (ServerLink{ .endpoint = endpoint_id, .token = tok_hex, .address = endpoint_addr_text }).format(a);
        return collab_store.json(a, .{
            .token = tok_hex,
            .link = link,
            .expires = expires,
            .server = server_hex,
            .endpoint = endpoint_hex,
        });
    }
    if (std.mem.eql(u8, cmd.action, "server_keys_list")) {
        const klist = try registry.listServerKeys(a);
        defer {
            for (klist) |k| k.deinit(a);
            a.free(klist);
        }
        const KeyRow = struct { user: []const u8, label: []const u8, added_at: i64, is_primary: bool };
        var rows: std.ArrayList(KeyRow) = .empty;
        for (klist) |k| {
            try rows.append(a, .{
                .user = try p.hex(a, &k.user),
                .label = try a.dupe(u8, k.label),
                .added_at = k.added_at,
                .is_primary = k.is_primary,
            });
        }
        return collab_store.json(a, .{ .items = rows.items });
    }
    if (std.mem.eql(u8, cmd.action, "server_key_add")) {
        const added_user = p.parseHash(cmd.user) catch return error.InvalidPublicKey;
        const added_hex = try p.hex(a, &added_user);
        const eff_label = if (cmd.label.len != 0) cmd.label else "workstation";
        try addServerKeyAndPropagate(a, io, registry, added_user, eff_label, now);
        return collab_store.json(a, .{ .ok = true, .user = added_hex, .label = eff_label });
    }
    if (std.mem.eql(u8, cmd.action, "server_key_revoke")) {
        const revoked = try revokeServerKeyAndPropagate(a, io, registry, cmd.id);
        return collab_store.json(a, .{ .ok = true, .revoked = try p.hex(a, &revoked) });
    }

    if (std.mem.eql(u8, cmd.action, "server_status")) {
        const entries = try registry.list(a);
        defer {
            for (entries) |e| e.deinit(a);
            a.free(entries);
        }
        return collab_store.json(a, .{
            .server = server_hex,
            .owner = try p.hex(a, &meta.default_owner),
            .endpoint = endpoint_hex,
            .address = endpoint_addr_text,
            .repository_root = meta.root,
            .platform = std.fmt.comptimePrint("{s}-{s}", .{ @tagName(builtin.os.tag), @tagName(builtin.cpu.arch) }),
            .running = true,
            .repositories = entries.len,
        });
    }
    if (std.mem.eql(u8, cmd.action, "upgrade_begin")) {
        return @import("upgrade.zig").handleBegin(a, io, registry_path, cmd);
    }
    if (std.mem.eql(u8, cmd.action, "upgrade_chunk")) {
        return @import("upgrade.zig").handleChunk(a, io, registry_path, cmd);
    }
    if (std.mem.eql(u8, cmd.action, "upgrade_apply")) {
        return @import("upgrade.zig").handleApply(a, io, registry_path, registry, cmd);
    }
    if (std.mem.eql(u8, cmd.action, "repo_create")) {
        if (!validName(cmd.name)) return error.InvalidRepositoryRegistration;
        const is_pub = try parseVisibilityOpt(cmd.visibility);
        const destination = try std.fs.path.join(a, &.{ meta.root, cmd.name });
        try std.Io.Dir.cwd().createDir(io, destination, .fromMode(0o700));
        var registered = false;
        errdefer if (!registered) std.Io.Dir.cwd().deleteTree(io, destination) catch {};
        const vcs = try std.fs.path.join(a, &.{ destination, ".vcs" });
        try std.Io.Dir.cwd().createDir(io, vcs, .fromMode(0o700));
        const db_path = try std.fs.path.join(a, &.{ vcs, "db.vcs" });
        var db = try db_mod.RepoDb.initNew(a, destination);
        defer db.deinit();

        var project: p.Hash = undefined;
        if (cmd.project.len != 0) {
            project = try p.parseHash(cmd.project);
        } else {
            try io.randomSecure(&project);
        }
        try adapter.initialize(&db, project, meta.default_owner);
        if (is_pub) try db.setConfig("p2p.visibility", "public");
        {
            const skeys = try registry.listServerKeys(a);
            defer {
                for (skeys) |sk| sk.deinit(a);
                a.free(skeys);
            }
            for (skeys) |sk| {
                if (!p.eql(sk.user, meta.default_owner)) {
                    const sk_hex = try p.hex(a, &sk.user);
                    try db.setConfig(try std.fmt.allocPrint(a, "p2p.owner_key.{s}", .{sk_hex}), "1");
                }
            }
        }

        if (cmd.grant.len != 0) {
            const grant_raw = try p.unhex(a, cmd.grant);
            const g = try policy_mod.Grant.decode(grant_raw);
            if (!p.eql(g.project, project) or !p.eql(g.user, caller_user)) return error.InvalidGrant;
            try g.verify(a, caller_user);
            const grant_key = try std.fmt.allocPrint(a, "p2p.grant.{s}.{s}.{s}", .{ try p.hex(a, &g.user), @tagName(g.role), g.branch });
            try db.setConfig(grant_key, cmd.grant);
        } else if (cmd.branch.len != 0) {
            if (!p.validBranch(cmd.branch)) return error.InvalidBranch;
            const sg_key = try std.fmt.allocPrint(a, "p2p.server_grant.{s}.{s}", .{ try p.hex(a, &caller_user), cmd.branch });
            try db.setConfig(sg_key, "1");
        }

        try db.saveToFile(io, db_path);
        try registry.registerWithVisibility(project, cmd.name, db_path, is_pub);
        registered = true;

        const link = try (collab_link.Link{ .project = project, .endpoint = endpoint_id, .address = endpoint_addr_text }).format(a);
        return collab_store.json(a, .{
            .project = try p.hex(a, &project),
            .name = cmd.name,
            .visibility = if (is_pub) "public" else "private",
            .link = link,
        });
    }
    if (std.mem.eql(u8, cmd.action, "access_list")) {
        const repo_opt: ?[]const u8 = if (cmd.name.len != 0) cmd.name else null;
        const rows = try listAccessEntries(a, io, registry, repo_opt);
        return collab_store.json(a, .{ .items = rows });
    }
    if (std.mem.eql(u8, cmd.action, "access_grant")) {
        const target_user = p.parseHash(cmd.user) catch return error.InvalidPublicKey;
        const repo_opt: ?[]const u8 = if (cmd.scope.len != 0 and !std.mem.eql(u8, cmd.scope, "*")) cmd.scope else if (cmd.name.len != 0) cmd.name else null;
        try grantAccess(a, io, registry, repo_opt, target_user, cmd.role, cmd.label, now, cmd.expires);
        return collab_store.json(a, .{
            .ok = true,
            .user = try p.hex(a, &target_user),
            .role = cmd.role,
            .scope = repo_opt orelse "*",
            .label = cmd.label,
            .expires = cmd.expires,
        });
    }
    if (std.mem.eql(u8, cmd.action, "access_invite")) {
        const repo_opt: ?[]const u8 = if (cmd.scope.len != 0 and !std.mem.eql(u8, cmd.scope, "*")) cmd.scope else if (cmd.name.len != 0) cmd.name else null;
        const inv = try createAccessInvite(a, io, registry, endpoint_id, endpoint_addr_text, repo_opt, cmd.role, cmd.label, now, cmd.expires);
        return collab_store.json(a, inv);
    }
    if (std.mem.eql(u8, cmd.action, "access_revoke")) {
        const repo_opt: ?[]const u8 = if (cmd.scope.len != 0 and !std.mem.eql(u8, cmd.scope, "*")) cmd.scope else if (cmd.name.len != 0) cmd.name else null;
        const revoked = try revokeAccess(a, io, registry, repo_opt, cmd.id);
        return collab_store.json(a, .{
            .ok = true,
            .revoked = try p.hex(a, &revoked),
            .scope = repo_opt orelse "*",
        });
    }

    const project = try registry.resolveProject(cmd.name);
    if (std.mem.eql(u8, cmd.action, "repo_inspect")) {
        const entry = try registry.lookup(a, project);
        defer entry.deinit(a);
        const lock = try host.lockRepository(a, io, entry.path);
        defer lock.close(io);
        const caller_hex = try p.hex(a, &caller_user);
        const needs_full = cmd.grant.len != 0 or cmd.branch.len != 0 or !p.eql(caller_user, meta.default_owner);
        var db = if (needs_full)
            try db_mod.RepoDb.loadFromFile(a, io, entry.path)
        else
            try db_mod.RepoDb.loadFromFileLazy(a, io, entry.path);
        defer db.deinit();
        if (!p.eql(try adapter.projectId(&db), project)) return error.RegisteredProjectChanged;
        const repo_owner = try adapter.ownerId(&db);
        var dirty = false;
        if (!p.eql(caller_user, repo_owner)) {
            const rev_key = try std.fmt.allocPrint(a, "p2p.revoke.user.{s}", .{caller_hex});
            const ok_key = try std.fmt.allocPrint(a, "p2p.owner_key.{s}", .{caller_hex});
            if (db.getConfig(rev_key) == null and db.getConfig(ok_key) == null) {
                try db.setConfig(ok_key, "1");
                dirty = true;
            }
        }
        if (cmd.grant.len != 0) {
            const grant_raw = try p.unhex(a, cmd.grant);
            const g = try policy_mod.Grant.decode(grant_raw);
            if (!p.eql(g.project, project) or !p.eql(g.user, caller_user)) return error.InvalidGrant;
            try g.verify(a, caller_user);
            const grant_key = try std.fmt.allocPrint(a, "p2p.grant.{s}.{s}.{s}", .{ try p.hex(a, &g.user), @tagName(g.role), g.branch });
            if (db.getConfig(grant_key) == null) {
                try db.setConfig(grant_key, cmd.grant);
                dirty = true;
            }
        } else if (cmd.branch.len != 0) {
            if (!p.validBranch(cmd.branch)) return error.InvalidBranch;
            const sg_key = try std.fmt.allocPrint(a, "p2p.server_grant.{s}.{s}", .{ caller_hex, cmd.branch });
            if (db.getConfig(sg_key) == null) {
                try db.setConfig(sg_key, "1");
                dirty = true;
            }
        }
        if (dirty) try db.saveToFile(io, entry.path);
        const link = try (collab_link.Link{ .project = project, .endpoint = endpoint_id, .address = endpoint_addr_text }).format(a);
        const mlist = try registry.listMirrors(a, project);
        defer {
            for (mlist) |m| m.deinit(a);
            a.free(mlist);
        }
        var mirror_urls: std.ArrayList([]const u8) = .empty;
        for (mlist) |m| try mirror_urls.append(a, m.url);
        const read_eps = try computeReadEndpointsAlloc(a, io, link, entry.active, entry.max_active, mlist);
        defer {
            for (read_eps) |ep| a.free(ep);
            a.free(read_eps);
        }
        return collab_store.json(a, .{
            .project = try p.hex(a, &project),
            .name = entry.name,
            .visibility = if (entry.is_public) "public" else "private",
            .enabled = entry.enabled,
            .active = entry.active,
            .max_active = entry.max_active,
            .health = try db.verifyIntegrity(),
            .owner = try p.hex(a, &repo_owner),
            .link = link,
            .mirrors = mirror_urls.items,
            .read_endpoints = read_eps,
        });
    } else if (std.mem.eql(u8, cmd.action, "repo_visibility")) {
        const vis = try setRepoVisibility(a, io, registry, cmd.name, if (cmd.visibility.len != 0) cmd.visibility else null);
        return collab_store.json(a, .{ .ok = true, .name = cmd.name, .visibility = vis });
    } else if (std.mem.eql(u8, cmd.action, "repo_mirror_list")) {
        const mlist = try registry.listMirrors(a, project);
        defer {
            for (mlist) |m| m.deinit(a);
            a.free(mlist);
        }
        const MirrorRow = struct { url: []const u8, endpoint: []const u8, weight: u32, added_at: i64 };
        var rows: std.ArrayList(MirrorRow) = .empty;
        for (mlist) |m| {
            const ep_hex: []const u8 = if (collab_link.Link.parse(m.url)) |lnk|
                try p.hex(a, &lnk.endpoint)
            else |_|
                "";
            try rows.append(a, .{ .url = m.url, .endpoint = ep_hex, .weight = m.weight, .added_at = m.added_at });
        }
        return collab_store.json(a, .{ .project = try p.hex(a, &project), .name = cmd.name, .items = rows.items });
    } else if (std.mem.eql(u8, cmd.action, "repo_mirror_add")) {
        const norm = try normalizeMirrorUrlAlloc(a, project, endpoint_id, cmd.url);
        const eff_weight = if (cmd.weight == 0) @as(u32, 1) else cmd.weight;
        try registry.addMirror(project, norm, eff_weight, now);
        return collab_store.json(a, .{ .ok = true, .name = cmd.name, .url = norm, .weight = eff_weight });
    } else if (std.mem.eql(u8, cmd.action, "repo_mirror_remove")) {
        const removed = try registry.removeMirror(a, project, cmd.url);
        return collab_store.json(a, .{ .ok = true, .name = cmd.name, .removed = removed });
    } else if (std.mem.eql(u8, cmd.action, "repo_enable")) {
        try registry.setEnabled(project, true);
        return collab_store.json(a, .{ .ok = true });
    } else if (std.mem.eql(u8, cmd.action, "repo_disable")) {
        try registry.setEnabled(project, false);
        return collab_store.json(a, .{ .ok = true });
    } else if (std.mem.eql(u8, cmd.action, "repo_limit")) {
        try registry.setLimit(project, cmd.limit);
        return collab_store.json(a, .{ .ok = true });
    } else if (std.mem.eql(u8, cmd.action, "repo_unregister")) {
        try registry.unregister(project);
        return collab_store.json(a, .{ .ok = true });
    }
    return error.InvalidServerCommand;
}

pub fn callServerRaw(
    backing: A,
    io: std.Io,
    target_addr: []const u8,
    expected_endpoint: p.Hash,
    creds: identity.Credentials,
    cmd: ServerCommand,
    local_network: bool,
) ![]u8 {
    return callServerRawWithSession(backing, io, target_addr, expected_endpoint, creds, cmd, local_network, null);
}

pub fn callServerRawWithSession(
    backing: A,
    io: std.Io,
    target_addr: []const u8,
    expected_endpoint: p.Hash,
    creds: identity.Credentials,
    cmd: ServerCommand,
    local_network: bool,
    session_opt: ?*client.Session,
) ![]u8 {
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();

    const payload = try std.json.Stringify.valueAlloc(a, cmd, .{});
    var req_id: [16]u8 = undefined;
    try io.randomSecure(&req_id);
    const req: p.Request = .{
        .project = CONTROL_PROJECT,
        .id = req_id,
        .operation = .rpc,
        .branch = "server",
        .expected = @splat(0),
        .proposed = @splat(0),
        .payload = payload,
    };
    var seed: p.Hash = undefined;
    try io.randomSecure(&seed);
    defer @memset(&seed, 0);

    const resp = try client.exchangePinnedWithSession(a, io, seed, session_opt, target_addr, local_network, creds, req, expected_endpoint);
    return try backing.dupe(u8, resp[1..]);
}

pub fn callServerResult(
    a: A,
    io: std.Io,
    target_addr: []const u8,
    expected_endpoint: p.Hash,
    creds: identity.Credentials,
    cmd: ServerCommand,
    local_network: bool,
    comptime T: type,
) !T {
    return callServerResultWithSession(a, io, target_addr, expected_endpoint, creds, cmd, local_network, null, T);
}

pub fn callServerResultWithSession(
    a: A,
    io: std.Io,
    target_addr: []const u8,
    expected_endpoint: p.Hash,
    creds: identity.Credentials,
    cmd: ServerCommand,
    local_network: bool,
    session_opt: ?*client.Session,
    comptime T: type,
) !T {
    const raw = try callServerRawWithSession(a, io, target_addr, expected_endpoint, creds, cmd, local_network, session_opt);
    const Reply = struct { ok: bool, result: ?T = null, err: ?[]const u8 = null };
    const parsed = try std.json.parseFromSliceLeaky(Reply, a, raw, .{ .allocate = .alloc_always, .ignore_unknown_fields = true });
    if (!parsed.ok) return mapControlError(parsed.err);
    return parsed.result orelse return error.InvalidServerResponse;
}

fn maybeRefreshServerAddress(a: A, io: std.Io, home: []const u8, srv: *SavedServer, new_addr: []const u8) void {
    if (new_addr.len == 0 or !validAddress(new_addr) or std.mem.eql(u8, srv.address, new_addr)) return;
    const duped = a.dupe(u8, new_addr) catch return;
    a.free(srv.address);
    srv.address = duped;
    saveServer(a, io, home, srv.*) catch {};
}

fn signOwnerMaintainerGrantHex(a: A, owner_kp: identity.KeyPair, project: p.Hash, branch: []const u8) ![]u8 {
    var g: policy_mod.Grant = .{
        .project = project,
        .user = owner_kp.public_key.toBytes(),
        .role = .maintainer,
        .branch = branch,
        .expires = db_mod.currentUnixTimestampSec() + 10 * 365 * 86400,
    };
    try g.sign(a, owner_kp);
    const enc = try g.encode(a);
    defer a.free(enc);
    return try p.hex(a, enc);
}

pub fn normalizeMirrorUrlAlloc(a: A, repo_project: p.Hash, self_endpoint_opt: ?p.Hash, raw_url: []const u8) ![]u8 {
    if (std.mem.startsWith(u8, raw_url, "zigvcs://")) {
        const lnk = collab_link.Link.parse(raw_url) catch return error.InvalidMirrorUrl;
        if (lnk.invite.len != 0 or !p.eql(lnk.project, repo_project)) return error.InvalidMirrorUrl;
        if (self_endpoint_opt) |self_ep| if (p.eql(lnk.endpoint, self_ep)) return error.SelfMirrorUnsupported;
        return (collab_link.Link{ .project = repo_project, .endpoint = lnk.endpoint, .address = lnk.address }).format(a);
    }
    if (ServerLink.parse(raw_url)) |slink| {
        if (slink.token.len != 0 or slink.invite.len != 0) return error.InvalidMirrorUrl;
        if (self_endpoint_opt) |self_ep| if (p.eql(slink.endpoint, self_ep)) return error.SelfMirrorUnsupported;
        return (collab_link.Link{ .project = repo_project, .endpoint = slink.endpoint, .address = slink.address }).format(a);
    } else |_| {}
    return error.InvalidMirrorUrl;
}

pub fn computeReadEndpointsAlloc(
    a: A,
    io: std.Io,
    primary_link: []const u8,
    active: u32,
    max_active: u32,
    mirrors: []const @import("registry.zig").MirrorEntry,
) ![][]u8 {
    var out: std.ArrayList([]u8) = .empty;
    errdefer {
        for (out.items) |it| a.free(it);
        out.deinit(a);
    }
    if (mirrors.len == 0) {
        try out.append(a, try a.dupe(u8, primary_link));
        return out.toOwnedSlice(a);
    }
    const Candidate = struct { url: []const u8, weight: u64, used: bool = false };
    var pool: std.ArrayList(Candidate) = .empty;
    defer pool.deinit(a);
    const primary_busy = active >= max_active;
    if (!primary_busy) {
        const p_weight: u64 = @max(@as(u64, 1), @as(u64, max_active - active));
        try pool.append(a, .{ .url = primary_link, .weight = p_weight });
    }
    for (mirrors) |m| {
        try pool.append(a, .{ .url = m.url, .weight = @max(@as(u64, 1), @as(u64, m.weight)) });
    }
    var drawn: usize = 0;
    while (drawn < pool.items.len) : (drawn += 1) {
        var total_w: u64 = 0;
        for (pool.items) |c| if (!c.used) {
            total_w += c.weight;
        };
        var rbuf: [8]u8 = undefined;
        io.randomSecure(&rbuf) catch @memset(&rbuf, 0);
        var pick = if (total_w > 0) std.mem.readInt(u64, &rbuf, .little) % total_w else 0;
        for (pool.items) |*c| {
            if (c.used) continue;
            if (pick < c.weight) {
                c.used = true;
                try out.append(a, try a.dupe(u8, c.url));
                break;
            }
            pick -= c.weight;
        }
    }
    if (primary_busy) {
        try out.append(a, try a.dupe(u8, primary_link));
    }
    return out.toOwnedSlice(a);
}

pub fn ensureRemoteRepoForPush(
    a: A,
    io: std.Io,
    home: []const u8,
    server_opt: ?[]const u8,
    repo_name: []const u8,
    branch: []const u8,
    local_network: bool,
    visibility_opt: ?[]const u8,
) !struct { server: SavedServer, link: []const u8, created: bool, mirrors: []const []const u8 } {
    if (!validName(repo_name)) return error.InvalidRepositoryRegistration;
    var srv = try loadServer(a, io, home, server_opt);
    errdefer srv.deinit(a);
    const endpoint = try p.parseHash(srv.endpoint);
    const creds = try keys.readDevice(a, io, srv.device_file);
    const is_owner_prof = srv.isOwnerProfile();
    const defs: defaults_mod.Defaults = .{ .root = home };
    const has_user = defs.hasUserKey(a, io);
    const owner_kp_opt: ?identity.KeyPair = if (is_owner_prof and has_user) blk_uk: {
        const uk = try defs.user(a, io);
        if (!p.eql(uk.public_key.toBytes(), creds.certificate.user)) return error.PeerCredentialChanged;
        break :blk_uk uk;
    } else null;
    const grant_branch = if (branch.len != 0) branch else "main";

    const ListRes = struct {
        items: []struct { project: []const u8, name: []const u8, enabled: bool = true, active: u32 = 0, max_active: u32 = 2 },
    };
    const listed = try callServerResult(a, io, srv.targetAddress(), endpoint, creds, .{ .action = "repo_list" }, local_network, ListRes);
    for (listed.items) |it| {
        if (std.mem.eql(u8, it.name, repo_name)) {
            const proj_bytes = try p.parseHash(it.project);
            const grant_hex: []const u8 = if (is_owner_prof)
                (if (owner_kp_opt) |uk| try signOwnerMaintainerGrantHex(a, uk, proj_bytes, grant_branch) else "")
            else
                "";
            const InspectRes = struct { link: []const u8, mirrors: []const []const u8 = &.{} };
            const insp = try callServerResult(a, io, srv.targetAddress(), endpoint, creds, .{
                .action = "repo_inspect",
                .name = repo_name,
                .grant = grant_hex,
                .branch = if (is_owner_prof and grant_hex.len == 0) grant_branch else "",
            }, local_network, InspectRes);
            if (visibility_opt) |vis| {
                const VisRes = struct { ok: bool = true };
                _ = try callServerResult(a, io, srv.targetAddress(), endpoint, creds, .{
                    .action = "repo_visibility",
                    .name = repo_name,
                    .visibility = vis,
                }, local_network, VisRes);
            }
            if (collab_link.Link.parse(insp.link)) |plink| {
                maybeRefreshServerAddress(a, io, home, &srv, plink.address);
            } else |_| {}
            return .{ .server = srv, .link = insp.link, .created = false, .mirrors = insp.mirrors };
        }
    }

    var proj_bytes: p.Hash = undefined;
    try io.randomSecure(&proj_bytes);
    const proj_hex = try p.hex(a, &proj_bytes);
    const grant_hex: []const u8 = if (is_owner_prof)
        (if (owner_kp_opt) |uk| try signOwnerMaintainerGrantHex(a, uk, proj_bytes, grant_branch) else "")
    else
        "";

    const CreateRes = struct { project: []const u8, name: []const u8, link: []const u8 };
    const created = try callServerResult(a, io, srv.targetAddress(), endpoint, creds, .{
        .action = "repo_create",
        .name = repo_name,
        .project = proj_hex,
        .grant = grant_hex,
        .branch = if (is_owner_prof and grant_hex.len == 0) grant_branch else "",
        .visibility = visibility_opt orelse "",
    }, local_network, CreateRes);
    if (collab_link.Link.parse(created.link)) |plink| {
        maybeRefreshServerAddress(a, io, home, &srv, plink.address);
    } else |_| {}
    return .{ .server = srv, .link = created.link, .created = true, .mirrors = &.{} };
}

pub const RemoteRepoInspect = struct {
    server: SavedServer,
    link: []u8,
    mirrors: [][]u8,
    read_endpoints: [][]u8,

    pub fn deinit(self: RemoteRepoInspect, a: A) void {
        self.server.deinit(a);
        a.free(self.link);
        for (self.mirrors) |m| a.free(m);
        a.free(self.mirrors);
        for (self.read_endpoints) |ep| a.free(ep);
        a.free(self.read_endpoints);
    }
};

pub fn inspectRemoteRepoForClone(
    backing: A,
    io: std.Io,
    home: []const u8,
    server_name: []const u8,
    repo_name: []const u8,
    local_network: bool,
) !RemoteRepoInspect {
    if (!validName(repo_name)) return error.InvalidRepositoryRegistration;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    var srv = try loadServer(a, io, home, server_name);
    const endpoint = try p.parseHash(srv.endpoint);
    const creds = try keys.readDevice(a, io, srv.device_file);
    const InspectRes = struct { link: []const u8, mirrors: []const []const u8 = &.{}, read_endpoints: []const []const u8 = &.{} };
    const insp = try callServerResult(a, io, srv.targetAddress(), endpoint, creds, .{ .action = "repo_inspect", .name = repo_name }, local_network, InspectRes);
    if (collab_link.Link.parse(insp.link)) |plink| {
        maybeRefreshServerAddress(a, io, home, &srv, plink.address);
    } else |_| {}
    const out_srv = try srv.clone(backing);
    errdefer out_srv.deinit(backing);
    const out_link = try backing.dupe(u8, insp.link);
    errdefer backing.free(out_link);

    var out_mirrors = try backing.alloc([]u8, insp.mirrors.len);
    var m_done: usize = 0;
    errdefer {
        for (out_mirrors[0..m_done]) |m| backing.free(m);
        backing.free(out_mirrors);
    }
    for (insp.mirrors, 0..) |m, idx| {
        out_mirrors[idx] = try backing.dupe(u8, m);
        m_done = idx + 1;
    }

    var out_eps = try backing.alloc([]u8, insp.read_endpoints.len);
    var e_done: usize = 0;
    errdefer {
        for (out_eps[0..e_done]) |ep| backing.free(ep);
        backing.free(out_eps);
    }
    for (insp.read_endpoints, 0..) |ep, idx| {
        out_eps[idx] = try backing.dupe(u8, ep);
        e_done = idx + 1;
    }

    return .{ .server = out_srv, .link = out_link, .mirrors = out_mirrors, .read_endpoints = out_eps };
}

pub fn ensureMirrorRepoOnPairedServer(
    backing: A,
    io: std.Io,
    home: []const u8,
    mirror_server_name: []const u8,
    mirror_repo_name: []const u8,
    expected_project: p.Hash,
    visibility: []const u8,
    local_network: bool,
) ![]u8 {
    if (!validName(mirror_repo_name)) return error.InvalidRepositoryRegistration;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    const srv = try loadServer(a, io, home, mirror_server_name);
    const endpoint = try p.parseHash(srv.endpoint);
    const creds = try keys.readDevice(a, io, srv.device_file);
    const is_owner_prof = srv.isOwnerProfile();
    const defs: defaults_mod.Defaults = .{ .root = home };
    const has_user = defs.hasUserKey(a, io);
    const owner_kp_opt: ?identity.KeyPair = if (is_owner_prof and has_user) blk_uk: {
        const uk = try defs.user(a, io);
        if (!p.eql(uk.public_key.toBytes(), creds.certificate.user)) return error.PeerCredentialChanged;
        break :blk_uk uk;
    } else null;
    const expected_proj_hex = try p.hex(a, &expected_project);

    const ListRes = struct {
        items: []struct { project: []const u8, name: []const u8, enabled: bool = true },
    };
    const listed = try callServerResult(a, io, srv.targetAddress(), endpoint, creds, .{ .action = "repo_list" }, local_network, ListRes);
    var existing_name: ?[]const u8 = null;
    for (listed.items) |it| {
        if (std.mem.eql(u8, it.project, expected_proj_hex)) {
            existing_name = it.name;
            break;
        }
        if (std.mem.eql(u8, it.name, mirror_repo_name)) {
            return error.RepositoryIdentityMismatch;
        }
    }

    if (existing_name) |ename| {
        const grant_hex: []const u8 = if (is_owner_prof)
            (if (owner_kp_opt) |uk| try signOwnerMaintainerGrantHex(a, uk, expected_project, "main") else "")
        else
            "";
        const InspectRes = struct { project: []const u8, link: []const u8 };
        const insp = try callServerResult(a, io, srv.targetAddress(), endpoint, creds, .{
            .action = "repo_inspect",
            .name = ename,
            .grant = grant_hex,
            .branch = if (is_owner_prof and grant_hex.len == 0) "main" else "",
        }, local_network, InspectRes);
        if (!std.mem.eql(u8, insp.project, expected_proj_hex)) return error.RepositoryIdentityMismatch;
        if (is_owner_prof and visibility.len != 0) {
            const VisRes = struct { ok: bool = true };
            _ = try callServerResult(a, io, srv.targetAddress(), endpoint, creds, .{
                .action = "repo_visibility",
                .name = ename,
                .visibility = visibility,
            }, local_network, VisRes);
        }
        return try backing.dupe(u8, insp.link);
    }

    if (!is_owner_prof) return error.PermissionDenied;
    const grant_hex: []const u8 = if (owner_kp_opt) |uk|
        try signOwnerMaintainerGrantHex(a, uk, expected_project, "main")
    else
        "";
    const CreateRes = struct { project: []const u8, name: []const u8, link: []const u8 };
    const created = try callServerResult(a, io, srv.targetAddress(), endpoint, creds, .{
        .action = "repo_create",
        .name = mirror_repo_name,
        .project = expected_proj_hex,
        .grant = grant_hex,
        .branch = if (grant_hex.len == 0) "main" else "",
        .visibility = visibility,
    }, local_network, CreateRes);
    return try backing.dupe(u8, created.link);
}

pub fn addServerKeyAndPropagate(a: A, io: std.Io, registry: Registry, added_user: p.Hash, label: []const u8, now: i64) !void {
    const added_hex = try p.hex(a, &added_user);
    defer a.free(added_hex);
    const rev_cfg_key = try std.fmt.allocPrint(a, "p2p.revoke.user.{s}", .{added_hex});
    defer a.free(rev_cfg_key);
    const ok_cfg_key = try std.fmt.allocPrint(a, "p2p.owner_key.{s}", .{added_hex});
    defer a.free(ok_cfg_key);
    const entries = try registry.list(a);
    defer {
        for (entries) |e| e.deinit(a);
        a.free(entries);
    }
    for (entries) |e| {
        const lock = try host.lockRepository(a, io, e.path);
        defer lock.close(io);
        var db = db_mod.RepoDb.loadFromFileLazy(a, io, e.path) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        defer db.deinit();
        if (db.getConfig(rev_cfg_key) != null) return error.NewOwnerRevoked;
    }
    try registry.addServerKey(added_user, label, now);
    for (entries) |e| {
        const lock = try host.lockRepository(a, io, e.path);
        defer lock.close(io);
        var db = db_mod.RepoDb.loadFromFile(a, io, e.path) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        defer db.deinit();
        const repo_owner = adapter.ownerId(&db) catch continue;
        if (!p.eql(added_user, repo_owner) and db.getConfig(ok_cfg_key) == null) {
            try db.setConfig(ok_cfg_key, "1");
            try db.saveToFile(io, e.path);
        }
    }
}

pub fn revokeServerKeyAndPropagate(a: A, io: std.Io, registry: Registry, selector: []const u8) !p.Hash {
    const revoked = try registry.revokeServerKey(a, selector);
    const rev_hex = try p.hex(a, &revoked);
    defer a.free(rev_hex);
    const rev_cfg_key = try std.fmt.allocPrint(a, "p2p.revoke.user.{s}", .{rev_hex});
    defer a.free(rev_cfg_key);
    const ok_cfg_key = try std.fmt.allocPrint(a, "p2p.owner_key.{s}", .{rev_hex});
    defer a.free(ok_cfg_key);
    const sg_prefix = try std.fmt.allocPrint(a, "p2p.server_grant.{s}.", .{rev_hex});
    defer a.free(sg_prefix);
    const entries = try registry.list(a);
    defer {
        for (entries) |e| e.deinit(a);
        a.free(entries);
    }
    for (entries) |e| {
        const lock = try host.lockRepository(a, io, e.path);
        defer lock.close(io);
        var db = db_mod.RepoDb.loadFromFile(a, io, e.path) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        defer db.deinit();
        try db.setConfig(rev_cfg_key, "1");
        _ = db.unsetConfig(ok_cfg_key);
        var rm_keys: std.ArrayList([]const u8) = .empty;
        defer {
            for (rm_keys.items) |rk| a.free(rk);
            rm_keys.deinit(a);
        }
        for (db.configs.items) |cfg| {
            if (std.mem.startsWith(u8, cfg.name, sg_prefix)) {
                try rm_keys.append(a, try a.dupe(u8, cfg.name));
            }
        }
        for (rm_keys.items) |rk| _ = db.unsetConfig(rk);
        try db.saveToFile(io, e.path);
    }
    return revoked;
}

pub fn formatCompactAddress(addr: []const u8, buf: *[64]u8) []const u8 {
    if (addr.len == 0) return "(discovery)";
    if (std.mem.startsWith(u8, addr, "endpoint") and addr.len > 28) {
        return std.fmt.bufPrint(buf, "iroh-relay ({s}..{s})", .{ addr[8..18], addr[addr.len - 6 ..] }) catch addr;
    }
    if (addr.len > 44) {
        return std.fmt.bufPrint(buf, "{s}..{s}", .{ addr[0..28], addr[addr.len - 10 ..] }) catch addr;
    }
    return addr;
}

pub fn formatCompactLink(link_str: []const u8, buf: *[96]u8) []const u8 {
    if (collab_link.Link.parse(link_str)) |lnk| {
        const proj_hex = std.fmt.bytesToHex(lnk.project, .lower);
        const ep_hex = std.fmt.bytesToHex(lnk.endpoint, .lower);
        return std.fmt.bufPrint(buf, "zigvcs://{s}../{s}..", .{ proj_hex[0..12], ep_hex[0..12] }) catch link_str;
    } else |_| return link_str;
}

fn parseVisibilityOpt(vis: []const u8) !bool {
    if (vis.len == 0 or std.mem.eql(u8, vis, "private")) return false;
    if (std.mem.eql(u8, vis, "public")) return true;
    return error.InvalidVisibility;
}

fn canCallerReadRepo(
    a: A,
    io: std.Io,
    entry: @import("registry.zig").Entry,
    verified: session.Verified,
    now: i64,
    sr_opt: anytype,
) !bool {
    const lock = repo_lock.acquireShared(a, io, entry.path) catch return false;
    defer lock.close(io);
    var db = db_mod.RepoDb.loadFromFileLazy(a, io, entry.path) catch return false;
    defer db.deinit();
    var ad: adapter.Adapter = .{
        .db = &db,
        .io = io,
        .force_public = entry.is_public,
        .server_role = if (sr_opt) |sr| sr.role else null,
        .server_role_user = verified.proof.certificate.user,
        .server_role_expires = if (sr_opt) |sr| sr.expires else std.math.maxInt(i64),
    };
    const pol = ad.repository().getPolicy(a) catch return false;
    return pol.member(verified.proof.certificate, now);
}

pub fn setRepoVisibility(
    a: A,
    io: std.Io,
    registry: Registry,
    repo_name: []const u8,
    vis_opt: ?[]const u8,
) ![]const u8 {
    const project = try registry.resolveProject(repo_name);
    const entry = try registry.lookup(a, project);
    defer entry.deinit(a);
    if (vis_opt == null) {
        return if (entry.is_public) "public" else "private";
    }
    const vis = vis_opt.?;
    const is_pub = if (std.mem.eql(u8, vis, "public"))
        true
    else if (std.mem.eql(u8, vis, "private"))
        false
    else
        return error.InvalidVisibility;

    const lock = try host.lockRepository(a, io, entry.path);
    defer lock.close(io);
    var db = try db_mod.RepoDb.loadFromFile(a, io, entry.path);
    defer db.deinit();
    if (is_pub) {
        try db.setConfig("p2p.visibility", "public");
    } else {
        _ = db.unsetConfig("p2p.visibility");
    }
    try db.saveToFile(io, entry.path);
    try registry.setVisibility(project, is_pub);
    return if (is_pub) "public" else "private";
}

pub const AccessRow = struct {
    user: []const u8,
    role: []const u8,
    scope: []const u8,
    label: []const u8,
    expires: i64,
    revoked: bool = false,
};

pub const InviteInfo = struct {
    token: []const u8,
    link: []const u8,
    scope: []const u8,
    role: []const u8,
    label: []const u8,
    expires: i64,
    grant_expires: i64,
};

fn collectRepoAccessRows(a: A, io: std.Io, entry: @import("registry.zig").Entry, rows: *std.ArrayList(AccessRow)) !void {
    const lock = try host.lockRepository(a, io, entry.path);
    defer lock.close(io);
    var db = db_mod.RepoDb.loadFromFileLazy(a, io, entry.path) catch return;
    defer db.deinit();
    for (db.configs.items) |cfg| {
        if (std.mem.startsWith(u8, cfg.name, "p2p.access.")) {
            const u_hex = cfg.name["p2p.access.".len..];
            const parsed = std.json.parseFromSliceLeaky(adapter.StoredAccess, a, cfg.path, .{ .ignore_unknown_fields = true }) catch continue;
            const rev_key = try std.fmt.allocPrint(a, "p2p.revoke.user.{s}", .{u_hex});
            try rows.append(a, .{
                .user = try a.dupe(u8, u_hex),
                .role = try a.dupe(u8, parsed.role),
                .scope = try a.dupe(u8, entry.name),
                .label = try a.dupe(u8, parsed.label),
                .expires = parsed.expires,
                .revoked = db.getConfig(rev_key) != null,
            });
        } else if (std.mem.startsWith(u8, cfg.name, "p2p.grant.")) {
            const raw = p.unhex(a, cfg.path) catch continue;
            const g = policy_mod.Grant.decode(raw) catch continue;
            const u_hex = try p.hex(a, &g.user);
            const rev_key = try std.fmt.allocPrint(a, "p2p.revoke.user.{s}", .{u_hex});
            try rows.append(a, .{
                .user = u_hex,
                .role = try a.dupe(u8, @tagName(g.role)),
                .scope = try std.fmt.allocPrint(a, "{s}:{s}", .{ entry.name, g.branch }),
                .label = "",
                .expires = g.expires,
                .revoked = db.getConfig(rev_key) != null,
            });
        }
    }
}

pub fn listAccessEntries(a: A, io: std.Io, registry: Registry, repo_opt: ?[]const u8) ![]AccessRow {
    var rows: std.ArrayList(AccessRow) = .empty;
    if (repo_opt) |rname| {
        const proj = try registry.resolveProject(rname);
        const entry = try registry.lookup(a, proj);
        defer entry.deinit(a);
        try collectRepoAccessRows(a, io, entry, &rows);
        return rows.toOwnedSlice(a);
    }
    const srv_rows = try registry.listServerAccess(a);
    defer {
        for (srv_rows) |sr| sr.deinit(a);
        a.free(srv_rows);
    }
    for (srv_rows) |sr| {
        try rows.append(a, .{
            .user = try p.hex(a, &sr.user),
            .role = try a.dupe(u8, sr.role),
            .scope = "*",
            .label = try a.dupe(u8, sr.label),
            .expires = sr.expires,
            .revoked = false,
        });
    }
    const entries = try registry.list(a);
    defer {
        for (entries) |e| e.deinit(a);
        a.free(entries);
    }
    for (entries) |e| try collectRepoAccessRows(a, io, e, &rows);
    return rows.toOwnedSlice(a);
}

pub fn grantAccess(
    a: A,
    io: std.Io,
    registry: Registry,
    repo_opt: ?[]const u8,
    target_user: p.Hash,
    role: []const u8,
    label: []const u8,
    now: i64,
    expires: i64,
) !void {
    const zero: p.Hash = @splat(0);
    if (p.eql(target_user, zero)) return error.InvalidPublicKey;
    _ = identity.Ed25519.PublicKey.fromBytes(target_user) catch return error.InvalidPublicKey;
    if (Registry.validAccessRole(role) == null) return error.InvalidRole;
    const u_hex = try p.hex(a, &target_user);
    defer a.free(u_hex);
    const rev_key = try std.fmt.allocPrint(a, "p2p.revoke.user.{s}", .{u_hex});
    defer a.free(rev_key);

    if (repo_opt) |rname| {
        const proj = try registry.resolveProject(rname);
        const entry = try registry.lookup(a, proj);
        defer entry.deinit(a);
        const lock = try host.lockRepository(a, io, entry.path);
        defer lock.close(io);
        var db = try db_mod.RepoDb.loadFromFile(a, io, entry.path);
        defer db.deinit();
        _ = db.unsetConfig(rev_key);
        const acc_key = try std.fmt.allocPrint(a, "p2p.access.{s}", .{u_hex});
        defer a.free(acc_key);
        const acc_json = try std.json.Stringify.valueAlloc(a, adapter.StoredAccess{
            .role = role,
            .branch = "project",
            .label = label,
            .expires = expires,
        }, .{});
        defer a.free(acc_json);
        try db.setConfig(acc_key, acc_json);
        try db.saveToFile(io, entry.path);
        return;
    }

    try registry.grantServerAccess(target_user, role, label, now, expires);
    const entries = try registry.list(a);
    defer {
        for (entries) |e| e.deinit(a);
        a.free(entries);
    }
    for (entries) |e| {
        const lock = try host.lockRepository(a, io, e.path);
        defer lock.close(io);
        var db = db_mod.RepoDb.loadFromFile(a, io, e.path) catch continue;
        defer db.deinit();
        if (db.unsetConfig(rev_key)) {
            try db.saveToFile(io, e.path);
        }
    }
}

pub fn createAccessInvite(
    a: A,
    io: std.Io,
    registry: Registry,
    endpoint_id: p.Hash,
    addr_text: []const u8,
    repo_opt: ?[]const u8,
    role: []const u8,
    label: []const u8,
    now: i64,
    grant_expires: i64,
) !InviteInfo {
    if (Registry.validAccessRole(role) == null) return error.InvalidRole;
    var scope: []const u8 = "*";
    var repo_name: []const u8 = "";
    if (repo_opt) |rname| {
        const proj = try registry.resolveProject(rname);
        const entry = try registry.lookup(a, proj);
        defer entry.deinit(a);
        scope = try a.dupe(u8, entry.name);
        repo_name = scope;
    }
    var tok_bytes: [16]u8 = undefined;
    try io.randomSecure(&tok_bytes);
    const tok_hex = try p.hex(a, &tok_bytes);
    const tok_exp = now + 900;
    try registry.createAccessToken(tok_hex, scope, role, label, tok_exp, grant_expires);
    const link = try (ServerLink{
        .endpoint = endpoint_id,
        .invite = tok_hex,
        .repo = repo_name,
        .address = addr_text,
    }).format(a);
    return .{
        .token = tok_hex,
        .link = link,
        .scope = scope,
        .role = role,
        .label = label,
        .expires = tok_exp,
        .grant_expires = grant_expires,
    };
}

fn isHexStr(s: []const u8) bool {
    for (s) |c| if (!std.ascii.isHex(c)) return false;
    return true;
}

fn matchRepoAccessSelector(a: A, db: *const db_mod.RepoDb, selector: []const u8) !p.Hash {
    if (selector.len == 64) {
        if (p.parseHash(selector)) |fh| return fh else |_| {}
    }
    const prefix_ok = selector.len >= 6 and selector.len < 64 and isHexStr(selector);
    var matched: ?p.Hash = null;
    var count: usize = 0;
    for (db.configs.items) |cfg| {
        if (!std.mem.startsWith(u8, cfg.name, "p2p.access.")) continue;
        const u_hex = cfg.name["p2p.access.".len..];
        const parsed = std.json.parseFromSliceLeaky(adapter.StoredAccess, a, cfg.path, .{ .ignore_unknown_fields = true }) catch continue;
        const hit = std.mem.eql(u8, parsed.label, selector) or (prefix_ok and std.ascii.startsWithIgnoreCase(u_hex, selector));
        if (hit) {
            const uh = p.parseHash(u_hex) catch continue;
            if (matched == null or !p.eql(matched.?, uh)) {
                matched = uh;
                count += 1;
            }
        }
    }
    if (count == 0) return error.AccessEntryNotFound;
    if (count > 1) return error.AmbiguousAccessSelector;
    return matched.?;
}

fn removeRepoAccessAndRevoke(a: A, io: std.Io, path: []const u8, u_hex: []const u8) !void {
    const lock = try host.lockRepository(a, io, path);
    defer lock.close(io);
    var db = db_mod.RepoDb.loadFromFile(a, io, path) catch return;
    defer db.deinit();
    const acc_key = try std.fmt.allocPrint(a, "p2p.access.{s}", .{u_hex});
    defer a.free(acc_key);
    _ = db.unsetConfig(acc_key);
    const rev_key = try std.fmt.allocPrint(a, "p2p.revoke.user.{s}", .{u_hex});
    defer a.free(rev_key);
    try db.setConfig(rev_key, "1");
    try db.saveToFile(io, path);
}

pub fn revokeAccess(
    a: A,
    io: std.Io,
    registry: Registry,
    repo_opt: ?[]const u8,
    selector: []const u8,
) !p.Hash {
    if (selector.len == 0) return error.AccessEntryNotFound;
    if (repo_opt) |rname| {
        const proj = try registry.resolveProject(rname);
        const entry = try registry.lookup(a, proj);
        defer entry.deinit(a);
        const target = blk_t: {
            const lock = try host.lockRepository(a, io, entry.path);
            defer lock.close(io);
            var db = try db_mod.RepoDb.loadFromFileLazy(a, io, entry.path);
            defer db.deinit();
            break :blk_t try matchRepoAccessSelector(a, &db, selector);
        };
        if (try registry.isAuthorizedOwner(target)) return error.CannotRevokeOwner;
        const u_hex = try p.hex(a, &target);
        defer a.free(u_hex);
        try removeRepoAccessAndRevoke(a, io, entry.path, u_hex);
        return target;
    }

    const revoked: p.Hash = blk_srv: {
        if (selector.len == 64) {
            if (p.parseHash(selector)) |fh| {
                if (try registry.isAuthorizedOwner(fh)) return error.CannotRevokeOwner;
                _ = registry.revokeServerAccess(a, selector) catch |err| switch (err) {
                    error.AccessEntryNotFound => {},
                    else => return err,
                };
                break :blk_srv fh;
            } else |_| {}
        }
        const rows = try registry.listServerAccess(a);
        defer {
            for (rows) |r| r.deinit(a);
            a.free(rows);
        }
        const prefix_ok = selector.len >= 6 and selector.len < 64 and isHexStr(selector);
        for (rows) |r| {
            const u_hex = std.fmt.bytesToHex(r.user, .lower);
            if (std.mem.eql(u8, r.label, selector) or (prefix_ok and std.ascii.startsWithIgnoreCase(&u_hex, selector))) {
                if (try registry.isAuthorizedOwner(r.user)) return error.CannotRevokeOwner;
            }
        }
        break :blk_srv try registry.revokeServerAccess(a, selector);
    };
    const u_hex = try p.hex(a, &revoked);
    defer a.free(u_hex);
    const entries = try registry.list(a);
    defer {
        for (entries) |e| e.deinit(a);
        a.free(entries);
    }
    for (entries) |e| try removeRepoAccessAndRevoke(a, io, e.path, u_hex);
    return revoked;
}
