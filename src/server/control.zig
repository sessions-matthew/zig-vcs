//! Multi-repository server control plane over Iroh QUIC (`CONTROL_PROJECT = 0`).
//! Keeps user master keys off the server while allowing hybrid owner pairing
//! (`request -> approve` with SAS verification OR one-time pairing token) and
//! full owner-authenticated remote repository lifecycle management.
const std = @import("std");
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
const A = std.mem.Allocator;

pub const CONTROL_PROJECT: p.Hash = @splat(0);

pub const ServerLink = struct {
    endpoint: p.Hash,
    token: []const u8 = "",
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
                } else if (std.mem.startsWith(u8, part, "addr=") and value.address.len == 0) {
                    value.address = part["addr=".len..];
                    if (!validAddress(value.address)) return error.InvalidServerLink;
                } else return error.InvalidServerLink;
            }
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
        if (self.token.len != 0 and !validToken(self.token)) return error.InvalidServerLink;
        if (self.address.len != 0 and !validAddress(self.address)) return error.InvalidServerLink;
        return std.fmt.allocPrint(a, "zigvcs-server://{s}{s}{s}{s}{s}", .{
            std.fmt.bytesToHex(self.endpoint, .lower),
            if (self.token.len != 0) "?token=" else "",
            self.token,
            if (self.address.len == 0) "" else if (self.token.len == 0) "?addr=" else "&addr=",
            self.address,
        });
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

    pub fn deinit(self: SavedServer, a: A) void {
        a.free(self.name);
        a.free(self.server);
        a.free(self.endpoint);
        a.free(self.address);
        a.free(self.device_file);
        a.free(self.user);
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
        return .{
            .name = name_d,
            .server = server_d,
            .endpoint = endpoint_d,
            .address = addr_d,
            .device_file = dev_d,
            .user = user_d,
        };
    }

    pub fn targetAddress(self: SavedServer) []const u8 {
        return if (self.address.len != 0) self.address else self.endpoint;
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
            if (p.eql(meta.default_owner, caller_user)) {
                return collab_store.json(a, .{ .id = cmd.id, .status = "approved", .sas = "0000-0000", .server = server_hex, .endpoint = endpoint_hex, .address = endpoint_addr_text });
            }
            return error.ServerAlreadyClaimed;
        }
        const req = (try registry.getPairRequest(a, cmd.id)) orelse return error.PairRequestNotFound;
        defer req.deinit(a);
        if (!p.eql(req.user, caller_user)) return error.PermissionDenied;
        return collab_store.json(a, .{ .id = req.id, .status = req.status, .sas = req.sas, .server = server_hex, .endpoint = endpoint_hex, .address = endpoint_addr_text });
    }

    // All server management operations below require the claimed server owner!
    if (!Registry.isClaimed(meta) or !p.eql(caller_user, meta.default_owner)) {
        return error.PermissionDenied;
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
            .running = true,
            .repositories = entries.len,
        });
    }
    if (std.mem.eql(u8, cmd.action, "repo_list")) {
        const entries = try registry.list(a);
        defer {
            for (entries) |e| e.deinit(a);
            a.free(entries);
        }
        const Item = struct { project: []const u8, name: []const u8, enabled: bool, active: u32, max_active: u32 };
        var rows: std.ArrayList(Item) = .empty;
        for (entries) |e| {
            try rows.append(a, .{ .project = try p.hex(a, &e.project), .name = try a.dupe(u8, e.name), .enabled = e.enabled, .active = e.active, .max_active = e.max_active });
        }
        return collab_store.json(a, .{ .items = rows.items });
    }
    if (std.mem.eql(u8, cmd.action, "repo_create")) {
        if (!validName(cmd.name)) return error.InvalidRepositoryRegistration;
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

        if (cmd.grant.len != 0) {
            const grant_raw = try p.unhex(a, cmd.grant);
            const g = try policy_mod.Grant.decode(grant_raw);
            if (!p.eql(g.project, project) or !p.eql(g.user, meta.default_owner)) return error.InvalidGrant;
            try g.verify(a, meta.default_owner);
            const grant_key = try std.fmt.allocPrint(a, "p2p.grant.{s}.{s}.{s}", .{ try p.hex(a, &g.user), @tagName(g.role), g.branch });
            try db.setConfig(grant_key, cmd.grant);
        }

        try db.saveToFile(io, db_path);
        try registry.register(project, cmd.name, db_path);
        registered = true;

        const link = try (collab_link.Link{ .project = project, .endpoint = endpoint_id, .address = endpoint_addr_text }).format(a);
        return collab_store.json(a, .{ .project = try p.hex(a, &project), .name = cmd.name, .link = link });
    }

    const project = try registry.resolveProject(cmd.name);
    if (std.mem.eql(u8, cmd.action, "repo_inspect")) {
        const entry = try registry.lookup(a, project);
        defer entry.deinit(a);
        const lock = try host.lockRepository(a, io, entry.path);
        defer lock.close(io);
        var db = if (cmd.grant.len != 0)
            try db_mod.RepoDb.loadFromFile(a, io, entry.path)
        else
            try db_mod.RepoDb.loadFromFileLazy(a, io, entry.path);
        defer db.deinit();
        if (!p.eql(try adapter.projectId(&db), project)) return error.RegisteredProjectChanged;
        const repo_owner = try adapter.ownerId(&db);
        if (cmd.grant.len != 0) {
            const grant_raw = try p.unhex(a, cmd.grant);
            const g = try policy_mod.Grant.decode(grant_raw);
            if (!p.eql(g.project, project) or !p.eql(g.user, repo_owner)) return error.InvalidGrant;
            try g.verify(a, repo_owner);
            const grant_key = try std.fmt.allocPrint(a, "p2p.grant.{s}.{s}.{s}", .{ try p.hex(a, &g.user), @tagName(g.role), g.branch });
            if (db.getConfig(grant_key) == null) {
                try db.setConfig(grant_key, cmd.grant);
                try db.saveToFile(io, entry.path);
            }
        }
        const link = try (collab_link.Link{ .project = project, .endpoint = endpoint_id, .address = endpoint_addr_text }).format(a);
        return collab_store.json(a, .{
            .project = try p.hex(a, &project),
            .name = entry.name,
            .enabled = entry.enabled,
            .active = entry.active,
            .max_active = entry.max_active,
            .health = try db.verifyIntegrity(),
            .owner = try p.hex(a, &repo_owner),
            .link = link,
        });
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

    const resp = try client.exchangePinned(a, io, seed, target_addr, local_network, creds, req, expected_endpoint);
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
    const raw = try callServerRaw(a, io, target_addr, expected_endpoint, creds, cmd, local_network);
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

pub fn ensureRemoteRepoForPush(
    a: A,
    io: std.Io,
    home: []const u8,
    server_opt: ?[]const u8,
    repo_name: []const u8,
    branch: []const u8,
    local_network: bool,
) !struct { server: SavedServer, link: []const u8, created: bool } {
    if (!validName(repo_name)) return error.InvalidRepositoryRegistration;
    var srv = try loadServer(a, io, home, server_opt);
    errdefer srv.deinit(a);
    const endpoint = try p.parseHash(srv.endpoint);
    const creds = try keys.readDevice(a, io, srv.device_file);
    const owner_kp = try (defaults_mod.Defaults{ .root = home }).user(a, io);
    if (!p.eql(owner_kp.public_key.toBytes(), creds.certificate.user)) return error.PeerCredentialChanged;
    const grant_branch = if (branch.len != 0) branch else "main";

    const ListRes = struct {
        items: []struct { project: []const u8, name: []const u8, enabled: bool = true, active: u32 = 0, max_active: u32 = 2 },
    };
    const listed = try callServerResult(a, io, srv.targetAddress(), endpoint, creds, .{ .action = "repo_list" }, local_network, ListRes);
    for (listed.items) |it| {
        if (std.mem.eql(u8, it.name, repo_name)) {
            const proj_bytes = try p.parseHash(it.project);
            const grant_hex = try signOwnerMaintainerGrantHex(a, owner_kp, proj_bytes, grant_branch);
            const InspectRes = struct { link: []const u8 };
            const insp = try callServerResult(a, io, srv.targetAddress(), endpoint, creds, .{ .action = "repo_inspect", .name = repo_name, .grant = grant_hex }, local_network, InspectRes);
            if (collab_link.Link.parse(insp.link)) |plink| {
                maybeRefreshServerAddress(a, io, home, &srv, plink.address);
            } else |_| {}
            return .{ .server = srv, .link = insp.link, .created = false };
        }
    }

    var proj_bytes: p.Hash = undefined;
    try io.randomSecure(&proj_bytes);
    const proj_hex = try p.hex(a, &proj_bytes);
    const grant_hex = try signOwnerMaintainerGrantHex(a, owner_kp, proj_bytes, grant_branch);

    const CreateRes = struct { project: []const u8, name: []const u8, link: []const u8 };
    const created = try callServerResult(a, io, srv.targetAddress(), endpoint, creds, .{
        .action = "repo_create",
        .name = repo_name,
        .project = proj_hex,
        .grant = grant_hex,
    }, local_network, CreateRes);
    if (collab_link.Link.parse(created.link)) |plink| {
        maybeRefreshServerAddress(a, io, home, &srv, plink.address);
    } else |_| {}
    return .{ .server = srv, .link = created.link, .created = true };
}

pub fn inspectRemoteRepoForClone(
    backing: A,
    io: std.Io,
    home: []const u8,
    server_name: []const u8,
    repo_name: []const u8,
    local_network: bool,
) !struct { server: SavedServer, link: []u8 } {
    if (!validName(repo_name)) return error.InvalidRepositoryRegistration;
    var arena = std.heap.ArenaAllocator.init(backing);
    defer arena.deinit();
    const a = arena.allocator();
    var srv = try loadServer(a, io, home, server_name);
    const endpoint = try p.parseHash(srv.endpoint);
    const creds = try keys.readDevice(a, io, srv.device_file);
    const InspectRes = struct { link: []const u8 };
    const insp = try callServerResult(a, io, srv.targetAddress(), endpoint, creds, .{ .action = "repo_inspect", .name = repo_name }, local_network, InspectRes);
    if (collab_link.Link.parse(insp.link)) |plink| {
        maybeRefreshServerAddress(a, io, home, &srv, plink.address);
    } else |_| {}
    const out_srv = try srv.clone(backing);
    errdefer out_srv.deinit(backing);
    const out_link = try backing.dupe(u8, insp.link);
    return .{ .server = out_srv, .link = out_link };
}
