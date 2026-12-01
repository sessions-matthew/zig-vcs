//! Server-wide metadata only. Repository policy and history remain in their own DBs.
const std = @import("std");
const sql = @import("../storage/sqlite.zig");
const p = @import("../p2p/protocol.zig");
const A = std.mem.Allocator;
const application_id = 0x5a564353;
pub const Entry = struct {
    project: p.Hash,
    name: []u8,
    path: []u8,
    enabled: bool,
    max_active: u32,
    active: u32,
    is_public: bool = false,
    pub fn deinit(self: Entry, a: A) void {
        a.free(self.name);
        a.free(self.path);
    }
};
pub const Meta = struct {
    id: p.Hash,
    default_owner: p.Hash,
    root: []u8,
    pub fn deinit(self: Meta, a: A) void {
        a.free(self.root);
    }
};
pub const Event = struct {
    sequence: i64,
    at: i64,
    action: []u8,
    project: []u8,
    detail: []u8,
    pub fn deinit(self: Event, a: A) void {
        a.free(self.action);
        a.free(self.project);
        a.free(self.detail);
    }
};
pub const PairRequest = struct {
    id: []u8,
    user: p.Hash,
    device: p.Hash,
    label: []u8,
    sas: []u8,
    at: i64,
    status: []u8,
    pub fn deinit(self: PairRequest, a: A) void {
        a.free(self.id);
        a.free(self.label);
        a.free(self.sas);
        a.free(self.status);
    }
};
pub const ServerKey = struct {
    user: p.Hash,
    label: []u8,
    added_at: i64,
    is_primary: bool,
    pub fn deinit(self: ServerKey, a: A) void {
        a.free(self.label);
    }
};
pub const ServerRole = struct {
    role: @import("../p2p/policy.zig").Role,
    expires: i64,
};
pub const ServerAccess = struct {
    user: p.Hash,
    role: []u8,
    label: []u8,
    added_at: i64,
    expires: i64,
    pub fn deinit(self: ServerAccess, a: A) void {
        a.free(self.role);
        a.free(self.label);
    }
};
pub const RedeemedAccess = struct {
    scope: []u8,
    role: []u8,
    label: []u8,
    grant_expires: i64,
    pub fn deinit(self: RedeemedAccess, a: A) void {
        a.free(self.scope);
        a.free(self.role);
        a.free(self.label);
    }
};
pub const MirrorEntry = struct {
    url: []u8,
    weight: u32,
    added_at: i64,
    pub fn deinit(self: MirrorEntry, a: A) void {
        a.free(self.url);
    }
};
pub const Registry = struct {
    conn: sql.Connection,
    base: []u8,
    allocator: A,
    fn ensureServerKeysSchema(a: A, conn: sql.Connection) !void {
        {
            var has_vis = false;
            const tinfo = try conn.prepare("PRAGMA table_info(repositories);");
            defer tinfo.close();
            while (try tinfo.row()) {
                const col_name = try tinfo.getText(a, 1);
                defer a.free(col_name);
                if (std.mem.eql(u8, col_name, "visibility")) has_vis = true;
            }
            if (!has_vis) {
                try conn.exec("ALTER TABLE repositories ADD COLUMN visibility TEXT NOT NULL DEFAULT 'private';");
            }
        }
        try conn.exec(
            \\CREATE TABLE IF NOT EXISTS server_keys(user BLOB PRIMARY KEY CHECK(length(user)=32),label TEXT NOT NULL DEFAULT '',added_at INTEGER NOT NULL DEFAULT 0);
            \\CREATE TABLE IF NOT EXISTS server_access(user BLOB PRIMARY KEY CHECK(length(user)=32),role TEXT NOT NULL CHECK(role IN('reader','contributor','maintainer')),label TEXT NOT NULL DEFAULT '',added_at INTEGER NOT NULL DEFAULT 0,expires INTEGER NOT NULL DEFAULT 0);
            \\CREATE TABLE IF NOT EXISTS access_tokens(token TEXT PRIMARY KEY,scope TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN('reader','contributor','maintainer')),label TEXT NOT NULL DEFAULT '',expires INTEGER NOT NULL,grant_expires INTEGER NOT NULL DEFAULT 0,used INTEGER NOT NULL DEFAULT 0 CHECK(used IN(0,1)));
            \\CREATE TABLE IF NOT EXISTS repo_mirrors(project BLOB NOT NULL CHECK(length(project)=32),url TEXT NOT NULL,weight INTEGER NOT NULL DEFAULT 1 CHECK(weight BETWEEN 1 AND 100),added_at INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(project,url));
        );
        const stmt = try conn.prepare("SELECT default_owner FROM server WHERE id=1;");
        defer stmt.close();
        if (try stmt.row()) {
            const owner = try stmt.getHash(0);
            const zero: p.Hash = @splat(0);
            if (!p.eql(owner, zero)) {
                const chk = try conn.prepare("SELECT 1 FROM server_keys WHERE user=?;");
                defer chk.close();
                try chk.hash(1, owner);
                if (!try chk.row()) {
                    const ins = try conn.prepare("INSERT OR IGNORE INTO server_keys(user,label,added_at) VALUES(?,'primary',CAST(strftime('%s','now') AS INTEGER));");
                    defer ins.close();
                    try ins.hash(1, owner);
                    try ins.done();
                }
            }
        }
    }
    pub fn init(a: A, io: std.Io, path: []const u8, root: []const u8, id: p.Hash, owner: p.Hash) !void {
        const clean_root = if (root.len > 1) std.mem.trimEnd(u8, root, "/") else root;
        if (!std.fs.path.isAbsolute(clean_root)) return error.InvalidServerDatabase;
        const file = try std.Io.Dir.cwd().createFile(io, path, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        file.close(io);
        var committed = false;
        errdefer if (!committed) {
            std.Io.Dir.cwd().deleteFile(io, path) catch {};
            if (std.fmt.allocPrint(a, "{s}-wal", .{path})) |wal| {
                defer a.free(wal);
                std.Io.Dir.cwd().deleteFile(io, wal) catch {};
            } else |_| {}
            if (std.fmt.allocPrint(a, "{s}-shm", .{path})) |shm| {
                defer a.free(shm);
                std.Io.Dir.cwd().deleteFile(io, shm) catch {};
            } else |_| {}
        };
        const conn = try sql.Connection.open(a, path);
        defer conn.close();
        try conn.exec("PRAGMA journal_mode=WAL; BEGIN EXCLUSIVE;");
        errdefer conn.exec("ROLLBACK;") catch {};
        try conn.exec(
            \\PRAGMA application_id=0x5a564353; PRAGMA user_version=1;
            \\CREATE TABLE server(id INTEGER PRIMARY KEY CHECK(id=1),server_id BLOB NOT NULL CHECK(length(server_id)=32),default_owner BLOB NOT NULL CHECK(length(default_owner)=32),root TEXT NOT NULL);
            \\CREATE TABLE repositories(project BLOB PRIMARY KEY CHECK(length(project)=32),name TEXT NOT NULL UNIQUE CHECK(length(name) BETWEEN 1 AND 64),path TEXT NOT NULL UNIQUE,enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN(0,1)),max_active INTEGER NOT NULL DEFAULT 2 CHECK(max_active BETWEEN 1 AND 4),active INTEGER NOT NULL DEFAULT 0 CHECK(active BETWEEN 0 AND max_active));
            \\CREATE TABLE events(sequence INTEGER PRIMARY KEY AUTOINCREMENT,at INTEGER NOT NULL,action TEXT NOT NULL,project TEXT NOT NULL,detail TEXT NOT NULL);
            \\CREATE TABLE pair_tokens(token TEXT PRIMARY KEY,expires INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0 CHECK(used IN(0,1)));
            \\CREATE TABLE pair_requests(id TEXT PRIMARY KEY,user BLOB NOT NULL CHECK(length(user)=32),device BLOB NOT NULL CHECK(length(device)=32),label TEXT NOT NULL,sas TEXT NOT NULL,at INTEGER NOT NULL,status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN('pending','approved','rejected')));
        );
        const stmt = try conn.prepare("INSERT INTO server VALUES(1,?,?,?);");
        defer stmt.close();
        try stmt.hash(1, id);
        try stmt.hash(2, owner);
        const base = std.fs.path.dirname(path) orelse return error.InvalidServerDatabase;
        const clean_base = if (base.len > 1) std.mem.trimEnd(u8, base, "/") else base;
        const prefix = try std.fmt.allocPrint(a, "{s}/", .{clean_base});
        defer a.free(prefix);
        try stmt.text(3, if (std.mem.eql(u8, clean_root, clean_base)) "." else if (std.mem.startsWith(u8, clean_root, prefix)) clean_root[prefix.len..] else clean_root);
        try stmt.done();
        try ensureServerKeysSchema(a, conn);
        try conn.exec("COMMIT;");
        committed = true;
    }
    pub fn open(a: A, path: []const u8) !Registry {
        const conn = try sql.Connection.open(a, path);
        errdefer conn.close();
        for ([_]struct { query: [:0]const u8, expected: i64 }{
            .{ .query = "PRAGMA application_id;", .expected = application_id }, .{ .query = "PRAGMA user_version;", .expected = 1 },
        }) |check| {
            const stmt = try conn.prepare(check.query);
            defer stmt.close();
            if (!try stmt.row() or stmt.getInt(0) != check.expected) return error.InvalidServerDatabase;
        }
        try ensureServerKeysSchema(a, conn);
        const base = try a.dupe(u8, std.fs.path.dirname(path) orelse return error.InvalidServerDatabase);
        return .{ .conn = conn, .base = base, .allocator = a };
    }
    pub fn close(self: Registry) void {
        self.conn.close();
        self.allocator.free(self.base);
    }
    pub fn resolveProject(self: Registry, name_or_id: []const u8) !p.Hash {
        const stmt = try self.conn.prepare("SELECT project FROM repositories WHERE name=?;");
        defer stmt.close();
        try stmt.text(1, name_or_id);
        if (try stmt.row()) return stmt.getHash(0);
        return p.parseHash(name_or_id) catch return error.RepositoryBusyOrUnregistered;
    }
    fn resolvePath(self: Registry, a: A, path: []const u8) ![]u8 {
        if (std.fs.path.isAbsolute(path)) return a.dupe(u8, path);
        if (std.mem.eql(u8, path, ".")) return a.dupe(u8, self.base);
        if (path.len == 0) return error.InvalidServerDatabase;
        var components = std.mem.tokenizeAny(u8, path, "/\\");
        while (components.next()) |part| if (std.mem.eql(u8, part, "..")) return error.InvalidServerDatabase;
        return std.fs.path.join(a, &.{ self.base, path });
    }
    pub fn meta(self: Registry, a: A) !Meta {
        const stmt = try self.conn.prepare("SELECT server_id,default_owner,root FROM server WHERE id=1;");
        defer stmt.close();
        if (!try stmt.row()) return error.InvalidServerDatabase;
        const stored = try stmt.getText(a, 2);
        defer a.free(stored);
        return .{ .id = try stmt.getHash(0), .default_owner = try stmt.getHash(1), .root = try self.resolvePath(a, stored) };
    }
    fn event(self: Registry, action: []const u8, project: []const u8, detail: []const u8) !void {
        const stmt = try self.conn.prepare("INSERT INTO events(at,action,project,detail) VALUES(CAST(strftime('%s','now') AS INTEGER),?,?,?);");
        defer stmt.close();
        try stmt.text(1, action);
        try stmt.text(2, project);
        try stmt.text(3, detail);
        try stmt.done();
    }
    pub fn register(self: Registry, project: p.Hash, name: []const u8, path: []const u8) !void {
        return self.registerWithVisibility(project, name, path, false);
    }
    pub fn registerWithVisibility(self: Registry, project: p.Hash, name: []const u8, path: []const u8, is_public: bool) !void {
        if (!validName(name) or !std.fs.path.isAbsolute(path)) return error.InvalidRepositoryRegistration;
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        const count = try self.conn.prepare("SELECT COUNT(*) FROM repositories;");
        defer count.close();
        if (!try count.row() or count.getInt(0) >= 1024) return error.ServerRepositoryCapacity;
        const stmt = try self.conn.prepare("INSERT INTO repositories(project,name,path,visibility) VALUES(?,?,?,?);");
        defer stmt.close();
        try stmt.hash(1, project);
        try stmt.text(2, name);
        const prefix = try std.fmt.allocPrint(self.allocator, "{s}/", .{self.base});
        defer self.allocator.free(prefix);
        try stmt.text(3, if (std.mem.startsWith(u8, path, prefix)) path[prefix.len..] else path);
        try stmt.text(4, if (is_public) "public" else "private");
        try stmt.done();
        try self.event("register", &std.fmt.bytesToHex(project, .lower), name);
        try self.conn.exec("COMMIT;");
    }
    pub fn setVisibility(self: Registry, project: p.Hash, is_public: bool) !void {
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        const vis = if (is_public) "public" else "private";
        const stmt = try self.conn.prepare("UPDATE repositories SET visibility=? WHERE project=?;");
        defer stmt.close();
        try stmt.text(1, vis);
        try stmt.hash(2, project);
        try stmt.done();
        if (self.conn.changes() != 1) return error.RepositoryBusyOrUnregistered;
        try self.event("visibility", &std.fmt.bytesToHex(project, .lower), vis);
        try self.conn.exec("COMMIT;");
    }
    pub fn setEnabled(self: Registry, project: p.Hash, enabled: bool) !void {
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        const stmt = try self.conn.prepare("UPDATE repositories SET enabled=? WHERE project=? AND active=0;");
        defer stmt.close();
        try stmt.int(1, @intFromBool(enabled));
        try stmt.hash(2, project);
        try stmt.done();
        if (self.conn.changes() != 1) return error.RepositoryBusyOrUnregistered;
        try self.event(if (enabled) "enable" else "disable", &std.fmt.bytesToHex(project, .lower), "");
        try self.conn.exec("COMMIT;");
    }
    pub fn setLimit(self: Registry, project: p.Hash, limit: u32) !void {
        if (limit < 1 or limit > 4) return error.InvalidRepositoryLimit;
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        const stmt = try self.conn.prepare("UPDATE repositories SET max_active=? WHERE project=? AND active<=?;");
        defer stmt.close();
        try stmt.int(1, limit);
        try stmt.hash(2, project);
        try stmt.int(3, limit);
        try stmt.done();
        if (self.conn.changes() != 1) return error.RepositoryBusyOrUnregistered;
        var buf: [20]u8 = undefined;
        try self.event("limit", &std.fmt.bytesToHex(project, .lower), try std.fmt.bufPrint(&buf, "{d}", .{limit}));
        try self.conn.exec("COMMIT;");
    }
    pub fn unregister(self: Registry, project: p.Hash) !void {
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        const stmt = try self.conn.prepare("DELETE FROM repositories WHERE project=? AND enabled=0 AND active=0;");
        defer stmt.close();
        try stmt.hash(1, project);
        try stmt.done();
        if (self.conn.changes() != 1) return error.RepositoryMustBeDisabledAndIdle;
        {
            const del_m = try self.conn.prepare("DELETE FROM repo_mirrors WHERE project=?;");
            defer del_m.close();
            try del_m.hash(1, project);
            try del_m.done();
        }
        try self.event("unregister", &std.fmt.bytesToHex(project, .lower), "data retained");
        try self.conn.exec("COMMIT;");
    }
    fn entry(self: Registry, stmt: sql.Stmt, a: A) !Entry {
        const name = try stmt.getText(a, 1);
        errdefer a.free(name);
        const stored = try stmt.getText(a, 2);
        defer a.free(stored);
        const path = try self.resolvePath(a, stored);
        errdefer a.free(path);
        const vis = try stmt.getText(a, 6);
        defer a.free(vis);
        const max_active = std.math.cast(u32, stmt.getInt(4)) orelse return error.InvalidRegistryRecord;
        const active = std.math.cast(u32, stmt.getInt(5)) orelse return error.InvalidRegistryRecord;
        if (max_active < 1 or max_active > 4 or active > max_active) return error.InvalidRegistryRecord;
        return .{ .project = try stmt.getHash(0), .name = name, .path = path, .enabled = stmt.getInt(3) == 1, .max_active = max_active, .active = active, .is_public = std.mem.eql(u8, vis, "public") };
    }
    pub fn list(self: Registry, a: A) ![]Entry {
        const stmt = try self.conn.prepare("SELECT project,name,path,enabled,max_active,active,visibility FROM repositories ORDER BY name;");
        defer stmt.close();
        var list_: std.ArrayList(Entry) = .empty;
        errdefer {
            for (list_.items) |v| v.deinit(a);
            list_.deinit(a);
        }
        while (try stmt.row()) {
            const item = try self.entry(stmt, a);
            errdefer item.deinit(a);
            try list_.append(a, item);
        }
        return list_.toOwnedSlice(a);
    }
    pub fn lookup(self: Registry, a: A, project: p.Hash) !Entry {
        const stmt = try self.conn.prepare("SELECT project,name,path,enabled,max_active,active,visibility FROM repositories WHERE project=?;");
        defer stmt.close();
        try stmt.hash(1, project);
        if (!try stmt.row()) return error.RepositoryUnavailable;
        return self.entry(stmt, a);
    }
    pub fn admit(self: Registry, a: A, project: p.Hash) !Entry {
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        var value = try self.lookup(a, project);
        errdefer value.deinit(a);
        if (!value.enabled) return error.RepositoryUnavailable;
        if (value.active >= value.max_active) return error.RepositoryBusy;
        const stmt = try self.conn.prepare("UPDATE repositories SET active=active+1 WHERE project=?;");
        defer stmt.close();
        try stmt.hash(1, project);
        try stmt.done();
        value.active += 1;
        try self.conn.exec("COMMIT;");
        return value;
    }
    pub fn release(self: Registry, project: p.Hash) !void {
        const stmt = try self.conn.prepare("UPDATE repositories SET active=active-1 WHERE project=? AND active>0;");
        defer stmt.close();
        try stmt.hash(1, project);
        try stmt.done();
        if (self.conn.changes() != 1) return error.InvalidAdmissionRelease;
    }
    /// Called only while holding the process-wide serving lock, after any old
    /// process has exited. Repository locks protect actual repository transactions.
    pub fn recover(self: Registry) !void {
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        try self.conn.exec("UPDATE repositories SET active=0;");
        try self.event("recover", "", "cleared abandoned admissions");
        try self.conn.exec("COMMIT;");
    }
    pub fn events(self: Registry, a: A, cursor: i64, limit: u32) ![]Event {
        if (cursor < 0 or limit == 0 or limit > 100) return error.InvalidPageSize;
        const stmt = try self.conn.prepare("SELECT sequence,at,action,project,detail FROM events WHERE sequence>? ORDER BY sequence LIMIT ?;");
        defer stmt.close();
        try stmt.int(1, cursor);
        try stmt.int(2, limit);
        var list_: std.ArrayList(Event) = .empty;
        errdefer {
            for (list_.items) |v| v.deinit(a);
            list_.deinit(a);
        }
        while (try stmt.row()) {
            const action = try stmt.getText(a, 2);
            errdefer a.free(action);
            const project = try stmt.getText(a, 3);
            errdefer a.free(project);
            const detail = try stmt.getText(a, 4);
            errdefer a.free(detail);
            try list_.append(a, .{ .sequence = stmt.getInt(0), .at = stmt.getInt(1), .action = action, .project = project, .detail = detail });
        }
        return list_.toOwnedSlice(a);
    }
    pub fn isClaimed(meta_val: Meta) bool {
        return !p.eql(meta_val.default_owner, @splat(0));
    }
    pub fn createPairToken(self: Registry, token: []const u8, expires: i64) !void {
        if (token.len < 8 or token.len > 128) return error.InvalidPairToken;
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        {
            const stmt = try self.conn.prepare("INSERT INTO pair_tokens(token,expires,used) VALUES(?,?,0);");
            defer stmt.close();
            try stmt.text(1, token);
            try stmt.int(2, expires);
            try stmt.done();
        }
        try self.conn.exec("COMMIT;");
    }
    fn readOwnerLocked(self: Registry) !p.Hash {
        const stmt = try self.conn.prepare("SELECT default_owner FROM server WHERE id=1;");
        defer stmt.close();
        if (!try stmt.row()) return error.InvalidServerDatabase;
        return stmt.getHash(0);
    }
    fn isAuthorizedOwnerLocked(self: Registry, user: p.Hash) !bool {
        const zero: p.Hash = @splat(0);
        if (p.eql(user, zero)) return false;
        const cur_owner = try self.readOwnerLocked();
        if (p.eql(user, cur_owner)) return true;
        const stmt = try self.conn.prepare("SELECT 1 FROM server_keys WHERE user=?;");
        defer stmt.close();
        try stmt.hash(1, user);
        return try stmt.row();
    }
    pub fn isAuthorizedOwner(self: Registry, user: p.Hash) !bool {
        return self.isAuthorizedOwnerLocked(user);
    }
    pub fn claimWithToken(self: Registry, token: []const u8, user: p.Hash, label: []const u8, now: i64) !void {
        const zero: p.Hash = @splat(0);
        if (p.eql(user, zero)) return error.InvalidPublicKey;
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        const cur_owner = try self.readOwnerLocked();
        if (try self.isAuthorizedOwnerLocked(user)) {
            try self.conn.exec("COMMIT;");
            return;
        }
        {
            const stmt = try self.conn.prepare("SELECT expires,used FROM pair_tokens WHERE token=?;");
            defer stmt.close();
            try stmt.text(1, token);
            if (!try stmt.row()) return error.InvalidPairToken;
            const expires = stmt.getInt(0);
            const used = stmt.getInt(1);
            if (used != 0) {
                if (!p.eql(cur_owner, zero)) return error.ServerAlreadyClaimed;
                return error.InvalidPairToken;
            }
            if (expires < now) return error.InvalidPairToken;
        }
        {
            const upd_tok = try self.conn.prepare("UPDATE pair_tokens SET used=1 WHERE token=?;");
            defer upd_tok.close();
            try upd_tok.text(1, token);
            try upd_tok.done();
        }
        const first_claim = p.eql(cur_owner, zero);
        if (first_claim) {
            const upd_srv = try self.conn.prepare("UPDATE server SET default_owner=? WHERE id=1;");
            defer upd_srv.close();
            try upd_srv.hash(1, user);
            try upd_srv.done();
            try self.conn.exec("UPDATE pair_requests SET status='rejected' WHERE status='pending';");
        }
        const eff_label = if (label.len != 0) label else if (first_claim) "primary" else "workstation";
        {
            const ins_k = try self.conn.prepare("INSERT OR REPLACE INTO server_keys(user,label,added_at) VALUES(?,?,?);");
            defer ins_k.close();
            try ins_k.hash(1, user);
            try ins_k.text(2, eff_label);
            try ins_k.int(3, now);
            try ins_k.done();
        }
        try self.event("pair_claim", &std.fmt.bytesToHex(user, .lower), eff_label);
        try self.conn.exec("COMMIT;");
    }
    pub fn submitPairRequest(self: Registry, id: []const u8, user: p.Hash, device: p.Hash, label: []const u8, sas: []const u8, now: i64) ![]const u8 {
        if (id.len == 0 or id.len > 64) return error.InvalidPairRequest;
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        const cur_owner = try self.readOwnerLocked();
        const zero: p.Hash = @splat(0);
        if (!p.eql(cur_owner, zero)) {
            if (try self.isAuthorizedOwnerLocked(user)) {
                try self.conn.exec("COMMIT;");
                return "approved";
            }
            return error.ServerAlreadyClaimed;
        }
        {
            const chk = try self.conn.prepare("SELECT user,status FROM pair_requests WHERE id=?;");
            defer chk.close();
            try chk.text(1, id);
            if (try chk.row()) {
                const existing_user = try chk.getHash(0);
                if (!p.eql(existing_user, user)) return error.AlreadyExists;
                const st_txt = try chk.getText(self.allocator, 1);
                defer self.allocator.free(st_txt);
                try self.conn.exec("COMMIT;");
                if (std.mem.eql(u8, st_txt, "approved")) return "approved";
                if (std.mem.eql(u8, st_txt, "rejected")) return "rejected";
                return "pending";
            }
        }
        {
            const usr_chk = try self.conn.prepare("SELECT status FROM pair_requests WHERE user=? ORDER BY at DESC LIMIT 1;");
            defer usr_chk.close();
            try usr_chk.hash(1, user);
            if (try usr_chk.row()) {
                const st_txt = try usr_chk.getText(self.allocator, 0);
                defer self.allocator.free(st_txt);
                try self.conn.exec("COMMIT;");
                if (std.mem.eql(u8, st_txt, "approved")) return "approved";
                if (std.mem.eql(u8, st_txt, "rejected")) return "rejected";
                return "pending";
            }
        }
        {
            const cnt = try self.conn.prepare("SELECT COUNT(*) FROM pair_requests WHERE status='pending';");
            defer cnt.close();
            if (try cnt.row() and cnt.getInt(0) >= 32) return error.PairQueueFull;
        }
        {
            const ins = try self.conn.prepare("INSERT INTO pair_requests(id,user,device,label,sas,at,status) VALUES(?,?,?,?,?,?,'pending');");
            defer ins.close();
            try ins.text(1, id);
            try ins.hash(2, user);
            try ins.hash(3, device);
            try ins.text(4, label);
            try ins.text(5, sas);
            try ins.int(6, now);
            try ins.done();
        }
        try self.event("pair_request", &std.fmt.bytesToHex(user, .lower), id);
        try self.conn.exec("COMMIT;");
        return "pending";
    }
    fn readPairRow(stmt: sql.Stmt, a: A) !PairRequest {
        const id_txt = try stmt.getText(a, 0);
        errdefer a.free(id_txt);
        const user = try stmt.getHash(1);
        const device = try stmt.getHash(2);
        const label = try stmt.getText(a, 3);
        errdefer a.free(label);
        const sas = try stmt.getText(a, 4);
        errdefer a.free(sas);
        const at = stmt.getInt(5);
        const status = try stmt.getText(a, 6);
        return .{ .id = id_txt, .user = user, .device = device, .label = label, .sas = sas, .at = at, .status = status };
    }
    pub fn getPairRequest(self: Registry, a: A, id: []const u8) !?PairRequest {
        const stmt = try self.conn.prepare("SELECT id,user,device,label,sas,at,status FROM pair_requests WHERE id=?;");
        defer stmt.close();
        try stmt.text(1, id);
        if (!try stmt.row()) return null;
        return try readPairRow(stmt, a);
    }
    pub fn listPairRequests(self: Registry, a: A) ![]PairRequest {
        const stmt = try self.conn.prepare("SELECT id,user,device,label,sas,at,status FROM pair_requests ORDER BY at DESC, id ASC;");
        defer stmt.close();
        var list_: std.ArrayList(PairRequest) = .empty;
        errdefer {
            for (list_.items) |v| v.deinit(a);
            list_.deinit(a);
        }
        while (try stmt.row()) {
            const item = try readPairRow(stmt, a);
            errdefer item.deinit(a);
            try list_.append(a, item);
        }
        return list_.toOwnedSlice(a);
    }
    pub fn approvePairRequest(self: Registry, a: A, id_opt: ?[]const u8) !PairRequest {
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        const cur_owner = try self.readOwnerLocked();
        var target: PairRequest = blk: {
            if (id_opt) |wanted_id| {
                const stmt = try self.conn.prepare("SELECT id,user,device,label,sas,at,status FROM pair_requests WHERE id=?;");
                defer stmt.close();
                try stmt.text(1, wanted_id);
                if (!try stmt.row()) return error.PairRequestNotFound;
                break :blk try readPairRow(stmt, a);
            } else {
                const stmt = try self.conn.prepare("SELECT id,user,device,label,sas,at,status FROM pair_requests WHERE status='pending' ORDER BY at DESC, id ASC;");
                defer stmt.close();
                if (!try stmt.row()) return error.PairRequestNotFound;
                const first = try readPairRow(stmt, a);
                errdefer first.deinit(a);
                if (try stmt.row()) return error.AmbiguousPairRequest;
                break :blk first;
            }
        };
        errdefer target.deinit(a);
        const zero: p.Hash = @splat(0);
        if (!p.eql(cur_owner, zero) and !(try self.isAuthorizedOwnerLocked(target.user))) return error.ServerAlreadyClaimed;
        if (p.eql(cur_owner, zero)) {
            const upd_srv = try self.conn.prepare("UPDATE server SET default_owner=? WHERE id=1;");
            defer upd_srv.close();
            try upd_srv.hash(1, target.user);
            try upd_srv.done();
        }
        {
            const eff_label = if (target.label.len != 0) target.label else "primary";
            const ins_k = try self.conn.prepare("INSERT OR REPLACE INTO server_keys(user,label,added_at) VALUES(?,?,?);");
            defer ins_k.close();
            try ins_k.hash(1, target.user);
            try ins_k.text(2, eff_label);
            try ins_k.int(3, target.at);
            try ins_k.done();
        }
        {
            const upd_ok = try self.conn.prepare("UPDATE pair_requests SET status='approved' WHERE id=?;");
            defer upd_ok.close();
            try upd_ok.text(1, target.id);
            try upd_ok.done();
        }
        if (p.eql(cur_owner, zero)) {
            const rej = try self.conn.prepare("UPDATE pair_requests SET status='rejected' WHERE status='pending' AND id!=?;");
            defer rej.close();
            try rej.text(1, target.id);
            try rej.done();
        }
        try self.event("pair_approve", &std.fmt.bytesToHex(target.user, .lower), target.id);
        try self.conn.exec("COMMIT;");
        a.free(target.status);
        target.status = try a.dupe(u8, "approved");
        return target;
    }
    pub fn listServerKeys(self: Registry, a: A) ![]ServerKey {
        const cur_owner = try self.readOwnerLocked();
        const stmt = try self.conn.prepare("SELECT user,label,added_at FROM server_keys ORDER BY added_at ASC, user ASC;");
        defer stmt.close();
        var list_: std.ArrayList(ServerKey) = .empty;
        errdefer {
            for (list_.items) |v| v.deinit(a);
            list_.deinit(a);
        }
        while (try stmt.row()) {
            const u = try stmt.getHash(0);
            const lbl = try stmt.getText(a, 1);
            errdefer a.free(lbl);
            try list_.append(a, .{
                .user = u,
                .label = lbl,
                .added_at = stmt.getInt(2),
                .is_primary = p.eql(u, cur_owner),
            });
        }
        return list_.toOwnedSlice(a);
    }
    pub fn addServerKey(self: Registry, user: p.Hash, label: []const u8, now: i64) !void {
        const zero: p.Hash = @splat(0);
        if (p.eql(user, zero)) return error.InvalidPublicKey;
        _ = @import("../p2p/identity.zig").Ed25519.PublicKey.fromBytes(user) catch return error.InvalidPublicKey;
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        const cur_owner = try self.readOwnerLocked();
        if (p.eql(cur_owner, zero)) {
            const upd_srv = try self.conn.prepare("UPDATE server SET default_owner=? WHERE id=1;");
            defer upd_srv.close();
            try upd_srv.hash(1, user);
            try upd_srv.done();
        }
        const eff_label = if (label.len != 0) label else if (p.eql(cur_owner, zero)) "primary" else "workstation";
        {
            const ins = try self.conn.prepare("INSERT OR REPLACE INTO server_keys(user,label,added_at) VALUES(?,?,?);");
            defer ins.close();
            try ins.hash(1, user);
            try ins.text(2, eff_label);
            try ins.int(3, now);
            try ins.done();
        }
        try self.event("key_add", &std.fmt.bytesToHex(user, .lower), eff_label);
        try self.conn.exec("COMMIT;");
    }
    fn isHexDigits(s: []const u8) bool {
        for (s) |c| if (!std.ascii.isHex(c)) return false;
        return true;
    }
    pub fn revokeServerKey(self: Registry, a: A, selector: []const u8) !p.Hash {
        if (selector.len == 0) return error.ServerKeyNotFound;
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        const keys_list = try self.listServerKeys(a);
        defer {
            for (keys_list) |k| k.deinit(a);
            a.free(keys_list);
        }
        const full_hash: ?p.Hash = if (selector.len == 64) (p.parseHash(selector) catch null) else null;
        const prefix_ok = selector.len >= 8 and selector.len < 64 and isHexDigits(selector);
        var match_count: usize = 0;
        var matched: ?p.Hash = null;
        for (keys_list) |k| {
            const u_hex = std.fmt.bytesToHex(k.user, .lower);
            const is_match = if (full_hash) |fh|
                p.eql(k.user, fh)
            else if (std.mem.eql(u8, k.label, selector))
                true
            else if (prefix_ok)
                std.ascii.startsWithIgnoreCase(&u_hex, selector)
            else
                false;
            if (is_match) {
                match_count += 1;
                matched = k.user;
            }
        }
        if (match_count == 0) return error.ServerKeyNotFound;
        if (match_count > 1) return error.AmbiguousServerKey;
        if (keys_list.len <= 1) return error.CannotRevokeLastServerKey;
        const target_user = matched.?;
        {
            const del = try self.conn.prepare("DELETE FROM server_keys WHERE user=?;");
            defer del.close();
            try del.hash(1, target_user);
            try del.done();
        }
        const cur_owner = try self.readOwnerLocked();
        if (p.eql(target_user, cur_owner)) {
            const next_stmt = try self.conn.prepare("SELECT user FROM server_keys ORDER BY added_at ASC, user ASC LIMIT 1;");
            defer next_stmt.close();
            if (try next_stmt.row()) {
                const next_owner = try next_stmt.getHash(0);
                const upd = try self.conn.prepare("UPDATE server SET default_owner=? WHERE id=1;");
                defer upd.close();
                try upd.hash(1, next_owner);
                try upd.done();
            }
        }
        try self.event("key_revoke", &std.fmt.bytesToHex(target_user, .lower), selector);
        try self.conn.exec("COMMIT;");
        return target_user;
    }
    pub fn recordUpgradeEvent(self: Registry, short_hash: []const u8, detail: []const u8) !void {
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        try self.event("upgrade", short_hash, detail);
        try self.conn.exec("COMMIT;");
    }
    pub fn rejectPairRequest(self: Registry, id: []const u8) !void {
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        {
            const stmt = try self.conn.prepare("UPDATE pair_requests SET status='rejected' WHERE id=? AND status='pending';");
            defer stmt.close();
            try stmt.text(1, id);
            try stmt.done();
        }
        if (self.conn.changes() != 1) return error.PairRequestNotFound;
        try self.event("pair_reject", "", id);
        try self.conn.exec("COMMIT;");
    }
    pub fn validAccessRole(role: []const u8) ?@import("../p2p/policy.zig").Role {
        if (std.mem.eql(u8, role, "reader")) return .reader;
        if (std.mem.eql(u8, role, "contributor")) return .contributor;
        if (std.mem.eql(u8, role, "maintainer")) return .maintainer;
        return null;
    }
    pub fn grantServerAccess(self: Registry, user: p.Hash, role: []const u8, label: []const u8, now: i64, expires: i64) !void {
        const zero: p.Hash = @splat(0);
        if (p.eql(user, zero)) return error.InvalidPublicKey;
        if (validAccessRole(role) == null) return error.InvalidRole;
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        {
            const ins = try self.conn.prepare("INSERT OR REPLACE INTO server_access(user,role,label,added_at,expires) VALUES(?,?,?,?,?);");
            defer ins.close();
            try ins.hash(1, user);
            try ins.text(2, role);
            try ins.text(3, label);
            try ins.int(4, now);
            try ins.int(5, expires);
            try ins.done();
        }
        try self.event("access_grant", &std.fmt.bytesToHex(user, .lower), role);
        try self.conn.exec("COMMIT;");
    }
    pub fn listServerAccess(self: Registry, a: A) ![]ServerAccess {
        const stmt = try self.conn.prepare("SELECT user,role,label,added_at,expires FROM server_access ORDER BY added_at ASC, user ASC;");
        defer stmt.close();
        var list_: std.ArrayList(ServerAccess) = .empty;
        errdefer {
            for (list_.items) |v| v.deinit(a);
            list_.deinit(a);
        }
        while (try stmt.row()) {
            const u = try stmt.getHash(0);
            const r = try stmt.getText(a, 1);
            errdefer a.free(r);
            const l = try stmt.getText(a, 2);
            errdefer a.free(l);
            try list_.append(a, .{
                .user = u,
                .role = r,
                .label = l,
                .added_at = stmt.getInt(3),
                .expires = stmt.getInt(4),
            });
        }
        return list_.toOwnedSlice(a);
    }
    pub fn lookupServerRole(self: Registry, user: p.Hash, now: i64) !?ServerRole {
        const stmt = try self.conn.prepare("SELECT role,expires FROM server_access WHERE user=?;");
        defer stmt.close();
        try stmt.hash(1, user);
        if (!try stmt.row()) return null;
        const role_txt = try stmt.getText(self.allocator, 0);
        defer self.allocator.free(role_txt);
        const exp = stmt.getInt(1);
        if (exp > 0 and exp < now) return null;
        const r = validAccessRole(role_txt) orelse return null;
        return .{ .role = r, .expires = if (exp <= 0) std.math.maxInt(i64) else exp };
    }
    pub fn revokeServerAccess(self: Registry, a: A, selector: []const u8) !p.Hash {
        if (selector.len == 0) return error.AccessEntryNotFound;
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        const rows = try self.listServerAccess(a);
        defer {
            for (rows) |r| r.deinit(a);
            a.free(rows);
        }
        const full_hash: ?p.Hash = if (selector.len == 64) (p.parseHash(selector) catch null) else null;
        const prefix_ok = selector.len >= 6 and selector.len < 64 and isHexDigits(selector);
        var match_count: usize = 0;
        var matched: ?p.Hash = null;
        for (rows) |r| {
            const u_hex = std.fmt.bytesToHex(r.user, .lower);
            const is_match = if (full_hash) |fh|
                p.eql(r.user, fh)
            else if (std.mem.eql(u8, r.label, selector))
                true
            else if (prefix_ok)
                std.ascii.startsWithIgnoreCase(&u_hex, selector)
            else
                false;
            if (is_match) {
                match_count += 1;
                matched = r.user;
            }
        }
        if (match_count == 0) return error.AccessEntryNotFound;
        if (match_count > 1) return error.AmbiguousAccessSelector;
        const target = matched.?;
        {
            const del = try self.conn.prepare("DELETE FROM server_access WHERE user=?;");
            defer del.close();
            try del.hash(1, target);
            try del.done();
        }
        try self.event("access_revoke", &std.fmt.bytesToHex(target, .lower), selector);
        try self.conn.exec("COMMIT;");
        return target;
    }
    pub fn createAccessToken(self: Registry, token: []const u8, scope: []const u8, role: []const u8, label: []const u8, token_expires: i64, grant_expires: i64) !void {
        if (token.len < 8 or token.len > 128) return error.InvalidInvite;
        if (validAccessRole(role) == null) return error.InvalidRole;
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        {
            const ins = try self.conn.prepare("INSERT INTO access_tokens(token,scope,role,label,expires,grant_expires,used) VALUES(?,?,?,?,?,?,0);");
            defer ins.close();
            try ins.text(1, token);
            try ins.text(2, scope);
            try ins.text(3, role);
            try ins.text(4, label);
            try ins.int(5, token_expires);
            try ins.int(6, grant_expires);
            try ins.done();
        }
        try self.conn.exec("COMMIT;");
    }
    pub fn redeemAccessToken(self: Registry, a: A, token: []const u8, user: p.Hash, now: i64) !RedeemedAccess {
        const zero: p.Hash = @splat(0);
        if (p.eql(user, zero)) return error.InvalidPublicKey;
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        var scope: []u8 = undefined;
        var role: []u8 = undefined;
        var label: []u8 = undefined;
        var grant_expires: i64 = 0;
        {
            const stmt = try self.conn.prepare("SELECT scope,role,label,expires,grant_expires,used FROM access_tokens WHERE token=?;");
            defer stmt.close();
            try stmt.text(1, token);
            if (!try stmt.row()) return error.InvalidInvite;
            const tok_exp = stmt.getInt(3);
            const used = stmt.getInt(5);
            if (used != 0 or tok_exp < now) return error.InvalidInvite;
            scope = try stmt.getText(a, 0);
            errdefer a.free(scope);
            role = try stmt.getText(a, 1);
            errdefer a.free(role);
            label = try stmt.getText(a, 2);
            grant_expires = stmt.getInt(4);
        }
        errdefer {
            a.free(scope);
            a.free(role);
            a.free(label);
        }
        {
            const upd = try self.conn.prepare("UPDATE access_tokens SET used=1 WHERE token=?;");
            defer upd.close();
            try upd.text(1, token);
            try upd.done();
        }
        if (std.mem.eql(u8, scope, "*")) {
            const ins = try self.conn.prepare("INSERT OR REPLACE INTO server_access(user,role,label,added_at,expires) VALUES(?,?,?,?,?);");
            defer ins.close();
            try ins.hash(1, user);
            try ins.text(2, role);
            try ins.text(3, label);
            try ins.int(4, now);
            try ins.int(5, grant_expires);
            try ins.done();
        }
        try self.event("access_redeem", &std.fmt.bytesToHex(user, .lower), scope);
        try self.conn.exec("COMMIT;");
        return .{ .scope = scope, .role = role, .label = label, .grant_expires = grant_expires };
    }
    pub fn countMirrors(self: Registry, project: p.Hash) !u32 {
        const stmt = try self.conn.prepare("SELECT COUNT(*) FROM repo_mirrors WHERE project=?;");
        defer stmt.close();
        try stmt.hash(1, project);
        if (!try stmt.row()) return 0;
        return std.math.cast(u32, stmt.getInt(0)) orelse 0;
    }
    pub fn listMirrors(self: Registry, a: A, project: p.Hash) ![]MirrorEntry {
        const stmt = try self.conn.prepare("SELECT url,weight,added_at FROM repo_mirrors WHERE project=? ORDER BY weight DESC,added_at ASC,url ASC;");
        defer stmt.close();
        try stmt.hash(1, project);
        var items: std.ArrayList(MirrorEntry) = .empty;
        errdefer {
            for (items.items) |it| it.deinit(a);
            items.deinit(a);
        }
        while (try stmt.row()) {
            const url = try stmt.getText(a, 0);
            errdefer a.free(url);
            const weight = std.math.cast(u32, stmt.getInt(1)) orelse return error.InvalidRegistryRecord;
            try items.append(a, .{ .url = url, .weight = weight, .added_at = stmt.getInt(2) });
        }
        return items.toOwnedSlice(a);
    }
    pub fn addMirror(self: Registry, project: p.Hash, url: []const u8, weight: u32, now: i64) !void {
        if (weight < 1 or weight > 100) return error.InvalidMirrorWeight;
        const link_mod = @import("../collab/link.zig");
        const new_link = link_mod.Link.parse(url) catch return error.InvalidMirrorUrl;
        if (!p.eql(new_link.project, project) or new_link.invite.len != 0) return error.InvalidMirrorUrl;

        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};

        {
            const chk = try self.conn.prepare("SELECT 1 FROM repositories WHERE project=?;");
            defer chk.close();
            try chk.hash(1, project);
            if (!try chk.row()) return error.RepositoryBusyOrUnregistered;
        }

        const existing = try self.listMirrors(self.allocator, project);
        defer {
            for (existing) |it| it.deinit(self.allocator);
            self.allocator.free(existing);
        }
        var already_exact = false;
        var count_after: usize = existing.len;
        for (existing) |it| {
            if (std.mem.eql(u8, it.url, url)) {
                already_exact = true;
                continue;
            }
            if (link_mod.Link.parse(it.url)) |old_link| {
                if (p.eql(old_link.endpoint, new_link.endpoint)) {
                    const del_old = try self.conn.prepare("DELETE FROM repo_mirrors WHERE project=? AND url=?;");
                    defer del_old.close();
                    try del_old.hash(1, project);
                    try del_old.text(2, it.url);
                    try del_old.done();
                    if (count_after > 0) count_after -= 1;
                }
            } else |_| {}
        }
        if (!already_exact and count_after >= 32) return error.MirrorCapacityExceeded;

        {
            const ins = try self.conn.prepare("INSERT INTO repo_mirrors(project,url,weight,added_at) VALUES(?,?,?,?) ON CONFLICT(project,url) DO UPDATE SET weight=excluded.weight;");
            defer ins.close();
            try ins.hash(1, project);
            try ins.text(2, url);
            try ins.int(3, weight);
            try ins.int(4, now);
            try ins.done();
        }
        try self.event("mirror_add", &std.fmt.bytesToHex(project, .lower), url);
        try self.conn.exec("COMMIT;");
    }
    pub fn removeMirror(self: Registry, a: A, project: p.Hash, selector: []const u8) ![]u8 {
        if (selector.len == 0) return error.MirrorNotFound;
        const link_mod = @import("../collab/link.zig");

        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};

        {
            const chk = try self.conn.prepare("SELECT 1 FROM repositories WHERE project=?;");
            defer chk.close();
            try chk.hash(1, project);
            if (!try chk.row()) return error.RepositoryBusyOrUnregistered;
        }

        const existing = try self.listMirrors(a, project);
        defer {
            for (existing) |it| it.deinit(a);
            a.free(existing);
        }

        var matched: ?[]const u8 = null;
        for (existing) |it| {
            if (std.mem.eql(u8, it.url, selector)) {
                matched = it.url;
                break;
            }
        }
        if (matched == null and selector.len >= 6) {
            var count: usize = 0;
            for (existing) |it| {
                if (link_mod.Link.parse(it.url)) |lnk| {
                    const ep_hex = std.fmt.bytesToHex(lnk.endpoint, .lower);
                    if (std.ascii.startsWithIgnoreCase(&ep_hex, selector)) {
                        matched = it.url;
                        count += 1;
                    }
                } else |_| {}
            }
            if (count > 1) return error.AmbiguousMirrorSelector;
        }
        const matched_url = matched orelse return error.MirrorNotFound;
        {
            const del = try self.conn.prepare("DELETE FROM repo_mirrors WHERE project=? AND url=?;");
            defer del.close();
            try del.hash(1, project);
            try del.text(2, matched_url);
            try del.done();
        }
        try self.event("mirror_remove", &std.fmt.bytesToHex(project, .lower), matched_url);
        try self.conn.exec("COMMIT;");
        return try a.dupe(u8, matched_url);
    }
};
pub fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > 64) return false;
    for (name) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
    return true;
}
