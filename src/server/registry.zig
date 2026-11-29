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
pub const Registry = struct {
    conn: sql.Connection,
    base: []u8,
    allocator: A,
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
        if (!validName(name) or !std.fs.path.isAbsolute(path)) return error.InvalidRepositoryRegistration;
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        const count = try self.conn.prepare("SELECT COUNT(*) FROM repositories;");
        defer count.close();
        if (!try count.row() or count.getInt(0) >= 1024) return error.ServerRepositoryCapacity;
        const stmt = try self.conn.prepare("INSERT INTO repositories(project,name,path) VALUES(?,?,?);");
        defer stmt.close();
        try stmt.hash(1, project);
        try stmt.text(2, name);
        const prefix = try std.fmt.allocPrint(self.allocator, "{s}/", .{self.base});
        defer self.allocator.free(prefix);
        try stmt.text(3, if (std.mem.startsWith(u8, path, prefix)) path[prefix.len..] else path);
        try stmt.done();
        try self.event("register", &std.fmt.bytesToHex(project, .lower), name);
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
        const max_active = std.math.cast(u32, stmt.getInt(4)) orelse return error.InvalidRegistryRecord;
        const active = std.math.cast(u32, stmt.getInt(5)) orelse return error.InvalidRegistryRecord;
        if (max_active < 1 or max_active > 4 or active > max_active) return error.InvalidRegistryRecord;
        return .{ .project = try stmt.getHash(0), .name = name, .path = path, .enabled = stmt.getInt(3) == 1, .max_active = max_active, .active = active };
    }
    pub fn list(self: Registry, a: A) ![]Entry {
        const stmt = try self.conn.prepare("SELECT project,name,path,enabled,max_active,active FROM repositories ORDER BY name;");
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
        const stmt = try self.conn.prepare("SELECT project,name,path,enabled,max_active,active FROM repositories WHERE project=?;");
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
    pub fn claimWithToken(self: Registry, token: []const u8, user: p.Hash, label: []const u8, now: i64) !void {
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        const cur_owner = try self.readOwnerLocked();
        const zero: p.Hash = @splat(0);
        if (!p.eql(cur_owner, zero)) {
            if (p.eql(cur_owner, user)) {
                try self.conn.exec("COMMIT;");
                return;
            }
            return error.ServerAlreadyClaimed;
        }
        {
            const stmt = try self.conn.prepare("SELECT expires,used FROM pair_tokens WHERE token=?;");
            defer stmt.close();
            try stmt.text(1, token);
            if (!try stmt.row()) return error.InvalidPairToken;
            const expires = stmt.getInt(0);
            const used = stmt.getInt(1);
            if (used != 0 or expires < now) return error.InvalidPairToken;
        }
        {
            const upd_tok = try self.conn.prepare("UPDATE pair_tokens SET used=1 WHERE token=?;");
            defer upd_tok.close();
            try upd_tok.text(1, token);
            try upd_tok.done();
        }
        {
            const upd_srv = try self.conn.prepare("UPDATE server SET default_owner=? WHERE id=1;");
            defer upd_srv.close();
            try upd_srv.hash(1, user);
            try upd_srv.done();
        }
        try self.conn.exec("UPDATE pair_requests SET status='rejected' WHERE status='pending';");
        try self.event("pair_claim", &std.fmt.bytesToHex(user, .lower), label);
        try self.conn.exec("COMMIT;");
    }
    pub fn submitPairRequest(self: Registry, id: []const u8, user: p.Hash, device: p.Hash, label: []const u8, sas: []const u8, now: i64) ![]const u8 {
        if (id.len == 0 or id.len > 64) return error.InvalidPairRequest;
        try self.conn.exec("BEGIN IMMEDIATE;");
        errdefer self.conn.exec("ROLLBACK;") catch {};
        const cur_owner = try self.readOwnerLocked();
        const zero: p.Hash = @splat(0);
        if (!p.eql(cur_owner, zero)) {
            if (p.eql(cur_owner, user)) {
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
        if (!p.eql(cur_owner, zero) and !p.eql(cur_owner, target.user)) return error.ServerAlreadyClaimed;
        {
            const upd_srv = try self.conn.prepare("UPDATE server SET default_owner=? WHERE id=1;");
            defer upd_srv.close();
            try upd_srv.hash(1, target.user);
            try upd_srv.done();
        }
        {
            const upd_ok = try self.conn.prepare("UPDATE pair_requests SET status='approved' WHERE id=?;");
            defer upd_ok.close();
            try upd_ok.text(1, target.id);
            try upd_ok.done();
        }
        {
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
};
pub fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > 64) return false;
    for (name) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
    return true;
}
