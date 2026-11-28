//! The SQLite C ABI and all statement/connection ownership stay in this module.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Db = opaque {};
const Statement = opaque {};
const Backup = opaque {};
extern fn sqlite3_backup_init(*Db, [*:0]const u8, *Db, [*:0]const u8) ?*Backup;
extern fn sqlite3_backup_step(*Backup, c_int) c_int;
extern fn sqlite3_backup_finish(*Backup) c_int;
extern fn sqlite3_open_v2([*:0]const u8, *?*Db, c_int, ?[*:0]const u8) c_int;
extern fn sqlite3_close_v2(*Db) c_int;
extern fn sqlite3_busy_timeout(*Db, c_int) c_int;
extern fn sqlite3_exec(*Db, [*:0]const u8, ?*anyopaque, ?*anyopaque, ?*anyopaque) c_int;
extern fn sqlite3_prepare_v2(*Db, [*:0]const u8, c_int, *?*Statement, ?*anyopaque) c_int;
extern fn sqlite3_prepare_v3(*Db, [*:0]const u8, c_int, c_uint, *?*Statement, ?*anyopaque) c_int;
extern fn sqlite3_finalize(*Statement) c_int;
extern fn sqlite3_step(*Statement) c_int;
extern fn sqlite3_bind_blob(*Statement, c_int, *const anyopaque, c_int, ?*anyopaque) c_int;
extern fn sqlite3_bind_text(*Statement, c_int, [*]const u8, c_int, ?*anyopaque) c_int;
extern fn sqlite3_bind_int64(*Statement, c_int, i64) c_int;
extern fn sqlite3_bind_null(*Statement, c_int) c_int;
extern fn sqlite3_column_type(*Statement, c_int) c_int;
extern fn sqlite3_column_blob(*Statement, c_int) ?*const anyopaque;
extern fn sqlite3_column_text(*Statement, c_int) ?[*]const u8;
extern fn sqlite3_column_bytes(*Statement, c_int) c_int;
extern fn sqlite3_column_int64(*Statement, c_int) i64;
extern fn sqlite3_changes(*Db) c_int;
extern fn sqlite3_reset(*Statement) c_int;
extern fn sqlite3_clear_bindings(*Statement) c_int;
extern fn sqlite3_db_handle(*Statement) *Db;
extern fn sqlite3_errcode(*Db) c_int;
extern fn sqlite3_db_config(*Db, c_int, ...) c_int;
const transient: ?*anyopaque = @ptrFromInt(std.math.maxInt(usize));
const static_bind: ?*anyopaque = null;

const SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER: c_int = 1004;
const SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION: c_int = 1005;
const SQLITE_DBCONFIG_DEFENSIVE: c_int = 1010;
const SQLITE_DBCONFIG_WRITABLE_SCHEMA: c_int = 1011;
const SQLITE_DBCONFIG_TRUSTED_SCHEMA: c_int = 1017;

fn hardenDbHandle(raw: *Db) void {
    const null_out: ?*c_int = null;
    _ = sqlite3_db_config(raw, SQLITE_DBCONFIG_TRUSTED_SCHEMA, @as(c_int, 0), null_out);
    _ = sqlite3_db_config(raw, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, @as(c_int, 0), null_out);
    _ = sqlite3_db_config(raw, SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, @as(c_int, 0), null_out);
    _ = sqlite3_db_config(raw, SQLITE_DBCONFIG_WRITABLE_SCHEMA, @as(c_int, 0), null_out);
    _ = sqlite3_db_config(raw, SQLITE_DBCONFIG_DEFENSIVE, @as(c_int, 1), null_out);
}

pub const SQLITE_INTEGER: c_int = 1;
pub const SQLITE_FLOAT: c_int = 2;
pub const SQLITE_TEXT: c_int = 3;
pub const SQLITE_BLOB: c_int = 4;
pub const SQLITE_NULL: c_int = 5;

/// 32-byte BLAKE3 hash stored as a 32-byte raw BLOB column in SQLite.
pub const BinHash = struct {
    bytes: [32]u8,

    pub fn from(bytes: [32]u8) BinHash {
        return .{ .bytes = bytes };
    }
};

pub fn binHashEql(a: BinHash, b: BinHash) bool {
    return std.mem.eql(u8, &a.bytes, &b.bytes);
}

/// 32-byte BLAKE3 hash stored as a 64-char lowercase hex TEXT column in SQLite.
pub const HexHash = struct {
    bytes: [32]u8,

    pub fn from(bytes: [32]u8) HexHash {
        return .{ .bytes = bytes };
    }
};

pub fn hashEql(a: HexHash, b: HexHash) bool {
    return std.mem.eql(u8, &a.bytes, &b.bytes);
}

/// Payload wrapper that forces SQLITE_BLOB when `is_blob == true` (e.g., binary/ZDL1 deltas)
/// and stores UTF-8 NUL-free payloads as SQLITE_TEXT for direct readability.
pub const SqlPayload = struct {
    bytes: []const u8,
    is_blob: bool = false,
};

pub fn isSqlTextSafe(bytes: []const u8) bool {
    return std.mem.indexOfScalar(u8, bytes, 0) == null and std.unicode.utf8ValidateSlice(bytes);
}

const hex_lut: [256]u8 = blk: {
    var t: [256]u8 = @splat(0xFF);
    for ('0'..'9' + 1) |c| t[c] = c - '0';
    for ('a'..'f' + 1) |c| t[c] = c - 'a' + 10;
    break :blk t;
};

fn decodeHexLower(hex: []const u8, out: []u8) !void {
    if (hex.len != out.len * 2) return error.CorruptDatabase;
    var bad: u8 = 0;
    for (out, 0..) |*dst, i| {
        const hi = hex_lut[hex[i * 2]];
        const lo = hex_lut[hex[i * 2 + 1]];
        bad |= hi | lo;
        dst.* = (hi << 4) | lo;
    }
    if ((bad & 0xF0) != 0) return error.CorruptDatabase;
}

/// 32-byte hash encoded as a 64-char lowercase hex string inside JSON columns.
pub const JsonHexHash = struct {
    bytes: [32]u8,

    pub fn jsonStringify(self: @This(), jws: anytype) !void {
        const hex = std.fmt.bytesToHex(self.bytes, .lower);
        try jws.write(@as([]const u8, &hex));
    }

    pub fn jsonParse(allocator: Allocator, source: anytype, options: std.json.ParseOptions) !@This() {
        const max_len = @min(options.max_value_len orelse 128, 128);
        const token = try source.nextAllocMax(allocator, .alloc_if_needed, max_len);
        defer switch (token) {
            .allocated_string => |s| allocator.free(s),
            else => {},
        };
        const slice = switch (token) {
            .string, .allocated_string => |s| s,
            else => return error.UnexpectedToken,
        };
        if (slice.len != 64) return error.UnexpectedToken;
        var out: [32]u8 = undefined;
        decodeHexLower(slice, &out) catch return error.UnexpectedToken;
        return .{ .bytes = out };
    }
};

/// Arbitrary byte slice serialized as a clean JSON string when valid UTF-8,
/// or as `{"hex":"<lowercase-hex>"}` when non-UTF-8 bytes are present.
pub const JsonBytes = struct {
    bytes: []const u8,

    pub fn jsonStringify(self: @This(), jws: anytype) !void {
        if (std.unicode.utf8ValidateSlice(self.bytes)) {
            try jws.write(self.bytes);
            return;
        }
        try jws.beginObject();
        try jws.objectField("hex");
        try jws.beginWriteRaw();
        try jws.writer.writeByte('"');
        const charset = "0123456789abcdef";
        for (self.bytes) |b| {
            try jws.writer.writeByte(charset[b >> 4]);
            try jws.writer.writeByte(charset[b & 0x0f]);
        }
        try jws.writer.writeByte('"');
        jws.endWriteRaw();
        try jws.endObject();
    }

    pub fn jsonParse(allocator: Allocator, source: anytype, options: std.json.ParseOptions) !@This() {
        switch (try source.peekNextTokenType()) {
            .string => return .{ .bytes = try std.json.innerParse([]const u8, allocator, source, options) },
            .object_begin => {
                const Obj = struct { hex: []const u8 };
                var sub_opts = options;
                sub_opts.allocate = .alloc_always;
                const obj = try std.json.innerParse(Obj, allocator, source, sub_opts);
                defer allocator.free(obj.hex);
                if (obj.hex.len % 2 != 0) return error.UnexpectedToken;
                const decoded = try allocator.alloc(u8, obj.hex.len / 2);
                errdefer allocator.free(decoded);
                decodeHexLower(obj.hex, decoded) catch return error.UnexpectedToken;
                if (std.unicode.utf8ValidateSlice(decoded)) return error.UnexpectedToken;
                return .{ .bytes = decoded };
            },
            else => return error.UnexpectedToken,
        }
    }
};

pub inline fn columnsCsv(comptime Row: type) []const u8 {
    return comptime blk: {
        const info = @typeInfo(Row).@"struct";
        var out: []const u8 = "";
        for (info.field_names, 0..) |name, i| {
            if (i > 0) out = out ++ ",";
            out = out ++ name;
        }
        break :blk out;
    };
}

pub inline fn placeholdersCsv(comptime Row: type) []const u8 {
    return comptime blk: {
        const info = @typeInfo(Row).@"struct";
        var out: []const u8 = "";
        for (info.field_names, 0..) |_, i| {
            if (i > 0) out = out ++ ",";
            out = out ++ "?";
        }
        break :blk out;
    };
}

pub inline fn insertSql(comptime table: []const u8, comptime Row: type) [:0]const u8 {
    return comptime "INSERT INTO " ++ table ++ "(" ++ columnsCsv(Row) ++ ") VALUES(" ++ placeholdersCsv(Row) ++ ");";
}

pub inline fn upsertSql(comptime table: []const u8, comptime Row: type) [:0]const u8 {
    return comptime blk: {
        const info = @typeInfo(Row).@"struct";
        var updates: []const u8 = "";
        var wrote = false;
        for (info.field_names) |name| {
            if (!std.mem.eql(u8, name, "id")) {
                if (wrote) updates = updates ++ ",";
                updates = updates ++ name ++ "=excluded." ++ name;
                wrote = true;
            }
        }
        if (!wrote) @compileError("upsertSql requires at least one non-id column");
        break :blk "INSERT INTO " ++ table ++ "(" ++ columnsCsv(Row) ++ ") VALUES(" ++ placeholdersCsv(Row) ++ ") ON CONFLICT(id) DO UPDATE SET " ++ updates ++ ";";
    };
}

pub inline fn selectOrderedSql(comptime table: []const u8, comptime Row: type) [:0]const u8 {
    return comptime "SELECT " ++ columnsCsv(Row) ++ " FROM " ++ table ++ " ORDER BY id;";
}

/// Computes a deterministic BLAKE3 digest over all fields of `value` except `digest`.
pub fn computeRowDigest(comptime domain: []const u8, value: anytype) BinHash {
    const info = @typeInfo(@TypeOf(value)).@"struct";
    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update("ZVCSROW2:");
    hasher.update(domain);
    hasher.update("\x00");
    inline for (info.field_names, info.field_types) |name, Field| {
        if (comptime !std.mem.eql(u8, name, "digest")) {
            feedDigestField(&hasher, Field, @field(value, name));
        }
    }
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return .{ .bytes = out };
}

fn feedDigestField(hasher: *std.crypto.hash.Blake3, comptime Field: type, val: Field) void {
    if (Field == BinHash or Field == HexHash) {
        hasher.update("H");
        hasher.update(&val.bytes);
        return;
    }
    if (Field == SqlPayload) {
        feedDigestSlice(hasher, val.bytes);
        return;
    }
    switch (@typeInfo(Field)) {
        .int => {
            hasher.update("I");
            var buf: [@sizeOf(Field)]u8 = undefined;
            std.mem.writeInt(Field, &buf, val, .little);
            hasher.update(&buf);
        },
        .bool => {
            hasher.update("B");
            hasher.update(&.{@intFromBool(val)});
        },
        .@"enum" => {
            hasher.update("E");
            feedDigestSlice(hasher, @tagName(val));
        },
        .optional => |opt| {
            if (val) |inner| {
                hasher.update(&.{1});
                feedDigestField(hasher, opt.child, inner);
            } else {
                hasher.update(&.{0});
            }
        },
        .pointer => |ptr| {
            if (ptr.size != .slice or ptr.child != u8) @compileError("unsupported slice field in digest");
            feedDigestSlice(hasher, val);
        },
        else => @compileError("unsupported row field in computeRowDigest: " ++ @typeName(Field)),
    }
}

fn feedDigestSlice(hasher: *std.crypto.hash.Blake3, slice: []const u8) void {
    hasher.update("S");
    var len_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &len_buf, @intCast(slice.len), .little);
    hasher.update(&len_buf);
    hasher.update(slice);
}

fn countHexFields(comptime T: type) usize {
    comptime var n: usize = 0;
    inline for (@typeInfo(T).@"struct".field_types) |Field| {
        if (Field == HexHash or Field == ?HexHash) n += 1;
    }
    return n;
}

fn countBinFields(comptime T: type) usize {
    comptime var n: usize = 0;
    inline for (@typeInfo(T).@"struct".field_types) |Field| {
        if (Field == BinHash or Field == ?BinHash) n += 1;
    }
    return n;
}
fn check(code: c_int) !void {
    return switch (code) {
        0 => {},
        5, 6 => error.RepositoryBusy,
        7 => error.OutOfMemory,
        11 => error.CorruptDatabase,
        19 => error.SqliteConstraint,
        26 => error.InvalidRepositoryDatabase,
        else => error.SqliteFailure,
    };
}
pub const Connection = struct {
    raw: *Db,
    /// SQLite copies a consistent snapshot in bounded page batches, including WAL.
    pub fn copyFrom(self: Connection, source: Connection) !void {
        const backup = sqlite3_backup_init(self.raw, "main", source.raw, "main") orelse return error.SqliteFailure;
        defer _ = sqlite3_backup_finish(backup);
        while (true) {
            const result = sqlite3_backup_step(backup, 256);
            if (result == 101) return;
            try check(result);
        }
    }
    pub fn open(a: std.mem.Allocator, path: []const u8) !Connection {
        const z = try a.dupeSentinel(u8, path, 0);
        defer a.free(z);
        var raw: ?*Db = null;
        const result = sqlite3_open_v2(z, &raw, 0x00000002 | 0x00010000, null); // READWRITE | FULLMUTEX; never create implicitly.
        errdefer if (raw) |db| {
            _ = sqlite3_close_v2(db);
        };
        try check(result);
        const conn: Connection = .{ .raw = raw.? };
        hardenDbHandle(conn.raw);
        try check(sqlite3_busy_timeout(conn.raw, 5000));
        try conn.exec("PRAGMA cell_size_check=ON; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA fullfsync=ON;");
        return conn;
    }
    /// Single-threaded repository connection using `SQLITE_OPEN_NOMUTEX` and 1 GiB zero-copy `mmap_size`.
    pub fn openRepo(a: std.mem.Allocator, path: []const u8) !Connection {
        const z = try a.dupeSentinel(u8, path, 0);
        defer a.free(z);
        var raw: ?*Db = null;
        // SQLITE_OPEN_READWRITE (0x02) | SQLITE_OPEN_NOMUTEX (0x8000); fallback to READONLY (0x01) if file is read-only.
        var result = sqlite3_open_v2(z, &raw, 0x00000002 | 0x00008000, null);
        if (result != 0) {
            if (raw) |db| {
                _ = sqlite3_close_v2(db);
                raw = null;
            }
            result = sqlite3_open_v2(z, &raw, 0x00000001 | 0x00008000, null);
        }
        errdefer if (raw) |db| {
            _ = sqlite3_close_v2(db);
        };
        try check(result);
        const conn: Connection = .{ .raw = raw.? };
        hardenDbHandle(conn.raw);
        try check(sqlite3_busy_timeout(conn.raw, 1000));
        const repo_pragmas = if (comptime @import("builtin").is_test)
            "PRAGMA cell_size_check=ON; PRAGMA foreign_keys=OFF; PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-16384; PRAGMA mmap_size=0;"
        else
            "PRAGMA cell_size_check=ON; PRAGMA foreign_keys=OFF; PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-16384; PRAGMA mmap_size=1073741824;";
        try conn.exec(repo_pragmas);
        return conn;
    }
    pub fn close(self: Connection) void {
        _ = sqlite3_close_v2(self.raw);
    }
    pub fn exec(self: Connection, sql: [:0]const u8) !void {
        try check(sqlite3_exec(self.raw, sql, null, null, null));
    }
    pub fn prepare(self: Connection, sql: [:0]const u8) !Stmt {
        var stmt: ?*Statement = null;
        errdefer if (stmt) |value| {
            _ = sqlite3_finalize(value);
        };
        try check(sqlite3_prepare_v2(self.raw, sql, -1, &stmt, null));
        return .{ .raw = stmt orelse return error.EmptySqlStatement };
    }
    pub fn preparePersistent(self: Connection, sql: [:0]const u8) !Stmt {
        var stmt: ?*Statement = null;
        errdefer if (stmt) |value| {
            _ = sqlite3_finalize(value);
        };
        try check(sqlite3_prepare_v3(self.raw, sql, -1, 0x01, &stmt, null));
        return .{ .raw = stmt orelse return error.EmptySqlStatement };
    }
    pub fn changes(self: Connection) usize {
        return @intCast(sqlite3_changes(self.raw));
    }
};
pub const Stmt = struct {
    raw: *Statement,
    pub fn close(self: Stmt) void {
        _ = sqlite3_finalize(self.raw);
    }
    pub fn reset(self: Stmt) !void {
        try check(sqlite3_reset(self.raw));
        try check(sqlite3_clear_bindings(self.raw));
    }
    pub fn resetRebind(self: Stmt) !void {
        try check(sqlite3_reset(self.raw));
    }
    pub fn bytes(self: Stmt, index: c_int, value: []const u8) !void {
        if (value.len > std.math.maxInt(c_int)) return error.SqlValueTooLong;
        const pointer: *const anyopaque = if (value.len == 0) @ptrCast("") else @ptrCast(value.ptr);
        try check(sqlite3_bind_blob(self.raw, index, pointer, @intCast(value.len), transient));
    }
    pub fn getBytes(self: Stmt, col: c_int) []const u8 {
        const raw_ptr = sqlite3_column_blob(self.raw, col);
        const len: usize = @intCast(sqlite3_column_bytes(self.raw, col));
        if (len == 0 or raw_ptr == null) return "";
        const pointer: [*]const u8 = @ptrCast(raw_ptr.?);
        return pointer[0..len];
    }
    pub fn hash(self: Stmt, index: c_int, value: [32]u8) !void {
        try check(sqlite3_bind_blob(self.raw, index, &value, 32, transient));
    }
    pub fn hexHash(self: Stmt, index: c_int, value: [32]u8) !void {
        const hex = std.fmt.bytesToHex(value, .lower);
        try check(sqlite3_bind_text(self.raw, index, &hex, 64, transient));
    }
    pub fn text(self: Stmt, index: c_int, value: []const u8) !void {
        if (value.len > std.math.maxInt(c_int)) return error.SqlValueTooLong;
        const pointer: [*]const u8 = if (value.len == 0) "" else value.ptr;
        try check(sqlite3_bind_text(self.raw, index, pointer, @intCast(value.len), transient));
    }
    pub fn int(self: Stmt, index: c_int, value: i64) !void {
        try check(sqlite3_bind_int64(self.raw, index, value));
    }
    pub fn row(self: Stmt) !bool {
        const result = sqlite3_step(self.raw);
        if (result == 100) return true;
        if (result == 101) return false;
        try check(result);
        return error.UnexpectedSqlResult;
    }
    pub fn done(self: Stmt) !void {
        if (try self.row()) return error.UnexpectedSqlResult;
    }
    pub fn getInt(self: Stmt, col: c_int) i64 {
        return sqlite3_column_int64(self.raw, col);
    }
    pub fn getHash(self: Stmt, col: c_int) ![32]u8 {
        if (sqlite3_column_type(self.raw, col) != SQLITE_BLOB) return error.InvalidRegistryRecord;
        const raw_ptr = sqlite3_column_blob(self.raw, col) orelse {
            if (sqlite3_errcode(sqlite3_db_handle(self.raw)) == 7) return error.OutOfMemory;
            return error.InvalidRegistryRecord;
        };
        if (sqlite3_column_bytes(self.raw, col) != 32) return error.InvalidRegistryRecord;
        const ptr: [*]const u8 = @ptrCast(raw_ptr);
        return ptr[0..32].*;
    }
    pub fn getHexHash(self: Stmt, col: c_int) ![32]u8 {
        if (sqlite3_column_type(self.raw, col) != SQLITE_TEXT) return error.CorruptDatabase;
        const ptr = sqlite3_column_text(self.raw, col) orelse {
            if (sqlite3_errcode(sqlite3_db_handle(self.raw)) == 7) return error.OutOfMemory;
            return error.CorruptDatabase;
        };
        const len: usize = @intCast(sqlite3_column_bytes(self.raw, col));
        if (len != 64) return error.CorruptDatabase;
        var out: [32]u8 = undefined;
        try decodeHexLower(ptr[0..64], &out);
        return out;
    }
    pub fn getText(self: Stmt, a: std.mem.Allocator, col: c_int) ![]u8 {
        if (sqlite3_column_type(self.raw, col) != SQLITE_TEXT) return error.InvalidRegistryRecord;
        const ptr = sqlite3_column_text(self.raw, col) orelse {
            if (sqlite3_errcode(sqlite3_db_handle(self.raw)) == 7) return error.OutOfMemory;
            return a.dupe(u8, "");
        };
        const n: usize = @intCast(sqlite3_column_bytes(self.raw, col));
        return a.dupe(u8, ptr[0..n]);
    }

    pub fn getPayloadBorrowed(self: Stmt, col: c_int) !SqlPayload {
        const col_type = sqlite3_column_type(self.raw, col);
        const slice = try readColumnSliceBorrowed(self.raw, col, col_type);
        return .{ .bytes = slice, .is_blob = col_type == SQLITE_BLOB };
    }
    pub fn getBinHash(self: Stmt, col: c_int) ![32]u8 {
        if (sqlite3_column_type(self.raw, col) != SQLITE_BLOB) return error.CorruptDatabase;
        const raw_ptr = sqlite3_column_blob(self.raw, col) orelse {
            if (sqlite3_errcode(sqlite3_db_handle(self.raw)) == 7) return error.OutOfMemory;
            return error.CorruptDatabase;
        };
        if (sqlite3_column_bytes(self.raw, col) != 32) return error.CorruptDatabase;
        const ptr: [*]const u8 = @ptrCast(raw_ptr);
        return ptr[0..32].*;
    }

    /// Binds every field of `value_or_ptr` with `SQLITE_STATIC` (`null` destructor),
    /// executes `done()`, and clears bindings + resets execution state before stack-local buffers expire.
    pub fn stepStruct(self: Stmt, value_or_ptr: anytype) !void {
        defer self.reset() catch {};
        const value = if (@typeInfo(@TypeOf(value_or_ptr)) == .pointer) value_or_ptr.* else value_or_ptr;
        const T = @TypeOf(value);
        const info = @typeInfo(T).@"struct";
        var hex_bufs: [countHexFields(T)][64]u8 = undefined;
        var hex_idx: usize = 0;
        var bin_bufs: [countBinFields(T)][32]u8 = undefined;
        var bin_idx: usize = 0;
        inline for (info.field_names, info.field_types, 1..) |name, Field, col_idx| {
            try bindStaticField(self.raw, @intCast(col_idx), Field, @field(value, name), &hex_bufs, &hex_idx, &bin_bufs, &bin_idx);
        }
        try self.done();
    }

    /// Reads the current row into `T` without heap allocation.
    /// `[]const u8` and `SqlPayload` fields borrow SQLite's row buffer until the next step/reset.
    pub fn readStructBorrowed(self: Stmt, comptime T: type) !T {
        const info = @typeInfo(T).@"struct";
        var result: T = undefined;
        inline for (info.field_names, info.field_types, 0..) |name, Field, col_idx| {
            @field(result, name) = try readColumnBorrowed(self.raw, Field, @intCast(col_idx));
        }
        return result;
    }

    /// Reads the current row into `T`, cloning slice fields into `a` with full OOM rollback.
    pub fn readStruct(self: Stmt, comptime T: type, a: Allocator) !T {
        const info = @typeInfo(T).@"struct";
        var result: T = undefined;
        var initialized: usize = 0;
        errdefer {
            inline for (info.field_names, info.field_types, 0..) |name, Field, idx| {
                if (idx < initialized) freeOwnedField(a, Field, @field(result, name));
            }
        }
        inline for (info.field_names, info.field_types, 0..) |name, Field, col_idx| {
            @field(result, name) = try readColumnOwned(self.raw, Field, a, @intCast(col_idx));
            initialized += 1;
        }
        return result;
    }
};

fn bindStaticField(
    raw: *Statement,
    col: c_int,
    comptime Field: type,
    val: Field,
    hex_bufs: anytype,
    hex_idx: *usize,
    bin_bufs: anytype,
    bin_idx: *usize,
) !void {
    if (Field == BinHash) {
        const dst = &bin_bufs[bin_idx.*];
        bin_idx.* += 1;
        dst.* = val.bytes;
        try check(sqlite3_bind_blob(raw, col, dst, 32, static_bind));
        return;
    }
    if (Field == HexHash) {
        const dst = &hex_bufs[hex_idx.*];
        hex_idx.* += 1;
        dst.* = std.fmt.bytesToHex(val.bytes, .lower);
        try check(sqlite3_bind_text(raw, col, dst, 64, static_bind));
        return;
    }
    if (Field == SqlPayload) {
        if (val.bytes.len > std.math.maxInt(c_int)) return error.SqlValueTooLong;
        if (val.is_blob) {
            const ptr: *const anyopaque = if (val.bytes.len == 0) @ptrCast("") else @ptrCast(val.bytes.ptr);
            try check(sqlite3_bind_blob(raw, col, ptr, @intCast(val.bytes.len), static_bind));
        } else {
            const ptr: [*]const u8 = if (val.bytes.len == 0) "" else val.bytes.ptr;
            try check(sqlite3_bind_text(raw, col, ptr, @intCast(val.bytes.len), static_bind));
        }
        return;
    }
    switch (@typeInfo(Field)) {
        .int => {
            const n = std.math.cast(i64, val) orelse return error.SqlValueTooLong;
            try check(sqlite3_bind_int64(raw, col, n));
        },
        .bool => try check(sqlite3_bind_int64(raw, col, @intFromBool(val))),
        .@"enum" => {
            const name = @tagName(val);
            try check(sqlite3_bind_text(raw, col, name.ptr, @intCast(name.len), static_bind));
        },
        .optional => |opt| {
            if (val) |inner| {
                try bindStaticField(raw, col, opt.child, inner, hex_bufs, hex_idx, bin_bufs, bin_idx);
            } else {
                if (opt.child == HexHash) hex_idx.* += 1;
                if (opt.child == BinHash) bin_idx.* += 1;
                try check(sqlite3_bind_null(raw, col));
            }
        },
        .pointer => |ptr| {
            if (ptr.size != .slice or ptr.child != u8) @compileError("unsupported slice field in stepStruct");
            if (val.len > std.math.maxInt(c_int)) return error.SqlValueTooLong;
            if (isSqlTextSafe(val)) {
                const p: [*]const u8 = if (val.len == 0) "" else val.ptr;
                try check(sqlite3_bind_text(raw, col, p, @intCast(val.len), static_bind));
            } else {
                const p: *const anyopaque = if (val.len == 0) @ptrCast("") else @ptrCast(val.ptr);
                try check(sqlite3_bind_blob(raw, col, p, @intCast(val.len), static_bind));
            }
        },
        else => @compileError("unsupported field type in stepStruct: " ++ @typeName(Field)),
    }
}

fn readColumnSliceBorrowed(raw: *Statement, col: c_int, col_type: c_int) ![]const u8 {
    return switch (col_type) {
        SQLITE_TEXT => blk: {
            const ptr = sqlite3_column_text(raw, col) orelse {
                if (sqlite3_errcode(sqlite3_db_handle(raw)) == 7) return error.OutOfMemory;
                return error.CorruptDatabase;
            };
            const len: usize = @intCast(sqlite3_column_bytes(raw, col));
            if (len == 0) break :blk "";
            break :blk ptr[0..len];
        },
        SQLITE_BLOB => blk: {
            const ptr = sqlite3_column_blob(raw, col);
            if (ptr == null and sqlite3_errcode(sqlite3_db_handle(raw)) == 7) return error.OutOfMemory;
            const len: usize = @intCast(sqlite3_column_bytes(raw, col));
            if (len == 0) break :blk "";
            const bytes: [*]const u8 = @ptrCast(ptr orelse return error.CorruptDatabase);
            break :blk bytes[0..len];
        },
        else => error.CorruptDatabase,
    };
}

fn readColumnBorrowed(raw: *Statement, comptime Field: type, col: c_int) !Field {
    const col_type = sqlite3_column_type(raw, col);
    if (Field == BinHash) {
        if (col_type != SQLITE_BLOB) return error.CorruptDatabase;
        const raw_ptr = sqlite3_column_blob(raw, col) orelse {
            if (sqlite3_errcode(sqlite3_db_handle(raw)) == 7) return error.OutOfMemory;
            return error.CorruptDatabase;
        };
        if (sqlite3_column_bytes(raw, col) != 32) return error.CorruptDatabase;
        const ptr: [*]const u8 = @ptrCast(raw_ptr);
        return .{ .bytes = ptr[0..32].* };
    }
    if (Field == HexHash) {
        if (col_type != SQLITE_TEXT) return error.CorruptDatabase;
        const ptr = sqlite3_column_text(raw, col) orelse {
            if (sqlite3_errcode(sqlite3_db_handle(raw)) == 7) return error.OutOfMemory;
            return error.CorruptDatabase;
        };
        const len: usize = @intCast(sqlite3_column_bytes(raw, col));
        if (len != 64) return error.CorruptDatabase;
        var out: [32]u8 = undefined;
        try decodeHexLower(ptr[0..64], &out);
        return .{ .bytes = out };
    }
    if (Field == SqlPayload) {
        const slice = try readColumnSliceBorrowed(raw, col, col_type);
        return .{ .bytes = slice, .is_blob = col_type == SQLITE_BLOB };
    }
    return switch (@typeInfo(Field)) {
        .int => blk: {
            if (col_type != SQLITE_INTEGER) return error.CorruptDatabase;
            break :blk std.math.cast(Field, sqlite3_column_int64(raw, col)) orelse return error.CorruptDatabase;
        },
        .bool => blk: {
            if (col_type != SQLITE_INTEGER) return error.CorruptDatabase;
            break :blk switch (sqlite3_column_int64(raw, col)) {
                0 => false,
                1 => true,
                else => return error.CorruptDatabase,
            };
        },
        .@"enum" => blk: {
            if (col_type != SQLITE_TEXT) return error.CorruptDatabase;
            const slice = try readColumnSliceBorrowed(raw, col, col_type);
            break :blk std.meta.stringToEnum(Field, slice) orelse return error.CorruptDatabase;
        },
        .optional => |opt| if (col_type == SQLITE_NULL) null else try readColumnBorrowed(raw, opt.child, col),
        .pointer => |ptr| blk: {
            if (ptr.size != .slice or ptr.child != u8) @compileError("unsupported slice field in readStructBorrowed");
            if (!ptr.attrs.@"const") @compileError("readStructBorrowed cannot borrow mutable []u8; use readStruct");
            break :blk try readColumnSliceBorrowed(raw, col, col_type);
        },
        else => @compileError("unsupported field type in readStructBorrowed: " ++ @typeName(Field)),
    };
}

fn readColumnOwned(raw: *Statement, comptime Field: type, a: Allocator, col: c_int) !Field {
    const col_type = sqlite3_column_type(raw, col);
    if (Field == BinHash) return readColumnBorrowed(raw, BinHash, col);
    if (Field == HexHash) return readColumnBorrowed(raw, HexHash, col);
    if (Field == SqlPayload) {
        const borrowed = try readColumnBorrowed(raw, SqlPayload, col);
        return .{ .bytes = try a.dupe(u8, borrowed.bytes), .is_blob = borrowed.is_blob };
    }
    return switch (@typeInfo(Field)) {
        .int, .bool, .@"enum" => readColumnBorrowed(raw, Field, col),
        .optional => |opt| if (col_type == SQLITE_NULL) null else try readColumnOwned(raw, opt.child, a, col),
        .pointer => |ptr| blk: {
            if (ptr.size != .slice or ptr.child != u8) @compileError("unsupported slice field in readStruct");
            const borrowed = try readColumnSliceBorrowed(raw, col, col_type);
            break :blk try a.dupe(u8, borrowed);
        },
        else => @compileError("unsupported field type in readStruct: " ++ @typeName(Field)),
    };
}

fn freeOwnedField(a: Allocator, comptime Field: type, val: Field) void {
    if (Field == BinHash or Field == HexHash) return;
    if (Field == SqlPayload) {
        a.free(val.bytes);
        return;
    }
    switch (@typeInfo(Field)) {
        .int, .bool, .@"enum" => {},
        .optional => |opt| if (val) |inner| freeOwnedField(a, opt.child, inner),
        .pointer => a.free(val),
        else => {},
    }
}
