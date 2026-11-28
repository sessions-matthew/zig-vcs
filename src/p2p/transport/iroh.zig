//! All foreign handles and allocation ownership are confined to this module.
const std = @import("std");
const p = @import("../protocol.zig");
const Stream = @import("transport.zig").Stream;
const c = @import("iroh_c.zig");
const timeout_ms = 15000;
fn check(result: c.EndpointResult_t) !void {
    if (result == c.ENDPOINT_RESULT_TIMEOUT) return error.TransportTimeout;
    if (result != c.ENDPOINT_RESULT_OK) {
        std.log.warn("Iroh transport error {d}", .{result});
        return error.TransportFailure;
    }
}
fn slice(bytes: []const u8) c.slice_ref_uint8_t {
    return .{ .ptr = bytes.ptr, .len = bytes.len };
}

pub const Address = struct {
    raw: c.EndpointAddr_t,
    freed: bool = false,
    pub fn parse(a: std.mem.Allocator, text: []const u8) !Address {
        if (std.mem.indexOfScalar(u8, text, 0) != null) return error.InvalidPeerAddress;
        const z = try a.dupeSentinel(u8, text, 0);
        defer a.free(z);
        var raw = c.endpoint_addr_default();
        errdefer c.endpoint_addr_free(raw);
        if (text.len == 64) {
            // The pinned C parser accepts the hexadecimal form despite its name.
            if (c.public_key_from_base32(z, &raw.id) != c.KEY_RESULT_OK) return error.InvalidPeerAddress;
            return .{ .raw = raw };
        }
        if (c.endpoint_addr_from_string(z, &raw) != c.ADDR_RESULT_OK) return error.InvalidPeerAddress;
        return .{ .raw = raw };
    }
    pub fn deinit(self: *Address) void {
        if (!self.freed) {
            c.endpoint_addr_free(self.raw);
            self.freed = true;
        }
    }
    pub fn id(self: Address) p.Hash {
        return self.raw.id.key.idx;
    }
};
pub const Endpoint = struct {
    raw: ?*c.Endpoint_t,
    io: std.Io,
    pub fn bind(io: std.Io, seed: [32]u8, local_only: bool) !Endpoint {
        var config = c.endpoint_config_default();
        defer c.endpoint_config_free(config);
        const seed_hex = std.fmt.bytesToHex(seed, .lower);
        var z: [65:0]u8 = @splat(0);
        z[0..64].* = seed_hex;
        var key = c.secret_key_default();
        if (key == null) return error.TransportFailure;
        if (c.secret_key_from_base32(&z, &key) != c.KEY_RESULT_OK) {
            c.secret_key_free(key);
            return error.InvalidKey;
        }
        // add_secret_key takes ownership; config_free releases it after bind copies it.
        c.endpoint_config_add_secret_key(&config, key);
        c.endpoint_config_add_alpn(&config, slice(p.alpn));
        config.discovery_cfg = if (local_only) c.DISCOVERY_CONFIG_NONE else c.DISCOVERY_CONFIG_D_N_S;
        if (local_only) config.relay_mode = c.RELAY_MODE_DISABLED;
        var ep = c.endpoint_default();
        if (ep == null) return error.TransportFailure;
        errdefer c.endpoint_free(ep);
        try check(c.endpoint_bind(&config, null, null, &ep));
        if (!local_only) try check(c.endpoint_online(&ep, timeout_ms));
        return .{ .raw = ep, .io = io };
    }
    pub fn deinit(self: *Endpoint) void {
        if (self.raw) |ep| {
            c.endpoint_free(ep);
            self.raw = null;
        }
    }
    pub fn address(self: *Endpoint) !Address {
        if (self.raw == null) return error.TransportFailure;
        var raw = c.endpoint_addr_default();
        errdefer c.endpoint_addr_free(raw);
        try check(c.endpoint_addr(&self.raw, &raw));
        return .{ .raw = raw };
    }
    pub fn addressText(self: *Endpoint, a: std.mem.Allocator) ![]u8 {
        var addr = try self.address();
        defer addr.deinit();
        const text = c.endpoint_addr_as_str(&addr.raw) orelse return error.TransportFailure;
        defer c.rust_free_string(text);
        return a.dupe(u8, std.mem.span(text));
    }
    pub fn connect(self: *Endpoint, addr: Address) !Connection {
        if (self.raw == null) return error.TransportFailure;
        var raw = c.connection_default();
        if (raw == null) return error.TransportFailure;
        errdefer c.connection_free(raw);
        try check(c.zig_vcs_endpoint_connect_timeout(&self.raw, slice(p.alpn), &addr.raw, &raw, timeout_ms));
        return .{ .raw = raw, .io = self.io };
    }
    pub fn accept(self: *Endpoint) !Connection {
        return self.acceptTimeout(timeout_ms);
    }
    pub fn acceptTimeout(self: *Endpoint, wait_ms: u64) !Connection {
        if (self.raw == null) return error.TransportFailure;
        var raw = c.connection_default();
        if (raw == null) return error.TransportFailure;
        errdefer c.connection_free(raw);
        try check(c.zig_vcs_endpoint_accept_timeout(&self.raw, slice(p.alpn), &raw, wait_ms));
        return .{ .raw = raw, .io = self.io };
    }
};
pub const Connection = struct {
    raw: ?*c.Connection_t,
    io: std.Io,
    pub fn deinit(self: *Connection) void {
        if (self.raw) |conn| {
            c.connection_close(conn);
            self.raw = null;
        }
    }
    pub fn channelBinding(self: *Connection) !p.Hash {
        if (self.raw == null) return error.TransportFailure;
        var out: p.Hash = undefined;
        try check(c.zig_vcs_channel_binding(&self.raw, .{ .ptr = &out, .len = out.len }));
        return out;
    }
    pub fn waitForPeerClose(self: *Connection) !void {
        if (self.raw == null) return error.TransportFailure;
        try check(c.zig_vcs_wait_closed_timeout(&self.raw, 2000));
    }
    pub fn open(self: *Connection) !Channel {
        return self.channel(false, timeout_ms);
    }
    pub fn accept(self: *Connection) !Channel {
        return self.channel(true, timeout_ms);
    }
    pub fn acceptTimeout(self: *Connection, wait_ms: u64) !Channel {
        return self.channel(true, wait_ms);
    }
    fn channel(self: *Connection, incoming: bool, wait_ms: u64) !Channel {
        if (self.raw == null) return error.TransportFailure;
        var send = c.send_stream_default();
        if (send == null) return error.TransportFailure;
        errdefer c.send_stream_free(send);
        var recv = c.recv_stream_default();
        if (recv == null) {
            c.send_stream_free(send);
            return error.TransportFailure;
        }
        errdefer c.recv_stream_free(recv);
        if (incoming) try check(c.zig_vcs_accept_bi_timeout(&self.raw, &send, &recv, wait_ms)) else try check(c.connection_open_bi(&self.raw, &send, &recv));
        const now_ms = std.Io.Clock.awake.now(self.io).toMilliseconds();
        const idle_window_ms: i64 = if (incoming) @intCast(@min(wait_ms, 30000)) else 30000;
        return .{ .send = send, .recv = recv, .io = self.io, .deadline = now_ms + idle_window_ms, .hard_deadline = now_ms + 120000 };
    }
};
pub const Channel = struct {
    send: ?*c.SendStream_t,
    recv: ?*c.RecvStream_t,
    io: std.Io,
    deadline: i64,
    hard_deadline: i64 = 0,
    pub fn deinit(self: *Channel) void {
        if (self.send) |s| {
            c.send_stream_free(s);
            self.send = null;
        }
        if (self.recv) |r| {
            c.recv_stream_free(r);
            self.recv = null;
        }
    }
    pub fn stream(self: *Channel) Stream {
        return .{ .context = self, .read_fn = read, .write_fn = write };
    }
    fn remaining(self: *Channel) !u64 {
        const now_ms = std.Io.Clock.awake.now(self.io).toMilliseconds();
        const left = self.deadline - now_ms;
        if (left <= 0) return error.TransportTimeout;
        return @intCast(@min(left, timeout_ms));
    }
    fn bumpDeadline(self: *Channel) void {
        const now_ms = std.Io.Clock.awake.now(self.io).toMilliseconds();
        const cap = if (self.hard_deadline > 0) self.hard_deadline else now_ms + 30000;
        self.deadline = @min(cap, now_ms + 30000);
    }
    fn read(ctx: *anyopaque, bytes: []u8) !usize {
        const self: *Channel = @ptrCast(@alignCast(ctx));
        if (self.recv == null) return error.TransportReadFailure;
        const result = c.recv_stream_read_timeout(&self.recv, .{ .ptr = bytes.ptr, .len = bytes.len }, try self.remaining());
        if (result == -2) return error.TransportTimeout;
        if (result < 0) return error.TransportReadFailure;
        if (result > 0) self.bumpDeadline();
        return @intCast(result);
    }
    fn write(ctx: *anyopaque, bytes: []const u8) !void {
        const self: *Channel = @ptrCast(@alignCast(ctx));
        if (self.send == null) return error.TransportFailure;
        try check(c.send_stream_write_timeout(&self.send, slice(bytes), try self.remaining()));
        self.bumpDeadline();
    }
};
