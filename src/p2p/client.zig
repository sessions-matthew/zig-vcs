const std = @import("std");
const options = @import("p2p_options");
const p = @import("protocol.zig");
const session = @import("session.zig");
const identity = @import("identity.zig");
const objects = @import("objects.zig");
const db_mod = @import("../storage/repo_db.zig");
const transport = if (options.iroh) @import("transport/iroh.zig") else struct {};

pub const Session = struct {
    endpoint: if (options.iroh) transport.Endpoint else void,
    local_only: bool,

    pub fn open(io: std.Io, seed: [32]u8, local_only: bool) !Session {
        if (comptime !options.iroh) return error.IrohDisabled;
        var attempt: u8 = 0;
        while (true) : (attempt += 1) {
            var attempt_seed = seed;
            attempt_seed[0] +%= attempt;
            if (transport.Endpoint.bind(io, attempt_seed, local_only)) |ep| {
                return .{ .endpoint = ep, .local_only = local_only };
            } else |err| {
                if (attempt < 2 and isPreChallengeTransient(err)) {
                    io.sleep(.fromMilliseconds(150 * (@as(i64, attempt) + 1)), .awake) catch {};
                    continue;
                }
                return err;
            }
        }
    }

    pub fn deinit(self: *Session) void {
        if (comptime options.iroh) self.endpoint.deinit();
    }
};

pub fn exchange(a: std.mem.Allocator, io: std.Io, seed: [32]u8, address: []const u8, local_only: bool, credentials: identity.Credentials, request: p.Request) ![]u8 {
    return exchangePinned(a, io, seed, address, local_only, credentials, request, null);
}
pub fn exchangePinned(a: std.mem.Allocator, io: std.Io, seed: [32]u8, address: []const u8, local_only: bool, credentials: identity.Credentials, request: p.Request, expected_endpoint: ?p.Hash) ![]u8 {
    return exchangePinnedWithSession(a, io, seed, null, address, local_only, credentials, request, expected_endpoint);
}
pub fn exchangePinnedWithSession(a: std.mem.Allocator, io: std.Io, seed: [32]u8, session_opt: ?*Session, address: []const u8, local_only: bool, credentials: identity.Credentials, request: p.Request, expected_endpoint: ?p.Hash) ![]u8 {
    if (comptime !options.iroh) return error.IrohDisabled else {
        var attempt: u8 = 0;
        var last_err: anyerror = error.TransportFailure;
        while (attempt < 3) : (attempt += 1) {
            var attempt_seed = seed;
            attempt_seed[0] +%= attempt;
            const allow_retry = attempt < 2;
            return exchangePinnedOnce(a, io, attempt_seed, session_opt, address, local_only, credentials, request, expected_endpoint, allow_retry) catch |err| {
                last_err = err;
                if (allow_retry and err == error.PreChallengeTransient) {
                    io.sleep(.fromMilliseconds(100 * (@as(i64, attempt) + 1)), .awake) catch {};
                    continue;
                }
                if (attempt == 2) break;
                return err;
            };
        }
        if (!local_only and expected_endpoint != null and address.len != 64 and isPreChallengeTransient(last_err)) {
            const hex_ep = std.fmt.bytesToHex(expected_endpoint.?, .lower);
            var fb_attempt: u8 = 0;
            while (fb_attempt < 2) : (fb_attempt += 1) {
                var fallback_seed = seed;
                fallback_seed[0] +%= 3 + fb_attempt;
                const fb_retry = fb_attempt == 0;
                return exchangePinnedOnce(a, io, fallback_seed, null, &hex_ep, false, credentials, request, expected_endpoint, fb_retry) catch |fb_err| {
                    last_err = fb_err;
                    if (fb_retry and fb_err == error.PreChallengeTransient) {
                        io.sleep(.fromMilliseconds(250), .awake) catch {};
                        continue;
                    }
                    break;
                };
            }
        }
        return last_err;
    }
}

fn isPreChallengeTransient(err: anyerror) bool {
    return err == error.TransportReadFailure or err == error.TransportTimeout or err == error.TransportFailure;
}

fn exchangePinnedOnce(a: std.mem.Allocator, io: std.Io, seed: [32]u8, session_opt: ?*Session, address: []const u8, local_only: bool, credentials: identity.Credentials, request: p.Request, expected_endpoint: ?p.Hash, allow_pre_challenge_retry: bool) ![]u8 {
    var owned_ep: ?transport.Endpoint = null;
    defer if (owned_ep) |*e| e.deinit();
    const endpoint: *transport.Endpoint = if (session_opt) |sess|
        &sess.endpoint
    else blk_ep: {
        owned_ep = transport.Endpoint.bind(io, seed, local_only) catch |err| {
            return if (allow_pre_challenge_retry and isPreChallengeTransient(err)) error.PreChallengeTransient else err;
        };
        break :blk_ep &owned_ep.?;
    };
    var addr = try transport.Address.parse(a, address);
    defer addr.deinit();
    if (expected_endpoint) |expected| if (!p.eql(expected, addr.id())) return error.WrongEndpoint;
    var connection = endpoint.connect(addr) catch |err| {
        return if (allow_pre_challenge_retry and isPreChallengeTransient(err)) error.PreChallengeTransient else err;
    };
    defer connection.deinit();
    var channel = connection.open() catch |err| {
        return if (allow_pre_challenge_retry and isPreChallengeTransient(err)) error.PreChallengeTransient else err;
    };
    defer channel.deinit();
    const stream = channel.stream();
    stream.send(&(p.Opener{ .project = request.project }).encode()) catch |err| {
        return if (allow_pre_challenge_retry and isPreChallengeTransient(err)) error.PreChallengeTransient else err;
    };
    const hello = stream.receive(a) catch |err| {
        return if (allow_pre_challenge_retry and isPreChallengeTransient(err)) error.PreChallengeTransient else err;
    };
    defer a.free(hello);
    const challenge = try session.Challenge.decode(hello);
    if (!p.eql(challenge.endpoint, addr.id()) or !p.eql(challenge.nonce, try connection.channelBinding())) return error.InvalidChannelBinding;
    const envelope = try session.envelope(a, challenge, credentials, request);
    defer a.free(envelope);
    try stream.send(envelope);
    const response = try stream.receive(a);
    errdefer a.free(response);
    if (response.len == 0) return error.InvalidMessage;
    const status = std.enums.fromInt(p.Status, response[0]) orelse return error.InvalidMessage;
    try stream.send("OK");
    connection.waitForPeerClose() catch {};
    switch (status) {
        .accepted => {},
        .denied => return error.PermissionDenied,
        .stale_head => return error.StaleHead,
        .unknown_commit => return error.UnknownCommit,
        .request_id_collision => return error.RequestIdCollision,
        .invalid_request => return error.RemoteRejectedRequest,
        .repository_busy => return error.RepositoryBusy,
    }
    return response;
}

pub fn importFetched(a: std.mem.Allocator, db: *db_mod.RepoDb, bytes: []const u8) !u32 {
    var bundle = try objects.decode(a, bytes);
    defer bundle.db.deinit();
    return objects.importInto(a, db, &bundle);
}
