const std = @import("std");
const options = @import("p2p_options");
const p = @import("protocol.zig");
const session = @import("session.zig");
const identity = @import("identity.zig");
const objects = @import("objects.zig");
const db_mod = @import("../storage/repo_db.zig");
const transport = if (options.iroh) @import("transport/iroh.zig") else struct {};

pub fn exchange(a: std.mem.Allocator, io: std.Io, seed: [32]u8, address: []const u8, local_only: bool, credentials: identity.Credentials, request: p.Request) ![]u8 {
    return exchangePinned(a, io, seed, address, local_only, credentials, request, null);
}
pub fn exchangePinned(a: std.mem.Allocator, io: std.Io, seed: [32]u8, address: []const u8, local_only: bool, credentials: identity.Credentials, request: p.Request, expected_endpoint: ?p.Hash) ![]u8 {
    if (comptime !options.iroh) return error.IrohDisabled else {
        var endpoint = try transport.Endpoint.bind(io, seed, local_only);
        defer endpoint.deinit();
        var addr = try transport.Address.parse(a, address);
        defer addr.deinit();
        if (expected_endpoint) |expected| if (!p.eql(expected, addr.id())) return error.WrongEndpoint;
        var connection = try endpoint.connect(addr);
        defer connection.deinit();
        var channel = try connection.open();
        defer channel.deinit();
        const stream = channel.stream();
        try stream.send(&(p.Opener{ .project = request.project }).encode());
        const hello = try stream.receive(a);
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
}

pub fn importFetched(a: std.mem.Allocator, db: *db_mod.RepoDb, bytes: []const u8) !u32 {
    var bundle = try objects.decode(a, bytes);
    defer bundle.db.deinit();
    return objects.importInto(a, db, &bundle);
}
