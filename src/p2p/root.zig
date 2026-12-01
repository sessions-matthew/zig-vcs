//! Optional collaboration subsystem. Core storage/algebra/worktree code never imports this.
const std = @import("std");
pub const protocol = @import("protocol.zig");
pub const identity = @import("identity.zig");
pub const policy = @import("policy.zig");
pub const repository = @import("repository.zig");
pub const transport = @import("transport/transport.zig");
pub const memory = @import("transport/memory.zig");
pub const objects = @import("objects.zig");
pub const repo_adapter = @import("repo_adapter.zig");
pub const session = @import("session.zig");
pub const lifecycle = @import("lifecycle.zig");
pub const host = @import("host.zig");
pub const client = @import("client.zig");
pub const cli = @import("cli.zig");
pub const audit = @import("audit.zig");
pub const collaboration = @import("../collab/root.zig");
pub const server = @import("../server/root.zig");
pub const tests = @import("tests.zig");
pub const iroh = if (@import("p2p_options").iroh) @import("transport/iroh.zig") else struct {};
test {
    std.testing.refAllDecls(@This());
}
