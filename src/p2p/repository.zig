//! Transport/session code sees this interface, never a RepoDb pointer.
const std = @import("std");
const p = @import("protocol.zig");
const policy = @import("policy.zig");
const identity = @import("identity.zig");
pub const Repository = struct {
    context: *anyopaque,
    vtable: *const VTable,
    pub const VTable = struct {
        policy: *const fn (*anyopaque, std.mem.Allocator) anyerror!policy.Policy,
        fetch: *const fn (*anyopaque, std.mem.Allocator, []const u8) anyerror![]u8,
        publish: *const fn (*anyopaque, std.mem.Allocator, identity.Proof, p.Request, i64) anyerror!p.Status,
        rpc: *const fn (*anyopaque, std.mem.Allocator, identity.Proof, p.Request, i64) anyerror![]u8,
    };
    pub fn getPolicy(self: Repository, a: std.mem.Allocator) !policy.Policy {
        return self.vtable.policy(self.context, a);
    }
    pub fn fetch(self: Repository, a: std.mem.Allocator, branch: []const u8) ![]u8 {
        return self.vtable.fetch(self.context, a, branch);
    }
    pub fn publish(self: Repository, a: std.mem.Allocator, proof: identity.Proof, request: p.Request, now: i64) !p.Status {
        return self.vtable.publish(self.context, a, proof, request, now);
    }
    pub fn rpc(self: Repository, a: std.mem.Allocator, proof: identity.Proof, request: p.Request, now: i64) ![]u8 {
        return self.vtable.rpc(self.context, a, proof, request, now);
    }
};
