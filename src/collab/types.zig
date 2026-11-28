//! Collaboration records have stable identities; revisions, reviews and checks are explicit.
const std = @import("std");
pub const Action = enum {
    status,
    members,
    sessions,
    branches,
    events,
    audit,
    directory,
    grant,
    revoke,
    peer_set,
    policy_get,
    policy_set,
    invite_create,
    invite_redeem,
    join_request,
    join_list,
    join_approve,
    join_reject,
    proposal_create,
    proposal_update,
    proposal_list,
    proposal_show,
    proposal_comment,
    proposal_approve,
    proposal_request_changes,
    proposal_prepare,
    proposal_check,
    proposal_merge,
    proposal_close,
    queue_add,
    queue_list,
    queue_run,
    task_create,
    task_update,
    task_list,
    task_show,
    task_comment,
    task_handoff,
    transfer_begin,
    transfer_chunk,
    transfer_status,
    transfer_finish,
    download_begin,
    download_chunk,
    transfer_cancel,
    snapshot_begin,
    handover_fence,
    owner_rotate,
    network_fork,
};
pub const Command = struct {
    action: Action,
    id: []const u8 = "",
    expected_version: u64 = 0,
    title: []const u8 = "",
    text: []const u8 = "",
    source: []const u8 = "",
    target: []const u8 = "main",
    head: []const u8 = "",
    base: []const u8 = "",
    user: []const u8 = "",
    device: bool = false,
    grant: []const u8 = "",
    role: []const u8 = "reader",
    expires: i64 = 0,
    name: []const u8 = "",
    environment: []const u8 = "",
    command: []const u8 = "",
    passed: bool = false,
    cursor: u64 = 0,
    limit: u32 = 50,
    data: []const u8 = "",
    hash: []const u8 = "",
    size: u64 = 0,
    offset: u64 = 0,
    creating: bool = false,
    known: []const []const u8 = &.{},
    policy: ?ProjectPolicy = null,
};
pub const Proposal = struct {
    id: []const u8,
    author: []const u8,
    source: []const u8,
    target: []const u8,
    title: []const u8,
    description: []const u8,
    base: []const u8,
    head: []const u8,
    revision: u64 = 1,
    version: u64 = 1,
    state: enum { open, closed, merged } = .open,
    candidate: []const u8 = "",
    candidate_target: []const u8 = "",
    conflicted: bool = false,
    queued: bool = false,
};
pub const Approval = struct { user: []const u8, device: []const u8, head: []const u8, target: []const u8, revision: u64, approved: bool };
pub const Check = struct { user: []const u8, device: []const u8, name: []const u8, commit: []const u8, passed: bool, at: i64, command: []const u8, environment: []const u8, details: []const u8 };
pub const ProjectPolicy = struct {
    version: u64 = 0,
    approvals: u32 = 1,
    allow_author_approval: bool = false,
    required_checks: []const []const u8 = &.{},
    trusted_verifiers: []const []const u8 = &.{},
    trusted_reviewers: []const []const u8 = &.{},
    protected_branches: []const []const u8 = &.{},
    check_max_age: u32 = 3600,
    seed_lease_seconds: u32 = 3600,
};
pub const Task = struct { id: []const u8, author: []const u8, title: []const u8, text: []const u8, assignee: []const u8, branch: []const u8, state: []const u8 = "open", version: u64 = 1 };
pub const Join = struct { id: []const u8, user: []const u8, branch: []const u8, text: []const u8, approved: bool = false };
pub const Invite = struct { id: []const u8, user: []const u8, grant: []const u8, expires: i64, used: bool = false };
pub const Peer = struct { id: []const u8, endpoint: []const u8, text: []const u8, version: u64 = 1 };
pub const Event = struct {
    sequence: u64,
    previous: []const u8,
    hash: []const u8 = "",
    actor: []const u8,
    device: []const u8,
    at: i64,
    action: Action,
    entity: []const u8,
    branch: []const u8,
    admin_only: bool,
    body: []const u8,
    request: []const u8,
    command: []const u8 = "",
    commitment: []const u8 = "",
    proof: []const u8 = "",
};
pub const QueueEntry = struct { id: []const u8, position: u64 };
pub const Transfer = struct {
    id: []const u8,
    user: []const u8,
    device: []const u8,
    branch: []const u8,
    expected: []const u8,
    proposed: []const u8,
    creating: bool,
    hash: []const u8,
    size: u64,
    offset: u64 = 0,
    expires: i64,
    known: []const []const u8 = &.{},
    download: bool = false,
    snapshot: bool = false,
    finished: bool = false,
    cancelled: bool = false,
};

pub fn mutation(action: Action) bool {
    return switch (action) {
        .status, .members, .sessions, .branches, .events, .audit, .directory, .policy_get, .proposal_list, .proposal_show, .queue_list, .task_list, .task_show, .join_list, .transfer_status, .download_chunk => false,
        else => true,
    };
}
pub fn durableReceipt(action: Action) bool {
    return switch (action) {
        .transfer_chunk, .download_begin, .transfer_cancel => false,
        else => mutation(action),
    };
}
pub fn validId(id: []const u8) bool {
    if (id.len == 0 or id.len > 64) return false;
    for (id) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
    return true;
}
