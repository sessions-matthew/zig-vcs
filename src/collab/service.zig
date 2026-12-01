//! Authenticated domain operations. No transport or shell execution lives here.
const std = @import("std");
const p = @import("../p2p/protocol.zig");
const identity = @import("../p2p/identity.zig");
const policy_mod = @import("../p2p/policy.zig");
const objects = @import("../p2p/objects.zig");
const RepoDb = @import("../storage/repo_db.zig").RepoDb;
const store_mod = @import("store.zig");
const t = @import("types.zig");
pub const Context = struct {
    db: *RepoDb,
    allocator: std.mem.Allocator,
    io: std.Io,
    path: ?[]const u8,
    policy: policy_mod.Policy,
    proof: identity.Proof,
    request: p.Request,
    now: i64,
    runtime: []const u8 = "{}",
    pub fn store(self: Context) store_mod.Store {
        return .{ .db = self.db, .allocator = self.allocator };
    }
    pub fn user(self: Context) ![]u8 {
        return p.hex(self.allocator, &self.proof.certificate.user);
    }
    pub fn device(self: Context) ![]u8 {
        return p.hex(self.allocator, &self.proof.certificate.device);
    }
    pub fn admin(self: Context) !void {
        if (!self.policy.admin(self.proof.certificate, self.now)) return error.PermissionDenied;
    }
    pub fn member(self: Context) !void {
        if (!self.policy.member(self.proof.certificate, self.now)) return error.PermissionDenied;
    }
    pub fn allowed(self: Context, branch: []const u8, writing: bool) bool {
        var r = self.request;
        r.branch = branch;
        r.operation = if (writing) .publish else .fetch;
        return self.policy.allowed(self.proof.certificate, r, self.now);
    }
    pub fn read(self: Context, branch: []const u8) !void {
        if (!self.allowed(branch, false)) return error.PermissionDenied;
    }
    pub fn collaborateRead(self: Context, branch: []const u8) !void {
        if (!self.policy.live(self.proof.certificate, self.now)) return error.PermissionDenied;
        if (self.policy.admin(self.proof.certificate, self.now)) return;
        for (self.policy.grants) |g| {
            if (p.eql(g.project, self.policy.project) and
                p.eql(g.user, self.proof.certificate.user) and
                self.now <= g.expires and
                g.role != .seed and
                (std.mem.eql(u8, g.branch, "project") or std.mem.eql(u8, g.branch, branch)))
            {
                return;
            }
        }
        return error.PermissionDenied;
    }
    pub fn write(self: Context, branch: []const u8) !void {
        if (!self.allowed(branch, true)) return error.PermissionDenied;
    }
    pub fn event(self: Context, cmd: t.Command, entity: []const u8, branch: []const u8, admin_only: bool, body: anytype) !void {
        const payload = try store_mod.json(self.allocator, body);
        var evidence: p.Encoder = .{ .allocator = self.allocator };
        defer evidence.deinit();
        try self.proof.encode(&evidence);
        const commitment = try self.request.commitment(self.allocator);
        _ = try self.store().appendEvidence(try self.user(), try self.device(), self.now, cmd.action, entity, branch, admin_only, payload, try p.hex(self.allocator, &try self.request.digest(self.allocator)), self.request.payload, try p.hex(self.allocator, commitment), try p.hex(self.allocator, evidence.data.items));
    }
    pub fn head(self: Context, branch: []const u8) !p.Hash {
        const bid = self.db.findBranchByName(branch) orelse return error.BranchNotFound;
        return objects.headHash(self.allocator, self.db, self.db.branches.items[bid].head_commit);
    }
    pub fn commit(self: Context, hash: []const u8) !u32 {
        const wanted = try p.parseHash(hash);
        const hashes = try self.db.computeAllCommitStructuralHashes(self.allocator);
        for (hashes, 0..) |h, i| if (p.eql(wanted, h)) return @intCast(i);
        return error.UnknownCommit;
    }
    pub fn proposal(self: Context, id: []const u8) !t.Proposal {
        const value = (try self.store().get(t.Proposal, "proposal", id)) orelse return error.ProposalNotFound;
        if (!self.allowed(value.target, false) and !(std.mem.eql(u8, value.author, try self.user()) and self.allowed(value.source, false))) return error.PermissionDenied;
        return value;
    }
    pub fn projectPolicy(self: Context) !t.ProjectPolicy {
        return (try self.store().get(t.ProjectPolicy, "policy", "project")) orelse .{};
    }
    pub fn readableBase(self: Context) !RepoDb {
        var roots: std.ArrayList(u32) = .empty;
        defer roots.deinit(self.allocator);
        for (self.db.branches.items) |branch| if (self.allowed(branch.name, false)) try roots.append(self.allocator, branch.head_commit);
        for (try self.store().list(t.Proposal, "proposal")) |value| {
            _ = self.proposal(value.id) catch |err| switch (err) {
                error.PermissionDenied => continue,
                else => return err,
            };
            try roots.append(self.allocator, try self.commit(value.head));
            if (value.candidate.len != 0 and self.allowed(value.target, false)) try roots.append(self.allocator, try self.commit(value.candidate));
        }
        return objects.selectHeads(self.allocator, self.db, roots.items);
    }
    fn requireVersion(actual: u64, expected: u64) !void {
        if (actual != expected) return error.StaleVersion;
    }
    fn revoked(self: Context, actor: []const u8, device_id: []const u8) bool {
        const u = p.parseHash(actor) catch return true;
        const d = p.parseHash(device_id) catch return true;
        for (self.policy.revoked_users) |x| if (p.eql(u, x)) return true;
        for (self.policy.revoked_devices) |x| if (p.eql(d, x)) return true;
        return false;
    }
    fn eligibleReviewer(self: Context, actor: []const u8, branch: []const u8) bool {
        const u = p.parseHash(actor) catch return false;
        if (self.policy.isOwner(u)) return true;
        for (self.policy.grants) |g| if (p.eql(u, g.user) and self.now <= g.expires and
            (std.mem.eql(u8, g.branch, branch) or
                (std.mem.eql(u8, g.branch, "project") and (g.role == .maintainer or g.role == .admin)))) return true;
        return false;
    }
    pub fn ready(self: Context, proposal_value: t.Proposal) !void {
        if (proposal_value.state != .open or proposal_value.candidate.len == 0 or proposal_value.conflicted) return error.ProposalNotPrepared;
        if (!p.eql(try p.parseHash(proposal_value.candidate_target), try self.head(proposal_value.target))) return error.StaleHead;
        const rules = try self.projectPolicy();
        var count: u32 = 0;
        const approval_kind = try std.fmt.allocPrint(self.allocator, "approval-{s}", .{proposal_value.id});
        for (try self.store().list(t.Approval, approval_kind)) |approval| {
            if (approval.revision != proposal_value.revision or !std.mem.eql(u8, approval.head, proposal_value.head) or
                !std.mem.eql(u8, approval.target, proposal_value.candidate_target) or self.revoked(approval.user, approval.device)) continue;
            if (!rules.allow_author_approval and std.mem.eql(u8, approval.user, proposal_value.author)) continue;
            if (rules.trusted_reviewers.len != 0 and !contains(rules.trusted_reviewers, approval.user)) continue;
            if (!self.eligibleReviewer(approval.user, proposal_value.target)) continue;
            if (!approval.approved) return error.ChangesRequested;
            count += 1;
        }
        if (count < rules.approvals) return error.ApprovalsRequired;
        const check_kind = try std.fmt.allocPrint(self.allocator, "check-{s}", .{proposal_value.id});
        const checks = try self.store().list(t.Check, check_kind);
        for (rules.required_checks) |name| {
            var passed = false;
            for (checks) |check| {
                if (!std.mem.eql(u8, check.name, name) or !std.mem.eql(u8, check.commit, proposal_value.candidate) or !check.passed) continue;
                if (!contains(rules.trusted_verifiers, check.user) or self.revoked(check.user, check.device)) continue;
                if (!self.eligibleReviewer(check.user, proposal_value.target)) continue;
                if (check.at > self.now or self.now - check.at > rules.check_max_age) continue;
                passed = true;
            }
            if (!passed) return error.VerificationRequired;
        }
    }
    fn integrate(self: Context, cmd: t.Command, value: *t.Proposal) !void {
        try self.write(value.target);
        try self.ready(value.*);
        const expected = try self.commit(value.candidate_target);
        const candidate = try self.commit(value.candidate);
        if (!try self.db.compareAndSwapBranchHead(value.target, expected, candidate)) return error.StaleHead;
        value.state = .merged;
        value.queued = false;
        value.version += 1;
        try self.store().put("proposal", value.id, value.*);
        try self.event(cmd, value.id, value.target, false, value.*);
    }
};

fn contains(values: []const []const u8, value: []const u8) bool {
    for (values) |v| if (std.mem.eql(u8, v, value)) return true;
    return false;
}
fn validate(cmd: t.Command) !void {
    for ([_][]const u8{ cmd.title, cmd.text, cmd.environment, cmd.command }) |text| if (text.len > 16384) return error.CollaborationTextTooLong;
    if (cmd.limit == 0 or cmd.limit > 100) return error.InvalidPageSize;
    if (cmd.known.len > 256) return error.TooManyObjects;
}

pub fn execute(ctx: Context, cmd: t.Command) ![]u8 {
    try validate(cmd);
    if (!ctx.policy.live(ctx.proof.certificate, ctx.now)) return error.PermissionDenied;
    if (ctx.db.getConfig("p2p.readonly") != null and t.mutation(cmd.action) and cmd.action != .download_begin and cmd.action != .transfer_finish and cmd.action != .transfer_cancel) return error.ReadOnlyReplica;
    if (ctx.db.getConfig("p2p.fenced") != null and t.mutation(cmd.action) and cmd.action != .download_begin and cmd.action != .snapshot_begin and cmd.action != .transfer_finish and cmd.action != .transfer_cancel) return error.AuthorityFenced;
    const a = ctx.allocator;
    const s = ctx.store();
    const actor = try ctx.user();
    switch (cmd.action) {
        .owner_rotate, .network_fork => return error.LocalOnlyOperation,
        .handover_fence => {
            try ctx.admin();
            if (!ctx.policy.isOwner(ctx.proof.certificate.user)) return error.NotProjectOwner;
            const token = try p.hex(a, &try ctx.request.digest(a));
            try ctx.db.setConfig("p2p.fenced", token);
            const rules = try ctx.projectPolicy();
            try ctx.db.setConfig("p2p.fresh_until", try std.fmt.allocPrint(a, "{d}", .{ctx.now + rules.seed_lease_seconds}));
            try ctx.event(cmd, "authority", "project", true, .{ .token = token });
            return store_mod.json(a, .{ .token = token, .fenced = true });
        },
        .status => {
            try ctx.member();
            try s.verifyEvents();
            const health = try ctx.db.verifyIntegrity();
            return store_mod.json(a, .{ .project = try p.hex(a, &ctx.policy.project), .commits = ctx.db.commits.items.len, .branches = ctx.db.branches.items.len, .events = try s.sequence(), .readonly = ctx.db.getConfig("p2p.readonly") != null, .health = health, .fenced = ctx.db.getConfig("p2p.fenced") != null, .owner = try p.hex(a, &ctx.policy.owner), .runtime = ctx.runtime });
        },
        .members => {
            try ctx.admin();
            return store_mod.json(a, .{ .grants = ctx.policy.grants, .revoked_users = ctx.policy.revoked_users, .revoked_devices = ctx.policy.revoked_devices });
        },
        .sessions => {
            try ctx.admin();
            return a.dupe(u8, ctx.runtime);
        },
        .branches => {
            try ctx.member();
            var refs: std.ArrayList(struct { name: []const u8, head: []const u8 }) = .empty;
            if (cmd.cursor > ctx.db.branches.items.len) return error.InvalidCursor;
            for (ctx.db.branches.items[@intCast(cmd.cursor)..]) |b| {
                if (refs.items.len >= cmd.limit) break;
                if (ctx.allowed(b.name, false)) try refs.append(a, .{ .name = b.name, .head = try p.hex(a, &try ctx.head(b.name)) });
            }
            return store_mod.json(a, refs.items);
        },
        .events, .audit => {
            try ctx.member();
            if (cmd.action == .audit) try ctx.admin();
            const last = try s.sequence();
            if (cmd.cursor > last) return error.InvalidCursor;
            var events: std.ArrayList(t.Event) = .empty;
            var cursor = cmd.cursor;
            var scanned: usize = 0;
            while (cursor < last and events.items.len < cmd.limit and scanned < 1000) : (scanned += 1) {
                cursor += 1;
                const id = try std.fmt.allocPrint(a, "{d:0>20}", .{cursor});
                const event = (try s.get(t.Event, "event", id)) orelse return error.MissingEvent;
                if ((event.admin_only and ctx.policy.admin(ctx.proof.certificate, ctx.now)) or
                    (!event.admin_only and (std.mem.eql(u8, event.actor, actor) or ctx.allowed(event.branch, false)))) try events.append(a, event);
            }
            return store_mod.json(a, .{ .events = events.items, .cursor = cursor, .latest = last });
        },
        .grant => {
            try ctx.admin();
            const bytes = try p.unhex(a, cmd.grant);
            const g = try policy_mod.Grant.decode(bytes);
            try ctx.policy.verifyGrant(a, g);
            if (!p.eql(g.project, ctx.policy.project) or g.expires <= ctx.now) return error.InvalidGrant;
            const key = try std.fmt.allocPrint(a, "p2p.grant.{s}.{s}.{s}", .{ try p.hex(a, &g.user), @tagName(g.role), g.branch });
            try ctx.db.setConfig(key, cmd.grant);
            try ctx.event(cmd, try p.hex(a, &g.user), g.branch, true, g);
        },
        .revoke => {
            try ctx.admin();
            const subject = try p.parseHash(cmd.user);
            if (!cmd.device and p.eql(subject, ctx.policy.owner)) return error.CannotRevokeOwner;
            const key = try std.fmt.allocPrint(a, "p2p.revoke.{s}.{s}", .{ if (cmd.device) "device" else "user", cmd.user });
            try ctx.db.setConfig(key, "1");
            if (!cmd.device) {
                _ = ctx.db.unsetConfig(try std.fmt.allocPrint(a, "p2p.owner_key.{s}", .{cmd.user}));
            }
            try ctx.event(cmd, cmd.user, "project", true, cmd);
        },
        .policy_get => {
            try ctx.member();
            return store_mod.json(a, try ctx.projectPolicy());
        },
        .policy_set => {
            try ctx.admin();
            const old = try ctx.projectPolicy();
            try Context.requireVersion(old.version, cmd.expected_version);
            var rules = cmd.policy orelse return error.InvalidProjectPolicy;
            if (rules.approvals > 20 or rules.required_checks.len > 20 or rules.trusted_verifiers.len > 100 or rules.trusted_reviewers.len > 100 or rules.seed_lease_seconds > 86400) return error.InvalidProjectPolicy;
            if (rules.required_checks.len > 0 and rules.trusted_verifiers.len == 0) return error.NoTrustedVerifier;
            for (rules.trusted_verifiers) |u| _ = try p.parseHash(u);
            for (rules.trusted_reviewers) |u| _ = try p.parseHash(u);
            for (rules.required_checks) |name| if (!t.validId(name)) return error.InvalidCheckName;
            if (rules.protected_branches.len > 100) return error.InvalidProjectPolicy;
            for (rules.protected_branches) |branch| if (!p.validBranch(branch)) return error.InvalidBranch;
            rules.version = old.version + 1;
            try s.put("policy", "project", rules);
            try ctx.event(cmd, "project", "project", true, rules);
            return store_mod.json(a, rules);
        },
        .peer_set => {
            try ctx.admin();
            _ = try p.parseHash(cmd.head);
            const old = try s.get(t.Peer, "peer", cmd.id);
            try Context.requireVersion(if (old) |v| v.version else 0, cmd.expected_version);
            const peer: t.Peer = .{ .id = cmd.id, .endpoint = cmd.head, .text = cmd.text, .version = cmd.expected_version + 1 };
            try s.put("peer", cmd.id, peer);
            try ctx.event(cmd, cmd.id, "project", true, peer);
        },
        .directory => {
            try ctx.member();
            return store_mod.json(a, try s.page(t.Peer, "peer", cmd.cursor, cmd.limit));
        },
        .invite_create => {
            try ctx.admin();
            if (try s.get(t.Invite, "invite", cmd.id) != null) return error.AlreadyExists;
            const g = try policy_mod.Grant.decode(try p.unhex(a, cmd.grant));
            try ctx.policy.verifyGrant(a, g);
            if (!p.eql(g.project, ctx.policy.project) or g.expires <= ctx.now or g.role == .admin or g.role == .seed) return error.InvalidGrant;
            const invite: t.Invite = .{ .id = cmd.id, .user = try p.hex(a, &g.user), .grant = cmd.grant, .expires = g.expires };
            try s.put("invite", cmd.id, invite);
            try ctx.event(cmd, cmd.id, "project", true, invite);
            return store_mod.json(a, invite);
        },
        .invite_redeem => {
            var invite = (try s.get(t.Invite, "invite", cmd.id)) orelse return error.InviteNotFound;
            if (invite.used or invite.expires < ctx.now or !std.mem.eql(u8, invite.user, actor)) return error.InvalidInvite;
            const g = try policy_mod.Grant.decode(try p.unhex(a, invite.grant));
            try ctx.policy.verifyGrant(a, g);
            if (!p.eql(g.project, ctx.policy.project) or !p.eql(g.user, ctx.proof.certificate.user)) return error.InvalidInvite;
            const key = try std.fmt.allocPrint(a, "p2p.grant.{s}.{s}.{s}", .{ actor, @tagName(g.role), g.branch });
            try ctx.db.setConfig(key, invite.grant);
            invite.used = true;
            try s.put("invite", cmd.id, invite);
            try ctx.event(cmd, cmd.id, g.branch, true, .{ .user = actor, .redeemed = true });
        },
        .join_request => {
            if (!p.validBranch(cmd.target) or cmd.text.len > 4096) return error.InvalidJoinRequest;
            if (try s.get(t.Join, "join", cmd.id) != null) return error.AlreadyExists;
            var pending: usize = 0;
            for (try s.list(t.Join, "join")) |j| if (!j.approved) {
                pending += 1;
            };
            if (pending >= 100) return error.JoinQueueFull;
            const join: t.Join = .{ .id = cmd.id, .user = actor, .branch = cmd.target, .text = cmd.text };
            try s.put("join", cmd.id, join);
            try ctx.event(cmd, cmd.id, "project", true, join);
        },
        .join_list => {
            try ctx.admin();
            return store_mod.json(a, try s.page(t.Join, "join", cmd.cursor, cmd.limit));
        },
        .join_approve => {
            try ctx.admin();
            var join = (try s.get(t.Join, "join", cmd.id)) orelse return error.JoinNotFound;
            if (join.approved) return error.AlreadyApproved;
            const g = try policy_mod.Grant.decode(try p.unhex(a, cmd.grant));
            try ctx.policy.verifyGrant(a, g);
            if (!p.eql(g.project, ctx.policy.project) or !p.eql(g.user, try p.parseHash(join.user)) or !std.mem.eql(u8, g.branch, join.branch) or g.expires <= ctx.now) return error.InvalidGrant;
            try ctx.db.setConfig(try std.fmt.allocPrint(a, "p2p.grant.{s}.{s}.{s}", .{ join.user, @tagName(g.role), g.branch }), cmd.grant);
            join.approved = true;
            try s.put("join", cmd.id, join);
            try ctx.event(cmd, cmd.id, "project", true, join);
        },
        .join_reject => {
            try ctx.admin();
            const join = (try s.get(t.Join, "join", cmd.id)) orelse return error.JoinNotFound;
            if (join.approved) return error.AlreadyApproved;
            _ = ctx.db.unsetConfig(try std.fmt.allocPrint(a, "collab.join.{s}", .{cmd.id}));
            try ctx.event(cmd, cmd.id, "project", true, .{ .id = cmd.id, .user = join.user, .rejected = true });
        },
        .proposal_create => {
            try ctx.write(cmd.source);
            try ctx.read(cmd.target);
            if (std.mem.eql(u8, cmd.source, cmd.target) or cmd.title.len == 0) return error.InvalidProposal;
            if (try s.get(t.Proposal, "proposal", cmd.id) != null) return error.AlreadyExists;
            const head = try ctx.head(cmd.source);
            if (cmd.head.len != 0 and !p.eql(try p.parseHash(cmd.head), head)) return error.StaleHead;
            const base = try ctx.head(cmd.target);
            const value: t.Proposal = .{ .id = cmd.id, .author = actor, .source = cmd.source, .target = cmd.target, .title = cmd.title, .description = cmd.text, .head = try p.hex(a, &head), .base = try p.hex(a, &base) };
            try s.put("proposal", cmd.id, value);
            try ctx.event(cmd, cmd.id, value.target, false, value);
            return store_mod.json(a, value);
        },
        .proposal_list => {
            try ctx.member();
            var values: std.ArrayList(t.Proposal) = .empty;
            const page = try s.page(t.Proposal, "proposal", cmd.cursor, cmd.limit);
            for (page.items) |value| if (ctx.allowed(value.target, false) or (std.mem.eql(u8, value.author, actor) and ctx.allowed(value.source, false))) try values.append(a, value);
            return store_mod.json(a, .{ .items = values.items, .cursor = page.cursor, .latest = page.latest });
        },
        .proposal_show => return store_mod.json(a, try ctx.proposal(cmd.id)),
        .proposal_update => {
            var value = try ctx.proposal(cmd.id);
            try Context.requireVersion(value.version, cmd.expected_version);
            if (value.state != .open or (!std.mem.eql(u8, value.author, actor) and !ctx.policy.admin(ctx.proof.certificate, ctx.now))) return error.PermissionDenied;
            try ctx.write(value.source);
            const head = try ctx.head(value.source);
            if (cmd.head.len != 0 and !p.eql(try p.parseHash(cmd.head), head)) return error.StaleHead;
            if (!std.mem.eql(u8, value.head, try p.hex(a, &head))) value.revision += 1;
            value.head = try p.hex(a, &head);
            if (cmd.title.len != 0) value.title = cmd.title;
            if (cmd.text.len != 0) value.description = cmd.text;
            value.candidate = "";
            value.candidate_target = "";
            value.conflicted = false;
            value.queued = false;
            value.version += 1;
            try s.put("proposal", cmd.id, value);
            try ctx.event(cmd, cmd.id, value.target, false, value);
            return store_mod.json(a, value);
        },
        .proposal_comment => {
            const value = try ctx.proposal(cmd.id);
            try ctx.collaborateRead(value.target);
            if (cmd.text.len == 0) return error.EmptyComment;
            try ctx.event(cmd, cmd.id, value.target, false, .{ .text = cmd.text, .revision = value.revision, .head = value.head });
        },
        .proposal_approve, .proposal_request_changes => {
            const value = try ctx.proposal(cmd.id);
            try ctx.read(value.target);
            try Context.requireVersion(value.version, cmd.expected_version);
            if (value.state != .open or !std.mem.eql(u8, cmd.head, value.head)) return error.StaleProposalRevision;
            const rules = try ctx.projectPolicy();
            if (!ctx.eligibleReviewer(actor, value.target)) return error.UntrustedReviewer;
            if (cmd.action == .proposal_approve and !rules.allow_author_approval and std.mem.eql(u8, actor, value.author)) return error.AuthorCannotApprove;
            if (rules.trusted_reviewers.len != 0 and !contains(rules.trusted_reviewers, actor)) return error.UntrustedReviewer;
            const review: t.Approval = .{ .user = actor, .device = try ctx.device(), .head = value.head, .target = try p.hex(a, &try ctx.head(value.target)), .revision = value.revision, .approved = cmd.action == .proposal_approve };
            try s.put(try std.fmt.allocPrint(a, "approval-{s}", .{cmd.id}), actor, review);
            try ctx.event(cmd, cmd.id, value.target, false, review);
        },
        .proposal_prepare => {
            var value = try ctx.proposal(cmd.id);
            try ctx.write(value.target);
            try Context.requireVersion(value.version, cmd.expected_version);
            if (value.state != .open) return error.ProposalClosed;
            const target = try ctx.commit(try p.hex(a, &try ctx.head(value.target)));
            const proposed = try ctx.commit(value.head);
            var candidate: u32 = proposed;
            if (!ctx.db.isCommitAncestor(target, proposed)) {
                const base = try ctx.db.computeVirtualMergeBaseTree(target, proposed);
                const tree = try ctx.db.mergeTreeIds(base, ctx.db.commits.items[target].root_tree_id, ctx.db.commits.items[proposed].root_tree_id);
                candidate = try ctx.db.appendCommitWithTimestampAndTz(target, proposed, tree, actor, "Integrate proposal", ctx.now, 0);
            }
            value.candidate = try p.hex(a, &try objects.headHash(a, ctx.db, candidate));
            value.candidate_target = try p.hex(a, &try objects.headHash(a, ctx.db, target));
            value.conflicted = (try ctx.db.getTree(ctx.db.commits.items[candidate].root_tree_id)).hasConflicts();
            value.version += 1;
            try s.put("proposal", cmd.id, value);
            try ctx.event(cmd, cmd.id, value.target, false, value);
            return store_mod.json(a, value);
        },
        .proposal_check => {
            const value = try ctx.proposal(cmd.id);
            try ctx.read(value.target);
            const rules = try ctx.projectPolicy();
            if (!contains(rules.trusted_verifiers, actor)) return error.UntrustedVerifier;
            if (value.candidate.len == 0 or !std.mem.eql(u8, cmd.head, value.candidate) or !t.validId(cmd.name) or cmd.environment.len == 0 or cmd.command.len == 0) return error.InvalidVerification;
            const check: t.Check = .{ .user = actor, .device = try ctx.device(), .name = cmd.name, .commit = cmd.head, .passed = cmd.passed, .at = ctx.now, .command = cmd.command, .environment = cmd.environment, .details = cmd.text };
            const key = try p.hex(a, &p.hash(try std.fmt.allocPrint(a, "{s}:{s}", .{ actor, cmd.name })));
            try s.put(try std.fmt.allocPrint(a, "check-{s}", .{cmd.id}), key, check);
            try ctx.event(cmd, cmd.id, value.target, false, check);
        },
        .proposal_merge => {
            var value = try ctx.proposal(cmd.id);
            try Context.requireVersion(value.version, cmd.expected_version);
            try ctx.integrate(cmd, &value);
            return store_mod.json(a, value);
        },
        .proposal_close => {
            var value = try ctx.proposal(cmd.id);
            try Context.requireVersion(value.version, cmd.expected_version);
            if (!std.mem.eql(u8, value.author, actor)) try ctx.write(value.target);
            if (value.state != .open) return error.ProposalClosed;
            value.state = .closed;
            value.queued = false;
            value.version += 1;
            try s.put("proposal", cmd.id, value);
            try ctx.event(cmd, cmd.id, value.target, false, value);
        },
        .queue_add => {
            var value = try ctx.proposal(cmd.id);
            try ctx.write(value.target);
            try Context.requireVersion(value.version, cmd.expected_version);
            if (value.state != .open or value.queued) return error.InvalidQueueEntry;
            value.queued = true;
            value.version += 1;
            try s.put("proposal", cmd.id, value);
            try s.put("queue", cmd.id, t.QueueEntry{ .id = cmd.id, .position = try s.sequence() + 1 });
            try ctx.event(cmd, cmd.id, value.target, false, value);
        },
        .queue_list => {
            try ctx.member();
            var entries: std.ArrayList(t.QueueEntry) = .empty;
            for (try s.list(t.QueueEntry, "queue")) |entry| {
                const value = ctx.proposal(entry.id) catch continue;
                if (value.queued and value.state == .open) try entries.append(a, entry);
            }
            std.mem.sort(t.QueueEntry, entries.items, {}, struct {
                fn less(_: void, x: t.QueueEntry, y: t.QueueEntry) bool {
                    return x.position < y.position;
                }
            }.less);
            return store_mod.json(a, entries.items);
        },
        .queue_run => {
            var first: ?t.QueueEntry = null;
            for (try s.list(t.QueueEntry, "queue")) |entry| {
                const value = ctx.proposal(entry.id) catch continue;
                if (!value.queued or value.state != .open or !ctx.allowed(value.target, true)) continue;
                if (first == null or entry.position < first.?.position) first = entry;
            }
            const entry = first orelse return error.EmptyIntegrationQueue;
            var value = try ctx.proposal(entry.id);
            try ctx.integrate(cmd, &value);
            return store_mod.json(a, value);
        },
        .task_create => {
            if (!p.validBranch(cmd.target)) return error.InvalidBranch;
            try ctx.collaborateRead(cmd.target);
            if (cmd.title.len == 0 or try s.get(t.Task, "task", cmd.id) != null) return error.InvalidTask;
            if (cmd.user.len != 0) _ = try p.parseHash(cmd.user);
            const task: t.Task = .{ .id = cmd.id, .author = actor, .title = cmd.title, .text = cmd.text, .assignee = cmd.user, .branch = cmd.target };
            try s.put("task", cmd.id, task);
            try ctx.event(cmd, cmd.id, task.branch, false, task);
            return store_mod.json(a, task);
        },
        .task_list => {
            try ctx.member();
            var tasks: std.ArrayList(t.Task) = .empty;
            const page = try s.page(t.Task, "task", cmd.cursor, cmd.limit);
            for (page.items) |task| if (ctx.allowed(task.branch, false)) try tasks.append(a, task);
            return store_mod.json(a, .{ .items = tasks.items, .cursor = page.cursor, .latest = page.latest });
        },
        .task_show, .task_update, .task_comment, .task_handoff => {
            var task = (try s.get(t.Task, "task", cmd.id)) orelse return error.TaskNotFound;
            try ctx.read(task.branch);
            if (cmd.action == .task_show) return store_mod.json(a, task);
            try ctx.collaborateRead(task.branch);
            if (cmd.action != .task_comment) {
                try Context.requireVersion(task.version, cmd.expected_version);
                if (!std.mem.eql(u8, task.author, actor) and !std.mem.eql(u8, task.assignee, actor)) try ctx.write(task.branch);
                if (cmd.title.len != 0) task.title = cmd.title;
                if (cmd.text.len != 0) task.text = cmd.text;
                if (cmd.user.len != 0) {
                    _ = try p.parseHash(cmd.user);
                    task.assignee = cmd.user;
                }
                if (cmd.name.len != 0) {
                    if (!std.mem.eql(u8, cmd.name, "open") and !std.mem.eql(u8, cmd.name, "done") and !std.mem.eql(u8, cmd.name, "blocked")) return error.InvalidTaskState;
                    task.state = cmd.name;
                }
                task.version += 1;
                try s.put("task", cmd.id, task);
            }
            try ctx.event(cmd, cmd.id, task.branch, false, .{ .task = task, .text = cmd.text });
            return store_mod.json(a, task);
        },
        .transfer_begin, .transfer_chunk, .transfer_status, .transfer_finish, .download_begin, .download_chunk, .transfer_cancel, .snapshot_begin => return @import("transfers.zig").execute(ctx, cmd),
    }
    return store_mod.json(a, .{ .ok = true, .cursor = try s.sequence() });
}
