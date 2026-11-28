import VcsProofs.Basic

/-!
# P2P host safety specification

An executable, transport-independent specification of ONE serialized repository host.
It reuses `RepoDB`; network publication never checks out files or restores security policy.
This is a design specification, not a refinement proof of the Zig implementation.

Trust boundary: device bindings and grants have already been signature-verified;
the caller has proved device-key possession bound to this session and request. Natural
numbers abstract identities and collision-resistant hashes. `now` is trusted host time.
`readableObjects` is the validated closure of explicitly published history, NOT all
stored objects. Cryptography, closure construction, decoding/resource limits, Iroh,
filesystem safety, policy freshness distribution, and durable storage are not proved here.

`process` is a single atomic transaction: accepted head, oplog entry, audit entry and
receipt commit together, before acknowledgment. Intermediate uploads are outside it.
Only successful operations are cached; failures may be retried after conditions change.
Receipts are persistent and outside ordinary undo. Cached success acknowledges a past
operation; it neither reauthorizes it nor reapplies it after undo or revocation.

There is no global consensus claim: independent hosts may diverge during a partition.
-/

namespace VcsProofs.P2P

abbrev UserId := Nat
abbrev DeviceId := Nat
abbrev ProjectId := Nat
abbrev RequestId := Nat
abbrev ObjectId := Nat

/-- Verified policy at this host. Device membership is separate from repository roles. -/
structure Policy where
  project : ProjectId
  devices : DeviceId → Option UserId
  deviceExpiry : DeviceId → Nat
  revokedDevices : List DeviceId
  revokedUsers : List UserId
  readers : UserId → Bool
  readerExpiry : UserId → Nat
  maintainers : UserId → BranchId → Bool
  grantExpiry : UserId → BranchId → Nat
  freshUntil : Nat

structure Request where
  project : ProjectId
  user : UserId
  device : DeviceId
  id : RequestId
  branch : BranchId
  expectedHead : CommitId
  newHead : CommitId
  deriving DecidableEq, Repr

inductive Result where
  | accepted
  | denied
  | staleHead
  | unknownCommit
  | requestIdCollision
  deriving DecidableEq, Repr

structure Receipt where
  request : Request
  result : Result

structure Host where
  repo : RepoDB
  policy : Policy
  /-- Scoped to authenticated device and project (the host serves one project). -/
  receipts : DeviceId → RequestId → Option Receipt
  audit : List Request
  readableObjects : ObjectId → Bool

def authenticated (p : Policy) (project : ProjectId) (user : UserId)
    (device : DeviceId) (now : Nat) : Bool :=
  decide (project = p.project) && decide (p.devices device = some user) &&
  !p.revokedDevices.contains device && !p.revokedUsers.contains user &&
  decide (now ≤ p.freshUntil) && decide (now ≤ p.deviceExpiry device)

def authorized (p : Policy) (r : Request) (now : Nat) : Bool :=
  authenticated p r.project r.user r.device now && p.maintainers r.user r.branch &&
    decide (now ≤ p.grantExpiry r.user r.branch)

def knownCommit (s : Host) (cid : CommitId) : Bool :=
  s.repo.commits.any (fun c => c.id == cid)

def decision (s : Host) (r : Request) (now : Nat) : Result :=
  if !authorized s.policy r now then .denied
  else if !knownCommit s r.newHead then .unknownCommit
  else if s.repo.branches r.branch != r.expectedHead then .staleHead
  else .accepted

/-- Updating a published head changes neither existing artifacts nor local working state. -/
def accept (s : Host) (r : Request) : Host :=
  { s with
    repo := { s.repo with
      branches := fun b => if b = r.branch then r.newHead else s.repo.branches b
      oplog := captureOplog s.repo :: s.repo.oplog }
    receipts := fun d i => if d = r.device ∧ i = r.id then
      some { request := r, result := .accepted } else s.receipts d i
    audit := r :: s.audit }

/-- The session authenticates the claimed device before entering this function, including
    receipt lookup. Current role checks apply to new mutations, not historical receipts. -/
def process (s : Host) (r : Request) (now : Nat) : Host × Result :=
  match s.receipts r.device r.id with
  | some receipt =>
      if receipt.request = r then (s, receipt.result) else (s, .requestIdCollision)
  | none =>
      let result := decision s r now
      if result = .accepted then (accept s r, result) else (s, result)

def canRead (s : Host) (project : ProjectId) (user : UserId)
    (device : DeviceId) (now : Nat) (object : ObjectId) : Bool :=
  authenticated s.policy project user device now && s.policy.readers user &&
    decide (now ≤ s.policy.readerExpiry user) && s.readableObjects object

/-- Revocation is a verified administrative action, not a peer-controlled input. -/
def revokeDevice (s : Host) (device : DeviceId) : Host :=
  { s with policy := { s.policy with
      revokedDevices := device :: s.policy.revokedDevices } }

/-- Ordinary repository undo has no authority over security policy or retry receipts. -/
def undoLocal (s : Host) : Host := { s with repo := undo s.repo }

theorem denied_decision (s : Host) (r : Request) (now : Nat)
    (h : authorized s.policy r now = false) : decision s r now = .denied := by
  simp [decision, h]

theorem accepted_requires_authorization (s : Host) (r : Request) (now : Nat)
    (h : decision s r now = .accepted) : authorized s.policy r now = true := by
  cases ha : authorized s.policy r now <;> simp_all [decision]

theorem accepted_requires_existing_commit (s : Host) (r : Request) (now : Nat)
    (h : decision s r now = .accepted) : knownCommit s r.newHead = true := by
  cases ha : authorized s.policy r now <;>
    cases hk : knownCommit s r.newHead <;> simp_all [decision]

theorem accepted_requires_expected_head (s : Host) (r : Request) (now : Nat)
    (h : decision s r now = .accepted) : s.repo.branches r.branch = r.expectedHead := by
  unfold decision at h
  split at h <;> simp_all
  split at h <;> simp_all

theorem fresh_rejection_changes_nothing (s : Host) (r : Request) (now : Nat)
    (hr : s.receipts r.device r.id = none)
    (hd : decision s r now ≠ .accepted) :
    process s r now = (s, decision s r now) := by
  simp [process, hr, hd]

theorem fresh_acceptance (s : Host) (r : Request) (now : Nat)
    (hr : s.receipts r.device r.id = none)
    (hd : decision s r now = .accepted) :
    process s r now = (accept s r, .accepted) := by
  simp [process, hr, hd]

theorem receipt_written_atomically (s : Host) (r : Request) :
    (accept s r).repo.branches r.branch = r.newHead ∧
    (accept s r).receipts r.device r.id =
      some { request := r, result := .accepted } ∧
    (accept s r).repo.oplog = captureOplog s.repo :: s.repo.oplog ∧
    (accept s r).audit = r :: s.audit := by
  simp [accept]

/-- A lost acknowledgment cannot cause a second application or a second audit entry. -/
theorem successful_retry_is_noop (s : Host) (r : Request) (now : Nat) :
    process (accept s r) r now = (accept s r, .accepted) := by
  simp [process, accept]

theorem request_id_reuse_rejected (s : Host) (r : Request) (receipt : Receipt) (now : Nat)
    (hr : s.receipts r.device r.id = some receipt) (hne : receipt.request ≠ r) :
    process s r now = (s, .requestIdCollision) := by
  simp [process, hr, hne]

theorem other_branch_preserved (s : Host) (r : Request) (b : BranchId)
    (h : b ≠ r.branch) : (accept s r).repo.branches b = s.repo.branches b := by
  simp [accept, h]

theorem other_device_receipt_preserved (s : Host) (r : Request) (d : DeviceId)
    (i : RequestId) (h : d ≠ r.device) :
    (accept s r).receipts d i = s.receipts d i := by
  simp [accept, h]

/-- Every request either leaves the state alone or performs exactly the specified transaction. -/
theorem process_shape (s : Host) (r : Request) (now : Nat) :
    (process s r now).1 = s ∨ (process s r now).1 = accept s r := by
  unfold process
  cases hr : s.receipts r.device r.id with
  | some receipt => dsimp; split <;> simp
  | none => dsimp; split <;> simp

theorem process_preserves_local_and_security_state (s : Host) (r : Request) (now : Nat) :
    let next := (process s r now).1
    next.repo.commits = s.repo.commits ∧
    next.repo.worktrees = s.repo.worktrees ∧
    next.repo.drafts = s.repo.drafts ∧
    next.policy = s.policy ∧ next.readableObjects = s.readableObjects := by
  rcases process_shape s r now with h | h <;> simp [h, accept]

/-- The same expected head cannot silently overwrite the first writer's distinct new head. -/
theorem competing_update_is_stale (s : Host) (first second : Request) (now : Nat)
    (hb : second.branch = first.branch)
    (he : second.expectedHead = s.repo.branches first.branch)
    (hne : first.newHead ≠ s.repo.branches first.branch)
    (ha : authorized (accept s first).policy second now = true)
    (hk : knownCommit (accept s first) second.newHead = true) :
    decision (accept s first) second now = .staleHead := by
  have hh : (accept s first).repo.branches second.branch ≠ second.expectedHead := by
    simpa [accept, hb, he] using hne
  simp only [decision, ha, hk, Bool.not_true, Bool.false_eq_true, if_false]
  simp [hh]

theorem cross_project_denied (p : Policy) (r : Request) (now : Nat)
    (h : r.project ≠ p.project) : authorized p r now = false := by
  simp [authorized, authenticated, h]

theorem wrong_device_binding_denied (p : Policy) (r : Request) (now : Nat)
    (h : p.devices r.device ≠ some r.user) : authorized p r now = false := by
  simp [authorized, authenticated, h]

theorem contributor_cannot_integrate (p : Policy) (r : Request) (now : Nat)
    (h : p.maintainers r.user r.branch = false) : authorized p r now = false := by
  simp [authorized, h]

theorem expired_policy_denied (p : Policy) (r : Request) (now : Nat)
    (h : p.freshUntil < now) : authorized p r now = false := by
  have hn : ¬ now ≤ p.freshUntil := by omega
  simp [authorized, authenticated, hn]

theorem revoked_device_denied (s : Host) (r : Request) (now : Nat) :
    authorized (revokeDevice s r.device).policy r now = false := by
  simp [authorized, authenticated, revokeDevice]

theorem unpublished_object_not_readable (s : Host) (p : ProjectId) (u : UserId)
    (d : DeviceId) (now : Nat) (o : ObjectId) (h : s.readableObjects o = false) :
    canRead s p u d now o = false := by
  simp [canRead, h]

theorem read_requires_repository_role (s : Host) (p : ProjectId) (u : UserId)
    (d : DeviceId) (now : Nat) (o : ObjectId) (h : s.policy.readers u = false) :
    canRead s p u d now o = false := by
  simp [canRead, h]

theorem undo_preserves_policy_and_receipts (s : Host) :
    (undoLocal s).policy = s.policy ∧ (undoLocal s).receipts = s.receipts := by
  exact ⟨rfl, rfl⟩

theorem undo_does_not_unrevoke (s : Host) (r : Request) (now : Nat) :
    authorized (undoLocal (revokeDevice s r.device)).policy r now = false := by
  exact revoked_device_denied s r now

/-- Retrying after undo acknowledges prior success without restoring the undone head. -/
theorem retry_after_undo_does_not_reapply (s : Host) (r : Request) (now : Nat) :
    process (undoLocal (accept s r)) r now = (undoLocal (accept s r), .accepted) := by
  simp [process, undoLocal, accept]

/-- Policy changes during an upload are checked against the FINAL state, not upload start. -/
theorem revoked_upload_cannot_finalize (s : Host) (r : Request) (now : Nat)
    (hr : s.receipts r.device r.id = none) :
    process (revokeDevice s r.device) r now = (revokeDevice s r.device, .denied) := by
  have hd := denied_decision (revokeDevice s r.device) r now (revoked_device_denied s r now)
  have hr' : (revokeDevice s r.device).receipts r.device r.id = none := hr
  simp [process, hr', hd]

/-- This property is stronger than returning a success receipt: any ACTUAL head change
    must pass the current authorization and expected-head checks. -/
theorem changed_head_requires_current_authority (s : Host) (r : Request) (now : Nat)
    (hchange : (process s r now).1.repo.branches ≠ s.repo.branches) :
    authorized s.policy r now = true ∧
    knownCommit s r.newHead = true ∧
    s.repo.branches r.branch = r.expectedHead := by
  have hd : decision s r now = .accepted := by
    by_cases hd : decision s r now = .accepted
    · exact hd
    · apply False.elim
      apply hchange
      cases hr : s.receipts r.device r.id with
      | some receipt =>
          by_cases he : receipt.request = r <;> simp [process, hr, he]
      | none => simp [process, hr, hd]
  exact ⟨accepted_requires_authorization s r now hd,
    accepted_requires_existing_commit s r now hd,
    accepted_requires_expected_head s r now hd⟩

def HeadsKnown (s : Host) : Prop :=
  ∀ b, knownCommit s (s.repo.branches b) = true

theorem process_preserves_head_integrity (s : Host) (r : Request) (now : Nat)
    (hvalid : HeadsKnown s) : HeadsKnown (process s r now).1 := by
  by_cases hc : (process s r now).1.repo.branches = s.repo.branches
  · intro b
    have hf := (process_preserves_local_and_security_state s r now).1
    simpa [knownCommit, hc, hf] using hvalid b
  · have hk := (changed_head_requires_current_authority s r now hc).2.1
    rcases process_shape s r now with hs | hs
    · exact False.elim (hc (congrArg (fun h : Host => h.repo.branches) hs))
    · intro b
      by_cases hb : b = r.branch
      · simpa [hs, accept, hb, knownCommit] using hk
      · simpa [hs, accept, hb, knownCommit] using hvalid b

/-- A crash-retried request is idempotent even if it originally failed or its receipt
    was already present. This is at-most-once EFFECT, not guaranteed delivery. -/
theorem process_idempotent (s : Host) (r : Request) (now : Nat) :
    process (process s r now).1 r now = process s r now := by
  cases hr : s.receipts r.device r.id with
  | some receipt =>
      by_cases he : receipt.request = r <;> simp [process, hr, he]
  | none =>
      by_cases hd : decision s r now = .accepted
      · rw [fresh_acceptance s r now hr hd]
        exact successful_retry_is_noop s r now
      · have hp := fresh_rejection_changes_nothing s r now hr hd
        rw [hp]
        exact hp

/-- Arbitrary sequences include network requests, administrative revocations, and local undo.
    Invalid historical snapshots may change code, but cannot erase learned revocations. -/
inductive Event where
  | request (r : Request) (now : Nat)
  | revoke (device : DeviceId)
  | undo

def step (s : Host) : Event → Host
  | .request r now => (process s r now).1
  | .revoke d => revokeDevice s d
  | .undo => undoLocal s

def run (s : Host) : List Event → Host
  | [] => s
  | e :: es => run (step s e) es

theorem step_preserves_revocation (s : Host) (e : Event) (d : DeviceId)
    (h : d ∈ s.policy.revokedDevices) : d ∈ (step s e).policy.revokedDevices := by
  cases e with
  | request r now =>
      have hp := (process_preserves_local_and_security_state s r now).2.2.2.1
      simpa [step, hp] using h
  | revoke device => simp [step, revokeDevice, h]
  | undo => exact h

/-- Once learned, a device revocation survives any number of requests and local undos. -/
theorem trace_preserves_revocation (s : Host) (events : List Event) (d : DeviceId)
    (h : d ∈ s.policy.revokedDevices) : d ∈ (run s events).policy.revokedDevices := by
  induction events generalizing s with
  | nil => exact h
  | cons e es ih => exact ih (step s e) (step_preserves_revocation s e d h)

theorem trace_keeps_revoked_device_denied (s : Host) (events : List Event)
    (r : Request) (now : Nat) (h : r.device ∈ s.policy.revokedDevices) :
    authorized (run s events).policy r now = false := by
  have hm := trace_preserves_revocation s events r.device h
  simp [authorized, authenticated, hm]

theorem revoked_device_cannot_read (s : Host) (project : ProjectId) (user : UserId)
    (device : DeviceId) (now : Nat) (object : ObjectId) :
    canRead (revokeDevice s device) project user device now object = false := by
  simp [canRead, authenticated, revokeDevice]

theorem revoked_user_cannot_integrate (p : Policy) (r : Request) (now : Nat)
    (h : r.user ∈ p.revokedUsers) : authorized p r now = false := by
  simp [authorized, authenticated, h]

theorem expired_reader_grant_denied (s : Host) (project : ProjectId) (user : UserId)
    (device : DeviceId) (now : Nat) (object : ObjectId)
    (h : s.policy.readerExpiry user < now) :
    canRead s project user device now object = false := by
  have hn : ¬ now ≤ s.policy.readerExpiry user := by omega
  simp [canRead, hn]

theorem expired_device_denied (p : Policy) (r : Request) (now : Nat)
    (h : p.deviceExpiry r.device < now) : authorized p r now = false := by
  have hn : ¬ now ≤ p.deviceExpiry r.device := by omega
  simp [authorized, authenticated, hn]

theorem expired_grant_denied (p : Policy) (r : Request) (now : Nat)
    (h : p.grantExpiry r.user r.branch < now) : authorized p r now = false := by
  have hn : ¬ now ≤ p.grantExpiry r.user r.branch := by omega
  simp [authorized, hn]

/-- Referential integrity plus numeric causal order, matching INV-2. -/
def CausalCommits (commits : List CommitRecord) : Prop :=
  ∀ c ∈ commits, ∀ parent,
    c.parent1 = some parent ∨ c.parent2 = some parent →
      parent < c.id ∧ ∃ ancestor ∈ commits, ancestor.id = parent

/-- Admission contract for object validation. The future decoder/validator must establish
    these conditions, in addition to real hashes, paths, trees and resource bounds.
    Existing IDs cannot be replaced or duplicated. This model uses commit IDs, not hashes. -/
structure ValidatedImport (s : Host) where
  records : List CommitRecord
  uniqueIds : ((s.repo.commits ++ records).map CommitRecord.id).Nodup
  causal : CausalCommits (s.repo.commits ++ records)

def importValidated (s : Host) (batch : ValidatedImport s) : Host :=
  { s with repo := { s.repo with commits := s.repo.commits ++ batch.records } }

theorem import_preserves_existing_record (s : Host) (batch : ValidatedImport s)
    (c : CommitRecord) (h : c ∈ s.repo.commits) :
    c ∈ (importValidated s batch).repo.commits := by
  exact List.mem_append_left _ h

theorem import_preserves_causality (s : Host) (batch : ValidatedImport s) :
    CausalCommits (importValidated s batch).repo.commits := batch.causal

theorem import_has_unique_commit_ids (s : Host) (batch : ValidatedImport s) :
    ((importValidated s batch).repo.commits.map CommitRecord.id).Nodup := batch.uniqueIds

theorem import_preserves_references_and_security (s : Host) (batch : ValidatedImport s) :
    (importValidated s batch).repo.branches = s.repo.branches ∧
    (importValidated s batch).repo.worktrees = s.repo.worktrees ∧
    (importValidated s batch).repo.drafts = s.repo.drafts ∧
    (importValidated s batch).policy = s.policy ∧
    (importValidated s batch).receipts = s.receipts := by
  exact ⟨rfl, rfl, rfl, rfl, rfl⟩

theorem import_preserves_head_integrity (s : Host) (batch : ValidatedImport s)
    (h : HeadsKnown s) : HeadsKnown (importValidated s batch) := by
  intro b
  have hb := h b
  simp only [knownCommit] at hb
  simp [knownCommit, importValidated, List.any_append, hb]

end VcsProofs.P2P
