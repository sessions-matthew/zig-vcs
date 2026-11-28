import VcsProofs.P2P

/-!
Serialized-host specification for review admission, staging, events and quarantine.
This is a design model, not a refinement proof of Zig, Iroh, JSON, hashes or disk I/O.
Cryptographic validation, current policy and distinct eligible-reviewer counting are
admission assumptions, tested separately in the implementation.
-/
namespace VcsProofs.Collaboration

structure Proposal where
  branch : BranchId
  head : CommitId
  target : CommitId
  candidate : CommitId
  revision : Nat
  isOpen : Bool
  conflicted : Bool
  deriving DecidableEq

structure Review where
  head : CommitId
  target : CommitId
  revision : Nat
  approved : Bool
  live : Bool

def usableReview (p : Proposal) (r : Review) : Bool :=
  r.approved && r.live && decide (r.head = p.head) &&
    decide (r.target = p.target) && decide (r.revision = p.revision)

theorem revoked_review_never_counts (p : Proposal) (r : Review) (h : r.live = false) :
    usableReview p r = false := by simp [usableReview, h]

theorem changed_head_invalidates_review (p : Proposal) (r : Review) (h : r.head ≠ p.head) :
    usableReview p r = false := by simp [usableReview, h]

theorem changed_target_invalidates_review (p : Proposal) (r : Review) (h : r.target ≠ p.target) :
    usableReview p r = false := by simp [usableReview, h]

theorem changed_revision_invalidates_review (p : Proposal) (r : Review) (h : r.revision ≠ p.revision) :
    usableReview p r = false := by simp [usableReview, h]

structure Check where
  candidate : CommitId
  trusted : Bool
  live : Bool
  passed : Bool
  checkedAt : Nat
  maxAge : Nat

def usableCheck (p : Proposal) (c : Check) (now : Nat) : Bool :=
  c.trusted && c.live && c.passed && decide (c.candidate = p.candidate) &&
    decide (c.checkedAt ≤ now) && decide (now - c.checkedAt ≤ c.maxAge)

theorem changed_candidate_invalidates_check (p : Proposal) (c : Check) (now : Nat)
    (h : c.candidate ≠ p.candidate) : usableCheck p c now = false := by
  simp [usableCheck, h]

theorem revoked_check_never_counts (p : Proposal) (c : Check) (now : Nat)
    (h : c.live = false) : usableCheck p c now = false := by simp [usableCheck, h]

theorem expired_check_never_counts (p : Proposal) (c : Check) (now : Nat)
    (h : c.maxAge < now - c.checkedAt) : usableCheck p c now = false := by
  have hn : ¬ now - c.checkedAt ≤ c.maxAge := by omega
  simp [usableCheck, hn]

structure State where
  repo : RepoDB
  events : List Nat
  receipts : List Nat
  security : Nat
  staging : Nat
  quarantined : Bool

def stage (s : State) (offset : Nat) : State := { s with staging := offset }

theorem staged_upload_cannot_publish (s : State) (offset : Nat) :
    (stage s offset).repo = s.repo ∧ (stage s offset).security = s.security ∧
    (stage s offset).events = s.events := by exact ⟨rfl, rfl, rfl⟩

def ready (s : State) (p : Proposal) (authorized reviews checks : Bool) : Bool :=
  !s.quarantined && authorized && reviews && checks && p.isOpen && !p.conflicted &&
    decide (s.repo.branches p.branch = p.target) &&
    s.repo.commits.any (fun c => c.id == p.candidate)

def integrate (s : State) (p : Proposal) (authorized reviews checks : Bool) (request : Nat) : State :=
  if request ∈ s.receipts then s
  else if ready s p authorized reviews checks then
    { s with repo := publishReference s.repo p.branch p.target p.candidate
             events := s.events ++ [request]
             receipts := request :: s.receipts }
  else s

theorem cached_request_cannot_reapply (s : State) (p : Proposal) (a r c : Bool) (id : Nat)
    (h : id ∈ s.receipts) : integrate s p a r c id = s := by simp [integrate, h]

theorem quarantine_blocks_new_publications (s : State) (p : Proposal) (a r c : Bool)
    (h : s.quarantined = true) : ready s p a r c = false := by simp [ready, h]

theorem conflicts_block_publication (s : State) (p : Proposal) (a r c : Bool)
    (h : p.conflicted = true) : ready s p a r c = false := by simp [ready, h]

theorem stale_target_blocks_publication (s : State) (p : Proposal) (a r c : Bool)
    (h : s.repo.branches p.branch ≠ p.target) : ready s p a r c = false := by
  simp [ready, h]

theorem integration_preserves_existing_artifacts_and_local_state
    (s : State) (p : Proposal) (a r c : Bool) (id : Nat) :
    (integrate s p a r c id).repo.commits = s.repo.commits ∧
    (integrate s p a r c id).repo.worktrees = s.repo.worktrees ∧
    (integrate s p a r c id).repo.drafts = s.repo.drafts := by
  unfold integrate
  split
  · exact ⟨rfl, rfl, rfl⟩
  · split
    · exact publish_reference_preserves_local_state s.repo p.branch p.target p.candidate
    · exact ⟨rfl, rfl, rfl⟩

theorem successful_integration_has_event_and_receipt
    (s : State) (p : Proposal) (a r c : Bool) (id : Nat)
    (fresh : id ∉ s.receipts) (allowed : ready s p a r c = true) :
    (integrate s p a r c id).events = s.events ++ [id] ∧
    id ∈ (integrate s p a r c id).receipts := by simp [integrate, fresh, allowed]

def undoCode (s : State) : State := { s with repo := undo s.repo }

theorem undo_keeps_security_events_and_receipts (s : State) :
    (undoCode s).security = s.security ∧ (undoCode s).events = s.events ∧
    (undoCode s).receipts = s.receipts := by exact ⟨rfl, rfl, rfl⟩

theorem retry_after_undo_cannot_publish (s : State) (p : Proposal) (a r c : Bool) (id : Nat)
    (h : id ∈ s.receipts) : integrate (undoCode s) p a r c id = undoCode s := by
  exact cached_request_cannot_reapply (undoCode s) p a r c id h

end VcsProofs.Collaboration
