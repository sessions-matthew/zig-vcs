import VcsProofs.P2P

/-!
Single-process repository-manager design specification. Project IDs index separate
repositories and policies. Registry metadata has no authority to grant repository
access. Paths are modeled as validated, unique tokens; the implementation also
checks the opened repository's project ID. SQLite atomicity, filesystem identity,
the exclusive serving lock and verified session proofs are assumptions. This is
not a refinement proof of Zig, SQLite, Iroh or crash recovery.
-/
namespace VcsProofs.ServerManager

structure Entry where
  enabled : Bool
  active : Nat
  limit : Nat
  path : Nat
  deriving DecidableEq

structure State where
  entries : Nat → Option Entry
  projects : Nat → P2P.Host

def replaceEntry (s : State) (project : Nat) (entry : Entry) : State :=
  { s with entries := fun p => if p = project then some entry else s.entries p }

def admit (s : State) (project : Nat) : Option State :=
  match s.entries project with
  | none => none
  | some e => if e.enabled && decide (e.active < e.limit) then
      some (replaceEntry s project { e with active := e.active + 1 }) else none

theorem unregistered_is_denied (s : State) (p : Nat) (h : s.entries p = none) :
    admit s p = none := by simp [admit, h]

theorem disabled_is_denied (s : State) (p : Nat) (e : Entry)
    (h : s.entries p = some e) (disabled : e.enabled = false) :
    admit s p = none := by simp [admit, h, disabled]

theorem full_is_denied (s : State) (p : Nat) (e : Entry)
    (h : s.entries p = some e) (full : e.limit ≤ e.active) :
    admit s p = none := by
  have hn : ¬ e.active < e.limit := by omega
  simp [admit, h, hn]

theorem admission_preserves_all_repositories (s : State) (p : Nat) (next : State)
    (h : admit s p = some next) : next.projects = s.projects := by
  unfold admit at h
  split at h
  · contradiction
  · split at h
    · cases h; rfl
    · contradiction

def disable (s : State) (p : Nat) : Option State :=
  match s.entries p with
  | none => none
  | some e => if e.active = 0 then
      some (replaceEntry s p { e with enabled := false }) else none

theorem active_repository_cannot_be_disabled (s : State) (p : Nat) (e : Entry)
    (h : s.entries p = some e) (busy : e.active ≠ 0) :
    disable s p = none := by simp [disable, h, busy]

def dispatch (s : State) (p : Nat) (request : P2P.Request) (now : Nat) : State :=
  { s with projects := fun q => if q = p then (P2P.process (s.projects p) request now).1
                              else s.projects q }

theorem dispatch_isolates_other_projects (s : State) (p q : Nat)
    (request : P2P.Request) (now : Nat) (other : q ≠ p) :
    (dispatch s p request now).projects q = s.projects q := by simp [dispatch, other]

theorem dispatch_preserves_registry (s : State) (p : Nat) (request : P2P.Request)
    (now : Nat) : (dispatch s p request now).entries = s.entries := rfl

theorem registration_cannot_grant_repository_access (s : State) (p q : Nat) (e : Entry) :
    ((replaceEntry s p e).projects q).policy = (s.projects q).policy := rfl

def matchesRoute (selected signed actual : Nat) : Bool :=
  decide (selected = signed) && decide (signed = actual)

theorem different_opened_project_is_rejected (selected signed actual : Nat)
    (h : signed ≠ actual) : matchesRoute selected signed actual = false := by
  simp [matchesRoute, h]

end VcsProofs.ServerManager
