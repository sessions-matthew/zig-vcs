# Zig-VCS Architecture Specification

**A Formally Verified, Single-File, Multi-Worktree Version Control System**

---

## 1. Executive Summary & Design Philosophy

`zig-vcs` is a version control system architected from first principles and backed by machine-checked proofs in **Lean 4** ([`proofs/VcsProofs/Basic.lean`](proofs/VcsProofs/Basic.lean)) and an explicit-state **TLA+ model checker in Zig** ([`src/tla.zig`](src/tla.zig), [`src/vcs_model.zig`](src/vcs_model.zig)).

It unifies three foundational pillars from version control and storage systems research:

1. **Pillar 1 — Per-Branch Working State & Multi-Worktree Isolation** *(De Rosso & Jackson Onward! 2013 / OOPSLA 2016; Jujutsu)*:
   - Eliminates the staging area (`index`), `stash`, and detached `HEAD`.
   - Tracks uncommitted modifications automatically per `(worktree_id, branch_id)` in a transactional `drafts` table (or implicit working-copy commit) inside the repository database.
   - Switching branches is a **total, non-destructive operation** that automatically shelves dirty state for the old branch and restores the target branch's draft or head commit.
2. **Pillar 2 — First-Class Algebraic Conflicts ($B + C - A$)** *(Jujutsu Conflict Algebra; Kaki et al. OOPSLA 2019 MRDTs; Mimram & Di Giusto 2013 Pushouts; Khanna, Kunal, & Pierce 2007)*:
   - Never halts a merge/rebase mid-operation (`MERGE_HEAD` / `REBASE_HEAD` do not exist) and never writes `<<<<<<<` conflict markers into the storage layer.
   - Represents every tree and file state as a **formal alternating sum of clean trees** ($\sum c_i \cdot T_i$ with $\sum c_i = 1$) in the free abelian group over content hashes.
   - A 3-way merge of `ours` ($B$) and `theirs` ($C$) over common ancestor `base` ($A$) is $B + C - A$. Rebasing a conflicted commit $M = B + C - A$ from parent $C$ onto $D$ computes $(B + C - A) + D - C = B + D - A$, cancelling intermediate terms algebraically.
3. **Pillar 3 — Single-File Transactional Oplog & Storage** *(Hipp Fossil; Rodeh 2008 CoW B-Trees; Sears & Brewer OSDI 2006 Stasis)*:
   - Stores the entire repository in a **single transactional database file** (`.vcs` / `<repo>.vcs`) split into two logical layers:
     1. **Enduring Append-Only Artifact Store**: Content-addressed, delta-compressed immutable blobs, trees, and structural commit manifests.
     2. **Transactional MVCC View & Oplog Index**: Branch pointers, attached worktrees, per-`(worktree, branch)` drafts, algebraic conflict terms, and an append-only operation log (`oplog`).
   - Unlike Fossil—which stores `stash` and `undo` in a transient per-checkout `.fslckout` file that is permanently deleted on `fossil close` ([`fossil_tech_overview.wiki`](ref/papers/fossil_tech_overview.wiki) §2.3)—`zig-vcs` stores all `worktrees`, `drafts`, and `oplog` snapshots inside the primary single-file repository database. Even closing or deleting a worktree is 100% non-destructive and undoable.

---

## 2. System Architecture Overview

```mermaid
flowchart TB
    subgraph CLI["Layer 4: Concept-Aligned CLI & UI"]
        CMD["switch | commit | merge | rebase | resolve | undo | worktree"]
    end

    subgraph Materializer["Layer 3: Worktree Materializer & Stat Cache"]
        WT0["Worktree 0 (.vcs-wt pointer)"]
        WT1["Worktree 1 (.vcs-wt pointer)"]
        RENDER["Conflict Renderer / Marker Parser (<<<<<<< <-> FormalTreeSum)"]
    end

    subgraph StateMachine["Layer 2: Verified VCS State Machine (src/vcs_model.zig)"]
        SM["Atomic State Transitions (edit / commit / switch / merge / rebase / undo)"]
        ALG["FormalTreeSum Algebra Engine (B + C - A Normalization & Rebase Cancellation)"]
    end

    subgraph SingleDB["Layer 0 & 1: Single-File Repository Database (<repo>.vcs)"]
        subgraph ImmutableStore["Enduring Append-Only Artifact Bag"]
            BLOBS["artifacts (BLAKE3 Content-Addressed Blobs & ZDL1 Deltas)"]
            COMMITS["commits (Immutable Commit DAG & Root Tree Pointers)"]
        end
        subgraph MutableMVCC["Transactional MVCC View & Oplog (SQLite WAL)"]
            BRANCHES["branches (BranchId -> CommitId)"]
            WORKTREES["worktrees (WorktreeId -> BranchId, ActiveTreeId, IsDirty)"]
            DRAFTS["drafts ((WorktreeId, BranchId) -> TreeId)"]
            TREES["trees & conflict_terms (Path -> FormalTreeSum Coeffs)"]
            OPLOG["oplog (Append-Only Snapshots of branches + worktrees + drafts)"]
        end
    end

    CMD --> SM
    SM --> ALG
    SM --> MutableMVCC
    SM --> ImmutableStore
    WT0 <--> RENDER
    WT1 <--> RENDER
    RENDER <--> SM
```

---

## 3. Core Formal Invariants (Machine-Checked Contract)

Every implementation layer of `zig-vcs` is constrained by six formal invariants proven in [`proofs/VcsProofs/Basic.lean`](proofs/VcsProofs/Basic.lean) and model-checked in [`src/vcs_model.zig`](src/vcs_model.zig):

| ID | Invariant Name | Formal Statement | Verification Status |
| :--- | :--- | :--- | :--- |
| **INV-1** | **Artifact & Commit Monotonicity** | $\forall s, a, c \in s.\text{commits} \implies c \in \text{step}(s, a).\text{commits}$ | Proven: [`commitStore_monotonic`](proofs/VcsProofs/Basic.lean#L233-L247), [`commitStore_trace_monotonic`](proofs/VcsProofs/Basic.lean#L252-L259) |
| **INV-2** | **Referential & DAG Integrity** | Every `branches[b]`, `parent1`, `parent2`, and `oplog` reference points to a valid commit with $\text{parent} < \text{child}$ | Model-Checked: [`invDbReferentialIntegrity`](src/vcs_model.zig#L190-L207), [`invCommitDagAcyclic`](src/vcs_model.zig#L210-L222) |
| **INV-3** | **Multi-Worktree Isolation** | $\forall w_1 \neq w_2, \text{op}(w_1) \implies s'.\text{worktrees}[w_2] = s.\text{worktrees}[w_2]$ | Proven: [`worktree_isolation_edit`](proofs/VcsProofs/Basic.lean#L264-L267) / `commit` / `switch` / `merge` |
| **INV-4** | **Zero Uncommitted Data Loss** | Uncommitted edits on $(w, b)$ are always either active in `worktrees[w]` (if on $b$) or persisted in `drafts[w][b]`; switching $b_1 \to b_2 \to b_1$ is an exact identity on `worktrees[w]` | Proven: [`switch_roundtrip_preserves_uncommitted`](proofs/VcsProofs/Basic.lean#L289-L304); Model-Checked: [`invNoUncommittedWorkLost`](src/vcs_model.zig#L228-L243) |
| **INV-5** | **Total Algebraic Merge & Rebase** | $\text{merge}(A, B, C) = B + C - A$ is total, commutative, associative, and satisfies $\text{merge}(C, B+C-A, D) = B+D-A$ | Proven: [`merge_never_wedged`](proofs/VcsProofs/Basic.lean#L308-L311), [`threeWayMerge_comm`](proofs/VcsProofs/Basic.lean#L370-L374), [`rebase_conflict_simplifies`](proofs/VcsProofs/Basic.lean#L395-L399) |
| **INV-6** | **Single-Step Atomic Undo** | Every mutating transition prepends an `OplogEntry` in the same DB transaction; `undo` restores exact prior `(branches, worktrees, drafts)` | Proven: [`undo_edit_restores`](proofs/VcsProofs/Basic.lean#L317-L322), [`undo_commit_restores`](proofs/VcsProofs/Basic.lean#L324-L329), [`undo_merge_restores`](proofs/VcsProofs/Basic.lean#L331-L336) |

---

## 4. Layer-by-Layer Architecture

### 4.1 Layer 0: SQLite Repository Storage

SQLite is the sole production backend for `.vcs/db.vcs`. The VCS state machine remains in `repo_db.zig`; `sqlite_repo.zig` owns persistence and `sqlite.zig` owns the C ABI plus comptime struct row bindings (`stepStruct`, `readStructBorrowed`, `readStruct`, `computeRowDigest`). The server registry uses the same SQLite driver in a separate database.

Connections use WAL, `synchronous=FULL`, `fullfsync=ON`, a one-second busy timeout, and `BEGIN IMMEDIATE` for writes. SQLite can create `db.vcs-wal` and `db.vcs-shm` beside the main file. Keep that directory writable; use `peer backup` for a consistent portable backup rather than copying a live main file alone. Supported operation is on a local filesystem, with one serving process per repository.

The schema (application ID `0x5a564352`, version 2) stores 64-character lowercase hex BLAKE3 hashes/digests and human-readable columns:

| Table / View | Contents |
| :--- | :--- |
| `repository` | Singleton database `uuid`, `generation`, and BLAKE3 `manifest` |
| `blobs` | Immutable ID, `hash`, `delta_base_id`, `raw_size`, `stored_size`, `encoding` (`raw`/`zdl1_delta`), `digest`, and `content` (`TEXT` for clean UTF-8 raw blobs, `BLOB` otherwise) |
| `trees` | Immutable ID, `hash`, `base_tree_id`, `has_conflicts`, counts, canonical `entries_json` / `deletes_json`, and `digest` |
| `commits` | Immutable ID, `hash`, `parent1`, `parent2`, `root_tree_id`, `author`, `message`, `timestamp_sec`, `tz_offset_min`, virtual `committed_utc`, and `digest` |
| `branches`, `worktrees`, `drafts`, `tags`, `remotes`, `configs`, `stat_cache` | Typed mutable view tables with explicit columns and per-row BLAKE3 `digest` |
| `oplog`, `redo_stack` | Per-transition `command` and canonical `snapshot_json` (`branches`, `worktrees`, `drafts`, `tags`, `remotes`) with `digest` |
| `v_log`, `v_worktrees`, `v_blobs` | Read-only SQL convenience views over commits, worktrees/branches, and blob storage encodings |

Payloads preserve arbitrary path/message/config bytes (via `BLOB` storage or lossless JSON `{"hex":"..."}` encoding when non-UTF-8) and file modes; there is no whole-repository BLOB. SQL triggers reject updates/deletes in the immutable artifact tables (`blobs`, `trees`, `commits`), and foreign keys enforce artifact references alongside application validation of DAG ordering and algebraic invariants.

A save appends new artifacts, updates only changed view rows, trims removed view tails, and updates the manifest and generation in one transaction. A database UUID plus generation comparison rejects unrelated replacements and stale writers before any writes. A failed save rolls back artifacts and views together. Existing artifact hashes must agree with the stored rows. Record checksums plus a manifest over ordered IDs detect corruption and missing rows; they are not signatures against a local attacker who can rewrite the database.

ZDL1 byte compression remains application logic. Trees use bounded delta chains with a full keyframe at least every 64 IDs. Undo/redo restores saved metadata and preserves all artifacts. Snapshot copying costs scale with metadata; the implementation does not promise constant-time pointer restoration. Reads currently load artifact records into memory with bounded decoded caches; SQLite query-driven lazy loading is future work.

`gc` checkpoints WAL and runs SQLite `VACUUM`; it preserves immutable history, drafts, oplog and redo. Portable backups use the single current compact snapshot format, distinct from SQLite pages. There is no old pager or legacy-format fallback. Existing repositories require explicit conversion from a verified backup.

Tests exercise failed-save rollback, immutable rows, stale writers, corruption, allocation failures, and abrupt child-process exit before/after WAL commit. The randomized conformance harness saves and reloads the actual SQLite backend and abandons uncommitted writes. These tests do not simulate every hardware power-loss pattern, and Lean models do not prove SQLite or the Zig/C boundary.

### 4.2 Layer 1: Algebraic Data Model (`FormalTreeSum` $B + C - A$)

#### A. Formal Definition of Trees and Conflicts
Let $\mathcal{A}_{\bot} = \mathcal{A} \cup \{\bot\}$ be the set of immutable file blob hashes plus the absent-file symbol $\bot$.
Let $\mathbb{Z}[\mathcal{A}_{\bot}]$ be the free abelian group ($\mathbb{Z}$-module) generated by $\mathcal{A}_{\bot}$.

A **Tree** $T : \text{Path} \to \mathbb{Z}[\mathcal{A}_{\bot}]$ assigns to every path $p$ a formal linear combination of file states:
$$T(p) = \sum_{a \in \mathcal{A}_{\bot}} c_a \cdot \mathbf{e}_a, \quad c_a \in \mathbb{Z}, \quad \sum_{a \in \mathcal{A}_{\bot}} c_a = 1$$

- **Clean Path**: $T(p) = 1 \cdot \mathbf{e}_a$ for a single $a \in \mathcal{A}_{\bot}$ (all other coefficients are $0$). If $a = \bot$, the path is cleanly absent.
- **Conflicted Path**: $T(p)$ has two or more non-zero coefficients (for example, $1 \cdot \mathbf{e}_B + 1 \cdot \mathbf{e}_C - 1 \cdot \mathbf{e}_A$, meaning a 2-sided conflict with positive sides $B, C$ and base $A$).
- **Clean vs. Conflicted Tree**: A tree $T$ is clean (`has_conflicts = 0`) iff $T(p)$ is clean for all paths $p$.

#### B. Canonical Normalization Rules
Whenever `zig-vcs` computes a 3-way merge $M(p) = B(p) + C(p) - A(p)$, it applies two normalization passes at each path $p$:

1. **Abelian Group Cancellation (Exact Tree/Blob Level)**:
   - Collect like terms in $\mathbb{Z}[\mathcal{A}_{\bot}]$ by summing integer coefficients for identical `artifact_id`s.
   - Any term whose coefficient sums to $0$ is removed ($+\mathbf{e}_X - \mathbf{e}_X = 0$).
   - **Immediate consequence**:
     - If $B(p) = A(p)$ (ours didn't touch $p$), $A(p) + C(p) - A(p) = C(p)$ (cleanly resolves to theirs!).
     - If $B(p) = C(p) = X$ and $A(p) = Y$ (both sides made the identical change $Y \to X$), $M(p) = 2\mathbf{e}_X - \mathbf{e}_Y$, which the **Same-Change Collapse Rule** ($\forall \text{ positive terms equal to } X \implies 1 \cdot \mathbf{e}_X$) immediately reduces to $1 \cdot \mathbf{e}_X$!

2. **Sub-File Hunk Lifting (Anchor-Safe `diff3` Decomposition)**:
   - If $M(p) = \mathbf{e}_B + \mathbf{e}_C - \mathbf{e}_A$ remains non-trivial ($A, B, C$ are distinct text blobs), `zig-vcs` invokes the **Anchor-Separated 3-Way Line Merger** (following Khanna, Kunal, & Pierce 2007 Theorem 4 in [`khanna_pierce_2007_formal_investigation_of_diff3.pdf`](ref/papers/khanna_pierce_2007_formal_investigation_of_diff3.pdf)):
     - Splits $A, B, C$ along maximal uniquely occurring anchor lines.
     - For each region between anchors, applies the exact same $B_i + C_i - A_i$ cancellation law.
     - If every region resolves to a single positive term, `zig-vcs` synthesizes the merged clean blob $M_{\text{clean}}$, stores it in `artifacts`, and sets $M(p) = 1 \cdot \mathbf{e}_{M_{\text{clean}}}$.
     - If any region conflicts, the structured tree term $\mathbf{e}_B + \mathbf{e}_C - \mathbf{e}_A$ is preserved in `tree_terms` (no `<<<<<<<` markers are ever written into `artifacts`!).

```mermaid
flowchart TD
    IN["Input Path p: Base A(p), Ours B(p), Theirs C(p)"] --> SUM["Compute Formal Sum in Z[A_bot]: M(p) = B(p) + C(p) - A(p)"]
    SUM --> CANCEL["Cancel Matching Positive & Negative Artifact Hashes (+X - X = 0)"]
    CANCEL --> SAME{"All Positive Terms Identical?"}
    SAME -- "Yes (e.g. 1*X or 2*X - Y)" --> CLEAN["Collapse to Clean Term: 1 * X"]
    SAME -- "No (Distinct Positive Terms)" --> TEXT{"All Terms Valid UTF-8 Text?"}
    TEXT -- "Yes" --> HUNK["Run Pierce Anchor-Separated Region Merge"]
    HUNK --> HUNK_OK{"All Hunks Clean?"}
    HUNK_OK -- "Yes" --> STORE_MERGED["Store Merged Blob M_clean -> Return 1 * M_clean"]
    HUNK_OK -- "No" --> KEEP_ALG["Store Structured Conflict Term (B + C - A) in tree_terms"]
    TEXT -- "No (Binary / Mode Conflict)" --> KEEP_ALG
```

---

### 4.3 Layer 2: Transactional State Machine & Oplog Engine

CLI commands hold the cooperative repository lock while loading and preparing their changes in memory. Persistence uses a single SQLite transaction (`BEGIN IMMEDIATE ... COMMIT`) with a generation check; the disk checkout is a separate filesystem effect. The conceptual pipeline is:

1. **Phase 1 — Auto-Ingest Working Directory (`syncFilesystemToWorktree`)**:
   - Scans the active worktree directory using `stat_cache` (`mtime_ns`, `size_bytes`, `inode`).
   - Any modified files are hashed with BLAKE3, inserted into `artifacts`, and assembled into an updated `working_tree` in `worktrees[w]` with `is_dirty = 1`.
   - If a file previously had a conflict in `working_tree` and the user edited the file on disk to remove the conflict markers, the parser collapses its `tree_terms` entry to `1 * new_blob_hash`.
2. **Phase 2 — Capture Oplog Pre-State (`captureOplog`)**:
   - Serializes the current mutable state `(branches, worktrees, drafts)` prior to applying the transition.
3. **Phase 3 — Execute Pure Verified Transition (`step`)**:
   - Runs the state transition matching [`Basic.lean`](proofs/VcsProofs/Basic.lean#L100-L223) and [`vcs_model.zig`](src/vcs_model.zig#L284-L380):

| Command | State Transition Semantics on `RepoDB` |
| :--- | :--- |
| **`switch(w, target_br)`** | 1. If `worktrees[w].is_dirty == 1`, upsert `drafts[w][old_br] = worktrees[w].working_tree`; else delete `drafts[w][old_br]`.<br>2. Look up `drafts[w][target_br]`: if present, set `worktrees[w] = { branch: target_br, working_tree: draft, is_dirty: 1 }`; else set `worktrees[w] = { branch: target_br, working_tree: commits[branches[target_br]].root_tree_id, is_dirty: 0 }`. |
| **`commit(w, msg)`** | 1. Allocate `new_cid` with `parent = branches[wt.branch]` and `root_tree_id = wt.working_tree`.<br>2. Advance `branches[wt.branch] = new_cid`.<br>3. Clear `wt.is_dirty = 0` and delete `drafts[w][wt.branch]`. |
| **`merge(w, src_br)`** | 1. Compute lowest common ancestor `base_cid = lca(branches[wt.branch], branches[src_br])`.<br>2. Compute total algebraic merge tree `M = threeWayMerge(tree(base_cid), wt.working_tree, tree(branches[src_br]))`.<br>3. Append merge commit `new_cid` with parents `(branches[wt.branch], branches[src_br])` and tree `M`.<br>4. Set `branches[wt.branch] = new_cid`, `wt.working_tree = M`, `wt.is_dirty = 0`, and clear `drafts[w][wt.branch]`. |
| **`rebase(b, onto_br)`** | For each commit $C_i$ on branch $b$ with parent $P_i$, iteratively compute new tree $T'_i = \text{threeWayMerge}(\text{tree}(P_i), \text{tree}(C_i), T'_{i-1})$. By [`rebase_conflict_simplifies`](proofs/VcsProofs/Basic.lean#L395-L399), existing conflicts in $C_i$ rebase cleanly without compounding! |
| **`undo()`** | Pop the latest active entry from `oplog` and atomically restore `branches`, `worktrees`, and `drafts` while keeping `artifacts` and `commits` untouched. |

4. **Phase 4 — Commit DB Transaction & Materialize Working Filesystem**:
   - Commits the database transaction and updates only the filesystem paths in worktree `w` whose `tree_terms` changed between the old and new `working_tree`.

---

### 4.4 Layer 3: Filesystem Materializer & Conflict Rendering

#### A. Lightweight Worktree Pointer (`.vcs-wt`)
- The primary repository database `<repo>.vcs` can live either inside the main worktree (`.vcs/db.vcs`) or at a shared location.
- Each attached worktree directory contains only a tiny 64-byte pointer file `.vcs-wt`:
  ```toml
  repo_db = "/abs/path/to/repo.vcs"
  worktree_id = 1
  ```
- Because `drafts`, `worktrees`, `stat_cache`, and `oplog` live inside `repo.vcs` rather than `.vcs-wt`:
  - Deleting or moving a worktree directory never loses stashed/draft work or undo history.
  - Running `vcs worktree close` simply sets `is_open = 0` in `worktrees` after auto-saving any dirty state into `drafts[w][branch]`.

#### B. Materializing First-Class Conflicts on Checkout
When a path $p$ in `worktrees[w].working_tree` has a conflicted `FormalTreeSum` (e.g., $B + C - A$), the storage layer holds the clean hashes $(A, B, C)$ in `tree_terms`.
Only when materializing $p$ to the working directory on disk does Layer 3 render human-readable diff3 conflict markers:

```text
  <<<<<<< ours (branch: main, commit: c3)
  fn timeout_ms() u64 { return 5000; }
  ||||||| base (commit: c1)
  fn timeout_ms() u64 { return 1000; }
  =======
  fn timeout_ms() u64 { return 2500; }
  >>>>>>> theirs (branch: feat, commit: c2)
```

- **Bidirectional Round-Trip**:
  - If the user does **not** touch the conflicted file $p$ and switches branches, merges another branch, or rebases, `zig-vcs` recognizes from `stat_cache` (or marker checksum) that the file on disk still represents the unedited algebraic term $B + C - A$, and preserves the exact algebraic structure in `tree_terms`.
  - Once the user edits $p$ and removes the `<<<<<<<` markers, `syncFilesystemToWorktree` hashes the resolved file into `artifacts` and replaces $B + C - A$ with the clean basis term $1 \cdot \mathbf{e}_{\text{resolved}}$.

---

### 4.5 Layer 4: Concept-Aligned User Interface (CLI)

Following De Rosso & Jackson's Concept Design principles ([`derosso_oopsla16_gitless.pdf`](ref/papers/derosso_oopsla16_gitless.pdf)), every CLI command maps 1-to-1 to a user purpose without leaky internal concepts (no `--cached`, no `stash`, no `reset --hard`, no `merge --abort`):

| Command | Purpose | Guarantees |
| :--- | :--- | :--- |
| `vcs init` | Create single-file `.vcs/db.vcs` & attach `wt0` on `main` | Single file contains full repo + oplog |
| `vcs status` | Show current branch, dirty paths, and any algebraic conflicts | Auto-updates `working_tree` via `stat_cache` |
| `vcs switch <branch>` | Switch current worktree to `<branch>` (creating if `-c`) | **Never fails on dirty tree**; auto-saves current branch draft & restores target branch draft |
| `vcs commit -m "..."` | Snapshot current working tree (or selected paths) to branch | Promotes active draft to an immutable commit in `commits` |
| `vcs merge <branch>` | Merge `<branch>` into current branch using $B + C - A$ | **Never halts mid-merge**; creates commit immediately with structured conflict terms if needed |
| `vcs rebase <onto>` | Rebase current branch onto `<onto>` | Rebases both clean and conflicted commits algebraically via $(B+C-A)+D-C = B+D-A$ |
| `vcs resolve [path]` | Interactive or marker-verified conflict resolution | Updates working tree and replaces multi-term sum with $1 \cdot \mathbf{e}_{\text{resolved}}$ |
| `vcs undo` / `vcs redo` | Step backward or forward in the transactional `oplog` | Atomically restores saved metadata; work scales with metadata size |
| `vcs op log` | Inspect full chronological history of repository operations | Shows every `switch`, `commit`, `merge`, `rebase`, and `undo` |
| `vcs worktree add <path> <branch>` | Attach an isolated concurrent worktree to the same `.vcs` DB | Provably isolated from all other worktrees ([`worktree_isolation`](proofs/VcsProofs/Basic.lean#L261-L284)) |

---

## 5. Planned Zig Module Structure (`src/`)

```text
zig-vcs/
├── ARCHITECTURE.md                 # This specification
├── build.zig                       # Build graph + `zig build prove` + `zig build test`
├── proofs/                         # Lean 4 Mechanized Proofs (0 sorry)
│   ├── lakefile.toml
│   ├── VcsProofs.lean
│   └── VcsProofs/
│       └── Basic.lean              # Theorems 1–6 (Monotonicity, Isolation, Switch Round-Trip, B+C-A Algebra)
└── src/
    ├── main.zig                    # CLI entry point & TLA+ verification runner
    ├── root.zig                    # Library root & exhaustive algebraic property tests
    ├── tla.zig                     # Generic explicit-state TLA+ BFS model checker
    ├── vcs_model.zig               # Formal state machine (SafeVcsSpec, NaiveVcsSpec, FormalTreeSum)
    ├── visualize.zig               # Mermaid & interactive HTML state-space visualizer
    ├── algebra/                    # [Next] Production B + C - A Merge & Pierce diff3 Engine
    │   ├── tree_sum.zig            # Multi-path FormalTreeSum normalization & cancellation
    │   └── diff3_anchors.zig       # Anchor-separated text hunk merger & conflict renderer
    ├── storage/                    # [Next] Single-File Transactional Storage Layer
    │   ├── repo_db.zig             # VCS state and portable snapshot codec
    │   ├── sqlite_repo.zig         # Human-readable SQLite schema and atomic persistence
    │   └── sqlite.zig              # Shared SQLite C ABI & comptime struct row bindings
    └── worktree/                   # [Next] Filesystem Materializer & Stat Cache
        └── materializer.zig        # Atomic checkout, stat_cache diffing, and marker round-trip
```
