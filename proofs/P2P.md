# P2P proof coverage

`VcsProofs/P2P.lean` is the executable safety specification for the proposed P2P
host. `VcsProofs.lean` imports it, so `lake build` and `zig build prove` check it.
It extends the existing `RepoDB` model; it does not implement networking or claim
that the current Zig sync code conforms to this specification.

## Model

- One serialized host for one project, with an existing commit store and branch heads.
- A verified device-to-user binding, expiring device certificates, branch-scoped
  maintainer grants with expiry, revocations, and an authorization freshness deadline.
- A request carries project/user/device identity, a device-scoped request ID,
  target branch, expected head, and proposed head.
- A new publication checks current authorization, commit existence, and the expected
  head. Success atomically changes the head and records an oplog snapshot, audit
  entry, and persistent receipt. Failures leave state unchanged.
- Exact retries return the original successful receipt without applying again.
  Reusing a successful request ID for a different payload is rejected. Failed requests
  are not cached. A receipt reports historical success, not the current branch head.
- Read access additionally requires an unexpired repository reader role and membership in the
  exported published-object closure. This model does not compute that closure.
- Validated imports append records and must establish unique commit IDs, parent
  existence, and parents preceding children. They do not publish references.
- Revocations and receipts live outside ordinary undo. Trace proofs cover arbitrary
  sequences of publication requests, device revocation, and local undo.

## Proved guarantees

| Concern | Guarantee |
| --- | --- |
| Authorization | Any actual head change requires the current project, device, user, branch permission, and unexpired authorization. |
| Concurrency | A competing update with the old expected head cannot overwrite a distinct first update on this host. |
| Retry | Processing a request twice has the same effect and result as processing it once. |
| Request identity | A cached request ID cannot authorize a different payload; receipts are device-scoped. |
| Integrity | Publication preserves existing head validity; validated imports retain old records and establish causal references and unique IDs. |
| Local work | Publication and import preserve all worktrees and drafts. Publication also preserves every existing commit. |
| Revocation | A revoked device cannot finalize a new publication or read objects. Learned revocations survive every modeled trace, including undo. |
| Undo | Undo retains policy and receipts. Retrying an undone publication does not restore its head. |
| Privacy | An object outside the exported set cannot be fetched, even if its ID is known. |

## Explicit assumptions

The model starts **after** signature verification and session-bound proof of device-key
possession. Requests and cached receipts must never be exposed to an unauthenticated
caller. Natural numbers abstract public identities and cryptographic hashes.
Signature unforgeability, hash collision resistance, certificate validation and key
storage are assumptions, not Lean results.

The host has trusted time and a verified policy state. The freshness deadline must
be enforced against the chosen authority mechanism; a timestamp alone cannot show
that all remote revocations have arrived. Receipt lookup can acknowledge an earlier
operation after its role grant expires or is revoked, but performs no mutation.

Atomic transactions and durable acknowledgments are assumed. The model does not
simulate torn writes, partial uploads, receipt eviction or disk exhaustion. The Zig
storage crash harness remains separate and does not yet exercise these new states.

The exported-object closure must be computed from explicitly published, authorized
history, including required dependencies. A boolean export predicate does not prove
the absence of leaked drafts. Read grants are modeled at repository scope;
finer-grained read rules remain future work.

## Remaining design and verification work

- The first Zig implementation is in `src/p2p/`; see `../P2P.md` for commands and
  limitations. Publication is included in the Zig state model and invariant fuzzer.
  Establish full conformance with this Lean specification; current executable tests
  do not constitute a refinement proof. The adapter adds explicit branch-absence
  checks and hashes abstract the model's local numeric commit identifiers.
- Model ownership, signed policy epochs, administrative authorization, device enrollment,
  root-key rotation/recovery, delegation limits, and host handover. `revokeDevice` currently
  represents an already-authorized administrative action.
- `VcsProofs/Collaboration.lean` now models proposal review/check bindings,
  revocation/staleness invalidation, staged-write isolation, quarantine, CAS
  integration, atomic events/receipts, and retry after undo. It has 16 theorems;
  `Basic.lean` adds four publication/CAS theorems. Peer announcement ordering,
  full lifecycle refinement and distributed ownership epochs remain open.
- Validate canonical hashes, published reachability, blob/tree algebra, paths, modes,
  parser bounds and transfer quotas. `ValidatedImport` is an admission contract, not a
  verified implementation of those checks.
- Model staged transfers, durable receipt retention and restart recovery, including how
  a fresh machine learns current authorization after restoring an old database.
- Specify multiple independent hosts and explicit reconciliation. Local compare-and-swap
  does not prove global consensus, automatic failover safety, or partition convergence.
- Prove availability/liveness under stated online-peer and delivery assumptions. There
  is no promise of delivery, permanent discovery, or automatic execution of received code.

The existing algebraic proofs remain responsible for merge algebra. This module does
not infer distributed convergence from the equation `B + C - A`.
