# Collaboration commands

The collaboration layer is in `src/collab/`. It uses authenticated P2P requests
through `src/p2p/`, and keeps typed records in reserved `collab.*` keys in the
existing `.vcs/db.vcs`. No SQLite sidecar is needed: proposal state, a branch CAS,
oplog snapshot, event, signed evidence and retry receipt share one transaction.
Code undo preserves collaboration records, authorization and receipts.

## One API for people and agents

```sh
zig_vcs peer call <project-link|local> <device-file> <request-id|-> '<JSON>'
```

`local` calls the same authenticated service without networking. Queries use `-`;
mutations require a caller-chosen 32-character hexadecimal request ID. A response
is `{"ok":true,"result":...}` or `{"ok":false,"err":"ErrorName"}`. CLI errors
exit unsuccessfully. Retry with the same ID and exact JSON bytes. A successful
retry returns the original result, including after undo, without applying again.
It does not report the current head. Failed operations are not cached.
Receipts are scoped to both the user and device. Request signatures bind
the complete device certificate as well as the endpoint, channel and request.

Examples below show the JSON argument to `peer call`. Strings in angle brackets
are placeholders, not literal arguments. `peer --help` lists all local commands.

## Links, membership and administration

`peer serve <endpoint-key-file>` prints a stable
`zigvcs://<project-id>/<endpoint-id>` link. Keep the endpoint key across restarts.
The link identifies an endpoint; it grants no access and has no built-in expiry.
Online discovery and an available serving process are still required. Local-only
serving prints an `addr` routing hint; its endpoint must match the pinned link ID.

Owner-signed grants are scoped to a project, user, role, branch and expiry.
`reader`, `contributor` and `maintainer` retain their branch permissions.
`admin` on `project` allows administration and reads, while writes still require
an explicit branch grant. `seed` on `project` allows reading published branches.
The owner is implicitly an administrator. Other administrators cannot mint an
owner-signed grant or rotate the root key remotely.

```sh
zig_vcs peer grant-token <owner-file> <user-hex> reader main <expires-unix>
```

Use that signed token with `grant`, `invite_create`, or `join_approve`:

```json
{"action":"invite_create","id":"alice","grant":"<signed-token-hex>"}
{"action":"invite_redeem","id":"alice"}
{"action":"join_request","id":"request-1","target":"main","text":"Please add me"}
{"action":"join_approve","id":"request-1","grant":"<signed-token-hex>"}
{"action":"revoke","user":"<user-or-device-hex>","device":true}
```

An unknown, valid device can request admission or redeem its recipient-bound,
unexpired, single-use invitation. Sharing the invitation link does not let another
identity redeem it. `peer link <endpoint-hex> <invite-id>` constructs such a link;
redeem the displayed invite ID explicitly. The pending join queue is bounded.

Administrative queries include `members`, `join_list`, `sessions`, and `audit`.
`status` reports integrity, activity counters, read-only/fenced state and owner.
`peer_set` records named endpoint IDs with version checks; `directory` reads them.
`grant` requires a signed token; `revoke` is an authenticated administrative action.
Revocation is permanent for that user/device key and survives code undo.

Give agents separate user identities and narrow grants when their permissions
should differ from a human's. A device certificate inherits its user's grants.

## Proposals, reviews and integration

```json
{"action":"proposal_create","id":"fix-parser","source":"proposals/alice","target":"main","title":"Fix parser","text":"Explanation"}
{"action":"proposal_show","id":"fix-parser"}
{"action":"proposal_comment","id":"fix-parser","text":"Please inspect the boundary case"}
{"action":"proposal_prepare","id":"fix-parser","expected_version":1}
{"action":"proposal_approve","id":"fix-parser","expected_version":2,"head":"<proposal-head>"}
{"action":"proposal_check","id":"fix-parser","head":"<prepared-candidate>","name":"tests","passed":true,"command":"zig build test","environment":"<runner-image-digest>","text":"Result details"}
{"action":"proposal_merge","id":"fix-parser","expected_version":2}
```

Proposal IDs stay stable when their source revision changes. `proposal_update`
uses `expected_version`, snapshots the current source head, increments the content
revision when necessary, and clears the prepared candidate. Prepare computes the
actual integration commit without changing a checkout. Conflicted candidates
remain inspectable but cannot integrate.

Approvals bind the proposal revision, source head and target head. They count once
per user, require current access, and stop counting after user/device revocation.
Authors cannot approve their own work by default. `proposal_request_changes`
blocks integration until that eligible reviewer approves or the revision changes.

Checks are attestations from configured trusted verifiers, bound to the exact
candidate's native content hash, command, environment and time. The latest failure
from a verifier replaces its prior success for that check. A changed candidate,
stale target, expired check or revoked verifier requires fresh verification.
The host never executes submitted commands: run checks in a deliberately chosen
local environment or external runner, then submit the attestation.

Configure protected branches before relying on mandatory review:

```json
{"action":"policy_set","expected_version":0,"policy":{"approvals":1,"protected_branches":["main"],"required_checks":["tests"],"trusted_verifiers":["<runner-user-key>"],"check_max_age":3600}}
```

Protected branches reject both single-request and staged direct P2P publication. Reviewers
default to eligible target readers; `trusted_reviewers` can restrict that set.
Policies govern the P2P service. A filesystem owner retains control of the local
repository and its policy. The initial policy has no protected branches or required
checks, so existing publication workflows keep working until configured.

`queue_add` takes a proposal ID and expected version. `queue_run` integrates the
oldest queued proposal the caller may write, after rechecking policy, reviews,
checks and target CAS. A blocked entry stays queued. It never silently rebuilds a
candidate whose target moved. `queue_list` reports pending entries.

To inspect code independently:

```sh
zig_vcs peer sync-fetch <link> main <device-file> --proposal fix-parser
zig_vcs peer review <printed-commit-hash> <new-review-directory>
```

Proposal downloads share the pinned proposal/candidate with target readers and use
a separate review tracking ref. `peer review` creates a linked worktree in a new
directory. Local proposal IDs can be used in place of the commit hash. Existing
checkouts and dirty work remain intact.

## Tasks and notifications

```json
{"action":"task_create","id":"review-parser","target":"main","title":"Review parser","user":"<assignee-key>","text":"Context and acceptance criteria"}
{"action":"task_handoff","id":"review-parser","expected_version":1,"user":"<next-assignee-key>","text":"Checked candidate <hash>; remaining work..."}
{"action":"task_update","id":"review-parser","expected_version":2,"name":"done"}
```

`task_show`, `task_list` and `task_comment` expose durable context. Updates require
the current version and the author, assignee or a branch writer. Status values are
`open`, `blocked` and `done`. A handoff is explicit and survives client disconnects.

```sh
zig_vcs peer poll <link|local> <device-file> inbox
```

Polling prints up to 100 visible events, verifies their signed request evidence,
then saves a cursor in the local repository. Repeated polling resumes delivery.
Delivery is at least once: consumers deduplicate by project and event sequence.
There is no background notification daemon or automatic execution of received work.
`events` also accepts explicit `cursor` and `limit` for an external agent loop.
Admin-only events are filtered. Proposal/task/directory/join lists return
`{items,cursor,latest}`; filtered pages can be empty while advancing the cursor.

Events form a hash chain and retain the original command, signed request commitment
and device proof. Ownership rotations retain signatures from both root keys.
The evidence authenticates the request; normalized outcomes still depend on the
trusted serialized host. Filtered feeds do not prove completeness of hidden events.

## Resumable sync and seeds

```sh
zig_vcs peer sync-fetch <link> main <device-file>
zig_vcs peer sync-publish <link> proposals/alice <expected-head-or-> <device-file> <request-id>
zig_vcs peer pending
zig_vcs peer pending cancel <transfer-id> <device-file>
zig_vcs peer transfer-gc
```

Sync negotiates known ancestor heads, transfers missing history in checked 64 KiB
chunks, and retains the original upload bytes in a local journal before connecting.
Rerunning the same command resumes. Uploaded file writes sync before progress is
committed. Finalization rechecks authorization, validates the complete bundle and
hash, and publishes by CAS. Fetch only updates a tracking reference.
Prerequisites are restricted to published history the caller can read; knowing a
private local commit hash cannot turn it into readable or published history.
To change an upload's content or expected head, cancel it and use a new request ID.

Limits: 64 MiB bundles, 16 MiB wire frames, 256 advertised prerequisite heads,
10,000 aggregate tree entries/terms, one active transfer per device, eight active
transfers and 256 MiB reserved staging per host. Transfers expire after 24 hours.
Finished/expired/orphaned files are removed explicitly by `transfer-gc`. Pending
sync can be abandoned locally with `pending cancel ... --local-only`; remote
staging then expires normally. Active transfers and journals are retained by GC.
Successful RPC receipts have a 10,000-operation cap; events have a 100,000-entry
cap. Non-admin collaboration metadata is limited to 32 MiB. Capacity fails closed;
receipt/event retirement needs a future explicit epoch/checkpoint protocol.

```sh
zig_vcs peer seed <link> <admin-device-file> <new-directory>
```

Seed export is administrative. It copies published histories, prepared candidates,
current public policy and collaboration metadata/journal. It excludes source
drafts, private working state, pending invitation/join records, local config and
retry receipts. The journal can include historical administrative events, so the
seed operator is trusted with project metadata. Only full local backups include
all original local state.

A seed serves reads under a bounded policy lease (default one hour, maximum one
day). It refuses writes and stops authorizing requests when the lease expires.
Revocation can lag by the remaining lease. An expired seed must be replaced with a
fresh administrative snapshot in a new directory; there is no automatic live
replication, promotion or policy gossip in this version.

## Recovery, handover and independent networks

`identity-backup` and `identity-restore` use Argon2id (64 MiB, two passes) and
XChaCha20-Poly1305. Passphrases are read from owner-only files, never command-line
arguments. User seeds, device files and encrypted identity backups stay outside
checkouts. `device-renew` writes a fresh certificate to a new file while preserving
the device key and its revocation status. `owner-rotate` requires both root keys,
re-signs grants, revokes the old owner and invalidates outstanding invitations.

`peer backup <new-file>` verifies and snapshots the persisted database, including
drafts, oplog, security state and receipts. The backup is an owner-only plaintext
file outside checkouts, with a BLAKE3 checksum; it does not scan unsaved filesystem
edits or provide encryption. Restore accepts a new destination, verifies the
checksum/integrity, rebases current and historical worktree paths, and quarantines
the recovered authority. `recover <owner-file> --security-current` requires the
operator to establish that its grants/revocations are current before serving again.
Read-only seeds cannot be promoted through this recovery command.
External staging files are not part of a DB backup. Restore cancels unfinished
transfers and clears local pending journals; restart those transfers with new IDs.

For a planned authority move:

1. Call `{"action":"handover_fence"}` as the owner. Retain its fence token.
2. On that fenced host, make a full `peer backup`; move the private backup through
   an owner-controlled file channel. Full private backups are not exposed by RPC.
3. Restore into a new directory on the destination. Check security policy currency.
4. Run `peer activate-handover <owner-file> <token> --security-current` there.

The source remains fenced; destination activation requires a restored copy and the
matching token. Receipts move in the full backup. Source reads also expire after
its bounded lease. This is an operator-controlled handover, not consensus or
automatic failover; an owner must not activate multiple copies of the same backup.
Move the persistent endpoint key through the same owner-controlled channel and
stop the old endpoint process if existing links should keep working. Otherwise,
advertise the destination's new endpoint link. Endpoint keys are outside DB backups.

`peer fork <new-owner-file> <new-directory>` creates a new independent project ID
and authority while retaining local commit history. It clears inherited grants,
reviews, tasks, receipts, drafts and local working state in the new clone, records
signed origin metadata, and preserves the source. Existing project links keep
identifying the original project.

## Validation boundary

`zig build test-p2p` covers domain rules and local commands; add `-Diroh=true` and
the library directory to exercise authenticated RPC and sync over localhost QUIC.
The full test/proof/fuzz suites remain required. `proofs/VcsProofs/Collaboration.lean`
models exact review/check bindings, staging isolation, quarantine, CAS, atomic
events/receipts and retry after undo. It is a design proof, not Lean-to-Zig
refinement or a proof of transport, cryptography, filesystem durability or liveness.
