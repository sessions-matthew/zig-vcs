# P2P collaboration

The optional `peer` subsystem connects independent repositories over Iroh. All
application logic is Zig; the pinned Rust Iroh library is reached through a narrow
C ABI. Ordinary local VCS builds and tests do not require Rust or Iroh.
The multi-repository manager uses the system SQLite library; see
[SERVER.md](SERVER.md) for server setup and administration.

## Build

```sh
# One-time networking setup (requires Cargo and downloads pinned source)
sh tools/build-iroh.sh

# The cached library is detected automatically; no build flags needed
zig build
zig build test-p2p
```

The Iroh-enabled tests exercise two local QUIC endpoints with relays/discovery
disabled: signed publication, persistent receipt replay, and fetching published
history. They do not upload repository data to public infrastructure or establish
internet NAT-traversal performance. The build detects the library installed by the setup script and supplies its
runtime search path. Distribute that matching library with an enabled build.
An explicit `-Diroh-lib-dir=<directory>` remains available for custom builds,
and `-Diroh=false` disables networking for an offline development build.

## Identity and setup

Use `zig_vcs peer --help` for a grouped overview and `zig_vcs peer <command> --help`
(or `zig_vcs help peer <command>`) for syntax, flags and examples. Server
administration has its own overview at `zig_vcs peer server --help`. These examples use
`zig_vcs` from PATH; the development executable is `./zig-out/bin/zig_vcs`.

To host the current repository, run:

```sh
zig_vcs peer serve
```

Collaboration is initialized for your user if needed. Existing ownership, grants
and revocations are preserved. The command creates or reuses your user key at
`~/.config/zig-vcs/user.key` and a separate per-project endpoint key under
`~/.config/zig-vcs/endpoints`. `XDG_CONFIG_HOME` is respected; `ZIG_VCS_HOME` can
select another settings root. Keys are private and never stored in checkouts.

For explicit identity setup or collaborator credentials:

```sh
zig_vcs peer identity
zig_vcs peer device "$HOME/.config/zig-vcs/user.key" "$HOME/.config/zig-vcs/laptop.device" 2000000000

# Optional explicit owner setup; peer serve also initializes new projects
zig_vcs peer init
```

The timestamp is an example expiry; choose one suitable for the device or grant.
Use secure transfer to provision a device file on another machine. The owner seed
can stay offline except during administration. This initial implementation uses
unencrypted 0600 operational credential files, not the OS credential store.
Encrypted identity backups, device renewal and root rotation are available; see
[COLLABORATION.md](COLLABORATION.md). Windows needs appropriate
file ACLs; the current CLI does not configure or audit those ACLs.

`peer init` prints a random project ID and records the owner's public key. Grant
each collaborator's **user** public key a role on an exact branch:

```text
zig_vcs peer grant <owner-key-file> <user-public-key-hex> reader main <expires-unix>
zig_vcs peer grant <owner-key-file> <user-public-key-hex> contributor proposals/bob <expires-unix>
zig_vcs peer grant <owner-key-file> <user-public-key-hex> maintainer main <expires-unix>
zig_vcs peer serve <endpoint-key-file>
```

Readers fetch. Contributors also publish on explicitly granted `proposals/…`
branches. Maintainers publish on their explicitly granted branches. A user needs
separate grants to read `main` and publish `proposals/bob`; roles do not implicitly
authorize every branch. The owner must grant themselves access when using sync.

The server prints its address ticket and project ID. Send both through a trusted
channel. It serves one repository with four bounded network workers. `--local`
disables relays/discovery; `--once` handles one connection for diagnostics. Stop a
foreground host with Ctrl-C or SIGTERM; it stops accepting requests and drains active work. This is an explicit hosting process, not an installed
system daemon. The initial wrapper supports default public relays and local mode;
managed/custom relay configuration is not exposed yet.

## Collaborating

Inside a local repository, save the host's project link once:

```sh
zig_vcs peer add origin '<link>'
zig_vcs peer list
zig_vcs peer config origin
zig_vcs peer fetch origin
```

The connection pins the project, endpoint, user and device identities. By default,
`add` creates or reuses a separate device key at `~/.config/zig-vcs/device.key`,
with a one-year certificate signed by your user identity, and saves the current branch.
An explicit device file and branch can follow the link. This saves a local connection;
the host still needs to grant that user access. Keys are never stored in the repository.
Expired or invalid credentials are not silently replaced; use explicit device renewal.

Fetch resumes interrupted downloads, imports validated history and updates
`peers/<full-project-id>/<branch>`. It preserves the active checkout and drafts.
Use normal `diff`, `show` and `merge` to review and integrate that tracking branch.
Then publish your local branch:

```sh
zig_vcs peer publish origin
zig_vcs peer status
zig_vcs peer status --json
```

Fetch/publish accept an optional branch and device-file override, plus `--local`
for local networking. Explicit arguments override saved connection settings, then
user defaults. A changed saved credential identity is rejected. `peer remove origin`
removes only local settings; cancel pending transfers first.

Publication queries the remote head and requires it to be an ancestor of your local
branch. Unseen or divergent history requires fetching and integration first. The
host independently applies its branch policy and expected-head compare-and-swap.
The CLI saves staged bytes and a request ID before publication; retrying the same
named command resumes that transfer, even if the local branch moved. Durable host
receipts prevent duplicate application. Advanced `sync-fetch` and `sync-publish`
commands still accept explicit links, expected hashes and request IDs.

Status and config are read-only: they never create identity keys or start hosts.
Status shows local permissions, certificate expiry, serving state and pending
transfers; it does not assert remote access. Outside a checkout these commands
discover an initialized server directory. Human output is the default for named-peer
and server commands; `--json` provides structured results and errors for agents.

Successful publications retain signed audit evidence: user/device certificate,
session binding, signature, accepted time, branch/head metadata and payload hash.
Proposals, review discussions, approval/check records, a manual integration queue,
durable tasks and resumable event polling are implemented in `src/collab/`.
See [COLLABORATION.md](COLLABORATION.md) for commands, policy and recovery workflows.

## Security and storage boundaries

- Iroh authenticates/encrypts the connection. Device certificates and request proofs
  establish application identity. A TLS exporter binds the proof to the actual QUIC
  session, preventing forwarding a challenge across unrelated connections.
- Owner-signed, project-bound grants authorize operations. The authoritative host
  rechecks grants and revocations at publication time. `peer revoke <owner-key-file>
  <user|device> <public-key-hex>` records a permanent local revocation. Network policy
  replication and signed revocation distribution are not implemented: this version
  has one authoritative policy host, not independently writable policy replicas.
- Ordinary history exports traverse the requested published branch's ancestry,
  trees and blobs. They exclude config, drafts, oplogs and unrelated commits.
  Proposal downloads deliberately share pinned review artifacts with target readers.
  Explicit administrative seed snapshots additionally include public policy and
  project collaboration metadata. Private keys are never repository records.
- The wire decoder rejects oversized/truncated frames, unsupported versions,
  invalid paths/modes/coefficients, missing parents, duplicate records, noncanonical
  bundles and hash mismatches. Frames remain bounded to 16 MiB; resumable transfers
  carry up to 64 MiB in checked 64 KiB chunks, with missing-history negotiation.
  The aggregate tree entry/term budget is 10,000 per bundle.
- Single-request uploads stay in bounded request memory; resumable uploads use bounded
  staging files outside canonical history. Only a validated candidate is published.
  Head, oplog entry, retry receipt and audit record share one DB save. A cooperative
  lock serializes local commands, native remote pushes and host writes. Contention
  returns `RepositoryBusy`; network I/O happens outside the lock.
- Grants, revocations, audits and receipts use reserved `p2p.*`/`collab.*` config records inside
  the single DB. Ordinary undo/redo does not restore config, so it cannot erase a
  learned revocation or replay an undone publication. Whole-file rollback on a new
  machine is a different case and requires an administrative policy refresh.
- Receipts are retained, with a 10,000-success cap per repository. At capacity, new
  publications fail closed; receipt retirement needs a future explicit retry epoch.
- Received content is never executed or checked out automatically. Published commits
  preserve existing records during deduplication, including their original timestamps.

## Module boundaries and verification

`src/p2p/protocol.zig`, `identity.zig`, `policy.zig`, `audit.zig` and `session.zig`
contain transport-independent rules. `repository.zig` exposes a narrow interface;
`repo_adapter.zig` and `objects.zig` implement it using `RepoDb` and merge algebra.
Only `transport/iroh.zig` and `iroh_c.zig` know the foreign ABI. The vendored header,
compile-time C layout checks, source revision and archive digest are pinned.
Small Rust extensions add bounded accept/connect/wait operations and TLS export.
The pinned discovery patch starts from Iroh's Minimal preset, so local mode cannot
inherit a public address publisher from the upstream binding's default N0 preset.

Core storage, algebra and worktree modules do not import P2P. Core integration is
limited to bulk structural-hash access, a generic compare-and-swap branch operation,
and a generic repository lock. CLI integration dispatches the `peer` namespace.

`proofs/VcsProofs/P2P.lean` specifies host-side safety. The Zig state model includes
publication and the randomized invariant harness exercises it. Tests cover policy
boundaries, malformed input, failure atomicity, audit signatures, replay, reload,
undo, credential administration and local QUIC exchange. These are not a mechanized
refinement proof from Lean to Zig or a proof of the transport/cryptography.

The extended workflows and explicit limits are described in
[COLLABORATION.md](COLLABORATION.md). OS credential storage, automatic seed refresh,
distributed consensus/policy gossip, receipt checkpointing, and full crash-injection
coverage of collaboration transactions remain future work. Only the current wire,
bundle, authentication and receipt formats are supported; there are no compatibility
readers or migration paths for earlier P2P formats.
