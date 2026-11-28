# Multi-repository hosting

One `peer server serve` process hosts multiple repositories on a persistent Iroh
endpoint. A SQLite registry in a server state directory stores project-to-path
mappings, enabled state, request limits and the local administrative log.
Repository history, permissions, collaboration events and retry receipts stay in
each repository's `.vcs/db.vcs`.

The manager is isolated in `src/server/`. It links the system `sqlite3` library
through a narrow Zig C binding. Install the SQLite development library when
building on systems that do not provide it. Networking still requires the optional
Iroh build described in [P2P.md](P2P.md).

Use `zig_vcs peer server --help` for the server overview,
`zig_vcs peer server repo --help` for repository commands, and
`zig_vcs peer server repo create --help` for a command's syntax and examples.
The equivalent topic form is `zig_vcs help peer server repo create`.

## Setup

```sh
zig_vcs peer server init ./server
cd server
zig_vcs peer server repo create alpha
zig_vcs peer server repo create beta
zig_vcs peer server serve
```

Initialization is explicit. With no path, `init` initializes the current directory;
other commands discover an initialized server from the current directory or its
parents. Discovery stops at a repository checkout. There is no global server
fallback and a miss never initializes another instance. Every command also accepts
an explicit state directory, so multiple installations remain independent.

The registry and stable `endpoint.key` live in the server directory, and managed
repositories default to its `repositories` subdirectory. The default owner is your
persistent user identity at `~/.config/zig-vcs/user.key`, created only when needed.
`XDG_CONFIG_HOME` is respected; `ZIG_VCS_HOME` selects another identity root.
Account and endpoint keys remain separate and outside repository checkouts.
Serving never regenerates a missing endpoint key: restore that key to preserve links.

An existing collaboration project can be registered by name:

```sh
zig_vcs peer server repo register existing /path/to/repository
```

Custom server installations can supply explicit paths during setup:

```sh
zig_vcs peer server init /srv/vcs/state /srv/vcs/repos <owner-public-key-hex>
zig_vcs peer server repo create /srv/vcs/state alpha
zig_vcs peer server serve /srv/vcs/state
```

The saved repository root and default owner are reused. A custom endpoint-key
file may also be passed to `serve`; otherwise the server maintains its own
`endpoint.key` in the state directory. The registry contains only public account
keys. Serving an initialized manager requires its endpoint key, not an account
private key. New projects have independent random IDs and owners; collaborators
still need explicit repository grants.

The server prints links for enabled repositories at startup. All links have the
same endpoint ID and different project IDs:

```text
zigvcs://<alpha-project-id>/<server-endpoint-id>
zigvcs://<beta-project-id>/<server-endpoint-id>
```

Save those links with `peer add origin '<link>'` inside a collaborator checkout,
then use `peer fetch origin` and `peer publish origin`. Advanced `peer call`,
`peer poll`, `peer sync-fetch` and `peer sync-publish` commands also accept links. Registry changes take effect without restarting the
server. New links can be constructed from the new project's ID and the printed
endpoint ID. `--local` disables public discovery/relays and prints direct-address
hints for local tests.

## Administration

```sh
zig_vcs peer server status
zig_vcs peer server config
zig_vcs peer server repo list
zig_vcs peer server repo inspect alpha
zig_vcs peer server repo limit alpha 2
zig_vcs peer server repo disable alpha
zig_vcs peer server repo enable alpha
zig_vcs peer server repo unregister alpha
zig_vcs peer server events [after-sequence]
```

Commands print readable output by default. Append `--json` for structured results
and errors; lists are JSON arrays. Long-running `serve --json` emits newline-delimited
startup/link and shutdown events. Status/config are read-only and show the selected
instance, public endpoint identity and serving state.

Ctrl-C and SIGTERM stop accepting work, drain active requests within existing
request timeouts, and release endpoint and registry locks. Hosts run in the foreground.
Generate a service definition for review with:

```sh
zig_vcs peer server service launchd > server.plist
# Linux alternative:
zig_vcs peer server service systemd > zig-vcs.service
```

The generated definition pins the executable and server working directory; it does
not install or start a service. Install it with the operating system's service tools.
Run it as the intended local account, with access to the endpoint key and repository
files. If using a custom identity root, configure `ZIG_VCS_HOME` in the service environment.

Administration is local and authorized by filesystem access to the owner-only
registry. New state/repository-root directories are created with mode 0700, and
the registry with mode 0600. Existing directory permissions remain the operator's
responsibility. A repository administrator has no remote server-management API.
The registry's default-owner key does not grant access to other registered repos.

Lifecycle changes and their log entries commit together in SQLite. Disabling or
unregistering succeeds only when that repository has no admitted requests, so a
successful disable does not race an in-flight publication. Unregister additionally
requires disabled state and removes only the mapping; repository files remain.
There is no recursive-delete command.

The initial server supports 1,024 registrations, four workers and two active
requests per repository by default. The repository limit can be set from 1 to 4.
Existing transfer size, staging and per-device limits apply independently inside
each repository. Requests for saturated repositories return `RepositoryBusy`.
The server is still subject to its bounded connection pool and timeouts; this is
not an availability guarantee against connection flooding.

## Routing and recovery

Clients send a fixed-size project selector before receiving the session challenge.
The host verifies the certificate-bound, channel-bound request proof before
consulting the registry. It resolves only registered IDs to local paths; clients
never supply paths. The opened database's project ID must match the signed request.
Repository authorization is then checked by the existing repository adapter.
Unknown/disabled projects and unauthorized readers cannot fetch their contents.
Manager-hosted status exposes only that repository's admission counters.

SQLite uses WAL, full synchronization, bound SQL parameters and schema/application
IDs. Only the current schema and protocol are accepted. Route selection uses the
current protocol version 3; there is no compatibility reader for earlier versions.
Repository saves and registry transactions are separate: registration is enabled
only after repository creation succeeds. A crash or registration failure can leave
an unregistered directory; inspect and register it explicitly rather than deleting
possibly durable data automatically.

Only one manager process may serve a registry at a time. Startup holds an exclusive
serving lock and clears request admissions left by a terminated process. To clear
those counters while offline:

```sh
zig_vcs peer server recover
```

Recovery refuses to run while the manager holds the serving lock. It changes
neither repository history nor grants. Disabling a route affects this manager;
it does not revoke repository permissions or stop separately launched hosts.

Back up repositories with the existing verified repository backup command. Back
up the registry using SQLite's consistent backup facilities; copying only the main
database while WAL is active can omit committed registry updates. Managed paths inside the installation are stored relative to the registry directory,
so an offline move of the complete installation preserves routing and endpoint
identity. Registered external repositories retain their absolute paths. Worktree
checkout metadata is separate; moving a server does not rewrite checkout bindings.
A restored registry also needs its repository files and original endpoint key. Check enabled
state and current repository policy before bringing restored hosting online.

## Verification

Tests cover SQLite rollback on registration conflicts, statement cleanup under
allocation failure, request accounting across connections, administrative logging,
offline recovery, safe unregister, CLI setup without a checkout, and two projects
on one real localhost Iroh endpoint. The network test exercises ownership isolation,
disabled/busy routes and refusal to serve a substituted database under another ID.

`proofs/VcsProofs/ServerManager.lean` specifies admission limits, disable guards,
project isolation, policy independence and route-ID matching. SQLite durability,
unique canonical paths, the exclusive process lock and verified proofs are explicit
assumptions; the model is not a Lean-to-Zig/SQLite refinement proof.
