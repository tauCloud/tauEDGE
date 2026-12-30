# Native configuration cluster

[Reference](README.md) · [简体中文](cluster.zh-CN.md) · [Run the local lab](../tutorial/05-cluster.md)

This page lists the commands, fields, status output and decision rules of `tauedge cluster`. For setting up centers, publishing, staged rollouts and key rotation, follow the [deployment and operations guide](../CLUSTER.md).

[Commands](#commands) · [Fields](#cluster-toml-fields) · [Snapshots and receipts](#snapshots-and-receipts) · [Batches](#replication-and-batch-rules) · [Election](#election-and-pull-timing) · [Identity](#identity-and-trust) · [Troubleshooting](#troubleshooting)

| Process | What crosses the network |
|---|---|
| `tauedge cluster serve` | Centers exchange votes and optional snapshot replicas. The leader supplies each branch's configuration. |
| `tauedge cluster sync` or `watch` | The branch contacts all centers, verifies the offer, writes a file and reports receipts. Only control traffic uses these connections. |
| `tauedge run` | The branch gateway accepts client connections and forwards them to the selected service. The centers are outside this path. |
| [`tauedge mesh serve`](mesh.md) | A separate process handles service leases, authorized objects and cross-node streams. A configuration rollout needs no mesh process. |

![The watcher checks a majority and reports the gateway's acknowledgement to the centers.](../diagrams/cluster.svg)

## Commands

Use `tauedge cluster <action> -c <file>`. The file is the local cluster TOML. Each command loads settings, credentials and the configured transport. Restart `serve` and `watch` after changing those inputs. Updating a snapshot alone requires no center restart.

| Action | Role | Result |
|---|---|---|
| `check` | Either | Offline check of settings, identity material and existing snapshot headers. A non-replicated source must exist. No peer contact or full gateway validation. Silent on success. |
| `members` | Either | Local center registrations in order, one JSON object per line with `id`, `membership_pin`, `primary` and `alternate`. An unused alternate is an empty string. |
| `status` | Either | Local snapshot and receipt state, one JSON object per branch. Does no network polling. |
| `serve` | Center | Listen until stopped. `ready a` marks the listener. In a multi-center group `active a` marks the start of leadership. |
| `sync` | Branch | One pull. Prints `installed 2 a` or `current 2 a` for revision 2 from center `a`. |
| `watch` | Branch | Pull repeatedly, log installs and retry failures. Routine unchanged polls are silent. |

[Command dispatch](../../apps/tauedge/cluster.cpp#L731) returns 0 on success, 2 for incorrect argument structure and 1 on a caught error. `watch` logs `sync failed: …` and continues after a failed poll.

## Cluster TOML fields

[Types and defaults](../../apps/tauedge/cluster.hpp#L14) · [Validation](../../apps/tauedge/cluster_files.cpp#L109) · [Identity and transport setup](../../apps/tauedge/cluster.cpp#L458)

Write root fields before any table. Paths are TOML strings resolved relative to the cluster TOML. Required paths must be nonempty and contain no NUL. IDs use 1–64 ASCII characters from `A–Z`, `a–z`, `0–9`, `_` and `-`. Optional strings default to empty. The cluster file and individual snapshots each have a 256 KiB limit.

| Root field | Type and default | Meaning |
|---|---|---|
| `cluster` | ID, required | Shared cluster name. |
| `node` | ID, required | A match in `centers` selects the center role. Any other ID selects a branch. |
| `ca` | path, required | PEM trust roots for inner mutual TLS. |
| `certificate`, `key` | paths, required | Local PEM chain, leaf first, and private key. A center must match its own registered primary or alternate key. A branch must use a separate key. |
| `bind` | string, required on centers | Local listener address. Omit on branches. |
| `output` | path, required on branches | Must end in `.managed.toml`. Omit on centers. |
| `watch_interval_ms` | uint32, `3000` | Branches only, 250–60000 inclusive. Idle delay after a successful poll. |

### `[[centers]]`

Every participant lists the same 1, 3 or 5 centers in the same order, including itself when applicable.

| Field | Type and default | Meaning |
|---|---|---|
| `id` | ID, required | Unique center identity. |
| `host` | string, required | Dial address, independent of `bind`. |
| `port` | uint16, required | 1–65535. Also the local listener port on this center. |
| `server_name` | string, required | Name verified against the center's TLS certificate. |
| `certificate` | path, required | Public leaf certificate registering the primary key. |
| `alternate_certificate` | path, optional | Second accepted public key during rotation. |
| `membership_pin` | string, primary SPKI SHA-256 | Stable, unique election identifier, 64 lowercase hex characters. |

### `[[publish]]`

Centers require 1–256 entries. Branches omit the table. Align branch identities, batch numbers and replication policy across centers.

| Field | Type and default | Meaning |
|---|---|---|
| `node` | ID, required | Unique branch ID, distinct from all centers. |
| `certificate` | path, required | Branch leaf certificate. Its primary key also identifies the publication to replica peers. |
| `alternate_certificate` | path, optional | Second branch key accepted during rotation. |
| `source` | path, required | Operator's input. All normalized source paths and their `.receipt`, `.replica`, `.partial` siblings must be distinct. |
| `replicate` | boolean, `false` | Allow the leader to incorporate local input and centers to replicate snapshots. The path remains required even if the file is absent. |
| `batch` | uint32, `0` | Rollout order, 0–4294967295. Lower numbers go first. |

### `[via]`

Optional, one table per process. Omit for direct TCP. A configured transport carries outbound center connections from this process, including peer requests. Inbound listeners and gateway traffic keep their own settings. The inner connection always uses mutual TLS with ALPN `tau-config/1`. A failed transport has no direct fallback.

| Field | Type and default | Constraint |
|---|---|---|
| `type` | string, required | `wireguard`, `ipsec`, `anytls`, `vless` or `hysteria2`. |
| `bind_interface` | string, empty | Required for Linux system VPNs. Besides `type` this is their only field. Use numeric center `host` addresses and an existing WireGuard or XFRM interface. Interface checks happen when dialing. |
| `host`, `server_name` | strings, empty | Required relay address and outer TLS name for the three TIDE transports. These builds need `--tide=y`. Omit `bind_interface`. |
| `port` | uint16, `0` | Required on relays, 1–65535. |
| `secret_file` | path, empty | Required on relays. Password for AnyTLS or Hysteria 2, UUID for VLESS. After removing trailing CR/LF the file must contain 1–1024 bytes. |
| `ca` | path, empty | Required outer CA for ordinary TLS relays. Omit for REALITY. The root-level `ca` remains required. |
| `flow` | string, empty | Only VLESS accepts `xtls-rprx-vision`. |
| `public_key` | string, empty | VLESS REALITY only. Nonzero 32-byte X25519 public key in Base64URL. |
| `short_id` | string, empty | Requires `public_key`. Zero to eight bytes encoded as pairs of hex digits. |

`hysteria2` uses a fixed UDP port without port hopping, Realm or obfuscation. [Transport examples](../CLUSTER.md#reach-centers-through-a-vpn-or-relay) use these flat fields. Gateway `[[outbound]]` options such as `quic_connections` do not belong here.

## Snapshots and receipts

A pull compares local and remote hashes. The leader sends the full file if they differ. Before replacing `output`, the branch checks the revision under `<output>.lock`, validates the new file and publishes the header and body in one rename.

### Snapshot contract

[Header and installation checks](../../apps/tauedge/cluster_files.cpp#L213) require the first line to be `# tauedge <cluster> <branch> <revision>` with the exact spaces shown, no BOM or trailing whitespace, terminated by LF or CRLF. Revision is a positive decimal uint64. SHA-256 covers the **entire original file**, including header, comments and line endings. Identical bytes skip rewriting. Lower revisions and changed bytes at the same revision fail.

A new or changed file must pass the branch build's gateway parser and platform checks as a single file. The `id` under `[node]` must match the branch. `management`, `backend` and `delivery` are forbidden. Provision any referenced local assets separately. A trusted center can still configure listeners, routes and file references. Restrict directory permissions and run the gateway with only the privileges it needs.

### Reading `status`

Each row contains `node` (string), `hash` (hex string), `revision` (uint64), `installed` and `applied` (booleans). A missing branch output or missing replica in replicated mode gives an empty hash, revision 0 and two false flags. A missing source in manual mode is an error.

This is the branch after installing the [guide's example snapshot](../CLUSTER.md#set-up-one-center) and before gateway startup. The example snapshot uses LF line endings and a final newline.

```json
{"node":"west","hash":"ad0e05619d409b53352c48b3322fcd5ad3a6f050032727abe3a3cf80355824a7","revision":1,"installed":true,"applied":false}
```

| Observation | Branch view | Center view |
|---|---|---|
| `revision` and `hash` | Current managed file on disk. | Local `source` in manual mode or `source.replica` in replicated mode. Running `status` does not promote input. |
| `installed` | File exists with a valid snapshot header. | This center received confirmation for these exact bytes. After writing, the branch sends a best-effort report to all centers. |
| `applied` | `<output>.applied` exactly equals the current hash. | This center recorded a matching application receipt in `<source>.receipt`. It stays true for that snapshot even if the gateway later stops. |

On startup and successful reload the [gateway](../../gateway/runtime/edge/node/node.cpp#L32) reopens and parses the file, compares it with the running configuration and writes the matching digest. **The next pull reports it.** If using only `sync`, run it again after the gateway applies the file. A previous digest cannot advance a new rollout. Check service health separately.

[Offline status](../../apps/tauedge/cluster_files.cpp#L36) retries the whole read up to ten times on transient replacement or lock contention, with 319 ms total backoff. A persistent lock, hard links or non-regular files can still fail.

## Replication and batch rules

**Manual delivery** is the default. Place byte-identical copies of each branch's snapshot on all centers. A change visible only to one leader in a three-center group stalls until at least one other center agrees.

**Replication** is per publication. The rules below refer to the [two-batch example](../CLUSTER.md#replicate-and-stage-a-rollout), with `west` in batch 0 and `east` in batch 1.

- Put approved input on the **current leader**. When a snapshot is requested, the leader incorporates a higher revision into `.replica`, ignores older input and rejects equal revisions with different hashes. Never stage unapproved higher revisions on a standby. It can read them after promotion.
- [Followers](../../apps/tauedge/cluster.cpp#L199) pull only from the leader they voted for. Chunks are at most 64 KiB. The loop waits 100 ms when more chunks are due, otherwise 350 ms. A matching `.partial` prefix allows resumption. A changed prefix restarts the transfer. [Completion](../../apps/tauedge/cluster_files.cpp#L276) verifies scope, digest and revision before replacing `.replica`. Remote copies never overwrite `source`.
- A new leader can serve a durable replica without its own source and fetch a newer replica from a surviving voter. The branch still requires a matching majority. Receipts are local to each center. Keep watchers running so returning centers receive reports.
- [Batch rule](../../apps/tauedge/cluster.cpp#L296) applies independently at each responding center. To offer `east` revision 2, **every** lower batch publication there must have revision ≥ 2 and an application receipt for its current hash. If `west` is already at 3, its receipt for 2 no longer counts. Bump even an unchanged canary's header for each release. Equal batches do not wait for one another.

## Election and pull timing

There are two majority checks. With 1, 3 or 5 configured centers the required count is 1, 2 or 3 respectively. Unreachable peers stay in the denominator.

1. **Who leads?** A single center leads immediately. Multiple centers wait a full 6-second vote lifetime on startup before granting votes. [Heartbeats](../../apps/tauedge/cluster.cpp#L168) identify a candidate by center ID and a random process nonce. Ordered preference breaks ties among fresh candidates. A healthy incumbent can renew without being displaced. Each voter holds at most one vote. A [winning round](../../apps/tauedge/cluster.cpp#L405) needs a majority including self and grants up to 4 seconds of leadership from the start of the round. The next round starts 500 ms after the last finishes.
2. **Which bytes can be installed?** The [branch](../../apps/tauedge/cluster.cpp#L619) queries centers in parallel. In multi-center mode a center needs more than 2 seconds left on its vote to make an offer. The branch needs an active response from the leader and a majority agreeing on **both leader instance and snapshot hash**. It verifies the bytes within 2 seconds of starting the pull. A standby confirms only the metadata. Three centers can agree on the leader and still block installation if its hash differs from both peers.

The client deadline is 1400 ms per exchange. The listener handles at most 64 concurrent connections, with a 3-second server deadline and one request per authenticated connection. [Peer failures](../../apps/tauedge/cluster.cpp#L357) often surface only as missing votes.

[Watch timing](../../apps/tauedge/cluster.cpp#L676) is separate from voting. After installation the watcher checks for a matching marker every 100 ms until the next idle poll. A match triggers an early pull that rechecks the file. After a healthy run, the first failure waits 500 ms and subsequent failures within 6 seconds wait 1 second. Longer outages and failures before the first success use the larger of 3 seconds and the configured interval. After recovery from a previously healthy state, an unchanged poll gets one extra check within 500 ms.

## Identity and trust

[Peer identity](../../apps/tauedge/cluster.cpp#L116) comes from the verified leaf public key. Cluster fingerprints use **SPKI SHA-256**. [Mesh certificate fingerprints](../../apps/tauedge/mesh.cpp#L120) use the whole certificate. Each registered primary and alternate key must be unique. The [membership digest](../../apps/tauedge/cluster.cpp#L470) covers the cluster name followed by ordered center IDs and their `membership_pin` values. Addresses and branch publications are outside that digest. An explicit `membership_pin` only keeps the digest stable. It grants no access to a retired key.

A center selects the snapshot from the authenticated identity. A client authenticated as `west` can fetch only the file for `west` and cannot submit a path or claim another branch. Replication between centers checks only the publication's primary key. The [rotation steps](../CLUSTER.md#rotate-keys) overlap old and new keys before switching the identity.

Use one running instance per voting identity and stable monotonic clocks. Recovery assumes trusted centers and excludes VM state rollback or prolonged clock suspension.

## Troubleshooting

| Symptom | What to check |
|---|---|
| `no active center with matching majority` | Allow for startup and election. Compare `members` order and pins, certificate names, connectivity and `status` hashes on all centers. Check lower batches for missing receipts. An internal `earlier batch pending` can produce this same message. |
| `wrong snapshot scope` or `invalid revision` | Inspect the first line on both the center and branch, including whitespace, cluster, branch and newline. An invalid existing output also blocks sync. |
| `invalid managed gateway or forbidden local controls` | Check the target build, node ID, restricted sections and required local files. Remove unrelated drop-ins from the managed directory. `cluster check` alone only inspects the snapshot header. |
| `revision rollback`, `revision conflict` or a conflicting replica | Preserve the installed file and durable replicas. Publish the desired content with a revision **higher than every observed revision**, including for rollback. Deleting the output loses the branch's local revision history. |
| `installed` stays true while `applied` stays false | Compare branch and center hashes, verify `run -c` uses the exact output path, check write permission for the marker and read gateway logs. A change such as `node.dual_stack` can require a planned gateway restart. Pull again after application. |
| Lost majority | Keep the gateway running with its current configuration. Recover enough original voters, wait for leadership and replica convergence, then verify a fresh pull and an actual new client connection. |

For executable checks see [election, replication, staged rollout and live traffic](../../scripts/e2e_cluster.py) and the [deployment and operations guide](../CLUSTER.md).
