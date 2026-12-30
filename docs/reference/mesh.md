# Mesh services, leases and grants

[Reference](README.md) · [简体中文](mesh.zh-CN.md) · [Complete PORT example](../MESH.md#一条-port-链路) · [Configuration cluster](cluster.md)

The PORT client in `west` needs to reach the PORT server in `east`. Operations wants to withdraw access when that service stops. A **grant** describes which calls may follow a named path. A **lease** says a particular local service is available until a deadline. A **route** is the ID of a grant selected by the consumer.

[Commands](#commands) · [Policy](#node-policy) · [Adapters](#adapter-identity) · [Grants](#grant-rules) · [Leases](#lease-lifetime) · [Recovery](#recovery-and-diagnostics)

## How one connection travels

Run `tauedge mesh serve` on both nodes. Start PORT and its lease adapters independently. The [configuration cluster](cluster.md) distributes gateway files separately. Mesh **carries the actual stream**.

```text
west                                                     east
PORT client → 127.0.0.1:28443 → EDGE ═══ mTLS ═══ EDGE → 127.0.0.1:18443 → PORT server
```

These are excerpts from the [two node policies](../MESH.md#一条-port-链路). Replace each placeholder with the corresponding adapter's certificate fingerprint. The consumer in **west** reserves a fixed loopback port and names a route.

```toml
[[service]]
id = "port-client"
pins = ["<client-adapter-cert-sha256>"]
tenant = "team"
kind = "port"
resource = "home"
bind = 28443
routes = ["home"]
```

The origin in **east** declares the one local port that this resource reaches. The client cannot choose another destination.

```toml
[[service]]
id = "port-server"
pins = ["<server-adapter-cert-sha256>"]
tenant = "team"
kind = "port"
resource = "home"
target = 18443
```

Both nodes register this grant and each other as peers. `id` names the route. `resource` names the service within a tenant and kind. They may have different values. Replace the sample deadline with your own absolute Unix time.

```toml
[[grant]]
id = "home"
tenant = "team"
kind = "port"
resource = "home"
path = ["west", "east"]
actions = ["monitor", "connect"]
expires = 1893456000
```

1. Both adapters publish a lease to their own local mesh. The adapters stay outside the data path.
2. A client connects to `west` on 28443. EDGE checks its local lease and the `connect` permission for `home`, then opens a mutually authenticated connection to `east`.
3. `east` verifies the previous hop, grant and local origin lease before connecting to 18443. PORT still authenticates its own users. A valid mesh lease gives no assurance that a process is listening on 18443.

## Commands

Use `tauedge mesh <command> -c <file> [options]`. `--config` also works. Use the **node policy** for the first two commands and the **local service adapter** for the rest. [CLI parsing](../../apps/tauedge/mesh.cpp#L730) accepts option/value pairs. Numeric arguments are positive decimal int64. Times are absolute Unix seconds. Success returns 0, caught errors return 1 with `mesh: …` on stderr.

| Command and options | Effect |
|---|---|
| `check` | Offline check of the node TOML, identities and topology. Silent on success. Leaves the state ledger, ports, target services and peer reachability untested. |
| `serve` | Start the node, bind listeners, lock and check persistent state. Look for `"decision":"ready"` in JSON audit output. |
| `status` | Query this adapter's local lease. Read `version`, `until` and `active`. |
| `publish --version N --until EPOCH` | Announce or renew this service for up to 300 seconds. |
| `withdraw --version N` | Record a withdrawal with deadline zero. Omit `--until`. |
| `maintain --pid PID` | POSIX only. Manage this service's lease while its process is present. |
| `discover [--since STAMP]` | Consumer only. Probe configured routes concurrently with `monitor`. Returns the available set, possibly empty. |
| `monitor --route ID [--since STAMP]` | Consumer only. Query one configured route's origin lease, object version and effective deadline. |
| `invalidate --version N [--route ID]` | Advance the site object's version. Use a route on the consumer. Omit it at the origin. |
| `write --version N [--route ID]` | Request a prepared local deployment on a non-site origin. Use a route on the consumer. Omit it at the origin. |

One-shot adapter commands print JSON. Check lease activity with `status`. Only `status` computes the `active` field. The data actions `connect` and `read` begin when clients use `bind`. There are no corresponding adapter commands.

## Node policy

[Types and defaults](../../apps/tauedge/mesh.hpp#L49) · [Validation](../../apps/tauedge/mesh_policy.cpp#L83) · [Full examples](../MESH.md#一条-port-链路)

Paths are strings relative to the containing TOML. A label matches `[a-z0-9][a-z0-9_-]{0,63}`. Ports are uint16 from 1 through 65535. Node, peer and service IDs share a namespace. Grant IDs have their own namespace. Omit unused optional fields. Arrays default to empty unless required.

| Field | Type and default | Rule |
|---|---|---|
| `node` | label, required | Local identity with a dedicated private state directory. |
| `revision` | positive int64, required | Local policy revision. Increase for a policy or certificate change. |
| `listen`, `port` | numeric IP string and port, required | Shared mTLS listener for peers and local certificate adapters. The latter dial `127.0.0.1`, so choose an address that accepts it. |
| `cert`, `key`, `ca` | paths, required | Node PEM chain (leaf first), private key and CA bundle. The node acts as both TLS client and server. |
| `[local]` | optional table | Unix control socket. At least one service must use `uid` when present. |
| `[[peer]]` | 0–256 tables | One per adjacent node. Required `id` (label), `host` (string, 1–253 bytes), `port` and `pins`. `server_name` is a nonempty string defaulting to `"localhost"`. |
| `[[service]]` | 0–256 tables | Local consumer or origin, each with its own adapter identity. |
| `[[grant]]` | 0–1024 tables | Permissions along directed paths through this node. |

### `[[service]]`

| Field | Type | Rule |
|---|---|---|
| `id` | label | Required local service and lease identity. |
| `tenant`, `kind`, `resource` | labels | Required resource tuple. `kind` is `port`, `vnet`, `exit` or `site`. One local origin per tuple. |
| `pins` or `uid` | string array or uint32 | Choose exactly one authentication method. A UID must be unique among local services and below 4294967295. |
| `bind`, `routes` | port and grant ID array | Consumer only, both required. Try 1–8 routes in order. Each path must start here and match the service tuple. The port must be unique among local binds and the mesh listener. |
| `target` | port | Required for `port`, `vnet` and `exit` origins. Must differ from the mesh listener and every local bind. |
| `file` | path | Required for a `site` origin. One nonempty object up to 1 MiB. |
| `[service.delivery]` | optional table | Only for origins with `target`. |

Choose either `bind` with `routes` or an origin with `file` or `target`. Both `bind` and `target` are fixed **IPv4 loopback** ports. A local client that reaches the data listener uses the consumer's authorization without presenting an adapter identity. Restrict access to these ports and keep application authentication enabled.

## Adapter identity

**TLS.** The [node listener](../../apps/tauedge/mesh.cpp#L495) requires TLS 1.3, ALPN `tau-edge/1`, a verified chain and a pinned leaf. Callers check the server name. Each `pins` array holds one or two 64-character lowercase SHA-256 hex digests of **whole DER leaf certificates**. This differs from [cluster SPKI fingerprints](cluster.md). A node cannot register its own certificate or assign a fingerprint twice.

In the [adapter TOML](../../apps/tauedge/mesh_policy.cpp#L62) provide `cert`, `key` and `ca` paths for the service, the local mesh `port`, its `pins` and optional `server_name` (default `"localhost"`). The service entry on the node pins the **adapter**. The adapter pins the **node**. Only a loopback connection can use a service certificate for control. A peer certificate identifies another node.

**Unix socket.** On systems supporting peer credentials, set `socket` under `[local]` on the node, map `uid` to the adapter's OS account and omit its service pins. The [socket adapter](../MESH.md#本机-unix-套接字) uses `socket` (path) and `server_uid` (uint32 below 4294967295, the **broker's** UID). Omit TLS paths, pins and port. The optional legacy `program` string on either socket table is ignored. Use a private directory without group or other write permission. There is no fallback to TCP. Processes sharing a UID share its authority. Identity failure closes the request. Only local control uses the socket.

## Grant rules

Every `[[grant]]` needs a unique `id`, the three resource labels, `path` (array of 2–5 distinct node labels), `actions` (1–6 strings) and `expires` (positive int64 Unix seconds). A positive past deadline can pass `check`. It fails at use time. Keep node clocks synchronized.

| Kind | Two-node actions | Data path |
|---|---|---|
| `site` | `read`, `monitor`, `invalidate` | A fixed object, served by the consumer on `GET /`. |
| `port` | `connect`, `monitor`, `write` | One TCP hop to the declared PORT service. |
| `exit` | `connect`, `monitor`, `write` | One TCP hop to a WAVE proxy. WAVE owns the exit policy. |
| `vnet` | `connect`, `monitor`, `write` | One TCP hop to a WAVE VNet listener. WAVE authenticates devices. |

**Direction.** Register the path on every node along it. Each node needs its adjacent peers. The last node needs a local origin for the tuple. [Dispatch](../../apps/tauedge/mesh.cpp#L331) checks the caller against the preceding hop and compares grant ID, resource tuple, ordered path, parent and network strings. Each node checks its own actions and expiry. Only a call allowed at every hop succeeds. `monitor` and `connect` are independent permissions.

**Delegation.** Only `site` allows paths longer than two nodes and only for `read` and `monitor`. Set `parent` (grant ID) on the child path. For `["west","hub","east"]`, register the full grant everywhere. Both hub and east also need the parent grant for `["hub","east"]`. The [parent check](../../apps/tauedge/mesh_policy.cpp#L226) requires the same resource, all child actions and an expiry at least as late. Apply the same rule recursively. Two-node grants omit `parent`. Separate direct grants never combine automatically.

**VNet.** Only `vnet` requires `source_net` and `destination_net` (CIDR strings). Use network addresses with nonzero prefix lengths and one address family. The first node owns the source prefix and the last owns the destination. Within a tenant, [overlap](../../apps/tauedge/mesh_policy.cpp#L200) is allowed only for identical prefixes with the same owner. EDGE checks declarations. Configure device and subnet access separately in WAVE.

## Lease lifetime

For a new service with no prior version, run the following for each adapter in its own directory. The example uses a 120-second manual lease. Replace version 1 with a value above the `version` reported by `status` when reusing a service.

```sh
tauedge mesh status -c adapter.toml
tauedge mesh publish -c adapter.toml --version 1 --until "$(( $(date +%s) + 120 ))"
tauedge mesh status -c adapter.toml
```

Then from the consumer directory use the grant ID for this example.

```sh
tauedge mesh discover -c adapter.toml
tauedge mesh monitor -c adapter.toml --route home
```

- [Manual updates](../../apps/tauedge/mesh.cpp#L412) require `now < until ≤ now + 300` for publication. An exact repeat with the same version, policy revision and still-valid deadline is idempotent. Extending a lease or withdrawing it requires a higher version. A withdrawn service retains its counter.
- [Automatic renewal](../../apps/tauedge/mesh.cpp#L673) requires no active lease. `maintain` checks a positive PID up to 2147483647, publishes for 30 seconds, renews about every 10 seconds and attempts withdrawal on orderly stop or process exit. On a crash the last deadline still applies. Use one owner per lease. PID existence alone cannot verify readiness or prevent PID reuse.
- [Discovery](../../apps/tauedge/mesh.cpp#L444) needs an active local consumer lease. Probes have a 5-second deadline. Missing `monitor` permission, expired leases and failed probes remove routes from the result. A successful `monitor` checks the origin lease and, for `site`, file readability. It does not dial a TCP target.
- Pass a previous `stamp` back to the same command with `--since`. On `unchanged = true`, keep the route set and refresh the deadline. Otherwise replace the whole set, including an empty array. Discovery bounds `until` by the local lease and all returned routes. A single `monitor` reports the origin lease limited by grant expiries. Its stamp covers origin policy, lease version and object version. A file edit alone can change the object hash without changing that stamp.

## Data and failure boundaries

[Ingress](../../apps/tauedge/mesh.cpp#L525) tries `routes` in configuration order. It can try another authorized route during setup. Once delivery starts, it will not replay data to a backup. There is no automatic direct connection around mesh.

| Case | Behavior |
|---|---|
| TCP | When all routes fail the connection closes. [Framing](../../apps/tauedge/mesh.cpp#L148) supports independent half-closes, chunks up to 64 KiB and a 30-second write deadline. |
| Revocation | Both stream endpoints [recheck](../../apps/tauedge/mesh.cpp#L218) lease, grant expiry and service generation every 250 ms. A withdrawal or republish after expiry invalidates previous streams. A timely renewal preserves them. |
| Site | Send `GET / HTTP/1.1` or `GET / HTTP/1.0` with a complete header within 4 seconds. A different request line gives 400. No usable route gives 503. Success returns 200 with `application/octet-stream`, `no-store` and connection close. |
| Cache | Each forwarding node [keeps up to 32 route entries](../../apps/tauedge/mesh.cpp#L344). Even a hit requires upstream confirmation of the tag and a matching SHA-256 digest. A disconnected origin cannot be served from stale cache. |
| Load | Up to 256 simultaneous accepted handlers across listeners. Excess connections close. Headers are limited to 8192 bytes. The server's TLS handshake deadline is 4 seconds, the usual peer RPC deadline is 8 seconds and an adapter exchange allows 11 seconds. |

## Local delivery

An origin adapter may request a local change for its own active service. A consumer needs an active lease and a route explicitly permitting `write` or `invalidate` at both endpoints. `invalidate` advances the origin's object counter without sending a file. The next read revalidates the object.

For `write`, define [`[service.delivery]`](../MESH.md#交付本机预先审核的配置) immediately under the origin service. All fields are required strings.

| Field | Meaning |
|---|---|
| `config` | Local EDGE manifest containing exactly one matching `[[delivery]]` entry for the program and instance. |
| `bin_dir` | Directory holding the validator executable `tau<program>`. |
| `directory` | Local source and destination directory. The manifest's `source` must be a filename only. |
| `program` | `port-server` or `port-client` for `port`, `wave` for `vnet` or `exit`. |
| `instance` | Instance label used in the manifest and filename. |

The requester selects a version. [Staging](../../apps/tauedge/mesh_delivery.cpp#L137) reads up to 4 MiB of local source and requires the exact manifest revision. For new content it calls the service's `check -c` on a temporary file, rechecks the bytes and authorization, then atomically publishes `tauedge-<program>-<instance>.managed.toml`. The [stage deadline](../../apps/tauedge/mesh.cpp#L256) is 6 seconds. Identical bytes can return immediately. Changes require a higher version and the correct managed header. `validated-and-staged` acknowledges local placement only. Confirm activation separately in PORT or WAVE.

## Recovery and diagnostics

Each node owns its directory, `mesh.lock` and [`mesh.state`](../../apps/tauedge/mesh_policy.cpp#L252). The ledger records node, policy revision, fingerprint, and per-service lease and object counters. It is atomically replaced and limited to 8 MiB. Keep this history when restoring service.

| Symptom | Next check |
|---|---|
| `check` passes, `serve` fails | Inspect port conflicts, socket ownership, an existing process holding the lock and the state ledger. A legacy `mesh.sqlite3` without a ledger needs [offline migration](../../scripts/migrate_mesh.py). Stop old processes, back up the directory, run `python3 -I scripts/migrate_mesh.py west` once for directory `west` and raise the policy revision. |
| `stale or conflicting policy` | The fingerprint covers raw TOML and the digests of the CA and certificate files. Even whitespace or certificate renewal can require a higher `revision`. Keep the node ID stable. |
| `status` has a version but is inactive | A policy revision change invalidates old leases while preserving counters. Publish with a higher version. A restart at the same revision can retain an unexpired lease. |
| `another lease is active` | Check the service manager and `status` before starting `maintain`. Wait for expiry or arrange withdrawal by the current owner. |
| `discover` empty or `monitor` works but traffic fails | Check both service leases, clock, route order, exact grant descriptors and each hop's permissions. Verify `read` or `connect` separately and test the actual origin. |
| `mesh operation denied` or closed control connection | Compare adapter and node identities in both directions. Check loopback access or both socket UIDs. [Audit JSON](../../apps/tauedge/mesh.cpp#L205) uses `epoch` for policy revision, `at` for Unix time and `decision` for the event. `allow` records a passed authorization check. A later `unavailable` or `deny` can still follow. |

For certificate rotation, register both fingerprints on verifying peers or adapters, switch the presented certificate, then remove the retired fingerprint. Increase affected node revisions and restart after each policy change. Existing streams close at restart. Re-establish service leases. The [three-node test](../../scripts/e2e_mesh.py) covers delegation, live PORT and WAVE traffic, revocation, migration, restart and failure handling.
