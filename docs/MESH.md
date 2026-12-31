# Connect services on two nodes with mesh

[简体中文](MESH.zh-CN.md) · [Documentation](README.md) · [Commands, fields and troubleshooting](reference/mesh.md)

This guide lets a client on one node reach a service on another, then covers revoking access, rotating certificates and delivering configuration. Field constraints, grant checks, lease timing and error messages live in the [technical reference](reference/mesh.md).

[Connect tauPORT](#connect-a-tauport-tunnel) · [Unix sockets](#use-a-unix-socket) · [Sites, exits and VNet](#publish-sites-exits-and-vnets) · [Revoke and change](#revoke-access-and-change-policy) · [Delivery](#deliver-a-prepared-local-configuration) · [Migration](#migrate-from-the-old-distribution-service)

`tauedge mesh serve` carries **application traffic** between nodes. Grants decide who may follow which path. Leases say a service is currently available. To distribute gateway configuration, use a [configuration cluster](CLUSTER.md) instead. You also don't need mesh when the origin has a fixed address the gateway can reach.

```text
west                                                     east
PORT client → 127.0.0.1:28443 → EDGE ═══ mTLS ═══ EDGE → 127.0.0.1:18443 → PORT server
```

The default `tauedge` build includes mesh. Mesh, the gateway and tauPORT or tauWAVE are separate processes with their own configuration and credentials.

## Connect a tauPORT tunnel

In this example a tauPORT client on `west` reaches a tauPORT server on `east` through mesh.

**1. Prepare certificates.** Use a dedicated CA and issue four certificates, each with its own key.

| Certificate | Purpose | Requirements |
|---|---|---|
| `east.pem`, `west.pem` | The nodes authenticate each other | Server and client authentication, DNS name matching `server_name` |
| `server-adapter.pem`, `client-adapter.pem` | A local service announces leases to its own node | Client authentication |

Compute each leaf fingerprint where the certificate was issued and pass it on through a trusted channel. Use the values in place of the placeholders below.

```sh
openssl x509 -in east.pem -outform der | openssl dgst -sha256
```

**2. Write `east/mesh.toml` on `east`.** Give each node its own private directory. `target` is the local port of the tauPORT server.

```toml
node = "east"
revision = 1
listen = "0.0.0.0"
port = 19443
ca = "ca.pem"
cert = "east.pem"
key = "east.key"

[[peer]]
id = "west"
host = "west.example.net"
server_name = "west.example.net"
port = 19443
pins = ["<west-cert-sha256>"]

[[service]]
id = "port-server"
pins = ["<server-adapter-cert-sha256>"]
tenant = "team"
kind = "port"
resource = "home"
target = 18443
```

**3. Write `west/mesh.toml` on `west`.** `bind` is the local entry point for the tauPORT client. `routes` lists grant IDs.

```toml
node = "west"
revision = 1
listen = "0.0.0.0"
port = 19443
ca = "ca.pem"
cert = "west.pem"
key = "west.key"

[[peer]]
id = "east"
host = "east.example.net"
server_name = "east.example.net"
port = 19443
pins = ["<east-cert-sha256>"]

[[service]]
id = "port-client"
pins = ["<client-adapter-cert-sha256>"]
tenant = "team"
kind = "port"
resource = "home"
bind = 28443
routes = ["home"]
```

**4. Append the same grant to both files.** `path` runs from the consumer to the origin. `expires` is in Unix seconds.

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

**5. Write an `adapter.toml` on each side.** This one is for `west`. On `east` use its own `server_name`, node fingerprint and the `server-adapter` certificate.

```toml
port = 19443
ca = "ca.pem"
server_name = "west.example.net"
cert = "client-adapter.pem"
key = "client-adapter.key"
pins = ["<west-cert-sha256>"]
```

**6. Start both nodes.** Let only the named peer reach port 19443 through the firewall and keep connections from `127.0.0.1` open for local adapters. For `west`, run the following.

```sh
tauedge mesh check -c west/mesh.toml
tauedge mesh serve -c west/mesh.toml
```

**7. Start tauPORT.** Set the tauPORT server's `endpoint` on `east` to `127.0.0.1:18443` and the tauPORT client's `endpoint` on `west` to `127.0.0.1:28443`. tauPORT's own certificate checks and tokens still apply. Do not give the client a direct fallback address that bypasses mesh.

**8. Announce leases on both sides.** Let the service manager supply the tauPORT process ID and tie the adapter to the same lifecycle. The adapter withdraws the lease when tauPORT exits.

```sh
tauedge mesh maintain -c west/adapter.toml --pid "$PORT_CLIENT_PID"
```

If your service manager has its own health checks, it can publish manual leases of up to 300 seconds once the service is ready. Renewals and withdrawals need a higher version. Use only one of the two methods per service.

```sh
tauedge mesh publish -c west/adapter.toml --version 1 --until "$(( $(date +%s) + 120 ))"
```

**9. Check from `west`.** `active` should be `true` and `discover` should list `home`.

```sh
tauedge mesh status -c west/adapter.toml
tauedge mesh discover -c west/adapter.toml
tauedge mesh monitor -c west/adapter.toml --route home
```

Finish with a real connection from the tauPORT client. An active lease records what the adapter announced. It does not prove that the service on 18443 works. If the result is empty or traffic fails, use the [troubleshooting table](reference/mesh.md#recovery-and-diagnostics).

## Use a Unix socket

On Linux, macOS or FreeBSD a local adapter can identify itself with its OS account instead of a certificate. Nodes still use mutual TLS between them. Stay with certificates on Windows or when several services under one account need separate identities.

1. Create a directory owned by the service account with mode 0700. Choose a short, unused socket path.
2. Add `[local]` to the node policy and replace that service's `pins` with `uid = 501`, using the adapter's actual UID. Increase `revision` and restart the node.

   ```toml
   [local]
   socket = "/var/run/tauedge/west.sock"
   ```

3. Replace the adapter configuration with these two lines. `server_uid` is the account running the mesh node.

   ```toml
   socket = "/var/run/tauedge/west.sock"
   server_uid = 501
   ```

Every local process with that UID gets the same authority. A mismatched identity or unsupported platform fails the request. It never falls back to TCP.

## Publish sites, exits and VNets

Follow the tauPORT steps with a different `kind`, origin target and set of actions.

| `kind` | Origin | How the consumer uses it |
|---|---|---|
| `site` | `file = "assets/catalog.bin"`, one file up to 1 MiB | Send HTTP `GET /` to `bind` |
| `exit` | `target` is the tauWAVE proxy port | Programs connect to `bind` with their usual tauWAVE login |
| `vnet` | `target` is the tauWAVE VNet port | Point the tauWAVE link's dial address at `bind` and keep the original server name |

**Put a site object behind the gateway.** The site entry point accepts only `GET /`, while the gateway forwards the path unchanged. Give the object its own host name instead of a path prefix such as `/catalog`. If the consumer has `bind = 28080`, add this route to the gateway listener. Set the grant's actions to `["read", "monitor"]`.

```toml
[[inbound.routes]]
host = "catalog.example.org"
target = "127.0.0.1:28080"
```

**Read a site through an intermediate node.** Only `read` and `monitor` on a `site` can take more than one hop. For `["west", "hub", "east"]`, first register the parent grant `["hub", "east"]` on `hub` and `east`. Then register the full path on all three nodes with `parent` set to the parent grant's ID. Two single-hop grants never combine on their own.

**A VNet also needs its networks.** In the grant on both sides, set `source_net = "10.77.1.0/24"` and `destination_net = "10.77.0.0/24"` to the tauWAVE subnets at the start and end of the path. tauEDGE only compares the declared ranges. Authorize accounts, devices and remote networks in tauWAVE.

**Add a backup origin.** A consumer can list several grants in `routes` by priority. The node switches origins only before it delivers data. A stream that has started is never replayed.

Any local process that can reach `bind` uses the consumer's permissions. Keep these ports on trusted hosts or in an isolated network environment. Do not publish management interfaces through mesh.

## Revoke access and change policy

**Take a service offline for a while.** Stop `maintain`, or run `withdraw` on a manual lease with a version above the one shown by `status`. Existing connections close shortly afterwards.

```sh
tauedge mesh withdraw -c east/adapter.toml --version 2
```

**Revoke a grant.** Remove the `[[grant]]` from `mesh.toml` on either side or shorten `expires`. If it is a parent grant, remove the grants that depend on it too. Increase `revision`, run `mesh check` and restart the node.

**Replace a certificate.** Each identity can have up to two registered fingerprints.

1. Add the new fingerprint where the certificate is verified and keep the old one.
2. Switch the certificate and key on the side that presents them.
3. Remove the old fingerprint once connections work.

A reissued certificate has a new fingerprint even with the same key. Every node policy change above needs a higher `revision` and a restart. The restart closes existing connections and invalidates old leases, so announce them again. Keep `mesh.state` in the node directory and never overwrite it with an old backup.

**Update a site object.** After replacing the file, advance the object version at the origin so that consumers verify it again.

```sh
tauedge mesh invalidate -c east/adapter.toml --version 1
```

## Deliver a prepared local configuration

A consumer can ask the origin to stage a tauPORT or tauWAVE configuration that is **already on the origin's machine**. The consumer only picks a version. It cannot name a path, upload content or run a command.

1. On the origin, prepare the manifest, source file and service program as described in [local delivery](COMPONENTS.md#本机配置交付).
2. Add the mapping immediately after the matching `[[service]]` on the origin.

   ```toml
   [service.delivery]
   config = "edge.toml"
   bin_dir = "/usr/local/bin"
   directory = "/etc/tauport/west"
   program = "port-server"
   instance = "west"
   ```

3. Add `"write"` to the grant's `actions` on both sides, increase `revision` and restart the nodes.
4. Request version 7 from the consumer. It must match the version in the origin's manifest.

   ```sh
   tauedge mesh write -c west/adapter.toml --route home --version 7
   ```

`validated-and-staged` means the file passed its check and is in place. The running service still has to reload and confirm it.

## Migrate from the old distribution service

The old Python service stored its state in `mesh.sqlite3`. A new node refuses to start if it finds an unmigrated database. Skip this section for a new node.

1. Stop every old distribution process and adapter and back up the private node directories.
2. Export each node directory once. The script keeps version history, ends old leases and never overwrites existing state.

   ```sh
   python3 -I scripts/migrate_mesh.py west
   ```

3. Increase the policy `revision` and check certificate names.
4. Switch the program on all related nodes, then announce the leases again.
