# Deploy and operate a configuration cluster

[简体中文](CLUSTER.zh-CN.md) · [Documentation](README.md) · [Try it locally](tutorial/cluster.md) · [Fields, status and troubleshooting](reference/cluster.md)

This guide covers setting up centers, publishing a change, staging a rollout and rotating keys. Field defaults, `status` output, election timing and error messages live in the [technical reference](reference/cluster.md).

[One center](#set-up-one-center) · [Publish](#publish-a-change) · [More centers](#run-three-or-five-centers) · [Staged rollout](#replicate-and-stage-a-rollout) · [Key rotation](#rotate-keys) · [VPNs and relays](#reach-centers-through-a-vpn-or-relay)

![The branch checks versions with the centers. After the gateway applies a file, the watcher reports a receipt.](diagrams/cluster.svg)

The default `tauedge` build covers every role. A center runs `cluster serve`. A branch runs `cluster watch` and `run` as separate processes and only needs outbound connections. The cluster delivers tauEDGE gateway configuration. tauPORT and tauWAVE keep managing their own files.

## Set up one center

This example runs on loopback with a center named `a` and a branch named `west`.

**1. Prepare certificates.** Use a distinct key per identity and keep each private key with its owner. Issue `a.pem` for DNS name `localhost` with server and client authentication, and `west.pem` for client authentication. Put `ca.pem`, `a.pem` and `west.pem` beside each cluster file.

**2. Write `center.toml` on the center.**

```toml
cluster = "demo"
node = "a"
ca = "ca.pem"
certificate = "a.pem"
key = "a.key"
bind = "127.0.0.1"

[[centers]]
id = "a"
host = "127.0.0.1"
port = 9443
server_name = "localhost"
certificate = "a.pem"

[[publish]]
node = "west"
certificate = "west.pem"
source = "west.snapshot"
```

**3. Write `west.snapshot` on the center.** This is the complete gateway TOML for `west`. The first line names the cluster, branch and revision. Its loopback addresses refer to the branch machine.

```toml
# tauedge demo west 1
[node]
id = "west"
services = ["gateway"]

[[inbound]]
tag = "web"
type = "tcp"
listen = "127.0.0.1:18080"
target = "127.0.0.1:8080"
```

**4. Write `branch.toml` on the branch.** Create a `managed/` directory beside it that only the service user can write. Keep `conf.d` fragments out of it.

```toml
cluster = "demo"
node = "west"
ca = "ca.pem"
certificate = "west.pem"
key = "west.key"
output = "managed/west.managed.toml"

[[centers]]
id = "a"
host = "127.0.0.1"
port = 9443
server_name = "localhost"
certificate = "a.pem"
```

**5. Start the center.**

```sh
tauedge cluster check -c center.toml
tauedge cluster serve -c center.toml
```

**6. Pull once on the branch to create the managed file.**

```sh
tauedge cluster check -c branch.toml
tauedge cluster sync -c branch.toml
```

**7. Keep the watcher and the gateway running on the branch.**

```sh
tauedge cluster watch -c branch.toml
```

```sh
tauedge run -c managed/west.managed.toml
```

For separate machines, change `bind` on the center and the `host` and `server_name` in every `[[centers]]` entry. A center can set listeners, routes and file references on its branches. Give access only to operators who should have that authority.

## Publish a change

These steps move new connections on `west` from 8080 to 8081.

1. Confirm on the branch that the service on 8081 answers directly.
2. Copy the full snapshot to a temporary file in the source directory. Change the first line to `# tauedge demo west 2` and `target` to `"127.0.0.1:8081"`. Keep `listen` unchanged. Rename the completed file over `west.snapshot`. The center needs no restart.
3. Check both ends. Wait for revision 2 with the same hash and `applied` set to `true`.

   ```sh
   tauedge cluster status -c branch.toml
   tauedge cluster status -c center.toml
   ```

4. Open a **new** connection to 18080 and verify the reply comes from 8081. An existing session may still reach 8080.

`installed` means the file was written. `applied` means the gateway accepted that configuration at some point. Neither replaces the service check in step 4. If `applied` does not change, look for `restart required` in the gateway log, then use the [troubleshooting table](reference/cluster.md#troubleshooting).

**A rollback also needs a higher revision.** Publish the old content again as revision 3. Keep the managed file on the branch. Deleting it loses the local revision history.

## Run three or five centers

A cluster has 1, 3 or 5 centers. With two, losing either one would leave no majority.

- List the same `[[centers]]` in the same order on every participant. Centers list themselves too.
- Run one instance per identity. Never clone a live virtual machine that holds a private key.
- Configure the same `[[publish]]` identities, batches and replication policy on every center.
- Without replication, use your deployment tool to place byte-identical snapshots on all centers. Updating standbys before the leader shortens the change window.

Branches that lose the majority keep their current configuration and install nothing new. Adding, removing or reordering centers requires stopping the whole cluster and redeploying it together.

Rehearse a network partition, a certificate rotation and a center restart before going across machines. When upgrading the program, upgrade centers first, then branches. Enable replication and batches once all of them are upgraded.

## Replicate and stage a rollout

With replication you place a snapshot on the **current leader** and the other centers pull it. In this example `west` must accept a new revision before `east` can have it. Use the same `[[publish]]` entries on all centers and give `east` its own identity and snapshot.

```toml
[[publish]]
node = "west"
certificate = "west.pem"
source = "west.snapshot"
replicate = true
batch = 0

[[publish]]
node = "east"
certificate = "east.pem"
source = "east.snapshot"
replicate = true
batch = 1
```

1. Choose one revision number for the release. Bump the first line even on branches without changes. Otherwise later batches keep waiting.
2. Rename each new snapshot into place on the leader. `active a` in a center log marks the start of leadership for `a`.
3. Run `tauedge cluster status -c center.toml` on a center. `east` can fetch the revision after `west` confirms it applied its current snapshot.
4. Check the service after each batch before moving on. A change that needs a gateway restart holds the batch until you restart it.

Never stage an unapproved higher revision on a standby. It reads its local file after taking over. Keep `watch` running on branches so returning centers receive receipts. See [replication and batch rules](reference/cluster.md#replication-and-batch-rules) for the exact conditions.

## Rotate keys

### Centers

Keep the cluster name and the order, IDs and number of centers unchanged. Restart one center at a time. Wait until it has rejoined and its replicas have caught up. With a single center the configuration service is briefly unavailable during a restart.

1. Run `tauedge cluster members` with each node's own cluster file and confirm the output matches. Save the `membership_pin` of the center you are rotating.
2. On every center and branch, add `alternate_certificate = "a-next.pem"` to that center's `[[centers]]` entry. Distribute only the new public leaf certificate. Restart the centers one at a time, then the watchers.
3. On the rotating center, switch the root `certificate` and `key` to the new identity and restart. Confirm that branches still sync and that `status` shows the same revision and hash on all centers.
4. On every node, set `certificate` in that entry to the new leaf, remove `alternate_certificate` and set `membership_pin` to the value from step 1. Restart one at a time.

Keep this `membership_pin` for later rotations. A wrong value puts the node in a different voter set.

### Branches

1. Add `alternate_certificate = "west-next.pem"` to the matching `[[publish]]` entry on each center and restart them one at a time.
2. Switch the branch's `certificate` and `key`, restart `watch` and confirm it can sync.
3. Promptly make the new leaf the `certificate` on all centers and remove the alternate. Replication between centers checks only the primary key.

A renewed certificate with the same key needs none of these steps. Check that its trust chain, usage and names are valid.

## Reach centers through a VPN or relay

By default a node opens mutual TLS directly over TCP. If the network has no direct path, add `[via]` on the side that dials. It only changes how this process reaches the centers and leaves gateway traffic alone. The inner mutual TLS always remains. A failed outer transport has no direct fallback.

**An existing Linux WireGuard interface** works with the default build. Set each center's `host` to its address inside the tunnel and keep the certificate name in `server_name`. For IPsec use `type = "ipsec"` with an existing XFRM interface.

```toml
[via]
type = "wireguard"
bind_interface = "wg0"
```

**A proxy relay** needs a [build with `--tide=y`](COMPONENTS.md#部署组合). The relay must be able to reach every center's `host` and `port`. Set `type` to `anytls`, `vless` or `hysteria2`. Put the credential on a single line and restrict read access to the file.

```toml
[via]
type = "vless"
host = "relay.example.net"
port = 443
server_name = "relay.example.net"
ca = "relay-ca.pem"
secret_file = "relay.uuid"
```

For REALITY, remove `ca` from `[via]` and set the peer's `public_key` and `short_id`. Keep the root-level cluster `ca`. The [`[via]` reference](reference/cluster.md#via) lists each field's constraints.
