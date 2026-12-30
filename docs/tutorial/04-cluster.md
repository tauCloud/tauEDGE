# Which server gets the next connection?

[Tutorial](README.md)  /  05  ·  [简体中文](04-cluster.zh-CN.md)  ·  [Documentation](../README.md)

The warehouse is moving its TCP service from port 8080 to 8081. The scanners must keep using the same address. You update the gateway's `target` and leave `listen` alone. Can you switch the next warehouse as soon as the file arrives?

Imagine finding these three observations on the first gateway.

| Evidence | What you know |
|---|---|
| `installed` | The watcher wrote the new TOML to disk. The running gateway might still use 8080. |
| `applied` for this revision | The gateway accepted the file. The service on 8081 could still be down. |
| A **new** connection returns the reply unique to 8081 | A real request reached the new service and came back. |

Use the matching receipt to gate the next batch. Test the actual service as well. An existing TCP session can still be talking to the old server.

## How does the center know which file was applied?

![The watcher checks a majority, installs the file, then reports the digest that the gateway acknowledged.](../diagrams/cluster.svg)

With three centers, `cluster watch` checks that at least two agree on the leader and snapshot digest. The leader supplies the file. After applying it, `tauedge run` writes the digest to a local `.applied` file. The watcher checks that the digest matches before reporting back. An old receipt on disk cannot confirm a new file.

## Watch a real switch

Stop the other examples. From the repository root, use the [gateway from setup](build.md), Python and the OpenSSL CLI. The [lab](../../scripts/e2e_cluster.py) creates and removes temporary certificates, directories and processes.

```sh
python3 -I -B scripts/e2e_cluster.py --edge "$EDGE"
```

Look for five `PASS` lines and exit code 0. Two checks answer the warehouse question directly.

- `stale receipts` leaves the old digest in place. The center sees installation and waits for a matching digest.
- `switched its origin` uses one center and two real TCP services on dynamically assigned ports. The script connects through the same listener before and after the change and sends `ping`. Each service replies with its own port number.

The other checks cover election, replication and batched rollout. A deliberate restart-only change can log `restart required`. On a live node stuck at `installed`, check that log and the managed file path. To roll back, publish the old contents with a **higher revision**. See [manual setup](../CLUSTER.md#单中心).

[Fields and limits](../reference/cluster.md)

---

← [Website and proxies on one port](shared.md)  ·  [Architecture and deployment](../ARCHITECTURE.md) →
