# Follow a configuration rollout

[Tutorial](README.md)  /  04  ·  [简体中文](04-cluster.zh-CN.md)  ·  [Documentation](../README.md)

Imagine moving the API to another server. Writing a new address to disk shows that the node received the file. How do you know the running gateway actually switched?

![The watcher checks a majority and installs a file. The gateway confirms application and the watcher reports the matching digest.](../diagrams/cluster.svg)

## Run a disposable cluster

Stop the previous examples first. In terminal A use the executable from [setup](README.md). The [exercise](../../scripts/e2e_cluster.py) creates temporary identities, loopback processes and separate test directories. It needs Python and the `openssl` command. The deployed gateway needs neither tool to run these cluster commands.

```sh
python3 -I -B scripts/e2e_cluster.py --edge "$EDGE"
```

Expect five `PASS` lines and exit code 0. The command can be quiet during elections. These checks run separate scenarios. Flags such as `--vpn` and `--tide` select different exercises.

| Look for | What it establishes |
|---|---|
| `election` | The branch can recover after a leader stops. |
| `resumable replication` | A replacement leader can recover a snapshot. A minority cannot publish alone. |
| `batched rollout` | Later nodes can wait for the first batch to apply a change. |
| `stale receipts` | A receipt for the previous file cannot advance the new revision. |
| `switched its origin` | The running gateway sends a new connection to the updated destination. |

## Read the receipt

In a three-center setup, the watcher checks that a majority agrees on the active center and snapshot digest. Only the active center supplies file contents. `installed` means the watcher wrote the managed TOML. After the gateway applies it, the gateway writes a local `.applied` file. The watcher compares the digest before reporting application to the center.

When installation succeeds but application is pending, inspect the gateway log and the managed path. Some changes require a restart. For rollback, publish the previous content under a **higher revision**. Preserve the managed file so the branch remembers its current revision.

The exercise cleans up its temporary directories and child processes. To reproduce the steps manually, follow [the single-center example](../CLUSTER.md#单中心) and then add two centers. See [mesh](../MESH.md) when the goal is to discover or share a service.

---

← [Forward TCP and UDP](03-forwarding.md)  ·  [Architecture and deployment](../ARCHITECTURE.md) →
