# tauEDGE 0.1.0 Beta 1 candidate

This is an unreleased development build. Identify it by the Git commit in the gateway manifest. The CLI still reports the [Alpha 5 preview version](../../RELEASE_NOTES.md).

## Changes since Alpha 4

- The default gateway builds without FIN, TIDE, PORT or WAVE. It serves websites, reverse proxies and TCP/UDP forwarding. Optional [TIDE builds](../COMPONENTS.md) add AnyTLS, VLESS, Vision, REALITY and Hysteria 2 outbound support. WAVE and PORT keep their own processes and configurations.
- A [configuration center](../CLUSTER.md) can replicate snapshots, stage a rollout and distinguish installation from successful application. A new application marker wakes the watcher early. Existing majority, lease and revision checks still apply.
- The [native mesh](../MESH.md) supports scoped service sharing and revocation. Start with explicit peer grants. Fixed origins and separate UDP listeners remain supported.
- Cold UDP sessions can temporarily borrow queue capacity while the outbound connection opens. [Qualification results](../QUALIFICATION.md) separate the effects of deliberately injected loss from delivery on the other links.

## Known limitation

Sustained small messages on a bidirectional grpc-go stream with default dynamic windows can encounter a stream reset. The [loopback test](../WEB.md#grpc-持续回显) tracks this separately from mixed payloads and fixed windows.

## Upgrade and rollback

Keep the old executable and configuration together. Verify the extracted [gateway archive](../DEPLOY.md#候选构建核对) against the corresponding Git checkout. Run `tauedge --features` and `tauedge check -c edge.toml` before switching. The default binary reports `tauedge gateway`. Restore a compatible configuration before rolling back. The deployment script covers Linux and macOS. Windows requires a separate installation procedure.

[components.lock](../../deps/components.lock) identifies the registry and each optional source package by full Git commit. Use the matching source notices when distributing optional builds. PACE is pinned to 1.4.1.

## Validation scope

The [previous link matrix](https://github.com/tauCloud/tauEDGE/actions/runs/52476750135) and [independent report](https://github.com/tauCloud/tauEDGE/actions/runs/52491459506) cover commit `56e83ea`. Verify the candidate against its own [archive and endurance reports](../QUALIFICATION.md#同一候选的持续负载). Recovery tests used separate Linux virtual machines and ext4 disks. Physical power loss and site outages remain untested. Each hosted endurance segment starts fresh processes. The [release checklist](../PLAN.md#发布前剩余检查) tracks continuous operation and final interoperability separately.
