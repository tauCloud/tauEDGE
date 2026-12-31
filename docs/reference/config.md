# CLI, configuration files and reloads

[简体中文](config.zh-CN.md) · [Reference](README.md) · [Docs](../README.md) · [Home](../../README.md)

Use the binary that will run the service for validation. Commands below are independent. Substitute the paths on your host.

```sh
tauedge --features
tauedge check -c examples/tutorial/shop.toml
tauedge check -c examples/tutorial/shop.toml --dump
tauedge deliveries -c examples/tutorial/shop.toml
tauedge run -c examples/tutorial/shop.toml
```

| Command | Contract |
|---|---|
| `--features` | `tauedge gateway` is the default profile. A build with `--tide=y` adds protocol clients. Check capabilities separately from `--version`. |
| `check -c FILE` | Load the main TOML and drop-ins, validate references and build support. Errors identify the source and field. Success does not reserve ports or establish upstream connections. |
| `check … --dump` | Print merged TOML with resolved file paths. Treat output as sensitive because credentials may be inline. |
| `deliveries -c FILE` | Return local service references as JSON, or `[]` for the example. Reading this list starts no services. |
| `run -c FILE` | Run in the foreground, watch configuration changes and stop on termination. |
| `cluster` / `mesh` | [Configuration rollout](cluster.md) and [service discovery](mesh.md) have their own commands and file schemas. |
| `archive` / `restore` / `migrate-backend` | [Offline ledger operations](operations.md) require their own arguments. |

## How files merge

The loader reads `FILE` first, then non-hidden `conf.d/*.toml` in native filename order beside it. Top-level arrays of tables append. A single table such as `[route]` belongs to one file, including its nested `[[route.rules]]`. Repeating it across two files fails validation. Paths to certificates, static roots and key files resolve from the file declaring them.

For example, a file named `conf.d/20-reports.toml` can add this listener to [shop.toml](../../examples/tutorial/shop.toml). Its document root would be `conf.d/reports`. Every main file in that directory would pick up this drop-in. Isolate unrelated services in separate directories.

```toml
[[inbound]]
tag = "reports"
type = "reverse_proxy"
listen = "127.0.0.1:18082"
files = { root = "reports" }
```

## Gateway fields

| Key | Type and default | Constraints |
|---|---|---|
| `node.id` | required string | Nonempty node identity. Keep stable when accounting is active. |
| `node.services` | string array | Use `["gateway"]`. Without it legacy `roles` must be present and services are inferred. Naming `proxy` cannot add a proxy server. |
| `node.dual_stack` | boolean, `true` | Wildcard listeners can cover both IP families. Override per listener or bind a numeric loopback address explicitly. |
| `node.region` | string, empty | At most 128 bytes, no control characters. |
| `node.proxy_workers` | optional integer | 1–32. Values above 1 require POSIX. |
| `log.level` | string, `info` | `debug`, `info`, `warn` or `error`. |
| `[[inbound]]` | table array | Unique `tag`, `type` and numeric `listen` address. See [web](web.md) and [stream forwarding](forwarding.md). |
| `[[outbound]]`, `[route]`, `[dns]` | optional | Without an outbound tauEDGE supplies `direct`. See [session routing](routing.md). |
| `[[delivery]]` | optional array | Unique `service` + `instance`, positive integer `revision`, simple `source` filename ending in `.toml`. Service is `wave`, `port-client` or `port-server`. [Delivery steps](../COMPONENTS.md#本机配置交付). |

## Applying a change

Unknown keys are errors. Write a complete file and replace it atomically. File watch or SIGHUP on POSIX requests a reload. Check for `configuration applied` in the log or [query status](operations.md). A successful parse and a published revision alone do not confirm activation.

A target-only edit preserves existing TCP sessions and UDP mappings. Changing `node.dual_stack`, `node.proxy_workers` or the management listener requires a restart. A rejected edit leaves the running generation in use. Correct the file before restarting.

[CLI](../../gateway/app/main.cpp) · [TOML](../../gateway/runtime/edge/config/config.hpp) · [Merge / 合并](../../gateway/runtime/edge/config/sources.cpp) · [Reload / 重载](../../gateway/runtime/edge/node/node.cpp)
