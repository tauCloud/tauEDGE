# Management, policy and accounting

[Reference](README.md) · [简体中文](operations.zh-CN.md) · [Configuration and reload](config.md) · [Local API](../../api/management.yaml) · [Backend API](../../api/openapi.yaml)

Which process owns the data you want? Query **tauEDGE** for gateway listeners and sessions. Query **tauWAVE** for proxy users, devices and quotas enforced there. Enabling tauTIDE adds outbound clients to tauEDGE. It does not move tauWAVE's proxy listeners into the gateway. Give each process a distinct node ID, keys, management port and ledger. Counting the same flow at both processes doubles the reported traffic.

[Configuration](#configuration) · [Local API](#local-api) · [Backend requests](#backend-requests) · [Accounting](#accounting) · [Offline commands](#offline-commands)

## Configuration

All three tables are optional. `[management]` opens a local HTTP/1.1 socket. `[accounting]` persists usage. An enabled `[backend]` requires accounting and initiates outbound requests independently of the management socket.

**Top-level fragment.** This gateway keeps policy local and reports usage to an example backend. Replace the URL and provision separate key files first. For local monitoring alone, keep just `[management]`. Paths in TOML are relative to the file that declares them.

```toml
[management]
listen = "127.0.0.1:19090"
token_file = "admin.token"
read_only_token_file = "monitor.token"
require_operation_id = true

[accounting]
state_file = "usage.json"

[backend]
enabled = true
url = "https://control.example.test/api/v1"
token_file = "node.token"
managed = []
```

### `[management]`

| Field | Type and default | Contract |
| --- | --- | --- |
| `listen` | String, required | TCP on `127.0.0.1:port` or `[::1]:port` only. Port 0 selects a free port printed at startup |
| `token_file` | String, required | Administrator signing key. Grants all operations |
| `read_only_token_file` | String, absent | Separate monitoring key. Readers see session, account and device IDs |
| `require_operation_id` | Boolean, `false` | Set `true` to require a server-issued operation ID on every write |

Each management key file is at most 4096 bytes, with at least 32 bytes remaining after trimming trailing CR/LF. Embedded CR, LF and NUL are invalid. Use independent keys at distinct paths, separate from the backend token and ledger. The listener is plaintext with unsigned responses. Keep it on the trusted host. [Provisioning and rotation](../MANAGEMENT.md#启用与权限)

### `[backend]`

| Field | Type and default | Contract |
| --- | --- | --- |
| `enabled` | Boolean, `false` | `true` starts registration, heartbeat and usage reporting. Requires `[accounting]` |
| `url` | String, required | HTTPS base URL including any API prefix. HTTP is allowed only on numeric `127.0.0.0/8` or `[::1]`. No credentials, query or fragment |
| `token_file` | String, required | One nonempty line after trimming trailing CR/LF, no embedded CR, LF or NUL, at most 4096 bytes |
| `ca_file` | String, absent | HTTPS only. PEM bundle up to 1 MiB replaces system roots |
| `managed` | String array, `[]` | Distinct entries from `users`, `limits`, `routes`. Empty keeps local policy and skips policy downloads |
| `sync_interval` | Duration string, `"60s"` | Registration as needed, policy polling and heartbeat |
| `report_interval` | Duration string, `"60s"` | Independent traffic reporting loop |

Even a disabled table needs a URL with an HTTP(S) scheme and a token path. When enabled, use a `node.id` of ASCII letters, digits or `-._~`, excluding `.` and `..`. `check` reads the configured token and CA locally. It does not test backend availability.

### `[accounting]`

| Field | Type and default | Contract |
| --- | --- | --- |
| `state_file` | String, required | Exclusive ledger path. Keep its adjacent `.lock` file. Node ID must fit in 255 bytes |
| `checkpoint_interval` | Duration string, `"10s"` | Time between periodic usage checkpoints |
| `billing_period` | Unsigned 64-bit integer, `0` | Zero means lifetime totals. A positive value identifies a node-wide period selected at startup |

All three intervals accept positive durations up to 365 days. Combine integer `ms`, `s`, `m` or `h` units, for example `"1m30s"`.

**Restart or reload?** Restart to change management settings, active accounting, backend configuration or a ledger-bound node ID. A ledger remains bound to its node. Replacing management keys at the same paths supports a local reload. Invalid replacements leave both old keys active. Backend policy refresh does not rotate management keys.

## Local API

All paths below follow `/api/v1/`. Sign every request, including metrics. Supply exactly one each of `X-Tau-Timestamp` (Unix seconds within 30 s), `X-Tau-Nonce` (16 fresh random bytes in lowercase hex) and `X-Tau-Signature` (HMAC-SHA256 in lowercase hex). The signature covers the uppercase method, exact path with query, timestamp, nonce and lowercase hex SHA-256 of the raw body, joined with LF and no final LF. See the [signing example](../MANAGEMENT.md#python-标准库示例) and [contract](../../api/management.yaml).

| Method and path | Permission | Result |
| --- | --- | --- |
| `GET status` | Both | 200, revisions, runtime generation, backend health, billing period and process totals |
| `GET metrics` | Both | 200, Prometheus text. See [site and origin metrics](../MANAGEMENT.md#站点与源站指标) |
| `GET listeners` | Both | 200, inbound address, serving state and failures |
| `GET connections` | Both | 200, active sessions, identities, byte counts and cancellation state |
| `GET stats/users` | Both | 200, cumulative mapped usage. Optional `period` restricts results to one period |
| `GET operations/next` | Admin | 200, next `operation_id` |
| `DELETE connections/{id}` | Admin | 204, cancellation requested for a positive decimal session `id`. Use the session ID, never the shared `connection_id`. 404 if unavailable |
| `POST users/kick` | Admin | 200, number newly requested for cancellation. Body `{"account_id":"team","device_id":"phone"}`. Omit `device_id` to cover the account |
| `POST config/reload` | Admin | 202 with `published_revision`, 409 without a configuration source, 422 if rejected |

Only `users/kick` takes a body. Cancellation leaves future admission unchanged. The three lists return `{"total":N,"items":[…]}` with up to 128 entries. Start at `offset=0` and advance by rows read. Each page is a fresh snapshot. Preserve unsigned 64-bit IDs and counters.

**Write retries.** Request `operations/next`, append `?operation_id=<id>` to the write path and sign the entire target. Serialize independent operations. If the response is lost, keep the same ID, method, path and body and sign again with a fresh nonce. The last 64 results are cached in memory. Restart or key rotation invalidates IDs. Check actual state before acting on 409. [Retry semantics](../MANAGEMENT.md#安全重试写操作)

**Errors and limits.** Invalid authentication, clock skew or a repeated nonce yields 401. An authenticated reader attempting an admin operation gets 403. Missing required IDs or invalid parameters yield 400. The listener accepts 16 concurrent connections, one request per connection, 8 KiB of headers and 4 KiB of body. Header, request and send timeouts are each 5 s.

**Confirm a reload.** A 202 accepts a local file read for asynchronous application. Poll `status` until `applied_revision` reaches the returned revision and check for newer publications. `generation` tracks runtime changes. `backend_revision` tracks remote policy independently. `sync_ok` and `reporting_ok` mean no error is currently recorded, even before first contact. `last_report_seq` is the latest traffic receipt committed by this process. [Reload checks](../MANAGEMENT.md#确认重载结果)

## Backend requests

Append the following paths to `backend.url` after removing a final slash. tauEDGE signs the complete path including the configured prefix with its backend key. Each exchange has a 10 s deadline, a 16 KiB response header limit and a 1 MiB response body limit. Redirects are disabled. See [backend integration](../CONTROL.md#后端对接) and [OpenAPI](../../api/openapi.yaml).

| Endpoint | Expected response |
| --- | --- |
| `POST /edge/register` | 2xx. Registration includes node, version, services and listeners. Accept repeated registration |
| `GET /edge/{node}/config` | 200 for a full snapshot. Conditional requests also accept a delta or 304. An ETag, if present, must equal the quoted decimal revision |
| `POST /edge/{node}/status` | 2xx for the heartbeat, including process totals and sync state |
| `POST /edge/{node}/traffic` | 2xx with the exact receipt, e.g. `{"seq":4}`. Commit increments and deduplicate by `(node, seq)` atomically |

A full policy has a positive `revision` and exactly the sections listed in `managed`. `routes` replaces node `[route]`, leaving website `inbound.routes` local. `limits` replaces `[[account]]`. `users` covers proxy listeners in tauWAVE. An tauEDGE gateway has no such listeners, so if delegated the users map must be empty. [Policy scope](../CONTROL.md#托管与生效)

With delegation, startup requires a usable cached policy or a valid online replacement before serving. Later sync failures retain the last applied policy. Reporting runs independently, so traffic retries may arrive before registration. [Offline behavior](../CONTROL.md#离线运行和恢复)

## Accounting

**Why is `stats/users` empty when `status` shows active sessions?** Process totals include sessions without an account. The ledger and traffic reports count only sessions mapped to an account at admission, grouped by `(period, account_id, device_id, inbound_tag, user)`. Gateway traffic alone does not create a tauWAVE user record.

- **Durability.** The node persists one outstanding batch before sending it. An empty, invalid or mismatched receipt leaves that batch pending across restarts. New increments wait until the matching receipt is durable. No delta means no request.
- **Periods.** Set a larger `billing_period` and restart to start a new period. The number never advances with the calendar. Reusing the current value restores usage. Moving backwards or returning to zero fails startup. Prior rows remain available through `GET /api/v1/stats/users?period=202611&offset=0`. [Period changes](../CONTROL.md#切换账期)
- **Capacity.** The ledger holds up to 32 MiB and 16,384 billing identities, including historical rows. Account details and usage are readable in the file. Protect backups as well as the live ledger. Periodic checkpoint failure stops the node. A crash can lose usage since the last successful checkpoint.

## Offline commands

**Stop the owning process first.** Back up the ledger, adjacent lock file, keys and configuration. Commands require exclusive access. Keep the lock file in place. Use the matching process and configuration, `tauedge` for tauEDGE or `tauwave` for tauWAVE. Command-line archive paths are relative to the working directory.

These are **separate command examples**. Substitute real paths and a settled historical period. For a read-only lookup, use `stats/users`.

**[Archive](../CONTROL.md#离线归档并移除旧账期) writes a new file and removes the period from the ledger.** There is no dry run. The running node must previously have committed a later period. With reporting enabled, every selected row must be acknowledged and outside the pending batch. Use a new output file.

```sh
tauedge archive -c node.toml --period 202611 --output history/202611.json
```

**[Restore](../CONTROL.md#离线恢复已归档的账期)** requires an unchanged version 2 archive and its unused receipt in the original ledger. Omit `--dry-run` after checking the preview to commit. A successful restore consumes the receipt and preserves the reporting baseline.

```sh
tauedge restore -c node.toml --input history/202611.json --dry-run
```

**[Migrate](../CONTROL.md#离线换钥与后端迁移)** changes the ledger binding for the same logical backend. Only `backend.url`, `token_file` and `ca_file` may differ. A CA-only change needs no migration. Keep the old token available. The tool updates neither TOML nor remote state.

```sh
tauedge migrate-backend -c node.toml --to next.toml --dry-run
```

For a URL change, restore outstanding archives, settle all traffic and reconcile policy, usage and deduplication records at the destination first. To commit, remove `--dry-run` and pass `--ack-seq N` with the destination's confirmed sequence. The tool checks only the local ledger.

**Source map** · [Fields](../../gateway/runtime/edge/config/config.hpp) · [Validation](../../gateway/runtime/edge/config/config.cpp) · [Management](../../gateway/runtime/edge/node/management.cpp) · [Control loop](../../gateway/runtime/edge/node/control.cpp) · [HTTP client](../../gateway/runtime/edge/backend/client.cpp) · [Ledger](../../gateway/runtime/edge/backend/ledger.cpp) · [CLI](../../gateway/app/main.cpp)
