# Gateway implementation map

[简体中文](README.zh-CN.md) · [Technical reference](../docs/reference/README.md) · [Architecture](../docs/ARCHITECTURE.md)

The default `tauedge` executable builds from this repository. This directory contains gateway validation, listeners, node adapters and tests. The rest of the host is under [gateway/](../gateway/README.md). Its runtime was extracted from tauWAVE and is maintained here. Updating a tauWAVE checkout does not change the running gateway.

## Trace a request in the source

| Question | Start here |
|---|---|
| Which command reads the file? | [CLI dispatch](../apps/tauedge/main.cpp) handles cluster, mesh and deliveries. [Gateway CLI](../gateway/app/main.cpp) owns check, run and offline ledger commands. |
| Is this field legal on this build? | [Schema](../gateway/runtime/edge/config/config.hpp), [profile checks](../gateway/runtime/edge/config/config.cpp) and [gateway checks](config/gateway.cpp). A schema entry alone does not imply support. |
| Which site or origin wins? | [HTTP dispatch](services/gateway/reverse_proxy.cpp), [TLS passthrough](services/gateway/tls_passthrough.cpp), [file and protocol listeners](services/gateway/web_listener.cpp), [asset cache](services/gateway/asset_cache.cpp). |
| Where does a forwarded session go? | [TCP](services/gateway/tcp.cpp) and [UDP](services/gateway/udp.cpp) use [upstream selection](services/gateway/upstream.cpp). The [router](../gateway/runtime/edge/route/router.cpp) selects the outbound. |
| How does a change take effect? | [Source merge](../gateway/runtime/edge/config/sources.cpp), [watch](../gateway/runtime/edge/config/reload.cpp), [node application](../gateway/runtime/edge/node/node.cpp), [gateway updates](node/gateway_update.inc). |
| Which node is authorized? | [Cluster](../apps/tauedge/cluster.cpp), [snapshot files](../apps/tauedge/cluster_files.cpp), [mesh](../apps/tauedge/mesh.cpp) and [grant validation](../apps/tauedge/mesh_policy.cpp). |

## Tests

[The build definition](xmake.lua) lists the suites compiled into `tauedge_core_tests`. Start with [gateway profile](tests/gateway_profile_tests.cpp), [publishing reloads](tests/publishing_reload_tests.cpp) and [capacity](tests/gateway_capacity_tests.cpp). Verify process boundaries with [shared ports](../scripts/e2e_site_gateway.py), [cluster](../scripts/e2e_cluster.py) and [mesh](../scripts/e2e_mesh.py).

[Archived combined runtime notes](legacy.md) cover historical builds. Use the [current component guide](../docs/COMPONENTS.md) for separate tauWAVE proxy/VPN and tauPORT tunnel processes.
