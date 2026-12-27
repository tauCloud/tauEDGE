#pragma once

// Helpers shared by the validate() parts in edge/config/*.cpp. Not part of the API.

#include <algorithm>
#include <cstddef>
#include <format>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <edge/config/config.hpp>

namespace tau::edge::config::detail
{
template <std::size_t N>
bool contains(const std::string_view (&set)[N], std::string_view value)
{
    return std::ranges::find(set, value) != std::end(set);
}

template <std::size_t N>
std::string join(const std::string_view (&set)[N])
{
    std::string out;
    for (auto item : set)
    {
        if (!out.empty())
        {
            out += ", ";
        }
        out += item;
    }
    return out;
}

/// Reports `value` at `path` unless parse_duration() accepts it.
void check_duration(std::vector<problem>& out, std::string path, std::string_view value);

/// Only a literal loopback HTTP listener can receive requests from a shared Hysteria 2 socket.
[[nodiscard]] bool valid_http3_gateway(std::string_view authority);

/// A service required by a configured inbound, upstream or outbound, unless service selection is implicit.
void require_service(std::vector<problem>& out, const node_config& node, std::string path, std::string_view service);
/// Gateway destinations, upstream groups, active probes and the listeners that use them.
void check_gateway(std::vector<problem>& out, const edge_config& config);

/// Reports every entry of `values` at `path[i]` that is not an IP prefix (a bare address is a host prefix).
void check_prefix_list(
    std::vector<problem>& out,
    const std::string& path,
    const std::optional<std::vector<std::string>>& values
);

/// Reverse TCP endpoint and handoff addresses, service tags and role-specific fields.
void check_ikev2(std::vector<problem>& out, const ikev2_config& settings);
/// The outbound checks beyond the direct outbound's: per-type fields, servers, groups, detours and their cycles.
void check_outbounds(std::vector<problem>& out, const edge_config& config);
/// [route]: rules (conditions, actions, references) and the defaults.
void check_route(std::vector<problem>& out, const edge_config& config);
/// [dns]: servers, resolvers, rules and references.
void check_dns(std::vector<problem>& out, const edge_config& config);
/// The proxy-inbound fields of a mixed/socks/http inbound (users, udp, handshake_timeout) and the sniff fields of
/// any inbound.
void check_proxy_inbound(std::vector<problem>& out, const std::string& path, const inbound_config& inbound);
/// Protocol field ownership and reverse_proxy TLS settings, checked even in gateway-only builds.
void check_inbound_fields(std::vector<problem>& out, const std::string& path, const inbound_config& inbound);
/// Certificate and private key sources for TLS termination.
void check_server_tls(std::vector<problem>& out, const std::string& path, const inbound_tls_config& tls);
/// Per-protocol fields of the anytls, vless and hysteria2 inbounds.
inline constexpr std::string_view protocol_inbound_types[] = {"anytls", "vless", "hysteria2"};
void check_protocol_inbound(
    std::vector<problem>& out,
    const std::string& path,
    const inbound_config& inbound,
    bool delegated
);
/// The per-type fields of an outbound that reaches a server (socks, http, anytls, vless, hysteria2) beyond the server
/// and detour: TLS, credentials, packet encoding, session pool, obfuscation, port hopping.
void check_protocol_outbound(std::vector<problem>& out, const std::string& path, const outbound_config& outbound);
/// Proxy protocols supported in both directions: socks, http, anytls, vless, hysteria2.
[[nodiscard]] bool is_proxy_protocol(std::string_view type) noexcept;
/// Whether any of the declared outbounds reaches a proxy server.
[[nodiscard]] bool has_proxy_egress(const edge_config& config);
} // namespace tau::edge::config::detail
