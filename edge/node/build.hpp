#pragma once

// From the configuration's sections to the option structs of edge/core and edge/route: one function per object,
// so that the mapping is exact and testable on its own. The configuration is expected to be valid (validate());
// values it accepts but a constructor rejects surface as std::invalid_argument here or in the constructor, and
// node::check() reports them with their TOML paths before a node runs.
//
// Where the configuration and the route structs differ, the configuration decides:
// - lists are optional in TOML and plain vectors in the structs (unset is empty);
// - domain_suffix: both use sing-box semantics ("example.com" covers the name and its subdomains, ".example.com"
//   only the subdomains), so entries pass through unchanged; domains are normalized by the matchers;
// - network "tcp"/"udp" become edge::network; logical mode "and"/"or" become logical_mode::all/any;
// - action "hijack-dns" becomes action_type::hijack_dns;
// - route.final unset is the first outbound (the configuration's "default" outbound), never the empty tag;
// - route.resolve_strategy "never" (or unset) turns resolving off; any other strategy turns it on with it;
// - sniff settings of an inbound fall back to [route]'s, then to off / 300 ms.

#include <chrono>
#include <optional>
#include <string>
#include <vector>

#include <edge/config/config.hpp>
#ifndef TAUEDGE_GATEWAY_ONLY
#include <edge/core/inbound/anytls.hpp>
#include <edge/core/inbound/hysteria2.hpp>
#include <edge/core/inbound/proxy_inbound.hpp>
#include <edge/core/inbound/vless.hpp>
#include <edge/core/outbound/anytls.hpp>
#include <edge/core/outbound/http.hpp>
#include <edge/core/outbound/hysteria2.hpp>
#include <edge/core/outbound/socks.hpp>
#include <edge/core/outbound/vless.hpp>
#endif
#include <edge/core/outbound/urltest.hpp>
#include <edge/route/dns_client.hpp>
#include <edge/route/router.hpp>

namespace tau::edge::node
{
/// The protocols the router's sniffers recognize, i.e. the values of a rule's `protocol` that can match.
inline constexpr std::string_view sniffed_protocols[] = {"tls", "http", "quic", "dns"};

/// Whether the node serves this inbound type as a local proxy (mixed, socks, http).
[[nodiscard]] bool is_proxy_inbound(const config::inbound_config& inbound) noexcept;
/// Whether it is a protocol server (anytls, vless, hysteria2).
[[nodiscard]] bool is_protocol_inbound(const config::inbound_config& inbound) noexcept;
/// Whether the node runs a listener for it: a gateway forwarder, local proxy or protocol server.
[[nodiscard]] bool is_listener_inbound(const config::inbound_config& inbound) noexcept;

/// A configured duration (validate() checked it), or `fallback` when unset. Throws std::invalid_argument for an
/// invalid one.
[[nodiscard]] std::chrono::milliseconds duration_or(
    const std::optional<std::string>& text,
    std::chrono::milliseconds fallback
);

/// The match part of a route rule (nested rules included). Throws std::invalid_argument for an unknown network,
/// mode or rule type.
[[nodiscard]] route::rule_condition make_rule_condition(const config::route_rule_config& rule);
/// A top-level route rule: its condition and action.
[[nodiscard]] route::route_rule make_route_rule(const config::route_rule_config& rule);
/// The sniffing settings of `inbound` (its own, else [route]'s, else off), or [route]'s defaults for null.
[[nodiscard]] route::sniff_options make_sniff_options(
    const config::edge_config& config,
    const config::inbound_config* inbound
);
/// The router's options from [route] and the inbounds' sniff settings: rules, final outbound (route.final or the
/// first outbound), sniffing, resolve_strategy.
[[nodiscard]] route::router_options make_router_options(const config::edge_config& config);

/// The DNS rule as a route::dns_rule (its condition sees the queried name as the domain).
[[nodiscard]] route::dns_rule make_dns_rule(const config::dns_rule_config& rule);
/// A [[dns.servers]] entry. `detour` resolves the server's detour tag (it is called only when one is set).
[[nodiscard]] route::dns_server make_dns_server(
    const config::dns_server_config& server,
    const std::function<outbound*(std::string_view)>& detour
);
/// The DNS client's options from [dns], or nothing when it has no servers. Servers without a detour send through
/// `default_detour` (the node's direct outbound).
[[nodiscard]] std::optional<route::dns_client_options> make_dns_options(
    const config::edge_config& config,
    const std::function<outbound*(std::string_view)>& detour,
    outbound* default_detour
);

#ifndef TAUEDGE_GATEWAY_ONLY
/// A mixed/socks/http inbound's options: listen address (port 0 picks one), users, udp (default true),
/// handshake_timeout (default 10 s).
[[nodiscard]] proxy_inbound_options make_proxy_inbound_options(const config::inbound_config& inbound);

/// The user tables of the protocol servers: name (default ""), password or uuid (Xray's mapping of non-UUID
/// strings), flow. make_vless_users() throws std::invalid_argument for an invalid uuid.
[[nodiscard]] std::vector<tau::proxy::anytls::user> make_anytls_users(const config::inbound_config& inbound);
[[nodiscard]] std::vector<tau::proxy::vless::user> make_vless_users(const config::inbound_config& inbound);
[[nodiscard]] std::vector<tau::proxy::hysteria2::user> make_hysteria2_users(const config::inbound_config& inbound);

/// An anytls inbound's options: listener (as make_proxy_inbound_options, handshake_timeout default 10 s), users,
/// padding_scheme lines joined by newlines, the TLS certificate and key (PEM text or read from their files) and
/// ALPN. Throws std::invalid_argument for an unreadable file.
[[nodiscard]] anytls_inbound_options make_anytls_inbound_options(const config::inbound_config& inbound);
/// A vless inbound's options: listener, users, TLS (credentials parsed from the PEM) unless tls.enabled = false,
/// REALITY (the key from private_key or its file, short ids, max_time_difference; unset: not checked) and the
/// fallback. Throws std::invalid_argument for an unreadable file or invalid PEM, key or short id.
[[nodiscard]] vless_inbound_options make_vless_inbound_options(const config::inbound_config& inbound);
/// A hysteria2 inbound's options: UDP listen address, certificate and key, users, Salamander, up/down_mbps as bytes
/// per second (x 125000), ignore_client_bandwidth and the masquerade handler ("string": a fixed answer; "proxy":
/// the same path fetched from the URL, 502 when that fails).
[[nodiscard]] hysteria2_inbound_options make_hysteria2_inbound_options(const config::inbound_config& inbound);

/// An outbound's TLS settings ([outbound.tls]: enabled default false, server_name, insecure, alpn, certificate and
/// certificate_path as CA).
[[nodiscard]] outbound_tls_options make_outbound_tls(const config::outbound_config& outbound);
/// An anytls outbound's options: server, password, TLS (always on), session pool, connect_timeout, and the client
/// name "tauEDGE/<version>".
[[nodiscard]] anytls_options make_anytls_options(const config::outbound_config& outbound);
/// A vless outbound's options: server, uuid, flow, packet_encoding (default xudp), TLS when enabled,
/// connect_timeout.
[[nodiscard]] vless_options make_vless_options(const config::outbound_config& outbound);
/// A hysteria2 outbound's options: server, server_ports expanded, hop_interval, password, obfs, up/down_mbps as
/// bytes per second, TLS (always on), connect_timeout.
[[nodiscard]] hysteria2_options make_hysteria2_options(const config::outbound_config& outbound);

/// A socks outbound's options (server, credentials, connect_timeout).
[[nodiscard]] socks_options make_socks_options(const config::outbound_config& outbound);
/// An http outbound's options (server, credentials, tls, connect_timeout).
[[nodiscard]] http_options make_http_options(const config::outbound_config& outbound);
#endif
/// A urltest outbound's options: url, interval and tolerance, with urltest_options' defaults (sing-box's) for what
/// the configuration leaves unset.
[[nodiscard]] urltest_options make_urltest_options(const config::outbound_config& outbound);

/// The outbound tags `outbound` uses: its detour (socks, http, anytls, vless, hysteria2) and its members (selector,
/// urltest).
[[nodiscard]] std::vector<std::string> outbound_uses(const config::outbound_config& outbound);
} // namespace tau::edge::node
