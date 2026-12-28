#pragma once

#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <edge/core/site.hpp>
#include <glaze/core/common.hpp>
#include <tau/net/listen.hpp>

namespace tau::edge::config
{
// The structs below mirror tauedge.toml one-to-one; glaze reflects them, so a field's name is its TOML key (the one
// exception, outbound_config::default_, is renamed to "default" at the end of this header). Unknown keys are errors.
// Values that need interpretation (durations, addresses, CIDRs, regexes) stay strings here and are checked by
// validate(), which reports every problem with its TOML path. Option names follow sing-box where it has one.
//
// Lists that may be empty are std::optional<std::vector<...>>: glaze v9.1 writes an empty array of tables as
// `key = []` after the last [[table]], where it would be read back as a key of that table.

struct node_config
{
    std::string id;
    /// Legacy roles "client", "server", "gateway". Required only when services is absent.
    std::vector<std::string> roles;
    /// Explicitly enabled services. Unset means infer them from the configuration.
    std::optional<std::vector<std::string>> services;

    bool dual_stack = true;
    std::optional<std::uint32_t> proxy_workers;
    std::string region{};

    friend bool operator==(const node_config&, const node_config&) = default;
};

struct log_config
{
    /// "debug", "info", "warn" or "error".
    std::string level = "info";

    friend bool operator==(const log_config&, const log_config&) = default;
};

struct backend_config
{
    std::string url;
    std::string token_file;
    /// Sections owned by the backend: "users", "limits", "routes".
    std::vector<std::string> managed;
    std::string sync_interval = "60s";
    std::string report_interval = "60s";
    /// Opt in. Earlier configurations contained an inert [backend] table.
    bool enabled = false;
    std::optional<std::string> ca_file;

    friend bool operator==(const backend_config&, const backend_config&) = default;
};

/// One reverse service. Both endpoints are static and the local handoff stays on loopback.
struct accounting_config
{
    std::string state_file;
    std::string checkpoint_interval = "10s";
    /// A node-wide monotonically increasing period selected at startup. Zero is lifetime accounting.
    std::uint64_t billing_period = 0;

    friend bool operator==(const accounting_config&, const accounting_config&) = default;
};

/// A separate local control socket. It is never exposed on a wildcard address.
struct management_config
{
    std::string listen;
    std::string token_file;
    std::optional<std::string> read_only_token_file;
    /// Reject writes that do not carry a server-issued, signed one-use operation ID.
    bool require_operation_id = false;

    friend bool operator==(const management_config&, const management_config&) = default;
};

struct wireguard_peer
{
    std::string public_key;
    std::optional<std::string> preshared_key_file;
    std::string account_id;
    std::string device_id;
    std::vector<std::string> address;
    /// Optional allowlist of destination device IDs in this account. An empty list denies all.
    std::optional<std::vector<std::string>> allow;
    /// Opt in to one address from each configured pool instead of supplying explicit addresses.
    bool auto_address = false;
    /// Private LAN prefixes behind this peer. Routed packets also require an explicit sender allowlist.
    std::vector<std::string> subnets{};
    /// Optional routed prefixes reached via a mutually authorized peer in this account.
    std::optional<std::string> exit_via{};
    std::vector<std::string> exit_routes{};
    /// Opt-in TCP/UDP egress via this node's session router.
    std::optional<std::string> egress_tag{};
    std::vector<std::string> node_routes{};

    friend bool operator==(const wireguard_peer&, const wireguard_peer&) = default;
};

struct wireguard_config
{
    std::string listen;
    std::string private_key_file;
    /// Maximum inner IP packet length including any WireGuard padding.
    std::size_t mtu = 1420;
    std::vector<wireguard_peer> peers;

    std::optional<bool> dual_stack{};

    friend bool operator==(const wireguard_config&, const wireguard_config&) = default;
};

/// A single authenticated host-to-host Child SA, with both identities pinned by local configuration.
struct ikev2_peer
{
    std::string account_id;
    std::string device_id;
    std::string key_id;
    std::string psk_file;
    std::string address;
    std::string partner;

    std::string certificate_path{};
    std::string password_file{};
    bool pair_route = false;
    friend bool operator==(const ikev2_peer&, const ikev2_peer&) = default;
};

struct ikev2_config
{
    std::string listen;
    std::string responder_id;
    std::uint16_t aes_bits = 256;
    std::size_t mtu = 1400;
    std::string idle_timeout = "5m";
    std::string lifetime = "1h";
    std::vector<ikev2_peer> peers;

    std::optional<bool> dual_stack{};

    std::optional<std::uint16_t> init_port{};
    std::string id_type = "key_id";
    std::string auth = "psk";
    std::string certificate_path{};
    std::string key_path{};
    std::string cipher = "aes-gcm";
    std::optional<std::string> dpd_interval{};
    bool mobike = false;
    bool partner_dns = false;
    std::optional<std::string> child_rekey_interval{};
    std::optional<std::string> ike_rekey_interval{};
    friend bool operator==(const ikev2_config&, const ikev2_config&) = default;
};

/// Limits shared by every credential mapped to the same account_id on this node.
struct account_config
{
    std::string id;
    std::optional<std::uint64_t> quota_bytes;
    std::optional<std::uint32_t> max_sessions;
    bool blocked = false;

    friend bool operator==(const account_config&, const account_config&) = default;
};

/// REALITY on a vless inbound (Xray's names where sing-box has none: dest, server_names): TLS 1.3 that
/// authenticates clients by their ClientHello and passes everybody else through to `dest`.
struct reality_config
{
    /// The borrowed site, "host:port" (sing-box `handshake.server` and `handshake.server_port`, Xray `dest`). Every
    /// connection dials it; unauthenticated clients are spliced to it.
    std::string dest;
    /// Accepted SNI values (Xray `serverNames`; sing-box `tls.server_name`). "" accepts a ClientHello without SNI.
    std::vector<std::string> server_names;
    /// The X25519 private key as `tauedge generate reality-keypair` (or `xray x25519`) prints it: base64url, 32
    /// bytes. Exactly one of private_key and private_key_file.
    std::optional<std::string> private_key;
    /// A file holding the private key in the same form; relative to the configuration file.
    std::optional<std::string> private_key_file;
    /// Accepted short ids: 0 to 16 hex digits each, an even number of them ("" accepts the empty id).
    std::vector<std::string> short_id;
    /// Largest accepted difference between the client's clock and ours, e.g. "1m". Unset: not checked.
    std::optional<std::string> max_time_difference;

    friend bool operator==(const reality_config&, const reality_config&) = default;
};

struct realm_config
{
    std::string endpoint, id, token_file, server_name, ca_file, bind;
    std::vector<std::string> allow, stun;
    friend bool operator==(const realm_config&, const realm_config&) = default;
};

/// Hysteria 2 obfuscation (sing-box `obfs`).
struct obfs_config
{
    /// "salamander", the only type.
    std::string type;
    /// At least 4 bytes; both ends use the same.
    std::string password;

    friend bool operator==(const obfs_config&, const obfs_config&) = default;
};

/// What a hysteria2 inbound answers to HTTP/3 requests that are not a client's authentication (sing-box
/// `masquerade`), so that the server looks like a web server.
struct masquerade_config
{
    /// "string" (a fixed answer) or "proxy" (fetch the same path from `url`).
    std::string type;
    /// string: the status code (default 200), the body and its Content-Type (default "text/plain; charset=utf-8").
    std::optional<std::uint16_t> status_code;
    std::optional<std::string> content;
    std::optional<std::string> content_type;
    /// proxy: an http:// or https:// URL; the request's path and query are appended to it.
    std::optional<std::string> url;

    friend bool operator==(const masquerade_config&, const masquerade_config&) = default;
};

/// TLS termination of a reverse_proxy, anytls, vless or hysteria2 inbound. The certificate chain and its key,
/// each either in PEM text or a file (a path relative to the configuration file).
struct inbound_tls_config
{
    /// Default true; false is only accepted for vless (plain TCP).
    std::optional<bool> enabled;
    /// PEM certificate chain, leaf first.
    std::optional<std::string> certificate;
    std::optional<std::string> certificate_path;
    /// Unencrypted PEM private key of the leaf.
    std::optional<std::string> key;
    std::optional<std::string> key_path;
    /// ALPN protocols in preference order. reverse_proxy uses h2 and/or http/1.1 on TCP or h3 on UDP.
    std::optional<std::vector<std::string>> alpn;

    friend bool operator==(const inbound_tls_config&, const inbound_tls_config&) = default;
};

/// Linux policy routing of a TUN inbound (tau::tun::linux_policy_routing): the routes go into their own table and
/// packets without `fwmark` are sent there, as wg-quick does.
struct policy_routing_config
{
    std::uint32_t table = 0x7461;
    std::uint32_t fwmark = 0x7461;
    std::uint32_t priority = 7461;

    friend bool operator==(const policy_routing_config&, const policy_routing_config&) = default;
};

/// Memory limits of a TUN inbound's stack; unset fields keep the defaults (PLAN §6.1: sized for a desktop at MTU
/// 9000). The mobile C API sets its own limits (tauedge_set_limits) and ignores these.
struct tun_stack_config
{
    std::optional<std::uint32_t> max_tcp_connections;
    std::optional<std::uint32_t> max_udp_sessions;
    std::optional<std::uint32_t> tcp_send_buffer;
    std::optional<std::uint32_t> tcp_receive_buffer;
    std::optional<std::uint32_t> max_reassembly_bytes;

    friend bool operator==(const tun_stack_config&, const tun_stack_config&) = default;
};

/// An account of an inbound (sing-box's `users`):
/// - mixed, socks, http: `username` and `password` (SOCKS5, RFC 1929, limits both to 1-255 bytes);
/// - anytls, hysteria2: `password`, and an optional `name` (session_meta::user, for rules and logs);
/// - vless: `uuid` (a UUID, or any other string of 1-30 bytes mapped to one as Xray does), an optional `name`, and
///   `flow` ("" or "xtls-rprx-vision", which needs TLS 1.3 or REALITY).
struct user_config
{
    std::optional<std::string> username;
    std::optional<std::string> password;
    std::optional<std::string> name;
    std::optional<std::string> uuid;
    std::optional<std::string> flow;

    /// Local policy for the authenticated name within this inbound. Unset means no limit.
    std::optional<std::uint32_t> max_sessions;
    std::optional<bool> blocked;
    std::optional<std::string> account_id;
    std::optional<std::string> device_id;
    /// Payload bytes per second shared by this credential's sessions, relative to the client.
    std::optional<std::uint32_t> uplink_bytes_per_second;
    std::optional<std::uint32_t> downlink_bytes_per_second;
    /// Absolute UTC expiry as positive Unix seconds. Unset means no expiry.
    std::optional<std::int64_t> expires_at;

    friend bool operator==(const user_config&, const user_config&) = default;
};

/// One directory mounted at a reverse proxy's default path or a route prefix.
struct static_files_config
{
    std::string root;
    std::string index = "index.html";
    std::string cache_control = "no-cache";
    std::size_t max_file_bytes = 8 * 1024 * 1024;

    friend bool operator==(const static_files_config&, const static_files_config&) = default;
};

/// Opt-in public asset cache, private to one origin route on each worker.
struct http_cache_config
{
    std::size_t max_bytes = 0;
    std::size_t max_object_bytes = 256 * 1024;
    std::uint32_t ttl_seconds = 60;

    friend bool operator==(const http_cache_config&, const http_cache_config&) = default;
};

/// A signed directory entry for a gateway origin.
struct directory_origin_config
{
    std::string tag, node, peer, account, site, target, file, key_file;

    friend bool operator==(const directory_origin_config&, const directory_origin_config&) = default;
};

/// A read grant for one peer on one gateway route. The certificate supplies a public key.
struct site_reader_config
{
    std::string node, certificate_path;
    std::optional<std::int64_t> expires_at{};
    friend bool operator==(const site_reader_config&, const site_reader_config&) = default;
};

/// A backend selected by HTTP Host and path, or by the server name in a TLS ClientHello.
struct http_route_config
{
    /// An exact host without a port. Empty matches all HTTP hosts. TLS passthrough requires a DNS name.
    std::string host;
    /// HTTP path prefix matched on a segment boundary. TLS passthrough accepts only the default.
    std::string path = "/";
    /// Backend address, "host:port" or "[v6]:port".
    std::string target;
    std::optional<static_files_config> files{};

    std::optional<http_cache_config> cache{};
    /// Ordered native TCP registrations. Only a currently authenticated origin may be selected.
    std::optional<std::vector<std::string>> tunnels{};
    std::optional<std::vector<directory_origin_config>> origins{};
    std::optional<std::vector<site_reader_config>> readers{};

    friend bool operator==(const http_route_config&, const http_route_config&) = default;
};

struct inbound_config
{
    [[nodiscard]] bool shared_http3() const noexcept
    {
        return type == "hysteria2" && (files || routes || target);
    }

    std::string tag;
    /// Protocol name, e.g. "tcp", "udp", "reverse_proxy", "tls_passthrough", "mixed", "socks", "http", "tun".
    std::string type;
    /// "host:port", "[v6]:port", optionally suffixed with "/tcp" or "/udp". Port 0 lets the system pick a free port
    /// (the node logs it; for tests). Not used by "tun". udp, hysteria2 and HTTP/3 listen on UDP.
    std::string listen;

    /// Fixed "host:port" or "[v6]:port" destination for tcp and udp. For reverse_proxy and tls_passthrough,
    /// the optional default backend when no route matches. HTTP supports http://, https://, h2://, h2c:// and h3://.
    std::optional<std::string> target;
    /// tcp, udp: the tag of an [[upstream]] group used instead of target.
    std::optional<std::string> upstream;
    /// reverse_proxy: serve local files when no route matches, or override upstream TLS trust.
    std::optional<static_files_config> files{};
    std::optional<std::string> upstream_ca_file;
    /// Peer authentication on a dedicated reverse proxy. Frontend and origin trust are independent.
    std::optional<std::string> client_ca_file;
    std::optional<std::string> upstream_certificate_path;
    std::optional<std::string> upstream_key_path;
    /// Cleartext HTTP/2 prior knowledge on a dedicated TCP listener.
    std::optional<bool> h2c;
    /// Advertise the public HTTP/3 port from an HTTPS TCP listener. Does not bind a UDP socket.
    std::optional<std::uint16_t> http3_port;
    /// Optional byte limits on individual streamed proxy bodies.
    std::optional<std::size_t> max_request_bytes;
    std::optional<std::size_t> max_response_bytes;
    /// reverse_proxy, tls_passthrough: host and path routes or transparent TLS backends.
    std::optional<std::vector<http_route_config>> routes;

    // ---- type = "mixed", "socks", "http", and the protocol servers "anytls", "vless", "hysteria2" ----
    /// Accepted accounts (see user_config for the fields of each type). mixed/socks/http: none (or unset) means no
    /// authentication; anytls, vless and hysteria2 need at least one.
    std::optional<std::vector<user_config>> users;
    /// socks, mixed: accept UDP ASSOCIATE. Default true.
    std::optional<bool> udp;
    /// Bounds the protocol handshake of a new connection (greeting, authentication, request; for anytls and vless
    /// the TLS handshake and the first request). Default "10s".
    std::optional<std::string> handshake_timeout;

    /// TLS termination is required by anytls and hysteria2 and optional for vless and reverse_proxy.
    std::optional<inbound_tls_config> tls;

    // ---- type = "anytls", "vless", "hysteria2" (sing-box's inbounds of the same names) ----
    /// vless: REALITY instead of TLS.
    std::optional<reality_config> reality;
    /// vless: where connections that fail before authentication (not VLESS, an unknown user) go, "host:port":
    /// spliced there over TCP with the bytes already read (Xray's fallbacks). Unset: they are closed.
    std::optional<std::string> fallback;
    /// anytls: the padding scheme pushed to clients, one line per entry (sing-box `padding_scheme`). Default: the
    /// reference scheme.
    std::optional<std::vector<std::string>> padding_scheme;
    /// hysteria2: the most the server sends to (up) and accepts from (down) each client, in Mbps (1 Mbps = 125000
    /// bytes/s); a client asking for more gets this. Unset: no limit (the client's own rates, or BBR).
    std::optional<std::uint32_t> up_mbps;
    std::optional<std::uint32_t> down_mbps;
    /// hysteria2: Salamander obfuscation.
    std::optional<obfs_config> obfs;
    std::optional<realm_config> realm;
    /// hysteria2: ignore the bandwidth clients announce and use BBR both ways.
    std::optional<bool> ignore_client_bandwidth;
    std::optional<std::string> congestion_control{};
    /// hysteria2: the answer to anything but an authentication. Unset: 404 Not Found.
    std::optional<masquerade_config> masquerade;
    /// hysteria2: delegate ordinary HTTP/3 requests to a fixed loopback HTTP listener.
    std::optional<std::string> http3_gateway{};

    // ---- protocol sniffing of new sessions except reverse_proxy and tls_passthrough ----
    /// Sniff the protocol (TLS SNI, HTTP Host, QUIC, DNS, ...) for routing. Default: route.sniff, else false.
    std::optional<bool> sniff;
    /// Replace the destination with the sniffed domain. Default: route.sniff_override_destination, else false.
    /// Must be false for tcp and udp forwarding.
    std::optional<bool> sniff_override_destination;
    /// How long to wait for the first bytes to sniff. Default: route.sniff_timeout, else "300ms".
    std::optional<std::string> sniff_timeout;

    // ---- type = "tun" only (modeled on sing-box's tun inbound) ----
    /// Linux/FreeBSD/Windows interface name (Linux accepts a "%d" pattern); macOS only honours "utunN".
    std::optional<std::string> interface_name;
    /// Default 9000 (PLAN §6.1: packets end in the stack, so the inner MTU is not bound by the path).
    std::optional<std::uint32_t> mtu;
    /// Interface addresses with their prefix, e.g. "172.19.0.1/30", "fdfe:dcba:9876::1/126".
    std::optional<std::vector<std::string>> address;
    /// Route everything (0.0.0.0/0, ::/0) into the device, per address family that has an address.
    std::optional<bool> auto_route;
    /// Prefixes routed into the device, in addition to auto_route.
    std::optional<std::vector<std::string>> route_address;
    /// Prefixes kept on the system's routes (local networks, servers).
    std::optional<std::vector<std::string>> route_exclude_address;
    /// Upstream servers for DNS queries caught in the device (port 53), e.g. ["1.1.1.1", "8.8.8.8:53"]. Empty: port
    /// 53 is relayed like any other traffic.
    std::optional<std::vector<std::string>> dns_hijack;
    /// Point the system resolver into the device: "global" (every name) or "split" (dns_match_domains only). Unset:
    /// the system's DNS settings stay as they are. macOS has no global mode: there DNS reaches the hijack through
    /// the routes only (auto_route), and nothing in the system changes (PLAN §6.2).
    std::optional<std::string> dns_mode;
    /// Resolver addresses given to the system (dns_mode); routed into the device. Default: the address after each
    /// interface address, e.g. 172.19.0.2 for 172.19.0.1/30.
    std::optional<std::vector<std::string>> dns_server;
    /// dns_mode = "split": the domains (and their subdomains) resolved through the device.
    std::optional<std::vector<std::string>> dns_match_domains;
    /// Linux only: policy routing instead of /1 halves for auto_route.
    std::optional<policy_routing_config> policy_routing;
    std::optional<tun_stack_config> stack;
    /// Engines, one per thread and device queue (Linux multi-queue TUN only; elsewhere 1). Default 1.
    std::optional<std::uint32_t> workers;

    std::optional<bool> dual_stack{};

    friend bool operator==(const inbound_config&, const inbound_config&) = default;
};

/// A named group of forwarding destinations shared by gateway listeners.
struct upstream_config
{
    std::string tag;
    /// From 1 to 256 unique destinations, each in the same form as inbound.target.
    std::vector<std::string> targets;
    /// "round_robin" or "failover". The declaration order is significant.
    std::string strategy = "round_robin";
    /// Set to start periodic TCP probes. Requires TCP listeners and no proxy egress or TUN inbound.
    std::optional<std::string> health_interval;
    /// Probe timeout. Defaults to "2s".
    std::optional<std::string> health_timeout;
    /// Consecutive failed probes before a target is unavailable. Defaults to 2.
    std::optional<unsigned> failure_threshold;
    /// Consecutive successful probes before a target is available again. Defaults to 1.
    std::optional<unsigned> recovery_threshold;

    friend bool operator==(const upstream_config&, const upstream_config&) = default;
};

/// REALITY client settings of an outbound's TLS (sing-box `tls.reality`).
struct outbound_reality_config
{
    std::optional<bool> enabled;
    std::optional<std::string> public_key;
    std::optional<std::string> short_id;

    friend bool operator==(const outbound_reality_config&, const outbound_reality_config&) = default;
};

/// TLS to a proxy server (sing-box's outbound `tls`): http and vless use it when enabled; anytls and hysteria2 always
/// run over TLS and take the other settings from here.
struct outbound_tls_config
{
    /// http, vless: TLS to the server. Default false. anytls, hysteria2: may not be false.
    std::optional<bool> enabled;
    /// SNI and the name verified in the certificate. Default: the server's host.
    std::optional<std::string> server_name;
    /// Accept any certificate. For tests only.
    std::optional<bool> insecure;
    /// ALPN protocols offered (http, vless, anytls).
    std::optional<std::vector<std::string>> alpn;
    /// CA certificates to trust instead of the system roots: PEM text, or a file relative to the configuration file.
    std::optional<std::string> certificate;
    std::optional<std::string> certificate_path;
    /// VLESS over REALITY with authenticated TLS 1.3.
    std::optional<outbound_reality_config> reality;

    friend bool operator==(const outbound_tls_config&, const outbound_tls_config&) = default;
};

struct outbound_config
{
    std::string tag;
    /// Direct, block, proxy, selector, urltest or a Linux wireguard/ipsec VPN link.
    std::string type;

    // ---- dialing: direct, socks, http (without detour), wireguard, ipsec ----
    /// System VPN outbounds require a specific Linux interface, with an optional explicit mark.
    /// The interface sockets leave through, whatever the routing table says. "auto" follows the system's default
    /// interface across network changes (the default for direct with a TUN inbound); "none" binds nothing.
    std::optional<std::string> bind_interface;
    /// Linux: SO_MARK on every socket (needs CAP_NET_ADMIN). With a TUN inbound using policy_routing, its fwmark is
    /// the default.
    std::optional<std::uint32_t> routing_mark;
    /// Bounds name resolution plus the TCP handshake. Default "10s".
    std::optional<std::string> connect_timeout;

    // ---- socks, http, anytls, vless, hysteria2: the proxy server ----
    /// "host", with server_port, or "host:port" / "[v6]:port". The host may be a domain name.
    std::optional<std::string> server;
    std::optional<std::uint16_t> server_port;
    /// socks: the SOCKS version; only "5" (the default) is supported.
    std::optional<std::string> version;
    /// socks, http: username/password authentication (SOCKS5 RFC 1929, HTTP Basic), both or neither.
    std::optional<std::string> username;
    /// socks, http: see username. anytls, hysteria2: the password (hysteria2: or "user:password" for a userpass
    /// server).
    std::optional<std::string> password;
    /// TLS to the server: http (an https:// proxy) and vless when enabled; anytls and hysteria2 always.
    std::optional<outbound_tls_config> tls;
    /// Reach the server through this outbound (by tag). socks, http, anytls, vless: default the node's direct
    /// outbound. hysteria2: default the outbound's own UDP socket (port hopping needs it); with a detour, QUIC travels
    /// through the detour's UDP.
    std::optional<std::string> detour;

    // ---- vless ----
    /// The user id: a UUID, or a string of 1-30 bytes mapped to one as Xray does.
    std::optional<std::string> uuid;
    /// "" or "xtls-rprx-vision". Vision requires tls.enabled = true and negotiates only TLS 1.3.
    std::optional<std::string> flow;
    /// UDP: "xudp" (the default, full cone over Mux.Cool) or "none" (the udp command: one destination).
    std::optional<std::string> packet_encoding;

    // ---- anytls: the session pool (sing-box's names) ----
    /// How often idle sessions are checked. Default "30s".
    std::optional<std::string> idle_session_check_interval;
    /// Idle sessions older than this are closed. Default "30s".
    std::optional<std::string> idle_session_timeout;
    /// Idle sessions kept open regardless. Default 0.
    std::optional<std::uint32_t> min_idle_session;

    // ---- hysteria2 ----
    /// Our upload and download bandwidth in Mbps (1 Mbps = 125000 bytes/s): Brutal sends at the lower of up and the
    /// server's limit. Without a fixed rate the gateway uses congestion_control.
    std::optional<std::uint32_t> up_mbps;
    std::optional<std::uint32_t> down_mbps;
    /// Maximum pooled QUIC connections per worker. Metered or detoured paths always use one.
    std::optional<std::uint32_t> quic_connections;
    /// Automatic upload control for an unmetered peer. Defaults to CUBIC.
    std::optional<std::string> congestion_control;
    /// Salamander obfuscation; the server's password.
    std::optional<obfs_config> obfs;
    std::optional<realm_config> realm;
    /// Port hopping: ports or ranges ("20000:30000") the connection hops between; the server's port is then unused.
    std::optional<std::vector<std::string>> server_ports;
    /// Port hopping: time between hops. Default "30s".
    std::optional<std::string> hop_interval;

    // ---- selector, urltest: groups of other outbounds ----
    /// Member outbound tags, in order.
    std::optional<std::vector<std::string>> outbounds;
    /// selector: the member selected at start. TOML key "default". Default: the first member.
    std::optional<std::string> default_;
    /// urltest: the URL fetched through each member to measure its latency. Default
    /// "https://www.gstatic.com/generate_204".
    std::optional<std::string> url;
    /// urltest: time between measurements. Default "3m".
    std::optional<std::string> interval;
    /// urltest: keep the current member unless another is faster by more than this many milliseconds. Default 50.
    std::optional<std::uint32_t> tolerance;

    friend bool operator==(const outbound_config&, const outbound_config&) = default;
};

/// One routing rule (sing-box's route rule). A "default" rule matches when every condition that is set matches
/// (each list matches when any of its entries does); the domain conditions (domain, domain_suffix,
/// domain_keyword, domain_regex) together count as one condition, as do ip_cidr and ip_is_private. A "logical" rule
/// combines its nested `rules` with `mode`. `invert` negates the result. Top-level rules carry the action; nested
/// rules carry conditions only.
struct route_rule_config
{
    /// "default" (when unset) or "logical".
    std::optional<std::string> type;
    /// logical: "and" or "or".
    std::optional<std::string> mode;
    /// logical: the rules combined, each a default or logical rule without action.
    std::optional<std::vector<route_rule_config>> rules;

    /// Inbound tags the session arrived on.
    std::optional<std::vector<std::string>> inbound;
    /// "tcp" and/or "udp".
    std::optional<std::vector<std::string>> network;
    /// Exact destination domains.
    std::optional<std::vector<std::string>> domain;
    /// Domains and their subdomains: "example.com" matches example.com and a.example.com; ".example.com" only the
    /// subdomains.
    std::optional<std::vector<std::string>> domain_suffix;
    /// Substrings of the destination domain.
    std::optional<std::vector<std::string>> domain_keyword;
    /// Regular expressions (ECMAScript syntax) searched in the destination domain.
    std::optional<std::vector<std::string>> domain_regex;
    /// Destination address prefixes, e.g. "10.0.0.0/8", "2001:db8::/32"; a bare address is a host prefix.
    std::optional<std::vector<std::string>> ip_cidr;
    /// Source address prefixes.
    std::optional<std::vector<std::string>> source_ip_cidr;
    /// Destination is a private, loopback, link-local or unique-local address.
    std::optional<bool> ip_is_private;
    /// Destination ports.
    std::optional<std::vector<std::uint16_t>> port;
    /// Destination port ranges "1000:2000", ":3000" (from 1) or "4000:" (to 65535).
    std::optional<std::vector<std::string>> port_range;
    std::optional<std::vector<std::uint16_t>> source_port;
    std::optional<std::vector<std::string>> source_port_range;
    /// Authenticated inbound usernames.
    std::optional<std::vector<std::string>> user;
    /// Exact, case-sensitive identifiers mapped from an authenticated inbound user.
    std::optional<std::vector<std::string>> account_id;
    std::optional<std::vector<std::string>> device_id;
    /// Sniffed protocols: "http", "tls", "quic", "dns", "stun", "bittorrent", "dtls", "ssh", "rdp", "ntp".
    std::optional<std::vector<std::string>> protocol;
    std::optional<bool> invert;

    /// Top-level rules: "route" (the default), "reject" or "hijack-dns".
    std::optional<std::string> action;
    /// action = "route": the outbound tag.
    std::optional<std::string> outbound;

    /// Named table membership. Absent on rules in the root table.
    std::optional<std::string> table;
    /// Transfer to another table instead of performing a terminal action.
    std::optional<std::string> lookup;

    friend bool operator==(const route_rule_config&, const route_rule_config&) = default;
};

struct route_config
{
    /// Matched in order; the first match decides.
    std::optional<std::vector<route_rule_config>> rules;
    /// The outbound when no rule matches. Default: the first outbound.
    std::optional<std::string> final;
    /// Defaults of the inbounds' sniff settings.
    std::optional<bool> sniff;
    std::optional<bool> sniff_override_destination;
    std::optional<std::string> sniff_timeout;
    /// How a domain destination meets ip_cidr / ip_is_private conditions: "never" (the default: they do not match
    /// a domain), or resolve it through [dns] first with this strategy: "prefer_ipv4", "prefer_ipv6", "ipv4_only",
    /// "ipv6_only". The connection still goes to the domain.
    std::optional<std::string> resolve_strategy;

    friend bool operator==(const route_config&, const route_config&) = default;
};

struct dns_server_config
{
    std::string tag;
    /// "local" (the system resolver), "1.1.1.1" or "udp://1.1.1.1[:53]", "tcp://", "tls://" (DoT), "https://host/path"
    /// (DoH), "h3://" (DoH over HTTP/3), "quic://" (DoQ). See parse_dns_address().
    std::string address;
    /// A server tag resolving this server's host when it is a domain name (sing-box). Not supported by the DNS
    /// client yet: edge/node's check() asks for `bootstrap` instead.
    std::optional<std::string> address_resolver;
    /// The numeric addresses of this server's host when it is a domain name, e.g. ["8.8.8.8", "2001:4860:4860::8888"]
    /// for "tls://dns.google". A domain name needs this or address_resolver. With a TUN inbound a DoH server named by
    /// domain needs it too: otherwise its name would be resolved by the system, whose DNS goes into the device.
    std::optional<std::vector<std::string>> bootstrap;
    /// Reach the server through this outbound (by tag). Default: direct.
    std::optional<std::string> detour;
    /// Address families asked for: "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only". Default: dns.strategy.
    std::optional<std::string> strategy;

    friend bool operator==(const dns_server_config&, const dns_server_config&) = default;
};

/// A DNS rule: which server answers a query. Matches like a default route rule, on the queried name.
struct dns_rule_config
{
    /// Inbound tags the query arrived on.
    std::optional<std::vector<std::string>> inbound;
    std::optional<std::vector<std::string>> domain;
    std::optional<std::vector<std::string>> domain_suffix;
    std::optional<std::vector<std::string>> domain_keyword;
    std::optional<std::vector<std::string>> domain_regex;
    std::optional<bool> invert;
    /// "route" (the default) or "reject" (answer REFUSED).
    std::optional<std::string> action;
    /// action = "route": the server tag.
    std::optional<std::string> server;

    friend bool operator==(const dns_rule_config&, const dns_rule_config&) = default;
};

struct dns_cache_config
{
    bool enabled = true;
    /// Entries kept.
    std::uint32_t size = 4096;

    friend bool operator==(const dns_cache_config&, const dns_cache_config&) = default;
};

struct dns_config
{
    std::optional<std::vector<dns_server_config>> servers;
    /// Matched in order; the first match decides.
    std::optional<std::vector<dns_rule_config>> rules;
    /// The server when no rule matches. Default: the first server.
    std::optional<std::string> final;
    /// Default strategy of the servers: "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only". Default
    /// "prefer_ipv4".
    std::optional<std::string> strategy;
    /// Unset: a cache with the defaults of dns_cache_config.
    std::optional<dns_cache_config> cache;

    friend bool operator==(const dns_config&, const dns_config&) = default;
};

struct vnet_config
{
    std::string ipv4_pool;
    std::uint8_t per_account_prefix = 24;
    std::string ipv6_pool;
    std::uint8_t per_account_ipv6_prefix = 64;
    /// Optional persistent assignments. Only the offline leases command may write this file.
    std::optional<std::string> lease_file;

    friend bool operator==(const vnet_config&, const vnet_config&) = default;
};

/// The tag of the outbound used when a configuration declares none.
inline constexpr std::string_view implicit_outbound_tag = "direct";

/// Optional local deployment references. Only the selected service parses its source file.
struct delivery_config
{
    std::string service, instance, source;
    std::uint64_t revision = 0;
    friend bool operator==(const delivery_config&, const delivery_config&) = default;
};

struct edge_config
{
    node_config node;
    log_config log;
    std::optional<backend_config> backend;
    std::optional<accounting_config> accounting;
    std::optional<std::vector<account_config>> account;
    std::vector<inbound_config> inbound;
    std::optional<std::vector<upstream_config>> upstream;
    /// The first one is the default; none means an implicit direct outbound tagged implicit_outbound_tag.
    std::optional<std::vector<outbound_config>> outbound;
    std::optional<route_config> route;
    std::optional<dns_config> dns;
    std::optional<vnet_config> vnet;
    std::optional<management_config> management;
    std::optional<wireguard_config> wireguard;
    std::optional<ikev2_config> ikev2;
    std::optional<std::vector<delivery_config>> delivery{};

    friend bool operator==(const edge_config&, const edge_config&) = default;
};

/// A parse or validation problem. `path` is the TOML location such as "inbound[1].listen" (empty for syntax errors
/// and file errors). `file` names the file it is in when the configuration came from files (load(), parse_sources());
/// paths are then relative to that file: conf.d/20-proxy.toml's first [[outbound]] is "outbound[0]" there.
struct problem
{
    std::string path;
    std::string message;
    std::string file{};
};

/// Extra checks run after validate() by load() and parse_sources(), such as edge/node's platform checks
/// (node::check). Their problems are located in files like validate()'s.
using checker = std::function<std::vector<problem>(const edge_config&)>;

/// Parse TOML text. Syntax errors and unknown keys are returned as one problem with glaze's located message.
[[nodiscard]] std::expected<edge_config, std::vector<problem>> parse(std::string_view toml);

/// A configuration document and the name its problems are reported under (problem::file).
struct source
{
    std::string name;
    std::string text;
};

/// Parse each source, merge them in order, then validate the result (and run `extra`). Relative file paths in a
/// source (tls.certificate_path, tls.key_path, reality.private_key_file) are made absolute against the directory of
/// the source's name, when it has one. How sources merge (the conf.d rules):
/// - arrays of tables are appended in source order: [[inbound]], [[upstream]], [[outbound]], [[account]],
///   [[tunnel]], [[route.rules]], [[dns.servers]], [[dns.rules]]. The first [[outbound]] of the merged list is the
///   default.
/// - [route] and [dns] are merged key by key: each of their other keys (final, strategy, cache, ...) may be set in
///   one source only.
/// - every other top-level table or key ([node], [log], [backend], [accounting], [vnet]) belongs to one source as a
///   whole.
/// - setting a key in a second source is a problem in that source naming the first one.
/// Every source is parsed strictly: an unknown key is a problem of its file. Problems carry the source name, and
/// array indices in their paths are those of the source the entry comes from.
[[nodiscard]] std::expected<edge_config, std::vector<problem>> parse_sources(
    std::span<const source> sources,
    const checker& extra = {}
);

/// The drop-in directory of a main configuration file: "conf.d" next to it.
[[nodiscard]] std::filesystem::path drop_in_directory(const std::filesystem::path& file);
/// The files load() reads for `file`: `file` itself, then the regular files of drop_in_directory(file) whose names
/// end in ".toml" and do not start with ".", sorted by name (byte order). A missing conf.d is no error.
[[nodiscard]] std::vector<std::filesystem::path> config_files(const std::filesystem::path& file);

/// Read and merge the main file and drop-ins. Listing errors reject the load. On success, loaded_files
/// receives the exact list used for this snapshot when supplied.
[[nodiscard]] std::expected<edge_config, std::vector<problem>> load(
    const std::filesystem::path& file,
    const checker& extra = {},
    std::vector<std::filesystem::path>* loaded_files = nullptr
);

/// Semantic checks: required fields, known services/roles/types/levels, unique tags, listen and server addresses,
/// durations, TUN prefixes and DNS settings, route and DNS rules (CIDRs, port ranges, regexes), and references:
/// every outbound tag used by a rule, route.final, a group or a detour exists, groups and detours form no cycle,
/// DNS rules and resolvers name existing servers. What depends on the platform (a TUN device needs an address on
/// desktops, policy routing is Linux-only) is checked by edge/node.
[[nodiscard]] std::vector<problem> validate(const edge_config& config);
/// Serialize back to TOML (normalized form, used by `tauedge check --dump` and config export).
[[nodiscard]] std::expected<std::string, std::string> to_toml(const edge_config& config);

/// The declared services in order, or those used by inbounds, upstreams and outbounds in order of first use.
[[nodiscard]] std::vector<std::string> effective_services(const edge_config& config);
/// TCP/UDP forwarding, HTTP reverse proxying and TLS passthrough.
[[nodiscard]] bool is_gateway_inbound(const inbound_config& inbound) noexcept;
/// Gateway listeners that select backends by HTTP Host/path or TLS server name.
[[nodiscard]] bool is_publishing_inbound(const inbound_config& inbound) noexcept;
/// Whether the listening socket uses UDP (udp and hysteria2).
[[nodiscard]] bool is_udp_listener(const inbound_config& inbound) noexcept;

/// The outbound tags a configuration defines: its [[outbound]] tags, or implicit_outbound_tag when it has none.
[[nodiscard]] std::vector<std::string> outbound_tags(const edge_config& config);

/// "500ms", "30s", "5m", "1h", or a sum such as "1h30m".
[[nodiscard]] std::optional<std::chrono::milliseconds> parse_duration(std::string_view text);

using net::listen_address;
using net::parse_listen;
using net::transport;

/// A proxy server or fixed forwarding target.
struct server_address
{
    /// An IP literal (IPv6 without brackets) or a domain name.
    std::string host;
    std::uint16_t port = 0;
    bool is_domain = false;
};

/// Parse "host:port", or a host with a separate server_port for an outbound. Port zero is invalid.
[[nodiscard]] std::expected<server_address, std::string> parse_server(
    std::string_view server,
    std::optional<std::uint16_t> server_port
);

/// How a DNS server is reached.
enum class dns_scheme
{
    local, ///< The system resolver.
    udp,   ///< Plain DNS over UDP, retried over TCP when truncated.
    tcp,   ///< Plain DNS over TCP.
    tls,   ///< DNS over TLS (RFC 7858).
    https, ///< DNS over HTTPS (RFC 8484), HTTP/2 or HTTP/3.
    h3,    ///< DNS over HTTPS, HTTP/3 only.
    quic,  ///< DNS over QUIC (RFC 9250).
};

/// A parsed dns_server_config::address.
struct dns_server_address
{
    dns_scheme scheme = dns_scheme::udp;
    /// IP literal (IPv6 without brackets) or domain name; empty for local.
    std::string host;
    /// The given port, else the scheme's default: 53 (udp, tcp), 853 (tls, quic), 443 (https, h3); 0 for local.
    std::uint16_t port = 0;
    /// https, h3: the URL path with its query, default "/dns-query".
    std::string path;
    bool is_domain = false;
};

/// Parse a DNS server address: "local", a bare IP with optional port ("1.1.1.1", "[2606:4700::1111]:53"), or
/// "<scheme>://host[:port][/path]" with scheme udp, tcp, tls, https, h3 or quic (a path only for https and h3).
[[nodiscard]] std::expected<dns_server_address, std::string> parse_dns_address(std::string_view text);

/// The ports of a hysteria2 outbound's server_ports: single ports ("443") and ranges with both ends
/// ("20000:30000"), sorted and without duplicates.
[[nodiscard]] std::expected<std::vector<std::uint16_t>, std::string> parse_server_ports(
    const std::vector<std::string>& entries
);

/// A parsed port_range / source_port_range entry.
struct port_range
{
    std::uint16_t first = 1;
    std::uint16_t last = 65535;
};

/// Parse "1000:2000", ":3000" or "4000:" (sing-box syntax). Ports are 1-65535 and first <= last.
[[nodiscard]] std::expected<port_range, std::string> parse_port_range(std::string_view text);
} // namespace tau::edge::config

/// outbound_config::default_ is the TOML key "default" (a C++ keyword). Declared here, with the structs, so that every
/// translation unit reading or writing an outbound_config sees the same names.
template <>
struct glz::meta<tau::edge::config::outbound_config>
{
    static constexpr auto modify = glz::object("default", &tau::edge::config::outbound_config::default_);
};
