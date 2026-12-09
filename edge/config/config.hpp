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

#include <glaze/core/common.hpp>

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
    /// Any of "client", "server", "gateway".
    std::vector<std::string> roles;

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

    friend bool operator==(const backend_config&, const backend_config&) = default;
};

struct reality_config
{
    std::string dest;
    std::vector<std::string> server_names;
    std::string private_key_file;
    std::vector<std::string> short_ids;

    friend bool operator==(const reality_config&, const reality_config&) = default;
};

struct obfs_config
{
    std::string type;
    std::string password_file;

    friend bool operator==(const obfs_config&, const obfs_config&) = default;
};

struct bandwidth_config
{
    std::string up;
    std::string down;

    friend bool operator==(const bandwidth_config&, const bandwidth_config&) = default;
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

/// A username and password accepted by a mixed/socks/http inbound, or sent by a socks/http outbound. SOCKS5
/// (RFC 1929) limits both to 1-255 bytes.
struct user_config
{
    std::string username;
    std::string password;

    friend bool operator==(const user_config&, const user_config&) = default;
};

struct inbound_config
{
    std::string tag;
    /// Protocol name, e.g. "mixed", "socks", "http", "vless", "anytls", "hysteria2", "wireguard", "tun".
    std::string type;
    /// "host:port", "[v6]:port", optionally suffixed with "/tcp" or "/udp". Port 0 lets the system pick a free port
    /// (the node logs it; for tests). Not used by "tun". mixed, socks and http listen on TCP only.
    std::string listen;
    std::optional<std::string> flow;
    std::optional<reality_config> reality;
    std::optional<obfs_config> obfs;
    std::optional<bandwidth_config> bandwidth;

    // ---- type = "mixed", "socks", "http" (sing-box's mixed/socks/http inbounds) ----
    /// Accepted credentials; none (or unset) means no authentication.
    std::optional<std::vector<user_config>> users;
    /// socks, mixed: accept UDP ASSOCIATE. Default true.
    std::optional<bool> udp;
    /// Bounds the protocol handshake of a new connection (greeting, authentication, request). Default "10s".
    std::optional<std::string> handshake_timeout;

    // ---- every type: protocol sniffing of new sessions (edge/route) ----
    /// Sniff the protocol (TLS SNI, HTTP Host, QUIC, DNS, ...) for routing. Default: route.sniff, else false.
    std::optional<bool> sniff;
    /// Replace the destination with the sniffed domain. Default: route.sniff_override_destination, else false.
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

    friend bool operator==(const inbound_config&, const inbound_config&) = default;
};

/// TLS to a proxy server (http outbound).
struct outbound_tls_config
{
    bool enabled = false;
    /// SNI and the name verified in the certificate. Default: the server's host.
    std::optional<std::string> server_name;
    /// Accept any certificate. For tests only.
    std::optional<bool> insecure;

    friend bool operator==(const outbound_tls_config&, const outbound_tls_config&) = default;
};

struct outbound_config
{
    std::string tag;
    /// "direct", "block", "socks", "http", "selector" or "urltest".
    std::string type;

    // ---- dialing: direct, socks, http (without detour) ----
    /// The interface sockets leave through, whatever the routing table says. "auto" follows the system's default
    /// interface across network changes (the default for direct with a TUN inbound); "none" binds nothing.
    std::optional<std::string> bind_interface;
    /// Linux: SO_MARK on every socket (needs CAP_NET_ADMIN). With a TUN inbound using policy_routing, its fwmark is
    /// the default.
    std::optional<std::uint32_t> routing_mark;
    /// Bounds name resolution plus the TCP handshake. Default "10s".
    std::optional<std::string> connect_timeout;

    // ---- socks, http: the proxy server ----
    /// "host", with server_port, or "host:port" / "[v6]:port". The host may be a domain name.
    std::optional<std::string> server;
    std::optional<std::uint16_t> server_port;
    /// socks: the SOCKS version; only "5" (the default) is supported.
    std::optional<std::string> version;
    /// SOCKS5 username/password authentication (RFC 1929), or HTTP Basic proxy authorization. Both or neither.
    std::optional<std::string> username;
    std::optional<std::string> password;
    /// http: TLS to the proxy (an https:// proxy).
    std::optional<outbound_tls_config> tls;
    /// socks, http: reach the server through this outbound (by tag) instead of dialing directly.
    std::optional<std::string> detour;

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
    /// Inbound usernames (users of mixed/socks/http inbounds).
    std::optional<std::vector<std::string>> user;
    /// Sniffed protocols: "http", "tls", "quic", "dns", "stun", "bittorrent", "dtls", "ssh", "rdp", "ntp".
    std::optional<std::vector<std::string>> protocol;
    std::optional<bool> invert;

    /// Top-level rules: "route" (the default), "reject" or "hijack-dns".
    std::optional<std::string> action;
    /// action = "route": the outbound tag.
    std::optional<std::string> outbound;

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

    friend bool operator==(const vnet_config&, const vnet_config&) = default;
};

/// The tag of the outbound used when a configuration declares none.
inline constexpr std::string_view implicit_outbound_tag = "direct";

struct edge_config
{
    node_config node;
    log_config log;
    std::optional<backend_config> backend;
    std::vector<inbound_config> inbound;
    /// The first one is the default; none means an implicit direct outbound tagged implicit_outbound_tag.
    std::optional<std::vector<outbound_config>> outbound;
    std::optional<route_config> route;
    std::optional<dns_config> dns;
    std::optional<vnet_config> vnet;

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

/// Parse each source, merge them in order, then validate the result (and run `extra`). How sources merge (the
/// conf.d rules):
/// - arrays of tables are appended in source order: [[inbound]], [[outbound]], [[route.rules]], [[dns.servers]],
///   [[dns.rules]]. The first [[outbound]] of the merged list is the default.
/// - [route] and [dns] are merged key by key: each of their other keys (final, strategy, cache, ...) may be set in
///   one source only.
/// - every other top-level table or key ([node], [log], [backend], [vnet]) belongs to one source as a whole.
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

/// Read config_files(file) and parse_sources() them, named by their paths.
[[nodiscard]] std::expected<edge_config, std::vector<problem>> load(
    const std::filesystem::path& file,
    const checker& extra = {}
);

/// Semantic checks: required fields, known roles/types/levels, unique tags, listen and server addresses,
/// durations, TUN prefixes and DNS settings, route and DNS rules (CIDRs, port ranges, regexes), and references:
/// every outbound tag used by a rule, route.final, a group or a detour exists, groups and detours form no cycle,
/// DNS rules and resolvers name existing servers. What depends on the platform (a TUN device needs an address on
/// desktops, policy routing is Linux-only) is checked by edge/node.
[[nodiscard]] std::vector<problem> validate(const edge_config& config);
/// Serialize back to TOML (normalized form, used by `tauedge check --dump` and config export).
[[nodiscard]] std::expected<std::string, std::string> to_toml(const edge_config& config);

/// The outbound tags a configuration defines: its [[outbound]] tags, or implicit_outbound_tag when it has none.
[[nodiscard]] std::vector<std::string> outbound_tags(const edge_config& config);

/// "500ms", "30s", "5m", "1h", or a sum such as "1h30m".
[[nodiscard]] std::optional<std::chrono::milliseconds> parse_duration(std::string_view text);

enum class transport
{
    tcp,
    udp,
};

struct listen_address
{
    std::string host;
    std::uint16_t port = 0;
    std::optional<config::transport> transport; ///< Unset means the protocol's default.
};

/// Parse an inbound listen string. The host must be an IP literal (no DNS at bind time); the port may be 0.
[[nodiscard]] std::expected<listen_address, std::string> parse_listen(std::string_view text);

/// A proxy server address (socks/http outbounds).
struct server_address
{
    /// An IP literal (IPv6 without brackets) or a domain name.
    std::string host;
    std::uint16_t port = 0;
    bool is_domain = false;
};

/// The server of a socks/http outbound: `server` as "host:port", or "host" with `server_port`.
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
