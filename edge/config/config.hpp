#pragma once

#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace tau::edge::config
{
// The structs below mirror tauedge.toml one-to-one; glaze reflects them, so a field's name is its TOML key.
// Unknown keys are errors. Values that need interpretation (durations, listen addresses) stay strings here
// and are checked by validate(), which reports every problem with its TOML path.

struct node_config
{
    std::string id;
    /// Any of "client", "server", "gateway".
    std::vector<std::string> roles;
};

struct log_config
{
    /// "debug", "info", "warn" or "error".
    std::string level = "info";
};

struct backend_config
{
    std::string url;
    std::string token_file;
    /// Sections owned by the backend: "users", "limits", "routes".
    std::vector<std::string> managed;
    std::string sync_interval = "60s";
    std::string report_interval = "60s";
};

struct reality_config
{
    std::string dest;
    std::vector<std::string> server_names;
    std::string private_key_file;
    std::vector<std::string> short_ids;
};

struct obfs_config
{
    std::string type;
    std::string password_file;
};

struct bandwidth_config
{
    std::string up;
    std::string down;
};

/// Linux policy routing of a TUN inbound (tau::tun::linux_policy_routing): the routes go into their own table and
/// packets without `fwmark` are sent there, as wg-quick does.
struct policy_routing_config
{
    std::uint32_t table = 0x7461;
    std::uint32_t fwmark = 0x7461;
    std::uint32_t priority = 7461;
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
};

struct inbound_config
{
    std::string tag;
    /// Protocol name, e.g. "mixed", "vless", "anytls", "hysteria2", "wireguard", "tun".
    std::string type;
    /// "host:port", "[v6]:port", optionally suffixed with "/tcp" or "/udp". Not used by "tun".
    std::string listen;
    std::optional<std::string> flow;
    std::optional<reality_config> reality;
    std::optional<obfs_config> obfs;
    std::optional<bandwidth_config> bandwidth;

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
};

struct outbound_config
{
    std::string tag;
    /// "direct".
    std::string type;
    /// direct: the interface its sockets leave through, whatever the routing table says. "auto" follows the
    /// system's default interface across network changes (the default when the node has a TUN inbound); "none"
    /// binds nothing.
    std::optional<std::string> bind_interface;
    /// direct, Linux: SO_MARK on every socket (needs CAP_NET_ADMIN). With a TUN inbound using policy_routing, its
    /// fwmark is the default.
    std::optional<std::uint32_t> routing_mark;
    /// direct: bounds name resolution plus the TCP handshake. Default "10s".
    std::optional<std::string> connect_timeout;
};

struct vnet_config
{
    std::string ipv4_pool;
    std::uint8_t per_account_prefix = 24;
    std::string ipv6_pool;
};

struct edge_config
{
    node_config node;
    log_config log;
    std::optional<backend_config> backend;
    std::vector<inbound_config> inbound;
    /// The first one is the default; none means an implicit direct outbound. Optional rather than an empty vector:
    /// glaze v9.1 writes an empty array of tables as `outbound = []` after the last [[inbound]], where it would be
    /// read back as a key of that inbound.
    std::optional<std::vector<outbound_config>> outbound;
    std::optional<vnet_config> vnet;
};

/// A parse or validation problem; `path` is the TOML location such as "inbound[1].listen" (empty for syntax errors).
struct problem
{
    std::string path;
    std::string message;
};

/// Parse TOML text. Syntax errors and unknown keys are returned as one problem with glaze's located message.
[[nodiscard]] std::expected<edge_config, std::vector<problem>> parse(std::string_view toml);
/// Read and parse a file, then validate it.
[[nodiscard]] std::expected<edge_config, std::vector<problem>> load(const std::filesystem::path& file);
/// Semantic checks: required fields, known roles/types/levels, unique tags, listen addresses, durations, TUN
/// prefixes and DNS settings. What depends on the platform (a TUN device needs an address on desktops, policy
/// routing is Linux-only) is checked by edge/node.
[[nodiscard]] std::vector<problem> validate(const edge_config& config);
/// Serialize back to TOML (normalized form, used by `tauedge check --dump` and config export).
[[nodiscard]] std::expected<std::string, std::string> to_toml(const edge_config& config);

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

/// Parse an inbound listen string. The host must be an IP literal (no DNS at bind time).
[[nodiscard]] std::expected<listen_address, std::string> parse_listen(std::string_view text);
} // namespace tau::edge::config
