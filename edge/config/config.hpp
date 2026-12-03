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

struct inbound_config
{
    std::string tag;
    /// Protocol name, e.g. "mixed", "vless", "anytls", "hysteria2", "wireguard".
    std::string type;
    /// "host:port", "[v6]:port", optionally suffixed with "/tcp" or "/udp".
    std::string listen;
    std::optional<std::string> flow;
    std::optional<reality_config> reality;
    std::optional<obfs_config> obfs;
    std::optional<bandwidth_config> bandwidth;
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
/// Semantic checks: required fields, known roles/types/levels, unique tags, listen addresses, durations.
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
