#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace tau::cluster
{
namespace fs = std::filesystem;
constexpr std::size_t max_config = 256 * 1024;

struct center
{
    std::string id, host, server_name, certificate, alternate_certificate, membership_pin;
    std::uint16_t port = 0;
};

struct publication
{
    std::string node, certificate, source, alternate_certificate;
    bool replicate = false;
    std::uint32_t batch = 0;
};

struct transport
{
    std::string type, host, server_name, ca, secret_file, flow, public_key, short_id, bind_interface;
    std::uint16_t port = 0;
};

struct settings
{
    std::string cluster, node, ca, certificate, key, output, bind;
    std::vector<center> centers;
    std::vector<publication> publish;
    std::optional<transport> via;
    std::optional<std::uint32_t> watch_interval_ms;
};

struct snapshot
{
    std::uint64_t revision;
    std::string digest;
};

void require(bool condition, const char* error);
std::string read_file(const fs::path& path);
std::string digest(std::string_view text);
settings load(const fs::path& path);
snapshot inspect(const settings& config, const std::string& node, const std::string& text);

struct receipt
{
    std::string node, hash;
    std::uint64_t revision = 0;
    bool installed = false, applied = false;
};

std::vector<receipt> read_status(const settings&);
std::string published(const settings&, const publication&, bool leader);
std::string partial(const publication&);
void append_chunk(
    const settings&,
    const publication&,
    std::string prefix,
    std::string_view data,
    std::string hash,
    std::size_t total
);
receipt progress(const settings&, const publication&, const snapshot&, bool installed = false, bool applied = false);
bool install(const settings& config, const std::string& text);
} // namespace tau::cluster
