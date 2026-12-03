#include <edge/config/config.hpp>

#include <tau/proxy/address.hpp>

#include <glaze/toml.hpp>

#include <algorithm>
#include <charconv>
#include <format>
#include <fstream>
#include <iterator>
#include <set>
#include <sstream>

namespace tau::edge::config
{
namespace
{
constexpr std::string_view known_roles[] = {"client", "server", "gateway"};
constexpr std::string_view known_inbound_types[] = {"mixed", "socks", "http", "vless", "anytls", "hysteria2",
                                                    "trojan", "shadowsocks", "tuic", "wireguard", "ikev2", "frps"};
constexpr std::string_view known_managed[] = {"users", "limits", "routes"};
constexpr std::string_view known_levels[] = {"debug", "info", "warn", "error"};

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

void check_duration(std::vector<problem>& out, std::string path, std::string_view value)
{
    if (!parse_duration(value))
    {
        out.push_back({std::move(path), std::format("invalid duration \"{}\" (use e.g. 500ms, 30s, 5m, 1h)", value)});
    }
}
} // namespace

std::optional<std::chrono::milliseconds> parse_duration(std::string_view text)
{
    if (text.empty())
    {
        return std::nullopt;
    }
    std::chrono::milliseconds total{0};
    while (!text.empty())
    {
        std::uint64_t value = 0;
        const auto [next, error] = std::from_chars(text.data(), text.data() + text.size(), value);
        if (error != std::errc{} || next == text.data())
        {
            return std::nullopt;
        }
        text.remove_prefix(static_cast<std::size_t>(next - text.data()));
        std::uint64_t scale = 0;
        if (text.starts_with("ms"))
        {
            scale = 1;
            text.remove_prefix(2);
        }
        else if (text.starts_with("s"))
        {
            scale = 1000;
            text.remove_prefix(1);
        }
        else if (text.starts_with("m"))
        {
            scale = 60'000;
            text.remove_prefix(1);
        }
        else if (text.starts_with("h"))
        {
            scale = 3'600'000;
            text.remove_prefix(1);
        }
        else
        {
            return std::nullopt;
        }
        if (value > static_cast<std::uint64_t>(std::chrono::milliseconds::max().count()) / scale)
        {
            return std::nullopt;
        }
        total += std::chrono::milliseconds(static_cast<std::chrono::milliseconds::rep>(value * scale));
    }
    return total;
}

std::expected<listen_address, std::string> parse_listen(std::string_view text)
{
    listen_address result;
    if (const auto slash = text.rfind('/'); slash != std::string_view::npos)
    {
        const auto suffix = text.substr(slash + 1);
        if (suffix == "tcp")
        {
            result.transport = transport::tcp;
        }
        else if (suffix == "udp")
        {
            result.transport = transport::udp;
        }
        else
        {
            return std::unexpected(std::format("unknown transport suffix \"/{}\" (use /tcp or /udp)", suffix));
        }
        text = text.substr(0, slash);
    }
    auto parsed = tau::proxy::parse_destination(text);
    if (!parsed)
    {
        return std::unexpected(parsed.error());
    }
    if (parsed->is_domain())
    {
        return std::unexpected("listen host must be an IP address");
    }
    if (parsed->port == 0)
    {
        return std::unexpected("listen address needs a non-zero port");
    }
    result.host = tau::proxy::format_host(parsed->host);
    result.port = parsed->port;
    return result;
}

std::expected<edge_config, std::vector<problem>> parse(std::string_view toml)
{
    edge_config result;
    if (const auto error = glz::read_toml(result, toml))
    {
        return std::unexpected(std::vector<problem>{{"", glz::format_error(error, toml)}});
    }
    return result;
}

std::expected<edge_config, std::vector<problem>> load(const std::filesystem::path& file)
{
    std::ifstream stream(file, std::ios::binary);
    if (!stream)
    {
        return std::unexpected(std::vector<problem>{{"", std::format("cannot open {}", file.string())}});
    }
    const std::string text{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
    auto parsed = parse(text);
    if (!parsed)
    {
        return parsed;
    }
    if (auto problems = validate(*parsed); !problems.empty())
    {
        return std::unexpected(std::move(problems));
    }
    return parsed;
}

std::vector<problem> validate(const edge_config& config)
{
    std::vector<problem> out;
    if (config.node.id.empty())
    {
        out.push_back({"node.id", "required"});
    }
    if (config.node.roles.empty())
    {
        out.push_back({"node.roles", std::format("at least one of: {}", join(known_roles))});
    }
    for (std::size_t i = 0; i < config.node.roles.size(); ++i)
    {
        if (!contains(known_roles, config.node.roles[i]))
        {
            out.push_back({std::format("node.roles[{}]", i),
                           std::format("unknown role \"{}\" (expected {})", config.node.roles[i], join(known_roles))});
        }
    }
    if (!contains(known_levels, config.log.level))
    {
        out.push_back({"log.level", std::format("unknown level \"{}\" (expected {})", config.log.level,
                                                join(known_levels))});
    }
    if (config.backend)
    {
        const auto& backend = *config.backend;
        if (!backend.url.starts_with("https://") && !backend.url.starts_with("http://"))
        {
            out.push_back({"backend.url", "must be an http:// or https:// URL"});
        }
        if (backend.token_file.empty())
        {
            out.push_back({"backend.token_file", "required"});
        }
        for (std::size_t i = 0; i < backend.managed.size(); ++i)
        {
            if (!contains(known_managed, backend.managed[i]))
            {
                out.push_back({std::format("backend.managed[{}]", i),
                               std::format("unknown section \"{}\" (expected {})", backend.managed[i],
                                           join(known_managed))});
            }
        }
        check_duration(out, "backend.sync_interval", backend.sync_interval);
        check_duration(out, "backend.report_interval", backend.report_interval);
    }
    std::set<std::string_view> tags;
    for (std::size_t i = 0; i < config.inbound.size(); ++i)
    {
        const auto& inbound = config.inbound[i];
        const auto path = std::format("inbound[{}]", i);
        if (inbound.tag.empty())
        {
            out.push_back({path + ".tag", "required"});
        }
        else if (!tags.insert(inbound.tag).second)
        {
            out.push_back({path + ".tag", std::format("duplicate tag \"{}\"", inbound.tag)});
        }
        if (!contains(known_inbound_types, inbound.type))
        {
            out.push_back({path + ".type", std::format("unknown inbound type \"{}\" (expected {})", inbound.type,
                                                       join(known_inbound_types))});
        }
        if (auto listen = parse_listen(inbound.listen); !listen)
        {
            out.push_back({path + ".listen", listen.error()});
        }
        if (inbound.reality && inbound.type != "vless")
        {
            out.push_back({path + ".reality", "REALITY is only available for vless inbounds"});
        }
        if (inbound.reality)
        {
            if (auto dest = tau::proxy::parse_destination(inbound.reality->dest); !dest || dest->port == 0)
            {
                out.push_back({path + ".reality.dest", "must be host:port"});
            }
            if (inbound.reality->server_names.empty())
            {
                out.push_back({path + ".reality.server_names", "at least one server name"});
            }
            if (inbound.reality->private_key_file.empty())
            {
                out.push_back({path + ".reality.private_key_file", "required"});
            }
        }
        if (inbound.obfs && inbound.type != "hysteria2")
        {
            out.push_back({path + ".obfs", "obfuscation is only available for hysteria2 inbounds"});
        }
        if (inbound.obfs && inbound.obfs->type != "salamander")
        {
            out.push_back({path + ".obfs.type", "only \"salamander\" is supported"});
        }
    }
    if (config.vnet)
    {
        if (config.vnet->per_account_prefix < 8 || config.vnet->per_account_prefix > 30)
        {
            out.push_back({"vnet.per_account_prefix", "must be between 8 and 30"});
        }
    }
    return out;
}

std::expected<std::string, std::string> to_toml(const edge_config& config)
{
    auto written = glz::write_toml(config);
    if (!written)
    {
        return std::unexpected(glz::format_error(written.error()));
    }
    return std::move(*written);
}
} // namespace tau::edge::config
