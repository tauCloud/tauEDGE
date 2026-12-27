#include <pace/net/address.hpp>
#include "cluster.hpp"

#include <algorithm>
#include <charconv>
#include <set>
#include <stdexcept>

#include <edge/backend/signature.hpp>
#include <edge/config/config.hpp>
#include <edge/core/detail/local_file.hpp>
#include <edge/node/node.hpp>
#include <glaze/toml.hpp>

namespace tau::cluster
{
namespace files = edge::detail::files;
using files::local_file;

void require(bool condition, const char* error)
{
    if (!condition)
    {
        throw std::runtime_error(error);
    }
}

std::string read_file(const fs::path& path)
{
    return local_file(path, local_file::mode::reader, "cluster").read(max_config);
}

std::string digest(std::string_view text)
{
    return edge::backend::hex(pace::crypto::digest(pace::crypto::hash::sha256, pace::as_bytes(text)));
}

static bool identifier(std::string_view id)
{
    return !id.empty() && id.size() <= 64
           && id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == id.npos;
}

settings load(const fs::path& path)
{
    settings s;
    auto text = read_file(path);
    require(!glz::read_toml(s, text), "invalid cluster TOML");
    require(identifier(s.cluster) && identifier(s.node), "invalid cluster or node id");
    require(s.centers.size() == 1 || s.centers.size() == 3 || s.centers.size() == 5, "expected 1, 3 or 5 centers");
    auto resolve = [&](std::string& file)
    {
        require(!file.empty() && !file.contains('\0'), "missing or invalid file path");
        file = (path.parent_path() / file).lexically_normal().string();
    };
    resolve(s.ca);
    resolve(s.certificate);
    resolve(s.key);
    std::set<std::string> ids;
    for (auto& c : s.centers)
    {
        require(
            identifier(c.id) && ids.insert(c.id).second && !c.host.empty() && c.port && !c.server_name.empty(),
            "invalid or duplicate center"
        );
        resolve(c.certificate);
    }
    if (ids.contains(s.node))
    {
        require(s.output.empty() && !s.bind.empty() && !s.publish.empty(), "center requires bind and publish only");
        for (auto& p : s.publish)
        {
            require(identifier(p.node) && ids.insert(p.node).second, "invalid or duplicate publication");
            resolve(p.certificate);
            resolve(p.source);
        }
    }
    else
    {
        require(s.bind.empty() && s.publish.empty(), "branch cannot publish");
        resolve(s.output);
        require(s.output.ends_with(".managed.toml"), "expected a dedicated *.managed.toml output");
    }
    if (s.via)
    {
        auto& v = *s.via;
        if (v.type == "wireguard" || v.type == "ipsec")
        {
            require(
                !v.bind_interface.empty() && v.host.empty() && !v.port && v.ca.empty() && v.secret_file.empty()
                    && v.server_name.empty() && v.public_key.empty() && v.short_id.empty() && v.flow.empty(),
                "system VPN requires bind_interface only"
            );
            for (const auto& c : s.centers)
            {
                require(
                    pace::net::ip_address::parse(c.host).has_value(),
                    "use numeric center addresses over system VPN"
                );
            }
            return s;
        }
        require(
            (v.type == "anytls" || v.type == "vless" || v.type == "hysteria2") && !v.host.empty() && v.port
                && !v.server_name.empty() && v.bind_interface.empty(),
            "invalid TIDE relay"
        );
        require(v.flow.empty() || (v.type == "vless" && v.flow == "xtls-rprx-vision"), "invalid VLESS flow");
        if (v.public_key.empty())
        {
            require(v.short_id.empty(), "short_id requires REALITY public_key");
            resolve(v.ca);
        }
        else
        {
            require(v.type == "vless" && v.ca.empty(), "REALITY requires VLESS without CA override");
        }
        resolve(v.secret_file);
    }
    return s;
}

// The revision and the exact bytes it describes are committed by one rename.
snapshot inspect(const settings& s, const std::string& node, const std::string& text)
{
    auto prefix = "# tauedge " + s.cluster + " " + node + " ";
    auto end = text.find('\n');
    require(text.size() <= max_config && text.starts_with(prefix) && end != text.npos, "wrong snapshot scope");
    if (text[end - 1] == '\r')
    {
        --end;
    }
    std::uint64_t revision = 0;
    auto [ptr, err] = std::from_chars(text.data() + prefix.size(), text.data() + end, revision);
    require(err == std::errc{} && ptr == text.data() + end && revision > 0, "invalid revision");
    return {revision, digest(text)};
}

static void validate(const settings& s, const std::string& text)
{
    require(
        edge::config::config_files(s.output).size() == 1,
        "managed gateway requires a dedicated directory without drop-ins"
    );
    const edge::config::source source{s.output, text};
    auto config = edge::config::parse_sources(std::span(&source, 1), edge::node::check);
    require(
        config && config->node.id == s.node && !config->delivery && !config->management && !config->backend,
        "invalid managed gateway or forbidden local controls"
    );
}

bool install(const settings& s, const std::string& text)
{
    auto next = inspect(s, s.node, text);
    local_file lock(s.output + ".lock", local_file::mode::lock, "cluster");
    std::optional<local_file> current;
    if (fs::exists(fs::symlink_status(s.output)))
    {
        current.emplace(s.output, local_file::mode::editor, "cluster");
        auto old = inspect(s, s.node, current->read(max_config));
        require(next.revision >= old.revision, "revision rollback");
        if (next.revision == old.revision)
        {
            require(next.digest == old.digest, "revision conflict");
            return false;
        }
    }
    validate(s, text);
    files::publish(s.output, text, "cluster", current ? files::publish_mode::replace : files::publish_mode::create);
    return true;
}
} // namespace tau::cluster
