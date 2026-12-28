#include <pace/net/address.hpp>
#include "cluster.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <set>
#include <stdexcept>
#include <thread>

#include <edge/backend/signature.hpp>
#include <edge/config/config.hpp>
#include <edge/core/detail/local_file.hpp>
#include <edge/node/node.hpp>
#include <glaze/json.hpp>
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

static std::vector<receipt> status_once(const settings& s)
{
    if (s.bind.empty())
    {
        receipt state{s.node, {}};
        if (fs::exists(fs::symlink_status(s.output)))
        {
            auto value = inspect(s, s.node, read_file(s.output));
            state = {
                s.node,
                value.digest,
                value.revision,
                true,
                fs::exists(fs::symlink_status(s.output + ".applied"))
                    && read_file(s.output + ".applied") == value.digest
            };
        }
        return {state};
    }
    std::vector<receipt> results;
    for (const auto& p : s.publish)
    {
        const auto text = published(s, p, false);
        results.push_back(text.empty() ? receipt{p.node, {}} : progress(s, p, inspect(s, p.node, text)));
    }
    return results;
}

std::vector<receipt> read_status(const settings& s)
{
    // Only the offline command may wait. Retry the entire observation so
    // that a replaced receipt never gets paired with a previously read file.
    // No partial rows have been emitted if any publication needs a retry.
    for (unsigned attempt = 0;; ++attempt)
    {
        try
        {
            return status_once(s);
        }
        catch (const files::unlinked_snapshot&)
        {
            if (attempt >= 10)
            {
                throw;
            }
        }
        catch (const std::system_error& e)
        {
#ifdef _WIN32
            const bool busy = e.code() == std::error_code(ERROR_SHARING_VIOLATION, std::system_category());
#else
            const bool busy = e.code() == std::errc::operation_would_block;
#endif
            if (!busy || attempt >= 10)
            {
                throw;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1u << std::min(attempt, 6u)));
    }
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
        if (!c.alternate_certificate.empty())
        {
            resolve(c.alternate_certificate);
        }
        require(
            c.membership_pin.empty()
                || (c.membership_pin.size() == 64
                    && c.membership_pin.find_first_not_of("0123456789abcdef") == std::string::npos),
            "invalid membership pin"
        );
    }
    if (ids.contains(s.node))
    {
        require(!s.watch_interval_ms, "watch_interval_ms requires a branch");
        require(s.output.empty() && !s.bind.empty() && !s.publish.empty(), "center requires bind and publish only");
        std::set<std::string> paths;
        require(s.publish.size() <= 256, "too many publications");
        for (auto& p : s.publish)
        {
            require(identifier(p.node) && ids.insert(p.node).second, "invalid or duplicate publication");
            resolve(p.certificate);
            if (!p.alternate_certificate.empty())
            {
                resolve(p.alternate_certificate);
            }
            resolve(p.source);
            for (auto suffix : {"", ".receipt", ".replica", ".partial"})
            {
                require(paths.insert(p.source + suffix).second, "overlapping publication paths");
            }
        }
    }
    else
    {
        require(s.bind.empty() && s.publish.empty(), "branch cannot publish");
        require(
            !s.watch_interval_ms || (*s.watch_interval_ms >= 250 && *s.watch_interval_ms <= 60000),
            "watch_interval_ms must be 250..60000"
        );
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
        // The sibling writer lock serializes syncs. Identical snapshots need
        // only a shared read, including the normal periodic watch refresh.
        if (read_file(s.output) == text)
        {
            return false;
        }
        // Recheck under the exclusive handle before replacing a changed file.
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

static bool present(const std::string& path)
{
    return fs::exists(fs::symlink_status(path));
}

// Never overwrite operator input. A promoted replica can continue serving without a source.
std::string published(const settings& s, const publication& p, bool leader)
{
    if (!p.replicate)
    {
        return read_file(p.source);
    }
    auto path = p.source + ".replica";
    std::string current;
    snapshot prev{};
    if (present(path))
    {
        current = read_file(path);
        prev = inspect(s, p.node, current);
    }
    if (leader && present(p.source))
    {
        auto text = read_file(p.source);
        auto next = inspect(s, p.node, text);
        require(next.revision != prev.revision || next.digest == prev.digest, "conflicting replica");
        if (next.revision > prev.revision)
        {
            files::publish(path, text, "cluster");
            return text;
        }
    }
    return current;
}

std::string partial(const publication& p)
{
    auto path = p.source + ".partial";
    if (!present(path))
    {
        return {};
    }
    return local_file(path, local_file::mode::reader, "cluster").read(max_config + 64);
}

void append_chunk(
    const settings& s,
    const publication& p,
    std::string prefix,
    std::string_view data,
    std::string hash,
    std::size_t total
)
{
    require(hash.size() == 64 && total <= max_config && !data.empty() && data.size() <= 65536, "invalid chunk");
    if (!prefix.starts_with(hash))
    {
        prefix = hash;
    }
    prefix += data;
    require(prefix.size() <= total + 64, "invalid partial size");
    if (prefix.size() != total + 64)
    {
        files::publish(p.source + ".partial", prefix, "cluster");
        return;
    }
    auto text = prefix.substr(64);
    auto next = inspect(s, p.node, text);
    require(next.digest == hash, "bad replica digest");
    auto prior = published(s, p, false);
    if (!prior.empty())
    {
        auto prev = inspect(s, p.node, prior);
        require(
            next.revision > prev.revision || (next.revision == prev.revision && hash == prev.digest),
            "replica rollback or conflict"
        );
    }
    files::publish(p.source + ".replica", text, "cluster");
    fs::remove(p.source + ".partial");
}

// A report is historical evidence from the pinned branch, scoped to these exact bytes.
receipt progress(const settings&, const publication& p, const snapshot& snapshot, bool installed, bool applied)
{
    auto path = p.source + ".receipt";
    receipt state{p.node, snapshot.digest, snapshot.revision};
    if (present(path))
    {
        receipt old;
        auto raw = read_file(path);
        require(!glz::read_json(old, raw) && old.node == p.node, "invalid receipt");
        if (old.hash == snapshot.digest && old.revision == snapshot.revision)
        {
            state = old;
        }
        else if (old.revision >= snapshot.revision)
        {
            return state;
        }
    }
    if (installed && (!state.installed || (applied && !state.applied)))
    {
        state.installed = true;
        state.applied = applied;
        files::publish(path, glz::write_json(state).value(), "cluster");
    }
    return state;
}
} // namespace tau::cluster
