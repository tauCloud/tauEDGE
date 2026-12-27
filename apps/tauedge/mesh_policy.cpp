#include <pace/net/address.hpp>
#include <pace/net/local.hpp>
#include "mesh.hpp"

#include <glaze/json.hpp>
#include <glaze/toml.hpp>

namespace tau::mesh
{
static void label(const std::string& v)
{
    check(
        !v.empty() && v.size() <= 64 && v[0] != '_' && v[0] != '-'
            && v.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_-") == v.npos,
        "invalid name"
    );
}

static void validate_scope(const auto& v)
{
    label(v.id);
    label(v.kind);
    label(v.resource);
    label(v.tenant);
    check(v.kind == "port" || v.kind == "vnet" || v.kind == "site" || v.kind == "exit");
}

static void pins(const strings& list)
{
    check(list.size() == 1 || list.size() == 2);
    for (const auto& pin : list)
    {
        check(pin.size() == 64 && pin.find_first_not_of("0123456789abcdef") == pin.npos);
    }
}

static void local(const fs::path& root, std::string& socket)
{
    auto path = root / socket;
    auto perms = fs::status(path.parent_path()).permissions();
    check(
        pace::local::peer_credentials_supported() && !socket.empty() && !socket.contains('\0') && path.has_filename()
            && (perms & (fs::perms::group_write | fs::perms::others_write)) == fs::perms::none,
        "unsafe local socket"
    );
    socket = path.string();
}

static std::string credentials(const fs::path& root, const auto& cfg, pace::tls::config& tls)
{
    auto cert = read(root / cfg.cert);
    auto ca = read(root / cfg.ca);
    auto key = read(root / cfg.key);
    tls.identity =
        std::make_shared<pace::crypto::credentials>(pace::crypto::certificates_from_pem(cert), pace::as_bytes(key));
    tls.alpn = {protocol};
    tls.version = pace::tls::protocol_version::tls13;
    pace::tls::load_verify_pem(tls, ca);
    return digest(ca) + digest(cert);
}

adapter load_adapter(const fs::path& file, pace::tls::config& tls)
{
    adapter a;
    auto raw = read(file);
    check(!glz::read_toml(a, raw), "invalid mesh adapter");
    if (a.server_uid)
    {
        check(
            *a.server_uid < UINT32_MAX && a.cert.empty() && a.key.empty() && a.ca.empty() && a.pins.empty() && !a.port
        );
        local(file.parent_path(), a.socket);
    }
    else
    {
        check(a.socket.empty() && a.program.empty() && a.port && !a.server_name.empty());
        pins(a.pins);
        credentials(file.parent_path(), a, tls);
    }
    return a;
}

topology::topology(const fs::path& file)
    : root(file.parent_path())
{
    auto raw = read(file);
    auto err = glz::read_toml(p, raw);
    check(!err, "invalid mesh TOML");
    label(p.node);
    check(
        p.revision > 0 && p.port && pace::net::ip_address::parse(p.listen) && p.peer.size() <= 256
        && p.service.size() <= 256 && p.grant.size() <= 1024
    );
    if (p.local)
    {
        local(root, p.local->socket);
    }
    fingerprint = digest(raw + credentials(root, p, tls));
    auto own = digest(pace::as_string_view(tls.identity->chain().front()));
    std::set<std::string> ids{p.node};
    std::set<unsigned> ports{p.port};
    auto pair = [&](const auto& e)
    {
        pins(e.pins);
        for (auto& pin : e.pins)
        {
            check(pin != own && actors.emplace(pin, e.id).second, "shared identity");
        }
    };
    for (auto& e : p.peer)
    {
        label(e.id);
        check(ids.insert(e.id).second && e.port && !e.host.empty() && e.host.size() <= 253 && !e.server_name.empty());
        pair(e);
        peers.emplace(e.id, e);
    }
    for (auto& e : p.service)
    {
        validate_scope(e);
        check(ids.insert(e.id).second);
        if (e.uid)
        {
            check(p.local && *e.uid < UINT32_MAX && e.pins.empty() && users.emplace(*e.uid, e.id).second);
        }
        else
        {
            pair(e);
        }
        if (e.bind)
        {
            check(
                *e.bind && ports.insert(*e.bind).second && !e.file && !e.target && !e.delivery && !e.routes.empty()
                && e.routes.size() <= 8
            );
        }
        else
        {
            check(e.routes.empty() && origins.emplace(resource(e), e.id).second);
            if (e.kind == "site")
            {
                check(e.file && !e.file->empty() && !e.target && !e.delivery);
            }
            else
            {
                check(!e.file && e.target && *e.target);
            }
            if (e.delivery)
            {
                auto& d = *e.delivery;
                label(d.instance);
                check(
                    !d.config.empty() && !d.bin_dir.empty() && !d.directory.empty()
                    && (e.kind == "port" ? (d.program == "port-server" || d.program == "port-client")
                                         : d.program == "wave")
                );
            }
        }
        services.emplace(e.id, e);
    }
    check(!p.local || !users.empty());
    using net = pace::net::ip_prefix;
    std::map<std::string, std::vector<std::pair<net, std::string>>> networks;
    for (auto& g : p.grant)
    {
        validate_scope(g);
        check(
            grants.emplace(g.id, g).second && g.expires > 0 && g.path.size() >= 2 && g.path.size() <= 5
            && !g.actions.empty() && g.actions.size() <= 6
        );
        for (auto& id : g.path)
        {
            label(id);
        }
        check(std::set<std::string>(g.path.begin(), g.path.end()).size() == g.path.size());
        auto i = std::ranges::find(g.path, p.node);
        check(
            i != g.path.end() && (i == g.path.begin() || peers.contains(i[-1]))
            && (i + 1 == g.path.end() ? origins.contains(resource(g)) : peers.contains(i[1]))
        );
        for (auto& a : g.actions)
        {
            check(
                a == "monitor"
                || (g.kind == "site" ? (a == "read" || a == "invalidate") : (a == "connect" || a == "write"))
            );
            if (g.path.size() > 2)
            {
                check(a == "read" || a == "monitor");
            }
        }
        if (g.path.size() > 2)
        {
            check(g.kind == "site" && g.parent.has_value());
            label(*g.parent);
        }
        else
        {
            check(!g.parent);
        }
        if (g.kind == "vnet")
        {
            check(g.source_net && g.destination_net);
            auto src = net::parse(*g.source_net), dst = net::parse(*g.destination_net);
            check(src && dst && src->address().family() == dst->address().family());
            auto add = [&](net n, const std::string& owner)
            {
                check(n.length() && n.network() == n.address());
                for (auto& [other, id] : networks[g.tenant])
                {
                    check(
                        (!other.contains(n.address()) && !n.contains(other.address()))
                            || (n.to_string() == other.to_string() && owner == id),
                        "ambiguous network"
                    );
                }
                networks[g.tenant].emplace_back(n, owner);
            };
            add(*src, g.path.front());
            add(*dst, g.path.back());
        }
        else
        {
            check(!g.source_net && !g.destination_net);
        }
    }
    for (auto& g : p.grant)
    {
        if (g.parent && g.path.front() != p.node)
        {
            auto& parent = grants.at(*g.parent);
            check(
                parent.path == strings(g.path.begin() + 1, g.path.end()) && resource(parent) == resource(g)
                && parent.expires >= g.expires
            );
            for (auto& a : g.actions)
            {
                check(has(parent.actions, a));
            }
        }
    }
    for (auto& e : p.service)
    {
        check(!e.target || !ports.contains(*e.target));
        for (auto& id : e.routes)
        {
            auto& g = grants.at(id);
            check(g.path.front() == p.node && resource(g) == resource(e));
        }
    }
}

store::store(const topology& t)
    : path(t.root / "mesh.state")
    , lock(t.root / "mesh.lock", local_file::mode::lock, "mesh")
{
    (void)lock.size();
    if (fs::exists(fs::symlink_status(path)))
    {
        auto raw = read(path, 8 * limit);
        check(!glz::read_json(state, raw) && state.node == t.p.node && state.revision > 0, "bad mesh state");
        check(
            state.revision < t.p.revision || (state.revision == t.p.revision && state.fingerprint == t.fingerprint),
            "stale or conflicting policy"
        );
    }
    else
    {
        check(
            !fs::exists(fs::symlink_status(t.root / "mesh.sqlite3")),
            "migrate existing mesh.sqlite3 before starting"
        );
    }
    if (state.revision < t.p.revision)
    {
        state.node = t.p.node;
        state.fingerprint = t.fingerprint;
        state.revision = t.p.revision;
        save(state);
    }
}

void store::save(const ledger& next)
{
    auto text = glz::write_json(next).value();
    check(text.size() <= 8 * limit);
    files::publish(path, text, "mesh");
}

record store::get(const std::string& key) const
{
    auto found = state.entries.find(key);
    return found == state.entries.end() ? record{} : found->second;
}

bool store::update(const std::string& key, number version, number until)
{
    auto old = get(key);
    record entry{version, state.revision, until};
    check(version > 0 && (version > old.version || old == entry), "stale or conflicting version");
    if (old == entry)
    {
        return false;
    }
    auto next = state;
    next.entries[key] = entry;
    save(next);
    state = std::move(next);
    return true;
}
} // namespace tau::mesh
