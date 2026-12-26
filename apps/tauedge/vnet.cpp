#ifndef TAUEDGE_GATEWAY_ONLY
#include "vnet.hpp"

#include <pace/net/buffer.hpp>
#include <pace/runtime.hpp>

#include <filesystem>
#include <functional>
#include <print>
#include <stdexcept>

#include <edge/backend/json.hpp>
#include <edge/core/detail/publishing.hpp>
#include <edge/node/credentials.hpp>
#include <edge/services/vnet/addressing.hpp>
#include <edge/services/vnet/dynamic.hpp>

namespace tau::edge::cli
{
namespace dynamic_network
{
namespace net = services::vnet;
namespace crypto = pace::crypto;
using std::filesystem::path;

struct device
{
    std::string id, token_file, revoked_file;
    unsigned host = 0;
};

struct account
{
    std::string id;
    std::string token_file;
    unsigned capacity = 0;
    std::vector<device> devices;
    bool direct = false, gateway_metered = false;
};

struct peer_link
{
    std::string peer, account, token_file;
    std::vector<unsigned> local_hosts, remote_hosts;
    std::string host, server_name, ca_file;
    std::optional<std::string> remote_subnet;
    bool directory = false;
    std::string revoked_file;
    std::uint16_t port = 0;
};

struct server
{
    std::string host;
    std::uint16_t port = 0;
    std::string subnet;
    std::string certificate_file;
    std::string key_file;
    std::vector<account> accounts;
    std::string node_id;
    std::vector<peer_link> links;
};

struct client
{
    std::string host;
    std::uint16_t port = 0;
    std::string subnet;
    std::string server_name;
    std::string ca_file;
    std::string token_file;
    bool direct = false;
    std::vector<std::string> peer_routes;
};

std::string read(const path& dir, const std::string& file)
{
    if (file.empty() || file.contains('\0'))
    {
        throw std::invalid_argument("expected a vnet file path");
    }
    return node::read_file((dir / file).string(), "vnet");
}

crypto::secret_buffer token(const path& dir, const std::string& file)
{
    auto value = read(dir, file);
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r'))
    {
        value.pop_back();
    }
    crypto::secret_buffer secret;
    secret.assign(pace::as_bytes(value));
    crypto::erase(std::as_writable_bytes(std::span(value)));
    if (secret.size() < 32 || secret.size() > 256)
    {
        throw std::invalid_argument("expected a 32 to 256 byte vnet token");
    }
    return secret;
}

std::function<bool()> revocation(const path& dir, const std::string& file)
{
    if (file.empty())
    {
        return {};
    }
    if (file.contains('\0'))
    {
        throw std::invalid_argument("invalid revocation marker");
    }
    return [marker = dir / file]()
    {
        std::error_code ec;
        return std::filesystem::exists(marker, ec) || bool(ec);
    };
}

net::link_options parse(auto& config, const path& file)
{
    const auto json = node::read_file(file.string(), "vnet");
    if (glz::read<backend::json_options{}>(config, json))
    {
        throw std::invalid_argument("invalid vnet settings JSON");
    }
    auto pool = tau::tun::ip_prefix::parse(config.subnet);
    auto host = tau::tun::ip_address::parse(config.host);
    if (!config.port || !pool || !host || pool->contains(*host))
    {
        throw std::invalid_argument("expected port, subnet and numeric host outside the subnet");
    }
    return {{host->to_string(), config.port}, {}, *pool};
}

void run(pace::task<void> work)
{
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            pace::signal_set signals(io, {pace::process_signal::interrupt, pace::process_signal::terminate});
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(std::move(work));
                    (void)co_await signals.wait();
                    group.cancel();
                }
            );
        }
    );
}
} // namespace dynamic_network

int vnet(std::span<char*> args)
{
    using namespace dynamic_network;
    if (args.size() != 2 || (std::string_view(args[0]) != "serve" && std::string_view(args[0]) != "join"))
    {
        std::println(stderr, "usage: tauedge vnet serve|join <settings.json>");
        return 2;
    }
    const path file(args[1]);
    const auto dir = file.parent_path();
    if (std::string_view(args[0]) == "serve")
    {
        server cfg;
        auto opts = parse(cfg, file);
        auto key = read(dir, cfg.key_file);
        opts.tls.identity = std::make_shared<const crypto::credentials>(
            crypto::certificates_from_pem(read(dir, cfg.certificate_file)),
            pace::as_bytes(key)
        );
        crypto::erase(std::as_writable_bytes(std::span(key)));
        std::vector<net::membership> accounts;
        for (const auto& user : cfg.accounts)
        {
            net::membership entry{user.id, {}, user.capacity};
            if (!user.token_file.empty())
            {
                entry.token = token(dir, user.token_file);
            }
            entry.direct = user.direct;
            entry.gateway_metered = user.gateway_metered;
            for (auto& fixed : user.devices)
            {
                net::credential identity{fixed.id, token(dir, fixed.token_file), fixed.host, {}};
                identity.revoked = revocation(dir, fixed.revoked_file);
                entry.devices.push_back(std::move(identity));
            }
            accounts.push_back(std::move(entry));
        }
        opts.node_id = cfg.node_id;
        if (cfg.links.size() > 32)
        {
            throw std::invalid_argument("expected at most 32 vnet links");
        }
        for (const auto& link : cfg.links)
        {
            net::federation_link
                grant{link.peer, link.account, token(dir, link.token_file), link.local_hosts, link.remote_hosts};
            grant.directory = link.directory;
            grant.revoked = revocation(dir, link.revoked_file);
            if (link.remote_subnet)
            {
                grant.remote_subnet = tau::tun::ip_prefix::parse(*link.remote_subnet);
                if (!grant.remote_subnet)
                {
                    throw std::invalid_argument("invalid vnet remote_subnet");
                }
            }
            if (link.port || !link.host.empty() || !link.server_name.empty() || !link.ca_file.empty())
            {
                const auto host = tau::tun::ip_address::parse(link.host);
                const auto name = detail::canonical_route_host(link.server_name);
                if (!host || opts.pool.contains(*host) || !link.port || !name)
                {
                    throw std::invalid_argument("expected vnet peer host outside subnet, port and TLS server_name");
                }
                pace::tls::config tls;
                if (!link.ca_file.empty())
                {
                    pace::tls::load_verify_pem(tls, read(dir, link.ca_file));
                }
                grant.dial = net::link_endpoint{{host->to_string(), link.port}, *name, tls.trust};
            }
            opts.links.push_back(std::move(grant));
        }
        run(net::serve(opts, accounts));
    }
    else
    {
        client cfg;
        auto opts = parse(cfg, file);
        if (!detail::canonical_route_host(cfg.server_name))
        {
            throw std::invalid_argument("expected TLS server_name");
        }
        if (!cfg.ca_file.empty())
        {
            pace::tls::load_verify_pem(opts.tls, read(dir, cfg.ca_file));
        }
        if (cfg.peer_routes.size() > 256)
        {
            throw std::invalid_argument("expected at most 256 vnet peer routes");
        }
        for (const auto& text : cfg.peer_routes)
        {
            const auto ip = tau::tun::ip_address::parse(text);
            if (!ip || ip->size() != 4 || ip->bytes[3] < 11 || ip->bytes[3] == 255
                || !net::detail::private_network(tau::tun::ip_prefix{*ip, 24}.network()) || opts.pool.contains(*ip)
                || ip->to_string() == opts.endpoint.address || !opts.peer_routes.insert(*ip).second)
            {
                throw std::invalid_argument(
                    "expected distinct private IPv4 peer addresses outside the local VNet and gateway"
                );
            }
        }
        opts.direct = cfg.direct;
        const auto secret = token(dir, cfg.token_file);
        run(net::join(opts, cfg.server_name, secret));
    }
    return 0;
}
} // namespace tau::edge::cli
#endif
