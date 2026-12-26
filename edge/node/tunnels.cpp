#include <pace/crypto/primitives.hpp>
#include <pace/net/buffer.hpp>
#include <pace/runtime/this_context.hpp>

#include <algorithm>
#include <format>
#include <stdexcept>
#include <utility>

#include <edge/core/log.hpp>
#include <edge/node/credentials.hpp>
#include <edge/node/tunnels.hpp>

namespace tau::edge::node
{
namespace
{
namespace tunnel = services::tunnel;
using endpoint_key = std::pair<std::string, std::uint16_t>;

endpoint_key endpoint_of(const target& endpoint)
{
    return {endpoint.host, endpoint.port};
}

tunnel::options options_of(const config::tunnel_config& config, const std::string& node_id)
{
    const auto address = [](std::string_view text) -> target
    {
        auto endpoint = config::parse_listen(text);
        if (!endpoint)
        {
            throw std::invalid_argument(endpoint.error());
        }
        return {std::move(endpoint->host), endpoint->port};
    };
    auto token = read_file(config.token_file, "tunnel token");
    while (!token.empty() && (token.back() == '\n' || token.back() == '\r'))
    {
        token.pop_back();
    }
    if (token.size() < 32 || token.size() > 4096 || token.find_first_of("\r\n\0", 0, 3) != std::string::npos)
    {
        throw std::invalid_argument("expected one tunnel token of 32 to 4096 bytes");
    }
    tunnel::options options{
        .server = config.role == "server",
        .tag = config.tag,
        .endpoint = address(config.endpoint),
        .local = config.local.empty() ? target{} : address(config.local),
        .token = std::move(token),
        .server_name = config.server_name,
        .pool_size = config.pool_size.value_or(4),
        .network = config.network,
        .frp = config.protocol == "frp",
        .remote_port = config.remote_port.value_or(0),
        .domain = config.domain,
        .tcp_mux = config.tcp_mux.value_or(false),
    };
    options.node_id = node_id;
    options.directory = config.directory;
    options.visitor = config.role == "visitor";
    options.fallback = config.fallback;
    options.bind = config.bind;
    options.allow = config.allow;
    options.xtcp_native_tls = config.xtcp_native_tls;
    options.xtcp_random_ports = config.xtcp_random_ports;
    for (auto& value : config.stun)
    {
        options.stun.push_back(address(value));
    }
    if (!config.secret_file.empty())
    {
        options.secret = read_file(config.secret_file, "frp private secret");
        while (!options.secret.empty() && (options.secret.back() == '\r' || options.secret.back() == '\n'))
        {
            options.secret.pop_back();
        }
    }
    if (options.server || (config.network == "xtcp" && !options.visitor))
    {
        options.certificate_pem = read_file(config.certificate_path, "tunnel certificate");
        options.key_pem = read_file(config.key_path, "tunnel key");
    }
    if (!config.ca_file.empty())
    {
        options.ca_pem = read_file(config.ca_file, "tunnel CA");
        if (options.ca_pem.empty())
        {
            throw std::invalid_argument("tunnel CA file is empty");
        }
    }
    return options;
}

// Own the retiring service until the last transfer has stopped, even after removing it from the table.
template <class Service>
pace::task<void> serve(std::shared_ptr<Service> item)
{
    try
    {
        co_await item->run();
    }
    catch (const std::system_error& failure)
    {
        if (failure.code() != std::errc::operation_canceled)
        {
            throw;
        }
    }
}
} // namespace

void check_tunnels(const config::edge_config& config, std::vector<config::problem>& problems)
{
    if (!config.tunnel)
    {
        return;
    }

    struct group
    {
        std::string path;
        std::vector<tunnel::options> entries;
    };

    std::map<endpoint_key, group> groups;
    for (std::size_t i = 0; i < config.tunnel->size(); ++i)
    {
        const auto path = std::format("tunnel[{}]", i);
        try
        {
            auto options = options_of((*config.tunnel)[i], config.node.id);
            if (options.server && !options.frp)
            {
                auto& server = groups[endpoint_of(options.endpoint)];
                server.path = path;
                server.entries.push_back(std::move(options));
            }
            else
            {
                tunnel::validate(options);
            }
        }
        catch (const std::exception& error)
        {
            problems.push_back({path, error.what()});
        }
    }
    for (auto& [_, server] : groups)
    {
        try
        {
            tunnel::validate_group(std::move(server.entries));
        }
        catch (const std::exception& error)
        {
            problems.push_back({server.path, error.what()});
        }
    }
}

tunnel_update prepare_tunnels(
    const config::edge_config& next,
    const tunnel_table& active,
    const config::edge_config* before
)
{
    using listener = std::shared_ptr<tunnel::registration_server>;

    struct group
    {
        listener server;
        std::vector<tunnel::registration_server::member> members;
    };

    std::map<endpoint_key, group> groups;
    for (const auto& [_, item] : active)
    {
        if (item.server)
        {
            groups[endpoint_of(item.server->endpoint())].server = item.server;
        }
    }

    tunnel_update ready;
    if (next.tunnel)
    {
        for (const auto& entry : *next.tunnel)
        {
            try
            {
                auto settings = options_of(entry, next.node.id);
                settings.dual_stack = settings.server && next.node.dual_stack
                                      && (settings.endpoint.host == "0.0.0.0" || settings.endpoint.host == "::");
                const auto previous = active.find(entry.tag);
                const config::tunnel_config* old = nullptr;
                if (previous != active.end() && before && before->tunnel)
                {
                    auto found = std::ranges::find(*before->tunnel, entry.tag, &config::tunnel_config::tag);
                    if (found != before->tunnel->end())
                    {
                        old = &*found;
                    }
                }
                if (settings.server && settings.frp)
                {
                    if (old && *old == entry)
                    {
                        auto rotate = previous->second.instance->prepare_update(std::move(settings));
                        if (rotate)
                        {
                            ready.rotations.push_back(std::move(rotate));
                        }
                        ready.next.emplace(entry.tag, previous->second);
                        continue;
                    }
                    ready.next.emplace(
                        entry.tag,
                        tunnel_entry{
                            std::make_shared<tunnel::service>(pace::this_context(), std::move(settings)),
                            {},
                            {}
                        }
                    );
                    continue;
                }
                if (settings.server)
                {
                    auto& endpoint = groups[endpoint_of(settings.endpoint)];
                    if (!endpoint.server)
                    {
                        endpoint.server = std::make_shared<tunnel::registration_server>(
                            pace::this_context(),
                            settings.endpoint,
                            settings.dual_stack
                        );
                        ready.start.push_back(endpoint.server);
                    }
                    if (old && previous->second.server == endpoint.server && old->network == entry.network)
                    {
                        const auto local = config::parse_listen(old->local);
                        if (local && local->host == settings.local.host && local->port == settings.local.port)
                        {
                            ready.next.emplace(entry.tag, previous->second);
                            endpoint.members.push_back({previous->second.instance.get(), std::move(settings)});
                            continue;
                        }
                    }
                    auto item = std::make_shared<tunnel::service>(
                        pace::this_context(),
                        std::move(settings),
                        endpoint.server.get()
                    );
                    endpoint.members.push_back({item.get(), {}});
                    ready.next.emplace(entry.tag, tunnel_entry{std::move(item), {}, endpoint.server});
                    continue;
                }

                const auto mac = pace::crypto::hmac(
                    pace::crypto::hash::sha256,
                    pace::as_bytes(settings.token),
                    pace::as_bytes(
                        settings.ca_pem + "\n" + settings.secret + "\n" + settings.certificate_pem + "\n"
                        + settings.key_pem
                    )
                );
                std::vector<std::byte> fingerprint(mac.begin(), mac.end());
                if (old && *old == entry && (!entry.directory || next.node.id == before->node.id)
                    && previous->second.client_fingerprint == fingerprint)
                {
                    ready.next.emplace(entry.tag, previous->second);
                    continue;
                }
                ready.next.emplace(
                    entry.tag,
                    tunnel_entry{
                        std::make_shared<tunnel::service>(pace::this_context(), std::move(settings)),
                        std::move(fingerprint),
                        {}
                    }
                );
            }
            catch (const std::exception& error)
            {
                throw std::runtime_error(std::format("tunnel {}: {}", entry.tag, error.what()));
            }
        }
    }
    for (auto& [_, endpoint] : groups)
    {
        if (endpoint.members.empty())
        {
            ready.stop.push_back(endpoint.server);
        }
        else if (auto rotate = endpoint.server->prepare_update(std::move(endpoint.members)))
        {
            ready.rotations.push_back(std::move(rotate));
        }
    }
    return ready;
}

void activate_tunnels(tunnel_table& active, tunnel_update prepared, pace::task_group& group)
{
    auto& next = prepared.next;
    for (const auto& rotate : prepared.rotations)
    {
        rotate();
    }
    for (const auto& server : prepared.stop)
    {
        server->stop();
    }
    for (const auto& server : prepared.start)
    {
        (void)group.spawn(serve(server));
    }
    for (const auto& [tag, item] : active)
    {
        const auto replacement = next.find(tag);
        if (replacement == next.end() || replacement->second.instance != item.instance)
        {
            item.instance->stop();
            log::info("{}: stopping reverse tunnel", tag);
        }
    }
    for (const auto& [tag, item] : next)
    {
        const auto previous = active.find(tag);
        if (previous == active.end() || previous->second.instance != item.instance)
        {
            (void)group.spawn(serve(item.instance));
            log::info("{}: started reverse tunnel", tag);
        }
    }
    active = std::move(next);
}
} // namespace tau::edge::node
