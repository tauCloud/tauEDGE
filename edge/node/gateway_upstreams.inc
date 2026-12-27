namespace
{
using services::gateway::pool_ptr;
using services::gateway::upstream_pool;

target gateway_target(std::string_view address)
{
    auto parsed = config::parse_server(address, std::nullopt);
    if (!parsed)
    {
        throw std::invalid_argument(parsed.error());
    }
    return {std::move(parsed->host), parsed->port};
}

pool_ptr pool_for(const config::inbound_config& settings, const upstream_table& upstreams)
{
    if (settings.upstream)
    {
        return upstreams.at(*settings.upstream);
    }
    return std::make_shared<upstream_pool>(settings.tag, std::vector{gateway_target(settings.target.value())});
}

const config::upstream_config& find_group(const config::edge_config& config, const std::string& tag)
{
    const auto& groups = config.upstream.value();
    const auto it = std::ranges::find(groups, tag, &config::upstream_config::tag);
    if (it == groups.end())
    {
        throw std::invalid_argument("unknown upstream: " + tag);
    }
    return *it;
}

services::gateway::http_destination web_destination(
    std::string_view path,
    std::string_view address,
    const std::optional<config::static_files_config>& files
)
{
    services::gateway::http_destination result;
    if (files)
    {
        pace::gateway::static_files_options options;
        options.index = files->index;
        options.cache_control = files->cache_control;
        options.max_file_bytes = files->max_file_bytes;
        result.files.emplace(std::string(detail::canonical_route_path(path).value()), files->root, std::move(options));
    }
    else
    {
        result.protocol = detail::http_backend(address);
        result.address = gateway_target(address);
    }
    return result;
}

services::gateway::reverse_proxy_options make_web_options(const config::inbound_config& settings)
{
    services::gateway::reverse_proxy_options options;
    options.quic = config::is_udp_listener(settings);
    options.h2c = settings.h2c.value_or(false);
    options.max_request_bytes = settings.max_request_bytes;
    options.max_response_bytes = settings.max_response_bytes;
    if (settings.http3_port)
    {
        options.alt_svc = std::format("h3=\":{}\"; ma=3600", *settings.http3_port);
    }
    if (settings.target || settings.files)
    {
        options.fallback = web_destination("/", settings.target.value_or(""), settings.files);
    }
    if (settings.tls && settings.tls->enabled.value_or(true))
    {
        options.credentials = make_server_credentials(settings);
        if (settings.tls->alpn)
        {
            options.alpn = *settings.tls->alpn;
        }
    }
    if (settings.client_ca_file)
    {
        pace::tls::config tls;
        pace::tls::load_verify_file(tls, *settings.client_ca_file);
        options.client_trust = std::move(tls.trust);
    }
    if (settings.upstream_certificate_path || settings.upstream_key_path)
    {
        options.upstream_identity = pace::crypto::credentials::from_pem_files(
            settings.upstream_certificate_path.value(),
            settings.upstream_key_path.value()
        );
    }
    if (settings.upstream_ca_file)
    {
        pace::tls::config tls;
        pace::tls::load_verify_pem(tls, read_file(*settings.upstream_ca_file, "upstream CA"));
        options.trust = std::move(tls.trust);
    }
    if (settings.routes)
    {
        for (const auto& route : *settings.routes)
        {
            services::gateway::http_destination destination;
            if (route.origins)
            {
                for (const auto& item : *route.origins)
                {
                    services::gateway::origin_grant grant{
                        item.tag,
                        item.node,
                        item.peer,
                        item.account,
                        item.site,
                        item.target,
                        item.file,
                        item.key_file,
                        gateway_target(item.target)
                    };
                    auto& entry = options.subscriptions[item.tag];
                    if (!entry)
                    {
                        entry = std::make_shared<services::gateway::directory_entry>(std::move(grant));
                    }
                    else if (grant != entry->grant())
                    {
                        throw std::invalid_argument("conflicting directory grants for one tag");
                    }
                    destination.directory.push_back(entry);
                    destination.tunnels.push_back({item.tag});
                }
            }
            else if (route.tunnels)
            {
                for (const auto& tag : *route.tunnels)
                {
                    destination.tunnels.push_back({tag});
                }
            }
            else
            {
                destination = web_destination(route.path, route.target, route.files);
            }
            if (route.readers)
            {
                for (const auto& reader : *route.readers)
                {
                    const auto chain =
                        pace::crypto::certificates_from_pem(read_file(reader.certificate_path, "peer certificate"));
                    const auto key = pace::crypto::spki_sha256(chain.front());
                    if (!destination.readers
                             .emplace(key, services::gateway::site_reader{reader.node, reader.expires_at})
                             .second)
                    {
                        throw std::invalid_argument("duplicate reader public key on a route");
                    }
                }
            }
            if (route.cache)
            {
                destination.cache = std::make_shared<services::gateway::asset_cache>(
                    route.cache->max_bytes,
                    route.cache->max_object_bytes,
                    std::chrono::seconds(route.cache->ttl_seconds)
                );
            }
            options.routes.push_back({route.host, route.path, std::move(destination)});
        }
    }
    return options;
}

services::gateway::tls_routes make_tls_routes(const config::inbound_config& settings)
{
    services::gateway::tls_routes routes;
    if (settings.target)
    {
        routes.fallback = gateway_target(*settings.target);
    }
    if (settings.routes)
    {
        for (const auto& route : *settings.routes)
        {
            routes.names.emplace(detail::canonical_route_host(route.host, true).value(), gateway_target(route.target));
        }
    }
    return routes;
}
} // namespace

void check_web_options(const config::inbound_config& settings)
{
    auto options = make_web_options(settings);
    services::gateway::prepare(options);
}

upstream_table prepare_upstreams(
    const config::edge_config& next,
    const upstream_table& active,
    const config::edge_config* before
)
{
    upstream_table prepared;
    for (const auto& listener : next.inbound)
    {
        if (!listener.upstream || prepared.contains(*listener.upstream))
        {
            continue;
        }
        const auto& tag = *listener.upstream;
        const auto& settings = find_group(next, tag);
        if (before && active.contains(tag) && find_group(*before, tag) == settings)
        {
            prepared.emplace(tag, active.at(tag));
            continue;
        }
        std::vector<target> members;
        for (const auto& text : settings.targets)
        {
            members.push_back(gateway_target(text));
        }
        std::optional<services::gateway::probe_options> probe;
        if (settings.health_interval)
        {
            probe = services::gateway::probe_options{
                .interval = config::parse_duration(*settings.health_interval).value(),
                .timeout = duration_or(settings.health_timeout, std::chrono::seconds(2)),
                .failure_threshold = settings.failure_threshold.value_or(2),
                .recovery_threshold = settings.recovery_threshold.value_or(1),
            };
        }
        const auto policy =
            settings.strategy == "failover" ? upstream_pool::strategy::failover : upstream_pool::strategy::round_robin;
        prepared.emplace(tag, std::make_shared<upstream_pool>(tag, std::move(members), policy, probe));
    }
    return prepared;
}

void activate_upstreams(upstream_table& active, upstream_table next, pace::task_group& group)
{
    for (const auto& [tag, previous] : active)
    {
        const auto it = next.find(tag);
        if (it == next.end() || it->second != previous)
        {
            previous->stop();
        }
    }
    active = std::move(next);
    for (const auto& entry : active)
    {
        entry.second->start(group);
    }
}
