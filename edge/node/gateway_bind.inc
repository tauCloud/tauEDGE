    if (config::is_gateway_inbound(settings))
    {
        auto listen = config::parse_listen(settings.listen);
        if (!listen)
        {
            throw std::invalid_argument(listen.error());
        }
        const bool dual = settings.dual_stack.value_or(true) && listen->wildcard();
        const pace::tcp::endpoint address{dual ? "::" : listen->host, listen->port};
        if (settings.type == "reverse_proxy")
        {
            return services::gateway::make_reverse_proxy(
                io,
                settings.tag,
                address,
                make_web_options(settings),
                handler,
                dual
            );
        }
        if (settings.type == "tls_passthrough")
        {
            return services::gateway::make_tls_passthrough(
                io,
                settings.tag,
                address,
                make_tls_routes(settings),
                handler,
                dual
            );
        }
        if (config::is_udp_listener(settings))
        {
            return services::gateway::make_udp(
                io,
                settings.tag,
                address,
                pool_for(settings, upstreams),
                handler,
                1024,
                dual
            );
        }
        return services::gateway::make_tcp(io, settings.tag, address, pool_for(settings, upstreams), handler, dual);
    }
