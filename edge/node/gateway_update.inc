    if (auto* gateway = dynamic_cast<services::gateway::forwarder*>(&running))
    {
        return [gateway, pool = pool_for(next, upstreams)]() mutable { gateway->set_upstream(std::move(pool)); };
    }
    if (auto* web = dynamic_cast<services::gateway::http_publisher*>(&running))
    {
        auto options = make_web_options(next);
        services::gateway::prepare(options);
        return [web, options = std::move(options)]() mutable { web->publish(std::move(options)); };
    }
    if (auto* tls = dynamic_cast<services::gateway::tls_publisher*>(&running))
    {
        return [tls, routes = make_tls_routes(next)]() mutable { tls->publish(std::move(routes)); };
    }
