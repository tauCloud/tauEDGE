        if (settings.shared_http3())
        {
            auto web = make_web_options(settings);
            services::gateway::prepare(web);
            auto site = std::make_shared<services::gateway::http_publisher>(settings.tag, std::move(web), handler);
            options.server.transport.active_migration = false;
            options.website_stats = [site] { return site->statistics(); };
            options.server.website = [site](const pace::udp::endpoint& peer)
            { return site->requests({peer.address, peer.port}); };
            options.max_connections = 64;
        }
