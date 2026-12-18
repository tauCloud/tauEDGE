#pragma once

#include <pace/net/any_stream.hpp>

#include <edge/services/gateway/reverse_proxy.hpp>
#include <edge/services/gateway/web_exchange.hpp>

namespace tau::edge::services::gateway
{
pace::task<pace::any_stream> dial_web_stream(
    session_handler& handler,
    session_meta session,
    std::string host,
    detail::backend_protocol protocol,
    std::shared_ptr<const pace::crypto::trust_store> trust
);

pace::task<void> upgrade_websocket(
    session_handler& handler,
    pace::http::request request,
    session_meta session,
    std::string host,
    detail::backend_protocol protocol,
    std::shared_ptr<const pace::crypto::trust_store> trust,
    web_exchange& body
);

/// One pool per accepted client connection, on its owning I/O context.
struct http_pool
{
    struct entry;
    std::vector<std::shared_ptr<entry>> entries;
    std::uint64_t connection = next_connection_id();

    pace::task<void> forward(
        session_handler& handler,
        pace::http::request request,
        session_meta session,
        std::string host,
        detail::backend_protocol protocol,
        std::shared_ptr<const pace::crypto::trust_store> trust,
        web_exchange& body
    );
};
} // namespace tau::edge::services::gateway
