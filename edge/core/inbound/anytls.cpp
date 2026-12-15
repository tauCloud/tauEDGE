#include <exception>
#include <utility>

#include <edge/core/inbound/anytls.hpp>
#include <edge/core/inbound/detail/proxy_bridge.hpp>
#include <edge/core/log.hpp>

namespace tau::edge
{
namespace
{
/// What the AnyTLS server does without a fallback: close_notify, then close.
pace::task<void> close_politely(std::unique_ptr<tau::proxy::stream> transport)
{
    try
    {
        co_await transport->shutdown_write();
    }
    catch (const std::exception&) // NOLINT(bugprone-empty-catch): closing anyway
    {
    }
    transport->close();
}

tau::proxy::anytls::server_options server_options_of(
    anytls_inbound_options& options,
    const std::shared_ptr<detail::proxy_bridge>& bridge
)
{
    auto server = std::move(options.server);
    server.handshake_timeout = options.listener.handshake_timeout;
    // The server keeps this function, and with it the bridge, for as long as it has sessions: those may dispatch a
    // stream after the inbound is gone, which then reaches the detached bridge instead of a destroyed one.
    // A failed login (wrong password, malformed authentication) is logged as the vless inbound logs its refusals.
    server.fallback = [bridge, tag = options.listener.tag](std::unique_ptr<tau::proxy::stream> transport)
    {
        static_cast<void>(bridge);
        log::debug("{}: connection refused: authentication failed", tag);
        return close_politely(std::move(transport));
    };
    return server;
}
} // namespace

anytls_inbound::anytls_inbound(pace::io_context& io, anytls_inbound_options options, session_handler& handler)
    : proxy_inbound(io, options.listener, handler, "anytls")
    , bridge_(
          std::make_shared<detail::proxy_bridge>(
              options.listener.tag,
              "anytls",
              handler,
              [this](pace::task<void> session) { return spawn_session(std::move(session)); },
              options.listener.handshake_timeout
          )
      )
{
    server_ = std::make_unique<tau::proxy::anytls::server>(server_options_of(options, bridge_), *bridge_);
}

anytls_inbound::~anytls_inbound()
{
    on_stopped();
}

void anytls_inbound::on_stopped() noexcept
{
    if (bridge_)
    {
        bridge_->detach();
        bridge_.reset();
    }
}

void anytls_inbound::update_users(const std::vector<tau::proxy::anytls::user>& users)
{
    server_->update_users(users);
}

pace::task<void> anytls_inbound::serve(pace::tcp::stream client, pace::deadline)
{
    co_await server_->accept(std::move(client));
}
} // namespace tau::edge
