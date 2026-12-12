#pragma once

// Internal to the protocol inbounds (anytls, vless, hysteria2): a tau::proxy::server_handler that turns what a
// tau_proxy server accepts into sessions of one inbound for an edge session_handler.

#include <pace/runtime/task.hpp>

#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

#include <edge/core/outbound.hpp>
#include <tau/proxy/session.hpp>

namespace tau::edge::detail
{
/// Hands tau_proxy's streams and datagram sessions to a session_handler with their session_meta (a new id, the
/// inbound's tag and type, the user, the client's address from connection_info, the destination). A datagram session
/// is handed on once its first datagram arrived: that datagram's destination is session_meta::destination (and the
/// datagram is replayed), as the socks inbound does.
///
/// Held by shared_ptr: a server may call it after its inbound is gone (AnyTLS dispatches streams from tasks of its
/// own), so the inbound detaches it when it stops and later requests are closed without reaching the handler. All
/// calls run on the inbound's context.
class proxy_bridge final : public tau::proxy::server_handler
{
public:
    /// Runs a session task next to the inbound's connections (proxy_inbound::spawn_session()); false when the inbound
    /// is stopping, and the task is dropped. Empty: the session runs in the task the server spawns for it (for a
    /// server that joins its handlers, as Hysteria 2's serve() does).
    using spawner = std::function<bool(pace::task<void>)>;

    /// `type` is a string literal ("anytls", ...). `handler` must stay valid until detach().
    /// Each authenticated UDP session has its own timeout to supply a destination in the first datagram.
    proxy_bridge(
        std::string tag,
        std::string_view type,
        session_handler& handler,
        spawner spawn = {},
        std::chrono::milliseconds first_datagram_timeout = std::chrono::seconds(10)
    );

    /// Called with the connection of every request handed on, before the handler (the VLESS inbound ends its
    /// handshake deadline with it).
    void observe(std::function<void(const tau::proxy::connection_info&)> observer);

    /// Later requests are closed without reaching the handler.
    void detach() noexcept;

    pace::task<void> handle_stream(
        std::unique_ptr<tau::proxy::stream> client,
        tau::proxy::destination target,
        std::string user
    ) override;
    pace::task<void> handle_datagram(std::unique_ptr<tau::proxy::datagram_session> session, std::string user) override;
    pace::task<void> handle_stream_from(
        std::unique_ptr<tau::proxy::stream> client,
        tau::proxy::destination target,
        std::string user,
        tau::proxy::connection_info from
    ) override;
    pace::task<void> handle_datagram_from(
        std::unique_ptr<tau::proxy::datagram_session> session,
        std::string user,
        tau::proxy::connection_info from
    ) override;

private:
    [[nodiscard]] session_meta make_meta(
        network transport,
        std::string user,
        const tau::proxy::connection_info& from
    ) const;
    pace::task<void> launch(pace::task<void> work);

    std::string tag_;
    std::string_view type_;
    session_handler* handler_;
    spawner spawn_;
    std::chrono::milliseconds first_datagram_timeout_;
    std::function<void(const tau::proxy::connection_info&)> observer_;
};
} // namespace tau::edge::detail
