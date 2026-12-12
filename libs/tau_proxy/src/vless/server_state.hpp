#pragma once

#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

#include <tau/proxy/vless/detail/io.hpp>
#include <tau/proxy/vless/mux.hpp>
#include <tau/proxy/vless/server.hpp>

namespace tau::proxy::vless
{
namespace detail
{
class mux_udp_flow;

/// Rebinding is local to a context and an authenticated account. Display names alone need not be unique.
struct xudp_key
{
    uuid account;
    std::string name;
    mux::global_id global;
    pace::io_context* context;

    friend auto operator<=>(const xudp_key&, const xudp_key&) = default;
};

/// Server-wide XUDP flows, so that a reconnecting client finds its UDP session again.
struct xudp_registry
{
    std::mutex mutex;
    std::map<xudp_key, std::weak_ptr<mux_udp_flow>> flows;
};

/// Runs a handler task as a root task that never fails its context.
pace::task<void> guarded(pace::task<void> work);

/// Runs Mux.Cool on an authenticated VLESS connection until it ends. `connection` already handles the response
/// header (and Vision, when in use). `allow_tcp` is false for Vision users, as in Xray.
pace::task<void> run_mux(
    std::shared_ptr<server::state> state,
    std::unique_ptr<tau::proxy::stream> connection,
    vless::user account,
    bool allow_tcp,
    connection_info from
);
} // namespace detail

struct server::state
{
    state(server_options opts, server_handler& h);

    server_handler& handler;
    server_options options;
    std::mutex users_mutex;
    std::map<uuid, user> users;
    bool vision_users = false;
    detail::xudp_registry xudp;

    void set_users(std::vector<user> list);
    /// Looks a request id up as Xray does: bytes 6 and 7 are ignored.
    [[nodiscard]] std::optional<user> find(const tau::proxy::uuid& id);
};
} // namespace tau::proxy::vless
