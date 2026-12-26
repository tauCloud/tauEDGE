#pragma once

#include <pace/runtime/task.hpp>

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

#include <edge/core/datagram.hpp>
#include <edge/core/session.hpp>
#include <edge/core/stream.hpp>

namespace tau::edge
{
/// Where routed sessions leave the node: direct, a proxy protocol client, a VPN tunnel, …
/// Both calls run on the caller's io_context and return objects bound to it. They throw std::system_error when the
/// destination cannot be reached.
class outbound
{
public:
    virtual ~outbound() = default;

    [[nodiscard]] virtual std::string_view tag() const noexcept = 0;
    virtual pace::task<std::unique_ptr<stream>> connect(const session_meta& session) = 0;
    virtual pace::task<std::unique_ptr<datagram_session>> open_datagram(const session_meta& session) = 0;
};

/// The policy generation and egress selected for an anonymous HTTP request.
struct http_scope
{
    std::uint64_t generation;
    std::string outbound_tag;
};

/// What an inbound calls for every accepted session: the router, or in tests a fixed outbound. Called on the
/// inbound's io_context; the inbound spawns the returned task and does not wait for it.
class session_handler
{
public:
    virtual ~session_handler() = default;

    /// On the listener context, select only authenticated, idle native TCP services.
    virtual std::optional<target> registered_origin(std::string_view) const
    {
        return {};
    }

    /// Check policy before pool lookup. Denials throw permission_denied. Return a stable
    /// routing generation only when anonymous requests can safely reuse a connection.
    virtual pace::task<std::optional<http_scope>> authorize_http(session_meta, std::string)
    {
        co_return std::nullopt;
    }

    /// Dial a fixed HTTP backend under the same policy as a relayed stream. The caller drives HTTP framing.
    virtual pace::task<std::unique_ptr<stream>> connect_stream(session_meta, std::string)
    {
        throw std::system_error(std::make_error_code(std::errc::operation_not_supported));
    }

    /// Open a fixed HTTP/3 backend path. No direct fallback when the selected route cannot carry datagrams.
    virtual pace::task<std::unique_ptr<datagram_session>> connect_datagram(session_meta, std::string)
    {
        throw std::system_error(std::make_error_code(std::errc::operation_not_supported));
    }

    virtual pace::task<void> handle_stream(session_meta session, std::unique_ptr<stream> client) = 0;
    virtual pace::task<void> handle_datagram(session_meta session, std::unique_ptr<datagram_session> client) = 0;
};
} // namespace tau::edge
