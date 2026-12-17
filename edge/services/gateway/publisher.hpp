#pragma once

#include <edge/services/gateway/reverse_proxy.hpp>

namespace tau::edge::services::gateway
{
/// Shared per-request routing on the listening context, independent of the HTTP transport.
class http_publisher
{
public:
    http_publisher(std::string tag, reverse_proxy_options options, session_handler& handler);
    virtual ~http_publisher() = default;

    /// The caller must have validated and ordered the replacement with prepare().
    void publish(reverse_proxy_options options) noexcept;

protected:
    pace::http::handler requests(const pace::tcp::endpoint& peer);
    reverse_proxy_options options_;

private:
    const http_destination* match(std::string_view host, std::string_view path) const;
    pace::task<pace::http::response> respond(pace::http::request request, target source, std::uint64_t connection);
    pace::task<pace::http::response> dispatch(pace::http::request request, target source, std::uint64_t connection);
    std::string tag_;
    session_handler& handler_;
};
} // namespace tau::edge::services::gateway
