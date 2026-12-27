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

    /// Snapshot only on the owning context.
    [[nodiscard]] site_statistics statistics() const;

    pace::http::handler requests(const pace::tcp::endpoint& peer, std::optional<peer_key> identity = {});

protected:
    reverse_proxy_options options_;

private:
    const http_destination* match(std::string_view host, std::string_view path) const;
    pace::task<void> dispatch(
        pace::http::request request,
        target source,
        std::uint64_t connection,
        std::optional<peer_key> identity,
        std::shared_ptr<const pace::crypto::trust_store> client_trust,
        pace::http::body_reader& input,
        pace::http::body_writer& output
    );
    std::string tag_;
    session_handler& handler_;
    site_statistics counters_;
    std::uint64_t upstream_generation_ = 0;
};
} // namespace tau::edge::services::gateway
