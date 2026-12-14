#include <stdexcept>
#include <utility>

#include <edge/core/detail/address.hpp>
#include <edge/core/inbound/tcp_inbound.hpp>
#include <edge/core/stream.hpp>
#include <edge/services/gateway/forwarder.hpp>
#include <edge/services/gateway/tcp.hpp>

namespace tau::edge::services::gateway
{
namespace
{
/// Reuse the bounded TCP accept loop and its task group. No protocol negotiation or reads before routing.
class tcp_listener final
    : public tcp_inbound
    , public forwarder
{
public:
    tcp_listener(
        pace::io_context& io,
        std::string tag,
        pace::tcp::endpoint listen,
        pool_ptr pool,
        session_handler& handler,
        bool dual_stack
    )
        : tcp_inbound(io, std::move(tag), std::move(listen), handler, default_max_connections, dual_stack)
    {
        set_upstream(std::move(pool));
    }

    void set_upstream(pool_ptr pool) override
    {
        if (!pool)
        {
            throw std::invalid_argument("gateway: missing upstream");
        }
        pool_ = std::move(pool);
    }

private:
    pace::task<void> handle_connection(pace::tcp::stream client) override
    {
        auto peer = client.remote_endpoint();
        session_meta meta{
            .id = next_session_id(),
            .inbound_tag = tag(),
            .inbound_type = "tcp",
            .transport = network::tcp,
            .source = {detail::unmap_ipv4(std::move(peer.address)), peer.port},
            .fixed_destination = true,
        };
        auto destination = pool_->select(&meta.alternatives);
        if (!destination)
        {
            client.close();
            co_return;
        }
        meta.destination = std::move(*destination);
        co_await handler().handle_stream(std::move(meta), make_stream(std::move(client)));
    }

    pool_ptr pool_;
};
} // namespace

std::unique_ptr<inbound> make_tcp(
    pace::io_context& io,
    std::string tag,
    pace::tcp::endpoint listen,
    pool_ptr pool,
    session_handler& handler,
    bool dual_stack
)
{
    return std::make_unique<tcp_listener>(io, std::move(tag), std::move(listen), std::move(pool), handler, dual_stack);
}
} // namespace tau::edge::services::gateway
