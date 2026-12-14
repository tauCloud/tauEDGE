#include <pace/runtime/operation.hpp>
#include <pace/tls/stream.hpp>

#include <chrono>
#include <utility>

#include <edge/core/detail/address.hpp>
#include <edge/core/detail/publishing.hpp>
#include <edge/core/inbound/tcp_inbound.hpp>
#include <edge/core/prefixed_stream.hpp>
#include <edge/services/gateway/tls_passthrough.hpp>

namespace tau::edge::services::gateway
{
namespace
{
class tls_listener final
    : public tcp_inbound
    , public tls_publisher
{
public:
    tls_listener(
        pace::io_context& io,
        std::string tag,
        pace::tcp::endpoint listen,
        tls_routes routes,
        session_handler& handler,
        bool dual_stack
    )
        : tcp_inbound(io, std::move(tag), std::move(listen), handler, default_max_connections, dual_stack)
        , routes_(std::move(routes))
    {
    }

    void publish(tls_routes routes) noexcept override
    {
        routes_ = std::move(routes);
    }

private:
    pace::task<void> handle_connection(pace::tcp::stream client) override
    {
        auto peer = client.remote_endpoint();
        auto inspected = co_await pace::with_deadline(
            pace::deadline::after(std::chrono::seconds(5)),
            pace::tls::inspect_client_hello(client)
        );
        const auto name = inspected.hello().server_name;
        std::string canonical;
        if (!name.empty())
        {
            auto parsed = detail::canonical_route_host(name, true);
            if (!parsed)
            {
                co_return;
            }
            canonical = std::move(*parsed);
        }
        const auto found = routes_.names.find(canonical);
        if (found == routes_.names.end() && !routes_.fallback)
        {
            co_return;
        }
        session_meta meta{
            .id = next_session_id(),
            .inbound_tag = tag(),
            .inbound_type = "tls_passthrough",
            .transport = network::tcp,
            .source = {detail::unmap_ipv4(std::move(peer.address)), peer.port},
            .destination = found == routes_.names.end() ? *routes_.fallback : found->second,
            .fixed_destination = true,
            .tls_server_name = std::move(canonical),
        };
        auto replay = std::make_unique<prefixed_stream>(std::move(inspected.records), make_stream(std::move(client)));
        co_await handler().handle_stream(std::move(meta), std::move(replay));
    }

    tls_routes routes_;
};
} // namespace

std::unique_ptr<inbound> make_tls_passthrough(
    pace::io_context& io,
    std::string tag,
    pace::tcp::endpoint listen,
    tls_routes routes,
    session_handler& handler,
    bool dual_stack
)
{
    return std::make_unique<tls_listener>(
        io,
        std::move(tag),
        std::move(listen),
        std::move(routes),
        handler,
        dual_stack
    );
}
} // namespace tau::edge::services::gateway
