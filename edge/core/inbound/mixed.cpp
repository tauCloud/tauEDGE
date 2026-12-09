#include <pace/net/stream_io.hpp>
#include <pace/runtime/operation.hpp>

#include <array>
#include <utility>

#include <edge/core/inbound/detail/protocols.hpp>
#include <edge/core/inbound/mixed.hpp>

namespace tau::edge
{
mixed_inbound::mixed_inbound(pace::io_context& io, proxy_inbound_options options, session_handler& handler)
    : proxy_inbound(io, std::move(options), handler, "mixed")
{
}

pace::task<void> mixed_inbound::serve(pace::tcp::stream client, pace::deadline handshake)
{
    std::array<std::byte, 1> first{};
    co_await pace::with_deadline(handshake, pace::read_exact(client, std::span<std::byte>(first)));
    const detail::inbound_context inbound{options(), handler(), type()};
    if (first[0] == std::byte{5} || first[0] == std::byte{4})
    {
        co_await detail::serve_socks(inbound, std::move(client), first[0], handshake);
    }
    else
    {
        co_await detail::serve_http(inbound, std::move(client), first, handshake);
    }
}
} // namespace tau::edge
