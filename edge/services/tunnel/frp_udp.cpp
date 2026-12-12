#include <pace/crypto/primitives.hpp>
#include <pace/net/buffer.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/sync.hpp>
#include <pace/runtime/task_group.hpp>
#include <pace/runtime/this_context.hpp>

#include <array>
#include <chrono>
#include <compare>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <edge/core/detail/address.hpp>
#include <edge/services/tunnel/frp_udp.hpp>
#include <edge/services/tunnel/udp.hpp>
#include <glaze/base64/base64.hpp>
#include <glaze/json.hpp>

namespace tau::edge::services::tunnel
{
namespace frp_datagrams
{
// Go net.UDPAddr and msg.UDPPacket field names on the legacy JSON wire.
struct address
{
    std::string IP;
    std::uint16_t Port = 0;
    std::string Zone;
    auto operator<=>(const address&) const = default;
};

struct packet
{
    std::string c;
    address r;
    std::optional<address> l;
};

struct json_options : glz::opts
{
    bool validate_trailing_whitespace = true;
};
} // namespace frp_datagrams

namespace
{
using namespace std::chrono_literals;
using frp_datagrams::address;
using frp_datagrams::packet;
namespace frp = tau::proxy::frp;

// Base64 and the JSON address must fit in the v1 10 KiB message body.
constexpr std::size_t payload_limit = 7500;
static_assert(4 * ((payload_limit + 2) / 3) + 128 <= frp::max_body);
constexpr std::size_t peer_limit = 128;
constexpr auto lifetime = 30s;
constexpr auto write_timeout = 10s;

void check_loopback(const pace::udp::endpoint& local)
{
    if (!local.port || (local.address != "127.0.0.1" && local.address != "::1") || local.scope_id)
    {
        throw std::invalid_argument("frp UDP: a fixed loopback endpoint is required");
    }
}

frp::message encode_packet(const address& source, std::span<const std::byte> bytes)
{
    packet data{.c = glz::write_base64(pace::as_string_view(bytes)), .r = source};
    auto body = glz::write_json(data);
    if (!body || body->size() > frp::max_body)
    {
        throw std::system_error(std::make_error_code(std::errc::message_size), "frp UDP: invalid packet");
    }
    return {frp::type::datagram, std::move(*body)};
}

std::optional<packet> decode_packet(const frp::message& frame)
{
    if (frame.code != frp::type::datagram)
    {
        throw std::system_error(std::make_error_code(std::errc::protocol_error), "frp UDP: unexpected message");
    }
    packet data;
    if (glz::read<frp_datagrams::json_options{}>(data, frame.body) || !data.r.Port || !data.r.Zone.empty()
        || !detail::is_numeric_host(data.r.IP) || detail::is_unspecified_host(data.r.IP))
    {
        return {};
    }
    // Go omits c for an empty datagram. The decoder accepts prefixes, so verify canonical padding and bytes.
    auto payload = glz::read_base64(data.c);
    if (payload.size() > payload_limit || glz::write_base64(payload) != data.c)
    {
        return {};
    }
    data.c = std::move(payload);
    return data;
}

struct server_mapping
{
    frp::channel& channel;
    pace::udp::socket& local;
    std::map<address, pace::deadline> sources;

    pace::task<void> requests()
    {
        std::vector<std::byte> buffer(payload_limit);
        for (;;)
        {
            auto incoming = co_await local.receive_from(pace::as_result, buffer);
            if (!incoming
                && (incoming.error() == std::errc::connection_reset || incoming.error() == std::errc::network_reset
                    || incoming.error() == std::errc::connection_refused))
            {
                continue;
            }
            auto packet = std::move(incoming).value();
            if (packet.truncated || !packet.sender.port || packet.sender.scope_id)
            {
                continue;
            }
            address source{.IP = std::move(packet.sender.address), .Port = packet.sender.port};
            auto known = sources.find(source);
            if (known == sources.end())
            {
                if (sources.size() == peer_limit)
                {
                    continue;
                }
                known = sources.emplace(source, pace::deadline{}).first;
            }
            known->second = pace::deadline::after(lifetime);
            auto frame = encode_packet(source, std::span(buffer).first(packet.size));
            co_await pace::with_deadline(pace::deadline::after(write_timeout), channel.write(std::move(frame)));
        }
    }

    pace::task<void> expire()
    {
        for (;;)
        {
            co_await pace::sleep_for(1s);
            std::erase_if(sources, [](const auto& entry) { return entry.second.expired(); });
        }
    }

    pace::task<void> replies()
    {
        for (;;)
        {
            auto frame = co_await pace::with_deadline(pace::deadline::after(60s), channel.read());
            if (frame.code == frp::type::ping)
            {
                continue; // frpc sends a heartbeat without expecting a Pong on its UDP work channel.
            }
            auto packet = decode_packet(frame);
            if (!packet)
            {
                continue;
            }
            const auto known = sources.find(packet->r);
            if (known == sources.end() || known->second.expired())
            {
                continue;
            }
            // Only a local request grants a reply destination. Peer-supplied addresses never extend this grant.
            const auto& source = known->first;
            (void)co_await local.send_to(pace::as_result, pace::as_bytes(packet->c), {source.IP, source.Port});
        }
    }
};

struct client_mapping
{
    struct peer
    {
        std::unique_ptr<datagram_session> socket;
        pace::deadline expires;
    };

    client_mapping(frp::channel& channel, pace::udp::endpoint destination)
        : channel(channel)
        , destination(std::move(destination))
        , writer(pace::this_context())
    {
    }

    frp::channel& channel;
    const pace::udp::endpoint destination;
    pace::async_mutex writer;
    std::map<address, std::shared_ptr<peer>> sources;

    // One pending reply per source at most. Bound the wait for the shared writer as well as the TLS write.
    pace::task<void> write(frp::message frame)
    {
        co_await pace::with_deadline(
            pace::deadline::after(write_timeout),
            [&]() -> pace::task<void>
            {
                const auto guard = co_await writer.scoped_lock();
                co_await channel.write(std::move(frame));
            }
        );
    }

    pace::task<void> heartbeat()
    {
        for (;;)
        {
            co_await pace::sleep_for(30s);
            co_await write({frp::type::ping, "{}"});
        }
    }

    pace::task<void> replies(address source, std::shared_ptr<peer> flow)
    {
        std::vector<std::byte> buffer(payload_limit);
        const auto cancelled = co_await pace::this_task::cancellation();
        while (!flow->expires.expired())
        {
            datagram_session::received reply;
            try
            {
                reply = co_await pace::with_deadline(flow->expires, flow->socket->receive(buffer));
            }
            catch (const std::system_error& error)
            {
                cancelled.throw_if_cancelled();
                if (error.code() == std::errc::timed_out && !flow->expires.expired())
                {
                    continue; // A new request renewed this socket while the old timer was running.
                }
                break;
            }
            if (!flow->expires.expired())
            {
                co_await write(encode_packet(source, std::span(buffer).first(reply.size)));
            }
        }
        flow->socket->close();
        if (const auto existing = sources.find(source); existing != sources.end() && existing->second == flow)
        {
            sources.erase(existing);
        }
    }

    pace::task<void> requests(pace::task_group& group)
    {
        (void)group.spawn(heartbeat());
        const auto cancelled = co_await pace::this_task::cancellation();
        for (;;)
        {
            auto packet = decode_packet(co_await channel.read());
            if (!packet)
            {
                continue;
            }
            auto found = sources.find(packet->r);
            if (found != sources.end() && found->second->expires.expired())
            {
                // A request can race with the timer on the old socket. Never assign it to a stale mapping.
                found->second->socket->close();
                sources.erase(found);
                found = sources.end();
            }
            if (found == sources.end())
            {
                if (sources.size() == peer_limit)
                {
                    continue;
                }
                auto flow = std::make_shared<peer>();
                try
                {
                    flow->socket = udp_target(pace::this_context(), destination);
                }
                catch (const std::system_error&)
                {
                    continue; // A local socket allocation failure drops this datagram only.
                }
                found = sources.emplace(packet->r, flow).first;
                (void)group.spawn(replies(packet->r, flow));
            }
            // The reply task may close and erase this entry while a send is pending.
            auto flow = found->second;
            flow->expires = pace::deadline::after(lifetime);
            try
            {
                co_await flow->socket->send({}, pace::as_bytes(packet->c));
            }
            catch (const std::system_error&)
            {
                flow->socket->close();
                cancelled.throw_if_cancelled();
            }
        }
    }
};
} // namespace

pace::task<void> frp_udp_drain(pace::udp::socket& local)
{
    const auto bound = local.local_endpoint();
    check_loopback(bound);
    // A random loopback marker gives us a receive-queue boundary even under continuous traffic, without
    // polling for silence or changing the native socket's blocking mode. If it is dropped, fail closed.
    pace::udp::socket marker(local.context(), {bound.address, 0});
    const auto port = marker.local_endpoint().port;
    std::array<std::byte, 16> nonce, bytes;
    pace::crypto::random_bytes(nonce);
    const auto deadline = pace::deadline::after(1s);
    const auto cancelled = co_await pace::this_task::cancellation();
    co_await pace::with_deadline(deadline, marker.send_to(nonce, bound));
    for (std::size_t count = 0; count < 4096 && !deadline.expired(); ++count)
    {
        cancelled.throw_if_cancelled();
        auto packet = co_await pace::with_deadline(deadline, local.receive_from(bytes));
        if (packet.sender.port == port && packet.sender.address == bound.address && !packet.truncated
            && packet.size == nonce.size() && bytes == nonce)
        {
            co_return;
        }
    }
    throw std::system_error(std::make_error_code(std::errc::timed_out), "frp UDP: queued packets before registration");
}

pace::task<void> frp_udp_server(frp::channel& channel, pace::udp::socket& local)
{
    check_loopback(local.local_endpoint());
    co_await pace::with_task_group(
        [&](pace::task_group& group)
        {
            auto& server = group.own(server_mapping{channel, local, {}});
            (void)group.spawn(server.requests());
            (void)group.spawn(server.expire());
            return server.replies();
        }
    );
}

pace::task<void> frp_udp_client(frp::channel& channel, pace::udp::endpoint target)
{
    check_loopback(target);
    co_await pace::with_task_group(
        [&](pace::task_group& group)
        {
            auto& client = *group.own(std::make_unique<client_mapping>(channel, std::move(target)));
            return client.requests(group);
        }
    );
}
} // namespace tau::edge::services::tunnel
