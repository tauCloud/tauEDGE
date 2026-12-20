#include <pace/net/relay.hpp>
#include <pace/p2p.hpp>
#include <pace/quic/custom_policies.hpp>
#include <pace/runtime.hpp>

#include <edge/core/detail/session_text.hpp>
#include <edge/core/log.hpp>
#include <edge/services/tunnel/xtcp.hpp>
#include <glaze/json.hpp>
#include <tau/proxy/address.hpp>
#include <tau/tun/device.hpp>

namespace tau::edge::services::tunnel::xtcp
{
using namespace std::chrono_literals;
namespace frp = tau::proxy::frp;
namespace crypto = pace::crypto;
namespace quic = pace::quic;
using pace::task;
using pace::udp::endpoint;

struct opts : glz::opts
{
    bool error_on_unknown_keys = false;
    bool validate_trailing_whitespace = true;
};

static void check(bool valid)
{
    if (!valid)
    {
        throw std::system_error(std::make_error_code(std::errc::protocol_error), "frp: invalid NatHole message");
    }
}

signal parse(const frp::message& frame)
{
    signal data;
    check(!glz::read<opts{}>(data, frame.body));
    return data;
}

frp::message encode(frp::type code, const signal& fields)
{
    auto body = glz::write_json(fields);
    check(body.has_value() && body->size() <= frp::max_body);
    return {code, std::move(*body)};
}

task<void> gather(pace::udp::socket& socket, const config& settings, signal& data)
{
    auto local = socket.local_endpoint();
    data.assisted_addrs.push_back(detail::format_target({local.address, local.port}));
    // frps classifies NAT from two independent observations, even when they are identical.
    for (auto& server : settings.stun)
    {
        std::vector<endpoint> servers{{server.host, server.port}};
        auto result = co_await pace::p2p::gather(socket, std::move(servers), 1500ms);
        auto& addr = result.candidates.back();
        data.mapped_addrs.push_back(detail::format_target({addr.address, addr.port}));
    }
}

namespace
{
struct policies : quic::default_policies
{
    using packet_io = quic::io::injected;
};

bool same(const endpoint& a, const endpoint& b)
{
    return a.address == b.address && a.port == b.port;
}

auto candidates(const config& settings, const signal& data)
{
    std::vector<endpoint> peers;
    for (auto* list : {&data.candidate_addrs, &data.assisted_addrs})
    {
        check(list->size() <= 32);
        for (auto& item : *list)
        {
            auto addr = tau::proxy::parse_destination(item);
            if (!addr || !addr->port || !std::holds_alternative<tau::proxy::ipv4_address>(addr->host))
            {
                continue;
            }
            auto ip = tau::tun::ip_address::parse(tau::proxy::format_host(addr->host));
            if (!ip
                || !std::ranges::any_of(
                    settings.allow,
                    [&](const auto& value) { return tau::tun::ip_prefix::parse(value)->contains(*ip); }
                ))
            {
                continue;
            }
            endpoint peer{ip->to_string(), addr->port};
            if (!std::ranges::any_of(peers, [&](auto& p) { return same(p, peer); }))
            {
                peers.push_back(peer);
            }
            if (peers.size() == 8)
            {
                return peers;
            }
        }
    }
    check(!peers.empty());
    return peers;
}

// Each frp NatHoleSid datagram has its own IV, unlike the continuous control channel.
auto seal(const crypto::secret_buffer& key, const signal& message)
{
    auto bytes = frp::encode(encode(frp::type::hole_sid, message));
    std::array<std::byte, 16> iv;
    crypto::random_bytes(iv);
    crypto::legacy::aes_cfb128 cipher(crypto::direction::encrypt, key, iv);
    cipher.update(bytes);
    bytes.insert(bytes.begin(), iv.begin(), iv.end());
    return bytes;
}

std::optional<signal> decode(const crypto::secret_buffer& key, std::span<std::byte> bytes)
{
    if (bytes.size() < 25)
    {
        return {};
    }
    crypto::legacy::aes_cfb128 cipher(crypto::direction::decrypt, key, bytes.first<16>());
    bytes = bytes.subspan(16);
    cipher.update(bytes);
    frp::header header;
    std::ranges::copy(bytes.first<9>(), header.begin());
    if (header[0] != static_cast<std::byte>(frp::type::hole_sid))
    {
        return {};
    }
    try
    {
        if (frp::body_length(header) != bytes.size() - 9)
        {
            return {};
        }
        return parse(
            {frp::type::hole_sid, std::string(reinterpret_cast<const char*>(bytes.data() + 9), bytes.size() - 9)}
        );
    }
    catch (const std::system_error&)
    {
        return {};
    }
}

task<endpoint> punch(
    pace::udp::socket& socket,
    const std::vector<endpoint>& peers,
    const signal& data,
    const crypto::secret_buffer& key
)
{
    auto sender = data.detect_behavior.role == "sender";
    check(sender || data.detect_behavior.role == "receiver");
    co_await pace::sleep_for(std::chrono::milliseconds(std::clamp(data.detect_behavior.send_delay_ms, 0, 2000)));
    signal query;
    query.sid = data.sid;
    query.transaction_id = data.transaction_id;
    std::array<std::byte, 2048> buffer;
    for (;;)
    {
        auto probe = seal(key, query);
        for (auto& peer : peers)
        {
            (void)co_await socket.send_to(probe, peer);
        }
        auto until = pace::deadline::after(150ms);
        try
        {
            for (;;)
            {
                auto packet = co_await pace::with_deadline(until, socket.receive_from(buffer));
                if (packet.truncated || !std::ranges::any_of(peers, [&](auto& p) { return same(p, packet.sender); }))
                {
                    continue;
                }
                auto reply = decode(key, std::span(buffer).first(packet.size));
                if (!reply || reply->sid != query.sid)
                {
                    continue;
                }
                if (!reply->response)
                {
                    if (sender)
                    {
                        continue;
                    }
                    reply->response = true;
                    auto ack = seal(key, *reply);
                    (void)co_await socket.send_to(ack, packet.sender);
                }
                co_return packet.sender;
            }
        }
        catch (const std::system_error& e)
        {
            if (e.code() != std::errc::timed_out)
            {
                throw;
            }
        }
    }
}

template <class Engine>
task<void> pump(pace::udp::socket& socket, Engine& engine, const endpoint& peer)
{
    std::array<std::byte, 65536> buffer;
    for (;;)
    {
        auto packet = co_await socket.receive_from(buffer);
        if (!packet.truncated && same(packet.sender, peer))
        {
            engine.inject(std::span(buffer).first(packet.size), peer);
        }
    }
}

constexpr pace::relay_options relay_options{.idle_timeout = 10min, .linger = 30s};

task<void> forward(quic::stream stream, pace::tcp::endpoint target)
{
    try
    {
        auto local = co_await pace::with_deadline(pace::deadline::after(5s), pace::tcp::connect(target));
        (void)co_await pace::relay(stream, local, relay_options);
        co_await stream.drain();
    }
    catch (const std::system_error&)
    {
    }
}
} // namespace

task<bool> transfer(
    pace::udp::socket& socket,
    const config& settings,
    std::span<const std::byte> secret,
    const signal& data,
    pace::tcp::stream* visitor,
    pace::tcp::endpoint local
)
{
    check(data.error.empty() && data.protocol == "quic" && !data.sid.empty() && data.sid.size() <= 128);
    auto peers = candidates(settings, data);
    auto key = crypto::legacy::pbkdf2_hmac_sha1(secret, pace::as_bytes("frp"), 64, 16);
    endpoint peer;
    try
    {
        peer = co_await pace::with_deadline(pace::deadline::after(6s), punch(socket, peers, data, key));
    }
    catch (const std::system_error& e)
    {
        if (e.code() == std::errc::timed_out)
        {
            co_return false;
        }
        throw;
    }
    log::debug("frp xtcp: punched UDP path");
    auto port = quic::io::injected::share(socket);
    if (visitor)
    {
        quic::basic_connection<policies> conn(socket.context(), settings.tls, std::move(port));
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> task<void>
            {
                (void)group.spawn(pump(socket, conn, peer));
                co_await pace::with_deadline(pace::deadline::after(10s), conn.connect(peer, settings.name));
                auto stream = co_await conn.open_stream();
                (void)co_await pace::relay(*visitor, stream, relay_options);
                co_await stream.drain();
                group.cancel();
            }
        );
    }
    else
    {
        quic::basic_listener<policies> listener(socket.context(), settings.tls, std::move(port));
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> task<void>
            {
                (void)group.spawn(pump(socket, listener, peer));
                auto conn = co_await pace::with_deadline(pace::deadline::after(10s), listener.accept());
                for (;;)
                {
                    auto stream = co_await conn.accept_stream();
                    (void)group.spawn(forward(std::move(stream), local));
                }
            }
        );
    }
    co_return true;
}
} // namespace tau::edge::services::tunnel::xtcp
