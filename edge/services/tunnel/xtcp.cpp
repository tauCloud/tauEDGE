#include <pace/net/buffer.hpp>
#include <pace/net/relay.hpp>
#include <pace/p2p.hpp>
#include <pace/quic/custom_policies.hpp>
#include <pace/runtime.hpp>

#include <random>
#include <set>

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
        pace::p2p::binding_transaction query({server.host, server.port}, 1500ms);
        std::array<std::byte, 2048> buffer;
        while (query.pending())
        {
            (void)co_await socket.send_to(pace::as_result, pace::as_bytes(query.request()), query.server());
            auto until = pace::deadline::after(300ms);
            try
            {
                while (query.pending())
                {
                    auto packet = co_await pace::with_deadline(until, socket.receive_from(buffer));
                    if (!packet.truncated
                        && query.consume(packet.sender, pace::as_string_view(std::span(buffer).first(packet.size))))
                    {
                        break;
                    }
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
        // An unanswered STUN request is not evidence of a stable public mapping.
        if (!query.mapped())
        {
            throw std::system_error(std::make_error_code(std::errc::timed_out), "frp: no STUN mapping");
        }
        const auto& addr = *query.mapped();
        data.mapped_addrs.push_back(detail::format_target({addr.address, addr.port}));
    }
}

std::optional<bool> varies(const signal& offer, std::string_view control_ip)
{
    if (offer.mapped_addrs.size() != 2)
    {
        return {};
    }
    std::uint16_t first = 0;
    for (auto& text : offer.mapped_addrs)
    {
        auto peer = tau::proxy::parse_destination(text);
        if (!peer || peer->port < 1024 || !std::holds_alternative<tau::proxy::ipv4_address>(peer->host)
            || tau::proxy::format_host(peer->host) != control_ip)
        {
            return {};
        }
        if (first)
        {
            return first != peer->port;
        }
        first = peer->port;
    }
    return {};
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
                    [&](const auto& value)
                    {
                        auto prefix = tau::tun::ip_prefix::parse(value);
                        return prefix && (!settings.random_ports || prefix->length == 32) && prefix->contains(*ip);
                    }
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

// A single reader per socket races for this authenticated exchange. No application
// traffic moves to a port until the encrypted NatHoleSid has matched this session.
struct exchange
{
    const signal& data;
    const crypto::secret_buffer& key;
    const std::vector<endpoint>& peers;
    std::string mapped_ip;
    pace::async_event done;
    pace::udp::socket* selected = nullptr;
    endpoint remote{};
    std::vector<std::byte> acknowledgement{};

    task<void> listen(pace::udp::socket& port)
    {
        std::array<std::byte, 2048> bytes;
        for (;;)
        {
            auto packet = co_await port.receive_from(bytes);
            if (selected)
            {
                co_return;
            }
            if (packet.truncated || !packet.sender.port)
            {
                continue;
            }
            bool mapped = !mapped_ip.empty() && packet.sender.address == mapped_ip && packet.sender.port >= 1024;
            if (!mapped && !std::ranges::any_of(peers, [&](const auto& p) { return same(p, packet.sender); }))
            {
                continue;
            }
            auto reply = decode(key, std::span(bytes).first(packet.size));
            if (!reply || reply->sid != data.sid)
            {
                continue;
            }
            if (reply->response)
            {
                if (reply->transaction_id != data.transaction_id)
                {
                    continue;
                }
            }
            else
            {
                if (data.detect_behavior.role == "sender" || reply->transaction_id.empty()
                    || reply->transaction_id == data.transaction_id || reply->transaction_id.size() > 128)
                {
                    continue;
                }
                reply->response = true;
                acknowledgement = seal(key, *reply);
            }
            remote = packet.sender;
            selected = &port;
            done.set();
            co_return;
        }
    }

    // A refused send is only a failed candidate. The punch deadline decides whether the path is unavailable.
    task<void> send(pace::udp::socket& port, std::vector<pace::udp::socket>& extra)
    {
        const auto& behavior = data.detect_behavior;
        signal query;
        query.sid = data.sid;
        query.transaction_id = data.transaction_id;
        auto hello = seal(key, query);
        for (auto& p : peers)
        {
            (void)co_await port.send_to(pace::as_result, hello, p);
        }

        if (!mapped_ip.empty())
        {
            // Only use the single explicitly approved mapped IP, never LAN hints.
            for (auto& item : extra)
            {
                for (const auto& peer : peers)
                {
                    if (peer.address == mapped_ip)
                    {
                        (void)co_await item.send_to(pace::as_result, hello, peer);
                        break;
                    }
                }
            }
            std::set<std::uint16_t> used;
            for (const auto& peer : peers)
            {
                if (peer.address == mapped_ip)
                {
                    used.insert(peer.port);
                }
            }
            for (auto range : behavior.candidate_ports)
            {
                for (unsigned n = std::max<unsigned>(1024, range.from); n <= range.to; n++)
                {
                    endpoint dest{mapped_ip, static_cast<std::uint16_t>(n)};
                    if (used.insert(dest.port).second)
                    {
                        (void)co_await port.send_to(pace::as_result, hello, dest);
                    }
                }
            }
            if (behavior.send_random_ports)
            {
                std::mt19937 rng(std::random_device{}());
                std::uniform_int_distribution<unsigned> pick(1024, 65534);
                for (unsigned i = 0; i < behavior.send_random_ports; ++i)
                {
                    endpoint dest{mapped_ip, static_cast<std::uint16_t>(pick(rng))};
                    if (!used.insert(dest.port).second)
                    {
                        continue;
                    }
                    co_await pace::sleep_for(15ms);
                    (void)co_await port.send_to(pace::as_result, hello, dest);
                }
            }
        }
        // Repeat only the original, exact candidates. Never repeat the random set.
        for (;;)
        {
            co_await pace::sleep_for(150ms);
            for (auto& p : peers)
            {
                (void)co_await port.send_to(pace::as_result, hello, p);
            }
        }
    }
};

task<endpoint> punch(
    pace::udp::socket& socket,
    config& settings,
    const std::vector<endpoint>& peers,
    const signal& data,
    const crypto::secret_buffer& key
)
{
    auto& plan = data.detect_behavior;
    bool sender = plan.role == "sender";
    check(sender || plan.role == "receiver");
    check(
        plan.send_delay_ms >= 0 && plan.send_delay_ms <= 10000 && plan.read_timeout >= 0 && plan.read_timeout <= 45000
    );
    check(plan.send_random_ports <= 1000 && plan.listen_random_ports <= 256 && plan.candidate_ports.size() <= 4);
    check(!plan.listen_random_ports || (!sender && plan.send_random_ports == 0));
    for (auto range : plan.candidate_ports)
    {
        check(range.from && range.to >= range.from && range.to - range.from <= 20);
    }
    const bool extended =
        settings.random_ports
        && (plan.send_random_ports || plan.listen_random_ports || !plan.candidate_ports.empty() || plan.mode == 2);
    std::string ip;
    if (extended)
    {
        check(!data.candidate_addrs.empty());
        for (const auto& text : data.candidate_addrs)
        {
            auto addr = tau::proxy::parse_destination(text);
            check(addr && addr->port >= 1024 && std::holds_alternative<tau::proxy::ipv4_address>(addr->host));
            auto host = tau::proxy::format_host(addr->host);
            check(ip.empty() || ip == host);
            ip = host;
            check(
                std::ranges::any_of(
                    peers,
                    [&](const auto& peer) { return peer.address == host && peer.port == addr->port; }
                )
            );
        }
    }

    if (plan.send_delay_ms)
    {
        co_await pace::sleep_for(std::chrono::milliseconds(plan.send_delay_ms));
    }

    struct reservation
    {
        config& owner;
        unsigned listeners;
        bool random;

        ~reservation()
        {
            owner.listeners -= listeners;
            owner.exchanges -= random;
        }
    };

    const unsigned count = extended ? plan.listen_random_ports : 0;
    if (settings.listeners + count > 256 || (extended && settings.exchanges >= 4))
    {
        throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
    }
    settings.listeners += count;
    settings.exchanges += extended;
    reservation reserved{settings, count, extended};
    std::vector<pace::udp::socket> extra;
    extra.reserve(count);
    for (unsigned i = 0; i < count; ++i)
    {
        try
        {
            extra.emplace_back(socket.context(), endpoint{settings.bind, 0});
        }
        catch (const std::system_error& error)
        {
            if (error.code() != std::errc::too_many_files_open
                && error.code() != std::errc::too_many_files_open_in_system)
            {
                throw;
            }
            break;
        }
    }

    exchange race{data, key, peers, ip, pace::async_event(socket.context())};
    co_await pace::with_task_group(
        [&](pace::task_group& group) -> task<void>
        {
            (void)group.spawn(race.listen(socket));
            for (auto& port : extra)
            {
                (void)group.spawn(race.listen(port));
            }
            (void)group.spawn(race.send(socket, extra));
            co_await race.done.wait();
            group.cancel();
        }
    );
    check(race.selected != nullptr);
    // Join every reader before moving the winning socket into the QUIC owner.
    if (extended)
    {
        log::debug("frp xtcp: negotiated random ports as {}", plan.role);
    }
    if (race.selected != &socket)
    {
        socket = std::move(*race.selected);
    }
    if (!race.acknowledgement.empty())
    {
        (void)co_await socket.send_to(race.acknowledgement, race.remote);
    }
    co_return race.remote;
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

task<endpoint> establish(
    pace::udp::socket& socket,
    config& settings,
    std::span<const std::byte> secret,
    const signal& data
)
{
    check(
        data.error.empty() && data.protocol == "quic" && !data.sid.empty() && data.sid.size() <= 128
        && !data.transaction_id.empty() && data.transaction_id.size() <= 128
    );
    auto peers = candidates(settings, data);
    auto key = crypto::legacy::pbkdf2_hmac_sha1(secret, pace::as_bytes("frp"), 64, 16);
    const auto& plan = data.detect_behavior;
    auto budget = std::chrono::milliseconds(
        std::clamp(plan.send_delay_ms, 0, 10000) + std::clamp(plan.read_timeout ? plan.read_timeout : 5000, 100, 45000)
    );
    co_return co_await pace::with_deadline(pace::deadline::after(budget), punch(socket, settings, peers, data, key));
}

task<bool> transfer(
    pace::udp::socket& socket,
    config& settings,
    std::span<const std::byte> secret,
    const signal& data,
    pace::tcp::stream* visitor,
    pace::tcp::endpoint local
)
{
    endpoint peer;
    try
    {
        peer = co_await establish(socket, settings, secret, data);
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
