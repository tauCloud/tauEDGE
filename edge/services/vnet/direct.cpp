#include <pace/crypto/primitives.hpp>
#include <pace/runtime.hpp>

#include <edge/core/log.hpp>
#include <edge/services/vnet/direct.hpp>
#include <tau/tun/packet.hpp>

namespace tau::edge::services::vnet
{
namespace
{
using namespace std::chrono_literals;
namespace wg = tau::vpn::wireguard;
using pace::udp::endpoint;
using tau::tun::ip_address;

void check(bool ok)
{
    if (!ok)
    {
        throw std::system_error(std::make_error_code(std::errc::protocol_error), "vnet peer control");
    }
}

bool same(const endpoint& a, const endpoint& b)
{
    return a.address == b.address && a.port == b.port;
}

pace::task<bool> transmit(pace::udp::socket& socket, packet bytes, endpoint dest)
{
    try
    {
        (void)co_await socket.send_to(bytes, dest);
        co_return true;
    }
    catch (const std::system_error& e)
    {
        if (e.code() == std::errc::operation_canceled)
        {
            throw;
        }
        co_return false;
    }
}
} // namespace

packet grant(unsigned host, const endpoint& peer, const peer_key& key)
{
    packet frame{std::byte(control::grant), std::byte(host), std::byte(peer.port >> 8), std::byte(peer.port & 255)};
    frame.insert(frame.end(), key.begin(), key.end());
    auto ip = ip_address::parse(peer.address).value();
    auto bytes = std::as_bytes(ip.view());
    frame.insert(frame.end(), bytes.begin(), bytes.end());
    return frame;
}

direct_paths::direct_paths(const ip_address& address, pace::udp::endpoint gateway, std::string bind)
    : address_(address)
    , gateway_(std::move(gateway))
    , socket_(pace::this_context(), {std::move(bind), 0})
{
    pace::crypto::random_bytes(secret_);
}

direct_paths::~direct_paths()
{
    pace::crypto::erase(secret_);
}

packet direct_paths::registration() const
{
    auto key = wg::public_key(secret_);
    packet frame{std::byte(control::key)};
    frame.insert(frame.end(), key.begin(), key.end());
    return frame;
}

packet direct_paths::report() const
{
    packet frame{std::byte(control::report)};
    for (int i = 56; i >= 0; i -= 8)
    {
        frame.push_back(std::byte((transmitted_ >> i) & 255));
    }
    return frame;
}

pace::task<void> direct_paths::update(packet_view frame)
{
    check(frame.size() >= 2);
    if (frame[0] == std::byte(control::probe))
    {
        check(frame.size() == 33);
        (void)co_await transmit(socket_, packet(frame.begin() + 1, frame.end()), gateway_);
        co_return;
    }
    auto host = std::to_integer<unsigned>(frame[1]);
    check(host >= 11 && host < 255 && host != address_.bytes[3]);
    if (frame[0] == std::byte(control::withdraw))
    {
        check(frame.size() == 2);
        paths_.erase(host);
        co_return;
    }
    check(frame[0] == std::byte(control::grant) && (frame.size() == 40 || frame.size() == 52));
    auto port =
        static_cast<std::uint16_t>((std::to_integer<unsigned>(frame[2]) << 8) | std::to_integer<unsigned>(frame[3]));
    auto ip = frame.size() == 40 ? ip_address::v4(frame.last<4>()) : ip_address::v6(frame.last<16>());
    pace::udp::endpoint peer{ip.to_string(), port};
    check(port && !same(peer, gateway_));
    peer_key key;
    std::ranges::copy(frame.subspan(4, 32), key.begin());
    auto it = paths_.find(host);
    auto expires = clock::now() + 7s;
    if (it != paths_.end() && it->second.key == key && same(it->second.peer, peer))
    {
        it->second.expires = expires;
        co_return;
    }
    paths_.erase(host);
    try
    {
        paths_.emplace(host, path{peer, key, wg::peer(secret_, key), expires});
    }
    catch (const std::invalid_argument&)
    {
        // An invalid public key must not disturb any other route.
    }
}

pace::task<bool> direct_paths::send(packet_view bytes)
{
    auto ip = tau::tun::parse_ip(bytes);
    if (!ip || ip->source != address_ || ip->fragment || !ip->hop_limit || ip->destination == address_)
    {
        co_return false;
    }
    auto expected = address_;
    expected.bytes[3] = ip->destination.bytes[3];
    if (ip->destination != expected)
    {
        co_return false;
    }
    auto it = paths_.find(expected.bytes[3]);
    if (it == paths_.end())
    {
        co_return false;
    }
    auto& route = it->second;
    auto now = clock::now();
    if (now >= route.expires || !route.connected || now - route.last >= 3s)
    {
        co_return false;
    }
    if (auto data = route.session.encrypt(bytes, 1400))
    {
        if (co_await transmit(socket_, std::move(*data), route.peer))
        {
            transmitted_ += bytes.size();
            co_return true;
        }
    }
    co_return false;
}

pace::task<void> direct_paths::maintain()
{
    for (;;)
    {
        const auto now = clock::now();
        std::erase_if(paths_, [&](auto& item) { return now >= item.second.expires; });
        // Snapshot identifiers only. TLS withdrawal may destroy a peer at any suspension.
        std::vector<unsigned> hosts;
        for (auto& [host, _] : paths_)
        {
            hosts.push_back(host);
        }
        for (auto host : hosts)
        {
            auto it = paths_.find(host);
            if (it == paths_.end())
            {
                continue;
            }
            auto& route = it->second;
            if (route.connected && now - route.last >= 3s)
            {
                route.connected = false;
                log::info("vnet: host {} via gateway", host);
            }
            if (address_.bytes[3] < host && route.session.needs_rekey() && now >= route.retry)
            {
                route.retry = now + 3s;
                (void)co_await transmit(socket_, route.session.initiate(), route.peer);
            }
            else if (auto ping = route.session.encrypt())
            {
                (void)co_await transmit(socket_, std::move(*ping), route.peer);
            }
            else
            {
                // Open the reverse NAT mapping without sending plaintext IP.
                (void)co_await transmit(socket_, packet(1), route.peer);
            }
        }
        co_await pace::sleep_for(1s);
    }
}

pace::task<void> direct_paths::receive(std::function<void(packet_view)> deliver)
{
    std::array<std::byte, 1500> bytes;
    for (;;)
    {
        auto datagram = co_await socket_.receive_from(bytes);
        if (datagram.truncated)
        {
            continue;
        }
        const auto data = std::span(bytes).first(datagram.size);
        auto type = wg::classify(data);
        if (!type)
        {
            continue;
        }
        auto it = std::ranges::find_if(paths_, [&](auto& pair) { return same(datagram.sender, pair.second.peer); });
        if (it == paths_.end() || it->second.expires <= clock::now())
        {
            continue;
        }
        auto& route = it->second;
        auto host = it->first;
        if (*type == wg::message_type::handshake_initiation && host < address_.bytes[3])
        {
            if (auto reply = route.session.respond(data))
            {
                (void)co_await transmit(socket_, std::move(*reply), route.peer);
            }
            continue;
        }
        if (*type == wg::message_type::handshake_response && host > address_.bytes[3] && route.session.finish(data))
        {
            if (auto ping = route.session.encrypt())
            {
                (void)co_await transmit(socket_, std::move(*ping), route.peer);
            }
            continue;
        }
        auto plain = route.session.decrypt(data);
        if (!plain)
        {
            continue;
        }
        route.last = clock::now();
        if (!std::exchange(route.connected, true))
        {
            log::info("vnet: host {} via WireGuard", host);
        }
        if (plain->empty())
        {
            continue;
        }
        auto ip = tau::tun::parse_ip(*plain);
        auto expected = address_;
        expected.bytes[3] = static_cast<std::uint8_t>(host);
        if (ip && ip->source == expected && ip->destination == address_ && !ip->fragment && ip->hop_limit
            && plain->size() <= 1400)
        {
            deliver(*plain);
        }
    }
}
} // namespace tau::edge::services::vnet
