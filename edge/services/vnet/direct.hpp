#pragma once
#include <pace/net/udp.hpp>
#include <pace/runtime/sync.hpp>
#include <pace/runtime/task.hpp>

#include <chrono>
#include <functional>
#include <map>

#include <tau/tun/address.hpp>
#include <tau/vpn/wireguard.hpp>

namespace tau::edge::services::vnet
{
/// TLS v2 frames start with an octet outside the IP version space.
enum class control : unsigned char
{
    key = 1,
    probe = 2,
    grant = 3,
    withdraw = 4,
    report = 5
};
using peer_key = tau::vpn::wireguard::key;
using transfer::packet;
using transfer::packet_view;
packet grant(unsigned host, const pace::udp::endpoint& endpoint, const peer_key& key);

class direct_paths
{
public:
    direct_paths(const tau::tun::ip_address& address, pace::udp::endpoint gateway, std::string bind);
    ~direct_paths();
    packet registration() const;
    pace::task<void> update(packet_view frame);
    pace::task<void> receive(std::function<void(packet_view)> deliver);
    pace::task<void> maintain();
    pace::task<bool> send(packet_view bytes);
    packet report() const;

    pace::udp::endpoint endpoint() const
    {
        return socket_.local_endpoint();
    }

private:
    using clock = std::chrono::steady_clock;
    pace::task<bool> transmit(packet bytes, pace::udp::endpoint dest);

    struct path
    {
        pace::udp::endpoint peer;
        peer_key key;
        tau::vpn::wireguard::peer session;
        clock::time_point expires, last{}, retry{};
        bool connected = false;
    };

    tau::tun::ip_address address_;
    pace::udp::endpoint gateway_;
    pace::udp::socket socket_;
    // The TLS reader, TUN writer, receiver and timer all send. A UDP socket allows one send at a time.
    pace::async_mutex writing_{socket_.context()};
    peer_key secret_{};
    std::map<unsigned, path> paths_;
    std::uint64_t transmitted_ = 0;
};
} // namespace tau::edge::services::vnet
