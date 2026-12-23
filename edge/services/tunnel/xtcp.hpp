#pragma once
#include <pace/net/tcp.hpp>
#include <pace/net/udp.hpp>
#include <pace/tls.hpp>

#include <optional>

#include <edge/services/tunnel/tunnel.hpp>
#include <tau/proxy/frp/wire.hpp>

namespace tau::edge::services::tunnel::xtcp
{
struct port_range
{
    std::uint16_t from = 0, to = 0;
};

struct behavior
{
    std::string role;
    int send_delay_ms = 0;
    int read_timeout = 5000;
    int mode = 0;
    std::vector<port_range> candidate_ports;
    unsigned send_random_ports = 0, listen_random_ports = 0;
};

struct signal
{
    std::string transaction_id, proxy_name, sid, sign_key, protocol;
    std::int64_t timestamp = 0;
    bool pre_check = false, response = false;
    std::vector<std::string> mapped_addrs, assisted_addrs, candidate_addrs;
    behavior detect_behavior;
    std::string error;
};

signal parse(const tau::proxy::frp::message& frame);
tau::proxy::frp::message encode(tau::proxy::frp::type code, const signal& fields);

struct config
{
    std::string bind;
    std::vector<target> stun;
    std::vector<std::string> allow;
    pace::tls::config tls;
    std::string name;
    bool random_ports = false;
    // Shared by handshakes on this service's owner context.
    unsigned listeners = 0, exchanges = 0;
};

// Only coordinate additional NAT mappings for an authenticated, matching control address.
std::optional<bool> varies(const signal& offer, std::string_view control_ip);

/// Throws timed_out when a STUN server never answers, which also covers networks that block UDP.
pace::task<void> gather(pace::udp::socket&, const config&, signal&);
/// On success the socket owns the winning port, with all punch readers joined.
pace::task<pace::udp::endpoint> establish(pace::udp::socket&, config&, std::span<const std::byte>, const signal&);
/// False only for an exhausted punch deadline, before any application bytes are read.
pace::task<bool> transfer(
    pace::udp::socket&,
    config&,
    std::span<const std::byte> secret,
    const signal&,
    pace::tcp::stream* visitor,
    pace::tcp::endpoint local
);
} // namespace tau::edge::services::tunnel::xtcp
