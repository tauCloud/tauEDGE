#pragma once
#include <pace/net/tcp.hpp>
#include <pace/net/udp.hpp>
#include <pace/tls.hpp>

#include <edge/services/tunnel/tunnel.hpp>
#include <tau/proxy/frp/wire.hpp>

namespace tau::edge::services::tunnel::xtcp
{
struct behavior
{
    std::string role;
    int send_delay_ms = 0;
    int read_timeout = 5000;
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
};

pace::task<void> gather(pace::udp::socket&, const config&, signal&);
/// False only for an exhausted punch deadline, before any application bytes are read.
pace::task<bool> transfer(
    pace::udp::socket&,
    const config&,
    std::span<const std::byte> secret,
    const signal&,
    pace::tcp::stream* visitor,
    pace::tcp::endpoint local
);
} // namespace tau::edge::services::tunnel::xtcp
