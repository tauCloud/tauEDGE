#pragma once
#include <pace/net/tcp.hpp>

#include <tau/proxy/hysteria2/server.hpp>
#include <tau/tun/device.hpp>

namespace tau::edge::detail
{
struct realm_options
{
    pace::tcp::endpoint endpoint;
    std::string name, id, token, ca;
    pace::udp::endpoint bind;
    std::vector<pace::udp::endpoint> stun;
    std::vector<tau::tun::ip_prefix> allow;
};

pace::task<std::unique_ptr<tau::proxy::datagram_session>> open_realm(
    realm_options options,
    tau::proxy::destination server
);

struct realm_server
{
    realm_server(pace::io_context&, tau::proxy::hysteria2::server&, pace::udp::endpoint, realm_options);
    void close() noexcept;
    pace::task<void> run();
    realm_options options;
    pace::udp::socket socket;
    std::unique_ptr<tau::proxy::hysteria2::injected_listener> listener;
};
} // namespace tau::edge::detail
