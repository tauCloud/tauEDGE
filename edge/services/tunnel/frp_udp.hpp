#pragma once

#include <pace/net/udp.hpp>

#include <tau/proxy/frp/wire.hpp>

namespace tau::edge::services::tunnel
{
/// Establish a fresh receive boundary on the idle loopback socket before publishing a registration.
pace::task<void> frp_udp_drain(pace::udp::socket& local);

/// One plain frp v1 UDP work channel after StartWorkConn. The owner keeps the channel and bound
/// loopback socket alive until the task and its children have stopped. Neither task changes control keys.
pace::task<void> frp_udp_server(tau::proxy::frp::channel& channel, pace::udp::socket& local);
pace::task<void> frp_udp_client(tau::proxy::frp::channel& channel, pace::udp::endpoint target);
} // namespace tau::edge::services::tunnel
