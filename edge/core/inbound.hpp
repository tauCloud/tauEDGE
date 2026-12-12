#pragma once

#include <pace/runtime/task.hpp>

#include <string>

#include <edge/core/session.hpp>

namespace tau::edge
{
/// A listener of a node, whatever its protocol: what edge/node starts, stops and asks for its address. The Gateway
/// forwarders, local proxy inbounds (proxy_inbound) and the protocol servers (anytls, vless, hysteria2) implement it.
class inbound
{
public:
    virtual ~inbound() = default;

    /// Accepts and serves until stop() (then returns normally), the caller's cancellation or the context's stop; on
    /// the way out every connection and session is cancelled and joined. Runs once.
    virtual pace::task<void> run() = 0;
    /// Ends run(); before run(), makes it return at once. Thread-safe.
    virtual void stop() noexcept = 0;
    /// The bound address and actual port: TCP, or UDP for datagram and QUIC inbounds. Throws std::system_error once the
    /// listener is closed (after run()).
    [[nodiscard]] virtual target bound_address() const = 0;
    /// The inbound's tag (session_meta::inbound_tag of its sessions).
    [[nodiscard]] virtual const std::string& tag() const noexcept = 0;
};
} // namespace tau::edge
