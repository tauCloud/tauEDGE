#pragma once

// sing-box UDP-over-TCP over any stream, as a datagram_session (both ends). Protocol-agnostic within sing-box
// protocols (Shadowsocks, Trojan, VLESS and others also carry it); a candidate for a shared tau_proxy component.

#include <pace/runtime/task.hpp>
#include "buffers.hpp"

#include <memory>
#include <vector>

#include <tau/proxy/session.hpp>

namespace tau::proxy::anytls::detail
{
class uot_session final : public datagram_session
{
public:
    uot_session(std::unique_ptr<stream> inner, bool connected, destination fixed) noexcept;
    ~uot_session() override;

    /// Server side: reads the version 2 request (nothing for the legacy version) from `inner`.
    static pace::task<std::unique_ptr<uot_session>> accept(std::unique_ptr<stream> inner, bool legacy);
    /// Client side: writes the version 2 request.
    static pace::task<std::unique_ptr<uot_session>> open(
        std::unique_ptr<stream> inner,
        bool connected,
        destination target
    );

    pace::task<received> receive(std::span<std::byte> buffer) override;
    pace::task<void> send(const destination& peer, std::span<const std::byte> payload) override;
    void close() noexcept override;
    [[nodiscard]] pace::io_context& context() const noexcept override;

private:
    /// Reads more of the stream into rx_; false at end of stream.
    pace::task<bool> fill();

    std::unique_ptr<stream> inner_;
    bool connected_;
    destination fixed_;
    byte_queue rx_;
    std::vector<std::byte> tx_;
    bool closed_ = false;
};
} // namespace tau::proxy::anytls::detail
