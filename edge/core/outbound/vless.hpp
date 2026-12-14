#pragma once

#include <pace/runtime/task.hpp>

#include <chrono>
#include <memory>
#include <string>
#include <string_view>

#include <edge/core/outbound.hpp>
#include <edge/core/outbound/tls.hpp>
#include <tau/proxy/reality/client.hpp>
#include <tau/proxy/uuid.hpp>
#include <tau/proxy/vless/client.hpp>

namespace tau::edge
{
/// Options of the VLESS outbound, named after sing-box's `vless` outbound.
struct vless_options
{
    /// The VLESS server (sing-box `server` and `server_port`).
    target server;
    /// The user id.
    tau::proxy::uuid id;
    /// "" or "xtls-rprx-vision". Vision uses TLS 1.3, including over a detour.
    std::string flow;
    /// UDP: xudp (full cone over Mux.Cool, the default as in sing-box) or none (the udp command: one destination).
    tau::proxy::vless::packet_encoding packet_encoding = tau::proxy::vless::packet_encoding::xudp;
    /// TLS to the server when tls.enabled; otherwise plain TCP.
    outbound_tls_options tls;
    std::optional<tau::proxy::reality::client_options> reality{};
    /// Bounds reaching the server through the detour plus TLS.
    std::chrono::milliseconds connect_timeout{10000};
};

/// A VLESS client (tau_proxy) over plain TCP or TLS: a connection per TCP session (the request goes out with the
/// first payload) and per UDP session (XUDP or the udp command).
///
/// The server is reached through a detour outbound, as for socks_outbound (null: an internal direct outbound).
class vless_outbound final : public outbound
{
public:
    /// `detour` is borrowed and must outlive this outbound; null uses an internal direct outbound. Throws
    /// std::invalid_argument for an empty tag or server host, port 0, a non-positive timeout or an invalid flow/TLS
    /// combination.
    vless_outbound(std::string tag, vless_options options, outbound* detour = nullptr);
    ~vless_outbound() override;

    [[nodiscard]] std::string_view tag() const noexcept override;
    /// Throws std::system_error: the detour's error reaching the server, protocol_error for TLS failures, timed_out
    /// after connect_timeout. A server that refuses the user closes the connection: the stream then fails on use.
    pace::task<std::unique_ptr<stream>> connect(const session_meta& session) override;
    /// Errors as for connect().
    pace::task<std::unique_ptr<datagram_session>> open_datagram(const session_meta& session) override;

    [[nodiscard]] const vless_options& options() const noexcept
    {
        return options_;
    }

    /// The outbound that reaches the server.
    [[nodiscard]] outbound& detour() const noexcept
    {
        return *detour_;
    }

private:
    pace::task<std::unique_ptr<stream>> transport(const session_meta& session);
    pace::task<std::unique_ptr<tau::proxy::vless::xtls_connection>> tls13_transport(const session_meta& session);

    std::string tag_;
    vless_options options_;
    tau::proxy::vless::client client_;
    std::unique_ptr<outbound> own_detour_;
    outbound* detour_;
};
} // namespace tau::edge
