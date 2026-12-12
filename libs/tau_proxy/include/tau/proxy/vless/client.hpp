#pragma once

#include <pace/net/tcp.hpp>
#include <pace/runtime/task.hpp>

#include <memory>
#include <string>

#include <tau/proxy/session.hpp>
#include <tau/proxy/vless/protocol.hpp>
#include <tau/proxy/vless/xtls.hpp>

namespace tau::proxy::vless
{
/// How a client carries UDP.
enum class packet_encoding
{
    /// The udp command: one destination per connection; replies are reported as coming from it.
    none,
    /// XUDP over the mux command (Xray's default for UDP, sing-box's "xudp"): per-packet addresses, full cone.
    xudp,
};

/// Options of a VLESS client.
struct client_options
{
    tau::proxy::uuid id;
    /// "" or xtls-rprx-vision. Vision needs an xtls_connection.
    std::string flow;
    vless::packet_encoding packet_encoding = vless::packet_encoding::xudp;
};

/// A VLESS client over a transport the caller established (TCP, TLS, REALITY, a shell transport or another proxy's
/// stream, for detour chains). It writes no byte until the first write: the request header goes out with the first
/// payload (or alone, before the first read waits for the server), and the response header is consumed by the
/// first read, as Xray and sing-box clients do.
class client
{
public:
    explicit client(client_options options);

    /// A TCP stream to `target` over `transport`. Throws std::invalid_argument with the Vision flow.
    pace::task<std::unique_ptr<tau::proxy::stream>> connect(
        std::unique_ptr<tau::proxy::stream> transport,
        destination target
    ) const;

    /// Dials `server` over plain TCP first.
    pace::task<std::unique_ptr<tau::proxy::stream>> connect(pace::tcp::endpoint server, destination target) const;

    /// A TCP stream over an outer TLS 1.3 / REALITY connection; with the xtls-rprx-vision flow it pads and later
    /// leaves the outer TLS as Xray's Vision client does.
    pace::task<std::unique_ptr<tau::proxy::stream>> connect(
        std::unique_ptr<xtls_connection> transport,
        destination target
    ) const;

    /// A UDP session over `transport`. With packet_encoding::xudp it is full cone (send() to any peer, receive() from
    /// any peer) and `target` is only the first destination; with none, every datagram goes to `target`, send() to
    /// another peer drops the datagram, and receive() reports `target` as the peer.
    pace::task<std::unique_ptr<datagram_session>> open_datagram(
        std::unique_ptr<tau::proxy::stream> transport,
        destination target
    ) const;

    /// For Vision accounts the UDP commands run over TLS without Vision framing, as Xray permits.
    pace::task<std::unique_ptr<datagram_session>> open_datagram(
        std::unique_ptr<xtls_connection> transport,
        destination target
    ) const;

    /// Dials `server` over plain TCP first.
    pace::task<std::unique_ptr<datagram_session>> open_datagram(pace::tcp::endpoint server, destination target) const;

private:
    client_options options_;
};
} // namespace tau::proxy::vless
