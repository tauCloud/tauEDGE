#pragma once

#include <edge/core/inbound/proxy_inbound.hpp>

namespace tau::edge
{
/// A mixed inbound (sing-box's `mixed`): SOCKS5, SOCKS4/4a and HTTP proxying on one port. The first byte decides:
/// 0x05 is SOCKS5, 0x04 SOCKS4, anything else HTTP; that byte is replayed to the protocol's handshake. Each protocol
/// behaves as in socks_inbound and http_inbound, with the same users.
class mixed_inbound final : public proxy_inbound
{
public:
    /// See proxy_inbound's constructor.
    mixed_inbound(pace::io_context& io, proxy_inbound_options options, session_handler& handler);

protected:
    pace::task<void> serve(pace::tcp::stream client, pace::deadline handshake) override;
};
} // namespace tau::edge
