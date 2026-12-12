#pragma once

#include <pace/tls/stream.hpp>

#include <memory>
#include <string>
#include <utility>

#include <tau/proxy/vless/xtls.hpp>

namespace tau::proxy::vless
{
namespace detail
{
void require_tls13(pace::tls::config& config);
pace::task<std::unique_ptr<xtls_connection>> handshake_tls13(pace::tls::stream secured, std::string peer_name);
} // namespace detail

/// Establish Vision's outer TLS layer, on TCP or a stream from a detour. Retains the TLS identity, peer
/// verification and ALPN settings. A TLS 1.2-only configuration cannot carry Vision.
template <pace::byte_stream Transport>
pace::task<std::unique_ptr<xtls_connection>> start_tls13(
    Transport transport,
    pace::tls::config config,
    pace::tls::role role,
    std::string peer_name = {}
)
{
    detail::require_tls13(config);
    return detail::handshake_tls13(
        pace::tls::stream(std::move(transport), std::move(config), role),
        std::move(peer_name)
    );
}
} // namespace tau::proxy::vless
