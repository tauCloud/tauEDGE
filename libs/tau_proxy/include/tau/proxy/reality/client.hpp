#pragma once

#include <pace/tls/handshake.hpp>

#include <tau/proxy/reality/reality.hpp>

namespace tau::proxy::reality
{
struct client_options
{
    x25519_key public_key{};
    reality::short_id short_id{};
};

/// One new configuration per handshake. The TLS layer verifies CertificateVerify and Finished.
/// Only the certificate authenticated by this handshake's ephemeral key is accepted.
[[nodiscard]] pace::tls::config client_tls(const client_options& options);
} // namespace tau::proxy::reality
