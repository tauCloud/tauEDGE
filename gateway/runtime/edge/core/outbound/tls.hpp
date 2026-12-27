#pragma once

#include <pace/runtime/task.hpp>

#include <memory>
#include <string>
#include <vector>

#include <edge/core/stream.hpp>

namespace pace::tls
{
struct config;
} // namespace pace::tls

namespace tau::edge
{
/// TLS client settings of an outbound, as sing-box's outbound `tls` object (the subset M1 needs).
struct outbound_tls_options
{
    /// Off: plain TCP to the server.
    bool enabled = false;
    /// The name sent as SNI and verified against the certificate. Empty: the server's address.
    std::string server_name;
    /// Accept any certificate. Only for testing: anybody on the path can then read and change the traffic.
    bool insecure = false;
    /// ALPN protocols to offer, in preference order; empty offers none.
    std::vector<std::string> alpn;
    /// A PEM file of CA certificates to trust instead of the system roots. Empty: the system roots.
    std::string certificate_path;
    /// PEM CA certificates to trust instead of the system roots, in memory (with certificate_path: both).
    std::string certificate_pem;
};

namespace detail
{
/// The PEM CA certificates of `options` (the file, then the inline ones), or empty for the system roots. Throws
/// std::system_error for an unreadable file.
[[nodiscard]] std::string trusted_pem(const outbound_tls_options& options);

/// Configure peer verification and ALPN consistently for TLS over every outbound transport.
[[nodiscard]] pace::tls::config make_client_tls_config(const outbound_tls_options& options);

/// Reuse a validated trust store across connections.
pace::task<std::unique_ptr<stream>> start_tls(
    std::unique_ptr<stream> transport,
    pace::tls::config config,
    std::string peer_name
);

/// Runs a TLS client handshake over `transport` (any stream, such as one from a detour outbound) and returns the
/// encrypted stream. `server_address` is the fallback for an empty server_name. Throws std::system_error on a failed
/// handshake (protocol_error for TLS failures), std::invalid_argument for invalid options, and std::system_error for
/// an unreadable certificate file. Closes `transport` on failure.
pace::task<std::unique_ptr<stream>> start_tls(
    std::unique_ptr<stream> transport,
    const outbound_tls_options& options,
    std::string server_address
);
} // namespace detail
} // namespace tau::edge
