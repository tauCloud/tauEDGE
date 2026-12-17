#pragma once

#include <pace/quic/connection.hpp>

#include <memory>

#include <edge/core/datagram.hpp>

namespace tau::edge::detail
{
/// Connect QUIC using only the supplied, policy-approved UDP path, including DNS resolution.
pace::task<pace::quic::connection_base> connect_quic(
    std::unique_ptr<datagram_session> session,
    target server,
    pace::tls::config tls
);
} // namespace tau::edge::detail
