#pragma once

#include <tau/proxy/hysteria2/quic.hpp>
#include <tau/proxy/session.hpp>
#include <tau/transfer/detour_socket.hpp>

namespace tau::proxy::hysteria2::detail
{
using detour_socket = tau::transfer::detour_socket<destination>;

/// The policies of detoured client connections.
struct detour_quic_policies : quic_policies
{
    using packet_io = detour_socket;
};

using detour_connection = pace::quic::basic_connection<detour_quic_policies>;
} // namespace tau::proxy::hysteria2::detail

extern template class pace::quic::basic_connection<tau::proxy::hysteria2::detail::detour_quic_policies>;
