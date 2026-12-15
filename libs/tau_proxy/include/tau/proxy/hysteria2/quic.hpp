#pragma once

#include <pace/quic.hpp>

#include <tau/proxy/hysteria2/brutal.hpp>
#include <tau/proxy/hysteria2/salamander.hpp>

namespace tau::proxy::hysteria2
{
/// An identity transform lets PACE use packet batching and path MTU discovery.
struct plain_policies : pace::quic::default_policies
{
    using congestion_control = congestion_controller;
};

using plain_listener = pace::quic::basic_listener<plain_policies>;
using plain_connection = pace::quic::basic_connection<plain_policies>;

/// Hysteria 2 with optional Salamander obfuscation.
struct quic_policies : plain_policies
{
    using packet_transform = obfuscator;
};

/// A QUIC connection with the Hysteria 2 policies.
using quic_connection = pace::quic::basic_connection<quic_policies>;
/// A QUIC listener with the Hysteria 2 policies, as server::listen() makes it.
using quic_listener = pace::quic::basic_listener<quic_policies>;
} // namespace tau::proxy::hysteria2

// Instantiated once in tau_proxy (src/hysteria2/quic.cpp), like PACE's default_policies.
extern template class pace::quic::basic_connection<tau::proxy::hysteria2::quic_policies>;
extern template class pace::quic::basic_listener<tau::proxy::hysteria2::quic_policies>;
extern template class pace::quic::basic_connection<tau::proxy::hysteria2::plain_policies>;
extern template class pace::quic::basic_listener<tau::proxy::hysteria2::plain_policies>;
