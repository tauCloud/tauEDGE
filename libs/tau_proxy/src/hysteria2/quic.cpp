#include <pace/quic/custom_policies.hpp>

#include <tau/proxy/hysteria2/quic.hpp>

template class pace::quic::basic_connection<tau::proxy::hysteria2::quic_policies>;
template class pace::quic::basic_listener<tau::proxy::hysteria2::quic_policies>;
template class pace::quic::basic_connection<tau::proxy::hysteria2::plain_policies>;
template class pace::quic::basic_listener<tau::proxy::hysteria2::plain_policies>;
template class pace::quic::basic_connection<tau::proxy::hysteria2::injected_policies>;
template class pace::quic::basic_listener<tau::proxy::hysteria2::injected_policies>;
