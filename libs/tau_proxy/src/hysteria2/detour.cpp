#include "detour.hpp"

#include <pace/quic/custom_policies.hpp>

template class pace::quic::basic_connection<tau::proxy::hysteria2::detail::detour_quic_policies>;
