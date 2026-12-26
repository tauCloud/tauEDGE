#pragma once

#include <edge/services/vnet/switch.hpp>
#include <tau/wave/vnet/addressing.hpp>

namespace tau::edge::services::vnet
{
using wave::vnet::address_pool;
using wave::vnet::assign_addresses;
namespace detail
{
using wave::vnet::detail::private_network;
using wave::vnet::detail::reserved_host;
} // namespace detail
} // namespace tau::edge::services::vnet
