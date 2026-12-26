#pragma once

#include <tau/transfer/capabilities.hpp>

namespace tau::edge::config
{
[[nodiscard]] constexpr transfer::capabilities describe_service(std::string_view type) noexcept
{
    if (type == "vnet")
    {
        return {.dial = true, .accept = true, .ip_packet = true};
    }
    if (type == "frp" || type == "tunnel")
    {
        return {.dial = true, .accept = true, .reverse_open = true, .stream = true, .datagram = true};
    }
    return transfer::describe(type);
}
} // namespace tau::edge::config
