#pragma once

#include <string_view>

namespace tau::transfer
{
/// Protocol roles. Full-duplex payloads do not imply permission to open a reverse stream.
struct capabilities
{
    bool dial = false;
    bool accept = false;
    bool reverse_open = false;
    bool stream = false;
    bool datagram = false;
    bool ip_packet = false;
};

[[nodiscard]] constexpr capabilities describe(std::string_view type) noexcept
{
    if (type == "wireguard" || type == "ipsec")
    {
        return {.dial = true, .accept = true, .ip_packet = true};
    }
    if (type == "vnet")
    {
        return {.dial = true, .accept = true, .ip_packet = true};
    }
    if (type == "frp" || type == "tunnel")
    {
        return {.dial = true, .accept = true, .reverse_open = true, .stream = true, .datagram = true};
    }
    if (type == "socks" || type == "anytls" || type == "vless" || type == "hysteria2")
    {
        return {.dial = true, .accept = true, .stream = true, .datagram = true};
    }
    if (type == "http")
    {
        return {.dial = true, .accept = true, .stream = true};
    }
    if (type == "mixed")
    {
        return {.accept = true, .stream = true, .datagram = true};
    }
    return {};
}
} // namespace tau::transfer
