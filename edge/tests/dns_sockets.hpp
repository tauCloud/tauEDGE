#pragma once

#include <pace/net.hpp>
#include <pace/runtime.hpp>

#include <cstdint>
#include <random>
#include <system_error>
#include <utility>

namespace tau::edge::testing
{
struct dns_sockets
{
    pace::udp::socket udp;
    pace::tcp::listener tcp;
};

inline bool dns_port_unavailable(std::error_code error)
{
#ifdef _WIN32
    // An exclusive bind or a port excluded in the other transport can report WSAEACCES.
    if (error.category() == std::system_category())
    {
        return error.value() == WSAEADDRINUSE || error.value() == WSAEACCES;
    }
#endif
    return error == std::errc::address_in_use;
}

// Bind both before starting either task. An ephemeral TCP port need not be free for UDP.
// After a collision avoid walking a contiguous range reserved by the other transport.
inline dns_sockets bind_dns_sockets(pace::io_context& io, std::uint16_t preferred = 0)
{
    for (unsigned attempt = 1;; ++attempt)
    {
        try
        {
            auto tcp = pace::tcp::listen(io, {"127.0.0.1", preferred});
            pace::udp::socket udp(io, {"127.0.0.1", tcp.local_endpoint().port});
            return {std::move(udp), std::move(tcp)};
        }
        catch (const std::system_error& error)
        {
            if (!dns_port_unavailable(error.code()) || attempt == 16)
            {
                throw;
            }
            std::random_device random;
            preferred = static_cast<std::uint16_t>(std::uniform_int_distribution<unsigned>(49152, 65535)(random));
        }
    }
}
} // namespace tau::edge::testing
