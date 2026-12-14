#pragma once

#include <pace/net.hpp>
#include <pace/runtime.hpp>

#include <cstdint>
#include <system_error>
#include <utility>

namespace tau::edge::testing
{
struct dns_sockets
{
    pace::udp::socket udp;
    pace::tcp::listener tcp;
};

// UDP and TCP have separate port spaces. Bind both before starting either task.
// A failed attempt releases the UDP port before we ask for another one.
inline dns_sockets bind_dns_sockets(pace::io_context& io, std::uint16_t preferred = 0)
{
    for (unsigned attempt = 1;; ++attempt)
    {
        try
        {
            pace::udp::socket udp(io, {"127.0.0.1", preferred});
            auto tcp = pace::tcp::listen(io, {"127.0.0.1", udp.local_endpoint().port});
            return {std::move(udp), std::move(tcp)};
        }
        catch (const std::system_error& error)
        {
            if (error.code() != std::errc::address_in_use || attempt == 16)
            {
                throw;
            }
            preferred = 0;
        }
    }
}
} // namespace tau::edge::testing
