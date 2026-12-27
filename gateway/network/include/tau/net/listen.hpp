#pragma once

#include <optional>

#include <tau/net/endpoint.hpp>

namespace tau::net
{
enum class transport
{
    tcp,
    udp,
};

struct listen_address
{
    std::string host;
    std::uint16_t port = 0;
    std::optional<net::transport> transport; ///< Unset means the protocol's default.

    [[nodiscard]] bool wildcard() const noexcept
    {
        return host == "0.0.0.0" || host == "::";
    }
};

/// Parse an inbound listen string. The host must be an IP literal (no DNS at bind time); the port may be 0.
[[nodiscard]] std::expected<listen_address, std::string> parse_listen(std::string_view text);
} // namespace tau::net
