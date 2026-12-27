#pragma once

#include <pace/net/address.hpp>

namespace tau::net
{
/// Configuration accepts bare host routes as well as explicit CIDRs.
[[nodiscard]] inline std::optional<pace::net::ip_prefix> parse_prefix(std::string_view text)
{
    if (text.contains('/'))
    {
        return pace::net::ip_prefix::parse(text);
    }
    return pace::net::ip_prefix::parse(std::string(text) + (text.contains(':') ? "/128" : "/32"));
}
} // namespace tau::net
