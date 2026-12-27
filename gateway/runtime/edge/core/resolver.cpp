#include <edge/core/resolver.hpp>

namespace tau::edge
{
std::optional<query_strategy> parse_query_strategy(std::string_view text) noexcept
{
    if (text == "prefer_ipv4")
    {
        return query_strategy::prefer_ipv4;
    }
    if (text == "prefer_ipv6")
    {
        return query_strategy::prefer_ipv6;
    }
    if (text == "ipv4_only")
    {
        return query_strategy::ipv4_only;
    }
    if (text == "ipv6_only")
    {
        return query_strategy::ipv6_only;
    }
    return std::nullopt;
}

std::string_view to_string(query_strategy strategy) noexcept
{
    switch (strategy)
    {
        case query_strategy::prefer_ipv4:
            return "prefer_ipv4";
        case query_strategy::prefer_ipv6:
            return "prefer_ipv6";
        case query_strategy::ipv4_only:
            return "ipv4_only";
        case query_strategy::ipv6_only:
            return "ipv6_only";
    }
    return "prefer_ipv4";
}
} // namespace tau::edge
