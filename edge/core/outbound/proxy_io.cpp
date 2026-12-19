#include <format>
#include <stdexcept>

#include <edge/core/outbound/proxy_io.hpp>

namespace tau::edge::detail
{
session_meta hop_session(const session_meta& session, target destination, network transport)
{
    session_meta hop = session;
    hop.destination = std::move(destination);
    hop.transport = transport;
    return hop;
}

void check_group_members(std::string_view kind, std::string_view tag, const std::vector<outbound*>& members)
{
    if (tag.empty())
    {
        throw std::invalid_argument(std::format("{} outbound: empty tag", kind));
    }
    if (members.empty())
    {
        throw std::invalid_argument(std::format("{} outbound \"{}\": no members", kind, tag));
    }
    for (std::size_t i = 0; i < members.size(); ++i)
    {
        if (!members[i])
        {
            throw std::invalid_argument(std::format("{} outbound \"{}\": null member", kind, tag));
        }
        if (members[i]->tag() == tag)
        {
            throw std::invalid_argument(std::format("{} outbound \"{}\" lists itself", kind, tag));
        }
        for (std::size_t j = 0; j < i; ++j)
        {
            if (members[j]->tag() == members[i]->tag())
            {
                throw std::invalid_argument(
                    std::format("{} outbound \"{}\": member \"{}\" listed twice", kind, tag, members[i]->tag())
                );
            }
        }
    }
}
} // namespace tau::edge::detail
