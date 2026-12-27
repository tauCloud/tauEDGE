#include <algorithm>
#include <format>
#include <stdexcept>
#include <utility>

#include <edge/core/outbound/proxy_io.hpp>
#include <edge/core/outbound/selector.hpp>

namespace tau::edge
{
selector_outbound::selector_outbound(std::string tag, std::vector<outbound*> members, std::string_view default_tag)
    : tag_(std::move(tag))
    , members_(std::move(members))
{
    detail::check_group_members("selector", tag_, members_);
    outbound* initial = members_.front();
    if (!default_tag.empty())
    {
        const auto found = std::ranges::find_if(
            members_,
            [default_tag](const outbound* member) { return member->tag() == default_tag; }
        );
        if (found == members_.end())
        {
            throw std::invalid_argument(
                std::format("selector outbound \"{}\": default \"{}\" is not a member", tag_, default_tag)
            );
        }
        initial = *found;
    }
    selected_.store(initial, std::memory_order_release);
}

std::string_view selector_outbound::tag() const noexcept
{
    return tag_;
}

pace::task<std::unique_ptr<stream>> selector_outbound::connect(const session_meta& session)
{
    return selected().connect(session);
}

pace::task<std::unique_ptr<datagram_session>> selector_outbound::open_datagram(const session_meta& session)
{
    return selected().open_datagram(session);
}

bool selector_outbound::select(std::string_view tag) noexcept
{
    const auto found = std::ranges::find_if(members_, [tag](const outbound* member) { return member->tag() == tag; });
    if (found == members_.end())
    {
        return false;
    }
    selected_.store(*found, std::memory_order_release);
    return true;
}

outbound& selector_outbound::selected() const noexcept
{
    return *selected_.load(std::memory_order_acquire);
}

std::string_view selector_outbound::selected_tag() const noexcept
{
    return selected().tag();
}
} // namespace tau::edge
