#include <algorithm>
#include <functional>
#include <map>
#include <string_view>

#include <edge/config/diff.hpp>

namespace tau::edge::config
{
namespace
{
template <class T>
std::map<std::string_view, const T*, std::less<>> by_tag(const std::vector<T>& entries)
{
    std::map<std::string_view, const T*, std::less<>> index;
    for (const auto& entry : entries)
    {
        index.emplace(entry.tag, &entry); // the first of duplicates
    }
    return index;
}

template <class T>
void compare(
    const std::vector<T>& before,
    const std::vector<T>& after,
    std::vector<std::string>& added,
    std::vector<std::string>& removed,
    std::vector<std::string>& changed
)
{
    const auto old_index = by_tag(before);
    const auto new_index = by_tag(after);
    for (const auto& entry : after)
    {
        const auto found = old_index.find(entry.tag);
        if (new_index.at(entry.tag) != &entry)
        {
            continue; // a later duplicate
        }
        if (found == old_index.end())
        {
            added.push_back(entry.tag);
        }
        else if (!(*found->second == entry))
        {
            changed.push_back(entry.tag);
        }
    }
    for (const auto& entry : before)
    {
        if (old_index.at(entry.tag) == &entry && !new_index.contains(entry.tag))
        {
            removed.push_back(entry.tag);
        }
    }
}

/// The outbounds in effect: the declared ones, or the implicit direct outbound.
std::vector<outbound_config> effective_outbounds(const edge_config& config)
{
    if (config.outbound && !config.outbound->empty())
    {
        return *config.outbound;
    }
    outbound_config direct;
    direct.tag = implicit_outbound_tag;
    direct.type = "direct";
    return {direct};
}
} // namespace

bool config_diff::empty() const noexcept
{
    return inbounds_added.empty() && inbounds_removed.empty() && inbounds_changed.empty() && outbounds_added.empty()
           && outbounds_removed.empty() && outbounds_changed.empty() && !default_outbound_changed
           && !primary_direct_changed && !upstream_changed && !route_changed && !dns_changed && !log_changed
           && !accounts_changed && !tunnels_changed && !node_changed;
}

config_diff diff(const edge_config& before, const edge_config& after)
{
    config_diff result;
    compare(before.inbound, after.inbound, result.inbounds_added, result.inbounds_removed, result.inbounds_changed);
    const auto old_outbounds = effective_outbounds(before);
    const auto new_outbounds = effective_outbounds(after);
    compare(old_outbounds, new_outbounds, result.outbounds_added, result.outbounds_removed, result.outbounds_changed);
    result.default_outbound_changed = old_outbounds.front().tag != new_outbounds.front().tag;
    const auto primary = [](const auto& outbounds) -> std::string_view
    {
        const auto it = std::ranges::find(outbounds, "direct", &outbound_config::type);
        return it == outbounds.end() ? implicit_outbound_tag : std::string_view(it->tag);
    };
    result.primary_direct_changed = primary(old_outbounds) != primary(new_outbounds);
    result.upstream_changed = before.upstream != after.upstream;
    result.route_changed = before.route != after.route;
    result.dns_changed = before.dns != after.dns;
    result.log_changed = before.log != after.log;
    result.accounts_changed = before.account != after.account;
    result.tunnels_changed = before.tunnel != after.tunnel;
    result.node_changed = before.node != after.node || before.backend != after.backend
                          || before.accounting != after.accounting || before.vnet != after.vnet
                          || before.management != after.management || before.wireguard != after.wireguard
                          || before.ikev2 != after.ikev2;
    return result;
}
} // namespace tau::edge::config
