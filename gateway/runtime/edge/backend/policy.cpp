#include <algorithm>
#include <set>
#include <stdexcept>
#include <utility>

#include <edge/backend/json.hpp>
#include <edge/backend/policy.hpp>

namespace tau::edge::backend
{
struct policy_update
{
    std::uint64_t base_revision = 0;
    std::uint64_t revision = 0;
    decltype(policy::users) users;
    decltype(policy::limits) limits;
    std::optional<std::vector<std::string>> remove_limits;
    decltype(policy::routes) routes;
};

namespace
{
// std::optional treats null like an absent key. A sender must omit an unchanged
// section explicitly, so a malformed update cannot partially take effect.
bool has_null_section(std::string_view json)
{
    if (!json.contains("null"))
    {
        return false;
    }
    std::map<std::string, glz::raw_json_view> fields;
    return glz::read<json_options{}>(fields, json)
           || std::ranges::any_of(fields, [](const auto& item) { return item.second.str.starts_with("null"); });
}

bool authenticated_inbound(const config::inbound_config& listener)
{
    const auto& kind = listener.type;
    return kind == "mixed" || kind == "socks" || kind == "http" || kind == "anytls" || kind == "vless"
           || kind == "hysteria2";
}
} // namespace

policy parse_policy(std::string_view json, const std::vector<std::string>& managed)
{
    policy result;
    if (json.empty() || json.size() > 1024 * 1024 || glz::read<json_options{}>(result, json) || !result.revision
        || has_null_section(json))
    {
        throw std::invalid_argument("backend returned an invalid configuration or revision");
    }
    const auto owns = [&](std::string_view section) { return std::ranges::find(managed, section) != managed.end(); };
    if (result.users.has_value() != owns("users") || result.limits.has_value() != owns("limits")
        || result.routes.has_value() != owns("routes"))
    {
        throw std::invalid_argument("backend sections do not match backend.managed");
    }
    return result;
}

std::optional<policy> parse_update(
    std::string_view json,
    const std::vector<std::string>& managed,
    const policy& applied
)
{
    policy_update change;
    if (json.empty() || json.size() > 1024 * 1024 || glz::read<json_options{}>(change, json) || has_null_section(json))
    {
        throw std::invalid_argument("invalid backend policy update");
    }
    if (!change.base_revision)
    {
        // This also rejects an explicitly zero base, or remove_limits in a full document.
        return parse_policy(json, managed);
    }
    if (change.base_revision != applied.revision)
    {
        return std::nullopt;
    }
    const auto delegated = [&](std::string_view field) { return std::ranges::find(managed, field) != managed.end(); };
    if (change.revision <= applied.revision
        || (!change.users && !change.limits && !change.remove_limits && !change.routes)
        || (change.users && (!applied.users || !delegated("users") || change.users->empty()))
        || ((change.limits || change.remove_limits) && (!applied.limits || !delegated("limits")))
        || (change.limits && change.limits->empty()) || (change.remove_limits && change.remove_limits->empty())
        || (change.routes && (!applied.routes || !delegated("routes"))))
    {
        throw std::invalid_argument("invalid revision, empty update or undelegated backend section");
    }
    policy next = applied;
    next.revision = change.revision;
    if (change.users)
    {
        // Replace whole credential tables. Never identify a credential by its password or position.
        for (auto& [tag, rows] : *change.users)
        {
            auto found = next.users->find(tag);
            if (found == next.users->end() || rows.empty())
            {
                throw std::invalid_argument("expected a nonempty credential table for an existing listener");
            }
            found->second = std::move(rows);
        }
    }
    if (change.limits || change.remove_limits)
    {
        std::map<std::string, std::size_t> positions;
        auto& limits = *next.limits;
        if (change.limits)
        {
            limits.reserve(limits.size() + change.limits->size());
        }
        for (std::size_t i = 0; i < limits.size(); ++i)
        {
            positions.emplace(limits[i].id, i);
        }
        std::set<std::string_view> removed;
        if (change.remove_limits)
        {
            for (const auto& id : *change.remove_limits)
            {
                if (!positions.contains(id) || !removed.insert(id).second)
                {
                    throw std::invalid_argument("unknown or duplicate account removal");
                }
            }
        }
        std::set<std::string_view> replaced;
        if (change.limits)
        {
            for (const auto& row : *change.limits)
            {
                if (row.id.empty() || removed.contains(row.id) || !replaced.insert(row.id).second)
                {
                    throw std::invalid_argument("invalid or conflicting account replacement");
                }
                const auto found = positions.find(row.id);
                if (found == positions.end())
                {
                    limits.push_back(row);
                }
                else
                {
                    limits[found->second] = row;
                }
            }
        }
        std::erase_if(limits, [&](const auto& row) { return removed.contains(row.id); });
    }
    if (change.routes)
    {
        next.routes = std::move(change.routes);
    }
    return next;
}

config::edge_config overlay(const config::edge_config& local, const policy& remote)
{
    auto effective = local;
    if (remote.users)
    {
        std::size_t count = 0;
        for (auto& listener : effective.inbound)
        {
            if (!authenticated_inbound(listener))
            {
                continue;
            }
            const auto found = remote.users->find(listener.tag);
            // On SOCKS/HTTP, an empty credential table enables unauthenticated access.
            if (found == remote.users->end() || found->second.empty())
            {
                throw std::invalid_argument("managed users require a nonempty table for each proxy listener");
            }
            listener.users = found->second;
            ++count;
        }
        if (count != remote.users->size())
        {
            throw std::invalid_argument("managed users reference an unknown proxy listener");
        }
    }
    if (remote.limits)
    {
        effective.account = remote.limits;
    }
    if (remote.routes)
    {
        effective.route = remote.routes;
    }
    // The caller runs the usual validation and listener staging on the combined configuration.
    return effective;
}
} // namespace tau::edge::backend
