#pragma once

#include <algorithm>
#include <compare>
#include <limits>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

#include <edge/core/sessions.hpp>

namespace tau::edge::detail
{
using account_rules = std::map<std::string, account_limit, std::less<>>;

inline const account_limit& account_policy(const account_rules& rules, std::string_view id)
{
    static const account_limit unrestricted;
    const auto found = rules.find(id);
    return found != rules.end() ? found->second : unrestricted;
}

/// Accessed only under the registry mutex. Keys never change or disappear, including on a policy reload.
/// Unmapped connections bypass the ledger. Reservations count against quota but never enter a snapshot.
struct account_traffic
{
    struct identity
    {
        std::optional<std::uint64_t> period;
        std::string account_id;
        std::string device_id;
        std::string inbound_tag;
        std::string user;
        auto operator<=>(const identity&) const = default;
    };

    struct usage
    {
        session_counters totals;
        std::uint64_t reserved = 0;

        [[nodiscard]] std::uint64_t spent() const noexcept
        {
            return totals.uplink_bytes + totals.downlink_bytes;
        }

        [[nodiscard]] bool revoked(const account_limit& rule) const noexcept
        {
            return rule.blocked || (rule.quota_bytes && spent() >= rule.quota_bytes);
        }
    };

    struct binding
    {
        usage* owner = nullptr;
        session_counters* row = nullptr;
    };

    static constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
    std::optional<std::uint64_t> period;
    // Accounts and reservations belong to the active period. Rows retain every historical period.
    std::map<std::string, usage, std::less<>> accounts;
    std::map<identity, session_counters> rows;
    std::size_t identity_space = max_traffic_identity_bytes;
    std::uint64_t sessions = 0;
    std::uint64_t bytes = 0;
    std::uint64_t reserved = 0;

    [[nodiscard]] std::uint64_t available(const usage& account, const account_limit& rule) const noexcept
    {
        if (account.revoked(rule))
        {
            return 0;
        }
        const auto room = maximum - bytes - reserved;
        if (!rule.quota_bytes)
        {
            return room;
        }
        const auto left = rule.quota_bytes - account.spent();
        return left > account.reserved ? std::min(room, left - account.reserved) : 0;
    }

    [[nodiscard]] binding prepare(const session_meta& meta, const account_limit& rule)
    {
        const auto found = accounts.find(meta.account_id);
        const usage empty;
        const auto& current = found == accounts.end() ? empty : found->second;
        if (sessions == maximum || !available(current, rule)
            || (rule.max_sessions && current.totals.active >= rule.max_sessions))
        {
            return {};
        }
        identity key{period, meta.account_id, meta.device_id, meta.inbound_tag, meta.user};
        const auto position = rows.lower_bound(key);
        if (position != rows.end() && position->first == key)
        {
            return {&found->second, &position->second};
        }
        auto left = identity_space;
        if (rows.size() == max_traffic_records
            || !reserve_traffic_identity(left, key.account_id, key.device_id, key.inbound_tag, key.user))
        {
            return {};
        }
        auto& owner = accounts[meta.account_id];
        const auto row = rows.emplace_hint(position, std::move(key), session_counters{});
        identity_space = left;
        return {&owner, &row->second};
    }

    void admit(binding target) noexcept
    {
        ++sessions;
        ++target.owner->totals.sessions;
        ++target.owner->totals.active;
        ++target.row->sessions;
    }

    void restore(std::vector<traffic_record> input)
    {
        if (input.size() > max_traffic_records)
        {
            throw std::invalid_argument("traffic: too many records");
        }
        for (auto& item : input)
        {
            if (item.period == 0 || item.period > period)
            {
                throw std::invalid_argument("traffic: invalid or future billing period");
            }
            if (item.account_id.empty() || item.inbound_tag.empty() || item.user.empty())
            {
                throw std::invalid_argument("traffic: missing account, inbound or user");
            }
            if (!reserve_traffic_identity(identity_space, item.account_id, item.device_id, item.inbound_tag, item.user))
            {
                throw std::invalid_argument("traffic: identity fields exceed the ledger size budget");
            }
            identity key{
                item.period,
                std::move(item.account_id),
                std::move(item.device_id),
                std::move(item.inbound_tag),
                std::move(item.user)
            };
            session_counters counters{item.sessions, 0, item.uplink_bytes, item.downlink_bytes};
            if (!rows.emplace(std::move(key), counters).second)
            {
                throw std::invalid_argument("traffic: duplicate identity");
            }
        }
        traffic_period_totals sum;
        for (const auto& [key, row] : rows)
        {
            if (!sum.add(key.period, row.sessions, row.uplink_bytes, row.downlink_bytes))
            {
                throw std::invalid_argument("traffic: counter overflow");
            }
            if (key.period == period)
            {
                auto& totals = accounts[key.account_id].totals;
                totals.sessions += row.sessions;
                totals.uplink_bytes += row.uplink_bytes;
                totals.downlink_bytes += row.downlink_bytes;
            }
        }
        if (sum.period == period)
        {
            sessions = sum.sessions;
            bytes = sum.bytes;
        }
    }

    [[nodiscard]] session_page<traffic_record> snapshot(
        std::size_t offset,
        std::size_t limit,
        std::optional<std::uint64_t> filter
    ) const
    {
        session_page<traffic_record> result;
        result.items.reserve(std::min(limit, rows.size()));
        for (const auto& [key, row] : rows)
        {
            if (filter && key.period.value_or(0) != *filter)
            {
                continue;
            }
            if (result.total++ < offset || result.items.size() == limit)
            {
                continue;
            }
            result.items.push_back(
                {key.account_id,
                 key.device_id,
                 key.inbound_tag,
                 key.user,
                 row.sessions,
                 row.uplink_bytes,
                 row.downlink_bytes,
                 key.period}
            );
        }
        return result;
    }
};
} // namespace tau::edge::detail
