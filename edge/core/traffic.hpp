#pragma once

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <optional>
#include <string>
#include <string_view>

namespace tau::edge
{
/// Account-wide limits independent of the individual listener's credential policy. Zero means unlimited.
struct account_limit
{
    std::string id;
    std::uint64_t quota_bytes = 0;
    std::size_t max_sessions = 0;
    bool blocked = false;
};

/// Cumulative totals in the ledger, or increments for the same identity in a reporting batch.
/// The identity is frozen at admission so rotating a credential never transfers earlier usage.
struct traffic_record
{
    std::string account_id;
    std::string device_id;
    std::string inbound_tag;
    std::string user;
    std::uint64_t sessions = 0;
    std::uint64_t uplink_bytes = 0;
    std::uint64_t downlink_bytes = 0;
    /// Absent for the original cumulative period. Keep legacy snapshots and pending reports byte-compatible.
    std::optional<std::uint64_t> period{};

    friend bool operator==(const traffic_record&, const traffic_record&) = default;
};

namespace detail
{
/// Fold rows in period order. Neither the session nor combined byte counter can wrap within a period.
struct traffic_period_totals
{
    std::optional<std::uint64_t> period;
    std::uint64_t sessions = 0;
    std::uint64_t bytes = 0;

    [[nodiscard]] bool add(
        std::optional<std::uint64_t> next,
        std::uint64_t count,
        std::uint64_t up,
        std::uint64_t down
    ) noexcept
    {
        if (period != next)
        {
            period = next;
            sessions = bytes = 0;
        }
        constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
        if (count > maximum - sessions || up > maximum - bytes || down > maximum - bytes - up)
        {
            return false;
        }
        sessions += count;
        bytes += up + down;
        return true;
    }
};
} // namespace detail

/// Historical identities consume slots too, even if an account no longer has a credential.
inline constexpr std::size_t max_traffic_records = 16384;

/// Leave room in the 32 MiB ledger for full-width counters, row syntax, the encrypted policy and the envelope.
inline constexpr std::size_t max_traffic_identity_bytes = 18 * 1024 * 1024;

/// Deduct an upper bound on the JSON-escaped UTF-8 payload of a new identity, excluding the fixed quotes.
/// Reject without changing the budget. Existing rows do not consume space again.
[[nodiscard]] inline bool reserve_traffic_identity(
    std::size_t& remaining,
    std::string_view account_id,
    std::string_view device_id,
    std::string_view inbound_tag,
    std::string_view user
) noexcept
{
    auto left = remaining;
    for (const auto part : {account_id, device_id, inbound_tag, user})
    {
        if (part.size() > left)
        {
            return false;
        }
        left -= part.size();
        for (const auto byte : part)
        {
            // A control byte can expand to six bytes, quotes and backslashes to two.
            const auto extra = static_cast<unsigned char>(byte) < 32 ? 5u : (byte == '"' || byte == '\\' ? 1u : 0u);
            if (extra > left)
            {
                return false;
            }
            left -= extra;
        }
    }
    remaining = left;
    return true;
}
} // namespace tau::edge
