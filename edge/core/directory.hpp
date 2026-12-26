#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <set>
#include <utility>

namespace tau::edge
{
/// One authenticated, local grant in the node directory. The owner binds it to a peer and
/// account, serializes updates and drops frames from retired connections. No third-party claims.
template <class Claim>
class directory_entry
{
public:
    using clock = std::chrono::steady_clock;
    using time_point = clock::time_point;
    using seconds = std::chrono::seconds;

    /// The local allowlist and upper lease bound never come from the announcement.
    directory_entry(std::set<Claim> allowed, seconds max_lease)
        : allowed_(std::move(allowed))
        , max_lease_(max_lease)
    {
    }

    /// Install a complete snapshot. Equal revisions may only renew identical snapshots.
    /// A newer empty snapshot withdraws every claim, including after a reconnect.
    [[nodiscard]] bool announce(
        std::uint64_t revision,
        std::set<Claim> claims,
        seconds lease,
        time_point now = clock::now()
    )
    {
        if (revision == 0 || revision < revision_ || (revision == revision_ && claims != claims_)
            || lease <= seconds::zero() || lease > max_lease_
            || lease > std::chrono::duration_cast<seconds>(clock::duration::max()) || now > time_point::max() - lease
            || claims.size() > allowed_.size() || !std::ranges::includes(allowed_, claims))
        {
            return false;
        }
        revision_ = revision;
        claims_ = std::move(claims);
        expires_ = now + lease;
        return true;
    }

    /// Withdraw immediately without forgetting the last accepted version or its contents.
    void disconnect() noexcept
    {
        expires_ = time_point::min();
    }

    /// Query against a monotonic deadline, independently of timer scheduling.
    [[nodiscard]] bool contains(const Claim& claim, time_point now = clock::now()) const
    {
        return now < expires_ && claims_.contains(claim);
    }

    /// Borrow the live snapshot until the next update. Returns an empty set on expiry.
    [[nodiscard]] const std::set<Claim>& active(time_point now = clock::now()) const
    {
        static const std::set<Claim> empty;
        return now < expires_ ? claims_ : empty;
    }

    /// Highest accepted revision, even while disconnected.
    [[nodiscard]] std::uint64_t revision() const noexcept
    {
        return revision_;
    }

private:
    std::set<Claim> allowed_, claims_;
    seconds max_lease_;
    std::uint64_t revision_ = 0;
    time_point expires_ = time_point::min();
};
} // namespace tau::edge
