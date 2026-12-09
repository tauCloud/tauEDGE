#include <algorithm>

#include <tau/proxy/hysteria2/brutal.hpp>

namespace tau::proxy::hysteria2
{
std::uint64_t brutal::congestion_window() const noexcept
{
    if (rtt_.count() <= 0)
    {
        return initial_window;
    }
    const auto seconds = std::chrono::duration<double>(rtt_).count();
    const auto window = static_cast<double>(rate_) * seconds * window_multiplier / ack_rate_;
    return std::max(static_cast<std::uint64_t>(window), min_window);
}

void brutal::record(pace::quic::cc::clock::time_point now, std::uint64_t acked, std::uint64_t lost) noexcept
{
    const auto second = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    auto& current = slots_[static_cast<std::size_t>(
        ((second % static_cast<std::int64_t>(slot_count)) + static_cast<std::int64_t>(slot_count))
        % static_cast<std::int64_t>(slot_count)
    )];
    if (current.second == second)
    {
        current.acked += acked;
        current.lost += lost;
    }
    else
    {
        current = {second, acked, lost};
    }
    if (!loss_compensation_)
    {
        ack_rate_ = 1;
        return;
    }
    const auto oldest = second - static_cast<std::int64_t>(slot_count);
    std::uint64_t total_acked = 0, total_lost = 0;
    for (const auto& entry : slots_)
    {
        if (entry.second < oldest)
        {
            continue;
        }
        total_acked += entry.acked;
        total_lost += entry.lost;
    }
    if (total_acked + total_lost < min_samples)
    {
        ack_rate_ = 1;
        return;
    }
    const auto rate = static_cast<double>(total_acked) / static_cast<double>(total_acked + total_lost);
    ack_rate_ = std::max(rate, min_ack_rate);
}
} // namespace tau::proxy::hysteria2
