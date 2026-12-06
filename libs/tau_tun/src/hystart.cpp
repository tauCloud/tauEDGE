#include "hystart.hpp"

#include <algorithm>

namespace tau::tun::detail
{
namespace
{
bool seq_ge(std::uint32_t a, std::uint32_t b) noexcept
{
    return static_cast<std::int32_t>(a - b) >= 0;
}
} // namespace

hystart::growth hystart::on_ack(std::uint32_t acked, std::uint32_t smss, std::uint32_t ack,
                                std::uint32_t snd_max) noexcept
{
    growth out;
    if (phase_ == phase::done)
    {
        return out;
    }
    // RFC 9406 4.2: a round ends when the data sent at its start is acknowledged.
    if (!started_ || seq_ge(ack, window_end_))
    {
        started_ = true;
        window_end_ = snd_max;
        last_min_ = current_min_;
        current_min_ = unknown;
        samples_ = 0;
        if (phase_ == phase::conservative && ++css_round_count_ >= css_rounds)
        {
            // The RTT stayed up for CSS_ROUNDS rounds: the queue is real, so enter congestion avoidance.
            phase_ = phase::done;
            out.exit = true;
            return out;
        }
    }
    const std::uint32_t step = std::min(acked, limit_segments * smss);
    const bool measured = samples_ >= n_rtt_sample && current_min_ != unknown && last_min_ != unknown;
    if (phase_ == phase::slow_start)
    {
        out.increase = step;
        if (measured)
        {
            const auto thresh = std::clamp(last_min_ / min_rtt_divisor, min_rtt_thresh, max_rtt_thresh);
            if (current_min_ >= last_min_ + thresh)
            {
                // The RTT grew by more than the threshold over the last round: a queue is building.
                css_baseline_ = current_min_;
                phase_ = phase::conservative;
                css_round_count_ = 0;
            }
        }
        return out;
    }
    // Conservative slow start: grow at a quarter of the rate, and go back if the RTT increase was spurious.
    out.increase = step / css_growth_divisor;
    if (measured && current_min_ < css_baseline_)
    {
        css_baseline_ = unknown;
        phase_ = phase::slow_start;
    }
    return out;
}
} // namespace tau::tun::detail
