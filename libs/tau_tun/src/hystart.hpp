#pragma once

// Internal: HyStart++ (RFC 9406), which leaves the initial slow start when the RTT starts to rise instead of
// waiting for the first loss.
#include <chrono>
#include <cstdint>
#include <limits>

namespace tau::tun::detail
{
class hystart
{
public:
    using microseconds = std::chrono::microseconds;

    static constexpr microseconds min_rtt_thresh{4000};
    static constexpr microseconds max_rtt_thresh{16000};
    static constexpr unsigned min_rtt_divisor = 8;
    static constexpr unsigned n_rtt_sample = 8;
    static constexpr unsigned css_growth_divisor = 4;
    static constexpr unsigned css_rounds = 5;
    /// Segments cwnd may grow by per ACK. RFC 9406 recommends 8 when the sender does not pace.
    static constexpr std::uint32_t limit_segments = 8;

    /// Still in the initial slow start, standard or conservative.
    [[nodiscard]] bool active() const noexcept { return phase_ != phase::done; }
    [[nodiscard]] bool conservative() const noexcept { return phase_ == phase::conservative; }

    /// A congestion event or a timeout ends the initial slow start for good.
    void stop() noexcept { phase_ = phase::done; }

    /// An RTT sample taken from an ACK.
    void on_rtt(microseconds sample) noexcept
    {
        if (phase_ != phase::done)
        {
            current_min_ = std::min(current_min_, sample);
            ++samples_;
        }
    }

    struct growth
    {
        std::uint32_t increase = 0; ///< Bytes to add to cwnd.
        bool exit = false;          ///< Leave slow start: set ssthresh to cwnd (after the increase).
    };

    /// `acked` new bytes in slow start, with `ack` now the first unacknowledged byte and `snd_max` the highest
    /// sequence number sent. The caller only calls this while cwnd limits the sender.
    growth on_ack(std::uint32_t acked, std::uint32_t smss, std::uint32_t ack, std::uint32_t snd_max) noexcept;

private:
    enum class phase
    {
        slow_start,
        conservative,
        done,
    };
    static constexpr microseconds unknown = microseconds::max();

    phase phase_ = phase::slow_start;
    bool started_ = false;
    std::uint32_t window_end_ = 0; ///< The round ends when this is acknowledged.
    microseconds last_min_ = unknown;
    microseconds current_min_ = unknown;
    microseconds css_baseline_ = unknown;
    unsigned samples_ = 0;
    unsigned css_round_count_ = 0;
};
} // namespace tau::tun::detail
