#pragma once

// Internal: CUBIC congestion control (RFC 9438) for the TCP stack, in bytes, with time passed in.
#include <tau/tun/stack.hpp>

#include <chrono>
#include <cstdint>
#include <optional>

namespace tau::tun::detail
{
/// The CUBIC state of one connection.
///
/// The caller owns cwnd and ssthresh, and runs slow start and fast recovery as for Reno (RFC 5681, 6582, 6675).
/// CUBIC decides two things: how far a congestion event cuts the window, and how the window grows during
/// congestion avoidance.
struct cubic
{
    static constexpr double c = 0.4;    ///< Growth constant, in segments per second cubed.
    static constexpr double beta = 0.7; ///< Multiplicative decrease factor.
    /// Additive increase of the Reno-friendly estimate, in segments per RTT. Chosen so that its long-run
    /// throughput matches Reno's (RFC 9438 4.3).
    static constexpr double alpha = 3 * (1 - beta) / (1 + beta);

    double w_max = 0;      ///< Bytes: the window to grow back to, after fast convergence.
    double cwnd_prior = 0; ///< Bytes: cwnd just before the last reduction.
    std::optional<time_point> epoch; ///< Start of the current congestion avoidance stage.
    double k = 0;     ///< Seconds after the epoch at which the curve reaches w_max.
    double w_est = 0; ///< Bytes: the Reno-friendly estimate.
    double carry = 0; ///< Fractional bytes of growth not yet added to cwnd.

    /// Handle a congestion event, whether a loss was detected by ACKs or by a timeout. Returns the new ssthresh
    /// in bytes: `flight` times beta, but at least two segments.
    std::uint32_t on_congestion(std::uint32_t cwnd, std::uint32_t flight, std::uint32_t smss) noexcept;

    /// New data was acknowledged during congestion avoidance while cwnd limited the sender. Returns the new
    /// cwnd. `rtt` is the smoothed RTT; zero is allowed before the first sample.
    [[nodiscard]] std::uint32_t on_ack(std::uint32_t cwnd, std::uint32_t acked, std::uint32_t smss, time_point now,
                                       std::chrono::microseconds rtt) noexcept;

    /// The sender is not using its window (RFC 9438 4.2, RFC 7661). Restart the curve when it uses the window
    /// again, so that idle time does not count as growth.
    void on_idle() noexcept { epoch.reset(); }
};
} // namespace tau::tun::detail
