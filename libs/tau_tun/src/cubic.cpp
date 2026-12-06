#include "cubic.hpp"

#include <algorithm>
#include <cmath>

namespace tau::tun::detail
{
namespace
{
constexpr double max_window = 1u << 30; // the largest window TCP can advertise

double seconds(std::chrono::nanoseconds duration) noexcept
{
    return std::chrono::duration<double>(duration).count();
}
} // namespace

std::uint32_t cubic::on_congestion(std::uint32_t cwnd, std::uint32_t flight, std::uint32_t smss) noexcept
{
    // RFC 9438 4.6 and 4.7. A flow that loses again before regaining its previous peak releases bandwidth to
    // newer flows: it aims below the window at which it lost (fast convergence).
    const double window = cwnd;
    w_max = window < w_max ? window * (1 + beta) / 2 : window;
    cwnd_prior = window;
    epoch.reset();
    carry = 0;
    const double reduced = std::max(static_cast<double>(flight) * beta, 2.0 * smss);
    return static_cast<std::uint32_t>(std::min(reduced, max_window));
}

std::uint32_t cubic::on_ack(std::uint32_t cwnd, std::uint32_t acked, std::uint32_t smss, time_point now,
                            std::chrono::microseconds rtt) noexcept
{
    const double segment = smss;
    const double window = cwnd;
    if (!epoch)
    {
        // RFC 9438 4.2: K is when the curve, starting from the current window, reaches w_max again. A window
        // already past w_max (slow start overshot it, or fast convergence lowered it) gives a negative K,
        // which puts the epoch on the convex side of the curve.
        epoch = now;
        k = std::cbrt((w_max - window) / segment / c);
        w_est = window;
        carry = 0;
    }
    const double t = seconds(now - *epoch);
    const auto w_cubic = [&](double at) {
        const double d = at - k;
        return w_max + c * d * d * d * segment;
    };

    // RFC 9438 4.3: the Reno-friendly estimate grows by alpha segments per RTT, and by one segment per RTT once
    // it has passed the window at the last congestion event.
    const double increase = w_est >= cwnd_prior ? 1.0 : alpha;
    w_est += increase * segment * acked / window;

    double next = window;
    if (w_cubic(t) < w_est)
    {
        next = w_est; // Reno-friendly region: grow at least as fast as Reno would
    }
    else
    {
        // RFC 9438 4.4 and 4.5: aim at the curve one RTT ahead, and close that gap over the next RTT. The target
        // is at least the current window and at most 1.5 times it.
        const double target = std::clamp(w_cubic(t + seconds(rtt)), window, 1.5 * window);
        next = window + (target - window) * acked / window;
    }
    next = std::min(std::max(next, window), max_window);

    // Integer bytes into cwnd; the remainder waits for later ACKs.
    carry += next - window;
    const double whole = std::floor(carry);
    carry -= whole;
    return static_cast<std::uint32_t>(window + whole);
}
} // namespace tau::tun::detail
