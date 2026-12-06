#include <doctest/doctest.h>

#include "cubic.hpp"

#include <algorithm>
#include <cmath>

using namespace tau::tun;
using namespace std::chrono_literals;

namespace
{
constexpr std::uint32_t mss = 1000;

// Congestion avoidance under a steady ACK clock: every `rtt`, the whole window is acknowledged one segment at a
// time. Returns cwnd after each round trip.
std::vector<std::uint32_t> rounds(detail::cubic& cc, std::uint32_t cwnd, std::chrono::milliseconds rtt, int count,
                                  time_point start = {})
{
    std::vector<std::uint32_t> out;
    time_point now = start;
    for (int round = 0; round < count; ++round)
    {
        const std::uint32_t window = cwnd;
        for (std::uint32_t acked = 0; acked < window; acked += mss)
        {
            cwnd = cc.on_ack(cwnd, mss, mss, now, rtt);
        }
        now += rtt;
        out.push_back(cwnd);
    }
    return out;
}
} // namespace

TEST_CASE("CUBIC: a congestion event cuts to beta and remembers the window")
{
    detail::cubic cc;
    CHECK(cc.on_congestion(100 * mss, 100 * mss, mss) == 70 * mss);
    CHECK(cc.w_max == doctest::Approx(100.0 * mss));
    CHECK(cc.cwnd_prior == doctest::Approx(100.0 * mss));
    CHECK_FALSE(cc.epoch);

    // Losing again below the previous peak: fast convergence aims lower, at (1 + beta) / 2 of the window.
    CHECK(cc.on_congestion(80 * mss, 80 * mss, mss) == 56 * mss);
    CHECK(cc.w_max == doctest::Approx(80.0 * mss * 0.85));
    CHECK(cc.cwnd_prior == doctest::Approx(80.0 * mss));

    // Above the previous peak: no fast convergence. ssthresh follows the flight size, at least two segments.
    CHECK(cc.on_congestion(200 * mss, 1 * mss, mss) == 2 * mss);
    CHECK(cc.w_max == doctest::Approx(200.0 * mss));
}

TEST_CASE("CUBIC: concave up to the previous peak, a plateau around it, convex beyond")
{
    // A long path (100 ms) where the cubic curve, not the Reno-friendly estimate, sets the pace.
    detail::cubic cc;
    const std::uint32_t ssthresh = cc.on_congestion(1000 * mss, 1000 * mss, mss);
    REQUIRE(ssthresh == 700 * mss);
    const auto rtt = 100ms;
    const auto cwnd = rounds(cc, ssthresh, rtt, 200);
    const double k = std::cbrt(1000 * 0.3 / detail::cubic::c); // seconds; about 9.1
    CHECK(cc.k == doctest::Approx(k));

    const auto at = [&](double seconds) { return static_cast<double>(cwnd[static_cast<std::size_t>(seconds * 10)]); };
    // Never more than 1.5 times per round trip, never shrinking.
    for (std::size_t i = 1; i < cwnd.size(); ++i)
    {
        CHECK(cwnd[i] >= cwnd[i - 1]);
        CHECK(cwnd[i] <= cwnd[i - 1] * 1.5 + mss);
    }
    // Fast growth right after the cut, slowing down as it nears w_max.
    CHECK(at(1) - at(0) > 3 * (at(k - 0.5) - at(k - 1.5)));
    // Near the previous peak around K: within 2% of it, one RTT of lookahead included.
    CHECK(at(k) == doctest::Approx(1000.0 * mss).epsilon(0.02));
    // Then probing beyond, faster and faster.
    CHECK(at(k + 2) - at(k + 1) < at(k + 6) - at(k + 5));
    CHECK(at(k + 8) > 1150.0 * mss);
    // Pure cubic over the whole stretch: compare with W(t) = C (t - K)^3 + W_max at the sampled times.
    for (double t : {2.0, 5.0, 12.0, 15.0})
    {
        const double expected = (detail::cubic::c * std::pow(t - k, 3) + 1000) * mss;
        CHECK(at(t) == doctest::Approx(expected).epsilon(0.03));
    }
}

TEST_CASE("CUBIC: on a short path the Reno-friendly estimate sets the pace")
{
    // At 1 ms RTT the curve barely moves within a few round trips; Reno with beta 0.7 grows alpha segments
    // per RTT, then one per RTT once it passes the window at the loss.
    detail::cubic cc;
    const std::uint32_t ssthresh = cc.on_congestion(100 * mss, 100 * mss, mss);
    const auto cwnd = rounds(cc, ssthresh, 1ms, 40);
    const double expected = 70 + 40 * detail::cubic::alpha;
    CHECK(cwnd.back() / static_cast<double>(mss) == doctest::Approx(expected).epsilon(0.03));

    detail::cubic past;
    (void)past.on_congestion(10 * mss, 10 * mss, mss);
    const auto beyond = rounds(past, 7 * mss, 1ms, 60);
    // alpha per RTT until w_est reaches 10 segments (about 6 RTTs), then one per RTT.
    CHECK(beyond.back() / static_cast<double>(mss) == doctest::Approx(10 + 54).epsilon(0.05));
}

TEST_CASE("CUBIC: idle time does not count as growth")
{
    detail::cubic cc;
    const std::uint32_t ssthresh = cc.on_congestion(1000 * mss, 1000 * mss, mss);
    const auto first = rounds(cc, ssthresh, 100ms, 10);
    // Ten seconds without using the window, then ten round trips again: the curve restarts at the current
    // window instead of jumping to where ten idle seconds would have taken it.
    cc.on_idle();
    const auto later = rounds(cc, first.back(), 100ms, 10, time_point{} + 11s);
    CHECK(later.back() < 1000 * mss);
    CHECK(later.back() - first.back() < first.back() - ssthresh);

    // A window already past w_max starts on the convex side: it grows from the first round trip.
    detail::cubic overshoot;
    (void)overshoot.on_congestion(100 * mss, 100 * mss, mss);
    const auto grown = rounds(overshoot, 150 * mss, 100ms, 20);
    CHECK(overshoot.k < 0);
    CHECK(grown.back() > 160 * mss);
}

TEST_CASE("CUBIC: fractional growth accumulates")
{
    // Near the plateau each ACK adds far less than a byte; the remainder must not be lost.
    detail::cubic cc;
    (void)cc.on_congestion(10'000 * mss, 10'000 * mss, mss);
    std::uint32_t cwnd = 10'000 * mss - 1000;
    cc.epoch = time_point{};
    cc.k = 0;
    cc.w_est = 0;
    cc.cwnd_prior = 1e12;
    std::uint32_t before = cwnd;
    for (int i = 0; i < 100'000; ++i)
    {
        cwnd = cc.on_ack(cwnd, 1, mss, time_point{}, 0ms);
    }
    CHECK(cwnd > before);
    CHECK(cwnd <= 10'000 * mss);
}
