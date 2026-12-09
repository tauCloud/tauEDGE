#pragma once

#include <pace/quic/congestion.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <limits>
#include <string_view>

namespace tau::proxy::hysteria2
{
/// Hysteria's Brutal congestion controller as a PACE QUIC controller (pace::quic::cc::controller): it sends at a
/// fixed rate, ignoring loss, and only raises that rate to compensate for the measured loss. Pacing rate is
/// rate / ack_rate; the window is rate * smoothed RTT * 2 / ack_rate (10240 bytes before the first RTT sample). The
/// ack rate is the share of acknowledged packets among the acknowledged and lost ones of the last five one-second
/// slots, 1 below 50 samples and never under 0.8.
class brutal
{
public:
    /// Slots of one second each that the ack rate looks back over.
    static constexpr std::size_t slot_count = 5;
    /// Fewer acknowledged plus lost packets than this keep the ack rate at 1.
    static constexpr std::uint64_t min_samples = 50;
    /// Lowest ack rate used, so that loss compensation raises the rate by at most 1.25x.
    static constexpr double min_ack_rate = 0.8;
    /// The window holds this many round trips at the current rate.
    static constexpr double window_multiplier = 2;
    /// Window before the first RTT sample.
    static constexpr std::uint64_t initial_window = 10240;
    /// The window never drops below one full-sized packet.
    static constexpr std::uint64_t min_window = 1500;

    /// A controller with no rate; PACE needs every controller to be default-constructible. Do not select it.
    brutal() = default;

    /// Sends at `bytes_per_second`. Without `loss_compensation` the ack rate stays 1.
    explicit brutal(std::uint64_t bytes_per_second, bool loss_compensation = true) noexcept
        : rate_(bytes_per_second)
        , loss_compensation_(loss_compensation)
    {
    }

    void on_packet_sent(const pace::quic::cc::sample&) noexcept
    {
    }

    void on_ack(const pace::quic::cc::sample& event) noexcept
    {
        rtt_ = event.rtt;
        record(event.now, 1, 0);
    }

    void on_loss(const pace::quic::cc::sample& event) noexcept
    {
        record(event.now, 0, 1);
    }

    /// Brutal ignores ECN congestion marks, as it ignores loss.
    void on_ecn_ce(const pace::quic::cc::sample&) noexcept
    {
    }

    void on_persistent_congestion(const pace::quic::cc::sample&) noexcept
    {
    }

    /// The peer moved (port hopping, NAT rebinding): keep the rate, forget the RTT and the loss history.
    void reset_path() noexcept
    {
        rtt_ = {};
        slots_ = {};
        ack_rate_ = 1;
    }

    [[nodiscard]] std::uint64_t congestion_window() const noexcept;

    [[nodiscard]] std::uint64_t pacing_rate() const noexcept
    {
        return static_cast<std::uint64_t>(static_cast<double>(rate_) / ack_rate_);
    }

    [[nodiscard]] std::string_view state_name(pace::quic::cc::clock::time_point) const noexcept
    {
        return "brutal";
    }

    /// The configured rate in bytes per second.
    [[nodiscard]] std::uint64_t rate() const noexcept
    {
        return rate_;
    }

    /// The current ack rate, in [0.8, 1].
    [[nodiscard]] double ack_rate() const noexcept
    {
        return ack_rate_;
    }

private:
    struct slot
    {
        std::int64_t second = std::numeric_limits<std::int64_t>::min();
        std::uint64_t acked = 0;
        std::uint64_t lost = 0;
    };

    void record(pace::quic::cc::clock::time_point now, std::uint64_t acked, std::uint64_t lost) noexcept;

    std::uint64_t rate_ = 0;
    bool loss_compensation_ = true;
    std::chrono::microseconds rtt_{};
    std::array<slot, slot_count> slots_{};
    double ack_rate_ = 1;
};

static_assert(pace::quic::cc::controller<brutal>);

/// The controller of Hysteria 2 connections: BBR until authentication selects Brutal (when a bandwidth was
/// negotiated), as the reference does for "auto".
using congestion_controller = pace::quic::cc::select<pace::quic::cc::bbr_v1, brutal>;
} // namespace tau::proxy::hysteria2
