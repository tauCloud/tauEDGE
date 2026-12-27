#pragma once

#include <pace/runtime/task.hpp>

#include <chrono>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <edge/core/outbound.hpp>

namespace tau::edge
{
namespace detail
{
struct urltest_state;
} // namespace detail

/// Options of the urltest group, named and defaulted after sing-box's `urltest` outbound.
struct urltest_options
{
    /// The probe: an http:// or https:// URL fetched with GET through each member. https verifies the server against
    /// the system roots.
    std::string url = "https://www.gstatic.com/generate_204";
    /// Time between measurements of a member while the group is in use.
    std::chrono::milliseconds interval = std::chrono::minutes(3);
    /// The current choice is kept unless another member is faster by more than this.
    std::chrono::milliseconds tolerance{50};
    /// The group stops measuring when no session used it for this long, and starts again with the next session.
    std::chrono::milliseconds idle_timeout = std::chrono::minutes(30);
    /// Bounds one measurement: connecting through the member, TLS, and the response head.
    std::chrono::milliseconds timeout = std::chrono::seconds(15);
};

/// One member's last measurement.
struct urltest_result
{
    std::string tag;
    /// Time from asking the member to connect until the probe's response head arrived; empty when the last
    /// measurement failed or none has run yet.
    std::optional<std::chrono::milliseconds> delay;
    /// When it was measured; the epoch when never.
    std::chrono::steady_clock::time_point tested{};
};

/// A group that sends every session to its fastest member, as sing-box's `urltest` outbound.
///
/// Measuring: every member sends an HTTP/1.1 GET through its own connect(), with TLS for https.
/// The probe stops at the response head without waiting for a body. The first session that uses
/// the group starts a measuring loop on that session's io_context: it measures the members (concurrently) that were
/// not measured within `interval`, sleeps `interval`, and repeats until the group was idle for `idle_timeout`.
///
/// Choosing: the current choice is kept unless a measured member is faster by more than `tolerance`; while nothing
/// was measured successfully, the first member. A member whose connect() fails for a session loses its measurement
/// at once, so later sessions move to the next best member before the next measurement.
///
/// The members are borrowed (see outbound_registry). Retire the measuring loop or stop its context before
/// destroying the group or its members.
class urltest_outbound final : public outbound
{
public:
    /// Throws std::invalid_argument for an empty tag, a bad member list (as selector_outbound), a URL that is not
    /// http:// or https:// with a host, or a non-positive interval, idle_timeout or timeout, or a negative tolerance.
    urltest_outbound(std::string tag, std::vector<outbound*> members, urltest_options options = {});
    ~urltest_outbound() override;
    urltest_outbound(const urltest_outbound&) = delete;
    urltest_outbound& operator=(const urltest_outbound&) = delete;

    [[nodiscard]] std::string_view tag() const noexcept override;
    /// The chosen member's connect(); starts the measuring loop when it is not running.
    pace::task<std::unique_ptr<stream>> connect(const session_meta& session) override;
    /// The chosen member's open_datagram(); starts the measuring loop when it is not running.
    pace::task<std::unique_ptr<datagram_session>> open_datagram(const session_meta& session) override;

    /// Measures every member now, concurrently on the caller's io_context, and updates the choice. Never throws for
    /// a failing member (its delay becomes empty).
    pace::task<void> check();
    /// Cancels the measuring loop and prevents it from restarting. True once its probes have all joined.
    [[nodiscard]] bool try_retire() noexcept;
    /// The current choice. Thread-safe.
    [[nodiscard]] outbound& selected() const noexcept;
    /// The current choice's tag. Thread-safe; the view stays valid while the member lives.
    [[nodiscard]] std::string_view selected_tag() const noexcept;
    /// Every member's last measurement, in member order. Thread-safe.
    [[nodiscard]] std::vector<urltest_result> results() const;
    /// The members in configuration order.
    [[nodiscard]] std::span<outbound* const> members() const noexcept;
    [[nodiscard]] const urltest_options& options() const noexcept;

private:
    std::shared_ptr<detail::urltest_state> state_;
};
} // namespace tau::edge
