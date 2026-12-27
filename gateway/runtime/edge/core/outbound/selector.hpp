#pragma once

#include <pace/runtime/task.hpp>

#include <atomic>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <edge/core/outbound.hpp>

namespace tau::edge
{
/// A group that sends every session to the member chosen at run time, as sing-box's `selector` outbound.
///
/// The members are borrowed (see outbound_registry) and must outlive the selector. A new choice applies to sessions
/// opened afterwards; established connections keep their outbound (sing-box's `interrupt_exist_connections` is not
/// supported).
class selector_outbound final : public outbound
{
public:
    /// `members` in configuration order; `default_tag` names the initial choice (sing-box `default`), empty for the
    /// first member. Throws std::invalid_argument for an empty tag, no members, a null or duplicate member, a member
    /// with this selector's own tag, or an unknown default.
    selector_outbound(std::string tag, std::vector<outbound*> members, std::string_view default_tag = {});

    [[nodiscard]] std::string_view tag() const noexcept override;
    /// The selected member's connect().
    pace::task<std::unique_ptr<stream>> connect(const session_meta& session) override;
    /// The selected member's open_datagram().
    pace::task<std::unique_ptr<datagram_session>> open_datagram(const session_meta& session) override;

    /// Selects the member with this tag; false (and no change) when there is none. Thread-safe.
    bool select(std::string_view tag) noexcept;
    /// The current choice. Thread-safe.
    [[nodiscard]] outbound& selected() const noexcept;
    /// The current choice's tag. Thread-safe; the view stays valid while the member lives.
    [[nodiscard]] std::string_view selected_tag() const noexcept;

    /// The members in configuration order.
    [[nodiscard]] std::span<outbound* const> members() const noexcept
    {
        return members_;
    }

private:
    std::string tag_;
    std::vector<outbound*> members_;
    std::atomic<outbound*> selected_;
};
} // namespace tau::edge
