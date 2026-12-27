#pragma once

#include <pace/runtime/task.hpp>

#include <memory>
#include <string>
#include <string_view>

#include <edge/core/outbound.hpp>

namespace tau::edge
{
/// Refuses every session at once, as sing-box's `block` outbound.
///
/// Both calls fail at once, without any I/O, with std::system_error(std::errc::operation_not_permitted), as
/// sing-box's block returns EPERM: the session is refused by policy, not by the destination. relay_handler then
/// closes the client at once (the TUN inbound aborts the connection), and a SOCKS inbound answers reply 2,
/// "connection not allowed by ruleset" (pace::proxy::to_reply maps operation_not_permitted to it), which is exactly
/// what happened. connection_refused would claim the destination itself refused, and mislead diagnostics.
class block_outbound final : public outbound
{
public:
    explicit block_outbound(std::string tag = "block");

    [[nodiscard]] std::string_view tag() const noexcept override;
    pace::task<std::unique_ptr<stream>> connect(const session_meta& session) override;
    pace::task<std::unique_ptr<datagram_session>> open_datagram(const session_meta& session) override;

private:
    std::string tag_;
};
} // namespace tau::edge
