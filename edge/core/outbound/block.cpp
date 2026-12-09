#include <format>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/detail/session_text.hpp>
#include <edge/core/outbound/block.hpp>

namespace tau::edge
{
namespace
{
[[noreturn]] void refuse(std::string_view tag, const session_meta& session)
{
    throw std::system_error(
        std::make_error_code(std::errc::operation_not_permitted),
        std::format(
            "blocked by outbound \"{}\": {} {}",
            tag,
            detail::network_name(session.transport),
            detail::format_target(session.destination)
        )
    );
}
} // namespace

block_outbound::block_outbound(std::string tag)
    : tag_(std::move(tag))
{
    if (tag_.empty())
    {
        throw std::invalid_argument("block outbound: empty tag");
    }
}

std::string_view block_outbound::tag() const noexcept
{
    return tag_;
}

pace::task<std::unique_ptr<stream>> block_outbound::connect(const session_meta& session)
{
    refuse(tag_, session);
    co_return nullptr;
}

pace::task<std::unique_ptr<datagram_session>> block_outbound::open_datagram(const session_meta& session)
{
    refuse(tag_, session);
    co_return nullptr;
}
} // namespace tau::edge
