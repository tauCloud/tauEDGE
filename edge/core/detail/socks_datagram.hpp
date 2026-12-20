#pragma once

#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/datagram.hpp>
#include <edge/core/detail/session_text.hpp>
#include <edge/core/log.hpp>

namespace tau::edge::detail
{
template <class Association>
class socks_datagram final : public datagram_session
{
public:
    explicit socks_datagram(Association relay)
        : relay_(std::move(relay))
    {
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        auto packet = co_await relay_.receive_from(buffer);
        co_return received{packet.size, {std::move(packet.sender.host), packet.sender.port}};
    }

    pace::task<void> send(const target& peer, std::span<const std::byte> payload) override
    {
        try
        {
            co_await relay_.send_to(payload, {peer.host, peer.port});
        }
        catch (const std::invalid_argument& error)
        {
            log::debug("socks: invalid UDP destination dropped: {}", error.what());
        }
        catch (const std::system_error& error)
        {
            if (detail::is_cancellation(error.code()))
            {
                throw;
            }
            log::debug("socks: UDP datagram dropped: {}", error.what());
        }
    }

    void close() noexcept override
    {
        relay_.close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return relay_.context();
    }

private:
    Association relay_;
};

} // namespace tau::edge::detail
