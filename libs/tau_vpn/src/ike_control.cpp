#include <algorithm>
#include <array>
#include <utility>

#include <tau/vpn/ike_responder.hpp>
#include <tau/vpn/ike_wire.hpp>

namespace tau::vpn::ikev2
{
std::optional<handshake_reply> psk_responder::respond_informational(std::span<const std::byte> request)
{
    if (!info_response_.empty() && std::ranges::equal(request, info_request_))
    {
        return handshake_reply{info_response_, true};
    }
    if (!sender_ || !next_message_id_)
    {
        return std::nullopt;
    }
    const auto decoded = open_sk(keys_.sk_ei, request);
    if (!decoded)
    {
        return std::nullopt;
    }
    const auto& message = decoded->view();
    const auto& fields = message.header;
    if (fields.initiator_spi != spi_i_ || fields.responder_spi != spi_r_ || !fields.initiator || fields.response
        || fields.exchange != exchange_type::informational || fields.message_id != next_message_id_)
    {
        return std::nullopt;
    }

    handshake_event event = handshake_event::none;
    std::array<std::byte, 8> child_delete{};
    std::vector<payload_view> reply;
    if (!message.payloads.empty())
    {
        if (message.payloads.size() != 1 || message.payloads[0].type != payload_type::delete_sa)
        {
            return std::nullopt;
        }
        const auto body = message.payloads[0].body;
        if (body.size() == 4 && detail::load_be<std::uint32_t>(body, 0) == 0x01000000)
        {
            event = handshake_event::ike_deleted;
        }
        else if (body.size() == 8 && detail::load_be<std::uint32_t>(body, 0) == 0x03040001)
        {
            // RFC 7296 sections 1.4.1 and 3.11: Delete names the sender's inbound SPI.
            // Return the paired SPI only if that SA still exists.
            if (child_ && detail::load_be<std::uint32_t>(body, 4) == policy_->initiator_spi)
            {
                event = handshake_event::child_deleted;
                std::ranges::copy(body.first(4), child_delete.begin());
                detail::store_be(child_delete, 4, policy_->responder_spi);
                reply.push_back({payload_type::delete_sa, child_delete});
            }
        }
        else
        {
            return std::nullopt;
        }
    }
    // An empty protected request or an unknown Child SA gets an empty protected response.
    std::vector<std::byte> original(request.begin(), request.end());
    auto response =
        sender_->seal({spi_i_, spi_r_, exchange_type::informational, false, true, next_message_id_}, reply).value();
    info_request_ = std::move(original);
    info_response_ = std::move(response);
    ++next_message_id_; // Zero after exhaustion permanently stops this exchange stream.
    if (event != handshake_event::none)
    {
        child_.reset();
    }
    if (event == handshake_event::ike_deleted)
    {
        sender_.reset();
        keys_.sk_ei.clear();
    }
    return handshake_reply{info_response_, false, event};
}
} // namespace tau::vpn::ikev2
