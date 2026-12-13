#include "ike_child.hpp"

#include <algorithm>
#include <array>
#include <utility>

#include <tau/vpn/ike_responder.hpp>
#include <tau/vpn/ike_wire.hpp>

namespace tau::vpn::ikev2
{
handshake_reply psk_responder::finish_control(
    exchange_type exchange,
    std::span<const std::byte> request,
    std::span<const payload_view> reply,
    handshake_event event
)
{
    // All protected exchanges share the IKE message ID and the sender's GCM IV counter.
    std::vector<std::byte> original(request.begin(), request.end());
    auto response = sender_->seal({spi_i_, spi_r_, exchange, false, true, next_message_id_}, reply).value();
    info_request_ = std::move(original);
    info_response_ = std::move(response);
    last_exchange_ = exchange;
    ++next_message_id_;
    return handshake_reply{info_response_, false, event};
}

void psk_responder::retire_previous() noexcept
{
    previous_.reset();
}

std::optional<handshake_reply> psk_responder::respond_rekey(
    std::span<const std::byte> request,
    std::uint32_t new_inbound_spi
)
{
    constexpr auto exchange = exchange_type::create_child_sa;
    if (last_exchange_ == exchange && std::ranges::equal(request, info_request_))
    {
        return handshake_reply{info_response_, true};
    }
    if (!sender_ || !child_ || !next_message_id_ || new_inbound_spi < 256 || new_inbound_spi == policy_->responder_spi)
    {
        return {};
    }
    const auto decoded = open_sk(keys_.sk_ei, request);
    if (!decoded)
    {
        return {};
    }
    const auto& message = decoded->view();
    const auto& fields = message.header;
    const auto& p = message.payloads;
    if (fields.initiator_spi != spi_i_ || fields.responder_spi != spi_r_ || !fields.initiator || fields.response
        || fields.exchange != exchange || fields.message_id != next_message_id_ || p.size() != 5
        || p[0].type != payload_type::notify || p[1].type != payload_type::sa || p[2].type != payload_type::nonce
        || p[3].type != payload_type::tsi || p[4].type != payload_type::tsr)
    {
        return {};
    }
    // RFC 7296 §§1.3.3, 2.17. The old SPI belongs to the requester's inbound SA.
    const auto notify = p[0].body;
    const auto ni = p[2].body;
    if (notify.size() != 8 || detail::load_be<std::uint32_t>(notify, 0) != 0x03044009 || ni.size() < 16
        || ni.size() > 256)
    {
        return {};
    }
    const auto reject = [&](std::uint16_t code)
    {
        std::array<std::byte, 8> body{};
        const bool missing = code == 44; // CHILD_SA_NOT_FOUND must identify the missing ESP SPI.
        if (missing)
        {
            std::ranges::copy(notify, body.begin());
        }
        detail::store_be(body, 2, code);
        const std::array reply{payload_view{payload_type::notify, std::span(body).first(missing ? 8 : 4)}};
        return finish_control(exchange, request, reply, handshake_event::none);
    };
    if (detail::load_be<std::uint32_t>(notify, 4) != policy_->initiator_spi)
    {
        return reject(44);
    }
    if (previous_)
    {
        return reject(43); // TEMPORARY_FAILURE: only one overlapping pair is permitted.
    }
    auto next = policy_;
    next->initiator_spi = 0;
    next->responder_spi = new_inbound_spi;
    const auto selected = wire::select_child(next, p[1].body, p[3].body, p[4].body);
    if (!selected)
    {
        return reject(static_cast<std::uint16_t>(selected.error()));
    }
    if (selected->initiator_spi == policy_->initiator_spi)
    {
        return reject(14); // NO_PROPOSAL_CHOSEN: cannot distinguish the new SA on Delete.
    }
    std::array<std::byte, 32> nr{};
    pace::crypto::random_bytes(nr);
    const auto keys = derive_first_child_keys(next->cipher, keys_.sk_d, ni, nr);
    child_pair replacement{
        esp::inbound_sa(new_inbound_spi, keys.initiator_to_responder),
        esp::outbound_sa(selected->initiator_spi, keys.responder_to_initiator)
    };
    const std::array reply{
        payload_view{payload_type::sa, selected->proposal},
        payload_view{payload_type::nonce, nr},
        payload_view{payload_type::tsi, selected->tsi},
        payload_view{payload_type::tsr, selected->tsr}
    };
    const auto response = finish_control(exchange, request, reply, handshake_event::child_rekeyed);
    previous_.emplace(policy_->initiator_spi, policy_->responder_spi, std::move(*child_));
    policy_->initiator_spi = selected->initiator_spi;
    policy_->responder_spi = new_inbound_spi;
    child_.emplace(std::move(replacement));
    return response;
}

std::optional<handshake_reply> psk_responder::respond_informational(std::span<const std::byte> request)
{
    if (last_exchange_ == exchange_type::informational && !info_response_.empty()
        && std::ranges::equal(request, info_request_))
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
            const auto spi = detail::load_be<std::uint32_t>(body, 4);
            if (previous_ && spi == previous_->initiator_spi)
            {
                event = handshake_event::previous_child_deleted;
                std::ranges::copy(body.first(4), child_delete.begin());
                detail::store_be(child_delete, 4, previous_->responder_spi);
                reply.push_back({payload_type::delete_sa, child_delete});
            }
            else if (child_ && spi == policy_->initiator_spi)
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
    const auto result = finish_control(exchange_type::informational, request, reply, event);
    if (event != handshake_event::none)
    {
        retire_previous();
        if (event != handshake_event::previous_child_deleted)
        {
            child_.reset();
            keys_.sk_d.clear();
        }
    }
    if (event == handshake_event::ike_deleted)
    {
        sender_.reset();
        keys_.sk_ei.clear();
    }
    return result;
}
} // namespace tau::vpn::ikev2
