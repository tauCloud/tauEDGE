#include <pace/crypto/key_exchange.hpp>
#include "ike_child.hpp"
#include "ike_nat.hpp"
#include "ike_proposal.hpp"

#include <algorithm>
#include <array>
#include <system_error>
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
    // All protected exchanges share the IKE message ID and the sender's IV counter.
    std::vector<std::byte> original(request.begin(), request.end());
    auto response =
        sender_->seal({spi_i_, spi_r_, exchange, initiator_, true, static_cast<std::uint32_t>(next_message_id_)}, reply)
            .value();
    info_request_ = std::move(original);
    info_response_ = std::move(response);
    last_exchange_ = exchange;
    ++next_message_id_;
    return handshake_reply{info_response_, false, event};
}

std::span<const std::byte> psk_responder::request_dpd()
{
    if (!sender_ || !child_ || superseded_ || !local_request_.empty() || local_message_id_ > UINT32_MAX)
    {
        return {};
    }
    if (probe_.empty())
    {
        std::vector<payload_view> payloads;
        if (!cookie_.empty())
        {
            payloads.push_back({payload_type::notify, cookie_});
        }
        probe_ = sender_
                     ->seal(
                         {spi_i_,
                          spi_r_,
                          exchange_type::informational,
                          initiator_,
                          false,
                          static_cast<std::uint32_t>(local_message_id_)},
                         payloads
                     )
                     .value();
    }
    return probe_;
}

bool psk_responder::accept_dpd(std::span<const std::byte> packet)
{
    if (probe_.empty() || !child_ || superseded_)
    {
        return false;
    }
    const auto message = open_sk(keys_.sk_ei, packet, cipher_);
    if (!message)
    {
        return false;
    }
    const auto& payloads = message->view().payloads;
    if (cookie_.empty() ? !payloads.empty()
                        : (payloads.size() != 1 || payloads[0].type != payload_type::notify || payloads[0].critical
                           || !pace::crypto::constant_time_equal(payloads[0].body, cookie_)))
    {
        return false;
    }
    const auto& fields = message->view().header;
    if (fields.initiator == initiator_ || !fields.response || fields.initiator_spi != spi_i_
        || fields.responder_spi != spi_r_ || fields.message_id != local_message_id_
        || fields.exchange != exchange_type::informational)
    {
        return false;
    }
    ++local_message_id_;
    probe_.clear();
    cookie_.clear();
    return true;
}

std::span<const std::byte> psk_responder::request_ike_rekey(std::uint64_t local_spi)
{
    if (!local_request_.empty())
    {
        return local_dh_ ? std::span<const std::byte>(local_request_) : std::span<const std::byte>{};
    }
    if (!child_ || previous_ || !sender_ || !probe_.empty() || !cookie_.empty() || superseded_
        || local_message_id_ >= UINT32_MAX || !local_spi || local_spi == spi_i_ || local_spi == spi_r_)
    {
        return {};
    }
    pace::crypto::ike_key_exchange exchange(pace::crypto::ike_group::ecp256);
    auto ke = exchange.offer();
    ke.insert(ke.begin(), 4, std::byte{});
    ke[1] = std::byte{19};
    auto proposal = wire::ike_offer(cipher_, local_spi);
    pace::crypto::random_bytes(rekey_nonce_);
    const std::array payloads{
        payload_view{payload_type::sa, proposal},
        payload_view{payload_type::nonce, rekey_nonce_},
        payload_view{payload_type::ke, ke}
    };
    local_request_ = sender_
                         ->seal(
                             {spi_i_,
                              spi_r_,
                              exchange_type::create_child_sa,
                              initiator_,
                              false,
                              static_cast<std::uint32_t>(local_message_id_)},
                             payloads
                         )
                         .value();
    offered_ike_spi_ = local_spi;
    local_dh_.emplace(std::move(exchange));
    return local_request_;
}

std::optional<handshake_event> psk_responder::accept_ike_rekey(std::span<const std::byte> packet, psk_responder& fresh)
{
    if (!local_dh_ || !child_ || superseded_ || fresh.spi_i_ || fresh.spi_r_ != offered_ike_spi_
        || fresh.cipher_ != cipher_ || fresh.psk_.size() || fresh.certificate_)
    {
        return {};
    }
    const auto decoded = open_sk(keys_.sk_ei, packet, cipher_);
    if (!decoded)
    {
        return {};
    }
    const auto& h = decoded->view().header;
    const auto& p = decoded->view().payloads;
    if (h.initiator == initiator_ || !h.response || h.initiator_spi != spi_i_ || h.responder_spi != spi_r_
        || h.message_id != local_message_id_ || h.exchange != exchange_type::create_child_sa)
    {
        return {};
    }
    if (p.size() == 1 && p[0].type == payload_type::notify && p[0].body.size() >= 4
        && detail::load_be<std::uint16_t>(p[0].body, 2) < 16384)
    {
        local_request_.clear();
        local_dh_.reset();
        offered_ike_spi_ = 0;
        ++local_message_id_;
        return handshake_event::none;
    }
    if (p.size() != 3 || p[0].type != payload_type::sa || p[1].type != payload_type::nonce
        || p[2].type != payload_type::ke || p[1].body.size() < 16 || p[1].body.size() > 256
        || wire::exchange_group(p[2].body) != 19)
    {
        return {};
    }
    const auto selected = wire::select_proposal(p[0].body, cipher_, std::nullopt, offered_ike_spi_, 19);
    if (!selected || selected->ike_spi == peer_spi() || selected->ike_spi == offered_ike_spi_
        || !std::ranges::equal(p[0].body, wire::ike_offer(cipher_, selected->ike_spi)))
    {
        return {};
    }
    pace::crypto::secret_buffer shared;
    try
    {
        shared = local_dh_->finish(p[2].body.subspan(4));
    }
    catch (const std::system_error& error)
    {
        if (error.code() == std::errc::protocol_error)
        {
            return {};
        }
        throw;
    }
    auto keys = derive_rekeyed_ike_keys(
        cipher_,
        {rekey_nonce_, p[1].body, offered_ike_spi_, selected->ike_spi, shared},
        keys_.sk_d
    );
    fresh.sender_.emplace(keys.sk_ei, cipher_);
    fresh.keys_.sk_d = std::move(keys.sk_d);
    // The control parser keeps the inbound bundle here irrespective of role.
    fresh.keys_.sk_ei = std::move(keys.sk_er);
    const std::array body{std::byte{1}, std::byte{}, std::byte{}, std::byte{}};
    const std::array deletion{payload_view{payload_type::delete_sa, body}};
    local_request_ = sender_
                         ->seal(
                             {spi_i_,
                              spi_r_,
                              exchange_type::informational,
                              initiator_,
                              false,
                              static_cast<std::uint32_t>(local_message_id_ + 1)},
                             deletion
                         )
                         .value();
    ++local_message_id_;
    fresh.initiator_ = true;
    fresh.spi_i_ = offered_ike_spi_;
    fresh.spi_r_ = selected->ike_spi;
    fresh.next_message_id_ = 0;
    fresh.attempted_ = true;
    fresh.nat_detected_ = nat_detected_;
    fresh.mobility_ = mobility_;
    fresh.policy_ = std::move(policy_);
    fresh.child_ = std::move(child_);
    child_.reset();
    keys_.sk_d.clear();
    local_dh_.reset();
    offered_ike_spi_ = 0;
    superseded_ = true;
    return handshake_event::ike_rekeyed;
}

bool psk_responder::accept_ike_delete(std::span<const std::byte> packet)
{
    if (!superseded_ || local_request_.empty())
    {
        return false;
    }
    const auto decoded = open_sk(keys_.sk_ei, packet, cipher_);
    if (!decoded || !decoded->view().payloads.empty())
    {
        return false;
    }
    const auto& h = decoded->view().header;
    return h.initiator != initiator_ && h.response && h.initiator_spi == spi_i_ && h.responder_spi == spi_r_
           && h.message_id == local_message_id_ && h.exchange == exchange_type::informational;
}

std::span<const std::byte> psk_responder::request_child_rekey(std::uint32_t inbound_spi)
{
    if (!local_request_.empty())
    {
        if (local_dh_ || superseded_)
        {
            return {};
        }
        return local_request_;
    }
    if (!child_ || previous_ || !sender_ || !probe_.empty() || !cookie_.empty() || superseded_
        || local_message_id_ >= UINT32_MAX || inbound_spi < 256 || inbound_spi == policy_->responder_spi)
    {
        return {};
    }
    // TSi and TSr are relative to the initiator of this exchange, not IKE_SA_INIT.
    const auto tsi = wire::host_selector(policy_->responder_ip);
    const auto tsr = wire::host_selector(policy_->initiator_ip);
    const auto proposal = wire::child_offer(policy_->cipher, inbound_spi);
    std::array<std::byte, 8> notify{};
    detail::store_be(notify, 0, std::uint32_t{0x03044009});
    detail::store_be(notify, 4, policy_->responder_spi);
    pace::crypto::random_bytes(rekey_nonce_);
    const std::array fields{
        payload_view{payload_type::notify, notify},
        payload_view{payload_type::sa, proposal},
        payload_view{payload_type::nonce, rekey_nonce_},
        payload_view{payload_type::tsi, tsi},
        payload_view{payload_type::tsr, tsr}
    };
    local_request_ = sender_
                         ->seal(
                             {spi_i_,
                              spi_r_,
                              exchange_type::create_child_sa,
                              initiator_,
                              false,
                              static_cast<std::uint32_t>(local_message_id_)},
                             fields
                         )
                         .value();
    offered_spi_ = inbound_spi;
    return local_request_;
}

std::optional<handshake_event> psk_responder::accept_child_rekey(std::span<const std::byte> packet)
{
    if (local_request_.empty() || local_dh_ || !child_ || superseded_)
    {
        return {};
    }
    const auto decoded = open_sk(keys_.sk_ei, packet, cipher_);
    if (!decoded)
    {
        return {};
    }
    const auto& message = decoded->view();
    const auto& h = message.header;
    const auto& p = message.payloads;
    if (h.initiator == initiator_ || !h.response || h.initiator_spi != spi_i_ || h.responder_spi != spi_r_
        || h.message_id != local_message_id_)
    {
        return {};
    }
    if (deleting_spi_)
    {
        if (h.exchange != exchange_type::informational
            || (!p.empty()
                && (p.size() != 1 || p[0].type != payload_type::delete_sa || p[0].body.size() != 8
                    || detail::load_be<std::uint32_t>(p[0].body, 0) != 0x03040001
                    || detail::load_be<std::uint32_t>(p[0].body, 4) != deleting_spi_)))
        {
            return {};
        }
        deleting_spi_ = 0;
        local_request_.clear();
        ++local_message_id_;
        retire_previous();
        return handshake_event::previous_child_deleted;
    }
    if (h.exchange != exchange_type::create_child_sa || !offered_spi_ || previous_)
    {
        return {};
    }
    if (p.size() == 1 && p[0].type == payload_type::notify && p[0].body.size() >= 4
        && detail::load_be<std::uint16_t>(p[0].body, 2) < 16384)
    {
        local_request_.clear();
        offered_spi_ = 0;
        ++local_message_id_;
        return handshake_event::none;
    }
    if (p.size() != 4 || p[0].type != payload_type::sa || p[1].type != payload_type::nonce || p[1].body.size() < 16
        || p[1].body.size() > 256 || p[2].type != payload_type::tsi || p[3].type != payload_type::tsr)
    {
        return {};
    }
    auto next = policy_;
    next->initiator_spi = 0;
    next->responder_spi = offered_spi_;
    const auto selected = wire::select_child(next, p[0].body, p[3].body, p[2].body);
    if (!selected || selected->initiator_spi == policy_->initiator_spi
        || !std::ranges::equal(p[0].body, wire::child_offer(next->cipher, selected->initiator_spi)))
    {
        return {};
    }
    const auto keys = derive_first_child_keys(next->cipher, keys_.sk_d, rekey_nonce_, p[1].body);
    child_pair pair{
        esp::inbound_sa(offered_spi_, keys.responder_to_initiator, next->cipher),
        esp::outbound_sa(selected->initiator_spi, keys.initiator_to_responder, 0, next->cipher)
    };
    std::array<std::byte, 8> body{};
    detail::store_be(body, 0, std::uint32_t{0x03040001});
    detail::store_be(body, 4, policy_->responder_spi);
    const std::array deletion{payload_view{payload_type::delete_sa, body}};
    auto request = sender_
                       ->seal(
                           {spi_i_,
                            spi_r_,
                            exchange_type::informational,
                            initiator_,
                            false,
                            static_cast<std::uint32_t>(local_message_id_ + 1)},
                           deletion
                       )
                       .value();
    previous_.emplace(policy_->initiator_spi, policy_->responder_spi, std::move(*child_));
    deleting_spi_ = policy_->initiator_spi;
    policy_->initiator_spi = selected->initiator_spi;
    policy_->responder_spi = std::exchange(offered_spi_, 0);
    child_.emplace(std::move(pair));
    ++local_message_id_;
    local_request_ = std::move(request);
    return handshake_event::child_rekeyed;
}

void psk_responder::retire_previous() noexcept
{
    previous_.reset();
}

std::optional<handshake_reply> psk_responder::respond_rekey(
    std::span<const std::byte> request,
    std::uint32_t new_inbound_spi,
    psk_responder* replacement
)
{
    constexpr auto exchange = exchange_type::create_child_sa;
    if (last_exchange_ == exchange && std::ranges::equal(request, info_request_))
    {
        return handshake_reply{info_response_, true};
    }
    if (!sender_ || !child_ || next_message_id_ > UINT32_MAX || new_inbound_spi < 256
        || new_inbound_spi == policy_->responder_spi)
    {
        return {};
    }
    const auto decoded = open_sk(keys_.sk_ei, request, cipher_);
    if (!decoded)
    {
        return {};
    }
    const auto& message = decoded->view();
    const auto& fields = message.header;
    const auto& p = message.payloads;
    if (fields.initiator_spi != spi_i_ || fields.responder_spi != spi_r_ || fields.initiator == initiator_
        || fields.response || fields.exchange != exchange || fields.message_id != next_message_id_)
    {
        return {};
    }
    if (p.size() == 3 && p[0].type == payload_type::sa && p[1].type == payload_type::nonce
        && p[2].type == payload_type::ke)
    {
        // RFC 7296 sections 1.3.2 and 2.18. Protect the response with the old
        // IKE keys. The new pair starts its own message ID and explicit IV spaces.
        if (!local_request_.empty() || !replacement || replacement->spi_i_ || replacement->spi_r_ == spi_r_
            || replacement->cipher_ != cipher_ || replacement->psk_.size() || replacement->certificate_)
        {
            return {};
        }
        auto& fresh = *replacement;
        const auto ni = p[1].body;
        const auto ke = p[2].body;
        const auto group = wire::exchange_group(ke);
        if (!group || ni.size() < 16 || ni.size() > 256)
        {
            return {};
        }
        const auto selected = wire::select_proposal(p[0].body, cipher_, std::nullopt, fresh.spi_r_, *group);
        if (!selected || selected->ike_spi == spi_i_)
        {
            return {};
        }
        auto dh = wire::exchange_keys(ke);
        if (!dh)
        {
            return {};
        }
        std::array<std::byte, 32> nr{};
        pace::crypto::random_bytes(nr);
        auto keys = derive_rekeyed_ike_keys(cipher_, {ni, nr, selected->ike_spi, fresh.spi_r_, dh->shared}, keys_.sk_d);
        const std::array reply{
            payload_view{payload_type::sa, selected->response},
            payload_view{payload_type::nonce, nr},
            payload_view{payload_type::ke, dh->response}
        };
        fresh.sender_.emplace(keys.sk_er, cipher_);
        fresh.keys_.sk_d = std::move(keys.sk_d);
        fresh.keys_.sk_ei = std::move(keys.sk_ei);
        const auto response = finish_control(exchange, request, reply, handshake_event::ike_rekeyed);
        fresh.spi_i_ = selected->ike_spi;
        fresh.next_message_id_ = 0;
        fresh.attempted_ = true;
        fresh.nat_detected_ = nat_detected_;
        fresh.mobility_ = mobility_;
        fresh.policy_ = std::move(policy_);
        fresh.child_ = std::move(child_);
        fresh.previous_ = std::move(previous_);
        child_.reset();
        previous_.reset();
        keys_.sk_d.clear();
        superseded_ = true;
        return response;
    }
    if (p.size() != 5 || p[0].type != payload_type::notify || p[1].type != payload_type::sa
        || p[2].type != payload_type::nonce || p[3].type != payload_type::tsi || p[4].type != payload_type::tsr)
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
    if (previous_ || !local_request_.empty())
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
    child_pair pair{
        esp::inbound_sa(new_inbound_spi, keys.initiator_to_responder, next->cipher),
        esp::outbound_sa(selected->initiator_spi, keys.responder_to_initiator, 0, next->cipher)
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
    child_.emplace(std::move(pair));
    return response;
}

std::optional<handshake_reply> psk_responder::respond_informational(
    std::span<const std::byte> request,
    std::optional<nat_endpoints> path,
    bool changed_path
)
{
    if (last_exchange_ == exchange_type::informational && !info_response_.empty()
        && std::ranges::equal(request, info_request_))
    {
        return handshake_reply{info_response_, true};
    }
    if (!sender_ || next_message_id_ > UINT32_MAX)
    {
        return std::nullopt;
    }
    const auto decoded = open_sk(keys_.sk_ei, request, cipher_);
    if (!decoded)
    {
        return std::nullopt;
    }
    const auto& message = decoded->view();
    const auto& fields = message.header;
    if (fields.initiator_spi != spi_i_ || fields.responder_spi != spi_r_ || fields.initiator == initiator_
        || fields.response || fields.exchange != exchange_type::informational || fields.message_id != next_message_id_)
    {
        return std::nullopt;
    }

    if (mobility_ && child_ && path && !message.payloads.empty()
        && message.payloads.front().type == payload_type::notify)
    {
        // RFC 4555 §§3.5, 3.7. A peer address is only a candidate until
        // a separate COOKIE2 request has proved return routability.
        bool update = false;
        std::span<const std::byte> echo;
        for (const auto& p : message.payloads)
        {
            if (p.type != payload_type::notify || p.critical || p.body.size() < 4
                || detail::load_be<std::uint16_t>(p.body, 0))
            {
                return {};
            }
            const auto type = detail::load_be<std::uint16_t>(p.body, 2);
            if (type == 16400 && !update && p.body.size() == 4)
            {
                update = true;
            }
            else if (type == 16401 && echo.empty() && p.body.size() >= 12 && p.body.size() <= 68)
            {
                echo = p.body;
            }
            else if (type != 16388 && type != 16389)
            {
                return {};
            }
        }
        if ((changed_path && !update) || (update && (!probe_.empty() || !cookie_.empty() || !local_request_.empty())))
        {
            return {};
        }
        auto nat = wire::detect_nat(message.payloads, path, spi_i_, spi_r_, true);
        if (!nat)
        {
            return {};
        }
        std::vector<payload_view> answer;
        if (nat->translated.has_value())
        {
            answer.push_back({payload_type::notify, nat->source});
            answer.push_back({payload_type::notify, nat->destination});
        }
        if (!echo.empty())
        {
            answer.push_back({payload_type::notify, echo});
        }
        std::vector<std::byte> challenge;
        if (changed_path)
        {
            challenge.resize(20);
            detail::store_be(challenge, 2, std::uint16_t{16401});
            pace::crypto::random_bytes(std::span(challenge).subspan(4));
        }
        auto result = finish_control(
            exchange_type::informational,
            request,
            answer,
            changed_path ? handshake_event::address_update : handshake_event::none
        );
        if (changed_path)
        {
            cookie_ = std::move(challenge);
        }
        return result;
    }
    if (changed_path)
    {
        return {};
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
    if (superseded_ && event != handshake_event::ike_deleted)
    {
        return {};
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
