#include <pace/crypto/primitives.hpp>
#include <pace/net/buffer.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/sync.hpp>
#include <pace/runtime/task_group.hpp>
#include <pace/runtime/this_context.hpp>

#include <algorithm>
#include <array>
#include <map>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

#include <edge/services/vpn/ikev2.hpp>
#include <tau/tun/address.hpp>

namespace tau::edge::services::vpn
{
namespace
{
using namespace std::chrono_literals;
namespace ike = tau::vpn::ikev2;
using bytes = std::span<const std::byte>;
using endpoint = pace::udp::endpoint;
using time_point = ikev2_server::clock::time_point;
using result = std::optional<ikev2_server::output>;
constexpr std::size_t max_pending = 64;
constexpr std::size_t max_ike = 8192;
constexpr auto handshake_timeout = 15s;
constexpr auto reply_retention = 15s;
constexpr auto rekey_overlap = 30s;

template <class T>
T allocate_spi(const auto& used, T minimum)
{
    T value;
    do
    {
        pace::crypto::random_bytes(std::as_writable_bytes(std::span(&value, 1)));
    } while (value < minimum || used.contains(value));
    return value;
}

bool same_peer(const endpoint& a, const endpoint& b)
{
    return a.port == b.port && a.address == b.address && a.scope_id == b.scope_id;
}

enum class phase
{
    pending,
    active,
    declined,
    superseded,
    retired
};

struct session
{
    session(
        ike::cipher_suite cipher,
        std::uint64_t spi_r,
        std::uint64_t spi_i,
        const endpoint& from,
        std::string_view local,
        time_point now,
        std::uint64_t sequence
    )
        : responder(cipher, spi_r)
        , peer_spi(spi_i)
        , remote(from)
        , local_ip(local)
        , expires(now + handshake_timeout)
        , sequence(sequence)
    {
    }

    ike::psk_responder responder;
    std::uint64_t peer_spi;
    endpoint remote;
    std::string local_ip;
    time_point expires, hard_expiry{};
    std::uint64_t sequence;
    phase status = phase::pending;
    std::size_t device = 0;
    std::uint32_t inbound_spi = 0;
    std::uint32_t previous_spi = 0;
    time_point previous_until{};
    time_point rekey_after{};
    time_point child_due{}, ike_due{}, retry_after{};
    std::uint64_t reserved_ike_spi = 0;
    unsigned attempts = 0;
    std::uint32_t reserved_spi = 0;
    time_point probe_after{};
    time_point last_seen{};
    std::optional<endpoint> candidate;
    std::string candidate_local;
    unsigned challenges = 0;
    bool authenticating = false;
    bool bare_init = false;

    ikev2_server::output reply(const ike::handshake_reply& response, bool bare = false) const
    {
        if (bare)
        {
            return {{response.packet.begin(), response.packet.end()}, remote, local_ip};
        }
        // RFC 3948 Non-ESP Marker, excluded from AUTH calculations.
        std::vector<std::byte> framed(4 + response.packet.size());
        std::ranges::copy(response.packet, framed.begin() + 4);
        return {std::move(framed), remote, local_ip};
    }
};
} // namespace

struct ikev2_server::state
{
    explicit state(options settings)
        : config(std::move(settings))
        , current(config.peers.size())
        , newest(config.peers.size())
    {
        if (!config.forward || config.peers.empty() || config.peers.size() > 256 || config.id.empty()
            || config.id.size() > 256 || config.idle < 1s || config.lifetime < config.idle || config.lifetime > 24h
            || (config.ike_rekey_interval != 0ms
                && (config.ike_rekey_interval < 1s || config.ike_rekey_interval >= config.lifetime))
            || (config.child_rekey_interval != 0ms
                && (config.child_rekey_interval < 1s || config.child_rekey_interval >= config.lifetime))
            || (config.dpd_interval != 0ms && (config.dpd_interval < 1s || config.dpd_interval >= config.idle))
            || config.mtu < 1280 || config.mtu > (ike::is_cbc(config.cipher) ? 65450U : 65467U))
        {
            throw std::invalid_argument("invalid IKEv2 settings");
        }
        for (std::size_t i = 0; i < config.peers.size(); ++i)
        {
            const auto& device = config.peers[i];
            if (device.partner == i || device.partner >= config.peers.size()
                || config.peers[device.partner].partner != i || !identities.emplace(device.id, i).second
                || device.id == config.id)
            {
                throw std::invalid_argument("invalid or duplicate IKEv2 identity or host pair");
            }
            // Reuse the library's ID, PSK, SPI and unicast selector checks at node validation time.
            (void)ike::psk_responder(config.cipher, 1, keys(i), policy(i, 256));
        }
    }

    ike::psk_peer keys(std::size_t i) const
    {
        const auto& device = config.peers[i];
        return {pace::as_bytes(device.id), pace::as_bytes(config.id), device.psk, device.certificate, config.fqdn};
    }

    ike::first_child_policy policy(std::size_t i, std::uint32_t spi) const
    {
        const auto& device = config.peers[i];
        return {
            config.cipher,
            0,
            spi,
            device.address,
            config.peers[device.partner].address,
            config.mobike,
            config.partner_dns,
            device.pair_route
        };
    }

    void retire_previous(session& entry)
    {
        if (entry.previous_spi)
        {
            inbound.erase(entry.previous_spi);
            entry.previous_spi = 0;
            entry.responder.retire_previous();
        }
    }

    void unlink(session& entry)
    {
        if (entry.status == phase::active)
        {
            retire_previous(entry);
            inbound.erase(entry.inbound_spi);
            if (entry.reserved_spi)
            {
                inbound.erase(entry.reserved_spi);
                entry.reserved_spi = 0;
            }
            current[entry.device] = 0;
        }
    }

    void expire(time_point now)
    {
        for (auto it = sessions.begin(); it != sessions.end();)
        {
            if (it->second.expires > now)
            {
                if (it->second.previous_spi && it->second.previous_until <= now)
                {
                    retire_previous(it->second);
                }
                ++it;
                continue;
            }
            unlink(it->second);
            it = sessions.erase(it);
        }
    }

    result initial(
        const ike::header& header,
        bytes packet,
        const endpoint& local,
        const endpoint& from,
        time_point now,
        bool bare
    )
    {
        // Bound both unauthenticated state and ECDH operations, including across many source ports.
        tokens = std::min(64.0, tokens + std::chrono::duration<double>(now - refreshed).count() * 16.0);
        refreshed = now;
        if (tokens < 1)
        {
            return {};
        }
        --tokens;
        expire(now);
        std::size_t pending = 0, from_host = 0;
        for (auto& [_, entry] : sessions)
        {
            if (entry.bare_init == bare && entry.peer_spi == header.initiator_spi && same_peer(entry.remote, from)
                && entry.local_ip == local.address)
            {
                if (auto cached = entry.responder.respond_init(packet))
                {
                    return entry.reply(*cached, bare);
                }
                return {};
            }
            if (entry.status == phase::pending)
            {
                ++pending;
                from_host += entry.remote.address == from.address;
            }
        }
        if (pending >= max_pending || from_host >= 8 || sessions.size() >= config.peers.size() + 2 * max_pending)
        {
            return {};
        }
        const auto local_ip = tun::ip_address::parse(local.address);
        const auto remote_ip = tun::ip_address::parse(from.address);
        if (!local_ip || !remote_ip || local_ip->version != remote_ip->version)
        {
            return {};
        }
        const auto spi = allocate_spi(sessions, std::uint64_t{1});
        auto it =
            sessions.try_emplace(spi, config.cipher, spi, header.initiator_spi, from, local.address, now, ++serial)
                .first;
        const ike::nat_endpoints
            endpoints{std::as_bytes(local_ip->view()), local.port, std::as_bytes(remote_ip->view()), from.port, bare};
        if (auto response =
                it->second.responder.respond_init(packet, endpoints, config.peers.front().certificate != nullptr))
        {
            it->second.bare_init = bare;
            return it->second.reply(*response, bare);
        }
        sessions.erase(it);
        return {};
    }

    result authenticate(session& entry, std::uint64_t spi, bytes packet, time_point now, const endpoint& from)
    {
        if (entry.status != phase::pending)
        {
            // A retransmitted AUTH must never replace current keys or re-open a retired Child SA.
            if (entry.status == phase::active || entry.status == phase::declined)
            {
                if (auto response = entry.responder.respond_auth(packet))
                {
                    return entry.reply(*response);
                }
            }
            return {};
        }
        const auto esp_spi = allocate_spi(inbound, std::uint32_t{256});
        if (!entry.authenticating)
        {
            auto id = entry.responder.pending_identity(packet);
            if (!id)
            {
                return {};
            }
            const auto found = identities.find(std::string_view(reinterpret_cast<const char*>(id->data()), id->size()));
            if (found == identities.end() || entry.sequence <= newest[found->second])
            {
                return {};
            }
            const auto index = found->second;
            if (!entry.responder.bind_peer(keys(index), policy(index, esp_spi)))
            {
                return {};
            }
            entry.device = index;
            // Commit the NAT-T source port only once, after SK authentication.
            // Never let a stray packet redirect a pending exchange or a live SA.
            entry.remote.port = from.port;
            entry.authenticating = true;
        }
        const auto index = entry.device;
        if (entry.sequence <= newest[index])
        {
            return {};
        }
        const auto response = entry.responder.respond_auth(packet, esp_spi);
        if (response && response->event == ike::handshake_event::eap_continue)
        {
            return entry.reply(*response);
        }
        if (!response || !entry.responder.has_child())
        {
            // No access, even for an authenticated peer that requested a wider traffic selector.
            if (!response)
            {
                if (!entry.responder.awaiting_eap_auth())
                {
                    sessions.erase(spi);
                }
                return {};
            }
            entry.status = phase::declined;
            entry.device = index;
            entry.hard_expiry = now + config.lifetime;
            entry.expires = std::min(entry.hard_expiry, now + reply_retention);
            return entry.reply(*response);
        }
        if (const auto previous = current[index])
        {
            unlink(sessions.at(previous));
            sessions.erase(previous);
        }
        entry.status = phase::active;
        entry.device = index;
        entry.inbound_spi = esp_spi;
        entry.ike_due = now + config.ike_rekey_interval;
        entry.child_due = now + config.child_rekey_interval;
        entry.hard_expiry = now + config.lifetime;
        entry.last_seen = now;
        entry.expires = now + config.idle;
        inbound.emplace(esp_spi, spi);
        current[index] = spi;
        newest[index] = entry.sequence;
        return entry.reply(*response);
    }

    void replace_ike(session& entry, std::map<std::uint64_t, session>& staged, std::uint64_t fresh_spi, time_point now)
    {
        auto& next = staged.begin()->second;
        next.peer_spi = next.responder.peer_spi();
        next.device = entry.device;
        next.status = phase::active;
        next.hard_expiry = entry.hard_expiry;
        next.last_seen = now;
        next.expires = std::min(next.hard_expiry, now + config.idle);
        next.inbound_spi = std::exchange(entry.inbound_spi, 0);
        next.previous_spi = std::exchange(entry.previous_spi, 0);
        next.previous_until = entry.previous_until;
        next.rekey_after = now + reply_retention;
        next.child_due = entry.child_due;
        next.ike_due = now + config.ike_rekey_interval;
        current[next.device] = fresh_spi;
        inbound.at(next.inbound_spi) = fresh_spi;
        if (next.previous_spi)
        {
            inbound.at(next.previous_spi) = fresh_spi;
        }
        entry.status = phase::superseded;
        entry.expires = std::min(entry.hard_expiry, now + reply_retention);
        sessions.merge(staged);
    }

    result control(bytes packet, const endpoint& local, const endpoint& from, time_point now, bool bare = false)
    {
        if (packet.size() > max_ike)
        {
            return {};
        }
        const auto message = ike::decode(packet);
        if (!message)
        {
            return {};
        }
        const auto& header = message->header;
        if (header.exchange == ike::exchange_type::ike_sa_init)
        {
            if (header.response)
            {
                return {};
            }
            return initial(header, packet, local, from, now, bare);
        }
        if (bare)
        {
            return {};
        }
        const auto local_spi = header.initiator ? header.responder_spi : header.initiator_spi;
        const auto peer_spi = header.initiator ? header.initiator_spi : header.responder_spi;
        const auto it = sessions.find(local_spi);
        if (it == sessions.end())
        {
            return {};
        }
        auto& entry = it->second;
        const bool floating = entry.bare_init && entry.status == phase::pending && !entry.authenticating
                              && header.exchange == ike::exchange_type::ike_auth && entry.remote.address == from.address
                              && entry.remote.scope_id == from.scope_id;
        const bool moving = entry.status == phase::active && entry.responder.mobility_enabled()
                            && header.exchange == ike::exchange_type::informational;
        const bool changed = !same_peer(entry.remote, from) || entry.local_ip != local.address;
        const bool candidate =
            entry.candidate && same_peer(*entry.candidate, from) && entry.candidate_local == local.address;
        if (entry.expires <= now || entry.peer_spi != peer_spi || header.initiator == entry.responder.local_initiator()
            || (!moving && (entry.local_ip != local.address || (!floating && changed))))
        {
            return {};
        }
        if (header.response)
        {
            if (!changed && entry.status == phase::superseded && entry.responder.accept_ike_delete(packet))
            {
                sessions.erase(it);
                return {};
            }
            if (!changed && entry.status == phase::active && entry.reserved_ike_spi)
            {
                const auto fresh_spi = entry.reserved_ike_spi;
                if (sessions.contains(fresh_spi))
                {
                    return {};
                }
                std::map<std::uint64_t, session> staged;
                staged.try_emplace(fresh_spi, config.cipher, fresh_spi, 0, from, local.address, now, entry.sequence);
                const auto event = entry.responder.accept_ike_rekey(packet, staged.begin()->second.responder);
                if (!event)
                {
                    return {};
                }
                entry.reserved_ike_spi = 0;
                entry.attempts = 0;
                if (*event == ike::handshake_event::ike_rekeyed)
                {
                    replace_ike(entry, staged, fresh_spi, now);
                    entry.retry_after = now + 1s;
                    return entry.reply({entry.responder.pending_local_request(), false});
                }
                entry.ike_due = now + config.ike_rekey_interval;
                return {};
            }
            if (!changed && entry.status == phase::active && !entry.responder.pending_local_request().empty())
            {
                const auto event = entry.responder.accept_child_rekey(packet);
                if (!event)
                {
                    return {};
                }
                entry.last_seen = now;
                entry.expires = std::min(entry.hard_expiry, now + config.idle);
                entry.child_due = now + config.child_rekey_interval;
                entry.attempts = 0;
                if (*event == ike::handshake_event::child_rekeyed)
                {
                    entry.previous_spi = entry.inbound_spi;
                    entry.previous_until = now + rekey_overlap;
                    entry.inbound_spi = std::exchange(entry.reserved_spi, 0);
                    entry.retry_after = now + 1s;
                    return entry.reply({entry.responder.pending_local_request(), false});
                }
                if (*event == ike::handshake_event::previous_child_deleted)
                {
                    retire_previous(entry);
                }
                else if (entry.reserved_spi)
                {
                    inbound.erase(std::exchange(entry.reserved_spi, 0));
                }
                return {};
            }
            if (entry.status == phase::active && header.exchange == ike::exchange_type::informational
                && (entry.candidate ? candidate : !changed) && entry.responder.accept_dpd(packet))
            {
                if (candidate)
                {
                    entry.remote = std::move(*entry.candidate);
                    entry.local_ip = std::move(entry.candidate_local);
                    entry.candidate.reset();
                    entry.probe_after = {};
                }
                entry.last_seen = now;
                entry.expires = std::min(entry.hard_expiry, now + config.idle);
            }
            return {};
        }
        if (header.exchange == ike::exchange_type::ike_auth)
        {
            return authenticate(entry, header.responder_spi, packet, now, from);
        }
        if (entry.previous_spi && entry.previous_until <= now)
        {
            retire_previous(entry);
        }
        if (header.exchange == ike::exchange_type::create_child_sa
            && (entry.status == phase::active || entry.status == phase::superseded))
        {
            const auto spi = allocate_spi(inbound, std::uint32_t{256});
            const auto fresh_spi = allocate_spi(sessions, std::uint64_t{1});
            // Stage an unbound responder. Publish it only after the protected exchange succeeds.
            std::map<std::uint64_t, session> staged;
            if (entry.status == phase::active && now >= entry.rekey_after
                && sessions.size() < 2 * config.peers.size() + 2 * max_pending)
            {
                staged.try_emplace(fresh_spi, config.cipher, fresh_spi, 0, from, local.address, now, entry.sequence);
            }
            if (auto response =
                    entry.responder
                        .respond_rekey(packet, spi, staged.empty() ? nullptr : &staged.begin()->second.responder))
            {
                if (response->event == ike::handshake_event::ike_rekeyed)
                {
                    replace_ike(entry, staged, fresh_spi, now);
                }
                else if (response->event == ike::handshake_event::child_rekeyed)
                {
                    entry.previous_spi = entry.inbound_spi;
                    entry.previous_until = now + rekey_overlap;
                    entry.inbound_spi = spi;
                    entry.child_due = now + config.child_rekey_interval;
                    inbound.emplace(spi, local_spi);
                    entry.last_seen = now;
                    entry.expires = std::min(entry.hard_expiry, now + config.idle);
                }
                return entry.reply(*response);
            }
            return {};
        }
        if (header.exchange == ike::exchange_type::informational && entry.status != phase::pending)
        {
            const auto local_ip = tun::ip_address::parse(local.address);
            const auto remote_ip = tun::ip_address::parse(from.address);
            if (!local_ip || !remote_ip || local_ip->version != remote_ip->version)
            {
                return {};
            }
            const ike::nat_endpoints
                path{std::as_bytes(local_ip->view()), local.port, std::as_bytes(remote_ip->view()), from.port, true};
            if (auto response = entry.responder.respond_informational(packet, path, changed))
            {
                if (response->event == ike::handshake_event::address_update)
                {
                    entry.candidate = from;
                    entry.candidate_local = local.address;
                    entry.challenges = 0;
                    entry.probe_after = now;
                }
                if (changed)
                {
                    if (!candidate && response->event != ike::handshake_event::address_update)
                    {
                        return {};
                    }
                    auto ack = entry.reply(*response);
                    ack.destination = from;
                    ack.local_address = local.address;
                    return ack;
                }
                if (response->event == ike::handshake_event::previous_child_deleted)
                {
                    retire_previous(entry);
                    entry.last_seen = now;
                    entry.expires = std::min(entry.hard_expiry, now + config.idle);
                }
                else if (response->event != ike::handshake_event::none)
                {
                    unlink(entry);
                    entry.status = phase::retired;
                    // A Child Delete leaves the IKE SA able to answer new requests.
                    // Only an IKE Delete leaves a retransmission-only response.
                    entry.expires = response->event == ike::handshake_event::ike_deleted
                                        ? now + reply_retention
                                        : std::min(entry.hard_expiry, now + reply_retention);
                }
                else if (entry.status == phase::active && !response->retransmission)
                {
                    entry.last_seen = now;
                    entry.expires = std::min(entry.hard_expiry, now + config.idle);
                }
                return entry.reply(*response);
            }
        }
        return {};
    }

    result data(const ike::nat_t_datagram& frame, const endpoint& local, const endpoint& from, time_point now)
    {
        const auto it = inbound.find(frame.spi);
        if (it == inbound.end() || frame.packet.size() > config.mtu + (ike::is_cbc(config.cipher) ? 57U : 40U))
        {
            return {};
        }
        auto& source = sessions.at(it->second);
        if (source.expires <= now || !same_peer(source.remote, from) || source.local_ip != local.address)
        {
            return {};
        }
        if (source.previous_spi && source.previous_until <= now)
        {
            retire_previous(source);
        }
        const auto plain = source.responder.open_ip(frame.packet);
        if (!plain || plain->size() > config.mtu)
        {
            return {};
        }
        const auto destination = config.forward(source.device, *plain);
        if (!destination || *destination != config.peers[source.device].partner)
        {
            return {};
        }
        source.last_seen = now;
        source.expires = std::min(source.hard_expiry, now + config.idle);
        const auto dest = sessions.find(current[*destination]);
        if (dest == sessions.end() || dest->second.expires <= now)
        {
            return {};
        }
        auto& recipient = dest->second;
        if (recipient.previous_spi && recipient.previous_until <= now)
        {
            retire_previous(recipient);
        }
        auto sealed = recipient.responder.seal_ip(*plain);
        if (!sealed)
        {
            if (sealed.error() == ike::child_send_error::rekey_required)
            {
                // This profile requires a fresh handshake. Do not keep answering DPD
                // for a peer whose outbound ESP sequence space is exhausted.
                unlink(recipient);
                sessions.erase(dest);
            }
            return {};
        }
        return output{std::move(*sealed), recipient.remote, recipient.local_ip};
    }

    options config;
    std::map<std::string, std::size_t, std::less<>> identities;
    std::map<std::uint64_t, session> sessions;
    std::map<std::uint32_t, std::uint64_t> inbound;
    std::vector<std::uint64_t> current, newest;
    std::uint64_t serial = 0;
    time_point refreshed{};
    double tokens = 64;
};

ikev2_server::ikev2_server(options settings)
    : state_(std::make_unique<state>(std::move(settings)))
{
}

ikev2_server::~ikev2_server() = default;

std::size_t ikev2_server::session_count() const noexcept
{
    return state_->sessions.size();
}

std::size_t ikev2_server::active_count() const noexcept
{
    // During rekey two ESP SPIs can refer to the same active device.
    return std::ranges::count_if(state_->current, [](auto spi) { return spi != 0; });
}

void ikev2_server::expire(clock::time_point now)
{
    state_->expire(now);
}

std::vector<ikev2_server::output> ikev2_server::poll(clock::time_point now)
{
    state_->expire(now);
    std::vector<output> packets;
    const auto interval = state_->config.dpd_interval;
    for (auto& [spi, entry] : state_->sessions)
    {
        auto pending = entry.responder.pending_local_request();
        if (entry.status != phase::active && (entry.status != phase::superseded || pending.empty()))
        {
            continue;
        }
        if (pending.empty() && !entry.candidate && state_->config.ike_rekey_interval > 0ms && now >= entry.ike_due
            && now >= entry.rekey_after && state_->sessions.size() < 2 * state_->config.peers.size() + 2 * max_pending)
        {
            const auto next_spi = allocate_spi(state_->sessions, std::uint64_t{1});
            pending = entry.responder.request_ike_rekey(next_spi);
            if (!pending.empty())
            {
                entry.reserved_ike_spi = next_spi;
                entry.attempts = 0;
                entry.retry_after = now;
            }
        }
        if (pending.empty() && !entry.candidate && state_->config.child_rekey_interval > 0ms && now >= entry.child_due)
        {
            const auto next_spi = allocate_spi(state_->inbound, std::uint32_t{256});
            pending = entry.responder.request_child_rekey(next_spi);
            if (!pending.empty())
            {
                entry.reserved_spi = next_spi;
                state_->inbound.emplace(next_spi, spi);
                entry.attempts = 0;
                entry.retry_after = now;
            }
        }
        if (!pending.empty())
        {
            if (entry.retry_after <= now)
            {
                if (entry.attempts >= 5)
                {
                    // A lost response makes the local request sequence ambiguous.
                    // Require fresh authentication rather than reusing an ID.
                    state_->unlink(entry);
                    entry.status = phase::retired;
                    entry.expires = now;
                    continue;
                }
                packets.push_back(entry.reply({pending, entry.attempts != 0}));
                entry.retry_after = now + std::chrono::seconds(1U << entry.attempts++);
            }
            continue;
        }
        if (now < entry.probe_after
            || (entry.candidate ? entry.challenges >= 4 : interval == 0ms || now < entry.last_seen + interval))
        {
            continue;
        }
        if (const auto request = entry.responder.request_dpd(); !request.empty())
        {
            packets.push_back(entry.reply({request, false}));
            if (entry.candidate)
            {
                packets.back().destination = *entry.candidate;
                packets.back().local_address = entry.candidate_local;
                entry.probe_after = now + std::chrono::seconds(1U << entry.challenges++);
            }
            else
            {
                entry.probe_after = now + interval;
            }
        }
    }
    return packets;
}

bool ikev2_server::same_certificates(const ikev2_server& other) const
{
    return std::ranges::equal(
        state_->config.peers,
        other.state_->config.peers,
        [](const peer& a, const peer& b)
        {
            return a.certificate && b.certificate && pace::crypto::constant_time_equal(a.password_tag, b.password_tag)
                   && a.certificate->pinned == b.certificate->pinned
                   && a.certificate->identity->chain() == b.certificate->identity->chain();
        }
    );
}

std::function<void()> ikev2_server::prepare_rotation(std::vector<pace::crypto::secret_buffer> keys)
{
    const auto& peers = state_->config.peers;
    if (peers.front().certificate || keys.size() != peers.size())
    {
        throw std::invalid_argument("IKEv2 peer count changed");
    }
    std::vector<bool> changed(keys.size());
    for (std::size_t i = 0; i < keys.size(); ++i)
    {
        if (keys[i].size() < 32 || keys[i].size() > 256)
        {
            throw std::invalid_argument("invalid IKEv2 PSK length");
        }
        for (std::size_t j = 0; j < keys.size(); ++j)
        {
            if ((i != j && pace::crypto::constant_time_equal(keys[i], peers[j].psk))
                || (j < i && pace::crypto::constant_time_equal(keys[i], keys[j])))
            {
                throw std::invalid_argument("cannot reuse an IKEv2 PSK across devices");
            }
        }
        changed[i] = !pace::crypto::constant_time_equal(keys[i], peers[i].psk);
    }
    if (std::ranges::none_of(changed, std::identity{}))
    {
        return {};
    }
    return [this, changed = std::move(changed), keys = std::move(keys)]() mutable
    {
        // Half-open exchanges have no authenticated identity yet. For established
        // peers only retire changed identities, preserving the other replay windows.
        for (auto it = state_->sessions.begin(); it != state_->sessions.end();)
        {
            if (it->second.status == phase::pending || changed[it->second.device])
            {
                state_->unlink(it->second);
                it = state_->sessions.erase(it);
            }
            else
            {
                ++it;
            }
        }
        for (std::size_t i = 0; i < keys.size(); ++i)
        {
            state_->config.peers[i].psk = std::move(keys[i]);
        }
    };
}

result ikev2_server::receive(
    bytes datagram,
    const endpoint& local,
    const endpoint& remote,
    clock::time_point now,
    bool init_only
)
{
    if (init_only)
    {
        return local.port && remote.port ? state_->control(datagram, local, remote, now, true) : result{};
    }
    const auto frame = ike::classify_nat_t(datagram);
    if (!frame || !remote.port || !local.port || frame->kind == ike::nat_t_kind::keepalive)
    {
        return {};
    }
    if (frame->kind == ike::nat_t_kind::esp)
    {
        return state_->data(*frame, local, remote, now);
    }
    return state_->control(frame->packet, local, remote, now);
}

namespace
{
struct ike_writer
{
    pace::udp::socket& primary;
    pace::udp::socket* other;
    pace::async_mutex mutex{primary.context()};
    const endpoint bound = primary.local_endpoint();
    const bool wildcard = bound.address == "0.0.0.0" || bound.address == "::";

    pace::task<void> send(const ikev2_server::output& reply)
    {
        pace::udp::packet_info source;
        if (wildcard)
        {
            source.local_address = reply.local_address;
        }
        // The receiving device may have a different outer address family.
        auto& target = other && (reply.local_address.contains(':') != bound.address.contains(':')) ? *other : primary;
        const auto guard = co_await mutex.scoped_lock();
        (void)co_await target.send_to(pace::as_result, reply.payload, reply.destination, std::move(source));
    }
};

// One timer for both families. Cancelling a pending UDP receive at each tick
// can discard a datagram that completes concurrently with the timeout.
pace::task<void> maintain_ike(ikev2_server& server, ike_writer& writer, bool init_only)
{
    for (;;)
    {
        co_await pace::sleep_for(1s);
        if (init_only)
        {
            server.expire(ikev2_server::clock::now());
            continue;
        }
        const auto pending = server.poll(ikev2_server::clock::now());
        for (const auto& packet : pending)
        {
            co_await writer.send(packet);
        }
    }
}

pace::task<void> listen_ike(
    ikev2_server& server,
    std::size_t mtu,
    pace::udp::socket& socket,
    ike_writer& writer,
    bool init_only
)
{
    const auto bound = socket.local_endpoint();
    const auto cancelled = co_await pace::this_task::cancellation();
    std::vector<std::byte> buffer(std::max(max_ike + 4, mtu + 57));
    for (;;)
    {
        cancelled.throw_if_cancelled();
        pace::udp::packet_info info;
        pace::udp::datagram incoming;
        try
        {
            incoming = co_await socket.receive_from(buffer, info);
        }
        catch (const std::system_error& error)
        {
            if (error.code() == std::errc::connection_reset || error.code() == std::errc::connection_refused
                || error.code() == std::errc::timed_out)
            {
                continue;
            }
            throw;
        }
        if (incoming.truncated || (writer.wildcard && info.local_address.empty()))
        {
            continue;
        }
        const endpoint local{writer.wildcard ? info.local_address : bound.address, bound.port};
        auto reply = server.receive(
            std::span(buffer).first(incoming.size),
            local,
            incoming.sender,
            ikev2_server::clock::now(),
            init_only
        );
        if (reply)
        {
            co_await writer.send(*reply);
        }
    }
}
} // namespace

pace::task<void> ikev2_server::run(pace::udp::socket socket, std::optional<pace::udp::socket> other, bool init_only)
{
    ike_writer writer{socket, other ? &*other : nullptr};
    co_await pace::with_task_group(
        [&](pace::task_group& group) -> pace::task<void>
        {
            (void)group.spawn(maintain_ike(*this, writer, init_only));
            if (other)
            {
                (void)group.spawn(listen_ike(*this, state_->config.mtu, *other, writer, init_only));
            }
            co_await listen_ike(*this, state_->config.mtu, socket, writer, init_only);
        }
    );
}
} // namespace tau::edge::services::vpn
