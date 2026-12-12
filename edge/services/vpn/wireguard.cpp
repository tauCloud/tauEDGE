#include <pace/crypto/primitives.hpp>
#include <pace/runtime/this_context.hpp>

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/services/vpn/wireguard.hpp>

namespace tau::edge::services::vpn
{
wireguard::wireguard(const wg::key& private_key, std::size_t mtu, route forward)
    : private_key_(private_key)
    , mtu_(mtu)
    , forward_(std::move(forward))
{
}

wireguard::~wireguard()
{
    pace::crypto::erase(private_key_);
}

void wireguard::add_peer(const wg::key& public_key, const wg::key& preshared_key)
{
    if (index_.contains(public_key) || public_key == wg::public_key(private_key_))
    {
        throw std::invalid_argument("wireguard: duplicate peer or the server's own key");
    }
    peers_.push_back({wg::peer(private_key_, public_key, preshared_key), std::nullopt});
    index_.emplace(public_key, peers_.size() - 1);
}

std::size_t wireguard::rotate_keys(wireguard& prepared) noexcept
{
    // Never tear down unaffected peers or rewind their replay windows on a file refresh.
    // Keep this socket's initiation budget, including across a change of server identity.
    auto replaced = prepared.peers_.size();
    if (peers_.size() == prepared.peers_.size())
    {
        for (std::size_t i = 0; i < peers_.size(); ++i)
        {
            if (peers_[i].session.same_keys(prepared.peers_[i].session))
            {
                prepared.peers_[i] = std::move(peers_[i]);
                --replaced;
            }
        }
    }
    peers_.swap(prepared.peers_);
    private_key_.swap(prepared.private_key_);
    index_.swap(prepared.index_);
    // Preserve the running switch (including its original address leases) and MTU.
    return replaced;
}

std::optional<wireguard::output> wireguard::process(std::span<const std::byte> bytes, const pace::udp::endpoint& source)
{
    const auto type = wg::classify(bytes);
    if (type == wg::message_type::handshake_initiation)
    {
        // Bound expensive public key operations even for datagrams containing a correct public MAC.
        const auto now = std::chrono::steady_clock::now();
        tokens_ = std::min(64.0, tokens_ + std::chrono::duration<double>(now - refreshed_).count() * 32.0);
        refreshed_ = now;
        if (tokens_ < 1)
        {
            return {};
        }
        --tokens_;
        const auto claimed = wg::initiator_public_key(private_key_, bytes);
        if (!claimed)
        {
            return {};
        }
        const auto found = index_.find(*claimed);
        if (found == index_.end())
        {
            return {};
        }
        if (auto response = peers_[found->second].session.respond(bytes))
        {
            // An initiation is not proof that its apparent return address is reachable.
            return output{std::move(*response), source};
        }
        return {};
    }
    if (type != wg::message_type::transport_data)
    {
        return {};
    }
    const auto receiver = wg::receiver_index(bytes);
    if (!receiver)
    {
        return {};
    }
    for (std::size_t i = 0; i < peers_.size(); ++i)
    {
        auto& peer = peers_[i];
        if (!peer.session.owns(*receiver))
        {
            continue;
        }
        auto plain = peer.session.decrypt(bytes);
        if (!plain)
        {
            continue;
        }
        peer.endpoint = source;
        if (plain->empty() || plain->size() > mtu_)
        {
            return {};
        }
        const auto target = forward_(i, *plain);
        if (!target || *target >= peers_.size())
        {
            return {};
        }
        auto& other = peers_[*target];
        if (other.endpoint)
        {
            if (auto sealed = other.session.encrypt(*plain, mtu_))
            {
                return output{std::move(*sealed), *other.endpoint};
            }
        }
        return {};
    }
    return {};
}

pace::task<void> wireguard::run(pace::udp::socket socket)
{
    std::vector<std::byte> buffer(65536);
    const auto cancelled = co_await pace::this_task::cancellation();
    for (;;)
    {
        cancelled.throw_if_cancelled();
        pace::udp::datagram incoming;
        try
        {
            incoming = co_await socket.receive_from(buffer);
        }
        catch (const std::system_error& error)
        {
            if (error.code() == std::errc::connection_reset || error.code() == std::errc::connection_refused)
            {
                continue;
            }
            throw;
        }
        if (incoming.truncated || !incoming.sender.port)
        {
            continue;
        }
        auto reply = process(std::span(buffer).first(incoming.size), incoming.sender);
        if (reply)
        {
            // Unreachable or stale destinations affect only this packet.
            (void)co_await socket.send_to(pace::as_result, reply->payload, reply->destination);
        }
    }
}
} // namespace tau::edge::services::vpn
