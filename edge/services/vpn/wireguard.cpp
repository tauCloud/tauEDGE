#include <pace/crypto/primitives.hpp>
#include <pace/runtime/sync.hpp>
#include <pace/runtime/task_group.hpp>
#include <pace/runtime/this_context.hpp>

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/tun/tun_inbound.hpp>
#include <edge/services/vpn/wireguard.hpp>

namespace tau::edge::services::vpn
{
// One independent flow table per authenticated device, even when virtual addresses overlap.
// Everything runs on the listener context. A key change detaches both queues synchronously,
// then joins the old flows before a fresh stack accepts packets for that device.
struct wireguard::egress final
    : session_handler
    , tun::packet_sink
{
    std::string tag, user;
    filter permitted;
    std::size_t index;
    session_handler* router = nullptr;
    tun::memory_packet_io* port = nullptr;
    tun::tun_inbound* active = nullptr;
    wg::packet pending;

    void reset() noexcept
    {
        port = nullptr;
        if (active)
        {
            active->stop();
        }
    }

    void submit(std::span<const std::byte> packet)
    {
        if (port && permitted(index, packet, false))
        {
            (void)port->write_batch(std::span(&packet, 1));
        }
    }

    pace::task<void> handle_stream(session_meta meta, std::unique_ptr<stream> client) override
    {
        meta.inbound_type = "wireguard";
        meta.user = user;
        meta.fixed_destination = true;
        return router->handle_stream(std::move(meta), std::move(client));
    }

    pace::task<void> handle_datagram(session_meta meta, std::unique_ptr<datagram_session> client) override
    {
        meta.inbound_type = "wireguard";
        meta.user = user;
        return router->handle_datagram(std::move(meta), std::move(client));
    }

    void on_packet(std::span<const std::byte> packet) override
    {
        pending.assign(packet.begin(), packet.end());
    }

    pace::task<void> drain(wireguard& owner, pace::udp::socket& socket, pace::async_mutex& writing)
    {
        while (port)
        {
            co_await port->wait_readable();
            const auto guard = co_await writing.scoped_lock();
            if (!port || !port->read_batch(*this, 1).value() || !permitted(index, pending, true))
            {
                continue;
            }
            auto& peer = owner.peers_[index];
            if (!peer.endpoint)
            {
                continue;
            }
            if (auto sealed = peer.session.encrypt(pending, owner.mtu_))
            {
                auto destination = *peer.endpoint;
                (void)co_await socket.send_to(pace::as_result, *sealed, destination);
            }
        }
    }

    pace::task<void> run(wireguard& owner, pace::udp::socket& socket, pace::async_mutex& writing)
    {
        tau::tun::stack_config config;
        config.mtu = static_cast<std::uint16_t>(owner.mtu_);
        config.tcp.max_connections = 128;
        config.tcp.receive_buffer = config.tcp.send_buffer = 65536;
        config.udp.max_sessions = 128;
        const auto cancelled = co_await pace::this_task::cancellation();
        for (;;)
        {
            cancelled.throw_if_cancelled();
            tun::memory_link link(socket.context(), config.mtu, 128);
            tun::tun_inbound
                engine(link.first(), tag, config, *this, {.defer_tcp_accept = true, .udp_queue_limit = 32});

            struct detach
            {
                egress& exit;

                ~detach()
                {
                    exit.active = nullptr;
                    exit.port = nullptr;
                }
            } guard{*this};

            port = &link.second();
            active = &engine;
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(drain(owner, socket, writing));
                    co_await engine.run();
                    group.cancel();
                }
            );
        }
    }
};

void wireguard::enable_egress(std::string tag, std::string user, filter permitted)
{
    if (peers_.empty() || !permitted || tag.empty() || user.empty())
    {
        throw std::invalid_argument("WireGuard egress requires a port, identity and route filter");
    }
    auto exit = std::make_unique<egress>();
    exit->tag = std::move(tag);
    exit->user = std::move(user);
    exit->permitted = std::move(permitted);
    exit->index = peers_.size() - 1;
    exits_.emplace(peers_.size() - 1, std::move(exit));
}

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
            else if (auto found = exits_.find(i); found != exits_.end())
            {
                found->second->reset();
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
        if (!target)
        {
            if (auto found = exits_.find(i); found != exits_.end())
            {
                found->second->submit(*plain);
            }
            return {};
        }
        if (*target >= peers_.size())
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

pace::task<void> wireguard::run(pace::udp::socket socket, session_handler* handler)
{
    pace::async_mutex writing(socket.context());
    co_await pace::with_task_group(
        [&](pace::task_group& group) -> pace::task<void>
        {
            for (auto& [index, exit] : exits_)
            {
                if (!handler)
                {
                    throw std::logic_error("missing WireGuard egress handler");
                }
                exit->router = handler;
                (void)group.spawn(exit->run(*this, socket, writing));
            }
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
                    const auto guard = co_await writing.scoped_lock();
                    // Unreachable or stale destinations affect only this packet.
                    (void)co_await socket.send_to(pace::as_result, reply->payload, reply->destination);
                }
            }
        }
    );
}
} // namespace tau::edge::services::vpn
