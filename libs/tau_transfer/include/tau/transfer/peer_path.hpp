#pragma once

#include <pace/p2p.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/task_group.hpp>

#include <algorithm>
#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

#include <tau/transfer/datagram.hpp>

namespace tau::transfer
{
enum class peer_route
{
    direct,
    turn,
    relay
};

/// One local generation. Signal local over an authenticated channel and consume the same sockets.
/// If abandoning a prepared TURN offer, await turn->release() before discarding it.
struct peer_offer
{
    pace::udp::socket socket;
    pace::p2p::description local;
    std::optional<pace::p2p::turn_allocation> turn;

    static pace::task<peer_offer> gather(
        pace::udp::socket socket,
        std::vector<pace::udp::endpoint> stun = {},
        std::optional<pace::p2p::turn_server> turn = {}
    )
    {
        auto local = co_await pace::p2p::gather(socket, std::move(stun));
        if (!turn)
        {
            co_return peer_offer{std::move(socket), std::move(local), {}};
        }
        auto bind = socket.local_endpoint();
        bind.port = 0;
        auto allocation =
            co_await pace::p2p::allocate_turn(pace::udp::socket(socket.context(), bind), std::move(*turn));
        local = pace::p2p::with_relay(std::move(local), allocation);
        co_return peer_offer{std::move(socket), std::move(local), std::move(allocation)};
    }
};

/// From authenticated signaling. The application grants a short-lived set of concrete endpoints
/// for this peer, independently of the description supplied by the other side.
struct peer_grant
{
    pace::p2p::description remote;
    std::vector<pace::udp::endpoint> allowed;
    pace::deadline expires;
    pace::p2p::ice_role role = pace::p2p::ice_role::controlled;
    pace::p2p::ice_options options{};

    [[nodiscard]] bool permits(const pace::udp::endpoint& peer) const
    {
        return !peer.scope_id && permits(peer.address, peer.port);
    }

    [[nodiscard]] bool permits(const pace::p2p::candidate& candidate) const
    {
        return permits(candidate.address, candidate.port);
    }

private:
    [[nodiscard]] bool permits(const std::string& address, std::uint16_t port) const
    {
        return std::ranges::any_of(
            allowed,
            [&](const auto& entry)
            { return !entry.scope_id && entry.port && entry.port == port && entry.address == address; }
        );
    }
};

/// One logical peer for encrypted datagrams (e.g. QUIC). ICE consent does not encrypt payloads.
/// Keep the task group alive until close. A new signaling grant is required for every restart.
template <class Peer>
class peer_path final : public datagram_session<Peer>
{
    using session = pace::p2p::udp_session;
    using base = datagram_session<Peer>;
    using received = typename base::received;

public:
    using relay_factory = std::function<pace::task<std::unique_ptr<base>>(const Peer&)>;

    static pace::task<std::unique_ptr<peer_path>> open(
        pace::task_group& group,
        Peer peer,
        peer_offer offer,
        peer_grant grant,
        relay_factory fallback = {}
    )
    {
        auto path = std::unique_ptr<peer_path>(new peer_path(std::move(peer)));
        const auto expires = grant.expires;
        auto selected = co_await nominate(std::move(offer), std::move(grant), static_cast<bool>(fallback));
        if (selected)
        {
            path->ice_ = std::make_shared<session>(std::move(*selected));
            (void)group.spawn(run(path->ice_));
        }
        else
        {
            auto relay = co_await pace::with_deadline(expires, fallback(path->peer_));
            if (!relay || &relay->context() != &path->io_)
            {
                if (relay)
                {
                    relay->close();
                }
                throw std::invalid_argument("expected a relay on the peer context");
            }
            path->relay_ = std::move(relay);
        }
        co_return path;
    }

    [[nodiscard]] peer_route route() const noexcept
    {
        if (relay_)
        {
            return peer_route::relay;
        }
        const auto& pair = ice_->pair();
        return pair.local.type == "relay" || pair.remote.type == "relay" ? peer_route::turn : peer_route::direct;
    }

    /// Preserve the current connection on failed negotiation. An application relay needs a new open().
    pace::task<void> restart(peer_offer offer, peer_grant grant)
    {
        if (!ice_ || closed_)
        {
            if (offer.turn)
            {
                co_await offer.turn->release();
            }
            throw std::logic_error("restart requires a live ICE path");
        }
        auto next = co_await nominate(std::move(offer), std::move(grant), false);
        co_await ice_->restart(std::move(*next));
    }

    pace::task<void> send(const Peer& peer, std::span<const std::byte> payload) override
    {
        check_open();
        if (peer != peer_)
        {
            throw std::system_error(std::make_error_code(std::errc::permission_denied));
        }
        if (relay_)
        {
            co_await relay_->send(peer_, payload);
        }
        else
        {
            co_await ice_->send(payload);
        }
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        check_open();
        if (relay_)
        {
            for (;;)
            {
                auto packet = co_await relay_->receive(buffer);
                check_open();
                if (packet.peer == peer_)
                {
                    co_return packet;
                }
            }
        }
        auto packet = co_await ice_->receive();
        check_open();
        if (!packet)
        {
            throw std::system_error(std::make_error_code(std::errc::operation_canceled));
        }
        const auto size = std::min(buffer.size(), packet->size());
        std::copy_n(packet->begin(), size, buffer.begin());
        co_return received{size, peer_};
    }

    /// Prefer graceful shutdown when possible so PACE can release any TURN allocation.
    pace::task<void> shutdown()
    {
        if (!ice_)
        {
            close();
            co_return;
        }
        if (!std::exchange(closed_, true))
        {
            co_await ice_->shutdown();
        }
    }

    void close() noexcept override
    {
        if (std::exchange(closed_, true))
        {
            return;
        }
        if (relay_)
        {
            relay_->close();
        }
        if (ice_)
        {
            ice_->close();
        }
    }

    ~peer_path() override
    {
        close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return io_;
    }

private:
    explicit peer_path(Peer peer)
        : peer_(std::move(peer))
        , io_(pace::this_context())
    {
    }

    // The group can outlive the user-facing handle while the socket reader unwinds.
    static pace::task<void> run(std::shared_ptr<session> ice)
    {
        co_await ice->run();
    }

    void check_open() const
    {
        if (closed_)
        {
            throw std::system_error(std::make_error_code(std::errc::operation_canceled));
        }
    }

    static pace::task<std::optional<session>> nominate(peer_offer offer, peer_grant grant, bool fallback)
    {
        const auto& candidates = grant.remote.candidates;
        if (grant.expires.time() == pace::deadline::clock::time_point::max() || grant.expires.expired()
            || candidates.empty() || candidates.size() > 64 || grant.allowed.size() > 64
            || !std::ranges::all_of(candidates, [&](const auto& c) { return grant.permits(c); }))
        {
            if (offer.turn)
            {
                co_await offer.turn->release();
            }
            throw std::system_error(std::make_error_code(std::errc::permission_denied), "unapproved peer offer");
        }
        const auto parent = co_await pace::this_task::cancellation();
        std::optional<session> selected;
        try
        {
            // This callback only runs during nomination. Keep the grant in this coroutine through the await.
            pace::p2p::endpoint_policy allow = [&grant](const pace::udp::endpoint& endpoint)
            { return grant.permits(endpoint); };
            auto attempt = offer.turn ? pace::p2p::open_ice(
                                            std::move(offer.socket),
                                            std::move(offer.local),
                                            std::move(*offer.turn),
                                            std::move(grant.remote),
                                            grant.role,
                                            grant.options,
                                            allow
                                        )
                                      : pace::p2p::open_udp(
                                            std::move(offer.socket),
                                            std::move(offer.local),
                                            std::move(grant.remote),
                                            grant.role,
                                            grant.options.timeout,
                                            allow
                                        );
            selected.emplace(co_await pace::with_deadline(grant.expires, std::move(attempt)));
        }
        catch (const std::system_error& error)
        {
            parent.throw_if_cancelled();
            if (!fallback || error.code() != std::errc::timed_out || grant.expires.expired())
            {
                throw;
            }
            co_return std::nullopt;
        }
        // Recheck the deadline and the final pair before exposing the path.
        if (grant.expires.expired() || !grant.permits(selected->pair().remote))
        {
            co_await selected->shutdown();
            throw std::system_error(std::make_error_code(std::errc::permission_denied), "unapproved selected peer");
        }
        co_return selected;
    }

    Peer peer_;
    pace::io_context& io_;
    std::shared_ptr<session> ice_;
    std::unique_ptr<base> relay_;
    bool closed_ = false;
};
} // namespace tau::transfer
