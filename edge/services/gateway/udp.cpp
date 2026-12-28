#include <pace/net/udp.hpp>
#include <pace/runtime/cancellation.hpp>
#include <pace/runtime/channel.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/sync.hpp>
#include <pace/runtime/task_group.hpp>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <map>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

#include <edge/core/detail/address.hpp>
#include <edge/core/detail/session_text.hpp>
#include <edge/core/log.hpp>
#include <edge/services/gateway/forwarder.hpp>
#include <edge/services/gateway/udp.hpp>

namespace tau::edge::services::gateway
{
namespace
{
constexpr std::size_t max_packets = 32;
constexpr std::size_t max_queued_bytes = 65536;
// An outbound TCP + TLS handshake can take several RTTs before the first read.
// Lend at most 1 MiB of extra payload per listener, never per connected client.
constexpr std::size_t startup_slots = 32;
constexpr std::size_t startup_packets = 64;
constexpr std::size_t startup_bytes = max_queued_bytes + 32768;

[[noreturn]] void throw_canceled()
{
    throw std::system_error(std::make_error_code(std::errc::operation_canceled));
}

struct endpoint_less
{
    bool operator()(const pace::udp::endpoint& left, const pace::udp::endpoint& right) const noexcept
    {
        return std::tie(left.address, left.port, left.scope_id) < std::tie(right.address, right.port, right.scope_id);
    }
};

struct association
{
    association(pace::io_context& io, const target& peer)
        : destination(peer)
        , numeric(detail::is_numeric_host(peer.host))
        , inbox(io, startup_packets)
    {
    }

    [[nodiscard]] bool enqueue(std::span<const std::byte> payload, std::size_t& available)
    {
        const auto next = queued + payload.size();
        const bool extra = next > max_queued_bytes || inbox.size() >= max_packets;
        if (next > startup_bytes || inbox.size() >= startup_packets
            || (extra && (reading || (!borrowed && available == 0))))
        {
            return false;
        }
        if (inbox.try_send(std::vector<std::byte>(payload.begin(), payload.end())) == pace::send_status::sent)
        {
            if (extra && !borrowed)
            {
                --available;
                borrowed = true;
            }
            queued = next;
            return true;
        }
        return false;
    }

    void release_slot(std::size_t& available)
    {
        if (std::exchange(borrowed, false))
        {
            ++available;
        }
    }

    void consumed(std::size_t size, std::size_t& available)
    {
        reading = true;
        queued -= size;
        if (queued <= max_queued_bytes && inbox.size() <= max_packets)
        {
            release_slot(available);
        }
    }

    [[nodiscard]] bool accepts(const target& peer) const
    {
        if (peer.port != destination.port)
        {
            return false;
        }
        if (peer.host == destination.host)
        {
            return true;
        }
        // Only the outbound can check which IP it selected when it resolved a name.
        return numeric ? detail::same_host(peer.host, destination.host) : detail::is_numeric_host(peer.host);
    }

    const target destination;
    const bool numeric;
    pace::channel<std::vector<std::byte>> inbox;
    std::size_t queued = 0;
    bool reading = false;
    bool borrowed = false;
};

/// Serialize all replies on the shared UDP socket. Each sender borrows its own relay buffer.
struct shared_socket
{
    shared_socket(pace::io_context& io, pace::tcp::endpoint listen, bool dual_stack)
        : socket(
              io,
              {std::move(listen.address), listen.port, listen.family, listen.scope_id},
              {.ipv6_only = !dual_stack}
          )
        , writing(io)
    {
    }

    pace::udp::socket socket;
    pace::async_mutex writing;
    std::size_t available = startup_slots;
};

class udp_session final : public datagram_session
{
public:
    udp_session(std::shared_ptr<shared_socket> listener, pace::udp::endpoint client, std::shared_ptr<association> state)
        : listener_(std::move(listener))
        , client_(std::move(client))
        , state_(std::move(state))
    {
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        auto payload = co_await state_->inbox.receive();
        if (!payload || state_->inbox.closed())
        {
            throw_canceled();
        }
        state_->consumed(payload->size(), listener_->available);
        const auto size = std::min(buffer.size(), payload->size());
        std::copy_n(payload->begin(), size, buffer.begin());
        co_return received{size, state_->destination};
    }

    pace::task<void> send(const target& peer, std::span<const std::byte> payload) override
    {
        if (state_->inbox.closed())
        {
            throw_canceled();
        }
        if (!state_->accepts(peer))
        {
            co_return;
        }
        const auto guard = co_await listener_->writing.scoped_lock();
        std::error_code failure;
        try
        {
            if (!state_->inbox.closed())
            {
                co_await listener_->socket.send_to(payload, client_);
            }
        }
        catch (const std::system_error& error)
        {
            failure = error.code();
        }
        if (state_->inbox.closed())
        {
            throw_canceled();
        }
        if (detail::is_cancellation(failure))
        {
            throw std::system_error(failure, "UDP gateway send");
        }
        if (failure)
        {
            log::debug("gateway: UDP reply dropped: {}", failure.message());
        }
    }

    void close() noexcept override
    {
        state_->inbox.close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return listener_->socket.context();
    }

private:
    std::shared_ptr<shared_socket> listener_;
    pace::udp::endpoint client_;
    std::shared_ptr<association> state_;
};

class udp_listener final
    : public inbound
    , public forwarder
    , public udp_metrics
{
public:
    udp_listener(
        pace::io_context& io,
        std::string tag,
        pace::tcp::endpoint listen,
        pool_ptr pool,
        session_handler& handler,
        std::size_t max_clients,
        bool dual_stack
    )
        : tag_(std::move(tag))
        , handler_(handler)
        , max_clients_(max_clients)
        , listener_(std::make_shared<shared_socket>(io, std::move(listen), dual_stack))
    {
        set_upstream(std::move(pool));
    }

    [[nodiscard]] udp_status status() const noexcept override
    {
        auto result = counters_;
        result.active_clients = clients_.size();
        return result;
    }

    void set_upstream(pool_ptr pool) override
    {
        if (!pool)
        {
            throw std::invalid_argument("gateway: missing upstream");
        }
        pool_ = std::move(pool);
    }

    [[nodiscard]] const std::string& tag() const noexcept override
    {
        return tag_;
    }

    [[nodiscard]] target bound_address() const override
    {
        auto local = listener_->socket.local_endpoint();
        return {detail::unmap_ipv4(std::move(local.address)), local.port};
    }

    void stop() noexcept override
    {
        stopped_.store(true, std::memory_order_relaxed);
        stop_source_.request_cancellation();
    }

    pace::task<void> run() override
    {
        if (std::exchange(ran_, true))
        {
            throw std::logic_error("UDP gateway: run() runs once");
        }

        struct cleanup
        {
            udp_listener& owner;

            ~cleanup()
            {
                owner.clients_.clear();
                owner.listener_->socket.close();
            }
        } on_exit{*this};

        if (stopped_.load(std::memory_order_relaxed))
        {
            co_return;
        }
        try
        {
            co_await pace::with_cancellation(
                stop_source_.token(),
                [this] { return pace::with_task_group([this](pace::task_group& group) { return listen(group); }); }
            );
        }
        catch (const std::system_error& error)
        {
            if (error.code() != std::errc::operation_canceled || !stopped_.load(std::memory_order_relaxed))
            {
                throw;
            }
        }
    }

private:
    using clients = std::map<pace::udp::endpoint, std::shared_ptr<association>, endpoint_less>;

    bool enqueue(association& client, std::span<const std::byte> payload)
    {
        if (client.enqueue(payload, listener_->available))
        {
            return true;
        }
        ++counters_.dropped_packets;
        ++counters_.queue_drops;
        return false;
    }

    pace::task<void> listen(pace::task_group& group)
    {
        auto& socket = listener_->socket;
        std::vector<std::byte> buffer(65536);
        while (true)
        {
            pace::udp::datagram packet;
            try
            {
                packet = co_await socket.receive_from(buffer);
            }
            catch (const std::system_error& error)
            {
                if (error.code() == std::errc::connection_reset || error.code() == std::errc::connection_refused)
                {
                    continue; // A previous reply's ICMP port unreachable on Windows.
                }
                throw;
            }
            ++counters_.received_packets;
            if (packet.truncated || packet.sender.port == 0)
            {
                ++counters_.dropped_packets;
                continue;
            }
            const auto payload = std::span<const std::byte>(buffer).first(packet.size);
            if (const auto client = clients_.find(packet.sender); client != clients_.end())
            {
                enqueue(*client->second, payload);
                continue;
            }
            if (clients_.size() >= max_clients_)
            {
                ++counters_.dropped_packets;
                ++counters_.client_limit_drops;
                continue;
            }
            const auto destination = pool_->select();
            if (!destination)
            {
                ++counters_.dropped_packets;
                continue;
            }
            auto state = std::make_shared<association>(socket.context(), *destination);
            if (!enqueue(*state, payload))
            {
                continue;
            }
            auto client = clients_.emplace(std::move(packet.sender), std::move(state)).first;
            (void)group.spawn(serve(client));
        }
    }

    /// Each handler owns its map entry until it finishes, including on relay idle expiry and cancellation.
    pace::task<void> serve(clients::iterator client)
    {
        const auto& [sender, state] = *client;
        try
        {
            session_meta meta{
                .id = next_session_id(),
                .inbound_tag = tag_,
                .inbound_type = "udp",
                .transport = network::udp,
                .source = {detail::unmap_ipv4(sender.address), sender.port},
                .destination = state->destination,
                .fixed_destination = true,
            };
            co_await handler_.handle_datagram(std::move(meta), std::make_unique<udp_session>(listener_, sender, state));
        }
        catch (const std::system_error& error)
        {
            if (!detail::is_cancellation(error.code()))
            {
                log::debug("{}: UDP session ended: {}", tag_, error.what());
            }
        }
        catch (const std::exception& error)
        {
            log::debug("{}: UDP session ended: {}", tag_, error.what());
        }
        state->inbox.close();
        state->release_slot(listener_->available);
        clients_.erase(client);
    }

    std::string tag_;
    pool_ptr pool_;
    session_handler& handler_;
    const std::size_t max_clients_;
    udp_status counters_;
    std::shared_ptr<shared_socket> listener_;
    clients clients_;
    pace::cancellation_source stop_source_;
    std::atomic<bool> stopped_{false};
    bool ran_ = false;
};
} // namespace

std::unique_ptr<inbound> make_udp(
    pace::io_context& io,
    std::string tag,
    pace::tcp::endpoint listen,
    pool_ptr pool,
    session_handler& handler,
    std::size_t max_clients,
    bool dual_stack
)
{
    if (max_clients == 0)
    {
        throw std::invalid_argument("gateway: UDP max_clients must be positive");
    }
    return std::make_unique<
        udp_listener>(io, std::move(tag), std::move(listen), std::move(pool), handler, max_clients, dual_stack);
}
} // namespace tau::edge::services::gateway
