#include <pace/net/tcp.hpp>
#include <pace/runtime/operation.hpp>

#ifdef __linux__
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#endif

#include <pace/runtime/this_context.hpp>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/detail/proxy_types.hpp>
#include <edge/core/outbound/anytls.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/version.hpp>
#include <tau/proxy/anytls/client.hpp>

namespace tau::edge
{
// An idle transport can serve either type of stream next. Track UoT activity
// on the datagram session, not on the TCP connection originally dialed for it.
struct anytls_load
{
    std::atomic<unsigned> tcp_connections{0};
    std::atomic<std::int64_t> udp_until{0};
    std::atomic<std::int64_t> open_gap{0};
    std::atomic<std::int64_t> next_open{0};

    static std::int64_t now()
    {
        const auto elapsed = std::chrono::steady_clock::now().time_since_epoch();
        return std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
    }

    // Give a burst of up to eight requests immediate admission. When recent UDP
    // shares a high-RTT path, spread further starts over the next few RTTs. An
    // idle or low-latency path has no admission delay. Never extend the horizon.
    std::chrono::milliseconds admission_delay()
    {
        const auto gap = open_gap.load(std::memory_order_relaxed);
        const auto until = udp_until.load(std::memory_order_relaxed);
        if (!gap || !until)
        {
            return {};
        }
        const auto time = now();
        if (time >= until)
        {
            return {};
        }
        auto next = next_open.load(std::memory_order_relaxed);
        for (;;)
        {
            const auto slot = std::clamp(next, time - 7 * gap, until);
            if (next_open.compare_exchange_weak(next, std::min(slot + gap, until), std::memory_order_relaxed))
            {
                return std::chrono::milliseconds(std::max<std::int64_t>(0, slot - time));
            }
        }
    }

    void datagram()
    {
        udp_until.store(now() + 500, std::memory_order_relaxed);
    }
};

namespace
{
#ifdef __linux__
class mixed_datagram final : public detail::from_proxy_datagram
{
public:
    mixed_datagram(std::unique_ptr<tau::proxy::datagram_session> inner, std::shared_ptr<anytls_load> load)
        : detail::from_proxy_datagram(std::move(inner))
        , load_(std::move(load))
    {
    }

    pace::task<void> send(const target& peer, std::span<const std::byte> payload) override
    {
        load_->datagram();
        return detail::from_proxy_datagram::send(peer, payload);
    }

private:
    std::shared_ptr<anytls_load> load_;
};

/// Apply backpressure only on direct TCP transports sharing a busy, delayed path.
/// The descriptor remains owned by PACE. Re-read it after each suspension.
class mixed_transport final : public stream
{
public:
    mixed_transport(std::unique_ptr<stream> inner, pace::tcp::stream& socket, std::shared_ptr<anytls_load> load)
        : inner_(std::move(inner))
        , socket_(socket)
        , load_(std::move(load))
    {
        ++load_->tcp_connections;
        // The SYN exchange provides a base RTT before bulk data fills the queue.
        tcp_info info{};
        socklen_t size = sizeof(info);
        if (::getsockopt(socket_.native_handle(), IPPROTO_TCP, TCP_INFO, &info, &size) == 0)
        {
            const auto gap = info.tcpi_rtt < 20000 ? 0U : std::min(25U, info.tcpi_rtt / 4000U);
            load_->open_gap.store(gap, std::memory_order_relaxed);
        }
    }

    ~mixed_transport() override
    {
        --load_->tcp_connections;
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        return inner_->read_some(buffer);
    }

    pace::task<void> shutdown_write() override
    {
        return inner_->shutdown_write();
    }

    void close() noexcept override
    {
        inner_->close();
    }

    pace::io_context& context() const noexcept override
    {
        return inner_->context();
    }

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        if (bytes.size() >= 4096 && load_->tcp_connections.load(std::memory_order_relaxed) >= 8)
        {
            // TIOCOUTQ includes both pending and unacknowledged data. Yield before
            // queuing another large TLS record. Bound the wait even if ACKs stall.
            const auto until = load_->udp_until.load(std::memory_order_relaxed);
            while (!bytes.empty() && anytls_load::now() < until && socket_.is_open())
            {
                const auto fd = socket_.native_handle();
                tcp_info info{};
                socklen_t size = sizeof(info);
                int pending = 0;
                if (::getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &size) != 0 || info.tcpi_rtt < 20000
                    || !info.tcpi_snd_mss || ::ioctl(fd, TIOCOUTQ, &pending) != 0 || pending < 0)
                {
                    break;
                }
                const auto budget = std::max<std::size_t>(4, info.tcpi_snd_cwnd / 2) * info.tcpi_snd_mss;
                if (static_cast<std::size_t>(pending) >= budget)
                {
                    co_await pace::sleep_for(std::chrono::milliseconds(10));
                    continue;
                }
                const auto chunk = bytes.first(std::min(bytes.size(), budget - pending));
                co_await inner_->write_all(chunk);
                bytes = bytes.subspan(chunk.size());
            }
        }
        if (!bytes.empty())
        {
            co_await inner_->write_all(bytes);
        }
    }

private:
    std::unique_ptr<stream> inner_;
    pace::tcp::stream& socket_;
    std::shared_ptr<anytls_load> load_;
};
#endif

pace::task<std::unique_ptr<tau::proxy::stream>> dial(
    outbound* detour,
    session_meta hop,
    [[maybe_unused]] std::shared_ptr<anytls_load> load
)
{
    auto transport = co_await detour->connect(hop);
#ifdef __linux__
    if (auto* native = dynamic_cast<stream_adapter<pace::tcp::stream>*>(transport.get()))
    {
        co_return std::make_unique<mixed_transport>(std::move(transport), native->get(), std::move(load));
    }
#endif
    co_return transport;
}

pace::task<std::unique_ptr<stream>> open_stream(
    tau::proxy::anytls::client& pool,
    tau::proxy::destination destination,
    std::chrono::milliseconds delay
)
{
    if (delay.count() > 0)
    {
        co_await pace::sleep_for(delay);
    }
    co_return co_await pool.connect(std::move(destination));
}

void check_destination(const session_meta& session, std::string_view tag)
{
    if (session.destination.host.empty() || session.destination.port == 0)
    {
        throw std::system_error(
            std::make_error_code(std::errc::invalid_argument),
            std::string(tag) + ": no destination"
        );
    }
}
} // namespace

anytls_outbound::anytls_outbound(std::string tag, anytls_options options, outbound* detour)
    : load_(std::make_shared<anytls_load>())
    , tag_(std::move(tag))
    , options_(std::move(options))
    , detour_(detour)
{
    if (tag_.empty())
    {
        throw std::invalid_argument("anytls outbound: empty tag");
    }
    if (options_.server.host.empty() || options_.server.port == 0)
    {
        throw std::invalid_argument("anytls outbound: server address and port are required");
    }
    if (options_.password.empty())
    {
        throw std::invalid_argument("anytls outbound: a password is required");
    }
    if (options_.connect_timeout <= std::chrono::milliseconds::zero())
    {
        throw std::invalid_argument("anytls outbound: connect_timeout must be positive");
    }
    static_cast<void>(detail::to_destination(options_.server)); // a valid host
    if (options_.client_name.empty())
    {
        options_.client_name = std::string(product) + "/" + std::string(version);
    }
    // Check roots once when constructing the pipeline. All workers share the same immutable store.
    trust_ = detail::make_client_tls_config(options_.tls).trust;
    if (!options_.tls.certificate_path.empty() && !trust_)
    {
        throw std::invalid_argument("anytls outbound: empty CA file");
    }
    if (!detour_)
    {
        own_detour_ = std::make_unique<direct_outbound>(tag_ + "/direct");
        detour_ = own_detour_.get();
    }
}

anytls_outbound::~anytls_outbound() = default;

bool anytls_outbound::try_retire() noexcept
{
    return clients_.try_retire();
}

std::string_view anytls_outbound::tag() const noexcept
{
    return tag_;
}

tau::proxy::anytls::client& anytls_outbound::client()
{
    auto& io = pace::this_context();
    if (auto* existing = clients_.find(io))
    {
        return *existing;
    }
    tau::proxy::anytls::client_options settings;
    settings.password = options_.password;
    settings.server = detail::to_destination(options_.server);
    // Each new session reaches the server through the detour; its log lines carry this outbound's tag.
    settings.dial = [detour = detour_, server = options_.server, tag = tag_, load = load_]()
    {
        session_meta hop{
            .id = next_session_id(),
            .inbound_tag = tag,
            .inbound_type = {},
            .transport = network::tcp,
            .source = {},
            .destination = server,
            .user = {},
        };
        return dial(detour, std::move(hop), load);
    };
    settings.tls.enabled = true;
    settings.tls.server_name = options_.tls.server_name;
    settings.tls.alpn = options_.tls.alpn;
    settings.tls.insecure = options_.tls.insecure;
    settings.tls.config.trust = trust_;
    settings.client_name = options_.client_name;
    settings.idle_session_check_interval = options_.idle_session_check_interval;
    settings.idle_session_timeout = options_.idle_session_timeout;
    settings.min_idle_sessions = options_.min_idle_sessions;
    return clients_.insert(io, std::make_unique<tau::proxy::anytls::client>(io, std::move(settings)));
}

pace::task<std::unique_ptr<stream>> anytls_outbound::connect(const session_meta& session)
{
    check_destination(session, tag_);
    auto destination = detail::to_destination(session.destination);
    auto& pool = client();
    auto opened = co_await pace::with_deadline(
        pace::deadline::after(options_.connect_timeout),
        open_stream(pool, std::move(destination), load_->admission_delay())
    );
    co_return opened;
}

pace::task<std::unique_ptr<datagram_session>> anytls_outbound::open_datagram(const session_meta& session)
{
    check_destination(session, tag_);
    auto destination = detail::to_destination(session.destination);
    // Take an idle TLS session before dialing. A second pool makes a cold TLS
    // handshake compete with bulk downloads even when warm transports exist.
    auto& pool = client();
#ifdef __linux__
    load_->datagram();
#endif
    auto opened = co_await pace::with_deadline(
        pace::deadline::after(options_.connect_timeout),
        pool.open_datagram(std::move(destination))
    );
#ifdef __linux__
    co_return std::make_unique<mixed_datagram>(std::move(opened), load_);
#else
    co_return std::make_unique<detail::from_proxy_datagram>(std::move(opened));
#endif
}
} // namespace tau::edge
