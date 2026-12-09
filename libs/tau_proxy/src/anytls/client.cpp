#include <pace/net/tcp.hpp>
#include "buffers.hpp"
#include "session.hpp"
#include "uot_session.hpp"

#include <algorithm>
#include <list>
#include <stdexcept>

#include <tau/proxy/anytls/client.hpp>
#include <tau/proxy/anytls/padding.hpp>
#include <tau/proxy/anytls/protocol.hpp>

namespace tau::proxy::anytls
{
namespace
{
using namespace std::chrono_literals;

// sing-anytls: intervals of at most 5 s select the 30 s defaults.
std::chrono::milliseconds idle_interval(std::chrono::milliseconds value)
{
    return value <= 5s ? std::chrono::milliseconds(30s) : value;
}

pace::task<std::unique_ptr<stream>> dial_tcp(destination server)
{
    if (const auto* name = std::get_if<std::string>(&server.host))
    {
        auto connection = co_await pace::tcp::connect(*name, server.port);
        co_return make_stream(std::move(connection));
    }
    pace::tcp::endpoint endpoint;
    endpoint.address = format_host(server.host);
    endpoint.port = server.port;
    auto connection = co_await pace::tcp::connect(endpoint);
    co_return make_stream(std::move(connection));
}
} // namespace

struct client::pool
    : detail::session_owner
    , std::enable_shared_from_this<pool>
{
    pool(pace::io_context& context, client_options settings)
        : io(context)
        , options(std::move(settings))
        , password(hash_password(options.password))
        , padding(
              std::make_shared<detail::padding_holder>(
                  std::make_shared<const padding_scheme>(padding_scheme::standard())
              )
          )
        , check_interval(idle_interval(options.idle_session_check_interval))
        , idle_timeout(idle_interval(options.idle_session_timeout))
    {
        if (!options.dial && options.server.port == 0)
        {
            throw std::invalid_argument("anytls: the client needs a server address or a dial function");
        }
        if (options.tls.enabled)
        {
            tls = std::move(options.tls.config);
            if (!options.tls.alpn.empty())
            {
                tls.alpn = options.tls.alpn;
            }
            if (options.tls.insecure)
            {
                tls.insecure_skip_verify = true;
            }
            if (!options.tls.ca_pem.empty())
            {
                pace::tls::load_verify_pem(tls, options.tls.ca_pem);
            }
            if (options.tls.certificate_pin)
            {
                tls.certificate_pin = options.tls.certificate_pin;
            }
            peer_name = options.tls.server_name;
            if (peer_name.empty() && options.server.port != 0)
            {
                peer_name = format_host(options.server.host);
            }
            if (peer_name.empty())
            {
                throw std::invalid_argument("anytls: TLS needs a server name (tls.server_name or server)");
            }
        }
    }

    void stream_finished(detail::session& finished) override
    {
        if (closed || finished.closed())
        {
            return;
        }
        if (options.disable_reuse)
        {
            if (finished.stream_count() == 0)
            {
                finished.close();
            }
            return;
        }
        if (!finished.idle)
        {
            finished.idle = true;
            finished.idle_since = std::chrono::steady_clock::now();
            idle.push_front(finished.shared_from_this());
            arm_cleanup();
        }
    }

    void session_closed(detail::session& ended) override
    {
        if (ended.idle)
        {
            ended.idle = false;
            idle.remove_if([&](const auto& entry) { return entry.get() == &ended; });
        }
        std::erase_if(sessions, [&](const auto& entry) { return entry.get() == &ended; });
    }

    std::shared_ptr<detail::session> take_idle()
    {
        while (!idle.empty())
        {
            auto newest = std::move(idle.front());
            idle.pop_front();
            newest->idle = false;
            if (!newest->closed())
            {
                return newest;
            }
        }
        return nullptr;
    }

    void arm_cleanup()
    {
        if (cleanup_armed)
        {
            return;
        }
        try
        {
            cleanup_timer = io.call_after(
                check_interval,
                [weak = weak_from_this()]
                {
                    if (auto self = weak.lock())
                    {
                        self->cleanup_armed = false;
                        self->cleanup();
                    }
                }
            );
            cleanup_armed = true;
        }
        catch (...)
        {
        }
    }

    // sing-anytls cleanupIdleSessions: from the oldest idle session, close those idle for longer than the timeout
    // that carry no stream, while more than min_idle_sessions are idle.
    void cleanup()
    {
        if (closed)
        {
            return;
        }
        const auto expired = std::chrono::steady_clock::now() - idle_timeout;
        std::vector<std::shared_ptr<detail::session>> closing;
        for (auto entry = idle.end(); entry != idle.begin() && idle.size() > options.min_idle_sessions;)
        {
            --entry;
            auto& candidate = *entry;
            if (!(candidate->idle_since < expired))
            {
                break;
            }
            if (candidate->stream_count() > 0)
            {
                continue;
            }
            candidate->idle = false;
            closing.push_back(std::move(candidate));
            entry = idle.erase(entry);
        }
        if (!idle.empty())
        {
            arm_cleanup();
        }
        for (auto& session : closing)
        {
            session->close();
        }
    }

    pace::task<std::shared_ptr<detail::session>> create_session()
    {
        std::unique_ptr<stream> transport;
        if (options.dial)
        {
            transport = co_await options.dial();
        }
        else
        {
            transport = co_await dial_tcp(options.server);
        }
        if (options.tls.enabled)
        {
            pace::tls::stream secured(detail::owned_stream(std::move(transport)), tls, {}, pace::tls::role::client);
            co_await secured.handshake(peer_name);
            transport = make_stream(std::move(secured));
        }
        const auto scheme = padding->load();
        std::vector<std::byte> request;
        encode_auth_request(request, password, scheme->handshake_padding());
        co_await transport->write_all(request);
        if (closed)
        {
            throw std::system_error(std::make_error_code(std::errc::operation_canceled), "anytls: client closed");
        }
        detail::frame_reader reader(*transport);
        detail::session::config config;
        config.side = detail::session::role::client;
        config.padding = padding;
        config.owner = std::weak_ptr<detail::session_owner>(shared_from_this());
        config.receive_limit = options.stream_receive_buffer;
        config.client_name = options.client_name;
        config.heartbeat = options.heartbeat_interval;
        auto created = std::make_shared<detail::session>(std::move(config), std::move(transport), std::move(reader));
        sessions.push_back(created);
        created->start();
        co_return created;
    }

    void close_sessions(bool only_idle) noexcept
    {
        std::vector<std::shared_ptr<detail::session>> closing;
        if (only_idle)
        {
            for (auto entry = idle.begin(); entry != idle.end();)
            {
                if ((*entry)->stream_count() == 0)
                {
                    (*entry)->idle = false;
                    closing.push_back(std::move(*entry));
                    entry = idle.erase(entry);
                }
                else
                {
                    ++entry;
                }
            }
        }
        else
        {
            closing = sessions;
        }
        for (auto& session : closing)
        {
            session->close();
        }
    }

    pace::io_context& io;
    client_options options;
    std::array<std::byte, password_hash_size> password;
    std::shared_ptr<detail::padding_holder> padding;
    std::chrono::milliseconds check_interval;
    std::chrono::milliseconds idle_timeout;
    pace::tls::config tls;
    std::string peer_name;
    std::vector<std::shared_ptr<detail::session>> sessions;
    std::list<std::shared_ptr<detail::session>> idle; ///< Newest first.
    pace::io_context::timer_handle cleanup_timer;
    bool cleanup_armed = false;
    bool closed = false;
};

client::client(pace::io_context& io, client_options options)
    : pool_(std::make_shared<pool>(io, std::move(options)))
{
}

client::~client()
{
    pool_->closed = true;
    pool_->cleanup_timer.cancel();
    pool_->close_sessions(false);
}

pace::task<std::unique_ptr<stream>> client::connect(destination target)
{
    auto owner = pool_;
    if (pace::io_context::current() != &owner->io)
    {
        throw std::logic_error("anytls: client used outside its io_context");
    }
    if (const auto* name = std::get_if<std::string>(&target.host); name && (name->empty() || name->size() > 255))
    {
        throw std::invalid_argument("anytls: destination domain must be 1..255 bytes");
    }
    for (int attempt = 0;; ++attempt)
    {
        auto chosen = owner->take_idle();
        const bool reused = chosen != nullptr;
        if (!reused)
        {
            chosen = co_await owner->create_session();
        }
        std::shared_ptr<detail::stream_state> state;
        bool failed = false;
        try
        {
            state = chosen->open_stream();
            co_await chosen->write_request(*state, target);
        }
        catch (const std::system_error&)
        {
            // A reused session may have died while idle: retry once on a new one.
            if (!reused || attempt > 0)
            {
                throw;
            }
            failed = true;
        }
        if (failed)
        {
            chosen->close();
            continue;
        }
        co_return std::make_unique<detail::mux_stream>(std::move(chosen), std::move(state));
    }
}

pace::task<std::unique_ptr<datagram_session>> client::open_datagram(destination initial)
{
    auto carrier = co_await connect(destination{std::string(uot_magic_address), 0});
    co_return co_await detail::uot_session::open(std::move(carrier), false, std::move(initial));
}

pace::task<std::unique_ptr<datagram_session>> client::open_connected_datagram(destination target)
{
    auto carrier = co_await connect(destination{std::string(uot_magic_address), 0});
    co_return co_await detail::uot_session::open(std::move(carrier), true, std::move(target));
}

void client::close_all_sessions() noexcept
{
    pool_->close_sessions(false);
}

void client::close_idle_sessions() noexcept
{
    pool_->close_sessions(true);
}

std::size_t client::session_count() const noexcept
{
    return pool_->sessions.size();
}

std::size_t client::idle_session_count() const noexcept
{
    return pool_->idle.size();
}

std::string client::padding_md5() const
{
    return pool_->padding->load()->md5();
}
} // namespace tau::proxy::anytls
