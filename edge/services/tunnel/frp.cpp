#include <pace/net/relay.hpp>
#include <pace/net/stream_io.hpp>
#include <pace/net/udp.hpp>
#include <pace/runtime/channel.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/sync.hpp>
#include <pace/runtime/task_group.hpp>
#include <pace/tls.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <format>
#include <list>
#include <map>
#include <memory>
#include <system_error>
#include <utility>

#include <edge/core/detail/publishing.hpp>
#include <edge/core/log.hpp>
#include <edge/services/tunnel/frp.hpp>
#include <edge/services/tunnel/frp_udp.hpp>
#include <glaze/json.hpp>
#include <tau/proxy/frp/wire.hpp>
#include <tau/proxy/frp/yamux.hpp>

namespace tau::edge::services::tunnel
{
namespace frp_json
{
// frp adds optional metadata to these envelopes. The service only acts on the local allowlist.
struct read_options : glz::opts
{
    bool error_on_unknown_keys = false;
    bool validate_trailing_whitespace = true;
};

struct envelope
{
    std::string privilege_key;
    std::int64_t timestamp = 0;
    std::string run_id;
    std::string proxy_name;
    std::string proxy_type;
    std::uint16_t remote_port = 0;
    bool use_encryption = false;
    bool use_compression = false;
    std::string group, group_key, bandwidth_limit, bandwidth_limit_mode;
    std::vector<std::string> custom_domains;
    std::string subdomain;
    std::vector<std::string> locations;
    std::string http_user, http_pwd, host_header_rewrite, route_by_http_user;
    std::map<std::string, std::string> headers, response_headers;
    std::string error;
};

struct login
{
    std::string privilege_key;
    std::int64_t timestamp;
    std::string version;
};

struct authorization
{
    std::string privilege_key;
    std::int64_t timestamp;
    std::string run_id;
};

struct accepted
{
    std::string version;
    std::string run_id;
};

struct publication
{
    std::string proxy_name;
    std::string proxy_type;
    std::uint16_t remote_port;
};

struct web_publication
{
    std::string proxy_name;
    std::string proxy_type;
    std::vector<std::string> custom_domains;
};

struct result
{
    std::string proxy_name;
    std::string remote_addr;
    std::string error;
};

struct start
{
    std::string proxy_name;
};
} // namespace frp_json

namespace
{
using namespace std::chrono_literals;
namespace frp = tau::proxy::frp;
namespace crypto = pace::crypto;
using frp::type;
using wire = pace::any_stream;
using tcp = pace::tcp::stream;
using pace::task;
constexpr auto timeout = 10s;
constexpr auto max_relays = 128u;
constexpr pace::relay_options relay_options{.idle_timeout = 10min, .linger = 30s};

void require(bool condition)
{
    if (!condition)
    {
        throw std::system_error(std::make_error_code(std::errc::protocol_error), "frp: invalid peer message");
    }
}

std::int64_t now()
{
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}

frp_json::envelope parse(const frp::message& input)
{
    frp_json::envelope fields;
    require(!glz::read<frp_json::read_options{}>(fields, input.body));
    return fields;
}

frp::message json(type code, const auto& data)
{
    auto encoded = glz::write_json(data);
    require(encoded.has_value());
    return {code, std::move(*encoded)};
}

std::string new_id()
{
    std::array<std::byte, 16> bytes;
    crypto::random_bytes(bytes);
    std::string id;
    for (auto byte : bytes)
    {
        id += std::format("{:02x}", std::to_integer<unsigned>(byte));
    }
    return id;
}

struct access
{
    access(options& settings, pace::tls::config config)
        : tls(std::move(config))
    {
        token.assign(pace::as_bytes(settings.token));
        crypto::erase(std::as_writable_bytes(std::span(settings.token)));
        crypto::erase(std::as_writable_bytes(std::span(settings.key_pem)));
    }

    bool authentic(const frp_json::envelope& input) const
    {
        return frp::authenticate(token, now(), input.timestamp, input.privilege_key);
    }

    frp::message authorization(type code, const std::string& id) const
    {
        const auto stamp = now();
        return json(code, frp_json::authorization{frp::privilege_key(token, stamp), stamp, id});
    }

    pace::tls::config tls;
    crypto::secret_buffer token;
    pace::cancellation_source revoked;
};

struct count_guard
{
    std::size_t& count;

    ~count_guard()
    {
        --count;
    }
};

struct pending;

struct registration
{
    explicit registration(pace::io_context& io)
        : id(new_id())
        , outgoing(io, max_relays + 8)
    {
    }

    void send(frp::message message)
    {
        require(outgoing.try_send(std::move(message)) == pace::send_status::sent);
    }

    std::string id;
    pace::channel<frp::message> outgoing;
    std::list<pending*> requests;
    pace::cancellation_source revoked;
};

// A pending visitor lives in its own coroutine. Install before requesting a work connection,
// and unlink even when its deadline, the registration or the entire node expires.
struct pending
{
    pending(registration& owner, pace::io_context& io)
        : owner(owner)
        , assigned(io)
        , position(owner.requests.insert(owner.requests.end(), this))
    {
    }

    ~pending()
    {
        if (!stream)
        {
            owner.requests.erase(position);
        }
    }

    void deliver(wire incoming)
    {
        stream.emplace(std::move(incoming));
        owner.requests.erase(position);
        assigned.set();
    }

    registration& owner;
    pace::async_event assigned;
    std::optional<wire> stream;
    std::list<pending*>::iterator position;
};

task<void> send_control(registration& control, frp::channel& channel)
{
    while (auto frame = co_await control.outgoing.receive())
    {
        co_await pace::with_deadline(pace::deadline::after(timeout), channel.write(std::move(*frame)));
    }
}

task<void> heartbeat(frp::channel& channel, const access& identity)
{
    for (;;)
    {
        co_await pace::sleep_for(15s);
        co_await pace::with_deadline(
            pace::deadline::after(timeout),
            channel.write(identity.authorization(type::ping, {}))
        );
    }
}
} // namespace

struct frp_service::state
{
    state(pace::io_context& owner, options settings, pace::tls::config tls)
        : io(owner)
        , identity(std::make_shared<access>(settings, std::move(tls)))
        , endpoint{settings.endpoint.host, settings.endpoint.port}
        , local{settings.local.host, settings.local.port}
        , host(settings.server_name.empty() ? endpoint.address : settings.server_name)
        , tag(std::move(settings.tag))
        , network(std::move(settings.network))
        , domain(detail::canonical_route_host(settings.domain, true).value_or(""))
        , remote_port(settings.remote_port)
        , tcp_mux(settings.tcp_mux)
    {
        if (settings.server)
        {
            auto local_bind = endpoint;
            if (settings.dual_stack)
            {
                local_bind.address = "::";
            }
            listener.emplace(io, local_bind, pace::tcp::listen_options{.ipv6_only = !settings.dual_stack});
            if (network == "udp")
            {
                datagrams.emplace(io, pace::udp::endpoint{local.address, local.port});
            }
            else
            {
                visitors.emplace(io, local);
            }
        }
    }

    task<wire> acquire(registration& control)
    {
        pending request(control, io);
        control.send({type::request, "{}"});
        co_await request.assigned.wait();
        require(request.stream.has_value());
        frp::channel channel(*request.stream);
        co_await channel.write(json(type::start, frp_json::start{tag}));
        co_return std::move(*request.stream);
    }

    task<void> handle_visitor(tcp visitor, std::shared_ptr<registration> control)
    {
        count_guard release{relays};
        try
        {
            co_await pace::with_cancellation(
                control->revoked.token(),
                [&]() -> task<void>
                {
                    auto worker = co_await pace::with_deadline(pace::deadline::after(timeout), acquire(*control));
                    (void)co_await pace::relay(visitor, worker, relay_options);
                }
            );
        }
        catch (const std::system_error&)
        {
            // A failed work request must not take down the registration.
        }
    }

    task<void> accept_visitors(pace::task_group& group)
    {
        for (;;)
        {
            auto incoming = co_await visitors->accept();
            if (ready && active && relays < max_relays)
            {
                ++relays;
                (void)group.spawn(handle_visitor(std::move(incoming), active));
            }
        }
    }

    task<void> forward_udp(registration& control)
    {
        const auto cancelled = co_await pace::this_task::cancellation();
        for (;;)
        {
            cancelled.throw_if_cancelled();
            try
            {
                auto worker = co_await pace::with_deadline(pace::deadline::after(timeout), acquire(control));
                frp::channel data(worker);
                co_await frp_udp_server(data, *datagrams);
            }
            catch (const std::system_error&)
            {
                cancelled.throw_if_cancelled();
            }
            co_await pace::sleep_for(500ms);
        }
    }

    bool permits(const frp_json::envelope& proposal) const
    {
        // A request must never silently lose its requested access restrictions or header rewriting.
        if (proposal.proxy_name != tag || proposal.proxy_type != network || proposal.use_compression
            || proposal.use_encryption || !proposal.group.empty() || !proposal.group_key.empty()
            || (!proposal.bandwidth_limit.empty() && proposal.bandwidth_limit_mode != "client")
            || !proposal.subdomain.empty() || !proposal.locations.empty() || !proposal.http_user.empty()
            || !proposal.http_pwd.empty() || !proposal.host_header_rewrite.empty()
            || !proposal.route_by_http_user.empty() || !proposal.headers.empty() || !proposal.response_headers.empty())
        {
            return false;
        }
        if (domain.empty())
        {
            return proposal.remote_port == local.port && proposal.custom_domains.empty();
        }
        return !proposal.remote_port && proposal.custom_domains.size() == 1
               && detail::canonical_route_host(proposal.custom_domains.front(), true) == domain;
    }

    void deliver(wire stream, const frp::message& frame, const access& credentials)
    {
        const auto fields = parse(frame);
        require(
            frame.code == type::work && active && ready && fields.run_id == active->id && !active->requests.empty()
            && credentials.authentic(fields)
        );
        credentials.revoked.token().throw_if_cancelled();
        active->requests.front()->deliver(std::move(stream));
    }

    task<void> mux_worker(wire stream, const access& credentials)
    {
        try
        {
            frp::channel channel(stream);
            const auto frame = co_await pace::with_deadline(pace::deadline::after(timeout), channel.read());
            deliver(std::move(stream), frame, credentials);
        }
        catch (const std::system_error&)
        {
            // A bad or abandoned work stream does not invalidate the control stream.
        }
    }

    task<void> mux_workers(frp::yamux& session, const access& credentials)
    {
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> task<void>
            {
                for (;;)
                {
                    auto stream = co_await session.accept();
                    (void)group.spawn(mux_worker(std::move(stream), credentials));
                }
            }
        );
    }

    task<void> handle_control(frp::channel& channel, const access& credentials, frp::yamux* session)
    {
        require(!active);
        active = std::make_shared<registration>(io);

        struct cleanup
        {
            state& owner;

            ~cleanup()
            {
                owner.ready = false;
                owner.active->revoked.request_cancellation();
                owner.active.reset();
            }
        } finish{*this};

        co_await pace::with_deadline(
            pace::deadline::after(timeout),
            channel.write(json(type::login_response, frp_json::accepted{"0.72.1", active->id}))
        );
        channel.enable_control(credentials.token);
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> task<void>
            {
                (void)group.spawn(send_control(*active, channel));
                if (session)
                {
                    session->allow_work();
                    (void)group.spawn(mux_workers(*session, credentials));
                }
                for (;;)
                {
                    // Official frpc disables application heartbeats when yamux supplies its own pings.
                    auto frame = co_await (
                        session && ready ? channel.read()
                                         : pace::with_deadline(pace::deadline::after(90s), channel.read())
                    );
                    const auto fields = parse(frame);
                    if (frame.code == type::ping)
                    {
                        require(credentials.authentic(fields));
                        active->send({type::pong, "{}"});
                        continue;
                    }
                    // Closing this only proxy also invalidates any already issued work requests.
                    require(frame.code == type::publish);
                    if (ready || !permits(fields))
                    {
                        active->send(
                            json(type::published, frp_json::result{fields.proxy_name, "", "proxy not permitted"})
                        );
                        continue;
                    }
                    if (datagrams)
                    {
                        co_await frp_udp_drain(*datagrams);
                    }
                    const auto address = domain.empty() ? std::format(":{}", local.port) : domain;
                    active->send(json(type::published, frp_json::result{tag, address, ""}));
                    ready = true;
                    if (datagrams)
                    {
                        (void)group.spawn(forward_udp(*active));
                    }
                }
            }
        );
    }

    task<void> accept_first(wire stream, const access& credentials, pace::deadline first, frp::yamux* session)
    {
        frp::channel channel(stream);
        auto frame = co_await pace::with_deadline(first, channel.read());
        if (!session && frame.code == type::work)
        {
            deliver(std::move(stream), frame, credentials);
            co_return;
        }
        require(frame.code == type::login && credentials.authentic(parse(frame)));
        credentials.revoked.token().throw_if_cancelled();
        co_await handle_control(channel, credentials, session);
    }

    task<void> accept_peer(tcp incoming, const access& credentials)
    {
        const auto first = pace::deadline::after(timeout);
        std::array<std::byte, 1> prefix{};
        co_await pace::with_deadline(first, pace::read_exact(incoming, prefix));
        require(prefix[0] == std::byte{0x16} || prefix[0] == std::byte{0x17});
        // With disableCustomTLSFirstByte=false frpc prepends 0x17 to a normal TLS ClientHello.
        const auto tls_bytes = std::span(prefix).first(prefix[0] == std::byte{0x16} ? 1 : 0);
        pace::tls::stream stream(std::move(incoming), credentials.tls, tls_bytes);
        co_await pace::with_deadline(first, stream.handshake());
        if (!tcp_mux)
        {
            co_await accept_first(std::move(stream), credentials, first, nullptr);
            co_return;
        }
        frp::yamux session(std::move(stream), frp::yamux::role::server);
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> task<void>
            {
                (void)group.spawn(session.run());
                auto control = co_await pace::with_deadline(first, session.accept());
                co_await accept_first(std::move(control), credentials, first, &session);
                group.cancel();
            }
        );
    }

    task<void> server_peer(tcp incoming, std::shared_ptr<access> credentials)
    {
        count_guard release{connections};
        try
        {
            co_await pace::with_cancellation(
                credentials->revoked.token(),
                accept_peer(std::move(incoming), *credentials)
            );
        }
        catch (const std::system_error&)
        {
            // Invalid TLS, login failures and session closure affect only this connection.
        }
    }

    task<void> serve(pace::task_group& group)
    {
        if (visitors)
        {
            (void)group.spawn(accept_visitors(group));
        }
        for (;;)
        {
            auto incoming = co_await listener->accept();
            if (connections < 256)
            {
                ++connections;
                (void)group.spawn(server_peer(std::move(incoming), identity));
            }
        }
    }

    task<pace::tls::stream> connect()
    {
        pace::tls::stream stream(io, identity->tls);
        co_await stream.connect(endpoint, host);
        co_return std::move(stream);
    }

    task<void> work(std::string id, frp::yamux* session)
    {
        count_guard release{relays};
        try
        {
            const auto until = pace::deadline::after(timeout);
            wire stream = session ? co_await pace::with_deadline(until, session->open())
                                  : wire(co_await pace::with_deadline(until, connect()));
            frp::channel channel(stream);
            co_await pace::with_deadline(until, channel.write(identity->authorization(type::work, id)));
            // frps sometimes requests a spare connection immediately after assigning the last one.
            auto frame = co_await pace::with_deadline(pace::deadline::after(10min), channel.read());
            const auto fields = parse(frame);
            require(frame.code == type::start && fields.proxy_name == tag && fields.error.empty());
            if (network == "udp")
            {
                co_await frp_udp_client(channel, {local.address, local.port});
                co_return;
            }
            auto target = co_await pace::with_deadline(pace::deadline::after(5s), pace::tcp::connect(local));
            (void)co_await pace::relay(stream, target, relay_options);
        }
        catch (const std::system_error&)
        {
            // The proxy target or an individual work connection can close independently.
        }
    }

    task<void> login_client(wire stream, pace::deadline until, frp::yamux* session)
    {
        frp::channel channel(stream);
        const auto stamp = now();
        const auto login =
            json(type::login, frp_json::login{frp::privilege_key(identity->token, stamp), stamp, "0.72.1"});
        co_await pace::with_deadline(until, channel.write(login));
        auto frame = co_await pace::with_deadline(until, channel.read());
        const auto reply = parse(frame);
        require(
            frame.code == type::login_response && reply.error.empty() && !reply.run_id.empty()
            && reply.run_id.size() <= 255
        );
        channel.enable_control(identity->token);
        const auto publish = domain.empty() ? json(type::publish, frp_json::publication{tag, network, remote_port})
                                            : json(type::publish, frp_json::web_publication{tag, network, {domain}});
        co_await pace::with_deadline(until, channel.write(publish));

        co_await pace::with_task_group(
            [&](pace::task_group& group) -> task<void>
            {
                if (!session)
                {
                    (void)group.spawn(heartbeat(channel, *identity));
                }
                for (;;)
                {
                    auto next = co_await (
                        session && ready
                            ? channel.read()
                            : pace::with_deadline(ready ? pace::deadline::after(90s) : until, channel.read())
                    );
                    const auto fields = parse(next);
                    require(fields.error.empty());
                    if (next.code == type::published)
                    {
                        require(fields.proxy_name == tag && !ready);
                        ready = true;
                        log::info("{}: frp {} service registered", tag, network);
                    }
                    else if (next.code == type::request)
                    {
                        // A UDP proxy can request its first work connection before NewProxyResp.
                        if (relays < max_relays)
                        {
                            ++relays;
                            (void)group.spawn(work(reply.run_id, session));
                        }
                    }
                    else
                    {
                        require(next.code == type::pong);
                    }
                }
            }
        );
    }

    task<void> register_client()
    {
        const auto until = pace::deadline::after(timeout);
        auto stream = co_await pace::with_deadline(until, connect());
        if (!tcp_mux)
        {
            co_await login_client(std::move(stream), until, nullptr);
            co_return;
        }
        frp::yamux session(std::move(stream), frp::yamux::role::client);
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> task<void>
            {
                (void)group.spawn(session.run());
                auto control = co_await pace::with_deadline(until, session.open());
                co_await login_client(std::move(control), until, &session);
                group.cancel();
            }
        );
    }

    task<void> client_loop()
    {
        auto retry = 250ms;
        const auto cancelled = co_await pace::this_task::cancellation();
        for (;;)
        {
            cancelled.throw_if_cancelled();
            try
            {
                co_await register_client();
            }
            catch (const std::system_error&)
            {
                cancelled.throw_if_cancelled();
            }
            if (ready.exchange(false))
            {
                retry = 250ms;
            }
            log::warn("{}: frp control session unavailable, retrying", tag);
            co_await pace::sleep_for(retry);
            retry = std::min(5000ms, retry * 2);
        }
    }

    static task<void> run(std::shared_ptr<state> self)
    {
        if (&self->io != &pace::this_context() || std::exchange(self->started, true))
        {
            throw std::logic_error("frp: run once on the owning context");
        }

        struct cleanup
        {
            state& owner;

            ~cleanup()
            {
                owner.ready = false;
                owner.listener.reset();
                owner.visitors.reset();
                owner.datagrams.reset();
            }
        } finish{*self};

        try
        {
            co_await pace::with_task_group(
                {.cancellation = self->stop.token()},
                [&](pace::task_group& group)
                {
                    auto item = group.own(self);
                    return item->listener ? item->serve(group) : item->client_loop();
                }
            );
        }
        catch (const std::system_error& error)
        {
            if (error.code() != std::errc::operation_canceled || !self->stop.token().cancelled())
            {
                throw;
            }
        }
    }

    pace::io_context& io;
    std::shared_ptr<access> identity;
    pace::tcp::endpoint endpoint;
    pace::tcp::endpoint local;
    std::string host, tag, network, domain;
    std::uint16_t remote_port;
    bool tcp_mux;
    std::optional<pace::tcp::listener> listener, visitors;
    std::optional<pace::udp::socket> datagrams;
    std::shared_ptr<registration> active;
    std::size_t connections = 0, relays = 0;
    std::atomic<bool> ready = false;
    pace::cancellation_source stop;
    bool started = false;
};

frp_service::frp_service(pace::io_context& io, options settings, pace::tls::config tls)
    : state_(std::make_shared<state>(io, std::move(settings), std::move(tls)))
{
}

task<void> frp_service::run()
{
    return state::run(state_);
}

void frp_service::stop() noexcept
{
    state_->stop.request_cancellation();
}

bool frp_service::available() const noexcept
{
    return !state_->stop.token().cancelled() && state_->ready.load(std::memory_order_relaxed);
}

std::function<void()> frp_service::prepare_update(options next, pace::tls::config tls)
{
    if (!next.frp || !next.server || !state_->listener || state_->tag != next.tag || state_->network != next.network
        || next.tcp_mux != state_->tcp_mux
        || state_->domain != detail::canonical_route_host(next.domain, true).value_or("")
        || next.endpoint != target{state_->endpoint.address, state_->endpoint.port}
        || next.local != target{state_->local.address, state_->local.port})
    {
        throw std::invalid_argument("frp: credential update requires the same server and addresses");
    }
    auto fresh = std::make_shared<access>(next, std::move(tls));
    const auto& old = state_->identity;
    if (fresh->tls.identity->chain() == old->tls.identity->chain()
        && crypto::constant_time_equal(fresh->token, old->token))
    {
        return {};
    }
    return [owner = state_, fresh = std::move(fresh)]() noexcept
    {
        auto previous = std::exchange(owner->identity, fresh);
        owner->ready = false;
        if (owner->active)
        {
            owner->active->revoked.request_cancellation();
        }
        previous->revoked.request_cancellation();
    };
}
} // namespace tau::edge::services::tunnel
