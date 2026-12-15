#include <pace/net/relay.hpp>
#include <pace/net/tcp.hpp>
#include <pace/runtime/operation.hpp>

#include <algorithm>
#include <exception>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

#include <edge/core/detail/proxy_types.hpp>
#include <edge/core/detail/session_text.hpp>
#include <edge/core/inbound/detail/protocols.hpp>
#include <edge/core/inbound/detail/proxy_bridge.hpp>
#include <edge/core/inbound/vless.hpp>
#include <edge/core/log.hpp>
#include <tau/proxy/vless/protocol.hpp>
#include <tau/proxy/vless/tls.hpp>

namespace tau::edge
{
namespace detail
{
/// The handshake deadline of one connection: its reads are bounded by `until` while `armed`.
struct handshake_guard
{
    pace::deadline until;
    bool armed = true;
};
} // namespace detail

namespace
{
/// Bounds reads by the connection's handshake deadline until the server hands its first request on.
class guarded_stream final : public tau::proxy::stream
{
public:
    guarded_stream(std::unique_ptr<tau::proxy::stream> inner, std::shared_ptr<detail::handshake_guard> guard)
        : inner_(std::move(inner))
        , guard_(std::move(guard))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        if (guard_->armed)
        {
            co_return co_await pace::with_deadline(guard_->until, inner_->read_some(buffer));
        }
        co_return co_await inner_->read_some(buffer);
    }

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        return inner_->write_all(bytes);
    }

    pace::task<void> shutdown_write() override
    {
        return inner_->shutdown_write();
    }

    void close() noexcept override
    {
        inner_->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return inner_->context();
    }

private:
    std::unique_ptr<tau::proxy::stream> inner_;
    std::shared_ptr<detail::handshake_guard> guard_;
};

/// The same for a TLS 1.3 or REALITY connection that Vision may leave for the raw transport.
class guarded_xtls final : public tau::proxy::vless::xtls_connection
{
public:
    guarded_xtls(
        std::unique_ptr<tau::proxy::vless::xtls_connection> inner,
        std::shared_ptr<detail::handshake_guard> guard
    )
        : inner_(std::move(inner))
        , guard_(std::move(guard))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        if (guard_->armed)
        {
            co_return co_await pace::with_deadline(guard_->until, inner_->read_some(buffer));
        }
        co_return co_await inner_->read_some(buffer);
    }

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        return inner_->write_all(bytes);
    }

    pace::task<void> shutdown_write() override
    {
        return inner_->shutdown_write();
    }

    void close() noexcept override
    {
        inner_->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return inner_->context();
    }

    [[nodiscard]] bool is_tls13() const noexcept override
    {
        return inner_->is_tls13();
    }

    pace::task<std::size_t> read_raw(std::span<std::byte> buffer) override
    {
        return inner_->read_raw(buffer);
    }

    pace::task<void> write_raw(std::span<const std::byte> bytes) override
    {
        return inner_->write_raw(bytes);
    }

private:
    std::unique_ptr<tau::proxy::vless::xtls_connection> inner_;
    std::shared_ptr<detail::handshake_guard> guard_;
};

std::string source_key(const tau::proxy::connection_info& from)
{
    return from.source ? from.source->to_string() : std::string();
}

void check_vision_users(
    const std::vector<tau::proxy::vless::user>& users,
    const std::optional<pace::tls::config>& tls,
    bool reality
)
{
    if (!reality && (!tls || tls->version == pace::tls::protocol_version::tls12)
        && std::ranges::any_of(users, [](const auto& user) { return user.flow == tau::proxy::vless::flow_vision; }))
    {
        throw std::invalid_argument("vless inbound: the xtls-rprx-vision flow needs TLS 1.3 or REALITY");
    }
}

void check_options(const vless_inbound_options& options)
{
    if (options.tls && options.reality)
    {
        throw std::invalid_argument("vless inbound: TLS and REALITY are exclusive");
    }
    check_vision_users(options.server.users, options.tls, options.reality.has_value());
    if (options.fallback && (options.fallback->host.empty() || options.fallback->port == 0))
    {
        throw std::invalid_argument("vless inbound: the fallback needs a host and a port");
    }
}

/// Splices a rejected connection to the fallback: the bytes already read first, then both ways until either ends.
pace::task<void> splice(
    target to,
    std::chrono::milliseconds timeout,
    std::unique_ptr<tau::proxy::stream> client,
    std::vector<std::byte> pre_read
)
{
    std::exception_ptr failure;
    try
    {
        auto upstream =
            co_await pace::with_deadline(pace::deadline::after(timeout), pace::tcp::connect(to.host, to.port));
        if (!pre_read.empty())
        {
            co_await upstream.write_all(pre_read);
        }
        const pace::relay_options relaying{.idle_timeout = std::chrono::minutes(5), .linger = std::chrono::seconds(30)};
        (void)co_await pace::relay(*client, upstream, relaying);
        upstream.close();
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    client->close();
    if (failure)
    {
        std::rethrow_exception(failure);
    }
}
} // namespace

vless_inbound::vless_inbound(pace::io_context& io, vless_inbound_options options, session_handler& handler)
    : proxy_inbound(io, (check_options(options), options.listener), handler, "vless")
    , tls_(std::move(options.tls))
    , fallback_(std::move(options.fallback))
    , fallback_connect_timeout_(options.fallback_connect_timeout)
    , bridge_(
          std::make_shared<detail::proxy_bridge>(
              options.listener.tag,
              "vless",
              handler,
              [this](pace::task<void> session) { return spawn_session(std::move(session)); },
              options.listener.handshake_timeout
          )
      )
{
    if (options.reality)
    {
        reality_ = std::make_unique<tau::proxy::reality::server>(std::move(*options.reality));
    }
    bridge_->observe([this](const tau::proxy::connection_info& from) { on_request(from); });
    server_ = std::make_unique<tau::proxy::vless::server>(std::move(options.server), *bridge_);
}

vless_inbound::~vless_inbound()
{
    on_stopped();
}

void vless_inbound::on_stopped() noexcept
{
    if (bridge_)
    {
        bridge_->detach();
        bridge_.reset();
    }
}

void vless_inbound::set_users(std::vector<tau::proxy::vless::user> users)
{
    check_vision_users(users, tls_, reality_ != nullptr);
    server_->set_users(std::move(users));
}

void vless_inbound::on_request(const tau::proxy::connection_info& from)
{
    const auto found = pending_.find(source_key(from));
    if (found != pending_.end())
    {
        found->second->armed = false;
        pending_.erase(found);
    }
}

pace::task<void> vless_inbound::serve(pace::tcp::stream client, pace::deadline handshake)
{
    tau::proxy::connection_info from;
    try
    {
        const auto peer = client.remote_endpoint();
        from = tau::proxy::connection_info::from(peer.address, peer.port);
    }
    catch (const std::system_error&) // NOLINT(bugprone-empty-catch): the source stays unknown
    {
    }
    auto guard = std::make_shared<detail::handshake_guard>();
    guard->until = handshake;
    guard->armed = from.source.has_value();
    const auto key = source_key(from);
    if (guard->armed)
    {
        pending_[key] = guard;
    }

    struct forget
    {
        std::map<std::string, std::shared_ptr<detail::handshake_guard>>& pending;
        const std::string& key;
        const std::shared_ptr<detail::handshake_guard>& guard;

        ~forget()
        {
            const auto found = pending.find(key);
            if (found != pending.end() && found->second == guard)
            {
                pending.erase(found);
            }
        }
    } forgetting{pending_, key, guard};

    std::optional<tau::proxy::vless::rejected_connection> rejected;
    if (reality_)
    {
        // Unauthenticated REALITY clients are spliced to dest inside accept(), for as long as they last, so its
        // handshake is not bounded here.
        auto secured = co_await reality_->accept(std::move(client));
        if (!secured)
        {
            co_return;
        }
        std::unique_ptr<tau::proxy::vless::xtls_connection> connection =
            std::make_unique<guarded_xtls>(std::move(secured), guard);
        rejected = co_await server_->serve(std::move(connection), from);
    }
    else if (tls_ && server_->has_vision_users())
    {
        auto secured = co_await pace::with_deadline(
            handshake,
            tau::proxy::vless::start_tls13(std::move(client), *tls_, pace::tls::role::server)
        );
        std::unique_ptr<tau::proxy::vless::xtls_connection> connection =
            std::make_unique<guarded_xtls>(std::move(secured), guard);
        rejected = co_await server_->serve(std::move(connection), from);
    }
    else if (tls_)
    {
        pace::tls::stream secured(std::move(client), *tls_, {}, pace::tls::role::server);
        co_await pace::with_deadline(handshake, [&secured]() { return secured.handshake(); });
        std::unique_ptr<tau::proxy::stream> connection =
            std::make_unique<guarded_stream>(tau::proxy::make_stream(std::move(secured)), guard);
        rejected = co_await server_->serve(std::move(connection), from);
    }
    else
    {
        std::unique_ptr<tau::proxy::stream> connection =
            std::make_unique<guarded_stream>(tau::proxy::make_stream(std::move(client)), guard);
        rejected = co_await server_->serve(std::move(connection), from);
    }
    if (rejected)
    {
        guard->armed = false;
        co_await serve_rejected(std::move(*rejected));
    }
}

pace::task<void> vless_inbound::serve_rejected(tau::proxy::vless::rejected_connection rejected)
{
    // The reason may carry the id the client sent; ids are secrets, so the log keeps the kind of failure only.
    std::string_view reason = rejected.reason;
    if (const auto user = reason.find("unknown user"); user != std::string_view::npos)
    {
        reason = reason.substr(0, user + std::string_view("unknown user").size());
    }
    if (!fallback_)
    {
        log::debug("{}: connection refused: {}", tag(), reason);
        rejected.connection->close();
        co_return;
    }
    log::debug("{}: {}; to the fallback {}", tag(), reason, detail::format_target(*fallback_));
    co_await splice(
        *fallback_,
        fallback_connect_timeout_,
        std::move(rejected.connection),
        std::move(rejected.pre_read)
    );
}
} // namespace tau::edge
