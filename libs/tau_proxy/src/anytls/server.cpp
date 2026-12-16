#include <pace/crypto.hpp>
#include <pace/runtime/operation.hpp>
#include "buffers.hpp"
#include "session.hpp"
#include "uot_session.hpp"

#include <algorithm>
#include <array>
#include <map>
#include <mutex>
#include <stdexcept>

#include <tau/proxy/anytls/padding.hpp>
#include <tau/proxy/anytls/protocol.hpp>
#include <tau/proxy/anytls/server.hpp>

namespace tau::proxy::anytls
{
namespace
{
using password_key = std::array<std::byte, password_hash_size>;

std::map<password_key, std::string> user_table(const std::vector<user>& users)
{
    std::map<password_key, std::string> table;
    for (const auto& entry : users)
    {
        table.insert_or_assign(hash_password(entry.password), entry.name);
    }
    return table;
}

pace::deadline budget(std::chrono::milliseconds timeout)
{
    return timeout > std::chrono::milliseconds::zero() ? pace::deadline::after(timeout) : pace::deadline{};
}

/// Whether the running task itself was cancelled (rather than a deadline of ours or a network error).
pace::task<bool> cancelled()
{
    const auto token = co_await pace::this_task::cancellation();
    co_return token.cancelled();
}

void close_quietly(stream& transport) noexcept
{
    transport.close();
}
} // namespace

struct server::core
    : detail::session_owner
    , std::enable_shared_from_this<core>
{
    core(server_options options, server_handler& target)
        : handler(target)
        , fallback(std::move(options.fallback))
        , handshake_timeout(options.handshake_timeout)
        , receive_limit(options.stream_receive_buffer)
        , tls_enabled(options.tls.enabled)
    {
        auto scheme =
            padding_scheme::parse(options.padding_scheme.empty() ? default_padding_scheme : options.padding_scheme);
        if (!scheme)
        {
            throw std::invalid_argument(scheme.error());
        }
        padding = std::make_shared<detail::padding_holder>(std::make_shared<const padding_scheme>(std::move(*scheme)));
        users = user_table(options.users);
        if (tls_enabled)
        {
            tls = std::move(options.tls.config);
            if (!options.tls.alpn.empty())
            {
                tls.alpn = std::move(options.tls.alpn);
            }
            if (!options.tls.certificate_pem.empty())
            {
                auto chain = pace::crypto::certificates_from_pem(options.tls.certificate_pem);
                tls.identity = std::make_shared<const pace::crypto::credentials>(
                    std::move(chain),
                    std::as_bytes(std::span(options.tls.private_key_pem))
                );
            }
            if (!tls.identity && !tls.select_identity && tls.server_names.empty())
            {
                throw std::invalid_argument("anytls: server TLS needs a certificate and key");
            }
        }
    }

    std::optional<std::string> find_user(const password_key& key)
    {
        std::lock_guard lock(mutex);
        const auto found = users.find(key);
        if (found == users.end())
        {
            return std::nullopt;
        }
        return found->second;
    }

    bool still_authorized(const detail::session& owner)
    {
        std::lock_guard lock(mutex);
        const auto current = users.find(owner.password_hash());
        return current != users.end() && current->second == owner.user();
    }

    pace::tls::config tls_config()
    {
        std::lock_guard lock(mutex);
        return tls;
    }

    void stream_opened(
        const std::shared_ptr<detail::session>& owner,
        std::shared_ptr<detail::stream_state> state
    ) override
    {
        if (!still_authorized(*owner))
        {
            owner->close_stream(*state);
            return;
        }
        detail::spawn_guarded(owner->context(), dispatch(shared_from_this(), owner, std::move(state)));
    }

    static pace::task<void> dispatch(
        std::shared_ptr<core> self,
        std::shared_ptr<detail::session> owner,
        std::shared_ptr<detail::stream_state> state
    )
    {
        destination target;
        std::string failure;
        try
        {
            target = co_await owner->read_destination(*state);
        }
        catch (const std::system_error& error)
        {
            failure = error.what();
        }
        auto opened = std::make_unique<detail::mux_stream>(owner, state);
        if (!failure.empty())
        {
            // sing-anytls reports a handshake failure (cmdSYNACK with the error) and closes the stream.
            co_await owner->report(*state, std::move(failure));
            co_return;
        }
        // A client can wait indefinitely between SYN, its destination and the UoT header. Check again
        // after reading each header so a half-open stream cannot outlive a credential change.
        if (!self->still_authorized(*owner))
        {
            co_return;
        }
        const auto* domain = std::get_if<std::string>(&target.host);
        const bool uot = domain && *domain == uot_magic_address;
        const bool legacy = domain && *domain == uot_legacy_magic_address;
        if (uot || legacy)
        {
            auto datagrams = co_await detail::uot_session::accept(std::move(opened), legacy);
            if (!self->still_authorized(*owner))
            {
                co_return;
            }
            co_await self->handler.handle_datagram_from(std::move(datagrams), owner->user(), owner->from());
        }
        else
        {
            co_await self->handler
                .handle_stream_from(std::move(opened), std::move(target), owner->user(), owner->from());
        }
    }

    static pace::task<void> accept_tcp(
        std::shared_ptr<core> self,
        pace::tcp::stream connection,
        std::vector<std::byte> pre_read
    )
    {
        const auto deadline = budget(self->handshake_timeout);
        connection_info from;
        try
        {
            const auto peer = connection.remote_endpoint();
            from = connection_info::from(peer.address, peer.port);
        }
        catch (const std::system_error&) // NOLINT(bugprone-empty-catch): the source stays unknown
        {
        }
        std::unique_ptr<stream> transport;
        bool failed = false;
        try
        {
            if (self->tls_enabled)
            {
                pace::tls::stream secured(std::move(connection), self->tls_config(), pre_read, pace::tls::role::server);
                co_await pace::with_deadline(deadline, [&secured]() { return secured.handshake(); });
                transport = make_stream(std::move(secured));
            }
            else if (pre_read.empty())
            {
                transport = make_stream(std::move(connection));
            }
            else
            {
                transport =
                    std::make_unique<detail::replay_stream>(make_stream(std::move(connection)), std::move(pre_read));
            }
        }
        catch (const std::system_error&)
        {
            failed = true;
        }
        if (failed)
        {
            if (co_await cancelled())
            {
                throw std::system_error(std::make_error_code(std::errc::operation_canceled));
            }
            co_return;
        }
        co_await serve(std::move(self), std::move(transport), deadline, std::move(from));
    }

    static pace::task<void> accept_any(std::shared_ptr<core> self, std::unique_ptr<stream> raw, connection_info from)
    {
        const auto deadline = budget(self->handshake_timeout);
        std::unique_ptr<stream> transport;
        bool failed = false;
        if (!self->tls_enabled)
        {
            transport = std::move(raw);
        }
        else
        {
            try
            {
                pace::tls::stream
                    secured(detail::owned_stream(std::move(raw)), self->tls_config(), {}, pace::tls::role::server);
                co_await pace::with_deadline(deadline, [&secured]() { return secured.handshake(); });
                transport = make_stream(std::move(secured));
            }
            catch (const std::system_error&)
            {
                failed = true;
            }
        }
        if (failed)
        {
            if (co_await cancelled())
            {
                throw std::system_error(std::make_error_code(std::errc::operation_canceled));
            }
            co_return;
        }
        co_await serve(std::move(self), std::move(transport), deadline, std::move(from));
    }

    static pace::task<void> serve(
        std::shared_ptr<core> self,
        std::unique_ptr<stream> transport,
        pace::deadline deadline,
        connection_info from
    )
    {
        detail::frame_reader reader(*transport);
        std::size_t first = 0;
        bool failed = false;
        try
        {
            // Like both references, authenticate from what the first read returns: a peer that sends fewer than 32
            // bytes first (a server-first protocol, a prober) goes to the fallback instead of being kept waiting.
            first = co_await pace::with_deadline(deadline, [&reader]() { return reader.fill(); });
        }
        catch (const std::system_error&)
        {
            failed = true;
        }
        if (failed || first == 0)
        {
            close_quietly(*transport);
            if (failed && co_await cancelled())
            {
                throw std::system_error(std::make_error_code(std::errc::operation_canceled));
            }
            co_return;
        }
        const auto head = reader.buffered();
        password_key key{};
        std::optional<std::string> user;
        if (head.size() >= password_hash_size)
        {
            std::copy_n(head.begin(), key.size(), key.begin());
            user = self->find_user(key);
        }
        if (!user)
        {
            co_await reject(self, std::move(transport), std::vector<std::byte>(head.begin(), head.end()));
            co_return;
        }
        reader.consume(password_hash_size);
        try
        {
            std::array<std::byte, 2> length{};
            co_await reader.read_exact(length);
            co_await reader.discard(
                std::to_integer<std::size_t>(length[0]) << 8 | std::to_integer<std::size_t>(length[1])
            );
        }
        catch (const std::system_error&)
        {
            failed = true;
        }
        if (failed)
        {
            close_quietly(*transport);
            co_return;
        }
        detail::session::config config;
        config.side = detail::session::role::server;
        config.padding = self->padding;
        config.owner = std::weak_ptr<detail::session_owner>(self);
        config.receive_limit = self->receive_limit;
        config.user = std::move(*user);
        config.password_hash = key;
        from.connection_id = transfer::next_connection_id();
        config.from = std::move(from);
        auto running = std::make_shared<detail::session>(std::move(config), std::move(transport), std::move(reader));
        co_await running->run();
    }

    static pace::task<void> reject(
        std::shared_ptr<core> self,
        std::unique_ptr<stream> transport,
        std::vector<std::byte> head
    )
    {
        if (self->fallback)
        {
            auto replay = std::make_unique<detail::replay_stream>(std::move(transport), std::move(head));
            try
            {
                co_await self->fallback(std::move(replay));
            }
            catch (const std::exception&)
            {
            }
            co_return;
        }
        // No fallback: close at once, with close_notify on TLS (Go's tls.Conn.Close does the same).
        try
        {
            co_await transport->shutdown_write();
        }
        catch (const std::exception&)
        {
        }
        transport->close();
    }

    server_handler& handler;
    std::function<pace::task<void>(std::unique_ptr<stream>)> fallback;
    std::chrono::milliseconds handshake_timeout;
    std::size_t receive_limit;
    bool tls_enabled;
    std::shared_ptr<detail::padding_holder> padding;
    std::mutex mutex;
    std::map<password_key, std::string> users;
    pace::tls::config tls;
};

server::server(server_options options, server_handler& handler)
    : core_(std::make_shared<core>(std::move(options), handler))
{
}

server::~server() = default;

pace::task<void> server::serve(pace::tcp::listener& listener)
{
    while (true)
    {
        auto connection = co_await listener.accept();
        detail::spawn_guarded(listener.context(), core::accept_tcp(core_, std::move(connection), {}));
    }
}

pace::task<void> server::accept(pace::tcp::stream connection, std::vector<std::byte> pre_read)
{
    return core::accept_tcp(core_, std::move(connection), std::move(pre_read));
}

pace::task<void> server::accept(std::unique_ptr<stream> transport, connection_info from)
{
    return core::accept_any(core_, std::move(transport), std::move(from));
}

pace::task<void> server::serve_session(std::unique_ptr<stream> plaintext, connection_info from)
{
    return core::serve(core_, std::move(plaintext), budget(core_->handshake_timeout), std::move(from));
}

void server::update_users(const std::vector<user>& users)
{
    auto table = user_table(users);
    std::lock_guard lock(core_->mutex);
    core_->users = std::move(table);
}

bool server::update_padding_scheme(std::string_view raw)
{
    auto scheme = padding_scheme::parse(raw);
    if (!scheme)
    {
        return false;
    }
    core_->padding->store(std::make_shared<const padding_scheme>(std::move(*scheme)));
    return true;
}
} // namespace tau::proxy::anytls
