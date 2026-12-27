#include <pace/dns.hpp>
#include <pace/net/client_options.hpp>
#include <pace/net/tcp.hpp>
#include <pace/net/udp.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/task_group.hpp>
#include <pace/runtime/this_context.hpp>

#include <algorithm>
#include <stdexcept>
#include <system_error>
#include <unordered_map>
#include <utility>

#include <edge/core/detail/address.hpp>
#include <edge/core/detail/session_text.hpp>
#include <edge/core/log.hpp>
#include <edge/core/outbound/direct.hpp>
#if defined(_WIN32)
#include <ws2tcpip.h>
#elif defined(__APPLE__)
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace tau::edge
{
namespace
{
using clock = std::chrono::steady_clock;

[[noreturn]] void throw_canceled()
{
    throw std::system_error(std::make_error_code(std::errc::operation_canceled));
}

pace::tcp::connect_options connect_options_for(const egress_binding& egress)
{
    pace::tcp::connect_options options;
    options.socket.interface_index = egress.interface_index;
    options.socket.mark = egress.mark;
    options.pre_connect = egress.protect;
    return options;
}

/// RFC 8305's connection attempt delay: the next address is tried when the previous one has not connected yet.
constexpr std::chrono::milliseconds attempt_delay{250};

/// The addresses with the families alternating, starting with the first address's family (RFC 8305 §4).
std::vector<std::string> interleave_families(std::vector<std::string> addresses)
{
    std::vector<std::string> first;
    std::vector<std::string> second;
    std::optional<bool> first_is_v6;
    for (auto& address : addresses)
    {
        const bool v6 = address.find(':') != std::string::npos;
        if (!first_is_v6)
        {
            first_is_v6 = v6;
        }
        (v6 == *first_is_v6 ? first : second).push_back(std::move(address));
    }
    std::vector<std::string> result;
    result.reserve(first.size() + second.size());
    for (std::size_t i = 0; i < std::max(first.size(), second.size()); ++i)
    {
        if (i < first.size())
        {
            result.push_back(std::move(first[i]));
        }
        if (i < second.size())
        {
            result.push_back(std::move(second[i]));
        }
    }
    return result;
}

/// Happy eyeballs over resolved addresses: attempt i starts attempt_delay * i after the first, the first connection
/// wins and cancels the others. Throws the last attempt's error when none connects.
pace::task<pace::tcp::stream> race_addresses(
    std::vector<std::string> addresses,
    std::uint16_t port,
    pace::client_options options
)
{
    if (addresses.size() == 1)
    {
        co_return co_await pace::tcp::connect(pace::tcp::endpoint{std::move(addresses.front()), port}, options);
    }
    std::optional<pace::tcp::stream> winner;
    std::error_code last = std::make_error_code(std::errc::host_unreachable);
    co_await pace::with_task_group(
        [&](pace::task_group& group) -> pace::task<void>
        {
            for (std::size_t i = 0; i < addresses.size(); ++i)
            {
                (void)group.spawn(
                    [&, i]() -> pace::task<void>
                    {
                        if (i > 0)
                        {
                            co_await pace::sleep_for(attempt_delay * static_cast<int>(i));
                        }
                        try
                        {
                            auto connection =
                                co_await pace::tcp::connect(pace::tcp::endpoint{addresses[i], port}, options);
                            if (!winner)
                            {
                                winner.emplace(std::move(connection));
                                group.cancel();
                            }
                        }
                        catch (const std::system_error& error)
                        {
                            if (!detail::is_cancellation(error.code()))
                            {
                                last = error.code();
                            }
                        }
                    }
                );
            }
            co_return;
        }
    );
    if (!winner)
    {
        throw std::system_error(last, "direct: no address connected");
    }
    co_return std::move(*winner);
}

pace::task<pace::tcp::stream> connect_tcp(
    std::string host,
    std::uint16_t port,
    pace::client_options options,
    resolver* names,
    std::optional<query_strategy> strategy
)
{
    if (detail::is_numeric_host(host))
    {
        co_return co_await pace::tcp::connect(pace::tcp::endpoint{std::move(host), port}, std::move(options));
    }
    if (names)
    {
        auto found = co_await names->resolve(std::move(host), strategy);
        co_return co_await race_addresses(interleave_families(std::move(found.addresses)), port, std::move(options));
    }
    // PACE's hostname connect resolves A and AAAA concurrently and races the attempts (happy eyeballs). Its resolver
    // sockets are not bound to the egress: in TUN global mode lookups enter the tunnel and come back out through the
    // DNS hijack or this outbound's own bound UDP, which ends the loop there.
    co_return co_await pace::tcp::connect(std::move(host), port, std::move(options));
}

pace::udp::socket open_udp(pace::io_context& io, const pace::socket_options& options, const session_meta& session)
{
    // A fixed IPv4 backend never needs a mapped IPv6 socket.
    if (session.fixed_destination && !session.destination.host.contains(':')
        && detail::is_numeric_host(session.destination.host))
    {
        return pace::udp::socket(io, {"0.0.0.0", 0}, {.socket = options});
    }
    try
    {
#if defined(__APPLE__)
        // Darwin can assign [::]:0 a port already bound by an IPv4 loopback client.
        // Its more specific binding then receives the upstream reply instead of us.
        // Ask IPv4 for a free candidate and let an explicit dual-stack bind check it.
        // IPv4's allocator cannot see IPv6-only listeners. A busy loopback
        // interface may need several candidates even with ample free ports.
        constexpr unsigned max_attempts = 32;
        for (unsigned attempt = 1;; ++attempt)
        {
            const auto port = pace::udp::socket(io, {"0.0.0.0", 0}).local_endpoint().port;
            try
            {
                return pace::udp::socket(io, {"::", port}, {.ipv6_only = false, .socket = options});
            }
            catch (const std::system_error& error)
            {
                if (error.code() != std::errc::address_in_use || attempt == max_attempts)
                {
                    throw;
                }
            }
        }
#else
        return pace::udp::socket(io, {"::", 0}, {.ipv6_only = false, .socket = options});
#endif
    }
    catch (const std::system_error& error)
    {
        // Port exhaustion is transient and must not silently disable IPv6
        // for the entire lifetime of a new session.
        if (error.code() == std::errc::address_in_use)
        {
            throw;
        }
        // No IPv6 on this host: IPv4 only. A genuine option error fails again below and propagates.
        return pace::udp::socket(io, {"0.0.0.0", 0}, {.socket = options});
    }
}

class direct_datagram final : public datagram_session
{
public:
    direct_datagram(
        pace::udp::socket socket,
        bool dual_stack,
        const direct_options& options,
        resolver* names,
        std::optional<target> fixed
    )
        : socket_(std::move(socket))
        , dual_stack_(dual_stack)
        , resolve_timeout_(options.resolve_timeout)
        , negative_ttl_(options.negative_resolve_ttl)
        , prefer_ipv6_(options.prefer_ipv6)
        , names_(names)
        , strategy_(options.domain_strategy)
        , fixed_(std::move(fixed))
        , configured_only_(options.require_configured_dns)
    {
    }

    [[nodiscard]] const target* verified_peer() const noexcept override
    {
        return fixed_ ? &*fixed_ : nullptr;
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        while (true)
        {
            if (closed_)
            {
                throw_canceled();
            }
            std::error_code failure;
            pace::udp::datagram datagram;
            try
            {
                datagram = co_await socket_.receive_from(buffer);
            }
            catch (const std::system_error& error)
            {
                failure = error.code();
            }
            if (closed_)
            {
                throw_canceled();
            }
            if (failure == std::errc::connection_reset || failure == std::errc::connection_refused)
            {
                // Windows reports an earlier datagram's ICMP port unreachable on the next receive; the session
                // goes on, as it would for any other lost datagram.
                continue;
            }
            if (failure)
            {
                throw std::system_error(failure, "direct UDP receive");
            }
            if (fixed_
                && (!resolved_ || datagram.sender.port != fixed_->port
                    || !detail::same_host(datagram.sender.address, *resolved_)))
            {
                continue; // Only the endpoint selected for this association may reply.
            }
            co_return received{
                .size = datagram.size,
                .peer = {.host = detail::unmap_ipv4(std::move(datagram.sender.address)), .port = datagram.sender.port},
            };
        }
    }

    pace::task<void> send(const target& peer, std::span<const std::byte> payload) override
    {
        if (closed_)
        {
            throw_canceled();
        }
        if (fixed_ && peer != *fixed_)
        {
            co_return;
        }
        const std::uint16_t port = peer.port;
        auto address = resolved_;
        if (!address)
        {
            address = co_await resolve(peer.host);
            if (fixed_)
            {
                // A fixed UDP association stays on one backend even if DNS answers rotate mid-session.
                resolved_ = address;
            }
        }
        if (!address || port == 0)
        {
            co_return;
        }
        std::error_code failure;
        try
        {
            co_await socket_.send_to(payload, {*address, port});
        }
        catch (const std::system_error& error)
        {
            failure = error.code();
        }
        catch (const std::invalid_argument&)
        {
            failure = std::make_error_code(std::errc::invalid_argument);
        }
        if (closed_)
        {
            throw_canceled();
        }
        if (detail::is_cancellation(failure))
        {
            throw std::system_error(failure, "direct UDP send");
        }
        if (failure)
        {
            log::debug("direct: UDP send to {}:{} dropped: {}", *address, port, failure.message());
        }
    }

    void close() noexcept override
    {
        closed_ = true;
        if (resolver_)
        {
            resolver_->cancel();
        }
        socket_.close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return socket_.context();
    }

private:
    /// The numeric address to send to, or nothing to drop the datagram.
    pace::task<std::optional<std::string>> resolve(std::string host)
    {
        if (detail::is_numeric_host(host))
        {
            co_return host;
        }
        if (host.empty() || (configured_only_ && !names_))
        {
            co_return std::nullopt;
        }
        if (const auto found = failed_names_.find(host); found != failed_names_.end())
        {
            if (clock::now() < found->second)
            {
                co_return std::nullopt;
            }
            failed_names_.erase(found);
        }
        if (!resolver_ && !names_)
        {
            resolver_.emplace(socket_.context());
        }
        std::error_code failure;
        pace::dns::resolution resolution;
        try
        {
            if (names_)
            {
                // Through the node's DNS client: its order already follows the strategy, so keep it.
                auto found = co_await pace::with_deadline(
                    pace::deadline::after(resolve_timeout_),
                    names_->resolve(host, dual_stack_ ? strategy_ : query_strategy::ipv4_only)
                );
                for (auto& address : found.addresses)
                {
                    const auto type =
                        address.find(':') != std::string::npos ? pace::dns::family::ipv6 : pace::dns::family::ipv4;
                    resolution.addresses.push_back({.type = type, .text = std::move(address)});
                }
            }
            else
            {
                resolution = co_await pace::with_deadline(
                    pace::deadline::after(resolve_timeout_),
                    resolver_->resolve(host, dual_stack_ ? pace::dns::family::any : pace::dns::family::ipv4)
                );
            }
        }
        catch (const std::system_error& error)
        {
            failure = error.code();
        }
        if (closed_)
        {
            throw_canceled();
        }
        if (failure)
        {
            const auto token = co_await pace::this_task::cancellation();
            if (token.cancelled())
            {
                throw std::system_error(token.error(), "direct UDP resolve");
            }
            log::debug("direct: UDP peer {} did not resolve: {}", host, failure.message());
            // Limit memory even for a long-lived session sending to many different names.
            constexpr std::size_t max_failures = 64;
            if (failed_names_.size() >= max_failures)
            {
                failed_names_.erase(failed_names_.begin());
            }
            failed_names_[host] = clock::now() + negative_ttl_;
            co_return std::nullopt;
        }
        // Both resolvers manage their own positive cache. A second cache here would ignore TTLs,
        // disable_cache rules and a clear_cache() while the UDP session stays open.
        co_return names_ ? first_usable(resolution) : pick(resolution);
    }

    std::optional<std::string> first_usable(const pace::dns::resolution& resolution) const
    {
        for (const auto& address : resolution.addresses)
        {
            if (dual_stack_ || address.type == pace::dns::family::ipv4)
            {
                return address.text;
            }
        }
        return std::nullopt;
    }

    std::optional<std::string> pick(const pace::dns::resolution& resolution) const
    {
        const auto preferred = prefer_ipv6_ ? pace::dns::family::ipv6 : pace::dns::family::ipv4;
        const auto usable = [&](const pace::dns::address& address)
        { return dual_stack_ || address.type == pace::dns::family::ipv4; };
        for (const auto& address : resolution.addresses)
        {
            if (address.type == preferred && usable(address))
            {
                return address.text;
            }
        }
        for (const auto& address : resolution.addresses)
        {
            if (usable(address))
            {
                return address.text;
            }
        }
        return std::nullopt;
    }

    pace::udp::socket socket_;
    bool dual_stack_;
    std::chrono::milliseconds resolve_timeout_;
    std::chrono::milliseconds negative_ttl_;
    bool prefer_ipv6_;
    resolver* names_;
    std::optional<query_strategy> strategy_;
    std::optional<target> fixed_;
    bool configured_only_;
    std::optional<std::string> resolved_;
    bool closed_ = false;
    std::optional<pace::dns::resolver> resolver_;
    std::unordered_map<std::string, clock::time_point> failed_names_;
};
} // namespace

direct_outbound::direct_outbound(std::string tag, direct_options options)
    : tag_(std::move(tag))
    , options_(std::move(options))
    , egress_(std::make_shared<const egress_binding>(options_.egress))
    , names_(options_.name_resolver)
{
    if (options_.connect_timeout <= std::chrono::milliseconds::zero()
        || options_.resolve_timeout <= std::chrono::milliseconds::zero())
    {
        throw std::invalid_argument("direct outbound: timeouts must be positive");
    }
}

std::string_view direct_outbound::tag() const noexcept
{
    return tag_;
}

void direct_outbound::set_egress(egress_binding egress)
{
    auto next = std::make_shared<const egress_binding>(std::move(egress));
    const std::lock_guard lock(egress_mutex_);
    egress_ = std::move(next);
}

std::shared_ptr<const egress_binding> direct_outbound::egress() const
{
    const std::lock_guard lock(egress_mutex_);
    return egress_;
}

void direct_outbound::set_name_resolver(resolver* names) noexcept
{
    names_.store(names, std::memory_order_release);
}

resolver* direct_outbound::name_resolver() const noexcept
{
    return names_.load(std::memory_order_acquire);
}

pace::task<std::unique_ptr<stream>> direct_outbound::connect(const session_meta& session)
{
    std::string host = session.destination.host;
    const std::uint16_t port = session.destination.port;
    if (host.empty() || port == 0)
    {
        throw std::system_error(std::make_error_code(std::errc::invalid_argument), "direct: no TCP destination");
    }
    // One snapshot per connection: a concurrent set_egress() affects the next connection, never half of this one.
    const auto egress = this->egress();
    auto* names = name_resolver();
    if (options_.require_configured_dns && !names && !detail::is_numeric_host(host))
    {
        throw std::system_error(std::make_error_code(std::errc::host_unreachable), "VPN requires configured DNS");
    }
    pace::client_options options{.transport = connect_options_for(*egress)};
    auto connection = co_await pace::with_deadline(
        pace::deadline::after(options_.connect_timeout),
        connect_tcp(std::move(host), port, std::move(options), names, options_.domain_strategy)
    );
    try
    {
        connection.set_no_delay();
    }
    catch (const std::system_error&)
    {
        // Latency tuning only; the connection works without it.
    }
    co_return make_stream(std::move(connection));
}

pace::task<std::unique_ptr<datagram_session>> direct_outbound::open_datagram(const session_meta& session)
{
    const auto egress = this->egress();
    auto& io = pace::this_context();
    pace::socket_options native;
    native.mark = egress->mark;
    if (egress->interface_index.value_or(0))
    {
        native.interface_index = egress->interface_index;
    }
    auto socket = open_udp(io, native, session);
    const bool dual_stack = socket.local_endpoint().family == pace::address_family::ipv6;
#if defined(_WIN32) || defined(__APPLE__)
    // PACE applies the native family binding before bind(). Keep the supplementary
    // best-effort IPv4 setting for mapped peers until TabNahida/PACE#83 is available.
    if (dual_stack && native.interface_index)
    {
#ifdef _WIN32
        const auto index = ::htonl(*native.interface_index);
        (void)::setsockopt(
            socket.native_handle(),
            IPPROTO_IP,
            IP_UNICAST_IF,
            reinterpret_cast<const char*>(&index),
            sizeof(index)
        );
#else
        const auto index = static_cast<int>(*native.interface_index);
        (void)::setsockopt(socket.native_handle(), IPPROTO_IP, IP_BOUND_IF, &index, sizeof(index));
#endif
    }
#endif
    if (egress->protect)
    {
        egress->protect(socket.native_handle());
    }
    co_return std::make_unique<direct_datagram>(
        std::move(socket),
        dual_stack,
        options_,
        name_resolver(),
        session.fixed_destination ? std::optional(session.destination) : std::nullopt
    );
}
} // namespace tau::edge
