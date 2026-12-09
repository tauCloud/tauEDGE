#include <pace/dns.hpp>
#include <pace/net/client_options.hpp>
#include <pace/net/tcp.hpp>
#include <pace/net/udp.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/this_context.hpp>

#include <algorithm>
#include <stdexcept>
#include <system_error>
#include <unordered_map>
#include <utility>

#include <edge/core/log.hpp>
#include <edge/core/outbound/direct.hpp>
#include <tau/tun/address.hpp>
#include <tau/tun/route.hpp>

namespace tau::edge
{
namespace
{
using clock = std::chrono::steady_clock;

bool is_numeric(std::string_view host)
{
    return tau::tun::ip_address::parse(host).has_value();
}

bool is_cancellation(const std::error_code& code)
{
    return code == std::errc::operation_canceled || code == std::errc::timed_out;
}

[[noreturn]] void throw_canceled()
{
    throw std::system_error(std::make_error_code(std::errc::operation_canceled));
}

/// A dual-stack socket reports IPv4 peers as ::ffff:a.b.c.d; sessions speak plain IPv4.
std::string unmap_ipv4(std::string address)
{
    constexpr std::string_view prefix = "::ffff:";
    if (address.size() > prefix.size() && address.starts_with(prefix)
        && address.find('.', prefix.size()) != std::string::npos)
    {
        address.erase(0, prefix.size());
    }
    return address;
}

pace::tcp::connect_options connect_options_for(const egress_binding& egress)
{
    pace::tcp::connect_options options;
    options.socket.interface_index = egress.interface_index;
    options.socket.mark = egress.mark;
    options.pre_connect = egress.protect;
    return options;
}

pace::task<pace::tcp::stream> connect_tcp(std::string host, std::uint16_t port, pace::client_options options)
{
    if (is_numeric(host))
    {
        co_return co_await pace::tcp::connect(pace::tcp::endpoint{std::move(host), port}, std::move(options));
    }
    // PACE's hostname connect resolves A and AAAA concurrently and races the attempts (happy eyeballs). Its resolver
    // sockets are not bound to the egress: in TUN global mode lookups enter the tunnel and come back out through the
    // DNS hijack or this outbound's own bound UDP, which ends the loop there.
    co_return co_await pace::tcp::connect(std::move(host), port, std::move(options));
}

pace::udp::socket open_udp(pace::io_context& io, const pace::socket_options& options)
{
    try
    {
        return pace::udp::socket(io, {"::", 0}, {.ipv6_only = false, .socket = options});
    }
    catch (const std::system_error&)
    {
        // No IPv6 on this host: IPv4 only. A genuine option error fails again below and propagates.
        return pace::udp::socket(io, {"0.0.0.0", 0}, {.socket = options});
    }
}

class direct_datagram final : public datagram_session
{
public:
    direct_datagram(pace::udp::socket socket, bool dual_stack, const direct_options& options)
        : socket_(std::move(socket))
        , dual_stack_(dual_stack)
        , resolve_timeout_(options.resolve_timeout)
        , negative_ttl_(options.negative_resolve_ttl)
        , prefer_ipv6_(options.prefer_ipv6)
    {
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
            co_return received{
                .size = datagram.size,
                .peer = {.host = unmap_ipv4(std::move(datagram.sender.address)), .port = datagram.sender.port},
            };
        }
    }

    pace::task<void> send(const target& peer, std::span<const std::byte> payload) override
    {
        if (closed_)
        {
            throw_canceled();
        }
        const std::uint16_t port = peer.port;
        auto address = co_await resolve(peer.host);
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
        if (is_cancellation(failure))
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
    struct cached_name
    {
        std::optional<std::string> address; ///< Empty: the lookup failed.
        clock::time_point expires = clock::time_point::max();
    };

    /// The numeric address to send to, or nothing to drop the datagram.
    pace::task<std::optional<std::string>> resolve(std::string host)
    {
        if (is_numeric(host))
        {
            co_return host;
        }
        if (host.empty())
        {
            co_return std::nullopt;
        }
        if (const auto found = names_.find(host); found != names_.end())
        {
            if (clock::now() < found->second.expires)
            {
                co_return found->second.address;
            }
            names_.erase(found);
        }
        if (!resolver_)
        {
            resolver_.emplace(socket_.context());
        }
        std::error_code failure;
        pace::dns::resolution resolution;
        try
        {
            resolution = co_await pace::with_deadline(
                pace::deadline::after(resolve_timeout_),
                resolver_->resolve(host, dual_stack_ ? pace::dns::family::any : pace::dns::family::ipv4)
            );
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
            names_[host] = {.address = std::nullopt, .expires = clock::now() + negative_ttl_};
            co_return std::nullopt;
        }
        auto chosen = pick(resolution);
        names_[host] = {.address = chosen};
        co_return chosen;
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
    bool closed_ = false;
    std::optional<pace::dns::resolver> resolver_;
    std::unordered_map<std::string, cached_name> names_;
};
} // namespace

direct_outbound::direct_outbound(std::string tag, direct_options options)
    : tag_(std::move(tag))
    , options_(std::move(options))
    , egress_(std::make_shared<const egress_binding>(options_.egress))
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
    pace::client_options options{.transport = connect_options_for(*egress)};
    auto connection = co_await pace::with_deadline(
        pace::deadline::after(options_.connect_timeout),
        connect_tcp(std::move(host), port, std::move(options))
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

pace::task<std::unique_ptr<datagram_session>> direct_outbound::open_datagram(const session_meta&)
{
    const auto egress = this->egress();
    auto& io = pace::this_context();
    auto socket = open_udp(io, {.mark = egress->mark});
    const bool dual_stack = socket.local_endpoint().family == pace::address_family::ipv6;
    if (egress->interface_index && *egress->interface_index != 0)
    {
        // PACE's interface_index sets only the IPv6 option on a dual-stack socket; tau_tun also sets the IPv4 one,
        // which Windows needs for IPv4-mapped peers.
        const auto family = dual_stack ? tau::tun::ip_version::v6 : tau::tun::ip_version::v4;
        if (const auto error = tau::tun::bind_to_interface(
                static_cast<tau::tun::native_socket>(socket.native_handle()),
                family,
                *egress->interface_index
            ))
        {
            throw std::system_error(error, "direct: bind UDP socket to interface");
        }
    }
    if (egress->protect)
    {
        egress->protect(socket.native_handle());
    }
    co_return std::make_unique<direct_datagram>(std::move(socket), dual_stack, options_);
}
} // namespace tau::edge
