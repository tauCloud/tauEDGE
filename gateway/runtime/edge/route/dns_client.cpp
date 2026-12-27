#include <pace/dns.hpp>
#include <pace/runtime/channel.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/task_group.hpp>
#include <pace/runtime/this_context.hpp>

#include <algorithm>
#include <atomic>
#include <list>
#include <mutex>
#include <random>
#include <stdexcept>
#include <system_error>
#include <unordered_map>
#include <utility>

#include <edge/core/detail/address.hpp>
#include <edge/core/detail/context_pool.hpp>
#include <edge/core/detail/owned_stream.hpp>
#include <edge/core/detail/session_text.hpp>
#include <edge/core/dns_message.hpp>
#include <edge/core/log.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/route/dns_client.hpp>

namespace tau::edge::route
{
namespace
{
using clock = std::chrono::steady_clock;

enum class server_kind
{
    udp,
    tcp,
    tls,
    https,
    quic,
    local,
};

/// The result of one upstream query for one name and type.
struct lookup_outcome
{
    /// Transport failure, timeout or SERVFAIL/REFUSED: not cached, reported as an exception.
    std::error_code error{};
    dns_wire::rcode code = dns_wire::rcode::no_error;
    std::vector<std::string> addresses{};
    std::chrono::seconds ttl{0};
    /// The negative-caching TTL the server's SOA allows, if it sent one.
    std::optional<std::chrono::seconds> negative_ttl{};
};

using shared_outcome = std::shared_ptr<const lookup_outcome>;

std::uint16_t random_id()
{
    thread_local std::mt19937 engine{std::random_device{}()};
    return static_cast<std::uint16_t>(std::uniform_int_distribution<unsigned>(0, 0xffff)(engine));
}

/// "host", "host:port", "[v6]", "[v6]:port" into host and port (`fallback` when absent).
std::pair<std::string, std::uint16_t> split_host_port(std::string_view text, std::uint16_t fallback)
{
    std::string_view host = text;
    std::string_view port;
    if (text.starts_with('['))
    {
        const auto close = text.find(']');
        if (close == std::string_view::npos)
        {
            throw std::invalid_argument("unterminated '[' in " + std::string(text));
        }
        host = text.substr(1, close - 1);
        if (close + 1 < text.size())
        {
            if (text[close + 1] != ':')
            {
                throw std::invalid_argument("expected ':port' after ']' in " + std::string(text));
            }
            port = text.substr(close + 2);
        }
    }
    else if (std::ranges::count(text, ':') == 1)
    {
        const auto colon = text.find(':');
        host = text.substr(0, colon);
        port = text.substr(colon + 1);
    }
    std::uint16_t number = fallback;
    if (!port.empty())
    {
        unsigned value = 0;
        for (const char c : port)
        {
            if (c < '0' || c > '9' || (value = value * 10 + static_cast<unsigned>(c - '0')) > 65535)
            {
                throw std::invalid_argument("bad port in " + std::string(text));
            }
        }
        if (value == 0)
        {
            throw std::invalid_argument("bad port in " + std::string(text));
        }
        number = static_cast<std::uint16_t>(value);
    }
    if (host.empty())
    {
        throw std::invalid_argument("no host in " + std::string(text));
    }
    return {std::string(host), number};
}

std::string endpoint_text(const std::string& host, std::uint16_t port)
{
    return host.find(':') != std::string::npos ? "[" + host + "]:" + std::to_string(port)
                                               : host + ":" + std::to_string(port);
}

bool is_numeric(std::string_view host)
{
    return pace::net::ip_address::parse(host).has_value();
}

// A resolver can release its connection before PACE's HTTP/2 or QUIC tasks finish using the transport.
// The pool owns one reference, each dial and its resulting connection own one more. The factories use
// weak references so saving the resolver options never keeps an outbound alive.
struct detour_lifetime
{
    // Synchronize admission with retirement. A QUIC detour can still ask for a name while it closes.
    std::mutex mutex;
    bool draining = false;

    void require_active() const
    {
        if (draining)
        {
            throw std::system_error(std::make_error_code(std::errc::operation_canceled), "dns: detour retired");
        }
    }
};

#ifdef PACE_HAS_DNS_ENCRYPTED
using lease = std::shared_ptr<detour_lifetime>;

lease borrow(const std::weak_ptr<detour_lifetime>& lifetime)
{
    auto held = lifetime.lock();
    if (!held)
    {
        throw std::system_error(std::make_error_code(std::errc::operation_canceled), "dns: detour retired");
    }
    const std::lock_guard lock(held->mutex);
    held->require_active();
    return held;
}

session_meta dns_session(network transport, const std::string& host, std::uint16_t port)
{
    return {
        .id = next_session_id(),
        .inbound_tag = "dns",
        .transport = transport,
        .destination = {host, port},
        .fixed_destination = true,
    };
}

pace::task<pace::any_stream> dial_stream(lease held, outbound* via, pace::tcp::endpoint peer)
{
    const auto session = dns_session(network::tcp, peer.address, peer.port);
    auto connection = co_await via->connect(session);
    co_return detail::owned_stream(std::move(connection), std::move(held));
}

#ifdef PACE_HAS_DOQ
struct dns_datagrams
{
    lease held;
    std::unique_ptr<datagram_session> path;
    pace::udp::endpoint server;

    pace::task<std::size_t> send_to(std::span<const std::byte> bytes, pace::udp::endpoint peer)
    {
        if (peer.address != server.address || peer.port != server.port || peer.scope_id != server.scope_id)
        {
            throw std::system_error(std::make_error_code(std::errc::invalid_argument), "dns: unexpected DoQ peer");
        }
        const target destination{server.address, server.port};
        co_await path->send(destination, bytes);
        co_return bytes.size();
    }

    pace::task<pace::received_datagram<pace::udp::endpoint>> receive_from(std::span<std::byte> bytes)
    {
        // PACE supplies a full 65535-byte buffer and requires the original numeric spelling of the sender.
        for (;;)
        {
            auto packet = co_await path->receive(bytes);
            if (packet.peer.port == server.port && detail::same_host(packet.peer.host, server.address))
            {
                co_return pace::received_datagram<pace::udp::endpoint>{packet.size, server};
            }
        }
    }

    void close() noexcept
    {
        path->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept
    {
        return path->context();
    }
};

pace::task<pace::any_datagram_transport<pace::udp::endpoint>> dial_datagram(
    lease held,
    outbound* via,
    pace::udp::endpoint peer
)
{
    const auto session = dns_session(network::udp, peer.address, peer.port);
    auto path = co_await via->open_datagram(session);
    co_return dns_datagrams{std::move(held), std::move(path), std::move(peer)};
}
#endif

pace::dns::custom_transport custom_route(outbound* via, std::weak_ptr<detour_lifetime> lifetime, bool datagrams)
{
    pace::dns::custom_transport result;
    if (via && !datagrams)
    {
        result.open_stream = [via, lifetime](const pace::tcp::endpoint& peer)
        { return dial_stream(borrow(lifetime), via, peer); };
    }
#ifdef PACE_HAS_DOQ
    else if (via)
    {
        result.open_datagram = [via, lifetime](const pace::udp::endpoint& peer)
        { return dial_datagram(borrow(lifetime), via, peer); };
    }
#endif
    return result;
}
#endif

/// Encrypted exchanges can return 64 KiB even when the original UDP client advertised a smaller buffer.
/// A truncated reply carries the original question and asks the client to retry over TCP.
void limit_datagram(std::span<const std::byte> query, std::vector<std::byte>& reply)
{
    if (reply.size() <= 512)
    {
        return;
    }
    auto truncated = dns_wire::make_response(query, dns_wire::rcode::no_error);
    if (!truncated)
    {
        return;
    }
    const auto offset = truncated->size();
    const auto read = [&](std::size_t i)
    { return (std::to_integer<unsigned>(query[i]) << 8) | std::to_integer<unsigned>(query[i + 1]); };
    // For a standard single-question query the OPT record follows the question. Otherwise use the DNS default.
    if (read(6) == 0 && read(8) == 0 && read(10) && query.size() >= offset + 11 && query[offset] == std::byte{}
        && read(offset + 1) == dns_wire::type::opt && reply.size() <= std::min(read(offset + 3), 65507u))
    {
        return;
    }
    (*truncated)[2] = reply[2] | std::byte{0x02};
    (*truncated)[3] = reply[3] & std::byte{0xdf}; // omit AD when the records have been removed
    reply = std::move(*truncated);
}

std::system_error outcome_error(const lookup_outcome& outcome, std::string_view name)
{
    return std::system_error(outcome.error, "dns: " + std::string(name));
}
} // namespace

struct dns_client::implementation : std::enable_shared_from_this<implementation>
{
    struct server
    {
        dns_server config;
        server_kind kind = server_kind::udp;
        /// Plain servers.
        std::unique_ptr<dns_forwarder> forwarder;
        /// PACE servers.
        pace::dns::resolver_options resolver_options;
    };

    struct compiled_rule
    {
        rule_matcher matcher;
        const dns_rule* rule;
        std::size_t server;
    };

    struct selection
    {
        std::size_t server = 0;
        const dns_rule* rule = nullptr;
    };

    struct cache_entry
    {
        std::string key;
        shared_outcome outcome;
        clock::time_point stored;
        clock::time_point expires;
    };

    struct flight
    {
        std::vector<pace::channel<shared_outcome>> waiters;
        clock::time_point started = clock::now();
    };

    explicit implementation(dns_client_options settings)
        : options(std::move(settings))
    {
        if (options.servers.empty())
        {
            throw std::invalid_argument("dns: no servers");
        }
        if (options.timeout <= std::chrono::milliseconds::zero() || options.min_ttl > options.max_ttl
            || options.min_ttl.count() < 0 || options.negative_ttl.count() < 0)
        {
            throw std::invalid_argument("dns: bad timeout or TTL bounds");
        }
        if (!options.default_detour)
        {
            own_direct = std::make_unique<direct_outbound>("dns-direct");
        }
        for (const auto& config : options.servers)
        {
            if (config.tag.empty())
            {
                throw std::invalid_argument("dns: a server without a tag");
            }
            if (std::ranges::any_of(servers, [&](const server& other) { return other.config.tag == config.tag; }))
            {
                throw std::invalid_argument("dns: duplicate server tag " + config.tag);
            }
            try
            {
                servers.push_back(make_server(config));
            }
            catch (const std::invalid_argument& error)
            {
                throw std::invalid_argument("dns server " + config.tag + ": " + error.what());
            }
        }
        final_server = 0;
        if (!options.final_server.empty())
        {
            final_server = index_of(options.final_server, "final_server");
        }
        for (std::size_t i = 0; i < options.rules.size(); ++i)
        {
            const auto& rule = options.rules[i];
            try
            {
                rules.push_back(
                    {rule_matcher(rule.condition), &rule, rule.reject ? 0 : index_of(rule.server, "server")}
                );
            }
            catch (const std::invalid_argument& error)
            {
                throw std::invalid_argument("dns rule " + std::to_string(i) + ": " + error.what());
            }
        }
    }

    std::size_t index_of(std::string_view tag, std::string_view field) const
    {
        for (std::size_t i = 0; i < servers.size(); ++i)
        {
            if (servers[i].config.tag == tag)
            {
                return i;
            }
        }
        throw std::invalid_argument(std::string(field) + " names no server: '" + std::string(tag) + "'");
    }

    server make_server(const dns_server& config)
    {
        server result{.config = config};
        std::string_view address = config.address;
        const auto scheme_end = address.find("://");
        const std::string_view scheme = scheme_end == std::string_view::npos ? "" : address.substr(0, scheme_end);
        const std::string_view rest = scheme_end == std::string_view::npos ? address : address.substr(scheme_end + 3);
        if (address == "local")
        {
            if (config.detour)
            {
                throw std::invalid_argument("a local resolver cannot use a detour");
            }
            result.kind = server_kind::local;
        }
        else if (scheme.empty() || scheme == "udp" || scheme == "tcp")
        {
            result.kind = scheme == "tcp" ? server_kind::tcp : server_kind::udp;
            auto upstream = parse_dns_upstream(rest.ends_with('/') ? rest.substr(0, rest.size() - 1) : rest);
            outbound& via = config.detour            ? *config.detour
                            : options.default_detour ? *options.default_detour
                                                     : *own_direct;
            result.forwarder = std::make_unique<dns_forwarder>(
                via,
                dns_forwarder_options{
                    .upstreams = {std::move(upstream)},
                    .timeout = options.timeout,
                    .attempt_timeout = std::min(options.timeout, std::chrono::milliseconds(2000)),
                    .tries = 2,
                }
            );
            return result;
        }
        else if (scheme == "tls" || scheme == "quic" || scheme == "https")
        {
#ifndef PACE_HAS_DNS_ENCRYPTED
            throw std::invalid_argument("this build has no encrypted DNS");
#else
            const auto authority = scheme == "https" ? rest.substr(0, rest.find('/')) : rest;
            const std::uint16_t default_port = scheme == "https" ? 443 : 853;
            auto [host, port] = split_host_port(authority, default_port);
            const auto name = config.server_name.empty() ? host : config.server_name;
            std::vector<std::string> servers_list;
            if (is_numeric(host))
            {
                servers_list.push_back(endpoint_text(host, port));
            }
            else
            {
                for (const auto& item : config.bootstrap)
                {
                    if (!is_numeric(item))
                    {
                        throw std::invalid_argument("bootstrap addresses must be numeric: " + item);
                    }
                    servers_list.push_back(endpoint_text(item, port));
                }
                if (servers_list.empty() && (scheme != "https" || config.detour))
                {
                    throw std::invalid_argument("a domain server address needs numeric bootstrap addresses");
                }
            }
            auto& settings = result.resolver_options;
            settings.servers = std::move(servers_list);
            settings.timeout = options.timeout;
            settings.max_ttl = std::chrono::seconds(0); // this client caches
            pace::tls::config tls;
            tls.trust = config.trust;
            auto via = custom_route(config.detour, detours, scheme == "quic");
            if (scheme == "tls")
            {
                result.kind = server_kind::tls;
                settings.upstream = pace::dns::dns_over_tls(name, std::move(tls), {.via = std::move(via)});
            }
            else if (scheme == "quic")
            {
#ifdef PACE_HAS_DOQ
                result.kind = server_kind::quic;
                settings.upstream = pace::dns::dns_over_quic(name, std::move(tls), {.via = std::move(via)});
#else
                throw std::invalid_argument("this build has no DNS over QUIC");
#endif
            }
            else
            {
#ifdef PACE_HAS_DOH
                result.kind = server_kind::https;
                settings.upstream =
                    pace::dns::dns_over_https(std::string(address), std::move(tls), {.via = std::move(via)});
#else
                throw std::invalid_argument("this build has no DNS over HTTPS");
#endif
            }
#endif
        }
        else
        {
            throw std::invalid_argument("unknown scheme in " + config.address);
        }
        if (result.kind == server_kind::local)
        {
            result.resolver_options.timeout = options.timeout;
            result.resolver_options.max_ttl = std::chrono::seconds(0);
        }
        return result;
    }

    // ---- rules ---------------------------------------------------------------------------------------------------

    selection select(std::string_view name, std::optional<std::uint16_t> type, const session_meta* session) const
    {
        std::optional<pace::net::ip_address> source;
        std::optional<pace::net::ip_address> destination;
        if (session)
        {
            source = pace::net::ip_address::parse(session->source.host);
            destination = pace::net::ip_address::parse(session->destination.host);
        }
        const match_context context{
            .inbound_tag = session ? std::string_view(session->inbound_tag) : std::string_view{},
            .transport = session ? session->transport : network::udp,
            .domain = name,
            .destination_addresses = destination ? std::span<const pace::net::ip_address>(&*destination, 1)
                                                 : std::span<const pace::net::ip_address>{},
            .destination_port = session ? session->destination.port : std::uint16_t{53},
            .source_address = source,
            .source_port = session ? session->source.port : std::uint16_t{0},
            .user = session ? std::string_view(session->user) : std::string_view{},
            .protocol = "dns",
        };
        for (const auto& item : rules)
        {
            if (type && !item.rule->query_type.empty()
                && std::ranges::find(item.rule->query_type, *type) == item.rule->query_type.end())
            {
                continue;
            }
            if (item.matcher.matches(context))
            {
                return {.server = item.server, .rule = item.rule};
            }
        }
        return {.server = final_server, .rule = nullptr};
    }

    query_strategy configured_strategy(const selection& chosen) const
    {
        if (chosen.rule && chosen.rule->strategy)
        {
            return *chosen.rule->strategy;
        }
        if (const auto& own = servers[chosen.server].config.strategy)
        {
            return *own;
        }
        return options.strategy;
    }

    bool use_cache(const selection& chosen) const
    {
        return !options.disable_cache && options.cache_capacity > 0 && !(chosen.rule && chosen.rule->disable_cache);
    }

    // ---- cache (callers hold mutex) ------------------------------------------------------------------------------

    std::optional<lookup_outcome> cached(const std::string& key)
    {
        const auto found = index.find(key);
        if (found == index.end())
        {
            return std::nullopt;
        }
        const auto now = clock::now();
        if (now >= found->second->expires)
        {
            entries.erase(found->second);
            index.erase(found);
            return std::nullopt;
        }
        entries.splice(entries.begin(), entries, found->second);
        lookup_outcome copy = *found->second->outcome;
        const auto remaining = std::chrono::ceil<std::chrono::seconds>(found->second->expires - now);
        copy.ttl = std::max(remaining, std::chrono::seconds(0));
        return copy;
    }

    void store(const std::string& key, const shared_outcome& outcome)
    {
        auto lifetime = outcome->ttl;
        if (outcome->addresses.empty())
        {
            lifetime =
                outcome->negative_ttl ? std::min(*outcome->negative_ttl, options.negative_ttl) : options.negative_ttl;
        }
        else
        {
            lifetime = std::clamp(lifetime, options.min_ttl, options.max_ttl);
        }
        if (lifetime <= std::chrono::seconds::zero())
        {
            return;
        }
        if (const auto found = index.find(key); found != index.end())
        {
            entries.erase(found->second);
            index.erase(found);
        }
        const auto now = clock::now();
        entries.push_front({.key = key, .outcome = outcome, .stored = now, .expires = now + lifetime});
        index[key] = entries.begin();
        while (entries.size() > options.cache_capacity)
        {
            index.erase(entries.back().key);
            entries.pop_back();
        }
    }

    // ---- upstream queries ----------------------------------------------------------------------------------------

    std::shared_ptr<implementation> begin_query()
    {
        const std::lock_guard lock(detours->mutex);
        detours->require_active();
        return shared_from_this();
    }

    pace::dns::resolver& pace_resolver(std::size_t server_index)
    {
        auto& io = pace::this_context();
        const bool routed = servers[server_index].config.detour != nullptr;
        auto& pool = routed ? detoured_resolvers : resolvers;
        if (auto* existing = pool.find(io, server_index))
        {
            return *existing;
        }
        auto client = std::make_unique<pace::dns::resolver>(io, servers[server_index].resolver_options);
        return pool.insert(io, std::move(client), server_index);
    }

    /// Plain servers use dns_forwarder for the attempt budget and the zone's negative-caching TTL.
    pace::task<lookup_outcome> query_plain(std::size_t server_index, std::string name, std::uint16_t type)
    {
        const auto& chosen = servers[server_index];
        const auto query = dns_wire::make_query(random_id(), name, type);
        session_meta meta{
            .id = next_session_id(),
            .inbound_tag = "dns",
            .transport = chosen.kind == server_kind::tcp ? network::tcp : network::udp,
        };
        const auto reply = co_await chosen.forwarder->answer(meta, query);
        if (!reply)
        {
            throw std::system_error(make_error_code(pace::dns::errc::bad_response), "dns: no reply");
        }
        const auto parsed = dns_wire::parse_address_response(*reply);
        if (!parsed || parsed->question_type != type || dns_wire::normalize_name(parsed->question_name) != name)
        {
            throw std::system_error(make_error_code(pace::dns::errc::bad_response), "dns: reply does not match");
        }
        lookup_outcome outcome;
        outcome.code = parsed->code;
        switch (parsed->code)
        {
            case dns_wire::rcode::no_error:
            case dns_wire::rcode::name_error:
                break;
            case dns_wire::rcode::server_failure:
                outcome.error = make_error_code(pace::dns::errc::server_failure);
                break;
            case dns_wire::rcode::refused:
                outcome.error = make_error_code(pace::dns::errc::refused);
                break;
            case dns_wire::rcode::format_error:
                outcome.error = make_error_code(pace::dns::errc::format_error);
                break;
            default:
                outcome.error = make_error_code(pace::dns::errc::not_implemented);
                break;
        }
        if (parsed->code == dns_wire::rcode::no_error)
        {
            outcome.addresses = parsed->addresses;
            outcome.ttl = std::chrono::seconds(parsed->ttl.value_or(0));
        }
        if (parsed->negative_ttl)
        {
            outcome.negative_ttl = std::chrono::seconds(*parsed->negative_ttl);
        }
        co_return outcome;
    }

    pace::task<lookup_outcome> query_pace(std::size_t server_index, std::string name, std::uint16_t type)
    {
        auto& lookup = pace_resolver(server_index);
        lookup_outcome outcome;
        std::error_code failure;
        pace::dns::answer found;
        try
        {
            found = co_await lookup.query(name + ".", static_cast<pace::dns::record_type>(type));
        }
        catch (const std::system_error& error)
        {
            failure = error.code();
        }
        if (failure == pace::dns::errc::not_found)
        {
            outcome.code = dns_wire::rcode::name_error;
        }
        else if (failure && failure != pace::dns::errc::no_data)
        {
            throw std::system_error(failure, "dns: " + name);
        }
        std::optional<std::chrono::seconds> ttl;
        for (const auto& record : found.records)
        {
            ttl = std::min(ttl.value_or(record.ttl), record.ttl);
            if (static_cast<std::uint16_t>(record.type) == type)
            {
                if (const auto* address = record.as_address())
                {
                    outcome.addresses.push_back(*address);
                }
            }
        }
        outcome.ttl = ttl.value_or(std::chrono::seconds(0));
        co_return outcome;
    }

    pace::task<lookup_outcome> query(std::size_t server_index, std::string name, std::uint16_t type)
    {
        ++queries;
        if (servers[server_index].forwarder)
        {
            co_return co_await query_plain(server_index, std::move(name), type);
        }
        co_return co_await query_pace(server_index, std::move(name), type);
    }

    /// Delivers `outcome` to every waiter of `trip` and caches it under `key`.
    void complete(
        const std::string& key,
        const std::shared_ptr<flight>& trip,
        const shared_outcome& outcome,
        bool cache_it
    ) noexcept
    {
        std::vector<pace::channel<shared_outcome>> waiters;
        try
        {
            const std::lock_guard lock(mutex);
            if (const auto found = flights.find(key); found != flights.end() && found->second == trip)
            {
                flights.erase(found);
            }
            waiters = std::move(trip->waiters);
            const bool cacheable =
                !outcome->error
                && (outcome->code == dns_wire::rcode::no_error || outcome->code == dns_wire::rcode::name_error);
            if (cache_it && cacheable)
            {
                store(key, outcome);
            }
        }
        catch (...)
        {
            // Out of memory while caching: the waiters below still get the answer.
        }
        for (auto& waiter : waiters)
        {
            (void)waiter.try_send(outcome);
        }
    }

    /// The upstream query behind one flight; a root task, so a cancelled first asker does not fail the others.
    static pace::task<void> fly(
        std::shared_ptr<implementation> self,
        std::shared_ptr<flight> trip,
        std::size_t server_index,
        std::string name,
        std::uint16_t type,
        std::string key,
        bool cache_it
    )
    {
        // Completes the flight however the task ends, its frame destroyed by a stopping context included.
        struct landing
        {
            implementation& owner;
            const std::string& key;
            const std::shared_ptr<flight>& trip;
            bool cache_it;
            shared_outcome outcome;

            ~landing()
            {
                try
                {
                    if (!outcome)
                    {
                        outcome = std::make_shared<const lookup_outcome>(
                            lookup_outcome{.error = std::make_error_code(std::errc::operation_canceled)}
                        );
                    }
                }
                catch (...)
                {
                    return; // no memory for the outcome: the waiters time out
                }
                owner.complete(key, trip, outcome, cache_it);
            }
        } done{*self, key, trip, cache_it, nullptr};

        lookup_outcome outcome;
        try
        {
            outcome = co_await pace::with_deadline(
                pace::deadline::after(self->options.timeout),
                self->query(server_index, name, type)
            );
        }
        catch (const std::system_error& error)
        {
            outcome = lookup_outcome{.error = error.code()};
            log::debug(
                "dns: {} type {} via {} failed: {}",
                name,
                type,
                self->servers[server_index].config.tag,
                error.what()
            );
        }
        catch (const std::exception& error)
        {
            outcome = lookup_outcome{.error = std::make_error_code(std::errc::io_error)};
            log::warn("dns: {} via {}: {}", name, self->servers[server_index].config.tag, error.what());
        }
        done.outcome = std::make_shared<const lookup_outcome>(std::move(outcome));
    }

    /// One name and type at one server, from the cache or a (shared) upstream query.
    pace::task<lookup_outcome> lookup(std::size_t server_index, std::string name, std::uint16_t type, bool cache_it)
    {
        std::string key = std::to_string(server_index);
        key.push_back('\0');
        key += name;
        key.push_back('\0');
        key += std::to_string(type);
        pace::channel<shared_outcome> reply(pace::this_context(), 1);
        std::shared_ptr<flight> leading;
        {
            const std::lock_guard lock(mutex);
            if (cache_it)
            {
                if (auto hit = cached(key))
                {
                    co_return std::move(*hit);
                }
            }
            auto& slot = flights[key];
            // A flight that outlived its budget lost its task (its context stopped before it ran): start over.
            if (!slot || clock::now() - slot->started > 2 * options.timeout + std::chrono::seconds(1))
            {
                slot = std::make_shared<flight>();
                leading = slot;
            }
            slot->waiters.push_back(reply);
        }
        if (leading)
        {
            pace::this_context().spawn(fly(shared_from_this(), leading, server_index, name, type, key, cache_it));
        }
        std::optional<shared_outcome> outcome;
        co_await pace::with_deadline(
            pace::deadline::after(2 * options.timeout + std::chrono::seconds(1)),
            [&]() -> pace::task<void> { outcome = co_await reply.receive(); }
        );
        if (!outcome || !*outcome)
        {
            throw std::system_error(std::make_error_code(std::errc::operation_canceled), "dns");
        }
        co_return **outcome;
    }

    /// One family of resolve(): A or AAAA through the server the rules choose.
    pace::task<lookup_outcome> lookup_family(std::string name, std::uint16_t type, const session_meta* session)
    {
        const auto chosen = select(name, type, session);
        if (chosen.rule && chosen.rule->reject)
        {
            co_return lookup_outcome{.error = make_error_code(pace::dns::errc::refused)};
        }
        co_return co_await lookup(chosen.server, std::move(name), type, use_cache(chosen));
    }

    dns_client_options options;
    std::unique_ptr<direct_outbound> own_direct;
    std::vector<server> servers;
    std::vector<compiled_rule> rules;
    std::size_t final_server = 0;
    std::atomic<std::uint64_t> queries{0};

    mutable std::mutex mutex;
    std::list<cache_entry> entries;
    std::unordered_map<std::string, std::list<cache_entry>::iterator> index;
    std::unordered_map<std::string, std::shared_ptr<flight>> flights;
    std::shared_ptr<detour_lifetime> detours = std::make_shared<detour_lifetime>();
    detail::context_pool<pace::dns::resolver> detoured_resolvers;
    detail::context_pool<pace::dns::resolver> resolvers;
};

dns_client::dns_client(dns_client_options options)
    : impl_(std::make_shared<implementation>(std::move(options)))
{
}

dns_client::~dns_client() = default;

bool dns_client::idle() const noexcept
{
    // Every resolve(), answer() and detached fly() pins impl_ for its whole lifetime. The flights map can
    // already have dropped an old query after its waiters timed out, even though its detour is still in use.
    return impl_.use_count() == 1;
}

bool dns_client::drain_detours() noexcept
{
    {
        // Block all new queries, including plain dns_forwarder calls through a retiring proxy.
        // An already admitted query owns a reference until its last detached flight completes.
        const std::lock_guard lock(impl_->detours->mutex);
        impl_->detours->draining = true;
        if (!idle())
        {
            return false;
        }
    }
    return impl_->detoured_resolvers.try_retire() && impl_->detours.use_count() == 1;
}

bool dns_client::try_retire() noexcept
{
    return drain_detours() && impl_->resolvers.try_retire();
}

std::string_view dns_client::server_for(std::string_view name, std::uint16_t type, const session_meta* session) const
{
    const auto normalized = normalize_domain(name);
    const auto chosen = impl_->select(normalized, type, session);
    if (chosen.rule && chosen.rule->reject)
    {
        return {};
    }
    return impl_->servers[chosen.server].config.tag;
}

void dns_client::clear_cache()
{
    const std::lock_guard lock(impl_->mutex);
    impl_->entries.clear();
    impl_->index.clear();
}

std::size_t dns_client::cache_size() const
{
    const std::lock_guard lock(impl_->mutex);
    return impl_->entries.size();
}

std::uint64_t dns_client::upstream_queries() const noexcept
{
    return impl_->queries.load(std::memory_order_relaxed);
}

pace::task<resolved_addresses> dns_client::resolve(std::string host, std::optional<query_strategy> strategy)
{
    auto self = impl_->begin_query();
    if (const auto address = pace::net::ip_address::parse(host))
    {
        const bool v6 = address->family() == pace::address_family::ipv6;
        if ((strategy == query_strategy::ipv4_only && v6) || (strategy == query_strategy::ipv6_only && !v6))
        {
            throw std::system_error(make_error_code(pace::dns::errc::no_data), "dns: " + host);
        }
        co_return resolved_addresses{.addresses = {std::move(host)}, .ttl = std::chrono::seconds(0)};
    }
    auto name = normalize_domain(host);
    if (name.empty())
    {
        throw std::system_error(make_error_code(pace::dns::errc::not_found), "dns: empty name");
    }
    const auto configured = self->configured_strategy(self->select(name, std::nullopt, nullptr));
    query_strategy effective = strategy.value_or(configured);
    // A configured single family wins over a request for the other one: that family has no answer.
    if ((configured == query_strategy::ipv4_only && effective == query_strategy::ipv6_only)
        || (configured == query_strategy::ipv6_only && effective == query_strategy::ipv4_only))
    {
        throw std::system_error(make_error_code(pace::dns::errc::no_data), "dns: " + name);
    }
    if (configured == query_strategy::ipv4_only || configured == query_strategy::ipv6_only)
    {
        effective = configured;
    }

    std::vector<lookup_outcome> outcomes;
    if (effective == query_strategy::ipv4_only || effective == query_strategy::ipv6_only)
    {
        const auto type = effective == query_strategy::ipv4_only ? dns_wire::type::a : dns_wire::type::aaaa;
        outcomes.push_back(co_await self->lookup_family(name, type, nullptr));
    }
    else
    {
        const bool v4_first = effective == query_strategy::prefer_ipv4;
        outcomes.resize(2);
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> pace::task<void>
            {
                for (std::size_t i = 0; i < 2; ++i)
                {
                    const auto type = (i == 0) == v4_first ? dns_wire::type::a : dns_wire::type::aaaa;
                    (void)group.spawn(
                        [&, i, type]() -> pace::task<void>
                        {
                            try
                            {
                                outcomes[i] = co_await self->lookup_family(name, type, nullptr);
                            }
                            catch (const std::system_error& error)
                            {
                                outcomes[i] = lookup_outcome{.error = error.code()};
                            }
                        }
                    );
                }
                co_return;
            }
        );
    }

    resolved_addresses result;
    std::optional<std::chrono::seconds> ttl;
    std::error_code failure;
    bool not_found = false;
    for (const auto& outcome : outcomes)
    {
        if (outcome.error)
        {
            failure = failure ? failure : outcome.error;
            continue;
        }
        if (outcome.code == dns_wire::rcode::name_error)
        {
            not_found = true;
            continue;
        }
        if (!outcome.addresses.empty())
        {
            result.addresses.insert(result.addresses.end(), outcome.addresses.begin(), outcome.addresses.end());
            ttl = std::min(ttl.value_or(outcome.ttl), outcome.ttl);
        }
    }
    if (!result.addresses.empty())
    {
        result.ttl = ttl.value_or(std::chrono::seconds(0));
        co_return result;
    }
    if (failure)
    {
        throw std::system_error(failure, "dns: " + name);
    }
    throw std::system_error(
        make_error_code(not_found ? pace::dns::errc::not_found : pace::dns::errc::no_data),
        "dns: " + name
    );
}

pace::task<std::optional<std::vector<std::byte>>> dns_client::answer(
    const session_meta& session,
    std::vector<std::byte> query
)
{
    auto self = impl_->begin_query();
    const auto question = dns_wire::parse_query(query);
    if (!question)
    {
        co_return std::nullopt;
    }
    const auto name = normalize_domain(question->name);
    const auto chosen = self->select(name, question->type, &session);
    if (chosen.rule && chosen.rule->reject)
    {
        co_return dns_wire::make_response(query, dns_wire::rcode::refused);
    }
    const bool address_query =
        question->klass == 1 && (question->type == dns_wire::type::a || question->type == dns_wire::type::aaaa);
    if (address_query)
    {
        const auto configured = self->configured_strategy(chosen);
        const bool ipv4 = question->type == dns_wire::type::a;
        if ((configured == query_strategy::ipv4_only && !ipv4) || (configured == query_strategy::ipv6_only && ipv4)
            || name.empty())
        {
            co_return dns_wire::make_response(query, dns_wire::rcode::no_error);
        }
        const auto outcome = co_await self->lookup(chosen.server, name, question->type, self->use_cache(chosen));
        if (outcome.error)
        {
            throw outcome_error(outcome, name);
        }
        std::vector<dns_wire::answer_record> answers;
        const auto ttl = static_cast<std::uint32_t>(std::max<std::chrono::seconds::rep>(outcome.ttl.count(), 0));
        for (const auto& text : outcome.addresses)
        {
            if (auto data = dns_wire::address_rdata(text))
            {
                answers.push_back({.type = question->type, .ttl = ttl, .data = std::move(*data)});
            }
        }
        co_return dns_wire::make_response(query, outcome.code, answers);
    }

    auto& server = self->servers[chosen.server];
    if (server.forwarder)
    {
        ++self->queries;
        session_meta meta = session;
        if (server.kind == server_kind::tcp)
        {
            meta.transport = network::tcp;
        }
        co_return co_await server.forwarder->answer(meta, std::move(query));
    }

    // Raw exchange preserves unknown RR types, authority/additional records and DNSSEC data.
    // PACE accepts one standard IN question and excludes zone transfers.
    if (question->klass != 1 || question->type == 251 || question->type == 252)
    {
        co_return dns_wire::make_response(query, dns_wire::rcode::refused);
    }
    ++self->queries;
    auto& lookup = self->pace_resolver(chosen.server);
    std::vector<std::byte> reply;
    try
    {
        reply = co_await pace::with_deadline(pace::deadline::after(self->options.timeout), lookup.exchange(query));
    }
    catch (const std::invalid_argument&)
    {
        co_return dns_wire::make_response(query, dns_wire::rcode::format_error);
    }
    if (session.transport == network::udp)
    {
        limit_datagram(query, reply);
    }
    co_return reply;
}
} // namespace tau::edge::route
