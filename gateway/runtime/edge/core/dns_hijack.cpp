#include <pace/dns/resolver.hpp>
#include <pace/net/address.hpp>
#include <pace/net/stream_io.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/task_group.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <deque>
#include <exception>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>

#include <edge/core/detail/session_text.hpp>
#include <edge/core/dns_hijack.hpp>
#include <edge/core/dns_message.hpp>
#include <edge/core/log.hpp>

namespace tau::edge
{
namespace
{
constexpr std::size_t dns_header_size = 12;
constexpr std::size_t max_dns_message = 65535;

std::uint16_t read_u16(std::span<const std::byte> bytes, std::size_t offset)
{
    return static_cast<std::uint16_t>(
        (std::to_integer<unsigned>(bytes[offset]) << 8) | std::to_integer<unsigned>(bytes[offset + 1])
    );
}

void write_u16(std::span<std::byte> bytes, std::size_t offset, std::uint16_t value)
{
    bytes[offset] = static_cast<std::byte>(value >> 8);
    bytes[offset + 1] = static_cast<std::byte>(value & 0xff);
}

bool is_response(std::span<const std::byte> message)
{
    return message.size() >= dns_header_size && (std::to_integer<unsigned>(message[2]) & 0x80) != 0;
}

/// The reply carries the query's ID and has QR set. Together with a fresh socket per query, enough to reject stray
/// and spoofed datagrams.
bool answers(std::span<const std::byte> reply, std::span<const std::byte> query)
{
    return is_response(reply) && query.size() >= dns_header_size && read_u16(reply, 0) == read_u16(query, 0);
}

bool is_truncated(std::span<const std::byte> message)
{
    return message.size() >= dns_header_size && (std::to_integer<unsigned>(message[2]) & 0x02) != 0;
}

bool same_endpoint(const target& a, const target& b)
{
    if (a.port != b.port)
    {
        return false;
    }
    const auto left = pace::net::ip_address::parse(a.host);
    const auto right = pace::net::ip_address::parse(b.host);
    return left && right ? *left == *right : a.host == b.host;
}

/// The end of the question section, or nothing when it runs past the message.
std::optional<std::size_t> question_end(std::span<const std::byte> message)
{
    const auto count = read_u16(message, 4);
    std::size_t offset = dns_header_size;
    for (unsigned question = 0; question < count; ++question)
    {
        while (true)
        {
            if (offset >= message.size())
            {
                return std::nullopt;
            }
            const auto length = std::to_integer<unsigned>(message[offset]);
            if (length == 0)
            {
                ++offset;
                break;
            }
            if ((length & 0xc0) == 0xc0)
            {
                offset += 2;
                break;
            }
            if ((length & 0xc0) != 0)
            {
                return std::nullopt;
            }
            offset += 1 + length;
        }
        offset += 4; // QTYPE, QCLASS
        if (offset > message.size())
        {
            return std::nullopt;
        }
    }
    return offset;
}

/// One UDP session's in-flight queries and its reply queue: answers finish in any order, but the session allows one
/// send at a time.
struct hijacked_datagrams
{
    const session_meta& session;
    datagram_session& client;
    std::size_t pending = 0;
    bool sending = false;
    std::deque<std::pair<target, std::vector<std::byte>>> replies;
};

class pending_slot
{
public:
    explicit pending_slot(std::size_t& count) noexcept
        : count_(count)
    {
    }

    ~pending_slot()
    {
        --count_;
    }

    pending_slot(const pending_slot&) = delete;
    pending_slot& operator=(const pending_slot&) = delete;

private:
    std::size_t& count_;
};

pace::task<void> send_replies(hijacked_datagrams& state)
{
    if (state.sending)
    {
        co_return; // the task already sending drains the queue
    }
    state.sending = true;
    try
    {
        while (!state.replies.empty())
        {
            auto [peer, reply] = std::move(state.replies.front());
            state.replies.pop_front();
            co_await state.client.send(peer, reply);
        }
    }
    catch (const std::exception& error)
    {
        log::debug("[{}] dns hijack: reply not sent: {}", state.session.id, error.what());
        state.replies.clear();
    }
    state.sending = false;
}
} // namespace

std::optional<std::vector<std::byte>> make_dns_servfail(std::span<const std::byte> query)
{
    if (query.size() < dns_header_size || is_response(query))
    {
        return std::nullopt;
    }
    const auto end = question_end(query);
    std::vector<std::byte> reply(
        query.begin(),
        query.begin() + static_cast<std::ptrdiff_t>(end.value_or(dns_header_size))
    );
    // QR, the query's opcode and RD; then RA and RCODE 2 (SERVFAIL).
    reply[2] = static_cast<std::byte>(0x80 | (std::to_integer<unsigned>(query[2]) & 0x79));
    reply[3] = std::byte{0x82};
    if (!end)
    {
        write_u16(reply, 4, 0);
    }
    write_u16(reply, 6, 0);
    write_u16(reply, 8, 0);
    write_u16(reply, 10, 0);
    return reply;
}

target parse_dns_upstream(std::string_view text)
{
    std::string_view host = text;
    std::string_view port;
    if (text.starts_with('['))
    {
        const auto close = text.find(']');
        if (close == std::string_view::npos)
        {
            throw std::invalid_argument("DNS upstream: unterminated '[' in " + std::string(text));
        }
        host = text.substr(1, close - 1);
        const auto rest = text.substr(close + 1);
        if (!rest.empty())
        {
            if (!rest.starts_with(':'))
            {
                throw std::invalid_argument("DNS upstream: expected ':port' after ']' in " + std::string(text));
            }
            port = rest.substr(1);
        }
    }
    else if (std::ranges::count(text, ':') == 1)
    {
        const auto colon = text.find(':');
        host = text.substr(0, colon);
        port = text.substr(colon + 1);
    }
    // More than one ':' without brackets is a bare IPv6 address.
    if (!pace::net::ip_address::parse(host))
    {
        throw std::invalid_argument("DNS upstream: not a numeric address: " + std::string(text));
    }
    std::uint16_t number = 53;
    if (!port.empty() || text.ends_with(':'))
    {
        const auto [end, error] = std::from_chars(port.data(), port.data() + port.size(), number);
        if (error != std::errc{} || end != port.data() + port.size() || number == 0)
        {
            throw std::invalid_argument("DNS upstream: bad port in " + std::string(text));
        }
    }
    return {.host = std::string(host), .port = number};
}

dns_forwarder::dns_forwarder(outbound& via, dns_forwarder_options options)
    : via_(via)
    , options_(std::move(options))
{
    if (options_.upstreams.empty())
    {
        throw std::invalid_argument("dns_forwarder: no upstream servers");
    }
    if (options_.timeout <= std::chrono::milliseconds::zero()
        || options_.attempt_timeout <= std::chrono::milliseconds::zero() || options_.tries == 0)
    {
        throw std::invalid_argument("dns_forwarder: timeouts and tries must be positive");
    }
}

pace::task<std::optional<std::vector<std::byte>>> dns_forwarder::answer(
    const session_meta& session,
    std::vector<std::byte> query
)
{
    if (query.size() < dns_header_size || query.size() > max_dns_message || is_response(query))
    {
        co_return std::nullopt;
    }
    const auto budget = pace::deadline::after(options_.timeout);
    const bool over_tcp = session.transport == network::tcp;
    std::error_code last = std::make_error_code(std::errc::timed_out);
    for (unsigned round = 0; round < options_.tries && !budget.expired(); ++round)
    {
        for (const auto& upstream : options_.upstreams)
        {
            if (budget.expired())
            {
                break;
            }
            const auto attempt = earlier(budget, pace::deadline::after(options_.attempt_timeout));
            std::vector<std::byte> reply;
            std::error_code failure;
            try
            {
                // Not `over_tcp ? co_await … : co_await …`: GCC hoists both awaits out of the conditional and runs
                // both exchanges (seen with GCC 14), so every query also went out over the other transport.
                if (over_tcp)
                {
                    reply = co_await pace::with_deadline(attempt, exchange_tcp(session, upstream, query));
                }
                else
                {
                    reply = co_await pace::with_deadline(attempt, exchange_udp(session, upstream, query));
                }
            }
            catch (const std::system_error& error)
            {
                failure = error.code();
            }
            if (!failure && !over_tcp && is_truncated(reply))
            {
                // RFC 7766: retry over TCP. If that fails the truncated reply still tells the client to.
                try
                {
                    reply = co_await pace::with_deadline(attempt, exchange_tcp(session, upstream, query));
                }
                catch (const std::system_error& error)
                {
                    log::debug(
                        "[{}] dns: TCP retry to {} failed: {}",
                        session.id,
                        detail::format_target(upstream),
                        error.what()
                    );
                }
            }
            if (!failure)
            {
                co_return reply;
            }
            const auto token = co_await pace::this_task::cancellation();
            if (token.cancelled())
            {
                throw std::system_error(token.error(), "dns forward");
            }
            log::debug("[{}] dns: {} failed: {}", session.id, detail::format_target(upstream), failure.message());
            last = failure;
        }
    }
    throw std::system_error(last, "dns: no upstream answered");
}

pace::task<std::vector<std::byte>> dns_forwarder::exchange_udp(
    const session_meta& session,
    const target& upstream,
    std::span<const std::byte> query
)
{
    session_meta meta = session;
    meta.transport = network::udp;
    meta.destination = upstream;
    auto remote = co_await via_.open_datagram(meta);
    // The deadline cancels through the task's token; closing also stops a session implementation that ignores it.
    const auto token = co_await pace::this_task::cancellation();
    auto expiry = remote->context().call_at(token.expires().time(), [session = remote.get()] { session->close(); });
    co_await remote->send(upstream, query);
    std::vector<std::byte> buffer(max_dns_message);
    while (true)
    {
        const auto received = co_await remote->receive(buffer);
        const auto reply = std::span<const std::byte>(buffer).first(received.size);
        if (same_endpoint(received.peer, upstream) && answers(reply, query))
        {
            buffer.resize(received.size);
            co_return buffer;
        }
    }
}

pace::task<std::vector<std::byte>> dns_forwarder::exchange_tcp(
    const session_meta& session,
    const target& upstream,
    std::span<const std::byte> query
)
{
    session_meta meta = session;
    meta.transport = network::tcp;
    meta.destination = upstream;
    auto remote = co_await via_.connect(meta);
    const auto token = co_await pace::this_task::cancellation();
    auto expiry =
        remote->context().call_at(token.expires().time(), [connection = remote.get()] { connection->close(); });
    std::vector<std::byte> framed(2 + query.size());
    write_u16(framed, 0, static_cast<std::uint16_t>(query.size()));
    std::ranges::copy(query, framed.begin() + 2);
    co_await remote->write_all(framed);
    std::array<std::byte, 2> length{};
    co_await pace::read_exact(*remote, std::span<std::byte>(length));
    std::vector<std::byte> reply(read_u16(length, 0));
    co_await pace::read_exact(*remote, std::span<std::byte>(reply));
    if (!answers(reply, query))
    {
        throw std::system_error(
            std::make_error_code(std::errc::bad_message),
            "dns: TCP reply does not match the query"
        );
    }
    remote->close();
    co_return reply;
}

resolver_query_handler::resolver_query_handler(resolver& names, dns_query_handler* others) noexcept
    : names_(names)
    , others_(others)
{
}

pace::task<std::optional<std::vector<std::byte>>> resolver_query_handler::answer(
    const session_meta& session,
    std::vector<std::byte> query
)
{
    const auto question = dns_wire::parse_query(query);
    if (!question)
    {
        co_return std::nullopt;
    }
    const bool address_query =
        question->klass == 1 && (question->type == dns_wire::type::a || question->type == dns_wire::type::aaaa);
    if (!address_query)
    {
        if (others_)
        {
            co_return co_await others_->answer(session, std::move(query));
        }
        co_return dns_wire::make_response(query, dns_wire::rcode::no_error);
    }
    const bool ipv4 = question->type == dns_wire::type::a;
    resolved_addresses found;
    std::error_code failure;
    try
    {
        found = co_await names_.resolve(question->name, ipv4 ? query_strategy::ipv4_only : query_strategy::ipv6_only);
    }
    catch (const std::system_error& error)
    {
        if (error.code() != pace::dns::errc::not_found && error.code() != pace::dns::errc::no_data)
        {
            throw;
        }
        failure = error.code();
    }
    if (failure)
    {
        const auto code =
            failure == pace::dns::errc::not_found ? dns_wire::rcode::name_error : dns_wire::rcode::no_error;
        co_return dns_wire::make_response(query, code);
    }
    std::vector<dns_wire::answer_record> answers;
    const auto ttl = static_cast<std::uint32_t>(std::max<std::chrono::seconds::rep>(found.ttl.count(), 0));
    for (const auto& text : found.addresses)
    {
        auto data = dns_wire::address_rdata(text);
        if (data && data->size() == (ipv4 ? 4u : 16u))
        {
            answers.push_back({.type = question->type, .ttl = ttl, .data = std::move(*data)});
        }
    }
    co_return dns_wire::make_response(query, dns_wire::rcode::no_error, answers);
}

dns_hijack::dns_hijack(session_handler& inner, dns_query_handler& queries, dns_hijack_options options)
    : inner_(inner)
    , queries_(queries)
    , options_(options)
{
    if (options_.idle_timeout <= std::chrono::milliseconds::zero() || options_.max_pending == 0)
    {
        throw std::invalid_argument("dns_hijack: idle_timeout and max_pending must be positive");
    }
}

pace::task<std::optional<std::vector<std::byte>>> dns_hijack::respond(
    const session_meta& session,
    std::vector<std::byte> query
)
{
    auto copy = query;
    std::string failure;
    try
    {
        co_return co_await queries_.answer(session, std::move(query));
    }
    catch (const std::exception& error)
    {
        failure = error.what();
    }
    const auto token = co_await pace::this_task::cancellation();
    if (token.cancelled())
    {
        throw std::system_error(token.error(), "dns hijack");
    }
    log::debug("[{}] dns hijack: answering SERVFAIL: {}", session.id, failure);
    co_return make_dns_servfail(copy);
}

pace::task<void> dns_hijack::handle_stream(session_meta session, std::unique_ptr<stream> client)
{
    if (session.destination.port != options_.port)
    {
        co_await inner_.handle_stream(std::move(session), std::move(client));
        co_return;
    }
    try
    {
        co_await serve_stream(session, *client);
    }
    catch (const std::system_error& error)
    {
        if (!detail::is_cancellation(error.code()))
        {
            log::debug("[{}] dns hijack tcp ended: {}", session.id, error.what());
        }
    }
    catch (const std::exception& error)
    {
        log::warn("[{}] dns hijack tcp ended: {}", session.id, error.what());
    }
    client->close();
}

pace::task<void> dns_hijack::handle_datagram(session_meta session, std::unique_ptr<datagram_session> client)
{
    if (session.destination.port != options_.port)
    {
        co_await inner_.handle_datagram(std::move(session), std::move(client));
        co_return;
    }
    try
    {
        co_await serve_datagrams(session, *client);
    }
    catch (const std::system_error& error)
    {
        if (!detail::is_cancellation(error.code()))
        {
            log::debug("[{}] dns hijack udp ended: {}", session.id, error.what());
        }
    }
    catch (const std::exception& error)
    {
        log::warn("[{}] dns hijack udp ended: {}", session.id, error.what());
    }
    client->close();
}

pace::task<void> dns_hijack::serve_stream(const session_meta& session, stream& client)
{
    auto& io = client.context();
    while (true)
    {
        // Closing on idle also wakes a read that ignores the task's token.
        auto idle = io.call_after(options_.idle_timeout, [&client] { client.close(); });
        std::array<std::byte, 2> length{};
        const auto first = co_await client.read_some(std::span<std::byte>(length));
        if (first == 0)
        {
            co_return; // orderly end between queries
        }
        if (first == 1)
        {
            co_await pace::read_exact(client, std::span<std::byte>(length).subspan(1));
        }
        std::vector<std::byte> query(read_u16(length, 0));
        if (query.empty())
        {
            co_return;
        }
        co_await pace::read_exact(client, std::span<std::byte>(query));
        idle.cancel();

        auto reply = co_await respond(session, std::move(query));
        if (!reply || reply->size() > max_dns_message)
        {
            continue;
        }
        std::vector<std::byte> framed(2 + reply->size());
        write_u16(framed, 0, static_cast<std::uint16_t>(reply->size()));
        std::ranges::copy(*reply, framed.begin() + 2);
        co_await client.write_all(framed);
    }
}

pace::task<void> dns_hijack::serve_datagrams(const session_meta& session, datagram_session& client)
{
    co_await pace::with_task_group(
        [this, &session, &client](pace::task_group& group) -> pace::task<void>
        {
            auto& state = group.own(hijacked_datagrams{.session = session, .client = client});
            auto& io = client.context();
            std::vector<std::byte> buffer(max_dns_message);
            while (true)
            {
                datagram_session::received query;
                {
                    // Closing on idle also wakes a receive that ignores the task's token.
                    auto idle = io.call_after(options_.idle_timeout, [&client] { client.close(); });
                    bool ended = false;
                    try
                    {
                        query = co_await client.receive(buffer);
                    }
                    catch (const std::system_error&)
                    {
                        ended = true;
                    }
                    if (ended)
                    {
                        break;
                    }
                }
                if (query.peer.port != options_.port)
                {
                    log::debug(
                        "[{}] dns hijack: dropped datagram to {}",
                        session.id,
                        detail::format_target(query.peer)
                    );
                    continue;
                }
                if (state.pending >= options_.max_pending)
                {
                    log::debug("[{}] dns hijack: too many queries in flight, dropped one", session.id);
                    continue;
                }
                ++state.pending;
                std::vector<std::byte> message(
                    buffer.begin(),
                    buffer.begin() + static_cast<std::ptrdiff_t>(query.size)
                );
                (void)group.spawn(
                    [this, &state, peer = std::move(query.peer), message = std::move(message)]() mutable
                        -> pace::task<void>
                    {
                        const pending_slot slot(state.pending);
                        auto reply = co_await respond(state.session, std::move(message));
                        if (reply)
                        {
                            state.replies.emplace_back(std::move(peer), std::move(*reply));
                            co_await send_replies(state);
                        }
                    }
                );
            }
            group.cancel(); // the client is gone: drop the answers still being looked up
        }
    );
}
} // namespace tau::edge
