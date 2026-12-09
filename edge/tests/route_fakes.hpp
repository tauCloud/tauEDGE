#pragma once

// Stand-ins for the router and DNS client tests: an outbound that records sessions and echoes, a resolver with a
// fixed table, and a small DNS server on 127.0.0.1.

#include <pace/dns/resolver.hpp>
#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include "fakes.hpp"

#include <array>
#include <chrono>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <edge/core/dns_message.hpp>
#include <edge/core/outbound.hpp>
#include <edge/core/resolver.hpp>

namespace tau::edge::testing
{
/// Echoes a stream until EOF, then half-closes. Owns it.
inline pace::task<void> echo_stream(std::unique_ptr<stream> peer)
{
    try
    {
        std::array<std::byte, 4096> buffer{};
        while (const auto count = co_await peer->read_some(buffer))
        {
            co_await peer->write_all(std::span(buffer).first(count));
        }
        co_await peer->shutdown_write();
    }
    catch (const std::exception&)
    {
    }
}

/// The remote side of a UDP session that sends every datagram straight back, as if from the peer it went to.
class echo_datagram_session final : public datagram_session
{
public:
    explicit echo_datagram_session(pace::io_context& io)
        : io_(io)
        , queue_(io, 64)
    {
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        auto item = co_await queue_.receive();
        if (!item || closed_)
        {
            throw std::system_error(std::make_error_code(std::errc::operation_canceled));
        }
        const auto count = std::min(buffer.size(), item->payload.size());
        std::copy_n(item->payload.begin(), count, buffer.begin());
        co_return received{.size = count, .peer = item->peer};
    }

    pace::task<void> send(const target& peer, std::span<const std::byte> payload) override
    {
        (void)queue_.try_send(fake_datagram{peer, bytes(payload.begin(), payload.end())});
        co_return;
    }

    void close() noexcept override
    {
        closed_ = true;
        queue_.close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return io_;
    }

private:
    pace::io_context& io_;
    pace::channel<fake_datagram> queue_;
    bool closed_ = false;
};

/// Records every session it gets and echoes its streams and datagrams.
class recording_outbound final : public outbound
{
public:
    recording_outbound(pace::io_context& io, std::string tag)
        : io_(io)
        , tag_(std::move(tag))
    {
    }

    [[nodiscard]] std::string_view tag() const noexcept override
    {
        return tag_;
    }

    pace::task<std::unique_ptr<stream>> connect(const session_meta& session) override
    {
        sessions.push_back(session);
        auto [local_end, remote_end] = make_stream_pair(io_);
        io_.spawn(echo_stream(std::move(remote_end)));
        co_return std::move(local_end);
    }

    pace::task<std::unique_ptr<datagram_session>> open_datagram(const session_meta& session) override
    {
        sessions.push_back(session);
        co_return std::make_unique<echo_datagram_session>(io_);
    }

    std::vector<session_meta> sessions;

private:
    pace::io_context& io_;
    std::string tag_;
};

/// Resolves from a fixed table; anything else is NXDOMAIN. Counts calls.
class table_resolver final : public resolver
{
public:
    pace::task<resolved_addresses> resolve(std::string host, std::optional<query_strategy> strategy) override
    {
        ++calls;
        last_strategy = strategy;
        const auto found = names.find(host);
        if (found == names.end())
        {
            throw std::system_error(make_error_code(pace::dns::errc::not_found), host);
        }
        std::vector<std::string> picked;
        for (const auto& address : found->second)
        {
            const bool v6 = address.find(':') != std::string::npos;
            if ((strategy == query_strategy::ipv4_only && v6) || (strategy == query_strategy::ipv6_only && !v6))
            {
                continue;
            }
            picked.push_back(address);
        }
        if (picked.empty())
        {
            throw std::system_error(make_error_code(pace::dns::errc::no_data), host);
        }
        co_return resolved_addresses{.addresses = std::move(picked), .ttl = std::chrono::seconds(42)};
    }

    std::map<std::string, std::vector<std::string>> names;
    int calls = 0;
    std::optional<query_strategy> last_strategy;
};

/// One name a fake DNS server knows.
struct dns_entry
{
    std::vector<std::string> v4;
    std::vector<std::string> v6;
    std::uint32_t ttl = 60;
};

/// What a fake DNS server saw.
struct dns_server_log
{
    int udp = 0;
    int tcp = 0;
    std::vector<std::string> names;
    std::vector<std::uint16_t> types;
};

/// Answers A and AAAA from `zone` (NXDOMAIN for unknown names, NODATA for a family without addresses), TXT with
/// "hello", after `delay`. Truncates UDP answers for names starting with "big.".
inline std::optional<bytes> fake_dns_answer(
    std::span<const std::byte> query,
    const std::map<std::string, dns_entry>& zone,
    bool over_udp
)
{
    namespace wire = tau::edge::dns_wire;
    const auto question = wire::parse_query(query);
    if (!question)
    {
        return std::nullopt;
    }
    const auto name = wire::normalize_name(question->name);
    const auto found = zone.find(name);
    if (found == zone.end())
    {
        return wire::make_response(query, wire::rcode::name_error);
    }
    if (over_udp && name.starts_with("big."))
    {
        auto reply = wire::make_response(query, wire::rcode::no_error);
        (*reply)[2] |= std::byte{0x02}; // TC
        return reply;
    }
    std::vector<wire::answer_record> answers;
    if (question->type == wire::type::txt)
    {
        answers.push_back({.type = wire::type::txt, .ttl = found->second.ttl, .data = to_bytes("\x05hello")});
    }
    const auto& list = question->type == wire::type::a ? found->second.v4 : found->second.v6;
    if (question->type == wire::type::a || question->type == wire::type::aaaa)
    {
        for (const auto& address : list)
        {
            answers.push_back(
                {.type = question->type, .ttl = found->second.ttl, .data = *wire::address_rdata(address)}
            );
        }
    }
    return wire::make_response(query, wire::rcode::no_error, answers);
}

/// A DNS server on 127.0.0.1 (UDP and TCP on one port) serving `zone`. Runs until the context stops.
class fake_dns_server
{
public:
    fake_dns_server(pace::io_context& io, std::map<std::string, dns_entry> zone, std::chrono::milliseconds delay = {})
        : state_(std::make_shared<state>())
    {
        state_->zone = std::move(zone);
        state_->delay = delay;
        pace::udp::socket udp(io, {"127.0.0.1", 0});
        port_ = udp.local_endpoint().port;
        io.spawn(serve_udp(std::move(udp), state_));
        io.spawn(serve_tcp(pace::tcp::listen(io, {"127.0.0.1", port_}), state_));
    }

    [[nodiscard]] std::uint16_t port() const noexcept
    {
        return port_;
    }

    [[nodiscard]] std::string address() const
    {
        return "127.0.0.1:" + std::to_string(port_);
    }

    [[nodiscard]] const dns_server_log& log() const noexcept
    {
        return state_->log;
    }

    [[nodiscard]] std::map<std::string, dns_entry>& zone() noexcept
    {
        return state_->zone;
    }

private:
    struct state
    {
        std::map<std::string, dns_entry> zone;
        std::chrono::milliseconds delay{};
        dns_server_log log;
    };

    static void record(state& s, std::span<const std::byte> query)
    {
        if (const auto question = tau::edge::dns_wire::parse_query(query))
        {
            s.log.names.push_back(tau::edge::dns_wire::normalize_name(question->name));
            s.log.types.push_back(question->type);
        }
    }

    static pace::task<void> serve_udp(pace::udp::socket socket, std::shared_ptr<state> s)
    {
        // One query at a time: the delay holds up later queries too.
        try
        {
            std::vector<std::byte> buffer(4096);
            while (true)
            {
                const auto datagram = co_await socket.receive_from(buffer);
                ++s->log.udp;
                const auto query = std::span<const std::byte>(buffer).first(datagram.size);
                record(*s, query);
                if (s->delay.count() > 0)
                {
                    co_await pace::sleep_for(s->delay);
                }
                if (const auto reply = fake_dns_answer(query, s->zone, true))
                {
                    co_await socket.send_to(*reply, datagram.sender);
                }
            }
        }
        catch (const std::exception&)
        {
        }
    }

    static pace::task<void> serve_connection(pace::tcp::stream peer, std::shared_ptr<state> s)
    {
        try
        {
            while (true)
            {
                std::array<std::byte, 2> length{};
                co_await pace::read_exact(peer, std::span<std::byte>(length));
                const auto size = static_cast<std::size_t>(
                    (std::to_integer<unsigned>(length[0]) << 8) | std::to_integer<unsigned>(length[1])
                );
                const auto query = co_await pace::read_exact(peer, size);
                ++s->log.tcp;
                record(*s, query);
                if (s->delay.count() > 0)
                {
                    co_await pace::sleep_for(s->delay);
                }
                if (const auto reply = fake_dns_answer(query, s->zone, false))
                {
                    bytes framed{
                        static_cast<std::byte>(reply->size() >> 8),
                        static_cast<std::byte>(reply->size() & 0xff),
                    };
                    framed.insert(framed.end(), reply->begin(), reply->end());
                    co_await peer.write_all(framed);
                }
            }
        }
        catch (const std::exception&)
        {
        }
    }

    static pace::task<void> serve_tcp(pace::tcp::listener listener, std::shared_ptr<state> s)
    {
        try
        {
            while (true)
            {
                listener.context().spawn(serve_connection(co_await listener.accept(), s));
            }
        }
        catch (const std::exception&)
        {
        }
    }

    std::shared_ptr<state> state_;
    std::uint16_t port_ = 0;
};
} // namespace tau::edge::testing
