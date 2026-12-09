#pragma once

// Loopback servers and wrapping outbounds for the proxy and group outbound tests.

#include <pace/net.hpp>
#include <pace/proxy.hpp>
#include <pace/runtime.hpp>
#include "fakes.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <exception>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include <edge/core/outbound.hpp>

namespace tau::edge::testing
{
inline session_meta tcp_session(std::string host, std::uint16_t port)
{
    return {.id = next_session_id(), .transport = network::tcp, .destination = {std::move(host), port}};
}

inline session_meta udp_session(std::string host = "127.0.0.1", std::uint16_t port = 9)
{
    return {.id = next_session_id(), .transport = network::udp, .destination = {std::move(host), port}};
}

/// The std::error_code a task fails with; empty when it succeeds.
template <class T>
pace::task<std::error_code> failure_of(pace::task<T> work)
{
    try
    {
        (void)co_await std::move(work);
    }
    catch (const std::system_error& error)
    {
        co_return error.code();
    }
    co_return std::error_code{};
}

/// Writes `text` and reads as many bytes back.
inline pace::task<std::string> round_trip(stream& connection, std::string text)
{
    co_await connection.write_all(pace::as_bytes(text));
    const auto reply = co_await pace::read_exact(connection, text.size());
    co_return to_text(reply);
}

/// A TCP echo server on 127.0.0.1; returns its port.
inline std::uint16_t start_tcp_echo(pace::io_context& io)
{
    auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
    const auto port = listener.local_endpoint().port;
    io.spawn(tcp_echo_server(std::move(listener)));
    return port;
}

/// A UDP echo server on 127.0.0.1; returns its port.
inline std::uint16_t start_udp_echo(pace::io_context& io)
{
    pace::udp::socket socket(io, {"127.0.0.1", 0});
    const auto port = socket.local_endpoint().port;
    io.spawn(udp_echo_server(std::move(socket)));
    return port;
}

/// PACE's SOCKS5 server, owning its listener, until the context stops.
template <class Auth>
pace::task<void> socks_server(pace::tcp::listener listener, pace::proxy::server_options options, Auth auth)
{
    try
    {
        co_await pace::proxy::serve(listener, std::move(options), std::move(auth));
    }
    catch (const std::exception&)
    {
    }
}

/// Counts the requests a SOCKS server authorized.
struct socks_counter
{
    std::shared_ptr<std::atomic<int>> requests = std::make_shared<std::atomic<int>>(0);
};

/// Starts PACE's SOCKS5 server on 127.0.0.1 with CONNECT and UDP ASSOCIATE; returns its port.
template <class Auth = pace::proxy::authentication<pace::proxy::no_auth>>
std::uint16_t start_socks(pace::io_context& io, socks_counter counter = {}, Auth auth = Auth(pace::proxy::no_auth{}))
{
    auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
    const auto port = listener.local_endpoint().port;
    pace::proxy::server_options options;
    options.allowed_commands = {pace::proxy::command::connect, pace::proxy::command::udp_associate};
    options.authorize = [requests = counter.requests](const pace::proxy::access_request& request)
    {
        if (request.phase == pace::proxy::access_phase::request)
        {
            ++*requests;
        }
        return pace::proxy::access_decision{.allow = true};
    };
    // Without it the endpoint check would ask authorize a second time per CONNECT.
    options.authorize_endpoint = [](const pace::proxy::access_request&) { return true; };
    io.spawn(socks_server(std::move(listener), std::move(options), std::move(auth)));
    return port;
}

/// Accepts connections and never answers, holding them until the context stops.
inline pace::task<void> silent_server(pace::tcp::listener listener)
{
    std::vector<pace::tcp::stream> held;
    try
    {
        while (true)
        {
            held.push_back(co_await listener.accept());
        }
    }
    catch (const std::exception&)
    {
    }
}

/// Sleeps `delay` before forwarding to `inner`: a member with a slower path, for urltest.
class delaying_outbound final : public outbound
{
public:
    delaying_outbound(std::string tag, outbound& inner, std::chrono::milliseconds delay)
        : tag_(std::move(tag))
        , inner_(inner)
        , delay_(delay)
    {
    }

    [[nodiscard]] std::string_view tag() const noexcept override
    {
        return tag_;
    }

    pace::task<std::unique_ptr<stream>> connect(const session_meta& session) override
    {
        ++connects;
        co_await pace::sleep_for(delay_);
        co_return co_await inner_.connect(session);
    }

    pace::task<std::unique_ptr<datagram_session>> open_datagram(const session_meta& session) override
    {
        ++datagrams;
        co_await pace::sleep_for(delay_);
        co_return co_await inner_.open_datagram(session);
    }

    std::atomic<int> connects{0};
    std::atomic<int> datagrams{0};

private:
    std::string tag_;
    outbound& inner_;
    std::chrono::milliseconds delay_;
};

/// Reads from `connection` until the empty line that ends an HTTP head; returns the head without it.
template <pace::byte_stream Stream>
pace::task<std::string> read_request_head(Stream& connection)
{
    std::string head;
    std::array<std::byte, 1> one{};
    while (!head.ends_with("\r\n\r\n"))
    {
        if (co_await connection.read_some(one) == 0)
        {
            throw std::system_error(std::make_error_code(std::errc::connection_reset));
        }
        head += static_cast<char>(one[0]);
    }
    head.resize(head.size() - 4);
    co_return head;
}

/// Answers every request with 204 and closes: the urltest probe target. Counts requests.
inline pace::task<void> http_204_server(pace::tcp::listener listener, std::shared_ptr<std::atomic<int>> requests)
{
    const auto answer = [](pace::tcp::stream connection, std::shared_ptr<std::atomic<int>> count) -> pace::task<void>
    {
        try
        {
            (void)co_await read_request_head(connection);
            ++*count;
            co_await connection.write_all(pace::as_bytes("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"));
            co_await connection.shutdown_write();
        }
        catch (const std::exception&)
        {
        }
    };
    try
    {
        while (true)
        {
            listener.context().spawn(answer(co_await listener.accept(), requests));
        }
    }
    catch (const std::exception&)
    {
    }
}
} // namespace tau::edge::testing
