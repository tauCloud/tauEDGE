#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include <pace/tls.hpp>
#include "hysteria2/data/certs.hpp"

#include <array>
#include <chrono>
#include <memory>
#include <string>
#include <system_error>

#include <doctest/doctest.h>
#include <tau/proxy/frp/yamux.hpp>

namespace
{
using namespace std::chrono_literals;
using pace::task;
using tau::proxy::frp::yamux;

template <class Test>
void tls_pair(Test test)
{
    pace::run(
        [&](pace::io_context& io) -> task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            pace::tls::config server, client;
            server.identity = std::make_shared<const pace::crypto::credentials>(
                pace::crypto::certificates_from_pem(hysteria2_test::localhost_pem),
                pace::as_bytes(hysteria2_test::localhost_key)
            );
            pace::tls::load_verify_pem(client, hysteria2_test::ca_pem);
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(5s)},
                [&](pace::task_group& setup) -> task<void>
                {
                    auto dial =
                        setup.spawn(pace::tls::connect(io, std::move(client), listener.local_endpoint(), "localhost"));
                    pace::tls::stream accepted(co_await listener.accept(), server, pace::tls::role::server);
                    co_await accepted.handshake();
                    auto connected = co_await std::move(dial);
                    yamux session(std::move(accepted), yamux::role::server);
                    co_await pace::with_task_group(
                        [&](pace::task_group& group) -> task<void>
                        {
                            (void)group.spawn(session.run());
                            co_await test(group, session, std::move(connected));
                            group.cancel();
                        }
                    );
                }
            );
        }
    );
}

template <class T>
task<std::error_code> failure(task<T> op)
{
    try
    {
        (void)co_await std::move(op);
    }
    catch (const std::system_error& error)
    {
        co_return error.code();
    }
    co_return std::error_code{};
}

auto& connect_client(pace::task_group& group, pace::tls::stream stream)
{
    auto& client = *group.own(std::make_unique<yamux>(std::move(stream), yamux::role::client));
    (void)group.spawn(client.run());
    return client;
}
} // namespace

TEST_CASE("frp yamux: login gate, receive credit renewal and independent half-close over TLS")
{
    tls_pair(
        [](pace::task_group& group, yamux& server, pace::tls::stream transport) -> task<void>
        {
            auto& client = connect_client(group, std::move(transport));
            auto first = co_await client.open();
            auto control = co_await server.accept();
            CHECK(co_await failure(client.open()) == std::errc::connection_reset);
            server.allow_work();
            auto source = co_await client.open();
            auto sink = co_await server.accept();
            std::string payload(768 * 1024 + 79, 'x');
            payload.back() = '!';
            std::string result(payload.size(), '\0');
            co_await pace::with_task_group(
                [&](pace::task_group& transfer)
                {
                    (void)transfer.spawn(source.write_all(pace::as_bytes(payload)));
                    return pace::read_exact(sink, std::as_writable_bytes(std::span(result)));
                }
            );
            CHECK(result == payload);
            co_await source.shutdown_write();
            std::array<std::byte, 4> bytes;
            CHECK(co_await sink.read_some(bytes) == 0);
            co_await sink.write_all(pace::as_bytes("done"));
            co_await sink.shutdown_write();
            co_await pace::read_exact(source, bytes);
            CHECK(pace::as_string_view(bytes) == "done");
            CHECK(co_await source.read_some(bytes) == 0);
            co_await first.write_all(pace::as_bytes("live"));
            co_await pace::read_exact(control, bytes);
            CHECK(pace::as_string_view(bytes) == "live");
        }
    );
}

TEST_CASE("frp yamux: cancellation at zero credit resets one stream without blocking other streams")
{
    tls_pair(
        [](pace::task_group& group, yamux& server, pace::tls::stream transport) -> task<void>
        {
            auto& client = connect_client(group, std::move(transport));
            server.allow_work();
            auto slow = co_await client.open();
            auto stalled = co_await server.accept();
            const std::string window(256 * 1024, 'a');
            co_await slow.write_all(pace::as_bytes(window));
            auto timeout = pace::with_deadline(pace::deadline::after(50ms), slow.write_all(pace::as_bytes("x")));
            CHECK(co_await failure(std::move(timeout)) == std::errc::timed_out);
            auto other = co_await client.open();
            auto receiver = co_await server.accept();
            co_await other.write_all(pace::as_bytes("ok"));
            std::array<std::byte, 2> bytes;
            co_await pace::read_exact(receiver, bytes);
            CHECK(pace::as_string_view(bytes) == "ok");
            CHECK(co_await failure(stalled.read_some(bytes)) == std::errc::connection_reset);
        }
    );
}

TEST_CASE("frp yamux: ping echoes its opaque value and window overflow terminates the transport")
{
    std::error_code reason;
    try
    {
        tls_pair(
            [](pace::task_group& group, yamux&, pace::tls::stream transport) -> task<void>
            {
                const std::array<unsigned char, 12> ping{0, 2, 0, 1, 0, 0, 0, 0, 128, 255, 127, 0};
                co_await transport.write_all(std::as_bytes(std::span(ping)));
                auto pong = ping;
                co_await pace::read_exact(transport, std::as_writable_bytes(std::span(pong)));
                auto expected = ping;
                expected[3] = 2;
                CHECK(pong == expected);
                const std::array<unsigned char, 12> invalid{0, 1, 0, 1, 0, 0, 0, 1, 255, 255, 255, 255};
                co_await transport.write_all(std::as_bytes(std::span(invalid)));
                co_await group.join();
            }
        );
    }
    catch (const std::system_error& error)
    {
        reason = error.code();
    }
    CHECK(reason == std::errc::protocol_error);
}
