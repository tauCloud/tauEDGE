#include "outbound_test_support.hpp"
#include "protocol_test_support.hpp"

#include <doctest/doctest.h>
#include <edge/core/detail/realm.hpp>
#include <tau/proxy/hysteria2/realm.hpp>

namespace
{
using namespace std::chrono_literals;
namespace hy2 = tau::proxy::hysteria2;

struct no_sessions final : tau::proxy::server_handler
{
    pace::task<void> handle_stream(std::unique_ptr<tau::proxy::stream>, tau::proxy::destination, std::string) override
    {
        co_return;
    }

    pace::task<void> handle_datagram(std::unique_ptr<tau::proxy::datagram_session>, std::string) override
    {
        co_return;
    }
};

/// One Realms v1 request per connection. The event stream carries a single offer and then stays open.
pace::task<void> rendezvous(pace::tcp::stream client, std::string offer)
{
    try
    {
        std::string request;
        std::array<char, 4096> buffer{};
        auto complete = [&]
        {
            const auto end = request.find("\r\n\r\n");
            if (end == std::string::npos)
            {
                return false;
            }
            const auto field = request.find("Content-Length: ");
            const auto size = field < end ? std::stoul(request.substr(field + 16)) : 0;
            return request.size() >= end + 4 + size;
        };
        while (!complete())
        {
            const auto size = co_await client.read_some(std::as_writable_bytes(std::span(buffer)));
            if (!size)
            {
                co_return;
            }
            request.append(buffer.data(), size);
        }
        if (request.starts_with("GET "))
        {
            const auto event = "event: punch\ndata: " + offer + "\n\n";
            co_await client.write_all(
                pace::as_bytes(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" + event
                )
            );
            co_await pace::sleep_for(1h);
        }
        if (request.starts_with("POST /v1/test/connects/") || request.starts_with("DELETE "))
        {
            co_await client.write_all(pace::as_bytes("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"));
            co_return;
        }
        co_await client.write_all(
            pace::as_bytes(
                "HTTP/1.1 200 OK\r\nContent-Length: 29\r\nConnection: close\r\n\r\n{\"session_id\":\"s\",\"ttl\":3600}"
            )
        );
    }
    catch (const std::system_error&)
    {
    }
}
} // namespace

TEST_CASE("Realms: an unreachable candidate neither stops the listener nor hides a reachable one")
{
    no_sessions sessions;
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            hy2::server_options settings;
            settings.credentials = tau::edge::testing::site_credentials();
            settings.users = {{"user", "password"}};
            hy2::server server(std::move(settings), sessions);
            pace::tcp::listener api(io, {"127.0.0.1", 0});
            pace::udp::socket peer(io, {"127.0.0.1", 0});
            tau::edge::detail::realm_options options;
            options.endpoint = {"127.0.0.1", api.local_endpoint().port};
            options.id = "test";
            options.token = "token";
            options.allow = {
                tau::tun::ip_prefix::parse("127.0.0.0/8").value(),
                tau::tun::ip_prefix::parse("198.51.100.0/24").value()
            };
            tau::edge::detail::realm_server realm(io, server, {"127.0.0.1", 0}, std::move(options));
            // A loopback-bound socket cannot reach the documentation network, so nothing leaves this host.
            REQUIRE(
                co_await tau::edge::testing::failure_of(
                    realm.socket.send_to(pace::as_bytes("x"), {"198.51.100.7", 4433})
                )
            );
            const std::string offer = R"({"addresses":["198.51.100.7:4433","127.0.0.1:)"
                                      + std::to_string(peer.local_endpoint().port) + R"("],"nonce":")"
                                      + std::string(32, '1') + R"(","obfs":")" + std::string(64, '2') + R"("})";
            hy2::realm::metadata keys;
            keys.nonce.fill(std::byte{0x11});
            keys.obfs.fill(std::byte{0x22});
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(10s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    // Any failure of the listener fails this group.
                    (void)group.spawn(realm.run());
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            for (;;)
                            {
                                (void)group.spawn(rendezvous(co_await api.accept(), offer));
                            }
                        }
                    );
                    std::array<std::byte, 2048> data{};
                    for (int i = 0; i < 3; ++i)
                    {
                        const auto hello = co_await peer.receive_from(data);
                        CHECK(hello.sender.port == realm.socket.local_endpoint().port);
                        CHECK(
                            hy2::realm::decode(std::span(data).first(hello.size), keys) == hy2::realm::message::hello
                        );
                    }
                    group.cancel();
                }
            );
        }
    );
}
