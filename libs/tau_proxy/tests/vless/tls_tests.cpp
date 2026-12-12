#include "reality/reality_support.hpp"

#include <array>
#include <chrono>
#include <memory>
#include <span>
#include <utility>

#include <doctest/doctest.h>
#include <tau/proxy/vless/tls.hpp>

using namespace std::chrono_literals;
using namespace tau::proxy;
using namespace tau::proxy::testing;

namespace
{
pace::task<std::string> read_raw(vless::xtls_connection& stream, std::size_t size)
{
    std::string data;
    while (data.size() < size)
    {
        std::array<std::byte, 3> part{};
        const auto count = co_await stream.read_raw(part);
        REQUIRE(count > 0);
        data += text(std::span(part).first(count));
    }
    co_return data;
}
} // namespace

TEST_CASE("vless: TLS 1.3 changes one direction at a time and preserves the last record and raw read-ahead")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(10s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto accepted = group.spawn(
                        [&]() -> pace::task<std::unique_ptr<vless::xtls_connection>>
                        {
                            pace::tls::config config;
                            config.identity = site_credentials();
                            co_return co_await vless::start_tls13(
                                co_await listener.accept(),
                                std::move(config),
                                pace::tls::role::server
                            );
                        }
                    );
                    pace::tls::config config;
                    config.insecure_skip_verify = true;
                    auto client = co_await vless::start_tls13(
                        co_await pace::tcp::connect(listener.local_endpoint()),
                        std::move(config),
                        pace::tls::role::client,
                        "localhost"
                    );
                    auto server = co_await std::move(accepted);
                    REQUIRE(client->is_tls13());
                    REQUIRE(server->is_tls13());

                    co_await client->write_all(bytes("marker-last"));
                    co_await client->write_raw(bytes("raw"));
                    co_await client->write_raw(bytes("tail"));
                    co_await client->shutdown_write();
                    CHECK(text(co_await read_n(*server, 6)) == "marker");
                    CHECK(co_await read_raw(*server, 12) == "-lastrawtail");
                    std::array<std::byte, 1> eof{};
                    CHECK(co_await server->read_raw(eof) == 0);

                    // The other direction is still inside the outer TLS, even after the transport half-close.
                    co_await server->write_all(bytes("encrypted"));
                    CHECK(text(co_await read_n(*client, 9)) == "encrypted");
                    co_await server->write_raw(bytes("answer"));
                    co_await server->shutdown_write();
                    CHECK(co_await read_raw(*client, 6) == "answer");
                    CHECK(co_await client->read_raw(eof) == 0);
                }
            );
        }
    );
}
