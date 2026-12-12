#include <pace/crypto/primitives.hpp>
#include <pace/http1/protocol.hpp>
#include <pace/runtime.hpp>
#include "outbound_test_support.hpp"

#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <format>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <doctest/doctest.h>
#include <edge/backend/transport.hpp>

namespace
{
using namespace std::chrono_literals;
using tau::edge::backend::transport;
using tau::edge::backend::validate_base_url;
using tau::edge::testing::failure_of;
using tau::edge::testing::read_request_head;
constexpr auto token = "signing-key-for-the-test";

std::string origin(const pace::tcp::listener& listener, bool secure = false)
{
    return std::format("{}://127.0.0.1:{}", secure ? "https" : "http", listener.local_endpoint().port);
}

void verify_signature(const pace::http::request& request, std::string_view body_sha256)
{
    const auto timestamp = request.header("X-Tau-Timestamp");
    const auto nonce = request.header("X-Tau-Nonce");
    long long seconds = 0;
    const auto [end, error] = std::from_chars(timestamp.data(), timestamp.data() + timestamp.size(), seconds);
    REQUIRE(error == std::errc{});
    CHECK(end == timestamp.data() + timestamp.size());
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    CHECK(std::chrono::abs(now - std::chrono::seconds(seconds)) < 30s);
    CHECK(nonce.size() == 32);
    CHECK(nonce.find_first_not_of("0123456789abcdef") == std::string_view::npos);
    const auto message =
        std::format("{}\n{}\n{}\n{}\n{}", request.method, request.target, timestamp, nonce, body_sha256);
    const auto mac = pace::crypto::hmac(pace::crypto::hash::sha256, pace::as_bytes(token), pace::as_bytes(message));
    std::string expected;
    for (const auto value : mac)
    {
        expected += std::format("{:02x}", std::to_integer<unsigned>(value));
    }
    CHECK(request.header("X-Tau-Signature") == expected);
    for (const auto& header : request.headers)
    {
        CHECK_FALSE(header.value.contains(token));
    }
}
} // namespace

TEST_CASE("backend transport: validate origins, paths and conditional headers before dialing")
{
    for (const auto* url :
         {"https://backend.test", "https://[2001:db8::1]/api", "http://127.1.2.3:80/", "http://[::1]"})
    {
        CHECK_NOTHROW(validate_base_url(url));
    }
    for (const auto* url :
         {"http://localhost",
          "http://192.0.2.1",
          "http://127.0.0.1.example",
          "http://[::2]",
          "https://",
          "file:///etc",
          "https://user:pw@host",
          "https://a.test:0",
          "https://a.test:65536",
          "https://::1",
          "https://host?x",
          "https://host/a#x",
          "https://host/a/../b",
          "https://host//b",
          "https://host/a%2fb",
          "https://host/a\r\nx"})
    {
        CAPTURE(url);
        CHECK_THROWS_AS(validate_base_url(url), std::invalid_argument);
    }
    CHECK_THROWS_AS(transport("https://host", ""), std::invalid_argument);
    CHECK_THROWS_AS(transport("https://host", token, "invalid PEM"), std::invalid_argument);
    pace::run(
        [](pace::io_context&) -> pace::task<void>
        {
            transport client("http://127.0.0.1:1", token);
            for (const auto* path : {"", "config", "//other", "/x?y", "/x#y", "/%2E%2E/y", "/x\\y", "/\n"})
            {
                CHECK_THROWS_AS(co_await client.request("GET", path), std::invalid_argument);
            }
            CHECK_THROWS_AS(co_await client.request("GET\r\n", "/"), std::invalid_argument);
            CHECK_THROWS_AS(co_await client.request("GET", "/", {}, "a\r\nInjected: yes"), std::invalid_argument);
        }
    );
}

TEST_CASE("backend transport: sign the exact prefixed target and body, revalidate ETags and never redirect")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            std::vector<pace::http::request> requests;
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(5s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(
                        pace::http1::serve(
                            listener,
                            [&](pace::http::request request)
                            {
                                requests.push_back(std::move(request));
                                if (requests.size() == 1)
                                {
                                    auto result = pace::http::json("{}", 201);
                                    result.headers.push_back({"ETag", R"("v7")"});
                                    return result;
                                }
                                if (requests.size() == 2)
                                {
                                    return pace::http::text("", 304);
                                }
                                auto result = pace::http::text("", 307);
                                result.headers.push_back({"Location", origin(listener) + "/other"});
                                return result;
                            }
                        )
                    );
                    transport client(origin(listener) + "/api/v1/", token);
                    const std::string body = R"({"seq":17})";
                    const auto sent = co_await client.request("POST", "/edge/name/traffic", body);
                    CHECK(sent.status == 201);
                    CHECK(sent.body == "{}");
                    CHECK(sent.etag == R"("v7")");
                    const auto cached = co_await client.request("GET", "/edge/name/config", {}, sent.etag);
                    CHECK(cached.status == 304);
                    CHECK(cached.body.empty());
                    CHECK((co_await client.request("GET", "/redirect")).status == 307);
                    group.cancel();
                }
            );
            REQUIRE(requests.size() == 3);
            CHECK(requests[0].method == "POST");
            CHECK(requests[0].target == "/api/v1/edge/name/traffic");
            CHECK(requests[0].body == R"({"seq":17})");
            CHECK(requests[0].header("Content-Type") == "application/json");
            CHECK(requests[1].method == "GET");
            CHECK(requests[1].target == "/api/v1/edge/name/config");
            CHECK(requests[1].header("If-None-Match") == R"("v7")");
            CHECK(requests[0].header("X-Tau-Nonce") != requests[1].header("X-Tau-Nonce"));
            verify_signature(requests[0], "3425b43e172cf066c7cbff175054d89be58273611da8f4ac7b9c9cccea25da6d");
            verify_signature(requests[1], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        }
    );
}

TEST_CASE("backend transport: HTTPS authenticates the server and returns HTTP failures")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            pace::tls::config tls;
            tls.identity = pace::crypto::credentials::from_pem_files(
                TAUEDGE_TEST_DATA "/tls/localhost.pem",
                TAUEDGE_TEST_DATA "/tls/localhost.key"
            );
            std::ifstream file(TAUEDGE_TEST_DATA "/tls/ca.pem", std::ios::binary);
            const std::string roots{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
            REQUIRE_FALSE(roots.empty());
            const auto url = origin(listener, true);
            int calls = 0;
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(10s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(
                        pace::http1::serve(
                            listener,
                            tls,
                            [&]
                            {
                                ++calls;
                                return pace::http::text("denied", 403);
                            }
                        )
                    );
                    CHECK(co_await failure_of(transport(url, token).request("GET", "/status")));
                    CHECK(calls == 0);
                    auto pending = transport(url, token, roots).request("GET", "/status");
                    CHECK((co_await std::move(pending)).status == 403);
                    CHECK(calls == 1);
                    group.cancel();
                }
            );
        }
    );
}

TEST_CASE("backend transport: reject oversized replies before reading the body and cancel pending I/O")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            transport client(origin(listener), token);
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(5s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto large = group.spawn(failure_of(client.request("GET", "/large")));
                    auto first = co_await listener.accept();
                    (void)co_await read_request_head(first);
                    co_await first.write_all(pace::as_bytes("HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n"));
                    CHECK(co_await std::move(large) == std::errc::message_size);

                    pace::cancellation_source cancel;
                    auto waiting = group.spawn(
                        failure_of(pace::with_cancellation(cancel.token(), client.request("GET", "/pending")))
                    );
                    auto second = co_await listener.accept();
                    (void)co_await read_request_head(second);
                    cancel.request_cancellation();
                    CHECK(co_await std::move(waiting) == std::errc::operation_canceled);
                    std::array<std::byte, 1> byte;
                    CHECK(co_await second.read_some(byte) == 0);
                }
            );
        }
    );
}
