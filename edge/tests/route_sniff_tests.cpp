#include <pace/net.hpp>
#include <pace/quic.hpp>
#include <pace/runtime.hpp>
#include <pace/tls.hpp>
#include "fakes.hpp"

#include <array>
#include <chrono>
#include <string>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <edge/core/dns_message.hpp>
#include <edge/route/sniff.hpp>

using namespace std::chrono_literals;
using tau::edge::route::sniff_result;
using tau::edge::route::sniff_status;
using tau::edge::testing::bytes;
using tau::edge::testing::to_bytes;

namespace
{
void put_u16(bytes& out, std::size_t value)
{
    out.push_back(static_cast<std::byte>((value >> 8) & 0xff));
    out.push_back(static_cast<std::byte>(value & 0xff));
}

void append(bytes& out, const bytes& more)
{
    out.insert(out.end(), more.begin(), more.end());
}

/// A minimal TLS 1.3 ClientHello handshake message (with its 4-byte header) offering `sni`.
bytes client_hello(std::string_view sni)
{
    bytes body;
    put_u16(body, 0x0303);
    body.insert(body.end(), 32, std::byte{0x11}); // random
    body.push_back(std::byte{0});                 // session id
    put_u16(body, 2);
    put_u16(body, 0x1301); // TLS_AES_128_GCM_SHA256
    body.push_back(std::byte{1});
    body.push_back(std::byte{0}); // null compression
    bytes extensions;
    // server_name
    put_u16(extensions, 0x0000);
    put_u16(extensions, sni.size() + 5);
    put_u16(extensions, sni.size() + 3);
    extensions.push_back(std::byte{0});
    put_u16(extensions, sni.size());
    append(extensions, to_bytes(sni));
    // supported_versions: TLS 1.3
    put_u16(extensions, 0x002b);
    put_u16(extensions, 3);
    extensions.push_back(std::byte{2});
    put_u16(extensions, 0x0304);
    put_u16(body, extensions.size());
    append(body, extensions);
    bytes message{std::byte{1}, std::byte{0}};
    put_u16(message, body.size());
    append(message, body);
    return message;
}

/// `handshake` in TLS records of at most `fragment` bytes each.
bytes records(const bytes& handshake, std::size_t fragment)
{
    bytes out;
    for (std::size_t offset = 0; offset < handshake.size(); offset += fragment)
    {
        const auto size = std::min(fragment, handshake.size() - offset);
        out.push_back(std::byte{22});
        put_u16(out, 0x0301);
        put_u16(out, size);
        out.insert(
            out.end(),
            handshake.begin() + static_cast<std::ptrdiff_t>(offset),
            handshake.begin() + static_cast<std::ptrdiff_t>(offset + size)
        );
    }
    return out;
}

std::span<const std::byte> first(const bytes& data, std::size_t count)
{
    return std::span<const std::byte>(data).first(count);
}
} // namespace

TEST_CASE("sniff: TLS ClientHello SNI, in one record, split over records, and partial")
{
    const auto whole = records(client_hello("Www.Example.com"), 16384);
    sniff_result result;
    REQUIRE(tau::edge::route::sniff_tls(whole, result) == sniff_status::matched);
    CHECK(result.protocol == "tls");
    CHECK(result.domain == "www.example.com");

    const auto split = records(client_hello("split.example"), 20);
    for (std::size_t size = 1; size < split.size(); size += 7)
    {
        sniff_result partial;
        CAPTURE(size);
        CHECK(tau::edge::route::sniff_tls(first(split, size), partial) == sniff_status::need_more);
    }
    sniff_result joined;
    REQUIRE(tau::edge::route::sniff_tls(split, joined) == sniff_status::matched);
    CHECK(joined.domain == "split.example");

    sniff_result other;
    CHECK(tau::edge::route::sniff_tls(to_bytes("SSH-2.0-OpenSSH_9.6\r\n"), other) == sniff_status::no_match);
    using namespace std::string_view_literals;
    CHECK(
        tau::edge::route::sniff_tls(to_bytes("\x16\x03\x03\x00\x05\x02\x00\x00\x01\x00"sv), other)
        == sniff_status::no_match
    ); // a ServerHello
}

TEST_CASE("sniff: HTTP/1 Host header")
{
    sniff_result result;
    const auto request = to_bytes("GET /index.html HTTP/1.1\r\nUser-Agent: t\r\nhost:  Example.COM:8080 \r\n\r\n");
    REQUIRE(tau::edge::route::sniff_http(request, result) == sniff_status::matched);
    CHECK(result.protocol == "http");
    CHECK(result.domain == "example.com");

    sniff_result partial;
    CHECK(tau::edge::route::sniff_http(to_bytes("GE"), partial) == sniff_status::need_more);
    CHECK(
        tau::edge::route::sniff_http(to_bytes("POST / HTTP/1.1\r\nAccept: */*\r\n"), partial) == sniff_status::need_more
    );
    CHECK(tau::edge::route::sniff_http(to_bytes("HELLO world\r\n"), partial) == sniff_status::no_match);

    sniff_result literal;
    REQUIRE(
        tau::edge::route::sniff_http(to_bytes("GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n"), literal)
        == sniff_status::matched
    );
    CHECK(literal.domain.empty()); // an IP literal is no domain

    sniff_result combined;
    CHECK(tau::edge::route::sniff_stream(request, 80, combined) == sniff_status::matched);
    CHECK(combined.protocol == "http");
}

TEST_CASE("sniff: DNS queries over UDP and TCP on port 53")
{
    const auto query = tau::edge::dns_wire::make_query(7, "Dns.Example.", tau::edge::dns_wire::type::a);
    sniff_result result;
    REQUIRE(tau::edge::route::sniff_dns_datagram(query, result) == sniff_status::matched);
    CHECK(result.protocol == "dns");
    CHECK(result.domain == "dns.example");

    bytes framed;
    put_u16(framed, query.size());
    append(framed, query);
    sniff_result over_tcp;
    CHECK(tau::edge::route::sniff_stream(first(framed, 5), 53, over_tcp) == sniff_status::need_more);
    REQUIRE(tau::edge::route::sniff_stream(framed, 53, over_tcp) == sniff_status::matched);
    CHECK(over_tcp.domain == "dns.example");
    sniff_result elsewhere;
    CHECK(tau::edge::route::sniff_stream(framed, 5353, elsewhere) == sniff_status::no_match);

    tau::edge::route::datagram_sniffer sniffer;
    sniff_result datagram;
    CHECK(sniffer.add(query, 53, datagram) == sniff_status::matched);
}

TEST_CASE("sniff: a ClientHello captured from PACE's TLS client")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto port = listener.local_endpoint().port;
            sniff_result result;
            auto status = sniff_status::need_more;
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            try
                            {
                                (void)co_await pace::tls::connect(
                                    io,
                                    pace::tls::config{},
                                    {"127.0.0.1", port},
                                    "captured.example"
                                );
                            }
                            catch (const std::exception&)
                            {
                                // The fake server never answers.
                            }
                        }
                    );
                    auto peer = co_await listener.accept();
                    bytes seen;
                    std::array<std::byte, 4096> chunk{};
                    while (status == sniff_status::need_more)
                    {
                        const auto count =
                            co_await pace::with_deadline(pace::deadline::after(5s), peer.read_some(chunk));
                        if (count == 0)
                        {
                            break;
                        }
                        seen.insert(seen.end(), chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(count));
                        status = tau::edge::route::sniff_stream(seen, port, result);
                    }
                    group.cancel();
                }
            );
            REQUIRE(status == sniff_status::matched);
            CHECK(result.protocol == "tls");
            CHECK(result.domain == "captured.example");
        }
    );
}

TEST_CASE("sniff: QUIC Initial SNI from PACE's QUIC client")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            pace::udp::socket server(io, {"127.0.0.1", 0});
            const auto port = server.local_endpoint().port;
            tau::edge::route::datagram_sniffer sniffer;
            sniff_result result;
            auto status = sniff_status::need_more;
            int datagrams = 0;
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            try
                            {
                                pace::tls::config settings;
                                settings.alpn = {"h3"};
                                (void)co_await pace::quic::connect(io, settings, {"127.0.0.1", port}, "quic.example");
                            }
                            catch (const std::exception&)
                            {
                                // Nobody answers.
                            }
                        }
                    );
                    std::vector<std::byte> buffer(65535);
                    while (status == sniff_status::need_more && datagrams < 8)
                    {
                        const auto datagram =
                            co_await pace::with_deadline(pace::deadline::after(5s), server.receive_from(buffer));
                        ++datagrams;
                        status = sniffer.add(std::span<const std::byte>(buffer).first(datagram.size), port, result);
                    }
                    group.cancel();
                }
            );
            REQUIRE(status == sniff_status::matched);
            CHECK(result.protocol == "quic");
            CHECK(result.domain == "quic.example");
            MESSAGE("QUIC ClientHello sniffed from " << datagrams << " datagram(s)");

            // Not QUIC: a DNS query to another port, random bytes, a short header packet.
            tau::edge::route::datagram_sniffer other;
            sniff_result nothing;
            CHECK(other.add(to_bytes("\x40hello short header"), 443, nothing) == sniff_status::no_match);
        }
    );
}
