#include "support.hpp"

#include <stdexcept>

#include <doctest/doctest.h>
#include <tau/proxy/vless/client.hpp>
#include <tau/proxy/vless/server.hpp>

using namespace tau::proxy;
using namespace tau::proxy::testing;

namespace
{
const auto alice_id = *uuid::parse("66ad4540-b58c-4ad2-9926-ea63445a9b57");
const auto bob_id = *uuid::parse("b831381d-6324-4d53-ad4f-8cda48b30811");

destination dest(std::string_view text)
{
    return *parse_destination(text);
}

vless::server_options two_users()
{
    vless::server_options options;
    options.users.push_back({"alice", alice_id, ""});
    options.users.push_back({"bob", bob_id, std::string(vless::flow_vision)});
    return options;
}

/// Serves each connection; rejected connections are kept for inspection.
struct vless_fixture : loopback_service
{
    explicit vless_fixture(pace::io_context& io)
        : loopback_service(io)
        , server(two_users(), handler)
    {
    }

    pace::task<void> serve(pace::tcp::stream connection)
    {
        try
        {
            auto result = co_await server.serve(make_stream(std::move(connection)));
            if (result)
            {
                rejected.push_back(std::move(*result));
            }
        }
        catch (const std::exception& error)
        {
            failures.emplace_back(error.what());
        }
    }

    echo_handler handler;
    vless::server server;
    std::vector<vless::rejected_connection> rejected;
    std::vector<std::string> failures;
};

pace::task<pace::tcp::stream> dial(pace::tcp::endpoint endpoint)
{
    auto stream = co_await pace::tcp::connect(endpoint);
    co_return stream;
}
} // namespace

TEST_CASE("vless: TCP client and server over loopback")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto service = start<vless_fixture>(io);
            auto& fixture = *service;
            auto ambiguous = two_users();
            CHECK(fixture.server.has_vision_users());
            ambiguous.users[1].flow.clear();
            ambiguous.users[1].id = alice_id;
            ambiguous.users[1].id.bytes[7] ^= 1;
            CHECK_THROWS_AS(fixture.server.set_users(ambiguous.users), std::invalid_argument);
            CHECK(fixture.server.has_vision_users());
            fixture.server.set_users({two_users().users.front()});
            CHECK_FALSE(fixture.server.has_vision_users());
            vless::client client({alice_id, "", vless::packet_encoding::xudp});
            auto stream = co_await client.connect(fixture.endpoint(), dest("example.com:443"));
            co_await stream->write_all(bytes("hello"));
            co_await stream->write_all(bytes(" world"));
            co_await stream->shutdown_write();
            const auto echoed = co_await read_all(*stream);
            CHECK(text(echoed) == "hello world");
            REQUIRE(fixture.handler.stream_targets.size() == 1);
            CHECK(fixture.handler.stream_targets[0] == dest("example.com:443"));
            CHECK(fixture.handler.users[0] == "alice");

            // A server that speaks first: the client sends its header before waiting.
            auto second = co_await client.connect(fixture.endpoint(), dest("10.0.0.1:25"));
            co_await second->shutdown_write();
            CHECK((co_await read_all(*second)).empty());
            CHECK(fixture.failures.empty());
        }
    );
}

TEST_CASE("vless: UDP with the udp command and with XUDP over loopback")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto service = start<vless_fixture>(io);
            auto& fixture = *service;
            fixture.handler.prefix = "re:";
            std::array<std::byte, 2048> buffer{};

            vless::client plain({alice_id, "", vless::packet_encoding::none});
            auto session = co_await plain.open_datagram(fixture.endpoint(), dest("1.1.1.1:53"));
            co_await session->send(dest("1.1.1.1:53"), bytes("query"));
            auto got = co_await session->receive(buffer);
            CHECK(text(std::span(buffer).first(got.size)) == "re:query");
            CHECK(got.peer == dest("1.1.1.1:53"));
            co_await session->send(dest("9.9.9.9:53"), bytes("dropped")); // another peer: not carried
            co_await session->send(dest("1.1.1.1:53"), bytes("second"));
            got = co_await session->receive(buffer);
            CHECK(text(std::span(buffer).first(got.size)) == "re:second");
            session->close();

            vless::client xudp({alice_id, "", vless::packet_encoding::xudp});
            auto cone = co_await xudp.open_datagram(fixture.endpoint(), dest("8.8.8.8:53"));
            co_await cone->send(dest("8.8.8.8:53"), bytes("a"));
            co_await cone->send(dest("example.com:443"), bytes("b"));
            co_await cone->send(dest("[2001:db8::1]:123"), bytes("c"));
            std::vector<std::pair<destination, std::string>> replies;
            for (int i = 0; i < 3; ++i)
            {
                got = co_await cone->receive(buffer);
                replies.emplace_back(got.peer, text(std::span(buffer).first(got.size)));
            }
            CHECK(replies[0] == std::pair{dest("8.8.8.8:53"), std::string("re:a")});
            CHECK(replies[1] == std::pair{dest("example.com:443"), std::string("re:b")});
            CHECK(replies[2] == std::pair{dest("[2001:db8::1]:123"), std::string("re:c")});
            cone->close();
            CHECK(fixture.handler.datagram_sessions == 2);
            CHECK(fixture.failures.empty());
        }
    );
}

TEST_CASE("vless: unknown users and non-VLESS bytes are returned for fallback")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto service = start<vless_fixture>(io);
            auto& fixture = *service;
            const auto stranger = *uuid::parse("00000000-0000-0000-0000-000000000001");
            vless::client client({stranger, "", vless::packet_encoding::none});
            auto stream = co_await client.connect(fixture.endpoint(), dest("example.com:80"));
            co_await stream->write_all(bytes("GET /"));

            auto raw = co_await dial(fixture.endpoint());
            const auto http = bytes("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
            co_await raw.write_all(http);
            co_await raw.shutdown_write();
            for (int i = 0; i < 100 && fixture.rejected.size() < 2; ++i)
            {
                co_await pace::this_context().sleep_for(std::chrono::milliseconds(5));
            }
            REQUIRE(fixture.rejected.size() == 2);
            CHECK(fixture.rejected[0].reason.find("unknown user") != std::string::npos);
            CHECK(fixture.rejected[0].pre_read.size() >= 22);
            CHECK(fixture.rejected[1].reason == "VLESS: not a VLESS request");
            CHECK(fixture.rejected[1].pre_read == http);
            // The connection is still usable by the caller: answer the prober.
            co_await fixture.rejected[1].connection->write_all(bytes("HTTP/1.1 200 OK\r\n\r\n"));
            co_await fixture.rejected[1].connection->shutdown_write();
            fixture.rejected.clear();
            CHECK(text(co_await read_all(raw)) == "HTTP/1.1 200 OK\r\n\r\n");
            // The refused VLESS client sees the end of the stream once the caller closes it.
            CHECK((co_await read_all(*stream)).empty());
            CHECK(fixture.handler.stream_targets.empty());
        }
    );
}

TEST_CASE("vless: a Vision user without the flow is refused, as by Xray")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto service = start<vless_fixture>(io);
            auto& fixture = *service;
            vless::client client({bob_id, "", vless::packet_encoding::none});
            auto stream = co_await client.connect(fixture.endpoint(), dest("example.com:443"));
            co_await stream->write_all(bytes("x"));
            CHECK((co_await read_all(*stream)).empty());
            CHECK(fixture.handler.stream_targets.empty());
            CHECK(fixture.failures.size() == 1);
            // XUDP is allowed for Vision users without the flow (Xray's isMuxAndNotXUDP).
            vless::client udp({bob_id, "", vless::packet_encoding::xudp});
            auto session = co_await udp.open_datagram(fixture.endpoint(), dest("8.8.4.4:53"));
            co_await session->send(dest("8.8.4.4:53"), bytes("q"));
            std::array<std::byte, 64> buffer{};
            const auto got = co_await session->receive(buffer);
            CHECK(text(std::span(buffer).first(got.size)) == "q");
            CHECK(fixture.handler.users.back() == "bob");
        }
    );
}

TEST_CASE("vless: XUDP GlobalID rebinding and Mux.Cool TCP sessions")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto service = start<vless_fixture>(io);
            auto& fixture = *service;
            fixture.handler.prefix = ">";
            vless::request_header header;
            header.id = alice_id;
            header.command = vless::command::mux;
            std::vector<std::byte> request;
            vless::encode_request(request, header);
            const auto xudp_new = from_hex("0014 0000 01 01 02 0035 01 08080808 a1a2a3a4a5a6a7a8 0003 616263");

            auto first = co_await dial(fixture.endpoint());
            co_await first.write_all(concat({request, xudp_new}));
            // Response header, then the echo as a Keep frame from 8.8.8.8:53.
            auto reply = co_await read_n(first, 2 + 2 + 12 + 2 + 4);
            CHECK(reply == from_hex("0000 000c 0000 02 01 02 0035 01 08080808 0004 3e616263"));
            first.close();

            // A new connection with the same GlobalID takes over the same datagram session.
            auto second = co_await dial(fixture.endpoint());
            co_await second.write_all(concat({request, xudp_new}));
            reply = co_await read_n(second, 2 + 2 + 12 + 2 + 4);
            CHECK(reply == from_hex("0000 000c 0000 02 01 02 0035 01 08080808 0004 3e616263"));
            CHECK(fixture.handler.datagram_sessions == 1);

            // A distinct account, even with the same display name, gets its own session.
            auto accounts = two_users();
            accounts.users[1] = {"alice", bob_id, ""};
            fixture.server.set_users(accounts.users);
            header.id = bob_id;
            std::vector<std::byte> other_request;
            vless::encode_request(other_request, header);
            auto other = co_await dial(fixture.endpoint());
            co_await other.write_all(concat({other_request, xudp_new}));
            CHECK(co_await read_n(other, reply.size()) == reply);
            CHECK(fixture.handler.datagram_sessions == 2);
            other.close();

            // A TCP session (id 1) on the same connection, then the client's End (not answered).
            const auto tcp_new = from_hex("000c 0001 01 01 01 0050 01 7f000001 0004 70696e67");
            co_await second.write_all(tcp_new);
            reply = co_await read_n(second, 2 + 4 + 2 + 4);
            CHECK(reply == from_hex("0004 0001 02 01 0004 70696e67"));
            co_await second.write_all(from_hex("0004 0001 03 00"));
            REQUIRE(fixture.handler.stream_targets.size() == 1);
            CHECK(fixture.handler.stream_targets[0] == dest("127.0.0.1:80"));

            // Keep for an unknown session is answered with End.
            co_await second.write_all(from_hex("0004 0007 02 01 0001 00"));
            reply = co_await read_n(second, 2 + 4);
            CHECK(reply == from_hex("0004 0007 03 00"));

            // The surviving account has the same display name, but this mux used the removed credential.
            fixture.server.set_users({accounts.users[1]});
            co_await second.write_all(tcp_new);
            CHECK(co_await read_n(second, 6) == from_hex("0004 0001 03 02"));
            co_await second.write_all(xudp_new);
            CHECK(co_await read_n(second, 6) == from_hex("0004 0000 03 02"));
            CHECK(fixture.handler.stream_targets.size() == 1);
            CHECK(fixture.handler.datagram_sessions == 2);
            second.close();
            CHECK(fixture.failures.empty());
        }
    );
}
