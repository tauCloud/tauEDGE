// The AnyTLS server driven frame by frame over plain loopback TCP: settings exchange, version negotiation,
// multiplexed streams, malformed input.

#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include "test_support.hpp"

#include <random>
#include <string>
#include <vector>

#include <doctest/doctest.h>
#include <tau/proxy/anytls/padding.hpp>
#include <tau/proxy/anytls/protocol.hpp>
#include <tau/proxy/anytls/uot.hpp>

using namespace tau::proxy;
using namespace tau::proxy::anytls;
using namespace tau::proxy::anytls::testing;
using namespace std::chrono_literals;

namespace
{
struct frame
{
    frame_header header;
    std::vector<std::byte> data;
};

pace::task<frame> read_frame(pace::tcp::stream& connection)
{
    std::array<std::byte, frame_header_size> raw{};
    co_await pace::read_exact(connection, raw);
    frame result{*decode_frame_header(raw), {}};
    result.data.resize(result.header.length);
    co_await pace::read_exact(connection, std::span(result.data));
    co_return result;
}

/// Whether the connection ends (EOF or reset) within the budget, skipping anything that arrives first.
pace::task<bool> ends(pace::tcp::stream& connection)
{
    std::array<std::byte, 4096> buffer{};
    try
    {
        co_return co_await pace::with_deadline(
            pace::deadline::after(5s),
            [&]() -> pace::task<bool>
            {
                while (co_await connection.read_some(buffer) > 0)
                {
                }
                co_return true;
            }
        );
    }
    catch (const std::system_error& error)
    {
        co_return error.code() != std::errc::timed_out;
    }
}

std::vector<std::byte> frame_bytes(command cmd, std::uint32_t id, std::span<const std::byte> data = {})
{
    std::vector<std::byte> out;
    append_frame(out, cmd, id, data);
    return out;
}

std::vector<std::byte> authenticated(std::string_view password = "password", std::uint16_t padding = 3)
{
    std::vector<std::byte> out;
    encode_auth_request(out, hash_password(password), padding);
    return out;
}

std::vector<std::byte> settings_frame(std::string_view version, std::string_view md5)
{
    return frame_bytes(
        command::settings,
        0,
        bytes_of(
            encode_settings({{"v", std::string(version)}, {"client", "raw-test/1"}, {"padding-md5", std::string(md5)}})
        )
    );
}

pace::task<pace::tcp::stream> connect_raw(std::uint16_t port)
{
    co_return co_await pace::tcp::connect(loopback(port));
}
} // namespace

TEST_CASE("anytls server: settings exchange, SYNACK and echo, byte for byte")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto running = start_server(io, test_server_options(false));
            auto connection = co_await connect_raw(running.port);
            std::vector<std::byte> hello = authenticated();
            const auto settings = settings_frame("2", "00000000000000000000000000000000");
            hello.insert(hello.end(), settings.begin(), settings.end());
            co_await connection.write_all(hello);

            // A client announcing another scheme gets the server's (here the default) verbatim, then v=2.
            const auto update = co_await read_frame(connection);
            CHECK(update.header.command == 6);
            CHECK(update.header.stream_id == 0);
            CHECK(text_of(update.data) == default_padding_scheme);
            const auto server_settings = co_await read_frame(connection);
            CHECK(server_settings.header.command == 10);
            CHECK(text_of(server_settings.data) == "v=2");

            // Open stream 5 with its destination split across two PSH frames, then data.
            std::vector<std::byte> address;
            encode_destination(address, *parse_destination("example.org:8080"), socks_address_codes);
            std::vector<std::byte> open = frame_bytes(command::syn, 5);
            const auto part1 = frame_bytes(command::psh, 5, std::span(address).first(4));
            const auto part2 = frame_bytes(command::psh, 5, std::span(address).subspan(4));
            const auto data = frame_bytes(command::psh, 5, bytes_of("ping"));
            const auto heart = frame_bytes(command::heart_request, 77);
            const auto waste = frame_bytes(command::waste, 0, std::vector<std::byte>(100));
            const auto stray = frame_bytes(command::psh, 999, bytes_of("nobody"));
            const auto unknown = frame_bytes(static_cast<command>(42), 5, bytes_of("??"));
            for (const auto* part : {&part1, &waste, &part2, &stray, &unknown, &data, &heart})
            {
                open.insert(open.end(), part->begin(), part->end());
            }
            co_await connection.write_all(open);

            bool synack = false, echoed = false, heartbeat = false;
            while (!(synack && echoed && heartbeat))
            {
                const auto reply = co_await read_frame(connection);
                if (reply.header.command == 7)
                {
                    CHECK(reply.header.stream_id == 5);
                    CHECK(reply.data.empty());
                    CHECK_FALSE(echoed); // success is reported before the first data
                    synack = true;
                }
                else if (reply.header.command == 2)
                {
                    CHECK(reply.header.stream_id == 5);
                    CHECK(text_of(reply.data) == "ping");
                    echoed = true;
                }
                else if (reply.header.command == 9)
                {
                    CHECK(reply.header.stream_id == 77);
                    heartbeat = true;
                }
                else
                {
                    FAIL("unexpected frame " << int(reply.header.command));
                }
            }
            REQUIRE(running.handler->streams.size() == 1);
            CHECK(running.handler->streams[0].target.to_string() == "example.org:8080");

            // FIN from the client: the echo loop ends and the server answers nothing more for the stream.
            co_await connection.write_all(frame_bytes(command::fin, 5));
            // Close the session: the server side ends too.
            connection.close();
        }
    );
}

TEST_CASE("anytls server: user updates revoke new and half-open streams without dropping active ones")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto running = start_server(io, test_server_options(false));
            auto connection = co_await connect_raw(running.port);
            auto receive = [&](command expected, std::uint32_t id) -> pace::task<frame>
            {
                auto incoming = co_await pace::with_deadline(pace::deadline::after(3s), read_frame(connection));
                REQUIRE(incoming.header.command == static_cast<std::uint8_t>(expected));
                REQUIRE(incoming.header.stream_id == id);
                co_return incoming;
            };
            auto refused = [&](std::uint32_t id) -> pace::task<void>
            {
                const auto failure = co_await receive(command::synack, id);
                REQUIRE_FALSE(failure.data.empty());
                co_await receive(command::fin, id);
            };
            auto hello = authenticated();
            const auto settings = settings_frame("2", padding_scheme::standard().md5());
            hello.insert(hello.end(), settings.begin(), settings.end());
            std::vector<std::byte> address;
            encode_destination(address, local(80), socks_address_codes);
            append_frame(hello, command::syn, 1, {});
            append_frame(hello, command::psh, 1, address);
            co_await connection.write_all(hello);
            co_await receive(command::server_settings, 0);
            REQUIRE((co_await receive(command::synack, 1)).data.empty());

            // Leave stream 2 waiting for a destination and stream 3 waiting for the UoT request.
            auto pending = frame_bytes(command::syn, 2);
            std::vector<std::byte> udp;
            encode_destination(udp, {std::string(uot_magic_address), 0}, socks_address_codes);
            append_frame(pending, command::syn, 3, {});
            append_frame(pending, command::psh, 3, udp);
            co_await connection.write_all(pending);
            REQUIRE((co_await receive(command::synack, 3)).data.empty());

            running.instance->update_users({{"alice", "rotated"}});
            co_await connection.write_all(frame_bytes(command::psh, 2, address));
            co_await refused(2);
            std::vector<std::byte> request;
            uot::encode_request(request, {true, local(53)});
            co_await connection.write_all(frame_bytes(command::psh, 3, request));
            co_await receive(command::fin, 3);

            // Refuse immediately at SYN after password rotation, reassignment or user removal.
            co_await connection.write_all(frame_bytes(command::syn, 4));
            co_await refused(4);
            running.instance->update_users({{"other", "password"}});
            co_await connection.write_all(frame_bytes(command::syn, 5));
            co_await refused(5);
            running.instance->update_users({});
            co_await connection.write_all(frame_bytes(command::syn, 6));
            co_await refused(6);

            co_await connection.write_all(frame_bytes(command::psh, 1, bytes_of("alive")));
            const auto echo = co_await receive(command::psh, 1);
            CHECK(text_of(echo.data) == "alive");
            CHECK(running.handler->streams.size() == 1);
            CHECK(running.handler->datagram_users.empty());

            running.instance->update_users({{"alice", "password"}});
            auto restored = frame_bytes(command::syn, 7);
            append_frame(restored, command::psh, 7, address);
            co_await connection.write_all(restored);
            REQUIRE((co_await receive(command::synack, 7)).data.empty());
            REQUIRE(running.handler->streams.size() == 2);
            CHECK(running.handler->streams.back().user == "alice");
        }
    );
}

TEST_CASE("anytls server: version 1 clients get no version 2 frames")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto running = start_server(io, test_server_options(false));
            auto connection = co_await connect_raw(running.port);
            std::vector<std::byte> hello = authenticated("hunter2", 0);
            const auto settings = settings_frame("1", padding_scheme::standard().md5());
            hello.insert(hello.end(), settings.begin(), settings.end());
            std::vector<std::byte> address;
            encode_destination(address, local(1234), socks_address_codes);
            const auto syn = frame_bytes(command::syn, 1);
            const auto request = frame_bytes(command::psh, 1, address);
            const auto data = frame_bytes(command::psh, 1, bytes_of("v1"));
            for (const auto* part : {&syn, &request, &data})
            {
                hello.insert(hello.end(), part->begin(), part->end());
            }
            co_await connection.write_all(hello);
            // Matching MD5 and v=1: no update, no server settings, no SYNACK; the echo is the first frame.
            const auto reply = co_await read_frame(connection);
            CHECK(reply.header.command == 2);
            CHECK(text_of(reply.data) == "v1");
            REQUIRE(running.handler->streams.size() == 1);
            CHECK(running.handler->streams[0].user == "bob");
        }
    );
}

TEST_CASE("anytls server: SYN before settings is refused with an alert")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto running = start_server(io, test_server_options(false));
            auto connection = co_await connect_raw(running.port);
            auto hello = authenticated();
            const auto syn = frame_bytes(command::syn, 1);
            hello.insert(hello.end(), syn.begin(), syn.end());
            co_await connection.write_all(hello);
            const auto alert = co_await read_frame(connection);
            CHECK(alert.header.command == 5);
            CHECK(text_of(alert.data) == "client did not send its settings");
            CHECK(co_await ends(connection));
            CHECK(running.handler->streams.empty());

            // An empty settings frame does not count either (sing-anytls).
            auto again = co_await connect_raw(running.port);
            auto second = authenticated();
            const auto empty_settings = frame_bytes(command::settings, 0);
            second.insert(second.end(), empty_settings.begin(), empty_settings.end());
            second.insert(second.end(), syn.begin(), syn.end());
            co_await again.write_all(second);
            CHECK((co_await read_frame(again)).header.command == 5);
        }
    );
}

TEST_CASE("anytls server: malformed and truncated input never crashes it")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto running = start_server(io, test_server_options(false));
            // Truncated authentication, truncated frame header, truncated frame data.
            const std::vector<std::vector<std::byte>> inputs = {
                std::vector<std::byte>(10),
                []
                {
                    auto v = authenticated("password", 1000);
                    v.resize(100);
                    return v;
                }(),
                []
                {
                    auto v = authenticated();
                    v.push_back(std::byte{4});
                    return v;
                }(),
                []
                {
                    auto v = authenticated();
                    const auto s = frame_bytes(command::settings, 0, std::vector<std::byte>(50));
                    v.insert(v.end(), s.begin(), s.begin() + 20);
                    return v;
                }(),
            };
            for (const auto& input : inputs)
            {
                auto connection = co_await connect_raw(running.port);
                co_await connection.write_all(input);
                co_await connection.shutdown_write();
                CHECK(co_await ends(connection));
            }
            // Random frames after a valid authentication and settings.
            std::mt19937 random(12345);
            for (int round = 0; round < 20; ++round)
            {
                auto connection = co_await connect_raw(running.port);
                auto input = authenticated();
                const auto settings = settings_frame("2", padding_scheme::standard().md5());
                input.insert(input.end(), settings.begin(), settings.end());
                for (int i = 0; i < 2000; ++i)
                {
                    input.push_back(static_cast<std::byte>(random() % 12 == 0 ? random() % 11 : random()));
                }
                co_await connection.write_all(input);
                co_await connection.shutdown_write();
                CHECK(co_await ends(connection));
            }
            // The server still works.
            client user(io, test_client_options(running.port, "password", false));
            auto stream = co_await user.connect(local(1));
            CHECK(co_await round_trip(*stream, "still alive") == "still alive");
        }
    );
}

TEST_CASE("anytls server: many concurrent streams multiplexed over one connection")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto running = start_server(io, test_server_options(false));
            auto connection = co_await connect_raw(running.port);
            auto hello = authenticated();
            const auto settings = settings_frame("2", padding_scheme::standard().md5());
            hello.insert(hello.end(), settings.begin(), settings.end());
            constexpr std::uint32_t count = 16;
            for (std::uint32_t id = 1; id <= count; ++id)
            {
                std::vector<std::byte> address;
                encode_destination(address, local(static_cast<std::uint16_t>(1000 + id)), socks_address_codes);
                const auto syn = frame_bytes(command::syn, id);
                const auto request = frame_bytes(command::psh, id, address);
                hello.insert(hello.end(), syn.begin(), syn.end());
                hello.insert(hello.end(), request.begin(), request.end());
            }
            co_await connection.write_all(hello);
            // Matching MD5: only cmdServerSettings comes back before the streams' frames.
            const auto server_settings = co_await read_frame(connection);
            CHECK(server_settings.header.command == 10);

            // Interleave data for every stream, several rounds, then collect the echoes per stream.
            std::vector<std::string> expected(count + 1);
            std::vector<std::string> echoed(count + 1);
            std::vector<bool> acknowledged(count + 1, false);
            std::vector<std::byte> burst;
            for (int round = 0; round < 8; ++round)
            {
                for (std::uint32_t id = 1; id <= count; ++id)
                {
                    const std::string message(
                        static_cast<std::size_t>(1 + (id * 7919 + round * 104729) % 3000),
                        static_cast<char>('a' + id)
                    );
                    expected[id] += message;
                    const auto data = frame_bytes(command::psh, id, bytes_of(message));
                    burst.insert(burst.end(), data.begin(), data.end());
                }
            }
            co_await connection.write_all(burst);
            std::size_t missing = 0;
            for (std::uint32_t id = 1; id <= count; ++id)
            {
                missing += expected[id].size();
            }
            while (missing > 0)
            {
                const auto reply = co_await read_frame(connection);
                const auto id = reply.header.stream_id;
                REQUIRE(id >= 1);
                REQUIRE(id <= count);
                if (reply.header.command == 7)
                {
                    CHECK(reply.data.empty());
                    CHECK(echoed[id].empty());
                    acknowledged[id] = true;
                    continue;
                }
                REQUIRE(reply.header.command == 2);
                echoed[id] += text_of(reply.data);
                missing -= reply.data.size();
            }
            for (std::uint32_t id = 1; id <= count; ++id)
            {
                CHECK(acknowledged[id]);
                CHECK(echoed[id] == expected[id]);
            }
            REQUIRE(running.handler->streams.size() == count);

            // FIN every stream: the server closes them and the connection stays usable for a new one.
            std::vector<std::byte> fins;
            for (std::uint32_t id = 1; id <= count; ++id)
            {
                const auto fin = frame_bytes(command::fin, id);
                fins.insert(fins.end(), fin.begin(), fin.end());
            }
            std::vector<std::byte> address;
            encode_destination(address, local(2000), socks_address_codes);
            const auto syn = frame_bytes(command::syn, count + 1);
            const auto request = frame_bytes(command::psh, count + 1, address);
            const auto data = frame_bytes(command::psh, count + 1, bytes_of("last"));
            for (const auto* part : {&syn, &request, &data})
            {
                fins.insert(fins.end(), part->begin(), part->end());
            }
            co_await connection.write_all(fins);
            while (true)
            {
                const auto reply = co_await read_frame(connection);
                if (reply.header.stream_id == count + 1 && reply.header.command == 2)
                {
                    CHECK(text_of(reply.data) == "last");
                    break;
                }
            }
            CHECK(running.handler->streams.size() == count + 1);
        }
    );
}
