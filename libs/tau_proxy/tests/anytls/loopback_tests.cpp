// AnyTLS client and server over loopback TCP (with and without TLS).

#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include "test_support.hpp"

#include <algorithm>
#include <string>
#include <vector>

#include <doctest/doctest.h>
#include <tau/proxy/anytls/padding.hpp>
#include <tau/proxy/anytls/protocol.hpp>

using namespace tau::proxy;
using namespace tau::proxy::anytls;
using namespace tau::proxy::anytls::testing;
using namespace std::chrono_literals;

TEST_CASE("anytls: TCP round trip over TLS, multiple users")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto running = start_server(io, test_server_options());
            client alice(io, test_client_options(running.port));
            auto first = co_await alice.connect(*parse_destination("example.com:443"));
            CHECK(co_await round_trip(*first, "hello over anytls") == "hello over anytls");

            std::string big(300 * 1024, '\0');
            for (std::size_t i = 0; i < big.size(); ++i)
            {
                big[i] = static_cast<char>(i * 7 + 3);
            }
            CHECK(co_await round_trip(*first, big) == big);

            client bob(io, test_client_options(running.port, "hunter2"));
            auto second = co_await bob.connect(*parse_destination("[2001:db8::1]:8443"));
            CHECK(co_await round_trip(*second, "bob") == "bob");

            REQUIRE(running.handler->streams.size() == 2);
            CHECK(running.handler->streams[0].target.to_string() == "example.com:443");
            CHECK(running.handler->streams[0].user == "alice");
            CHECK(running.handler->streams[1].target.to_string() == "[2001:db8::1]:8443");
            CHECK(running.handler->streams[1].user == "bob");
            // The handler learns the client's address (connection_info) for every stream.
            REQUIRE(running.handler->sources.size() == 2);
            REQUIRE(running.handler->sources[0]);
            CHECK(format_host(running.handler->sources[0]->host) == "127.0.0.1");
            CHECK(running.handler->sources[0]->port != 0);

            // A FIN from the client ends the stream: the server's echo loop sees end of stream and closes.
            co_await first->shutdown_write();
            std::array<std::byte, 16> rest{};
            CHECK(co_await first->read_some(rest) == 0);
        }
    );
}

TEST_CASE("anytls: client reuses idle sessions")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto running = start_server(io, test_server_options());
            client user(io, test_client_options(running.port));
            {
                auto one = co_await user.connect(local(1));
                CHECK(co_await round_trip(*one, "one") == "one");
                CHECK(user.session_count() == 1);
                CHECK(user.idle_session_count() == 0);
                // A second stream while the first is open opens a second session (as the reference does).
                auto two = co_await user.connect(local(2));
                CHECK(co_await round_trip(*two, "two") == "two");
                CHECK(user.session_count() == 2);
            }
            // Both streams closed: both sessions are idle.
            CHECK(user.idle_session_count() == 2);
            auto three = co_await user.connect(local(3));
            CHECK(co_await round_trip(*three, "three") == "three");
            CHECK(user.session_count() == 2);
            CHECK(user.idle_session_count() == 1);
            three.reset();
            CHECK(user.idle_session_count() == 2);
            for (int i = 0; i < 5; ++i)
            {
                auto again = co_await user.connect(local(static_cast<std::uint16_t>(10 + i)));
                CHECK(co_await round_trip(*again, "again") == "again");
            }
            CHECK(user.session_count() == 2);
            CHECK(running.handler->streams.size() == 8);

            user.close_idle_sessions();
            CHECK(user.session_count() == 0);
            CHECK(user.idle_session_count() == 0);
            auto fresh = co_await user.connect(local(4));
            CHECK(co_await round_trip(*fresh, "fresh") == "fresh");
            CHECK(user.session_count() == 1);

            // A session whose connection died while idle is replaced transparently.
            fresh.reset();
            user.close_all_sessions();
            auto after = co_await user.connect(local(5));
            CHECK(co_await round_trip(*after, "after") == "after");

            // disable_reuse: one session per stream, closed with it.
            auto options = test_client_options(running.port);
            options.disable_reuse = true;
            client single(io, options);
            {
                auto stream = co_await single.connect(local(6));
                CHECK(co_await round_trip(*stream, "x") == "x");
                CHECK(single.session_count() == 1);
            }
            CHECK(single.session_count() == 0);
        }
    );
}

TEST_CASE("anytls: wrong password closes the connection, fallback gets the bytes")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto running = start_server(io, test_server_options());
            client intruder(io, test_client_options(running.port, "wrong"));
            auto stream = co_await intruder.connect(local(80));
            std::array<std::byte, 16> buffer{};
            // The server closes without a word: end of stream or a reset, never data.
            const auto failure = co_await failure_of(stream->read_some(buffer));
            CHECK(static_cast<bool>(failure));
            CHECK(running.handler->streams.empty());

            // With a fallback the decrypted bytes (sha256 of the wrong password first) are replayed to it.
            auto options = test_server_options();
            auto seen = std::make_shared<std::vector<std::byte>>();
            options.fallback = [seen](std::unique_ptr<tau::proxy::stream> transport) -> pace::task<void>
            {
                std::array<std::byte, 64> head{};
                co_await pace::read_exact(*transport, head);
                seen->assign(head.begin(), head.end());
                co_await transport->write_all(bytes_of("HTTP/1.1 400 Bad Request\r\n\r\n"));
                co_await transport->shutdown_write();
            };
            auto with_fallback = start_server(io, std::move(options));
            client prober(io, test_client_options(with_fallback.port, "wrong"));
            auto probe = co_await prober.connect(local(80));
            CHECK(static_cast<bool>(co_await failure_of(probe->read_some(buffer))));
            // The fallback answered (its bytes are not AnyTLS frames, so the client session fails); what matters is
            // what it saw.
            for (int i = 0; i < 100 && seen->empty(); ++i)
            {
                co_await io.sleep_for(10ms);
            }
            REQUIRE(seen->size() == 64);
            const auto wrong = hash_password("wrong");
            CHECK(std::equal(wrong.begin(), wrong.end(), seen->begin()));
            CHECK((*seen)[32] == std::byte{0x00});
            CHECK((*seen)[33] == std::byte{0x1e});
            CHECK(with_fallback.handler->streams.empty());
        }
    );
}

TEST_CASE("anytls: non-TLS probes and silent connections do not reach the handler")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto options = test_server_options();
            options.handshake_timeout = 200ms;
            auto running = start_server(io, std::move(options));
            std::array<std::byte, 256> buffer{};
            // Not TLS at all: the handshake fails and the connection ends.
            auto raw = co_await pace::tcp::connect(loopback(running.port));
            co_await raw.write_all(bytes_of("GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
            while (true)
            {
                std::size_t size = 0;
                try
                {
                    size = co_await raw.read_some(buffer);
                }
                catch (const std::system_error&)
                {
                }
                if (size == 0)
                {
                    break;
                }
            }
            // A silent connection is dropped after the handshake budget.
            auto silent = co_await pace::tcp::connect(loopback(running.port));
            const auto started = std::chrono::steady_clock::now();
            (void)co_await failure_of(silent.read_some(buffer));
            CHECK(std::chrono::steady_clock::now() - started < 5s);
            CHECK(running.handler->streams.empty());
        }
    );
}

TEST_CASE("anytls: server pushes its padding scheme; padding is applied byte for byte")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            constexpr std::string_view custom = "stop=4\n0=10-10\n1=200-200\n2=50-50,c,100-100\n3=20-20,30-30";
            const auto custom_md5 = padding_scheme::parse(custom)->md5();
            auto options = test_server_options(false);
            options.padding_scheme = std::string(custom);
            auto running = start_server(io, std::move(options));

            auto writes = std::make_shared<std::vector<std::vector<std::byte>>>();
            auto client_settings = test_client_options(running.port, "password", false);
            client_settings.client_name = "test/1";
            const auto port = running.port;
            client_settings.dial = [port, writes]() { return dial_recorded(port, writes); };
            client user(io, client_settings);

            // Session 1 announces the default scheme; the server answers with cmdUpdatePaddingScheme.
            CHECK(user.padding_md5() == padding_scheme::standard().md5());
            auto first = co_await user.connect(local(7));
            CHECK(co_await round_trip(*first, "x") == "x");
            CHECK(user.padding_md5() == custom_md5);
            REQUIRE(!writes->empty());
            CHECK(writes->front().size() == 32 + 2 + 30); // default packet 0: 30 bytes of padding
            first.reset();
            user.close_all_sessions();

            // Session 2 uses the pushed scheme: every write's size is fixed by it.
            writes->clear();
            auto second = co_await user.connect(local(8));
            co_await second->write_all(bytes_of("hello"));
            std::array<std::byte, 5> echo{};
            co_await pace::read_exact(*second, echo);
            co_await second->write_all(bytes_of("world!!"));
            std::array<std::byte, 7> echo2{};
            co_await pace::read_exact(*second, echo2);
            co_await second->write_all(bytes_of("tail"));
            std::array<std::byte, 4> echo3{};
            co_await pace::read_exact(*second, echo3);
            CHECK(text_of(echo3) == "tail");

            REQUIRE(writes->size() == 6);
            // Packet 0: hash, 00 0a, ten zero bytes.
            CHECK((*writes)[0].size() == 44);
            CHECK((*writes)[0][33] == std::byte{10});
            // Packet 1 (200 bytes): settings, SYN, the destination, then cmdWaste filling the record.
            const auto& packet1 = (*writes)[1];
            CHECK(packet1.size() == 200);
            const std::string settings_text = "client=test/1\npadding-md5=" + custom_md5 + "\nv=2";
            std::vector<std::byte> expected;
            append_frame(expected, command::settings, 0, bytes_of(settings_text));
            append_frame(expected, command::syn, 1, {});
            std::vector<std::byte> address;
            encode_destination(address, local(8), socks_address_codes);
            append_frame(expected, command::psh, 1, address);
            const auto waste = 200 - expected.size() - frame_header_size;
            append_frame(expected, command::waste, 0, std::vector<std::byte>(waste));
            CHECK(packet1 == expected);
            // Packet 2 ("50-50,c,100-100"): PSH(hello) topped up to 50 bytes; the check mark stops there.
            expected.clear();
            append_frame(expected, command::psh, 1, bytes_of("hello"));
            append_frame(expected, command::waste, 0, std::vector<std::byte>(50 - 12 - 7));
            CHECK((*writes)[2] == expected);
            // Packet 3 ("20-20,30-30"): PSH(world!!) is 14 bytes, too few left over for a waste frame; then a
            // record of pure waste (30 data bytes + header).
            expected.clear();
            append_frame(expected, command::psh, 1, bytes_of("world!!"));
            CHECK((*writes)[3] == expected);
            expected.clear();
            append_frame(expected, command::waste, 0, std::vector<std::byte>(30));
            CHECK((*writes)[4] == expected);
            // Packet 4 reaches stop: plain frames from now on.
            expected.clear();
            append_frame(expected, command::psh, 1, bytes_of("tail"));
            CHECK((*writes)[5] == expected);

            // A reused session sends SYN and the destination as two packets.
            second.reset();
            writes->clear();
            auto third = co_await user.connect(local(9));
            CHECK(co_await round_trip(*third, "!") == "!");
            // FIN of stream 1 (sent in the background when it closed), SYN 2 and PSH 2 are separate packets.
            const std::vector<std::byte> fin{std::byte{3}, {}, {}, {}, std::byte{1}, {}, {}};
            const std::vector<std::byte> syn{std::byte{1}, {}, {}, {}, std::byte{2}, {}, {}};
            const auto fin_at = std::ranges::find(*writes, fin);
            const auto syn_at = std::ranges::find(*writes, syn);
            CHECK(fin_at != writes->end());
            REQUIRE(syn_at != writes->end());
            REQUIRE(syn_at + 1 != writes->end());
            const auto& request = *(syn_at + 1);
            if (request.size() > 4)
            {
                CHECK(request[0] == std::byte{2});
                CHECK(request[4] == std::byte{2});
            }
        }
    );
}

TEST_CASE("anytls: version 2 cmdSYNACK reports a refused stream")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto running = start_server(io, test_server_options());
            running.handler->refuse_port = 9;
            client user(io, test_client_options(running.port));
            // The first stream of a session; then a second on the reused session.
            for (int i = 0; i < 2; ++i)
            {
                auto stream = co_await user.connect(local(9));
                std::array<std::byte, 8> buffer{};
                const auto failure = co_await failure_of(stream->read_some(buffer));
                CHECK(failure == std::errc::connection_refused);
            }
            auto ok = co_await user.connect(local(10));
            CHECK(co_await round_trip(*ok, "fine") == "fine");
            CHECK(user.session_count() == 1);
        }
    );
}

TEST_CASE("anytls: UDP over TCP, connected and not connected")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto running = start_server(io, test_server_options());
            client user(io, test_client_options(running.port));

            auto session = co_await user.open_datagram(*parse_destination("8.8.8.8:53"));
            std::vector<std::byte> buffer(2048);
            const std::vector<destination> peers{
                *parse_destination("8.8.8.8:53"),
                *parse_destination("[2001:db8::2]:5353"),
                *parse_destination("dns.example:853")
            };
            for (const auto& peer : peers)
            {
                const auto payload = bytes_of("query to " + peer.to_string());
                co_await session->send(peer, payload);
                const auto received = co_await session->receive(buffer);
                CHECK(received.peer == peer);
                CHECK(text_of(std::span(buffer).first(received.size)) == text_of(payload));
            }
            // Larger datagrams, and truncation to the receive buffer.
            std::vector<std::byte> large(60000, std::byte{0x5a});
            co_await session->send(peers[0], large);
            std::vector<std::byte> small(100);
            const auto truncated = co_await session->receive(small);
            CHECK(truncated.size == 100);
            // Too large for the 16-bit length: dropped.
            co_await session->send(peers[0], std::vector<std::byte>(70000));
            co_await session->send(peers[0], bytes_of("after"));
            const auto after = co_await session->receive(buffer);
            CHECK(text_of(std::span(buffer).first(after.size)) == "after");

            auto connected = co_await user.open_connected_datagram(*parse_destination("1.1.1.1:53"));
            co_await connected->send(*parse_destination("9.9.9.9:1"), bytes_of("ping"));
            const auto pong = co_await connected->receive(buffer);
            CHECK(pong.peer.to_string() == "1.1.1.1:53");
            CHECK(text_of(std::span(buffer).first(pong.size)) == "ping");

            CHECK(running.handler->datagram_users == std::vector<std::string>{"alice", "alice"});
            CHECK(running.handler->streams.empty());

            connected->close();
            CHECK(co_await failure_of(connected->receive(buffer)) == std::errc::operation_canceled);
        }
    );
}

TEST_CASE("anytls: a slow consumer stalls its session instead of growing the server's memory")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto running = start_server(io, test_server_options());
            running.handler->hold_port = 99;
            client user(io, test_client_options(running.port));
            auto held = co_await user.connect(local(99));

            // 16 MiB towards a handler that does not read: the server stops reading the connection after one
            // stream buffer, so TCP flow control holds the client's write back.
            const std::size_t total = 16 * 1024 * 1024;
            auto finished = std::make_shared<bool>(false);
            auto writer = [](stream& target, std::size_t size, std::shared_ptr<bool> done) -> pace::task<void>
            {
                std::vector<std::byte> chunk(256 * 1024);
                for (std::size_t sent = 0; sent < size; sent += chunk.size())
                {
                    for (std::size_t i = 0; i < chunk.size(); ++i)
                    {
                        chunk[i] = static_cast<std::byte>((sent + i) % 251);
                    }
                    co_await target.write_all(chunk);
                }
                *done = true;
            };
            io.spawn(writer(*held, total, finished));
            co_await io.sleep_for(300ms);
            CHECK_FALSE(*finished);

            // Released: everything arrives intact and in order.
            running.handler->release = true;
            std::vector<std::byte> buffer(64 * 1024);
            std::size_t received = 0;
            bool intact = true;
            while (received < total)
            {
                const auto size = co_await held->read_some(buffer);
                REQUIRE(size > 0);
                for (std::size_t i = 0; i < size; ++i)
                {
                    intact = intact && buffer[i] == static_cast<std::byte>((received + i) % 251);
                }
                received += size;
            }
            CHECK(intact);
            CHECK(*finished);
        }
    );
}

TEST_CASE("anytls: heartbeat detects a dead server")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            // A server that authenticates nothing: it reads, answers cmdServerSettings v=2 once, then goes silent.
            auto listener = pace::tcp::listen(io, loopback(0));
            const auto port = listener.local_endpoint().port;
            auto silent = [](pace::tcp::listener owned) -> pace::task<void>
            {
                try
                {
                    auto connection = co_await owned.accept();
                    std::array<std::byte, 4096> buffer{};
                    (void)co_await connection.read_some(buffer);
                    std::vector<std::byte> reply;
                    append_frame(reply, command::server_settings, 0, bytes_of("v=2"));
                    co_await connection.write_all(reply);
                    while (co_await connection.read_some(buffer) > 0)
                    {
                    }
                }
                catch (const std::exception&)
                {
                }
            };
            io.spawn(silent(std::move(listener)));
            auto options = test_client_options(port, "password", false);
            options.heartbeat_interval = 100ms;
            client user(io, options);
            auto stream = co_await user.connect(local(1));
            const auto started = std::chrono::steady_clock::now();
            std::array<std::byte, 8> buffer{};
            const auto failure = co_await failure_of(stream->read_some(buffer));
            CHECK(failure == std::errc::timed_out);
            CHECK(std::chrono::steady_clock::now() - started < 2s);
        }
    );
}

TEST_CASE("anytls: heartbeats keep a live session open")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto running = start_server(io, test_server_options());
            auto options = test_client_options(running.port);
            options.heartbeat_interval = 50ms;
            client user(io, options);
            auto stream = co_await user.connect(local(1));
            CHECK(co_await round_trip(*stream, "a") == "a");
            co_await io.sleep_for(400ms);
            CHECK(co_await round_trip(*stream, "b") == "b");
            CHECK(user.session_count() == 1);
        }
    );
}
