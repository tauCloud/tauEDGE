#include <pace/runtime/this_context.hpp>
#include "reality_support.hpp"

#include <algorithm>

#include <doctest/doctest.h>
#include <tau/proxy/vless/client.hpp>
#include <tau/proxy/vless/server.hpp>

using namespace tau::proxy;
using namespace tau::proxy::testing;

namespace
{
template <std::size_t N>
std::array<std::byte, N> array_from_hex(std::string_view hex)
{
    const auto bytes = from_hex(hex);
    std::array<std::byte, N> out{};
    std::copy_n(bytes.begin(), N, out.begin());
    return out;
}

/// A fake ClientHello message with a 32-byte session id at the fixed offset.
std::vector<std::byte> fake_client_hello()
{
    std::vector<std::byte> message = from_hex("010000 4b 0303");
    for (int i = 0; i < 32; ++i)
    {
        message.push_back(static_cast<std::byte>(i)); // random
    }
    message.push_back(std::byte{32});
    message.resize(message.size() + 32); // session id
    const auto rest = from_hex("0002 1301 0100 0000");
    message.insert(message.end(), rest.begin(), rest.end());
    message[3] = static_cast<std::byte>(message.size() - 4);
    return message;
}

/// A loopback TLS 1.3 "site": answers "site:" + whatever it reads.
struct tls_site : loopback_service
{
    explicit tls_site(pace::io_context& io)
        : loopback_service(io)
    {
        config.identity = site_credentials();
    }

    pace::task<void> serve(pace::tcp::stream connection)
    {
        try
        {
            pace::tls::stream tls(std::move(connection), config);
            co_await tls.handshake();
            ++handshakes;
            std::array<std::byte, 4096> buffer{};
            for (;;)
            {
                const auto count = co_await tls.read_some(buffer);
                if (count == 0)
                {
                    break;
                }
                auto reply = bytes("site:");
                reply.insert(reply.end(), buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(count));
                co_await tls.write_all(reply);
            }
            co_await tls.shutdown_write();
        }
        catch (const std::exception&)
        {
        }
    }

    [[nodiscard]] destination where() const
    {
        return {ipv4_address{{127, 0, 0, 1}}, listener.local_endpoint().port};
    }

    pace::tls::config config;
    int handshakes = 0;
};

/// A plain TCP "site": answers "site:" + whatever it reads, until end of stream.
struct plain_site : loopback_service
{
    using loopback_service::loopback_service;

    static pace::task<void> serve(pace::tcp::stream connection)
    {
        try
        {
            const auto request = co_await read_all(connection);
            auto reply = bytes("site:");
            reply.insert(reply.end(), request.begin(), request.end());
            co_await connection.write_all(reply);
            co_await connection.shutdown_write();
        }
        catch (const std::exception&)
        {
        }
    }

    [[nodiscard]] destination where() const
    {
        return {ipv4_address{{127, 0, 0, 1}}, listener.local_endpoint().port};
    }
};

reality::server_options reality_options(const destination& site, const reality::x25519_key& private_key)
{
    reality::server_options options;
    options.dest = site;
    options.server_names = {"www.example.com", "cdn.example.com"};
    options.private_key = private_key;
    options.short_ids = {*reality::parse_short_id("0123456789abcdef"), *reality::parse_short_id("")};
    options.max_time_diff = std::chrono::minutes(1);
    return options;
}

reality::x25519_key random_key()
{
    reality::x25519_key key{};
    pace::crypto::random_bytes(key);
    return key;
}

/// Accepts REALITY connections; authenticated ones get "reality:" + what they send (or VLESS when set).
struct reality_front : loopback_service
{
    reality_front(pace::io_context& io, reality::server_options options)
        : loopback_service(io)
        , server(std::move(options))
    {
    }

    pace::task<void> serve(pace::tcp::stream connection)
    {
        try
        {
            auto authenticated = co_await server.accept(std::move(connection));
            if (!authenticated)
            {
                ++fallbacks;
                co_return;
            }
            ++accepted;
            last_client = authenticated->client();
            if (vless)
            {
                co_await vless->serve(std::unique_ptr<vless::xtls_connection>(std::move(authenticated)));
                co_return;
            }
            std::array<std::byte, 4096> buffer{};
            for (;;)
            {
                const auto count = co_await authenticated->read_some(buffer);
                if (count == 0)
                {
                    break;
                }
                auto reply = bytes("reality:");
                reply.insert(reply.end(), buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(count));
                co_await authenticated->write_all(reply);
            }
            co_await authenticated->shutdown_write();
        }
        catch (const std::exception& error)
        {
            failures.emplace_back(error.what());
        }
    }

    reality::server server;
    echo_handler vless_handler;
    std::unique_ptr<vless::server> vless;
    int accepted = 0;
    int fallbacks = 0;
    reality::client_info last_client;
    std::vector<std::string> failures;
};

/// Connects with the test REALITY client and exchanges one message; returns (verified, reply).
pace::task<std::pair<bool, std::string>> exchange(pace::tcp::endpoint server, const reality_client_options& options)
{
    reality_client client;
    pace::tls::stream tls(co_await pace::tcp::connect(server), client.config(options), pace::tls::role::client);
    co_await tls.handshake(options.server_name);
    const bool verified = client.verified(tls);
    co_await tls.write_all(bytes("ping"));
    std::array<std::byte, 256> buffer{};
    const auto count = co_await tls.read_some(buffer);
    co_return std::pair{verified, text(std::span(buffer).first(count))};
}
} // namespace

TEST_CASE("reality: keys, short ids and the authentication key vector")
{
    // RFC 7748 section 6.1: Alice's private key and public key.
    const auto alice = array_from_hex<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const auto alice_public = array_from_hex<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    const auto bob_public = array_from_hex<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    CHECK(reality::public_key_of(alice) == alice_public);
    const auto text_key = reality::format_key(alice);
    CHECK(text_key.size() == 43);
    CHECK(reality::parse_key(text_key) == alice);
    CHECK(reality::parse_key(text_key + "=") == alice);
    CHECK_FALSE(reality::parse_key(text_key + "=="));
    CHECK_FALSE(reality::parse_key(text_key.substr(1)));
    const auto standard = reality::parse_key(std::string(42, '/') + "8=");
    REQUIRE(standard);
    CHECK(reality::format_key(*standard) == std::string(42, '_') + "8");
    CHECK_FALSE(reality::parse_key(std::string(42, '_') + "9"));
    CHECK_FALSE(reality::parse_key(text_key.substr(0, 42) + "*"));

    CHECK(*reality::parse_short_id("0123456789abcdef") == array_from_hex<8>("0123456789abcdef"));
    CHECK(*reality::parse_short_id("ab") == array_from_hex<8>("ab00000000000000"));
    CHECK(*reality::parse_short_id("") == reality::short_id{});
    CHECK_FALSE(reality::parse_short_id("abc"));
    CHECK_FALSE(reality::parse_short_id("0123456789abcdef00"));
    CHECK_FALSE(reality::parse_short_id("zz"));

    // HKDF-SHA256(X25519 shared secret of RFC 7748, salt = random[0:20], "REALITY"), checked with openssl kdf.
    std::array<std::byte, 32> random{};
    for (std::size_t i = 0; i < 32; ++i)
    {
        random[i] = static_cast<std::byte>(i);
    }
    const auto key = reality::auth_key(alice, bob_public, random);
    CHECK(key == array_from_hex<32>("68e5a4d6fbfc0f93477d737fbdd45bd5f81578fbd172327b6db8e963e2ba4a3c"));
    const auto bob = array_from_hex<32>("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    CHECK(reality::auth_key(bob, alice_public, random) == key);
}

TEST_CASE("reality: session id sealing and opening")
{
    const auto key = array_from_hex<32>("68e5a4d6fbfc0f93477d737fbdd45bd5f81578fbd172327b6db8e963e2ba4a3c");
    auto hello = fake_client_hello();
    reality::session_payload payload;
    payload.version = {25, 12, 8};
    payload.unix_time = 0x65000000;
    payload.short_id = array_from_hex<8>("0123456789abcdef");
    reality::seal_session_id(key, payload, hello);
    CHECK(std::any_of(hello.begin() + 39, hello.begin() + 71, [](std::byte b) { return b != std::byte{0}; }));

    const auto opened = reality::open_session_id(key, hello);
    REQUIRE(opened);
    CHECK(opened->version == payload.version);
    CHECK(opened->unix_time == payload.unix_time);
    CHECK(opened->short_id == payload.short_id);

    // The whole message is authenticated, the random is the nonce, and the key matters.
    auto tampered = hello;
    tampered.back() ^= std::byte{1};
    CHECK_FALSE(reality::open_session_id(key, tampered));
    tampered = hello;
    tampered[6 + 25] ^= std::byte{1};
    CHECK_FALSE(reality::open_session_id(key, tampered));
    auto wrong_key = key;
    wrong_key[0] ^= std::byte{1};
    CHECK_FALSE(reality::open_session_id(wrong_key, hello));
    // A session id that is not 32 bytes never authenticates.
    auto short_session = hello;
    short_session[38] = std::byte{16};
    CHECK_FALSE(reality::open_session_id(key, short_session));
    CHECK_FALSE(reality::open_session_id(key, std::span(hello).first(50)));
    CHECK_THROWS_AS(reality::seal_session_id(key, payload, short_session), std::invalid_argument);
}

TEST_CASE("reality: the certificate is Go's template with an HMAC-SHA512 signature")
{
    // RFC 8032 test 1 public key; the HMAC checked with openssl dgst -sha512 -mac HMAC.
    const auto ed25519_public = array_from_hex<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    const auto key = array_from_hex<32>("68e5a4d6fbfc0f93477d737fbdd45bd5f81578fbd172327b6db8e963e2ba4a3c");
    const auto der = reality::make_certificate(ed25519_public, key);
    CHECK(der.size() == 178);
    CHECK(std::vector<std::byte>(der.begin(), der.begin() + 13) == from_hex("3081af3063a003020102020100"));
    CHECK(
        std::vector<std::byte>(der.end() - 64, der.end())
        == from_hex(
            "b393ce0d664a88657f0d1b8bef84cb8281b3f980e66c4d3bdb40aaf948bc0b67668fb1cff4e8517a58478e0430ac62"
            "53bd6f43b58706b8fca5e5fe1a4edc2259"
        )
    );
    CHECK(reality::verify_certificate(der, key));
    auto wrong = key;
    wrong[31] ^= std::byte{1};
    CHECK_FALSE(reality::verify_certificate(der, wrong));
    CHECK_FALSE(reality::verify_certificate(std::span(der).first(100), key));
    // OpenSSL (PACE's TLS) parses it: it is a usable server certificate.
    CHECK_NOTHROW((void)pace::crypto::spki_sha256(der));
}

TEST_CASE("reality: an authenticated client gets REALITY; everything else gets the real site")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto site_service = start<tls_site>(io);
            auto& site = *site_service;
            const auto private_key = random_key();
            auto front_service = start<reality_front>(io, reality_options(site.where(), private_key));
            auto& front = *front_service;
            reality_client_options good;
            good.server_public = reality::public_key_of(private_key);
            good.short_id = *reality::parse_short_id("0123456789abcdef");

            auto [verified, reply] = co_await exchange(front.endpoint(), good);
            CHECK(verified);
            CHECK(reply == "reality:ping");
            CHECK(front.accepted == 1);
            CHECK(front.last_client.server_name == "www.example.com");
            CHECK(front.last_client.version == std::array<std::uint8_t, 3>{25, 12, 8});
            CHECK(front.last_client.short_id == good.short_id);

            // The empty short id is configured too.
            auto empty_id = good;
            empty_id.short_id = {};
            empty_id.server_name = "cdn.example.com";
            std::tie(verified, reply) = co_await exchange(front.endpoint(), empty_id);
            CHECK(verified);
            CHECK(reply == "reality:ping");

            // Wrong short id, stale clock, unknown SNI, wrong server key: the site answers.
            auto wrong_id = good;
            wrong_id.short_id = *reality::parse_short_id("0123456789abcdee");
            auto stale = good;
            stale.unix_time = static_cast<std::uint32_t>(
                std::chrono::duration_cast<std::chrono::seconds>(
                    (std::chrono::system_clock::now() - std::chrono::hours(1)).time_since_epoch()
                )
                    .count()
            );
            auto wrong_name = good;
            wrong_name.server_name = "www.example.org";
            auto wrong_key = good;
            wrong_key.server_public = reality::public_key_of(random_key());
            for (const auto* options : {&wrong_id, &stale, &wrong_name, &wrong_key})
            {
                std::tie(verified, reply) = co_await exchange(front.endpoint(), *options);
                CHECK_FALSE(verified);
                CHECK(reply == "site:ping");
            }
            CHECK(front.accepted == 2);
            CHECK(co_await eventually([&] { return front.fallbacks == 4; }));
            CHECK(site.handshakes == 4);
            CHECK(front.failures.empty());
        }
    );
}

TEST_CASE("reality: version bounds")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto site_service = start<tls_site>(io);
            auto& site = *site_service;
            const auto private_key = random_key();
            auto options = reality_options(site.where(), private_key);
            options.min_client_version = std::array<std::uint8_t, 3>{1, 8, 0};
            options.max_client_version = std::array<std::uint8_t, 3>{25, 99, 99};
            auto front_service = start<reality_front>(io, std::move(options));
            auto& front = *front_service;
            reality_client_options client;
            client.server_public = reality::public_key_of(private_key);
            client.version = {1, 7, 9};
            CHECK((co_await exchange(front.endpoint(), client)).second == "site:ping");
            client.version = {26, 0, 0};
            CHECK((co_await exchange(front.endpoint(), client)).second == "site:ping");
            client.version = {1, 8, 0};
            CHECK((co_await exchange(front.endpoint(), client)).second == "reality:ping");
        }
    );
}

TEST_CASE("reality: the handshake mirrors the site's ServerHello and record sizes")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto site_service = start<tls_site>(io);
            auto& site = *site_service;
            const auto private_key = random_key();
            auto front_service = start<reality_front>(io, reality_options(site.where(), private_key));
            auto& front = *front_service;
            reality_client_options options;
            options.server_public = reality::public_key_of(private_key);

            auto first_flight = [&](pace::tcp::endpoint where) -> pace::task<std::vector<std::byte>>
            {
                auto log = std::make_shared<std::vector<std::byte>>();
                reality_client client;
                pace::tls::stream tls(
                    recording_stream(co_await pace::tcp::connect(where), log),
                    client.config(options),
                    pace::tls::role::client
                );
                co_await tls.handshake(options.server_name);
                tls.close();
                co_return *log;
            };
            const auto direct = co_await first_flight({"127.0.0.1", site.where().port});
            const auto mirrored = co_await first_flight(front.endpoint());
            const auto direct_layout = record_layout(direct);
            const auto mirrored_layout = record_layout(mirrored);
            REQUIRE(direct_layout.size() >= 3);
            REQUIRE(mirrored_layout.size() >= direct_layout.size());
            for (std::size_t i = 0; i < direct_layout.size(); ++i)
            {
                CHECK(mirrored_layout[i] == direct_layout[i]);
            }
            // The ServerHello is the site's: same layout, same cipher suite and extension order; only the random
            // (a fresh connection) and the key share differ.
            CHECK(direct[0] == std::byte{22});
            CHECK(mirrored[5] == std::byte{2});
            CHECK(co_await eventually([&] { return front.accepted == 1; }));
        }
    );
}

TEST_CASE("reality: a non-TLS probe is spliced to the site byte for byte")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto site_service = start<plain_site>(io);
            auto& site = *site_service;
            auto front_service = start<reality_front>(io, reality_options(site.where(), random_key()));
            auto& front = *front_service;
            for (const auto* probe : {"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n", "\x16\x03\x01\x00\x05hello"})
            {
                auto connection = co_await pace::tcp::connect(front.endpoint());
                co_await connection.write_all(bytes(probe));
                co_await connection.shutdown_write();
                const auto reply = co_await read_all(connection);
                CHECK(text(reply) == std::string("site:") + probe);
            }
            CHECK(co_await eventually([&] { return front.fallbacks == 2; }));
            CHECK(front.accepted == 0);
        }
    );
}

TEST_CASE("reality: VLESS inside REALITY")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto site_service = start<tls_site>(io);
            auto& site = *site_service;
            const auto private_key = random_key();
            auto front_service = start<reality_front>(io, reality_options(site.where(), private_key));
            auto& front = *front_service;
            const auto id = *uuid::parse("66ad4540-b58c-4ad2-9926-ea63445a9b57");
            vless::server_options vless_options;
            vless_options.users.push_back({"alice", id, ""});
            auto& handler = front.vless_handler;
            front.vless = std::make_unique<vless::server>(vless_options, handler);

            reality_client_options options;
            options.server_public = reality::public_key_of(private_key);
            reality_client client;
            pace::tls::stream tls(
                co_await pace::tcp::connect(front.endpoint()),
                client.config(options),
                pace::tls::role::client
            );
            co_await tls.handshake(options.server_name);
            CHECK(client.verified(tls));
            vless::client vless_client({id, "", vless::packet_encoding::xudp});
            auto stream =
                co_await vless_client.connect(make_stream(std::move(tls)), *parse_destination("example.net:80"));
            std::vector<std::byte> big(200000);
            for (std::size_t i = 0; i < big.size(); ++i)
            {
                big[i] = static_cast<std::byte>(i * 7);
            }
            std::vector<std::byte> echoed;
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto writer = group.spawn(
                        [&]() -> pace::task<void>
                        {
                            co_await stream->write_all(big);
                            co_await stream->shutdown_write();
                        }
                    );
                    echoed = co_await read_all(*stream);
                    co_await std::move(writer);
                }
            );
            CHECK(echoed == big);
            REQUIRE(handler.stream_targets.size() == 1);
            CHECK(handler.stream_targets[0] == *parse_destination("example.net:80"));
            CHECK(front.failures.empty());
        }
    );
}
