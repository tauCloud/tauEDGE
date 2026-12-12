#pragma once

// Shared by the protocol tests (anytls, vless, hysteria2): the test certificate, a loopback TLS 1.3 "site" for
// REALITY to borrow, and a REALITY test client built on PACE's TLS client (what the planned client will do with a
// browser fingerprint; the same as tau_proxy's tests use).

#include <pace/crypto/certificates.hpp>
#include <pace/crypto/ed25519.hpp>
#include <pace/crypto/primitives.hpp>
#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include <pace/tls.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <tau/proxy/reality/reality.hpp>
#include <tau/proxy/vless/xtls.hpp>

namespace tau::edge::testing
{
inline const std::string protocol_test_data = TAUEDGE_TEST_DATA;

/// The test certificate for localhost and 127.0.0.1, its key and the CA that signed it, as TOML paths.
inline std::string certificate_file()
{
    return protocol_test_data + "/tls/localhost.pem";
}

inline std::string key_file()
{
    return protocol_test_data + "/tls/localhost.key";
}

inline std::string ca_file()
{
    return protocol_test_data + "/tls/ca.pem";
}

/// Self-signed Ed25519 credentials for a loopback "site". Like a real site's, the chain is long enough that its
/// encrypted first flight exceeds 512 bytes (REALITY waits for a separate Certificate record otherwise).
inline std::shared_ptr<const pace::crypto::credentials> site_credentials()
{
    const auto certificate = [](std::span<const std::byte, 32> public_key)
    {
        std::array<std::byte, 32> filler{};
        pace::crypto::random_bytes(filler);
        return tau::proxy::reality::make_certificate(public_key, filler);
    };
    std::array<std::byte, 32> seed{};
    pace::crypto::random_bytes(seed);
    const auto public_key = pace::crypto::ed25519_public(seed);
    pace::crypto::certificate_chain chain{certificate(public_key)};
    for (int i = 0; i < 6; ++i)
    {
        std::array<std::byte, 32> other{};
        pace::crypto::random_bytes(other);
        chain.push_back(certificate(other));
    }
    // PKCS#8 of an Ed25519 seed.
    constexpr std::array<std::uint8_t, 16>
        prefix{0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20};
    std::vector<std::byte> pkcs8;
    for (const auto value : prefix)
    {
        pkcs8.push_back(static_cast<std::byte>(value));
    }
    pkcs8.insert(pkcs8.end(), seed.begin(), seed.end());
    return std::make_shared<const pace::crypto::credentials>(std::move(chain), pkcs8);
}

/// A TLS 1.3 echo site on 127.0.0.1 (REALITY's dest); returns its port. Counts the TLS handshakes it completed.
struct tls_site
{
    std::uint16_t port = 0;
    std::shared_ptr<int> handshakes = std::make_shared<int>(0);
};

inline pace::task<void> serve_site(pace::tcp::listener listener, pace::tls::config config, std::shared_ptr<int> count)
{
    const auto session =
        [](pace::tcp::stream client, pace::tls::config config, std::shared_ptr<int> count) -> pace::task<void>
    {
        try
        {
            pace::tls::stream secured(std::move(client), std::move(config), pace::tls::role::server);
            co_await secured.handshake();
            ++*count;
            std::array<std::byte, 4096> buffer{};
            while (const auto size = co_await secured.read_some(buffer))
            {
                co_await secured.write_all(std::span(buffer).first(size));
            }
        }
        catch (const std::exception&)
        {
        }
    };
    try
    {
        while (true)
        {
            listener.context().spawn(session(co_await listener.accept(), config, count));
        }
    }
    catch (const std::exception&)
    {
    }
}

inline tls_site start_tls_site(pace::io_context& io)
{
    auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
    tls_site site;
    site.port = listener.local_endpoint().port;
    pace::tls::config config;
    config.identity = site_credentials();
    config.version = pace::tls::protocol_version::tls13;
    io.spawn(serve_site(std::move(listener), std::move(config), site.handshakes));
    return site;
}

/// What a REALITY client seals into its session id.
struct reality_client_options
{
    std::string server_name;
    tau::proxy::reality::x25519_key server_public{};
    tau::proxy::reality::short_id short_id{};
};

/// A REALITY test client: PACE's TLS client with its ClientHello hook sealing the session id.
struct reality_client
{
    std::shared_ptr<std::array<std::byte, 32>> key = std::make_shared<std::array<std::byte, 32>>();

    [[nodiscard]] pace::tls::config config(const reality_client_options& options) const
    {
        pace::tls::config result;
        result.server_name = options.server_name;
        result.insecure_skip_verify = true;
        result.finalize_client_hello = [key = key, options](pace::tls::client_hello_builder& hello)
        {
            hello.resize_session_id(32);
            const auto ephemeral = hello.ephemeral_private_key(pace::crypto::named_group::x25519);
            std::array<std::byte, 32> random{};
            std::copy(hello.random().begin(), hello.random().end(), random.begin());
            std::array<std::byte, 32> scalar{};
            std::copy(ephemeral.begin(), ephemeral.end(), scalar.begin());
            *key = tau::proxy::reality::auth_key(scalar, options.server_public, random);
            tau::proxy::reality::session_payload payload;
            payload.version = {25, 12, 8};
            payload.unix_time = static_cast<std::uint32_t>(
                std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
                    .count()
            );
            payload.short_id = options.short_id;
            auto message = hello.serialized_without_session_id();
            tau::proxy::reality::seal_session_id(*key, payload, message);
            auto session = hello.mutable_session_id();
            std::copy_n(message.begin() + 39, 32, session.begin());
        };
        return result;
    }

    /// Whether the server proved REALITY: the leaf is the HMAC'd Ed25519 certificate.
    [[nodiscard]] bool verified(const pace::tls::stream& tls) const
    {
        const auto& chain = tls.peer_certificates();
        return !chain.empty() && tau::proxy::reality::verify_certificate(chain.front(), *key);
    }
};

/// The secret of `label` in NSS key log lines ("LABEL client_random secret", hex).
inline std::vector<std::byte> secret_from_log(const std::vector<std::string>& lines, std::string_view label)
{
    for (const auto& line : lines)
    {
        if (!line.starts_with(label))
        {
            continue;
        }
        const auto hex = std::string_view(line).substr(line.rfind(' ') + 1);
        std::vector<std::byte> secret;
        for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
        {
            secret.push_back(static_cast<std::byte>(std::stoi(std::string(hex.substr(i, 2)), nullptr, 16)));
        }
        return secret;
    }
    return {};
}

/// A REALITY connection XTLS Vision can leave per direction: the handshake with PACE's TLS client, then the
/// connection resumed on tau_proxy's record layer (what the planned client will do). Null when the server did not prove
/// REALITY.
inline pace::task<std::unique_ptr<tau::proxy::vless::xtls_connection>> reality_vision_connect(
    pace::tcp::endpoint server,
    reality_client_options options
)
{
    reality_client client;
    auto config = client.config(options);
    auto lines = std::make_shared<std::vector<std::string>>();
    config.key_log = [lines](std::string_view line) { lines->emplace_back(line); };
    config.tls13_ciphers = {pace::crypto::cipher::aes_128_gcm};
    auto transport = co_await pace::tcp::connect(server);
    pace::tls::stream tls(std::move(transport), std::move(config), pace::tls::role::client);
    co_await tls.handshake(options.server_name);
    if (!client.verified(tls))
    {
        co_return nullptr;
    }
    auto detached = co_await tls.detach();
    const auto read_secret = secret_from_log(*lines, "SERVER_TRAFFIC_SECRET_0");
    const auto write_secret = secret_from_log(*lines, "CLIENT_TRAFFIC_SECRET_0");
    co_return tau::proxy::reality::connection::resume(
        std::move(detached.transport),
        detached.unread,
        0x1301,
        read_secret,
        write_secret
    );
}
} // namespace tau::edge::testing
