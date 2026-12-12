#pragma once

#include <pace/crypto/certificates.hpp>
#include <pace/crypto/ed25519.hpp>
#include <pace/crypto/key_exchange.hpp>
#include <pace/tls/stream.hpp>
#include "vless/support.hpp"

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <tau/proxy/reality/reality.hpp>

namespace tau::proxy::testing
{
/// A byte stream over TCP that records every byte it reads (to compare record layouts).
class recording_stream
{
public:
    recording_stream(pace::tcp::stream inner, std::shared_ptr<std::vector<std::byte>> log)
        : inner_(std::move(inner))
        , log_(std::move(log))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer)
    {
        const auto count = co_await inner_.read_some(buffer);
        log_->insert(log_->end(), buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(count));
        co_return count;
    }

    pace::task<void> write_all(std::span<const std::byte> bytes)
    {
        return inner_.write_all(bytes);
    }

    pace::task<void> shutdown_write()
    {
        return inner_.shutdown_write();
    }

    void close() noexcept
    {
        inner_.close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept
    {
        return inner_.context();
    }

private:
    pace::tcp::stream inner_;
    std::shared_ptr<std::vector<std::byte>> log_;
};

/// (type, length) of the TLS records at the start of `bytes`.
inline std::vector<std::pair<int, std::size_t>> record_layout(std::span<const std::byte> bytes)
{
    std::vector<std::pair<int, std::size_t>> out;
    std::size_t pos = 0;
    while (bytes.size() - pos >= 5)
    {
        const auto length = static_cast<std::size_t>(std::to_integer<int>(bytes[pos + 3])) << 8
                            | std::to_integer<std::size_t>(bytes[pos + 4]);
        if (bytes.size() - pos < 5 + length)
        {
            break;
        }
        out.emplace_back(std::to_integer<int>(bytes[pos]), 5 + length);
        pos += 5 + length;
    }
    return out;
}

/// Self-signed Ed25519 credentials for a loopback "site" (the signature is not checked by the insecure test clients).
/// Like a real site's, the chain is long enough that its encrypted first flight exceeds 512 bytes: REALITY waits for
/// a separate Certificate record otherwise, as the reference does.
inline std::shared_ptr<const pace::crypto::credentials> site_credentials()
{
    std::array<std::byte, 32> seed{};
    pace::crypto::random_bytes(seed);
    const auto public_key = pace::crypto::ed25519_public(seed);
    std::array<std::byte, 32> filler{};
    auto der = reality::make_certificate(public_key, filler);
    auto pkcs8 = from_hex("302e020100300506032b657004220420");
    pkcs8.insert(pkcs8.end(), seed.begin(), seed.end());
    pace::crypto::certificate_chain chain{std::move(der)};
    for (int i = 0; i < 6; ++i)
    {
        // Random keys and signatures: certificate compression must not shrink the chain away.
        std::array<std::byte, 32> other{};
        pace::crypto::random_bytes(other);
        pace::crypto::random_bytes(filler);
        chain.push_back(reality::make_certificate(other, filler));
    }
    return std::make_shared<const pace::crypto::credentials>(std::move(chain), pkcs8);
}

/// What a REALITY client puts in its session id.
struct reality_client_options
{
    std::string server_name = "www.example.com";
    reality::x25519_key server_public{};
    reality::short_id short_id{};
    std::array<std::uint8_t, 3> version{25, 12, 8};
    std::optional<std::uint32_t> unix_time;
};

/// A test REALITY client built on PACE's TLS client and its ClientHello hook (what the planned client will do with a
/// browser fingerprint).
struct reality_client
{
    std::shared_ptr<std::array<std::byte, 32>> key = std::make_shared<std::array<std::byte, 32>>();

    [[nodiscard]] pace::tls::config config(const reality_client_options& options) const
    {
        pace::tls::config cfg;
        cfg.server_name = options.server_name;
        cfg.insecure_skip_verify = true;
        cfg.finalize_client_hello = [key = key, options](pace::tls::client_hello_builder& hello)
        {
            hello.resize_session_id(32);
            const auto ephemeral = hello.ephemeral_private_key(pace::crypto::named_group::x25519);
            std::array<std::byte, 32> random{};
            std::copy(hello.random().begin(), hello.random().end(), random.begin());
            std::array<std::byte, 32> scalar{};
            std::copy(ephemeral.begin(), ephemeral.end(), scalar.begin());
            *key = reality::auth_key(scalar, options.server_public, random);
            reality::session_payload payload;
            payload.version = options.version;
            payload.unix_time = options.unix_time.value_or(
                static_cast<std::uint32_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                               std::chrono::system_clock::now().time_since_epoch()
                )
                                               .count())
            );
            payload.short_id = options.short_id;
            auto message = hello.serialized_without_session_id();
            reality::seal_session_id(*key, payload, message);
            auto session = hello.mutable_session_id();
            std::copy_n(message.begin() + 39, 32, session.begin());
        };
        return cfg;
    }

    /// Whether the server proved REALITY: the leaf is the HMAC'd Ed25519 certificate.
    [[nodiscard]] bool verified(const pace::tls::stream& tls) const
    {
        const auto& chain = tls.peer_certificates();
        return !chain.empty() && reality::verify_certificate(chain.front(), *key);
    }
};
} // namespace tau::proxy::testing
