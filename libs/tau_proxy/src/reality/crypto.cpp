#include <pace/crypto/certificates.hpp>
#include <pace/crypto/key_exchange.hpp>
#include <pace/crypto/primitives.hpp>

#include <algorithm>
#include <cstring>
#include <stdexcept>

#include <tau/proxy/reality/reality.hpp>

namespace tau::proxy::reality
{
namespace
{
namespace crypto = pace::crypto;

/// The legacy_session_id inside a ClientHello message with its 4-byte header: type (1), length (3), version (2),
/// random (32), then the session id length byte at offset 38.
constexpr std::size_t session_id_length_offset = 38;
constexpr std::size_t session_id_offset = 39;

int base64_value(char c) noexcept
{
    if (c >= 'A' && c <= 'Z')
    {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z')
    {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9')
    {
        return c - '0' + 52;
    }
    if (c == '-' || c == '+')
    {
        return 62;
    }
    if (c == '_' || c == '/')
    {
        return 63;
    }
    return -1;
}

int hex_value(char c) noexcept
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f')
    {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F')
    {
        return c - 'A' + 10;
    }
    return -1;
}

bool has_session_id(std::span<const std::byte> client_hello) noexcept
{
    return client_hello.size() >= session_id_offset + 32
           && std::to_integer<std::uint8_t>(client_hello[session_id_length_offset]) == 32;
}
} // namespace

std::optional<x25519_key> parse_key(std::string_view text)
{
    while (!text.empty() && text.back() == '=')
    {
        text.remove_suffix(1);
    }
    if (text.size() != 43)
    {
        return std::nullopt;
    }
    std::vector<std::uint8_t> out;
    std::uint32_t accumulator = 0;
    int bits = 0;
    for (const char c : text)
    {
        const int value = base64_value(c);
        if (value < 0)
        {
            return std::nullopt;
        }
        accumulator = (accumulator << 6) | static_cast<std::uint32_t>(value);
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            out.push_back(static_cast<std::uint8_t>((accumulator >> bits) & 0xff));
        }
    }
    if (out.size() != 32 || (accumulator & ((1u << bits) - 1)) != 0)
    {
        return std::nullopt;
    }
    x25519_key key{};
    std::transform(out.begin(), out.end(), key.begin(), [](std::uint8_t b) { return static_cast<std::byte>(b); });
    return key;
}

std::string format_key(const x25519_key& key)
{
    static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    std::uint32_t accumulator = 0;
    int bits = 0;
    for (const auto b : key)
    {
        accumulator = (accumulator << 8) | std::to_integer<std::uint32_t>(b);
        bits += 8;
        while (bits >= 6)
        {
            bits -= 6;
            out += alphabet[(accumulator >> bits) & 0x3f];
        }
    }
    if (bits > 0)
    {
        out += alphabet[(accumulator << (6 - bits)) & 0x3f];
    }
    return out;
}

x25519_key public_key_of(const x25519_key& private_key)
{
    return crypto::x25519_public(private_key);
}

std::optional<short_id> parse_short_id(std::string_view hex)
{
    if (hex.size() > 16 || hex.size() % 2 != 0)
    {
        return std::nullopt;
    }
    short_id id{};
    for (std::size_t i = 0; i < hex.size(); i += 2)
    {
        const int high = hex_value(hex[i]);
        const int low = hex_value(hex[i + 1]);
        if (high < 0 || low < 0)
        {
            return std::nullopt;
        }
        id[i / 2] = static_cast<std::byte>(high << 4 | low);
    }
    return id;
}

std::array<std::byte, 32> auth_key(
    std::span<const std::byte, 32> private_key,
    std::span<const std::byte, 32> peer_public,
    std::span<const std::byte, 32> client_random
)
{
    const auto shared = crypto::x25519_shared(private_key, peer_public);
    const auto prk = crypto::hkdf_extract(crypto::hash::sha256, client_random.first(20), shared);
    static constexpr std::string_view info = "REALITY";
    const auto okm =
        crypto::hkdf_expand(crypto::hash::sha256, prk, std::as_bytes(std::span(info.data(), info.size())), 32);
    std::array<std::byte, 32> key{};
    std::copy(okm.begin(), okm.end(), key.begin());
    return key;
}

std::optional<session_payload> open_session_id(
    std::span<const std::byte, 32> key,
    std::span<const std::byte> client_hello
)
{
    if (!has_session_id(client_hello))
    {
        return std::nullopt;
    }
    std::vector<std::byte> aad(client_hello.begin(), client_hello.end());
    std::array<std::byte, 32> sealed{};
    std::copy_n(aad.begin() + session_id_offset, 32, sealed.begin());
    std::fill_n(aad.begin() + session_id_offset, 32, std::byte{0});
    crypto::aead aead(crypto::cipher::aes_256_gcm, crypto::direction::decrypt, key);
    const auto nonce = client_hello.subspan(6 + 20).first<12>();
    if (!aead.open(nonce, aad, sealed))
    {
        return std::nullopt;
    }
    session_payload payload;
    for (std::size_t i = 0; i < 3; ++i)
    {
        payload.version[i] = std::to_integer<std::uint8_t>(sealed[i]);
    }
    payload.unix_time = std::to_integer<std::uint32_t>(sealed[4]) << 24
                        | std::to_integer<std::uint32_t>(sealed[5]) << 16
                        | std::to_integer<std::uint32_t>(sealed[6]) << 8 | std::to_integer<std::uint32_t>(sealed[7]);
    std::copy_n(sealed.begin() + 8, 8, payload.short_id.begin());
    return payload;
}

void seal_session_id(
    std::span<const std::byte, 32> key,
    const session_payload& payload,
    std::span<std::byte> client_hello
)
{
    if (!has_session_id(client_hello))
    {
        throw std::invalid_argument("REALITY: the ClientHello needs a 32-byte session id");
    }
    auto session = client_hello.subspan(session_id_offset, 32);
    std::fill(session.begin(), session.end(), std::byte{0});
    std::array<std::byte, 32> sealed{};
    for (std::size_t i = 0; i < 3; ++i)
    {
        sealed[i] = static_cast<std::byte>(payload.version[i]);
    }
    sealed[4] = static_cast<std::byte>(payload.unix_time >> 24);
    sealed[5] = static_cast<std::byte>(payload.unix_time >> 16);
    sealed[6] = static_cast<std::byte>(payload.unix_time >> 8);
    sealed[7] = static_cast<std::byte>(payload.unix_time);
    std::copy(payload.short_id.begin(), payload.short_id.end(), sealed.begin() + 8);
    crypto::aead aead(crypto::cipher::aes_256_gcm, crypto::direction::encrypt, key);
    const std::array<std::byte, 12> nonce = [&]
    {
        std::array<std::byte, 12> n{};
        std::copy_n(client_hello.begin() + 6 + 20, 12, n.begin());
        return n;
    }();
    aead.seal(nonce, client_hello, sealed);
    std::copy(sealed.begin(), sealed.end(), session.begin());
}

std::vector<std::byte> make_certificate(
    std::span<const std::byte, 32> ed25519_public,
    std::span<const std::byte, 32> key
)
{
    // TBSCertificate: v3, serial 0, ed25519, empty issuer, validity 0001-01-01..0001-01-01 (Go's zero time, as
    // GeneralizedTime), empty subject, the Ed25519 key, no extensions.
    static constexpr std::uint8_t head[] = {
        0x30, 0x81, 0xaf,                         // Certificate
        0x30, 0x63,                               // TBSCertificate
        0xa0, 0x03, 0x02, 0x01, 0x02,             // version v3
        0x02, 0x01, 0x00,                         // serialNumber 0
        0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, // signature: Ed25519
        0x30, 0x00,                               // issuer
        0x30, 0x22,                               // validity
        0x18, 0x0f, '0',  '0',  '0',  '1',  '0',  '1',  '0',  '1', '0', '0', '0', '0', '0', '0', 'Z',  0x18,
        0x0f, '0',  '0',  '0',  '1',  '0',  '1',  '0',  '1',  '0', '0', '0', '0', '0', '0', 'Z', 0x30, 0x00, // subject
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, // subjectPublicKeyInfo
        0x03, 0x21, 0x00,
    };
    static constexpr std::uint8_t middle[] = {
        0x30,
        0x05,
        0x06,
        0x03,
        0x2b,
        0x65,
        0x70, // signatureAlgorithm: Ed25519
        0x03,
        0x41,
        0x00, // signatureValue
    };
    std::vector<std::byte> der;
    der.reserve(178);
    for (const auto b : head)
    {
        der.push_back(static_cast<std::byte>(b));
    }
    der.insert(der.end(), ed25519_public.begin(), ed25519_public.end());
    for (const auto b : middle)
    {
        der.push_back(static_cast<std::byte>(b));
    }
    const auto mac = crypto::hmac(crypto::hash::sha512, key, ed25519_public);
    der.insert(der.end(), mac.begin(), mac.end());
    return der;
}

bool verify_certificate(std::span<const std::byte> certificate, std::span<const std::byte, 32> key)
{
    // Find the Ed25519 SubjectPublicKeyInfo and compare the trailing 64-byte signature, as the Xray client does
    // with Go's parsed certificate.
    static constexpr std::uint8_t spki[] = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
    if (certificate.size() < 64 + sizeof(spki) + 32)
    {
        return false;
    }
    const auto pattern = std::as_bytes(std::span(spki));
    const auto found = std::search(certificate.begin(), certificate.end() - 64, pattern.begin(), pattern.end());
    if (found == certificate.end() - 64 || std::distance(found, certificate.end() - 64) < 12 + 32)
    {
        return false;
    }
    // An SPKI-shaped byte string in another field must never authenticate a
    // different signing key. Bind the MAC input to the key used by TLS.
    try
    {
        if (!crypto::constant_time_equal(
                crypto::spki_sha256(certificate),
                crypto::digest(crypto::hash::sha256, std::span(found, 44))
            ))
        {
            return false;
        }
    }
    catch (const std::invalid_argument&)
    {
        return false;
    }
    const auto public_key = std::span(found + 12, 32);
    const auto mac = crypto::hmac(crypto::hash::sha512, key, public_key);
    return crypto::constant_time_equal(mac, certificate.last(64));
}
} // namespace tau::proxy::reality
