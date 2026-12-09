#include "tls13.hpp"

#include <stdexcept>

namespace tau::proxy::reality::tls13
{
std::optional<suite> find_suite(std::uint16_t id) noexcept
{
    switch (id)
    {
        case 0x1301:
            return suite{id, crypto::cipher::aes_128_gcm, crypto::hash::sha256};
        case 0x1302:
            return suite{id, crypto::cipher::aes_256_gcm, crypto::hash::sha384};
        case 0x1303:
            return suite{id, crypto::cipher::chacha20_poly1305, crypto::hash::sha256};
        default:
            return std::nullopt;
    }
}

crypto::secret_buffer expand_label(
    crypto::hash hash,
    std::span<const std::byte> secret,
    std::string_view label,
    std::span<const std::byte> context,
    std::size_t length
)
{
    std::vector<std::byte> info;
    info.reserve(4 + 6 + label.size() + context.size());
    info.push_back(static_cast<std::byte>(length >> 8));
    info.push_back(static_cast<std::byte>(length & 0xff));
    info.push_back(static_cast<std::byte>(6 + label.size()));
    for (const char c : std::string_view("tls13 "))
    {
        info.push_back(static_cast<std::byte>(c));
    }
    for (const char c : label)
    {
        info.push_back(static_cast<std::byte>(c));
    }
    info.push_back(static_cast<std::byte>(context.size()));
    info.insert(info.end(), context.begin(), context.end());
    return crypto::hkdf_expand(hash, secret, info, length);
}

crypto::secret_buffer derive_secret(
    crypto::hash hash,
    std::span<const std::byte> secret,
    std::string_view label,
    std::span<const std::byte> transcript_hash
)
{
    return expand_label(hash, secret, label, transcript_hash, crypto::hash_size(hash));
}

traffic_keys::traffic_keys(const suite& negotiated, std::span<const std::byte> secret, crypto::direction mode)
    : suite_(negotiated)
    , mode_(mode)
{
    secret_.assign(secret);
    install();
}

void traffic_keys::install()
{
    const auto key = expand_label(suite_.hash, secret_, "key", {}, crypto::key_size(suite_.cipher));
    const auto iv = expand_label(suite_.hash, secret_, "iv", {}, 12);
    aead_.emplace(suite_.cipher, mode_, key);
    std::copy(iv.begin(), iv.end(), iv_.begin());
    sequence_ = 0;
}

void traffic_keys::update()
{
    secret_ = expand_label(suite_.hash, secret_, "traffic upd", {}, suite_.hash_size());
    install();
}

namespace
{
std::array<std::byte, 12> nonce_for(const std::array<std::byte, 12>& iv, std::uint64_t sequence)
{
    auto nonce = iv;
    for (int i = 0; i < 8; ++i)
    {
        nonce[11 - i] ^= static_cast<std::byte>((sequence >> (8 * i)) & 0xff);
    }
    return nonce;
}
} // namespace

void traffic_keys::seal(
    std::vector<std::byte>& out,
    std::uint8_t content_type,
    std::span<const std::byte> content,
    std::size_t padding
)
{
    const auto inner = content.size() + 1 + padding;
    const auto length = inner + crypto::aead::tag_size;
    if (length > max_ciphertext)
    {
        throw std::length_error("TLS record too large");
    }
    const auto start = out.size();
    out.push_back(std::byte{record_application_data});
    out.push_back(std::byte{3});
    out.push_back(std::byte{3});
    out.push_back(static_cast<std::byte>(length >> 8));
    out.push_back(static_cast<std::byte>(length & 0xff));
    out.insert(out.end(), content.begin(), content.end());
    out.push_back(static_cast<std::byte>(content_type));
    out.resize(out.size() + padding + crypto::aead::tag_size);
    const auto record = std::span(out).subspan(start);
    const auto nonce = nonce_for(iv_, sequence_++);
    aead_->seal(nonce, record.first(record_header_size), record.subspan(record_header_size));
}

std::optional<std::pair<std::uint8_t, std::span<std::byte>>> traffic_keys::open(std::span<std::byte> record)
{
    if (record.size() < record_header_size + crypto::aead::tag_size + 1)
    {
        return std::nullopt;
    }
    const auto nonce = nonce_for(iv_, sequence_++);
    const auto header = record.first(record_header_size);
    auto body = record.subspan(record_header_size);
    if (!aead_->open(nonce, header, body))
    {
        return std::nullopt;
    }
    auto plaintext = body.first(body.size() - crypto::aead::tag_size);
    while (!plaintext.empty() && plaintext.back() == std::byte{0})
    {
        plaintext = plaintext.first(plaintext.size() - 1);
    }
    if (plaintext.empty())
    {
        return std::nullopt;
    }
    const auto type = std::to_integer<std::uint8_t>(plaintext.back());
    return std::pair{type, plaintext.first(plaintext.size() - 1)};
}

key_schedule::key_schedule(const suite& chosen, std::span<const std::byte> shared_secret)
    : negotiated(chosen)
{
    const auto size = negotiated.hash_size();
    const std::vector<std::byte> zeros(size);
    const auto empty_hash = crypto::digest(negotiated.hash, {});
    const auto early = crypto::hkdf_extract(negotiated.hash, zeros, zeros);
    const auto derived = derive_secret(negotiated.hash, early, "derived", empty_hash);
    handshake_secret = crypto::hkdf_extract(negotiated.hash, derived, shared_secret);
    const auto derived_again = derive_secret(negotiated.hash, handshake_secret, "derived", empty_hash);
    master_secret = crypto::hkdf_extract(negotiated.hash, derived_again, zeros);
}

void key_schedule::derive_handshake(std::span<const std::byte> transcript_hash)
{
    client_handshake = derive_secret(negotiated.hash, handshake_secret, "c hs traffic", transcript_hash);
    server_handshake = derive_secret(negotiated.hash, handshake_secret, "s hs traffic", transcript_hash);
}

void key_schedule::derive_application(std::span<const std::byte> transcript_hash)
{
    client_application = derive_secret(negotiated.hash, master_secret, "c ap traffic", transcript_hash);
    server_application = derive_secret(negotiated.hash, master_secret, "s ap traffic", transcript_hash);
}

crypto::secret_buffer key_schedule::finished(
    std::span<const std::byte> base_secret,
    std::span<const std::byte> transcript_hash
) const
{
    const auto key = expand_label(negotiated.hash, base_secret, "finished", {}, negotiated.hash_size());
    return crypto::hmac(negotiated.hash, key, transcript_hash);
}
} // namespace tau::proxy::reality::tls13
