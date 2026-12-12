#pragma once

#include <pace/crypto/primitives.hpp>
#include <pace/net/buffer.hpp>

#include <format>
#include <span>
#include <string>
#include <string_view>

namespace tau::edge::backend
{
inline std::string hex(std::span<const std::byte> bytes)
{
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2);
    for (const auto byte : bytes)
    {
        const auto value = std::to_integer<unsigned>(byte);
        result.push_back(digits[value >> 4]);
        result.push_back(digits[value & 15]);
    }
    return result;
}

/// Both management and backend calls sign the exact origin-form request target and raw body.
inline std::string signature(
    std::span<const std::byte> key,
    std::string_view method,
    std::string_view target,
    std::string_view timestamp,
    std::string_view nonce,
    std::string_view body
)
{
    namespace crypto = pace::crypto;
    const auto digest = hex(crypto::digest(crypto::hash::sha256, pace::as_bytes(body)));
    const auto message = std::format("{}\n{}\n{}\n{}\n{}", method, target, timestamp, nonce, digest);
    return hex(crypto::hmac(crypto::hash::sha256, key, pace::as_bytes(message)));
}
} // namespace tau::edge::backend
