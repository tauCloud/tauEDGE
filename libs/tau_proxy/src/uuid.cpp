#include <pace/crypto/primitives.hpp>

#include <format>
#include <vector>

#include <tau/proxy/uuid.hpp>

namespace tau::proxy
{
namespace
{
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
} // namespace

std::optional<uuid> uuid::parse(std::string_view text) noexcept
{
    const bool dashed = text.size() == 36;
    if (!dashed && text.size() != 32)
    {
        return std::nullopt;
    }
    uuid result;
    std::size_t out = 0;
    for (std::size_t i = 0; i < text.size();)
    {
        if (dashed && (i == 8 || i == 13 || i == 18 || i == 23))
        {
            if (text[i] != '-')
            {
                return std::nullopt;
            }
            ++i;
            continue;
        }
        const int high = hex_value(text[i]);
        const int low = hex_value(text[i + 1]);
        if (high < 0 || low < 0)
        {
            return std::nullopt;
        }
        result.bytes[out++] = static_cast<std::uint8_t>(high << 4 | low);
        i += 2;
    }
    return result;
}

std::optional<uuid> uuid::parse_id(std::string_view text)
{
    if (auto parsed = parse(text))
    {
        return parsed;
    }
    if (text.empty() || text.size() > 30)
    {
        return std::nullopt;
    }
    // UUIDv5 (RFC 9562) with the nil namespace: SHA-1 over the 16 namespace bytes and the name.
    std::vector<std::byte> message(16);
    const auto name = std::as_bytes(std::span(text.data(), text.size()));
    message.insert(message.end(), name.begin(), name.end());
    const auto digest = pace::crypto::legacy::sha1(message);
    uuid result;
    for (std::size_t i = 0; i < 16; ++i)
    {
        result.bytes[i] = std::to_integer<std::uint8_t>(digest[i]);
    }
    result.bytes[6] = static_cast<std::uint8_t>((result.bytes[6] & 0x0f) | 0x50);
    result.bytes[8] = static_cast<std::uint8_t>((result.bytes[8] & 0x3f) | 0x80);
    return result;
}

std::string uuid::to_string() const
{
    std::string out;
    out.reserve(36);
    for (std::size_t i = 0; i < 16; ++i)
    {
        if (i == 4 || i == 6 || i == 8 || i == 10)
        {
            out += '-';
        }
        out += std::format("{:02x}", bytes[i]);
    }
    return out;
}
} // namespace tau::proxy
