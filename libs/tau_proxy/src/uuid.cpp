#include <tau/proxy/uuid.hpp>

#include <format>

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
