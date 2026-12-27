#include <algorithm>
#include <charconv>
#include <format>

#include <tau/tun/address.hpp>

namespace tau::tun
{
namespace
{
std::optional<std::array<std::uint8_t, 4>> parse_v4(std::string_view text)
{
    std::array<std::uint8_t, 4> out{};
    const char* cursor = text.data();
    const char* end = text.data() + text.size();
    for (std::size_t i = 0; i < 4; ++i)
    {
        unsigned value = 0;
        const auto [next, error] = std::from_chars(cursor, end, value);
        if (error != std::errc{} || value > 255 || next - cursor > 3 || (next - cursor > 1 && *cursor == '0'))
        {
            return std::nullopt;
        }
        out[i] = static_cast<std::uint8_t>(value);
        cursor = next;
        if (i < 3)
        {
            if (cursor == end || *cursor != '.')
            {
                return std::nullopt;
            }
            ++cursor;
        }
    }
    return cursor == end ? std::optional(out) : std::nullopt;
}

std::optional<std::array<std::uint8_t, 16>> parse_v6(std::string_view text)
{
    std::array<std::uint16_t, 8> head{}, tail{};
    std::size_t head_count = 0, tail_count = 0;
    bool compressed = false;
    std::size_t position = 0;
    if (text.starts_with("::"))
    {
        compressed = true;
        position = 2;
    }
    while (position < text.size())
    {
        auto& groups = compressed ? tail : head;
        auto& count = compressed ? tail_count : head_count;
        const auto separator = text.find(':', position);
        const auto piece =
            text.substr(position, separator == std::string_view::npos ? std::string_view::npos : separator - position);
        if (piece.find('.') != std::string_view::npos)
        {
            const auto v4 = parse_v4(piece);
            if (separator != std::string_view::npos || count + 2 > 8 || !v4)
            {
                return std::nullopt;
            }
            groups[count++] = static_cast<std::uint16_t>((*v4)[0] << 8 | (*v4)[1]);
            groups[count++] = static_cast<std::uint16_t>((*v4)[2] << 8 | (*v4)[3]);
            position = text.size();
            break;
        }
        unsigned value = 0;
        const auto [next, error] = std::from_chars(piece.data(), piece.data() + piece.size(), value, 16);
        if (piece.empty() || piece.size() > 4 || error != std::errc{} || next != piece.data() + piece.size()
            || count == 8)
        {
            return std::nullopt;
        }
        groups[count++] = static_cast<std::uint16_t>(value);
        if (separator == std::string_view::npos)
        {
            break;
        }
        position = separator + 1;
        if (position < text.size() && text[position] == ':')
        {
            if (compressed)
            {
                return std::nullopt;
            }
            compressed = true;
            ++position;
        }
        else if (position == text.size())
        {
            return std::nullopt;
        }
    }
    const auto total = head_count + tail_count;
    if ((compressed && total > 7) || (!compressed && total != 8))
    {
        return std::nullopt;
    }
    std::array<std::uint16_t, 8> groups{};
    std::copy_n(head.begin(), head_count, groups.begin());
    std::copy_n(tail.begin(), tail_count, groups.end() - static_cast<std::ptrdiff_t>(tail_count));
    std::array<std::uint8_t, 16> out{};
    for (std::size_t i = 0; i < 8; ++i)
    {
        out[2 * i] = static_cast<std::uint8_t>(groups[i] >> 8);
        out[2 * i + 1] = static_cast<std::uint8_t>(groups[i]);
    }
    return out;
}
} // namespace

ip_address ip_address::v4(std::span<const std::byte, 4> raw) noexcept
{
    ip_address result;
    std::ranges::transform(raw, result.bytes.begin(), [](std::byte b) { return std::to_integer<std::uint8_t>(b); });
    return result;
}

ip_address ip_address::v6(std::span<const std::byte, 16> raw) noexcept
{
    ip_address result;
    result.version = ip_version::v6;
    std::ranges::transform(raw, result.bytes.begin(), [](std::byte b) { return std::to_integer<std::uint8_t>(b); });
    return result;
}

std::optional<ip_address> ip_address::parse(std::string_view text)
{
    if (auto v4 = parse_v4(text))
    {
        ip_address result;
        std::ranges::copy(*v4, result.bytes.begin());
        return result;
    }
    if (auto v6 = parse_v6(text))
    {
        ip_address result;
        result.version = ip_version::v6;
        result.bytes = *v6;
        return result;
    }
    return std::nullopt;
}

std::string ip_address::to_string() const
{
    if (version == ip_version::v4)
    {
        return std::format("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]);
    }
    std::array<std::uint16_t, 8> groups{};
    for (std::size_t i = 0; i < 8; ++i)
    {
        groups[i] = static_cast<std::uint16_t>(bytes[2 * i] << 8 | bytes[2 * i + 1]);
    }
    if (std::all_of(bytes.begin(), bytes.begin() + 10, [](std::uint8_t b) { return b == 0; }) && bytes[10] == 0xff
        && bytes[11] == 0xff)
    {
        return std::format("::ffff:{}.{}.{}.{}", bytes[12], bytes[13], bytes[14], bytes[15]);
    }
    std::size_t best_start = 8, best_length = 0;
    for (std::size_t i = 0; i < 8;)
    {
        if (groups[i] != 0)
        {
            ++i;
            continue;
        }
        std::size_t j = i;
        while (j < 8 && groups[j] == 0)
        {
            ++j;
        }
        if (j - i > best_length && j - i >= 2)
        {
            best_start = i;
            best_length = j - i;
        }
        i = j;
    }
    std::string out;
    for (std::size_t i = 0; i < 8; ++i)
    {
        if (i == best_start)
        {
            out += "::";
            i += best_length - 1;
            continue;
        }
        if (!out.empty() && !out.ends_with(':'))
        {
            out += ':';
        }
        out += std::format("{:x}", groups[i]);
    }
    return out;
}

std::string endpoint::to_string() const
{
    return address.version == ip_version::v4 ? std::format("{}:{}", address.to_string(), port)
                                             : std::format("[{}]:{}", address.to_string(), port);
}

std::size_t endpoint_hash::operator()(const endpoint& value) const noexcept
{
    std::uint64_t hash = 1469598103934665603ull;
    auto mix = [&](std::uint8_t byte)
    {
        hash ^= byte;
        hash *= 1099511628211ull;
    };
    mix(static_cast<std::uint8_t>(value.address.version));
    for (auto byte : value.address.view())
    {
        mix(byte);
    }
    mix(static_cast<std::uint8_t>(value.port >> 8));
    mix(static_cast<std::uint8_t>(value.port));
    return static_cast<std::size_t>(hash);
}
} // namespace tau::tun
