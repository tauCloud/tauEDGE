#include <tau/proxy/address.hpp>

#include <algorithm>
#include <charconv>
#include <format>
#include <stdexcept>

namespace tau::proxy
{
namespace
{
std::expected<ipv4_address, std::string> parse_ipv4(std::string_view text)
{
    ipv4_address result;
    std::size_t index = 0;
    const char* cursor = text.data();
    const char* end = text.data() + text.size();
    while (index < 4)
    {
        unsigned value = 0;
        const auto [next, error] = std::from_chars(cursor, end, value);
        if (error != std::errc{} || value > 255 || next - cursor > 3 || (next - cursor > 1 && *cursor == '0'))
        {
            return std::unexpected("invalid IPv4 address");
        }
        result.bytes[index++] = static_cast<std::uint8_t>(value);
        cursor = next;
        if (index < 4)
        {
            if (cursor == end || *cursor != '.')
            {
                return std::unexpected("invalid IPv4 address");
            }
            ++cursor;
        }
    }
    if (cursor != end)
    {
        return std::unexpected("invalid IPv4 address");
    }
    return result;
}

std::expected<ipv6_address, std::string> parse_ipv6(std::string_view text)
{
    // Groups before and after an optional "::"; an embedded IPv4 tail counts as two groups.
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
        const auto piece = text.substr(position, separator == std::string_view::npos ? std::string_view::npos
                                                                                       : separator - position);
        if (piece.find('.') != std::string_view::npos)
        {
            if (separator != std::string_view::npos || count + 2 > 8)
            {
                return std::unexpected("invalid IPv6 address");
            }
            const auto v4 = parse_ipv4(piece);
            if (!v4)
            {
                return std::unexpected("invalid IPv6 address");
            }
            groups[count++] = static_cast<std::uint16_t>(v4->bytes[0] << 8 | v4->bytes[1]);
            groups[count++] = static_cast<std::uint16_t>(v4->bytes[2] << 8 | v4->bytes[3]);
            position = text.size();
            break;
        }
        unsigned value = 0;
        const auto [next, error] = std::from_chars(piece.data(), piece.data() + piece.size(), value, 16);
        if (piece.empty() || piece.size() > 4 || error != std::errc{} || next != piece.data() + piece.size() ||
            count == 8)
        {
            return std::unexpected("invalid IPv6 address");
        }
        groups[count++] = static_cast<std::uint16_t>(value);
        if (separator == std::string_view::npos)
        {
            position = text.size();
            break;
        }
        position = separator + 1;
        if (position < text.size() && text[position] == ':')
        {
            if (compressed)
            {
                return std::unexpected("invalid IPv6 address");
            }
            compressed = true;
            ++position;
        }
        else if (position == text.size())
        {
            return std::unexpected("invalid IPv6 address");
        }
    }
    const auto total = head_count + tail_count;
    if ((compressed && total > 7) || (!compressed && total != 8))
    {
        return std::unexpected("invalid IPv6 address");
    }
    std::array<std::uint16_t, 8> groups{};
    std::copy_n(head.begin(), head_count, groups.begin());
    std::copy_n(tail.begin(), tail_count, groups.end() - static_cast<std::ptrdiff_t>(tail_count));
    ipv6_address result;
    for (std::size_t i = 0; i < 8; ++i)
    {
        result.bytes[2 * i] = static_cast<std::uint8_t>(groups[i] >> 8);
        result.bytes[2 * i + 1] = static_cast<std::uint8_t>(groups[i]);
    }
    return result;
}

host parse_host(std::string_view text)
{
    if (auto v4 = parse_ipv4(text))
    {
        return *v4;
    }
    if (auto v6 = parse_ipv6(text))
    {
        return *v6;
    }
    return std::string(text);
}

std::string format_ipv6(const ipv6_address& address)
{
    std::array<std::uint16_t, 8> groups{};
    for (std::size_t i = 0; i < 8; ++i)
    {
        groups[i] = static_cast<std::uint16_t>(address.bytes[2 * i] << 8 | address.bytes[2 * i + 1]);
    }
    // RFC 5952 section 5: IPv4-mapped addresses keep the dotted IPv4 tail.
    if (std::all_of(address.bytes.begin(), address.bytes.begin() + 10, [](std::uint8_t b) { return b == 0; }) &&
        address.bytes[10] == 0xff && address.bytes[11] == 0xff)
    {
        return std::format("::ffff:{}.{}.{}.{}", address.bytes[12], address.bytes[13], address.bytes[14],
                           address.bytes[15]);
    }
    // RFC 5952: compress the longest run (length >= 2) of zero groups, the first one on ties.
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

void put_port(std::vector<std::byte>& out, std::uint16_t port)
{
    out.push_back(static_cast<std::byte>(port >> 8));
    out.push_back(static_cast<std::byte>(port & 0xff));
}

std::uint16_t get_port(std::span<const std::byte> in)
{
    return static_cast<std::uint16_t>(std::to_integer<unsigned>(in[0]) << 8 | std::to_integer<unsigned>(in[1]));
}
} // namespace

std::string format_host(const host& value)
{
    if (const auto* v4 = std::get_if<ipv4_address>(&value))
    {
        return std::format("{}.{}.{}.{}", v4->bytes[0], v4->bytes[1], v4->bytes[2], v4->bytes[3]);
    }
    if (const auto* v6 = std::get_if<ipv6_address>(&value))
    {
        return format_ipv6(*v6);
    }
    return std::get<std::string>(value);
}

std::string destination::to_string() const
{
    if (std::holds_alternative<ipv6_address>(host))
    {
        return std::format("[{}]:{}", format_host(host), port);
    }
    return std::format("{}:{}", format_host(host), port);
}

std::expected<destination, std::string> parse_destination(std::string_view text)
{
    if (text.empty())
    {
        return std::unexpected("empty destination");
    }
    std::string_view host_text = text;
    std::string_view port_text;
    if (text.front() == '[')
    {
        const auto close = text.find(']');
        if (close == std::string_view::npos)
        {
            return std::unexpected("missing ']' in IPv6 destination");
        }
        host_text = text.substr(1, close - 1);
        const auto rest = text.substr(close + 1);
        if (!rest.empty())
        {
            if (rest.front() != ':')
            {
                return std::unexpected("unexpected text after ']'");
            }
            port_text = rest.substr(1);
            if (port_text.empty())
            {
                return std::unexpected("empty port");
            }
        }
        if (!parse_ipv6(host_text))
        {
            return std::unexpected("invalid IPv6 address");
        }
    }
    else if (const auto colon = text.rfind(':'); colon != std::string_view::npos && text.find(':') == colon)
    {
        host_text = text.substr(0, colon);
        port_text = text.substr(colon + 1);
        if (port_text.empty())
        {
            return std::unexpected("empty port");
        }
    }
    if (host_text.empty())
    {
        return std::unexpected("empty host");
    }
    destination result{parse_host(host_text), 0};
    if (!port_text.empty())
    {
        unsigned port = 0;
        const auto [next, error] = std::from_chars(port_text.data(), port_text.data() + port_text.size(), port);
        if (error != std::errc{} || next != port_text.data() + port_text.size() || port > 65535)
        {
            return std::unexpected("invalid port");
        }
        result.port = static_cast<std::uint16_t>(port);
    }
    return result;
}

void encode_destination(std::vector<std::byte>& out, const destination& value, address_codes codes,
                        port_position order)
{
    if (order == port_position::before_address)
    {
        put_port(out, value.port);
    }
    if (const auto* v4 = std::get_if<ipv4_address>(&value.host))
    {
        out.push_back(static_cast<std::byte>(codes.ipv4));
        for (auto b : v4->bytes)
        {
            out.push_back(static_cast<std::byte>(b));
        }
    }
    else if (const auto* v6 = std::get_if<ipv6_address>(&value.host))
    {
        out.push_back(static_cast<std::byte>(codes.ipv6));
        for (auto b : v6->bytes)
        {
            out.push_back(static_cast<std::byte>(b));
        }
    }
    else
    {
        const auto& domain = std::get<std::string>(value.host);
        if (domain.empty() || domain.size() > 255)
        {
            throw std::length_error("proxy destination domain must be 1..255 bytes");
        }
        out.push_back(static_cast<std::byte>(codes.domain));
        out.push_back(static_cast<std::byte>(domain.size()));
        for (char c : domain)
        {
            out.push_back(static_cast<std::byte>(c));
        }
    }
    if (order == port_position::after_address)
    {
        put_port(out, value.port);
    }
}

std::expected<decoded_destination, decode_error> decode_destination(std::span<const std::byte> in,
                                                                    address_codes codes, port_position order)
{
    std::size_t offset = 0;
    std::uint16_t port = 0;
    if (order == port_position::before_address)
    {
        if (in.size() < 2)
        {
            return std::unexpected(decode_error::need_more);
        }
        port = get_port(in);
        offset = 2;
    }
    if (in.size() <= offset)
    {
        return std::unexpected(decode_error::need_more);
    }
    const auto type = std::to_integer<std::uint8_t>(in[offset++]);
    destination result;
    if (type == codes.ipv4 || type == codes.ipv6)
    {
        const std::size_t length = type == codes.ipv4 ? 4 : 16;
        if (in.size() < offset + length)
        {
            return std::unexpected(decode_error::need_more);
        }
        if (type == codes.ipv4)
        {
            ipv4_address address;
            std::transform(in.begin() + offset, in.begin() + offset + 4, address.bytes.begin(),
                           [](std::byte b) { return std::to_integer<std::uint8_t>(b); });
            result.host = address;
        }
        else
        {
            ipv6_address address;
            std::transform(in.begin() + offset, in.begin() + offset + 16, address.bytes.begin(),
                           [](std::byte b) { return std::to_integer<std::uint8_t>(b); });
            result.host = address;
        }
        offset += length;
    }
    else if (type == codes.domain)
    {
        if (in.size() <= offset)
        {
            return std::unexpected(decode_error::need_more);
        }
        const auto length = std::to_integer<std::size_t>(in[offset++]);
        if (length == 0)
        {
            return std::unexpected(decode_error::invalid_domain);
        }
        if (in.size() < offset + length)
        {
            return std::unexpected(decode_error::need_more);
        }
        std::string domain(length, '\0');
        std::transform(in.begin() + offset, in.begin() + offset + length, domain.begin(),
                       [](std::byte b) { return static_cast<char>(b); });
        if (domain.find('\0') != std::string::npos)
        {
            return std::unexpected(decode_error::invalid_domain);
        }
        result.host = std::move(domain);
        offset += length;
    }
    else
    {
        return std::unexpected(decode_error::unknown_type);
    }
    if (order == port_position::after_address)
    {
        if (in.size() < offset + 2)
        {
            return std::unexpected(decode_error::need_more);
        }
        port = get_port(in.subspan(offset));
        offset += 2;
    }
    result.port = port;
    return decoded_destination{std::move(result), offset};
}
} // namespace tau::proxy
