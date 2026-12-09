#include <pace/net/buffer.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <format>
#include <optional>
#include <stdexcept>
#include <system_error>

#include <edge/core/outbound/proxy_io.hpp>
#include <tau/tun/address.hpp>

namespace tau::edge::detail
{
namespace
{
/// IPv4-mapped IPv6 addresses as plain IPv4, so both spellings compare equal.
std::optional<tau::tun::ip_address> parse_normalized(std::string_view host)
{
    auto address = tau::tun::ip_address::parse(host);
    if (address && address->version == tau::tun::ip_version::v6)
    {
        constexpr std::array<std::uint8_t, 12> mapped{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (std::equal(mapped.begin(), mapped.end(), address->bytes.begin()))
        {
            return tau::tun::ip_address::v4(
                address->bytes[12],
                address->bytes[13],
                address->bytes[14],
                address->bytes[15]
            );
        }
    }
    return address;
}
} // namespace

pace::task<std::size_t> replay_stream::read_some(std::span<std::byte> buffer)
{
    if (offset_ < pending_.size())
    {
        const auto count = std::min(buffer.size(), pending_.size() - offset_);
        std::copy_n(pending_.begin() + static_cast<std::ptrdiff_t>(offset_), count, buffer.begin());
        offset_ += count;
        if (offset_ == pending_.size())
        {
            pending_ = {};
            offset_ = 0;
        }
        co_return count;
    }
    co_return co_await inner_->read_some(buffer);
}

std::unique_ptr<stream> with_replay(std::unique_ptr<stream> connection, std::vector<std::byte> extra)
{
    if (extra.empty())
    {
        return connection;
    }
    return std::make_unique<replay_stream>(std::move(connection), std::move(extra));
}

pace::task<http_head> read_http_head(stream& connection, std::size_t maximum)
{
    constexpr std::string_view terminator = "\r\n\r\n";
    std::string text;
    std::array<std::byte, 1024> buffer{};
    while (true)
    {
        // Searching from a little before the new bytes finds a terminator split across reads.
        const auto searched = text.size() < terminator.size() ? 0 : text.size() - (terminator.size() - 1);
        const auto count = co_await connection.read_some(buffer);
        if (count == 0)
        {
            throw std::system_error(
                std::make_error_code(std::errc::connection_reset),
                "end of stream before the HTTP response head"
            );
        }
        text.append(pace::as_string_view(std::span<const std::byte>(buffer).first(count)));
        if (const auto end = text.find(terminator, searched); end != std::string::npos)
        {
            const auto rest = std::string_view(text).substr(end + terminator.size());
            const auto rest_bytes = pace::as_bytes(rest);
            http_head head{.extra = {rest_bytes.begin(), rest_bytes.end()}};
            text.resize(end);
            head.text = std::move(text);
            co_return head;
        }
        if (text.size() > maximum)
        {
            throw std::system_error(std::make_error_code(std::errc::message_size), "HTTP response head too large");
        }
    }
}

int parse_http_status(std::string_view head)
{
    const auto line = head.substr(0, head.find("\r\n"));
    // "HTTP/1.x SP 3DIGIT [SP reason]"
    if (!line.starts_with("HTTP/1.") || line.size() < 12 || line[8] != ' ' || (line.size() > 12 && line[12] != ' '))
    {
        throw std::system_error(std::make_error_code(std::errc::protocol_error), "not an HTTP/1 status line");
    }
    int status = 0;
    const auto digits = line.substr(9, 3);
    const auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), status);
    if (error != std::errc{} || end != digits.data() + digits.size() || status < 100)
    {
        throw std::system_error(std::make_error_code(std::errc::protocol_error), "bad HTTP status code");
    }
    return status;
}

std::string base64(std::string_view data)
{
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    result.reserve((data.size() + 2) / 3 * 4);
    std::size_t i = 0;
    for (; i + 3 <= data.size(); i += 3)
    {
        const auto value = (static_cast<unsigned char>(data[i]) << 16) | (static_cast<unsigned char>(data[i + 1]) << 8)
                           | static_cast<unsigned char>(data[i + 2]);
        result += alphabet[(value >> 18) & 63];
        result += alphabet[(value >> 12) & 63];
        result += alphabet[(value >> 6) & 63];
        result += alphabet[value & 63];
    }
    if (const auto left = data.size() - i; left > 0)
    {
        unsigned value = static_cast<unsigned char>(data[i]) << 16;
        if (left == 2)
        {
            value |= static_cast<unsigned char>(data[i + 1]) << 8;
        }
        result += alphabet[(value >> 18) & 63];
        result += alphabet[(value >> 12) & 63];
        result += left == 2 ? alphabet[(value >> 6) & 63] : '=';
        result += '=';
    }
    return result;
}

session_meta hop_session(const session_meta& session, target destination, network transport)
{
    session_meta hop = session;
    hop.destination = std::move(destination);
    hop.transport = transport;
    return hop;
}

bool is_unspecified_host(std::string_view host)
{
    if (host.empty())
    {
        return true;
    }
    const auto address = parse_normalized(host);
    return address && std::ranges::all_of(address->view(), [](std::uint8_t byte) { return byte == 0; });
}

bool same_host(std::string_view a, std::string_view b)
{
    const auto left = parse_normalized(a);
    const auto right = parse_normalized(b);
    if (left && right)
    {
        return *left == *right;
    }
    return !left && !right && a == b;
}

bool is_numeric_host(std::string_view host)
{
    return tau::tun::ip_address::parse(host).has_value();
}

void check_group_members(std::string_view kind, std::string_view tag, const std::vector<outbound*>& members)
{
    if (tag.empty())
    {
        throw std::invalid_argument(std::format("{} outbound: empty tag", kind));
    }
    if (members.empty())
    {
        throw std::invalid_argument(std::format("{} outbound \"{}\": no members", kind, tag));
    }
    for (std::size_t i = 0; i < members.size(); ++i)
    {
        if (!members[i])
        {
            throw std::invalid_argument(std::format("{} outbound \"{}\": null member", kind, tag));
        }
        if (members[i]->tag() == tag)
        {
            throw std::invalid_argument(std::format("{} outbound \"{}\" lists itself", kind, tag));
        }
        for (std::size_t j = 0; j < i; ++j)
        {
            if (members[j]->tag() == members[i]->tag())
            {
                throw std::invalid_argument(
                    std::format("{} outbound \"{}\": member \"{}\" listed twice", kind, tag, members[i]->tag())
                );
            }
        }
    }
}
} // namespace tau::edge::detail
