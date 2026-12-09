#include <pace/crypto.hpp>

#include <algorithm>
#include <limits>
#include <stdexcept>

#include <tau/proxy/anytls/protocol.hpp>

namespace tau::proxy::anytls
{
void encode_frame_header(std::span<std::byte> out, command cmd, std::uint32_t stream_id, std::uint16_t length) noexcept
{
    out[0] = static_cast<std::byte>(cmd);
    out[1] = static_cast<std::byte>(stream_id >> 24);
    out[2] = static_cast<std::byte>(stream_id >> 16);
    out[3] = static_cast<std::byte>(stream_id >> 8);
    out[4] = static_cast<std::byte>(stream_id);
    out[5] = static_cast<std::byte>(length >> 8);
    out[6] = static_cast<std::byte>(length);
}

void append_frame(std::vector<std::byte>& out, command cmd, std::uint32_t stream_id, std::span<const std::byte> data)
{
    if (data.size() > max_frame_data)
    {
        throw std::length_error("anytls: frame data exceeds 65535 bytes");
    }
    const auto offset = out.size();
    out.resize(offset + frame_header_size + data.size());
    encode_frame_header(std::span(out).subspan(offset), cmd, stream_id, static_cast<std::uint16_t>(data.size()));
    std::ranges::copy(data, out.begin() + static_cast<std::ptrdiff_t>(offset + frame_header_size));
}

std::optional<frame_header> decode_frame_header(std::span<const std::byte> in) noexcept
{
    if (in.size() < frame_header_size)
    {
        return std::nullopt;
    }
    const auto byte = [&](std::size_t i) { return std::to_integer<std::uint32_t>(in[i]); };
    return frame_header{
        static_cast<std::uint8_t>(byte(0)),
        byte(1) << 24 | byte(2) << 16 | byte(3) << 8 | byte(4),
        static_cast<std::uint16_t>(byte(5) << 8 | byte(6)),
    };
}

std::array<std::byte, password_hash_size> hash_password(std::string_view password)
{
    const auto digest = pace::crypto::digest(pace::crypto::hash::sha256, std::as_bytes(std::span(password)));
    std::array<std::byte, password_hash_size> out{};
    std::copy_n(digest.begin(), out.size(), out.begin());
    return out;
}

void encode_auth_request(
    std::vector<std::byte>& out,
    std::span<const std::byte, password_hash_size> password_hash,
    std::uint16_t padding_length
)
{
    out.insert(out.end(), password_hash.begin(), password_hash.end());
    out.push_back(static_cast<std::byte>(padding_length >> 8));
    out.push_back(static_cast<std::byte>(padding_length));
    out.resize(out.size() + padding_length, std::byte{0});
}

std::optional<auth_request> decode_auth_request(std::span<const std::byte> in) noexcept
{
    if (in.size() < password_hash_size + 2)
    {
        return std::nullopt;
    }
    auth_request result;
    std::copy_n(in.begin(), password_hash_size, result.password_hash.begin());
    result.padding_length = static_cast<std::uint16_t>(
        std::to_integer<unsigned>(in[password_hash_size]) << 8 | std::to_integer<unsigned>(in[password_hash_size + 1])
    );
    result.consumed = password_hash_size + 2 + result.padding_length;
    if (in.size() < result.consumed)
    {
        return std::nullopt;
    }
    return result;
}

settings parse_settings(std::span<const std::byte> data)
{
    const std::string_view text(reinterpret_cast<const char*>(data.data()), data.size());
    settings result;
    std::size_t position = 0;
    while (position <= text.size())
    {
        auto end = text.find('\n', position);
        if (end == std::string_view::npos)
        {
            end = text.size();
        }
        const auto line = text.substr(position, end - position);
        if (const auto equals = line.find('='); equals != std::string_view::npos)
        {
            result.insert_or_assign(std::string(line.substr(0, equals)), std::string(line.substr(equals + 1)));
        }
        position = end + 1;
    }
    return result;
}

std::string encode_settings(const settings& values)
{
    std::string out;
    for (const auto& [key, value] : values)
    {
        if (!out.empty())
        {
            out += '\n';
        }
        out += key;
        out += '=';
        out += value;
    }
    return out;
}

std::optional<std::int64_t> parse_go_int(std::string_view text) noexcept
{
    bool negative = false;
    if (!text.empty() && (text.front() == '+' || text.front() == '-'))
    {
        negative = text.front() == '-';
        text.remove_prefix(1);
    }
    if (text.empty())
    {
        return std::nullopt;
    }
    std::uint64_t magnitude = 0;
    for (const char c : text)
    {
        if (c < '0' || c > '9')
        {
            return std::nullopt;
        }
        const auto digit = static_cast<std::uint64_t>(c - '0');
        if (magnitude > (std::numeric_limits<std::uint64_t>::max() - digit) / 10)
        {
            return std::nullopt;
        }
        magnitude = magnitude * 10 + digit;
    }
    constexpr auto limit = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
    if (negative)
    {
        if (magnitude > limit + 1)
        {
            return std::nullopt;
        }
        return magnitude == limit + 1 ? std::numeric_limits<std::int64_t>::min()
                                      : -static_cast<std::int64_t>(magnitude);
    }
    if (magnitude > limit)
    {
        return std::nullopt;
    }
    return static_cast<std::int64_t>(magnitude);
}
} // namespace tau::proxy::anytls
