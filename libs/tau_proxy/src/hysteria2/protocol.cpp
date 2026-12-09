#include <algorithm>
#include <charconv>
#include <cstring>
#include <random>
#include <stdexcept>

#include <tau/proxy/hysteria2/protocol.hpp>

namespace tau::proxy::hysteria2
{
namespace detail
{
namespace
{
std::mt19937_64& generator()
{
    thread_local std::mt19937_64 engine{std::random_device{}()};
    return engine;
}

constexpr std::uint64_t varint_limit = std::uint64_t{1} << 62;
} // namespace

std::size_t varint_size(std::uint64_t value) noexcept
{
    if (value < 64)
    {
        return 1;
    }
    if (value < 16384)
    {
        return 2;
    }
    if (value < 1073741824)
    {
        return 4;
    }
    return 8;
}

void put_varint(std::vector<std::byte>& out, std::uint64_t value)
{
    if (value >= varint_limit)
    {
        throw std::invalid_argument("QUIC varint out of range");
    }
    const auto size = varint_size(value);
    const unsigned prefix = size == 1 ? 0x00 : size == 2 ? 0x40 : size == 4 ? 0x80 : 0xc0;
    for (std::size_t i = 0; i < size; ++i)
    {
        auto byte = static_cast<unsigned>((value >> (8 * (size - 1 - i))) & 0xff);
        if (i == 0)
        {
            byte |= prefix;
        }
        out.push_back(static_cast<std::byte>(byte));
    }
}

std::expected<decoded_varint, parse_error> get_varint(std::span<const std::byte> in) noexcept
{
    if (in.empty())
    {
        return std::unexpected(parse_error::need_more);
    }
    const auto first = std::to_integer<unsigned>(in[0]);
    const std::size_t size = std::size_t{1} << (first >> 6);
    if (in.size() < size)
    {
        return std::unexpected(parse_error::need_more);
    }
    std::uint64_t value = first & 0x3f;
    for (std::size_t i = 1; i < size; ++i)
    {
        value = value << 8 | std::to_integer<unsigned>(in[i]);
    }
    return decoded_varint{value, size};
}

std::string random_padding(std::size_t length)
{
    static constexpr std::string_view alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    std::uniform_int_distribution<std::size_t> pick(0, alphabet.size() - 1);
    std::string padding(length, '\0');
    for (auto& c : padding)
    {
        c = alphabet[pick(generator())];
    }
    return padding;
}

std::size_t random_length(std::size_t minimum, std::size_t maximum)
{
    if (maximum <= minimum + 1)
    {
        return minimum;
    }
    return std::uniform_int_distribution<std::size_t>(minimum, maximum - 1)(generator());
}
} // namespace detail

namespace
{
void put_bytes(std::vector<std::byte>& out, std::string_view text)
{
    const auto* begin = reinterpret_cast<const std::byte*>(text.data());
    out.insert(out.end(), begin, begin + text.size());
}

std::string_view as_text(std::span<const std::byte> bytes) noexcept
{
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

// Reads "varint length, bytes" at `offset`; advances it. `limit` bounds the length.
std::expected<std::span<const std::byte>, parse_error> get_field(
    std::span<const std::byte> in,
    std::size_t& offset,
    std::size_t limit
) noexcept
{
    const auto length = detail::get_varint(in.subspan(offset));
    if (!length)
    {
        return std::unexpected(length.error());
    }
    if (length->value > limit)
    {
        return std::unexpected(parse_error::invalid);
    }
    offset += length->size;
    const auto size = static_cast<std::size_t>(length->value);
    if (in.size() - offset < size)
    {
        return std::unexpected(parse_error::need_more);
    }
    const auto field = in.subspan(offset, size);
    offset += size;
    return field;
}
} // namespace

void encode_tcp_request(std::vector<std::byte>& out, std::string_view address, std::size_t padding)
{
    detail::put_varint(out, tcp_request_frame_type);
    detail::put_varint(out, address.size());
    put_bytes(out, address);
    detail::put_varint(out, padding);
    put_bytes(out, detail::random_padding(padding));
}

std::expected<tcp_request, parse_error> parse_tcp_request(std::span<const std::byte> in)
{
    const auto type = detail::get_varint(in);
    if (!type)
    {
        return std::unexpected(type.error());
    }
    if (type->value != tcp_request_frame_type)
    {
        return std::unexpected(parse_error::invalid);
    }
    std::size_t offset = type->size;
    // The address length is checked before the padding is read, as the reference does.
    const auto length = detail::get_varint(in.subspan(offset));
    if (!length)
    {
        return std::unexpected(length.error());
    }
    if (length->value == 0 || length->value > max_address_length)
    {
        return std::unexpected(parse_error::invalid);
    }
    const auto address = get_field(in, offset, max_address_length);
    if (!address)
    {
        return std::unexpected(address.error());
    }
    const auto padding = get_field(in, offset, max_padding_length);
    if (!padding)
    {
        return std::unexpected(padding.error());
    }
    return tcp_request{std::string(as_text(*address)), offset};
}

void encode_tcp_response(std::vector<std::byte>& out, bool ok, std::string_view message, std::size_t padding)
{
    out.push_back(ok ? std::byte{0} : std::byte{1});
    detail::put_varint(out, message.size());
    put_bytes(out, message);
    detail::put_varint(out, padding);
    put_bytes(out, detail::random_padding(padding));
}

std::expected<tcp_response, parse_error> parse_tcp_response(std::span<const std::byte> in)
{
    if (in.empty())
    {
        return std::unexpected(parse_error::need_more);
    }
    std::size_t offset = 1;
    const auto message = get_field(in, offset, max_message_length);
    if (!message)
    {
        return std::unexpected(message.error());
    }
    const auto padding = get_field(in, offset, max_padding_length);
    if (!padding)
    {
        return std::unexpected(padding.error());
    }
    return tcp_response{in[0] == std::byte{0}, std::string(as_text(*message)), offset};
}

std::size_t udp_header_size(std::size_t address_length) noexcept
{
    return 8 + detail::varint_size(address_length) + address_length;
}

void encode_udp_message(
    std::vector<std::byte>& out,
    const udp_header& header,
    std::string_view address,
    std::span<const std::byte> data
)
{
    const auto put = [&](std::uint64_t value, int bytes)
    {
        for (int i = bytes - 1; i >= 0; --i)
        {
            out.push_back(static_cast<std::byte>((value >> (8 * i)) & 0xff));
        }
    };
    put(header.session_id, 4);
    put(header.packet_id, 2);
    out.push_back(static_cast<std::byte>(header.fragment_id));
    out.push_back(static_cast<std::byte>(header.fragment_count));
    detail::put_varint(out, address.size());
    put_bytes(out, address);
    out.insert(out.end(), data.begin(), data.end());
}

std::expected<udp_message, parse_error> parse_udp_message(std::span<const std::byte> in) noexcept
{
    if (in.size() < 8)
    {
        return std::unexpected(parse_error::invalid);
    }
    const auto length = detail::get_varint(in.subspan(8));
    if (!length || length->value == 0 || length->value > max_address_length)
    {
        return std::unexpected(parse_error::invalid);
    }
    const auto rest = in.subspan(8 + length->size);
    // At least one byte of data must follow the address.
    if (rest.size() <= length->value)
    {
        return std::unexpected(parse_error::invalid);
    }
    const auto get = [&](std::size_t at, int bytes)
    {
        std::uint32_t value = 0;
        for (int i = 0; i < bytes; ++i)
        {
            value = value << 8 | std::to_integer<std::uint32_t>(in[at + static_cast<std::size_t>(i)]);
        }
        return value;
    };
    const auto address_size = static_cast<std::size_t>(length->value);
    udp_message message;
    message.header.session_id = get(0, 4);
    message.header.packet_id = static_cast<std::uint16_t>(get(4, 2));
    message.header.fragment_id = std::to_integer<std::uint8_t>(in[6]);
    message.header.fragment_count = std::to_integer<std::uint8_t>(in[7]);
    message.address = as_text(rest.first(address_size));
    message.data = rest.subspan(address_size);
    return message;
}

std::vector<std::span<const std::byte>> fragment_udp_data(
    std::span<const std::byte> data,
    std::size_t address_length,
    std::size_t max_size
)
{
    const auto header = udp_header_size(address_length);
    if (header + data.size() <= max_size)
    {
        return {data};
    }
    if (max_size <= header)
    {
        return {};
    }
    const auto chunk = max_size - header;
    const auto count = (data.size() + chunk - 1) / chunk;
    if (count > 255)
    {
        return {}; // The fragment count is one byte.
    }
    std::vector<std::span<const std::byte>> pieces;
    pieces.reserve(count);
    for (std::size_t offset = 0; offset < data.size(); offset += chunk)
    {
        pieces.push_back(data.subspan(offset, std::min(chunk, data.size() - offset)));
    }
    return pieces;
}

std::optional<defragmenter::message> defragmenter::feed(const udp_message& in)
{
    const auto& header = in.header;
    if (header.fragment_count <= 1)
    {
        return message{{in.data.begin(), in.data.end()}, std::string(in.address)};
    }
    if (header.fragment_id >= header.fragment_count)
    {
        return std::nullopt;
    }
    if (header.packet_id != packet_id_ || header.fragment_count != pieces_.size())
    {
        // Another packet: whatever was incomplete is dropped.
        packet_id_ = header.packet_id;
        pieces_.assign(header.fragment_count, {});
        pieces_[header.fragment_id] = {{in.data.begin(), in.data.end()}, true};
        received_ = 1;
        size_ = in.data.size();
        return std::nullopt;
    }
    auto& slot = pieces_[header.fragment_id];
    if (slot.present)
    {
        return std::nullopt;
    }
    slot = {{in.data.begin(), in.data.end()}, true};
    ++received_;
    size_ += in.data.size();
    if (received_ != pieces_.size())
    {
        return std::nullopt;
    }
    message whole;
    whole.data.reserve(size_);
    for (const auto& item : pieces_)
    {
        whole.data.insert(whole.data.end(), item.data.begin(), item.data.end());
    }
    whole.address = std::string(in.address);
    // The reference keeps its slots filled: later duplicates of this packet are ignored, not delivered again.
    return whole;
}

std::string format_address(const destination& target)
{
    return target.to_string();
}

std::optional<destination> parse_address(std::string_view text)
{
    // Go's net.SplitHostPort: the port follows the last colon, a host with colons needs brackets.
    const auto colon = text.rfind(':');
    if (colon == std::string_view::npos || colon + 1 == text.size())
    {
        return std::nullopt;
    }
    const auto host = text.substr(0, colon);
    if (host.find(':') != std::string_view::npos && !(host.starts_with('[') && host.ends_with(']')))
    {
        return std::nullopt;
    }
    auto parsed = parse_destination(text);
    if (!parsed)
    {
        return std::nullopt;
    }
    return *parsed;
}

std::optional<std::uint64_t> parse_cc_rx(std::string_view text) noexcept
{
    if (text == "auto")
    {
        return std::nullopt;
    }
    std::uint64_t value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size())
    {
        return 0;
    }
    return value;
}

bool parse_bool(std::string_view text) noexcept
{
    return text == "1" || text == "t" || text == "T" || text == "true" || text == "TRUE" || text == "True";
}
} // namespace tau::proxy::hysteria2
