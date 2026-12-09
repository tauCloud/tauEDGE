#include <stdexcept>

#include <tau/proxy/vless/protocol.hpp>

namespace tau::proxy::vless
{
namespace
{
std::uint8_t byte_at(std::span<const std::byte> in, std::size_t index)
{
    return std::to_integer<std::uint8_t>(in[index]);
}

/// Reads a protobuf varint (at most 10 bytes); std::nullopt when truncated or overlong.
std::optional<std::uint64_t> read_varint(std::span<const std::byte> in, std::size_t& pos)
{
    std::uint64_t value = 0;
    for (int shift = 0; shift < 64; shift += 7)
    {
        if (pos >= in.size())
        {
            return std::nullopt;
        }
        const auto b = byte_at(in, pos++);
        value |= static_cast<std::uint64_t>(b & 0x7f) << shift;
        if ((b & 0x80) == 0)
        {
            return value;
        }
    }
    return std::nullopt;
}

void put_varint(std::vector<std::byte>& out, std::uint64_t value)
{
    while (value >= 0x80)
    {
        out.push_back(static_cast<std::byte>((value & 0x7f) | 0x80));
        value >>= 7;
    }
    out.push_back(static_cast<std::byte>(value));
}

parse_error address_error(decode_error error)
{
    return error == decode_error::need_more ? parse_error::need_more : parse_error::invalid_address;
}
} // namespace

std::expected<std::string, parse_error> decode_addons(std::span<const std::byte> in)
{
    std::string flow;
    std::size_t pos = 0;
    while (pos < in.size())
    {
        const auto key = read_varint(in, pos);
        if (!key)
        {
            return std::unexpected(parse_error::invalid_addons);
        }
        const auto field = *key >> 3;
        switch (*key & 7)
        {
            case 0:
                if (!read_varint(in, pos))
                {
                    return std::unexpected(parse_error::invalid_addons);
                }
                break;
            case 1:
            case 5:
            {
                const std::size_t width = (*key & 7) == 1 ? 8 : 4;
                if (in.size() - pos < width)
                {
                    return std::unexpected(parse_error::invalid_addons);
                }
                pos += width;
                break;
            }
            case 2:
            {
                const auto length = read_varint(in, pos);
                if (!length || *length > in.size() - pos)
                {
                    return std::unexpected(parse_error::invalid_addons);
                }
                if (field == 1)
                {
                    flow.assign(reinterpret_cast<const char*>(in.data() + pos), static_cast<std::size_t>(*length));
                }
                pos += static_cast<std::size_t>(*length);
                break;
            }
            default:
                return std::unexpected(parse_error::invalid_addons);
        }
        if (field == 0)
        {
            return std::unexpected(parse_error::invalid_addons);
        }
    }
    return flow;
}

void encode_addons(std::vector<std::byte>& out, std::string_view flow)
{
    if (flow.empty())
    {
        return;
    }
    if (flow.size() > 127)
    {
        throw std::length_error("VLESS flow too long");
    }
    out.push_back(std::byte{0x0a}); // field 1, length-delimited
    put_varint(out, flow.size());
    const auto bytes = std::as_bytes(std::span(flow.data(), flow.size()));
    out.insert(out.end(), bytes.begin(), bytes.end());
}

std::expected<decoded_request, parse_error> decode_request(std::span<const std::byte> in)
{
    if (in.empty())
    {
        return std::unexpected(parse_error::need_more);
    }
    decoded_request result;
    result.header.version = byte_at(in, 0);
    if (result.header.version != protocol_version)
    {
        return std::unexpected(parse_error::unsupported_version);
    }
    if (in.size() < 18)
    {
        return std::unexpected(parse_error::need_more);
    }
    for (std::size_t i = 0; i < 16; ++i)
    {
        result.header.id.bytes[i] = byte_at(in, 1 + i);
    }
    const std::size_t addons_size = byte_at(in, 17);
    std::size_t pos = 18;
    if (in.size() < pos + addons_size + 1)
    {
        return std::unexpected(parse_error::need_more);
    }
    auto flow = decode_addons(in.subspan(pos, addons_size));
    if (!flow)
    {
        return std::unexpected(flow.error());
    }
    result.header.flow = std::move(*flow);
    pos += addons_size;
    const auto code = byte_at(in, pos++);
    if (code < 1 || code > 4)
    {
        return std::unexpected(parse_error::unknown_command);
    }
    result.header.command = static_cast<command>(code);
    if (result.header.command == command::tcp || result.header.command == command::udp)
    {
        auto address = decode_destination(in.subspan(pos), vless_address_codes, port_position::before_address);
        if (!address)
        {
            return std::unexpected(address_error(address.error()));
        }
        result.header.target = std::move(address->destination);
        pos += address->consumed;
    }
    result.consumed = pos;
    return result;
}

void encode_request(std::vector<std::byte>& out, const request_header& header)
{
    out.push_back(static_cast<std::byte>(header.version));
    for (const auto b : header.id.bytes)
    {
        out.push_back(static_cast<std::byte>(b));
    }
    const auto length_at = out.size();
    out.push_back(std::byte{0});
    encode_addons(out, header.flow);
    out[length_at] = static_cast<std::byte>(out.size() - length_at - 1);
    out.push_back(static_cast<std::byte>(header.command));
    if (header.command == command::tcp || header.command == command::udp)
    {
        encode_destination(out, header.target, vless_address_codes, port_position::before_address);
    }
}

void encode_response(std::vector<std::byte>& out)
{
    out.push_back(std::byte{protocol_version});
    out.push_back(std::byte{0});
}

std::expected<std::size_t, parse_error> decode_response(std::span<const std::byte> in, std::uint8_t expected_version)
{
    if (in.empty())
    {
        return std::unexpected(parse_error::need_more);
    }
    if (byte_at(in, 0) != expected_version)
    {
        return std::unexpected(parse_error::unsupported_version);
    }
    if (in.size() < 2)
    {
        return std::unexpected(parse_error::need_more);
    }
    const std::size_t addons_size = byte_at(in, 1);
    if (in.size() < 2 + addons_size)
    {
        return std::unexpected(parse_error::need_more);
    }
    if (auto flow = decode_addons(in.subspan(2, addons_size)); !flow)
    {
        return std::unexpected(flow.error());
    }
    return 2 + addons_size;
}

void encode_packet(std::vector<std::byte>& out, std::span<const std::byte> payload)
{
    if (payload.size() > max_packet_size)
    {
        throw std::length_error("VLESS UDP packet too large");
    }
    out.push_back(static_cast<std::byte>(payload.size() >> 8));
    out.push_back(static_cast<std::byte>(payload.size() & 0xff));
    out.insert(out.end(), payload.begin(), payload.end());
}

std::expected<decoded_packet, parse_error> decode_packet(std::span<const std::byte> in)
{
    if (in.size() < 2)
    {
        return std::unexpected(parse_error::need_more);
    }
    const std::size_t size = static_cast<std::size_t>(byte_at(in, 0)) << 8 | byte_at(in, 1);
    if (in.size() < 2 + size)
    {
        return std::unexpected(parse_error::need_more);
    }
    return decoded_packet{in.subspan(2, size), 2 + size};
}
} // namespace tau::proxy::vless
