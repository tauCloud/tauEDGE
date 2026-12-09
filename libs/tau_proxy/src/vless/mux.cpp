#include <algorithm>
#include <stdexcept>

#include <tau/proxy/vless/mux.hpp>

namespace tau::proxy::vless::mux
{
namespace
{
std::size_t u16_at(std::span<const std::byte> in, std::size_t index)
{
    return static_cast<std::size_t>(std::to_integer<std::uint8_t>(in[index])) << 8
           | std::to_integer<std::uint8_t>(in[index + 1]);
}

void put_u16(std::vector<std::byte>& out, std::size_t value)
{
    out.push_back(static_cast<std::byte>((value >> 8) & 0xff));
    out.push_back(static_cast<std::byte>(value & 0xff));
}
} // namespace

std::expected<decoded_frame, parse_error> decode_frame(std::span<const std::byte> in)
{
    if (in.size() < 2)
    {
        return std::unexpected(parse_error::need_more);
    }
    const auto meta_size = u16_at(in, 0);
    if (meta_size < 4 || meta_size > max_metadata_size)
    {
        return std::unexpected(parse_error::invalid_length);
    }
    if (in.size() < 2 + meta_size)
    {
        return std::unexpected(parse_error::need_more);
    }
    const auto meta = in.subspan(2, meta_size);
    decoded_frame result;
    auto& m = result.metadata;
    m.session_id = static_cast<std::uint16_t>(u16_at(meta, 0));
    const auto status = std::to_integer<std::uint8_t>(meta[2]);
    if (status < 1 || status > 4)
    {
        return std::unexpected(parse_error::unknown_command);
    }
    m.status = static_cast<session_status>(status);
    m.options = std::to_integer<std::uint8_t>(meta[3]);
    const bool udp_keep = m.status == session_status::keep && meta.size() > 4
                          && std::to_integer<std::uint8_t>(meta[4]) == static_cast<std::uint8_t>(network::udp);
    if (m.status == session_status::new_session || udp_keep)
    {
        if (meta.size() < 8)
        {
            return std::unexpected(parse_error::invalid_length);
        }
        const auto net = std::to_integer<std::uint8_t>(meta[4]);
        if (net != static_cast<std::uint8_t>(network::tcp) && net != static_cast<std::uint8_t>(network::udp))
        {
            return std::unexpected(parse_error::invalid_address);
        }
        m.network = static_cast<network>(net);
        auto address = decode_destination(meta.subspan(5), vless_address_codes, port_position::before_address);
        if (!address)
        {
            // The metadata is complete, so a truncated address is malformed, not incomplete.
            return std::unexpected(parse_error::invalid_address);
        }
        m.target = std::move(address->destination);
        const auto rest = meta.subspan(5 + address->consumed);
        if (m.status == session_status::new_session && m.has_data() && m.network == network::udp && rest.size() >= 8)
        {
            global_id id{};
            std::copy_n(rest.begin(), 8, id.begin());
            m.global = id;
        }
    }
    std::size_t pos = 2 + meta_size;
    if (m.has_data())
    {
        if (in.size() < pos + 2)
        {
            return std::unexpected(parse_error::need_more);
        }
        const auto size = u16_at(in, pos);
        pos += 2;
        if (in.size() < pos + size)
        {
            return std::unexpected(parse_error::need_more);
        }
        result.payload = in.subspan(pos, size);
        pos += size;
    }
    result.consumed = pos;
    return result;
}

void encode_frame(std::vector<std::byte>& out, const frame_metadata& metadata, std::span<const std::byte> payload)
{
    if (payload.size() > 65535)
    {
        throw std::length_error("Mux.Cool payload too large");
    }
    const bool data = metadata.has_data() || !payload.empty();
    const auto start = out.size();
    put_u16(out, 0);
    put_u16(out, metadata.session_id);
    out.push_back(static_cast<std::byte>(metadata.status));
    out.push_back(static_cast<std::byte>(metadata.options | (data ? option_data : 0)));
    if (metadata.network)
    {
        out.push_back(static_cast<std::byte>(*metadata.network));
        encode_destination(out, metadata.target, vless_address_codes, port_position::before_address);
        if (metadata.global && metadata.status == session_status::new_session)
        {
            out.insert(out.end(), metadata.global->begin(), metadata.global->end());
        }
    }
    const auto meta_size = out.size() - start - 2;
    out[start] = static_cast<std::byte>(meta_size >> 8);
    out[start + 1] = static_cast<std::byte>(meta_size & 0xff);
    if (data)
    {
        put_u16(out, payload.size());
        out.insert(out.end(), payload.begin(), payload.end());
    }
}
} // namespace tau::proxy::vless::mux
