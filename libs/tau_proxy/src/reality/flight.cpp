#include "tls13.hpp"

#include <tau/proxy/reality/detail/flight.hpp>

namespace tau::proxy::reality::detail
{
namespace
{
std::size_t u16_at(std::span<const std::byte> in, std::size_t at)
{
    return static_cast<std::size_t>(std::to_integer<std::uint8_t>(in[at])) << 8
           | std::to_integer<std::uint8_t>(in[at + 1]);
}

std::size_t u24_at(std::span<const std::byte> in, std::size_t at)
{
    return static_cast<std::size_t>(std::to_integer<std::uint8_t>(in[at])) << 16 | u16_at(in, at + 1);
}

void append(std::vector<std::byte>& out, std::span<const std::byte> bytes)
{
    out.insert(out.end(), bytes.begin(), bytes.end());
}
} // namespace

/// Reassembles the first handshake message from TLS records at the start of `in` (as Go's readClientHello).
hello_status reassemble_hello(std::span<const std::byte> in, std::vector<std::byte>& message, std::size_t& records_end)
{
    message.clear();
    std::size_t pos = 0;
    for (;;)
    {
        if (in.size() - pos < tls13::record_header_size)
        {
            return hello_status::need_more;
        }
        const auto type = std::to_integer<std::uint8_t>(in[pos]);
        const auto length = u16_at(in, pos + 3);
        if (type != tls13::record_handshake || in[pos + 1] != std::byte{3} || length == 0
            || length > tls13::max_plaintext + 2048)
        {
            return hello_status::invalid;
        }
        if (in.size() - pos - tls13::record_header_size < length)
        {
            return hello_status::need_more;
        }
        append(message, in.subspan(pos + tls13::record_header_size, length));
        pos += tls13::record_header_size + length;
        if (message.size() >= 4)
        {
            if (message[0] != std::byte{1})
            {
                return hello_status::invalid;
            }
            const auto total = 4 + u24_at(message, 1);
            if (total > 65536 + 4)
            {
                return hello_status::invalid;
            }
            if (message.size() == total)
            {
                records_end = pos;
                return hello_status::complete;
            }
            if (message.size() > total)
            {
                return hello_status::invalid;
            }
        }
    }
}

/// Parses a ServerHello message; fills the suite, group and key share location. False when it is not a TLS 1.3
/// ServerHello with an X25519 or X25519MLKEM768 share (an HelloRetryRequest has no share and fails here too).
bool parse_server_hello(std::span<const std::byte> message, mirror& m)
{
    try
    {
        if (message.size() < 4 + 2 + 32 + 1 || message[0] != std::byte{2} || 4 + u24_at(message, 1) != message.size())
        {
            return false;
        }
        std::size_t pos = 4;
        if (u16_at(message, pos) != 0x0303)
        {
            return false;
        }
        pos += 2 + 32;
        const auto sid = std::to_integer<std::size_t>(message[pos]);
        pos += 1 + sid;
        if (pos + 2 + 1 + 2 > message.size())
        {
            return false;
        }
        const auto suite = tls13::find_suite(static_cast<std::uint16_t>(u16_at(message, pos)));
        if (!suite)
        {
            return false;
        }
        m.cipher_suite = suite->id;
        pos += 2;
        if (message[pos] != std::byte{0})
        {
            return false;
        }
        pos += 1;
        const auto extensions_end = pos + 2 + u16_at(message, pos);
        if (extensions_end != message.size())
        {
            return false;
        }
        pos += 2;
        bool tls13 = false;
        bool share = false;
        while (pos + 4 <= extensions_end)
        {
            const auto type = u16_at(message, pos);
            const auto length = u16_at(message, pos + 2);
            pos += 4;
            if (pos + length > extensions_end)
            {
                return false;
            }
            if (type == 43)
            {
                tls13 = length == 2 && u16_at(message, pos) == 0x0304;
            }
            else if (type == 51 && length >= 4)
            {
                const auto group = u16_at(message, pos);
                const auto size = u16_at(message, pos + 2);
                if (size + 4 != length)
                {
                    return false;
                }
                if ((group == 29 && size == 32) || (group == 0x11ec && size == 1088 + 32))
                {
                    m.group = static_cast<pace::crypto::named_group>(group);
                    m.key_share_offset = pos + 4;
                    m.key_share_size = size;
                    share = true;
                }
            }
            pos += length;
        }
        return tls13 && share && pos == extensions_end;
    }
    catch (...)
    {
        return false;
    }
}

/// Follows the reference's record walk over what the site sent so far.
mirror_status parse_site_flight(std::span<const std::byte> saved, mirror& m)
{
    if (saved.size() > mirror_limit)
    {
        return mirror_status::invalid;
    }
    std::size_t pos = 0;
    for (std::size_t i = 0; i < 7; ++i)
    {
        const auto remaining = saved.size() - pos;
        if (i == 6 && remaining <= tls13::record_header_size)
        {
            break; // no NewSessionTicket in sight: do not wait for one
        }
        if (remaining <= tls13::record_header_size)
        {
            return mirror_status::need_more;
        }
        const auto type = std::to_integer<std::uint8_t>(saved[pos]);
        if (u16_at(saved, pos + 1) != 0x0303
            || (i == 0 && (type != tls13::record_handshake || saved[pos + 5] != std::byte{2}))
            || (i == 1 && (type != tls13::record_change_cipher_spec || saved[pos + 5] != std::byte{1}))
            || (i > 1 && type != tls13::record_application_data))
        {
            return mirror_status::invalid;
        }
        const auto length = tls13::record_header_size + u16_at(saved, pos + 3);
        if (length > mirror_limit || (i == 1 && length != 6))
        {
            return mirror_status::invalid;
        }
        if (i == 2 && length > 512)
        {
            m.lengths[2] = length;
            m.coalesced = true;
            return mirror_status::complete;
        }
        if (i == 6)
        {
            m.lengths[6] = length;
            break;
        }
        if (remaining < length)
        {
            return mirror_status::need_more;
        }
        if (i == 0)
        {
            m.server_hello.assign(
                saved.begin() + static_cast<std::ptrdiff_t>(pos + tls13::record_header_size),
                saved.begin() + static_cast<std::ptrdiff_t>(pos + length)
            );
            if (!parse_server_hello(m.server_hello, m))
            {
                return mirror_status::invalid;
            }
        }
        m.lengths[i] = length;
        pos += length;
    }
    return mirror_status::complete;
}
} // namespace tau::proxy::reality::detail
