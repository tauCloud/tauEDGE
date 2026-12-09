#include <pace/tls/client_hello.hpp>
#ifdef PACE_HAS_CRYPTO
#include <pace/crypto/primitives.hpp>
#endif

#include <algorithm>
#include <array>
#include <exception>
#include <optional>
#include <string_view>

#include <edge/core/dns_message.hpp>
#include <edge/route/rule.hpp>
#include <edge/route/sniff.hpp>
#include <tau/tun/address.hpp>

namespace tau::edge::route
{
namespace
{
unsigned at(std::span<const std::byte> bytes, std::size_t offset)
{
    return std::to_integer<unsigned>(bytes[offset]);
}

std::uint16_t u16(std::span<const std::byte> bytes, std::size_t offset)
{
    return static_cast<std::uint16_t>((at(bytes, offset) << 8) | at(bytes, offset + 1));
}

std::uint32_t u32(std::span<const std::byte> bytes, std::size_t offset)
{
    return (std::uint32_t{u16(bytes, offset)} << 16) | u16(bytes, offset + 2);
}

std::string_view as_text(std::span<const std::byte> bytes)
{
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

/// Sets `result.domain` to `host` unless it is an IP literal.
void set_domain(sniff_result& result, std::string_view host)
{
    if (!host.empty() && !tau::tun::ip_address::parse(host))
    {
        result.domain = normalize_domain(host);
    }
}

// ---- TLS -----------------------------------------------------------------------------------------------------------

constexpr std::size_t max_client_hello = 64 * 1024;

sniff_status parse_hello(std::span<const std::byte> message, sniff_result& result)
{
    try
    {
        const auto hello = pace::tls::parse_client_hello(message);
        result.protocol = "tls";
        set_domain(result, hello.server_name);
        return sniff_status::matched;
    }
    catch (const std::exception&)
    {
        return sniff_status::no_match;
    }
}

// ---- HTTP ----------------------------------------------------------------------------------------------------------

constexpr std::array<std::string_view, 9> http_methods{
    "GET",
    "POST",
    "HEAD",
    "PUT",
    "DELETE",
    "OPTIONS",
    "PATCH",
    "CONNECT",
    "TRACE",
};
constexpr std::size_t max_http_head = 16 * 1024;

bool iequals(std::string_view a, std::string_view b)
{
    return a.size() == b.size()
           && std::ranges::equal(
               a,
               b,
               [](char x, char y)
               {
                   const auto lx = x >= 'A' && x <= 'Z' ? x - 'A' + 'a' : x;
                   const auto ly = y >= 'A' && y <= 'Z' ? y - 'A' + 'a' : y;
                   return lx == ly;
               }
           );
}

std::string_view trim(std::string_view text)
{
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t'))
    {
        text.remove_prefix(1);
    }
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r'))
    {
        text.remove_suffix(1);
    }
    return text;
}

/// The host part of a Host header value: "example.com:8080" -> example.com, "[::1]:80" -> ::1.
std::string_view host_part(std::string_view value)
{
    if (value.starts_with('['))
    {
        const auto close = value.find(']');
        return close == std::string_view::npos ? std::string_view{} : value.substr(1, close - 1);
    }
    const auto colon = value.rfind(':');
    if (colon != std::string_view::npos && value.find(':') == colon)
    {
        return value.substr(0, colon);
    }
    return value;
}

// ---- QUIC ----------------------------------------------------------------------------------------------------------

constexpr std::uint32_t quic_v1 = 0x00000001;
constexpr std::uint32_t quic_v2 = 0x6b3343cf;
constexpr std::size_t max_crypto = 64 * 1024;

/// A QUIC variable-length integer at `offset`, advancing it; nothing past the end.
std::optional<std::uint64_t> read_varint(std::span<const std::byte> bytes, std::size_t& offset)
{
    if (offset >= bytes.size())
    {
        return std::nullopt;
    }
    const std::size_t length = std::size_t{1} << (at(bytes, offset) >> 6);
    if (offset + length > bytes.size())
    {
        return std::nullopt;
    }
    std::uint64_t value = at(bytes, offset) & 0x3f;
    for (std::size_t i = 1; i < length; ++i)
    {
        value = (value << 8) | at(bytes, offset + i);
    }
    offset += length;
    return value;
}

#ifdef PACE_HAS_CRYPTO
std::vector<std::byte> hex(std::string_view text)
{
    std::vector<std::byte> out;
    for (std::size_t i = 0; i + 1 < text.size(); i += 2)
    {
        const auto digit = [](char c) { return static_cast<unsigned>(c <= '9' ? c - '0' : c - 'a' + 10); };
        out.push_back(static_cast<std::byte>((digit(text[i]) << 4) | digit(text[i + 1])));
    }
    return out;
}

/// TLS 1.3 HKDF-Expand-Label with an empty context (RFC 8446 §7.1), SHA-256.
std::vector<std::byte> expand_label(std::span<const std::byte> secret, std::string_view label, std::size_t size)
{
    std::vector<std::byte> info;
    info.push_back(static_cast<std::byte>(size >> 8));
    info.push_back(static_cast<std::byte>(size & 0xff));
    const std::string full = "tls13 " + std::string(label);
    info.push_back(static_cast<std::byte>(full.size()));
    for (const char c : full)
    {
        info.push_back(static_cast<std::byte>(c));
    }
    info.push_back(std::byte{0});
    const auto output = pace::crypto::hkdf_expand(pace::crypto::hash::sha256, secret, info, size);
    return {output.begin(), output.end()};
}
#endif
} // namespace

sniff_status sniff_tls(std::span<const std::byte> bytes, sniff_result& result)
{
    // Records: type 22 (handshake), legacy version 3.x, 2-byte length. Gather handshake bytes across records.
    std::vector<std::byte> handshake;
    std::size_t offset = 0;
    while (true)
    {
        const auto available = bytes.size() - offset;
        if (available == 0)
        {
            return sniff_status::need_more;
        }
        if (at(bytes, offset) != 22)
        {
            return sniff_status::no_match;
        }
        if (available >= 2 && at(bytes, offset + 1) != 3)
        {
            return sniff_status::no_match;
        }
        if (available >= 3 && at(bytes, offset + 2) > 4)
        {
            return sniff_status::no_match;
        }
        if (available < 5)
        {
            return sniff_status::need_more;
        }
        const auto length = u16(bytes, offset + 3);
        if (length == 0 || length > 16384 + 256)
        {
            return sniff_status::no_match;
        }
        const auto body = bytes.subspan(offset + 5, std::min<std::size_t>(length, available - 5));
        handshake.insert(handshake.end(), body.begin(), body.end());
        if (handshake.size() >= 1 && std::to_integer<unsigned>(handshake[0]) != 1)
        {
            return sniff_status::no_match; // not a ClientHello
        }
        if (handshake.size() >= 4)
        {
            const std::size_t message = (std::size_t{std::to_integer<unsigned>(handshake[1])} << 16)
                                        | (std::size_t{std::to_integer<unsigned>(handshake[2])} << 8)
                                        | std::to_integer<unsigned>(handshake[3]);
            if (message > max_client_hello)
            {
                return sniff_status::no_match;
            }
            if (handshake.size() >= 4 + message)
            {
                return parse_hello(std::span<const std::byte>(handshake).first(4 + message), result);
            }
        }
        if (body.size() < length)
        {
            return sniff_status::need_more; // the record continues past what we have
        }
        offset += 5 + length;
    }
}

sniff_status sniff_http(std::span<const std::byte> bytes, sniff_result& result)
{
    const auto text = as_text(bytes);
    // The method, then a space.
    bool prefix_of_method = false;
    bool method_found = false;
    for (const auto method : http_methods)
    {
        if (text.size() > method.size())
        {
            if (text.starts_with(method) && text[method.size()] == ' ')
            {
                method_found = true;
                break;
            }
        }
        else if (method.starts_with(text))
        {
            prefix_of_method = true;
        }
    }
    if (!method_found)
    {
        return prefix_of_method ? sniff_status::need_more : sniff_status::no_match;
    }
    const auto request_end = text.find("\r\n");
    if (request_end == std::string_view::npos)
    {
        return text.size() < max_http_head ? sniff_status::need_more : sniff_status::no_match;
    }
    const auto request_line = text.substr(0, request_end);
    const auto version = request_line.rfind(' ');
    if (version == std::string_view::npos || !request_line.substr(version + 1).starts_with("HTTP/1."))
    {
        return sniff_status::no_match;
    }
    std::size_t line_start = request_end + 2;
    while (true)
    {
        const auto line_end = text.find("\r\n", line_start);
        if (line_end == std::string_view::npos)
        {
            return text.size() < max_http_head ? sniff_status::need_more : sniff_status::no_match;
        }
        const auto line = text.substr(line_start, line_end - line_start);
        if (line.empty())
        {
            result.protocol = "http"; // end of the head without Host (HTTP/1.0)
            return sniff_status::matched;
        }
        const auto colon = line.find(':');
        if (colon != std::string_view::npos && iequals(trim(line.substr(0, colon)), "host"))
        {
            result.protocol = "http";
            set_domain(result, host_part(trim(line.substr(colon + 1))));
            return sniff_status::matched;
        }
        line_start = line_end + 2;
    }
}

sniff_status sniff_dns_datagram(std::span<const std::byte> datagram, sniff_result& result)
{
    const auto question = dns_wire::parse_query(datagram);
    if (!question)
    {
        return sniff_status::no_match;
    }
    result.protocol = "dns";
    set_domain(result, question->name);
    return sniff_status::matched;
}

sniff_status sniff_dns_stream(std::span<const std::byte> bytes, sniff_result& result)
{
    if (bytes.size() < 2)
    {
        return sniff_status::need_more;
    }
    const auto length = u16(bytes, 0);
    if (length < 12)
    {
        return sniff_status::no_match;
    }
    if (bytes.size() < 2u + length)
    {
        return sniff_status::need_more;
    }
    return sniff_dns_datagram(bytes.subspan(2, length), result);
}

sniff_status sniff_stream(std::span<const std::byte> bytes, std::uint16_t destination_port, sniff_result& result)
{
    bool more = false;
    for (const auto sniffer : {&sniff_tls, &sniff_http, &sniff_dns_stream})
    {
        if (sniffer == &sniff_dns_stream && destination_port != 53)
        {
            continue;
        }
        sniff_result found;
        const auto status = sniffer(bytes, found);
        if (status == sniff_status::matched)
        {
            result = std::move(found);
            return status;
        }
        more = more || status == sniff_status::need_more;
    }
    return more ? sniff_status::need_more : sniff_status::no_match;
}

// ---- QUIC ----------------------------------------------------------------------------------------------------------

sniff_status quic_sniffer::add(std::span<const std::byte> datagram, sniff_result& result)
{
#ifdef PACE_HAS_CRYPTO
    std::size_t offset = 0;
    bool any = false;
    while (offset < datagram.size())
    {
        const auto status = take_packet(datagram, offset, any);
        if (status == sniff_status::no_match)
        {
            if (!any)
            {
                return sniff_status::no_match;
            }
            break; // a later coalesced packet of another type (Handshake, 0-RTT): ignore it
        }
        if (status == sniff_status::matched)
        {
            break; // not an Initial: the rest belongs to later packet types
        }
    }
    if (!any)
    {
        return sniff_status::no_match;
    }
    return finish(result);
#else
    (void)datagram;
    (void)result;
    return sniff_status::no_match;
#endif
}

/// One long-header packet at `offset`. need_more: an Initial was taken (`any` set) and `offset` moved past it;
/// matched: a long-header packet that is not an Initial (stop here); no_match: not QUIC we can read.
sniff_status quic_sniffer::take_packet(std::span<const std::byte> datagram, std::size_t& offset, bool& any)
{
#ifdef PACE_HAS_CRYPTO
    const auto packet = datagram.subspan(offset);
    if (packet.size() < 7 || (at(packet, 0) & 0x80) == 0)
    {
        return sniff_status::no_match;
    }
    const auto version = u32(packet, 1);
    if (version != quic_v1 && version != quic_v2)
    {
        return sniff_status::no_match;
    }
    const unsigned type = (at(packet, 0) >> 4) & 0x3;
    const unsigned initial_type = version == quic_v1 ? 0 : 1;
    if (type != initial_type)
    {
        return any ? sniff_status::matched : sniff_status::no_match;
    }
    std::size_t pos = 5;
    const auto dcid_length = at(packet, pos++);
    if (dcid_length > 20 || pos + dcid_length + 1 > packet.size())
    {
        return sniff_status::no_match;
    }
    const auto dcid = packet.subspan(pos, dcid_length);
    pos += dcid_length;
    const auto scid_length = at(packet, pos++);
    if (scid_length > 20 || pos + scid_length > packet.size())
    {
        return sniff_status::no_match;
    }
    pos += scid_length;
    const auto token_length = read_varint(packet, pos);
    if (!token_length || pos + *token_length > packet.size())
    {
        return sniff_status::no_match;
    }
    pos += static_cast<std::size_t>(*token_length);
    const auto length = read_varint(packet, pos);
    if (!length || pos + *length > packet.size() || *length < 20)
    {
        return sniff_status::no_match;
    }
    const std::size_t pn_offset = pos;
    const std::size_t packet_end = pos + static_cast<std::size_t>(*length);

    if (key_.empty() || version_ != version || !std::ranges::equal(dcid_, dcid))
    {
        if (!key_.empty())
        {
            return sniff_status::no_match; // a different connection than the one sniffed so far
        }
        version_ = version;
        dcid_.assign(dcid.begin(), dcid.end());
        const auto salt = version == quic_v1 ? hex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
                                             : hex("0dede3def700a6db819381be6e269dcbf9bd2ed9");
        const auto initial = pace::crypto::hkdf_extract(pace::crypto::hash::sha256, salt, dcid);
        const auto client = expand_label(initial, "client in", 32);
        const std::string_view prefix = version == quic_v1 ? "quic " : "quicv2 ";
        key_ = expand_label(client, std::string(prefix) + "key", 16);
        iv_ = expand_label(client, std::string(prefix) + "iv", 12);
        hp_ = expand_label(client, std::string(prefix) + "hp", 16);
    }

    // Header protection (RFC 9001 §5.4): the sample starts four bytes after the packet number's start.
    if (pn_offset + 4 + 16 > packet_end)
    {
        return sniff_status::no_match;
    }
    const auto mask =
        pace::crypto::header_mask(pace::crypto::cipher::aes_128_gcm, hp_, packet.subspan(pn_offset + 4).first<16>());
    std::vector<std::byte> header(packet.begin(), packet.begin() + static_cast<std::ptrdiff_t>(pn_offset + 4));
    header[0] ^= mask[0] & std::byte{0x0f};
    const std::size_t pn_length = (std::to_integer<unsigned>(header[0]) & 0x3) + 1;
    std::uint64_t packet_number = 0;
    for (std::size_t i = 0; i < pn_length; ++i)
    {
        header[pn_offset + i] ^= mask[1 + i];
        packet_number = (packet_number << 8) | std::to_integer<unsigned>(header[pn_offset + i]);
    }
    header.resize(pn_offset + pn_length);

    std::array<std::byte, 12> nonce{};
    std::ranges::copy(iv_, nonce.begin());
    for (std::size_t i = 0; i < 8; ++i)
    {
        nonce[11 - i] ^= static_cast<std::byte>((packet_number >> (8 * i)) & 0xff);
    }
    std::vector<std::byte> payload(
        packet.begin() + static_cast<std::ptrdiff_t>(pn_offset + pn_length),
        packet.begin() + static_cast<std::ptrdiff_t>(packet_end)
    );
    if (payload.size() <= pace::crypto::aead::tag_size)
    {
        return sniff_status::no_match;
    }
    try
    {
        pace::crypto::aead opener(pace::crypto::cipher::aes_128_gcm, pace::crypto::direction::decrypt, key_);
        if (!opener.open(nonce, header, payload))
        {
            return sniff_status::no_match;
        }
    }
    catch (const std::exception&)
    {
        return sniff_status::no_match;
    }
    payload.resize(payload.size() - pace::crypto::aead::tag_size);

    // Frames allowed in a client Initial: PADDING, PING, ACK, CRYPTO, CONNECTION_CLOSE.
    std::size_t at_frame = 0;
    const std::span<const std::byte> frames(payload);
    while (at_frame < frames.size())
    {
        const auto frame = read_varint(frames, at_frame);
        if (!frame)
        {
            return sniff_status::no_match;
        }
        switch (*frame)
        {
            case 0x00: // PADDING
            case 0x01: // PING
                break;
            case 0x02: // ACK
            case 0x03:
            {
                const auto largest = read_varint(frames, at_frame);
                const auto delay = read_varint(frames, at_frame);
                const auto ranges = read_varint(frames, at_frame);
                const auto first = read_varint(frames, at_frame);
                if (!largest || !delay || !ranges || !first || *ranges > 256)
                {
                    return sniff_status::no_match;
                }
                for (std::uint64_t i = 0; i < *ranges * 2; ++i)
                {
                    if (!read_varint(frames, at_frame))
                    {
                        return sniff_status::no_match;
                    }
                }
                if (*frame == 0x03)
                {
                    for (int i = 0; i < 3; ++i)
                    {
                        if (!read_varint(frames, at_frame))
                        {
                            return sniff_status::no_match;
                        }
                    }
                }
                break;
            }
            case 0x06:
            { // CRYPTO
                const auto start = read_varint(frames, at_frame);
                const auto size = read_varint(frames, at_frame);
                if (!start || !size || at_frame + *size > frames.size() || *start + *size > max_crypto)
                {
                    return sniff_status::no_match;
                }
                const auto data = frames.subspan(at_frame, static_cast<std::size_t>(*size));
                at_frame += static_cast<std::size_t>(*size);
                auto& slot = crypto_[*start];
                if (slot.size() < data.size())
                {
                    crypto_bytes_ += data.size() - slot.size();
                    slot.assign(data.begin(), data.end());
                }
                if (crypto_bytes_ > 2 * max_crypto)
                {
                    return sniff_status::no_match;
                }
                break;
            }
            case 0x1c: // CONNECTION_CLOSE
                return sniff_status::no_match;
            default:
                return sniff_status::no_match;
        }
    }
    any = true;
    offset += packet_end;
    return sniff_status::need_more;
#else
    (void)datagram;
    (void)offset;
    (void)any;
    return sniff_status::no_match;
#endif
}

sniff_status quic_sniffer::finish(sniff_result& result)
{
    // The contiguous CRYPTO stream from offset 0.
    std::vector<std::byte> stream;
    for (const auto& [start, data] : crypto_)
    {
        if (start > stream.size())
        {
            break;
        }
        const auto skip = static_cast<std::size_t>(stream.size() - start);
        if (skip < data.size())
        {
            stream.insert(stream.end(), data.begin() + static_cast<std::ptrdiff_t>(skip), data.end());
        }
    }
    if (stream.empty())
    {
        return sniff_status::need_more;
    }
    if (std::to_integer<unsigned>(stream[0]) != 1)
    {
        return sniff_status::no_match;
    }
    if (stream.size() < 4)
    {
        return sniff_status::need_more;
    }
    const std::size_t message = (std::size_t{std::to_integer<unsigned>(stream[1])} << 16)
                                | (std::size_t{std::to_integer<unsigned>(stream[2])} << 8)
                                | std::to_integer<unsigned>(stream[3]);
    if (message > max_crypto)
    {
        return sniff_status::no_match;
    }
    if (stream.size() < 4 + message)
    {
        return sniff_status::need_more;
    }
    sniff_result found;
    if (parse_hello(std::span<const std::byte>(stream).first(4 + message), found) != sniff_status::matched)
    {
        return sniff_status::no_match;
    }
    result.protocol = "quic";
    result.domain = std::move(found.domain);
    return sniff_status::matched;
}

sniff_status datagram_sniffer::add(
    std::span<const std::byte> datagram,
    std::uint16_t destination_port,
    sniff_result& result
)
{
    if (destination_port == 53 && sniff_dns_datagram(datagram, result) == sniff_status::matched)
    {
        return sniff_status::matched;
    }
    if (quic_done_)
    {
        return sniff_status::no_match;
    }
    const auto status = quic_.add(datagram, result);
    quic_done_ = status != sniff_status::need_more;
    return status;
}
} // namespace tau::edge::route
