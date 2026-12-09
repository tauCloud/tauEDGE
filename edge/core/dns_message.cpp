#include <algorithm>
#include <stdexcept>
#include <utility>

#include <edge/core/dns_message.hpp>
#include <tau/tun/address.hpp>

namespace tau::edge::dns_wire
{
namespace
{
constexpr std::size_t header_size = 12;
constexpr std::size_t max_name = 255;
constexpr unsigned max_pointer_jumps = 32;

unsigned byte_at(std::span<const std::byte> message, std::size_t offset)
{
    return std::to_integer<unsigned>(message[offset]);
}

std::uint16_t read_u16(std::span<const std::byte> message, std::size_t offset)
{
    return static_cast<std::uint16_t>((byte_at(message, offset) << 8) | byte_at(message, offset + 1));
}

std::uint32_t read_u32(std::span<const std::byte> message, std::size_t offset)
{
    return (std::uint32_t{read_u16(message, offset)} << 16) | read_u16(message, offset + 2);
}

void put_u16(std::vector<std::byte>& out, std::uint16_t value)
{
    out.push_back(static_cast<std::byte>(value >> 8));
    out.push_back(static_cast<std::byte>(value & 0xff));
}

void put_u32(std::vector<std::byte>& out, std::uint32_t value)
{
    put_u16(out, static_cast<std::uint16_t>(value >> 16));
    put_u16(out, static_cast<std::uint16_t>(value & 0xffff));
}

char lower(char c) noexcept
{
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

/// A name starting at `offset`, with compression pointers followed. `next` receives the offset after the name as
/// it appears at `offset` (after its first pointer, if any). Labels are joined with dots; no trailing dot.
std::optional<std::string> read_name(std::span<const std::byte> message, std::size_t offset, std::size_t& next)
{
    std::string name;
    bool jumped = false;
    unsigned jumps = 0;
    std::size_t wire_length = 0;
    while (true)
    {
        if (offset >= message.size())
        {
            return std::nullopt;
        }
        const auto length = byte_at(message, offset);
        if ((length & 0xc0) == 0xc0)
        {
            if (offset + 1 >= message.size() || ++jumps > max_pointer_jumps)
            {
                return std::nullopt;
            }
            if (!jumped)
            {
                next = offset + 2;
                jumped = true;
            }
            offset = read_u16(message, offset) & 0x3fff;
            continue;
        }
        if ((length & 0xc0) != 0)
        {
            return std::nullopt; // extended label types (RFC 6891 obsoleted them)
        }
        if (length == 0)
        {
            if (!jumped)
            {
                next = offset + 1;
            }
            return name;
        }
        if (offset + 1 + length > message.size())
        {
            return std::nullopt;
        }
        wire_length += 1 + length;
        if (wire_length + 1 > max_name)
        {
            return std::nullopt;
        }
        if (!name.empty())
        {
            name.push_back('.');
        }
        for (std::size_t i = 0; i < length; ++i)
        {
            name.push_back(static_cast<char>(byte_at(message, offset + 1 + i)));
        }
        offset += 1 + length;
    }
}

bool same_name(std::string_view a, std::string_view b) noexcept
{
    return std::ranges::equal(a, b, [](char x, char y) { return lower(x) == lower(y); });
}

std::string format_address(std::span<const std::byte> data)
{
    if (data.size() == 4)
    {
        return tau::tun::ip_address::v4(data.first<4>()).to_string();
    }
    return tau::tun::ip_address::v6(data.first<16>()).to_string();
}
} // namespace

std::string normalize_name(std::string_view name)
{
    if (name.ends_with('.'))
    {
        name.remove_suffix(1);
    }
    std::string result(name);
    std::ranges::transform(result, result.begin(), lower);
    return result;
}

std::optional<query_question> parse_query(std::span<const std::byte> message)
{
    if (message.size() < header_size)
    {
        return std::nullopt;
    }
    const auto flags = read_u16(message, 2);
    if ((flags & 0x8000) != 0 || ((flags >> 11) & 0xf) != 0 || read_u16(message, 4) != 1)
    {
        return std::nullopt;
    }
    std::size_t next = 0;
    auto name = read_name(message, header_size, next);
    if (!name || next + 4 > message.size())
    {
        return std::nullopt;
    }
    return query_question{
        .id = read_u16(message, 0),
        .name = std::move(*name),
        .type = read_u16(message, next),
        .klass = read_u16(message, next + 2),
        .recursion_desired = (flags & 0x0100) != 0,
    };
}

std::vector<std::byte> encode_name(std::string_view name)
{
    if (name.ends_with('.'))
    {
        name.remove_suffix(1);
    }
    std::vector<std::byte> out;
    while (!name.empty())
    {
        const auto dot = name.find('.');
        const auto label = name.substr(0, dot);
        if (label.empty() || label.size() > 63)
        {
            throw std::invalid_argument("DNS name has an empty or over-long label");
        }
        out.push_back(static_cast<std::byte>(label.size()));
        for (const char c : label)
        {
            out.push_back(static_cast<std::byte>(c));
        }
        name = dot == std::string_view::npos ? std::string_view{} : name.substr(dot + 1);
    }
    out.push_back(std::byte{0});
    if (out.size() > max_name)
    {
        throw std::invalid_argument("DNS name longer than 255 bytes");
    }
    return out;
}

std::vector<std::byte> make_query(std::uint16_t id, std::string_view name, std::uint16_t type)
{
    std::vector<std::byte> out;
    put_u16(out, id);
    put_u16(out, 0x0100); // RD
    put_u16(out, 1);      // QDCOUNT
    put_u16(out, 0);
    put_u16(out, 0);
    put_u16(out, 1); // ARCOUNT: the OPT record
    const auto wire_name = encode_name(name);
    out.insert(out.end(), wire_name.begin(), wire_name.end());
    put_u16(out, type);
    put_u16(out, 1); // IN
    // EDNS(0): root owner, TYPE OPT, CLASS = UDP payload size, TTL = extended RCODE/version/flags, no options.
    out.push_back(std::byte{0});
    put_u16(out, type::opt);
    put_u16(out, 1232);
    put_u32(out, 0);
    put_u16(out, 0);
    return out;
}

std::optional<std::vector<std::byte>> address_rdata(std::string_view text)
{
    const auto address = tau::tun::ip_address::parse(text);
    if (!address)
    {
        return std::nullopt;
    }
    std::vector<std::byte> out;
    for (const auto octet : address->view())
    {
        out.push_back(static_cast<std::byte>(octet));
    }
    return out;
}

std::optional<std::vector<std::byte>> make_response(
    std::span<const std::byte> query,
    rcode code,
    std::span<const answer_record> answers
)
{
    if (!parse_query(query))
    {
        return std::nullopt;
    }
    std::size_t end = 0;
    (void)read_name(query, header_size, end);
    end += 4;
    std::vector<std::byte> out(query.begin(), query.begin() + static_cast<std::ptrdiff_t>(end));
    // QR, the query's opcode and RD; RA and the response code.
    out[2] = static_cast<std::byte>(0x80 | (byte_at(query, 2) & 0x79));
    out[3] = static_cast<std::byte>(0x80 | static_cast<unsigned>(code));
    out[6] = static_cast<std::byte>(answers.size() >> 8);
    out[7] = static_cast<std::byte>(answers.size() & 0xff);
    for (const std::size_t field : {8u, 9u, 10u, 11u})
    {
        out[field] = std::byte{0};
    }
    for (const auto& answer : answers)
    {
        if (answer.owner.empty())
        {
            put_u16(out, 0xc000 | header_size); // the question's name
        }
        else
        {
            const auto owner = encode_name(answer.owner);
            out.insert(out.end(), owner.begin(), owner.end());
        }
        put_u16(out, answer.type);
        put_u16(out, 1);
        put_u32(out, answer.ttl);
        put_u16(out, static_cast<std::uint16_t>(answer.data.size()));
        out.insert(out.end(), answer.data.begin(), answer.data.end());
    }
    return out;
}

std::optional<address_response> parse_address_response(std::span<const std::byte> message)
{
    if (message.size() < header_size)
    {
        return std::nullopt;
    }
    const auto flags = read_u16(message, 2);
    if ((flags & 0x8000) == 0)
    {
        return std::nullopt;
    }
    address_response result;
    result.id = read_u16(message, 0);
    result.code = static_cast<rcode>(flags & 0x000f);
    result.truncated = (flags & 0x0200) != 0;
    const auto questions = read_u16(message, 4);
    const auto answers = read_u16(message, 6);
    const auto authorities = read_u16(message, 8);
    std::size_t offset = header_size;
    for (unsigned i = 0; i < questions; ++i)
    {
        std::size_t next = 0;
        auto name = read_name(message, offset, next);
        if (!name || next + 4 > message.size())
        {
            return std::nullopt;
        }
        if (i == 0)
        {
            result.question_name = std::move(*name);
            result.question_type = read_u16(message, next);
        }
        offset = next + 4;
    }

    struct record
    {
        std::string owner;
        std::uint16_t type;
        std::uint32_t ttl;
        std::span<const std::byte> data;
        std::size_t data_offset;
    };

    std::vector<record> records;
    for (unsigned i = 0; i < answers + authorities; ++i)
    {
        std::size_t next = 0;
        auto owner = read_name(message, offset, next);
        if (!owner || next + 10 > message.size())
        {
            return std::nullopt;
        }
        const auto rtype = read_u16(message, next);
        const auto ttl = read_u32(message, next + 4) & 0x7fffffffu; // RFC 2181 §8: a set top bit means 0
        const auto length = read_u16(message, next + 8);
        const auto data_offset = next + 10;
        if (data_offset + length > message.size())
        {
            return std::nullopt;
        }
        if (i < answers)
        {
            records.push_back({std::move(*owner), rtype, ttl, message.subspan(data_offset, length), data_offset});
        }
        else if (rtype == type::soa)
        {
            // MNAME, RNAME, then SERIAL REFRESH RETRY EXPIRE MINIMUM.
            std::size_t after = 0;
            if (read_name(message, data_offset, after) && read_name(message, after, after)
                && after + 20 <= data_offset + length)
            {
                result.negative_ttl = std::min(ttl, read_u32(message, after + 16));
            }
        }
        offset = data_offset + length;
    }

    // Follow the CNAME chain from the question's name; collect addresses of the question's type owned by its end.
    std::string current = result.question_name;
    std::optional<std::uint32_t> chain_ttl;
    for (unsigned hop = 0; hop < 16; ++hop)
    {
        bool moved = false;
        for (const auto& item : records)
        {
            if (item.type == type::cname && same_name(item.owner, current))
            {
                std::size_t ignored = 0;
                auto target = read_name(message, item.data_offset, ignored);
                if (!target)
                {
                    return std::nullopt;
                }
                current = std::move(*target);
                chain_ttl = std::min(chain_ttl.value_or(item.ttl), item.ttl);
                moved = true;
                break;
            }
        }
        if (!moved)
        {
            break;
        }
    }
    for (const auto& item : records)
    {
        const bool address_type = item.type == type::a || item.type == type::aaaa;
        if (!address_type || item.type != result.question_type || !same_name(item.owner, current))
        {
            continue;
        }
        if (item.data.size() != (item.type == type::a ? 4u : 16u))
        {
            return std::nullopt;
        }
        result.addresses.push_back(format_address(item.data));
        result.ttl = std::min(result.ttl.value_or(item.ttl), item.ttl);
    }
    if (result.ttl && chain_ttl)
    {
        result.ttl = std::min(*result.ttl, *chain_ttl);
    }
    return result;
}
} // namespace tau::edge::dns_wire
