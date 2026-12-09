#include <pace/crypto.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <format>

#include <tau/proxy/anytls/padding.hpp>
#include <tau/proxy/anytls/protocol.hpp>

namespace tau::proxy::anytls
{
namespace
{
// Go's strconv.ParseUint(key, 10, 32) followed by FormatUint(packet) == key: plain decimal digits, no sign, no leading
// zero (except "0" itself), within 32 bits.
std::optional<std::uint32_t> canonical_packet_number(std::string_view key)
{
    if (key.empty() || (key.size() > 1 && key.front() == '0'))
    {
        return std::nullopt;
    }
    std::uint32_t value = 0;
    const auto [end, error] = std::from_chars(key.data(), key.data() + key.size(), value, 10);
    if (error != std::errc{} || end != key.data() + key.size())
    {
        return std::nullopt;
    }
    return value;
}

// Go's strconv.Atoi then a conversion to int (64 bits on every platform sing-box ships for).
std::optional<std::int64_t> atoi(std::string_view text)
{
    return parse_go_int(text);
}

std::uint64_t random_below(std::uint64_t bound)
{
    // Rejection sampling keeps the distribution uniform, as crypto/rand.Int does.
    const std::uint64_t limit = UINT64_MAX - UINT64_MAX % bound;
    while (true)
    {
        std::array<std::byte, 8> bytes{};
        pace::crypto::random_bytes(bytes);
        std::uint64_t value = 0;
        for (const auto b : bytes)
        {
            value = value << 8 | std::to_integer<std::uint64_t>(b);
        }
        if (value < limit)
        {
            return value % bound;
        }
    }
}
} // namespace

std::expected<padding_scheme, std::string> padding_scheme::parse(std::string_view raw)
{
    const auto values = parse_settings(std::as_bytes(std::span(raw)));
    if (values.empty())
    {
        return std::unexpected("anytls: invalid padding scheme: no key=value lines");
    }
    const auto stop_entry = values.find("stop");
    const auto stop = stop_entry == values.end() ? std::nullopt : atoi(stop_entry->second);
    if (!stop)
    {
        return std::unexpected("anytls: invalid padding scheme: missing or invalid stop");
    }
    padding_scheme scheme;
    scheme.raw_ = std::string(raw);
    const auto digest = pace::crypto::legacy::md5(std::as_bytes(std::span(raw)));
    scheme.md5_.reserve(32);
    for (const auto b : digest)
    {
        scheme.md5_ += std::format("{:02x}", std::to_integer<unsigned>(b));
    }
    // uint32(stop) in Go: a negative stop wraps around.
    scheme.stop_ = static_cast<std::uint32_t>(static_cast<std::uint64_t>(*stop));
    for (const auto& [key, value] : values)
    {
        const auto packet = canonical_packet_number(key);
        if (!packet)
        {
            continue;
        }
        std::vector<record> records;
        std::size_t position = 0;
        while (position <= value.size())
        {
            auto end = value.find(',', position);
            if (end == std::string::npos)
            {
                end = value.size();
            }
            const std::string_view item = std::string_view(value).substr(position, end - position);
            position = end + 1;
            if (item == "c")
            {
                records.push_back({true, 0, 0});
                continue;
            }
            const auto dash = item.find('-');
            if (dash == std::string_view::npos)
            {
                continue;
            }
            auto low = atoi(item.substr(0, dash));
            auto high = atoi(item.substr(dash + 1));
            if (!low || !high)
            {
                continue;
            }
            if (*low > *high)
            {
                std::swap(low, high);
            }
            if (*low <= 0 || *high > max_record_size)
            {
                continue;
            }
            records.push_back({false, static_cast<int>(*low), static_cast<int>(*high)});
        }
        if (!records.empty())
        {
            scheme.packets_.emplace(*packet, std::move(records));
        }
    }
    return scheme;
}

const padding_scheme& padding_scheme::standard()
{
    static const padding_scheme scheme = *parse(default_padding_scheme);
    return scheme;
}

const std::vector<padding_scheme::record>& padding_scheme::records(std::uint32_t packet) const noexcept
{
    static const std::vector<record> none;
    const auto found = packets_.find(packet);
    return found == packets_.end() ? none : found->second;
}

std::vector<int> padding_scheme::record_sizes(std::uint32_t packet) const
{
    const auto& entries = records(packet);
    std::vector<int> sizes;
    sizes.reserve(entries.size());
    for (const auto& entry : entries)
    {
        if (entry.check)
        {
            sizes.push_back(check_mark);
        }
        else if (entry.max_size > entry.min_size)
        {
            sizes.push_back(
                entry.min_size
                + static_cast<int>(random_below(static_cast<std::uint64_t>(entry.max_size - entry.min_size)))
            );
        }
        else
        {
            sizes.push_back(entry.min_size);
        }
    }
    return sizes;
}

std::uint16_t padding_scheme::handshake_padding() const
{
    const auto sizes = record_sizes(0);
    if (sizes.empty() || sizes.front() < 0)
    {
        return 0;
    }
    // The reference writes uint16(size) as the length but size zero bytes; clamp so both agree.
    return static_cast<std::uint16_t>(std::min(sizes.front(), 0xffff));
}
} // namespace tau::proxy::anytls
