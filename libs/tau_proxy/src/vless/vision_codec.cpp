#include <pace/crypto/primitives.hpp>

#include <algorithm>
#include <cstring>
#include <stdexcept>

#include <tau/proxy/vless/vision.hpp>

namespace tau::proxy::vless::vision
{
namespace
{
std::uint32_t random_below(std::uint32_t bound)
{
    if (bound == 0)
    {
        return 0;
    }
    std::array<std::byte, 4> raw{};
    pace::crypto::random_bytes(raw);
    std::uint32_t value = 0;
    std::memcpy(&value, raw.data(), raw.size());
    return value % bound;
}
} // namespace

void encode_block(
    std::vector<std::byte>& out,
    const std::array<std::byte, 16>* id,
    command cmd,
    std::span<const std::byte> content,
    std::size_t padding
)
{
    if (content.size() > 0xffff || padding > 0xffff)
    {
        throw std::length_error("Vision block too large");
    }
    if (id)
    {
        out.insert(out.end(), id->begin(), id->end());
    }
    out.push_back(static_cast<std::byte>(cmd));
    out.push_back(static_cast<std::byte>(content.size() >> 8));
    out.push_back(static_cast<std::byte>(content.size() & 0xff));
    out.push_back(static_cast<std::byte>(padding >> 8));
    out.push_back(static_cast<std::byte>(padding & 0xff));
    out.insert(out.end(), content.begin(), content.end());
    out.resize(out.size() + padding);
}

std::size_t padding_length(std::size_t content, bool long_padding, const padding_seed& seed)
{
    std::int64_t length = 0;
    if (content < seed.long_threshold && long_padding)
    {
        length = static_cast<std::int64_t>(random_below(seed.long_random)) + seed.long_base
                 - static_cast<std::int64_t>(content);
    }
    else
    {
        length = random_below(seed.short_random);
    }
    const auto cap = static_cast<std::int64_t>(buffer_size) - 21 - static_cast<std::int64_t>(content);
    length = (std::min)(length, cap);
    return length > 0 ? static_cast<std::size_t>(length) : 0;
}

void unpadder::feed(std::span<const std::byte> in, std::vector<std::byte>& out)
{
    if (header_ == -1 && content_ == -1 && padding_ == -1)
    {
        if (in.size() >= 21 && std::equal(id_.begin(), id_.end(), in.begin()))
        {
            in = in.subspan(16);
            header_ = 5;
        }
        else
        {
            out.insert(out.end(), in.begin(), in.end());
            return;
        }
    }
    while (!in.empty())
    {
        if (header_ > 0)
        {
            const auto value = std::to_integer<int>(in.front());
            in = in.subspan(1);
            switch (header_)
            {
                case 5:
                    command_ = value;
                    break;
                case 4:
                    content_ = value << 8;
                    break;
                case 3:
                    content_ |= value;
                    break;
                case 2:
                    padding_ = value << 8;
                    break;
                case 1:
                    padding_ |= value;
                    break;
                default:
                    break;
            }
            --header_;
        }
        else if (content_ > 0)
        {
            const auto count = (std::min)(static_cast<std::size_t>(content_), in.size());
            out.insert(out.end(), in.begin(), in.begin() + static_cast<std::ptrdiff_t>(count));
            in = in.subspan(count);
            content_ -= static_cast<int>(count);
        }
        else
        {
            const auto count = (std::min)(static_cast<std::size_t>((std::max)(padding_, 0)), in.size());
            in = in.subspan(count);
            padding_ -= static_cast<int>(count);
        }
        if (header_ <= 0 && content_ <= 0 && padding_ <= 0)
        {
            if (command_ == 0)
            {
                header_ = 5;
            }
            else
            {
                header_ = content_ = padding_ = -1;
                out.insert(out.end(), in.begin(), in.end());
                break;
            }
        }
    }
}

bool is_complete_record(std::span<const std::byte> bytes) noexcept
{
    std::size_t pos = 0;
    while (pos < bytes.size())
    {
        if (bytes.size() - pos < 5 || bytes[pos] != std::byte{0x17} || bytes[pos + 1] != std::byte{3}
            || bytes[pos + 2] != std::byte{3})
        {
            return false;
        }
        const auto length = static_cast<std::size_t>(std::to_integer<std::uint8_t>(bytes[pos + 3])) << 8
                            | std::to_integer<std::uint8_t>(bytes[pos + 4]);
        pos += 5;
        if (length == 0 || bytes.size() - pos < length)
        {
            return false;
        }
        pos += length;
    }
    return true;
}

void traffic_state::filter(std::span<const std::byte> b) noexcept
{
    static constexpr std::byte supported_versions_tls13[] =
        {std::byte{0x00}, std::byte{0x2b}, std::byte{0x00}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04}};
    --packets_to_filter;
    if (b.size() >= 6)
    {
        if (b[0] == std::byte{0x16} && b[1] == std::byte{3} && b[2] == std::byte{3} && b[5] == std::byte{2})
        {
            remaining_server_hello = static_cast<std::int32_t>(
                                         std::to_integer<std::uint8_t>(b[3]) << 8 | std::to_integer<std::uint8_t>(b[4])
                                     )
                                     + 5;
            tls12_or_above = true;
            is_tls = true;
            if (b.size() >= 79 && remaining_server_hello >= 79)
            {
                const auto session = std::to_integer<std::size_t>(b[43]);
                if (b.size() >= 43 + session + 3)
                {
                    cipher = static_cast<std::uint16_t>(
                        std::to_integer<std::uint8_t>(b[43 + session + 1]) << 8
                        | std::to_integer<std::uint8_t>(b[43 + session + 2])
                    );
                }
            }
        }
        else if (b[0] == std::byte{0x16} && b[1] == std::byte{3} && b[5] == std::byte{1})
        {
            is_tls = true;
        }
    }
    if (remaining_server_hello > 0)
    {
        const auto end = (std::min)(static_cast<std::size_t>(remaining_server_hello), b.size());
        remaining_server_hello -= static_cast<std::int32_t>(b.size());
        const auto head = b.first(end);
        if (std::search(
                head.begin(),
                head.end(),
                std::begin(supported_versions_tls13),
                std::end(supported_versions_tls13)
            )
            != head.end())
        {
            // TLS 1.3 with one of the suites Xray knows, except AES-128-CCM-8.
            enable_xtls = cipher >= 0x1301 && cipher <= 0x1304;
            packets_to_filter = 0;
            return;
        }
        if (remaining_server_hello <= 0)
        {
            packets_to_filter = 0;
            return;
        }
    }
}
} // namespace tau::proxy::vless::vision
