#include "ike_payloads.hpp"

#include <algorithm>
#include <utility>

#include <tau/vpn/ike_wire.hpp>

namespace tau::vpn::ikev2
{
namespace
{
constexpr std::size_t payload_header_size = 4;
constexpr std::byte initiator_bit{0x08};
constexpr std::byte response_bit{0x20};
constexpr std::byte critical_bit{0x80};

} // namespace

bool wire::valid_header(const header& fields) noexcept
{
    if (!fields.initiator_spi)
    {
        return false;
    }
    switch (fields.exchange)
    {
        case exchange_type::ike_sa_init:
            // A responder may still use SPI=0 for e.g. a COOKIE challenge.
            return fields.message_id == 0 && fields.initiator != fields.response
                   && (fields.response || !fields.responder_spi);
        case exchange_type::ike_auth:
        case exchange_type::create_child_sa:
        case exchange_type::informational:
            return fields.responder_spi != 0;
        default:
            return false;
    }
}

namespace
{
bool valid_envelope(std::span<const std::byte> in) noexcept
{
    return in.size() >= header_size && in.size() <= max_message_size
           && detail::load_be<std::uint32_t>(in, 24) == in.size();
}

bool known(payload_type type) noexcept
{
    return type >= payload_type::sa && type <= payload_type::eap;
}

bool valid_payload(const payload_view& payload, bool last) noexcept
{
    if (payload.type == payload_type::encrypted)
    {
        return last && !payload.body.empty() && payload.inner != payload_type::encrypted;
    }
    return payload.type != payload_type::none && payload.inner == payload_type::none;
}
} // namespace

std::expected<message_view, error> decode(std::span<const std::byte> message)
{
    if (!valid_envelope(message))
    {
        return std::unexpected(error{error_code::invalid_header});
    }
    if ((message[17] & std::byte{0xf0}) != std::byte{0x20})
    {
        return std::unexpected(error{error_code::unsupported_version});
    }
    message_view result;
    result.header = {
        .initiator_spi = detail::load_be<std::uint64_t>(message, 0),
        .responder_spi = detail::load_be<std::uint64_t>(message, 8),
        .exchange = static_cast<exchange_type>(message[18]),
        .initiator = (message[19] & initiator_bit) != std::byte{},
        .response = (message[19] & response_bit) != std::byte{},
        .message_id = detail::load_be<std::uint32_t>(message, 20),
    };
    if (!wire::valid_header(result.header))
    {
        return std::unexpected(error{error_code::invalid_header});
    }

    auto chain = wire::parse(static_cast<payload_type>(message[16]), message.subspan(header_size), false);
    if (!chain)
    {
        return std::unexpected(chain.error());
    }
    result.payloads = std::move(*chain);
    return result;
}

std::expected<std::vector<payload_view>, error> wire::parse(
    payload_type type,
    std::span<const std::byte> rest,
    bool inner
)
{
    std::vector<payload_view> result;
    while (type != payload_type::none)
    {
        if (result.size() == max_payloads)
        {
            return std::unexpected(error{error_code::too_many_payloads});
        }
        if (rest.size() < payload_header_size)
        {
            return std::unexpected(error{error_code::invalid_chain});
        }
        const auto size = detail::load_be<std::uint16_t>(rest, 2);
        if (size < payload_header_size || size > rest.size())
        {
            return std::unexpected(error{error_code::invalid_chain});
        }
        const bool critical = (rest[1] & critical_bit) != std::byte{};
        if (critical && !known(type))
        {
            return std::unexpected(error{error_code::unsupported_critical_payload, type});
        }
        const auto next = static_cast<payload_type>(rest[0]);
        payload_view payload{type, rest.subspan(payload_header_size, size - payload_header_size), critical};
        rest = rest.subspan(size);
        if (type == payload_type::encrypted)
        {
            payload.inner = next;
        }
        if ((inner && type == payload_type::encrypted) || !valid_payload(payload, rest.empty()))
        {
            return std::unexpected(error{error_code::invalid_chain});
        }
        result.push_back(payload);
        type = type == payload_type::encrypted ? payload_type::none : next;
    }
    if (!rest.empty())
    {
        return std::unexpected(error{error_code::invalid_chain});
    }
    return result;
}

std::expected<std::size_t, error> wire::measure(std::span<const payload_view> payloads, bool response, bool inner)
{
    if (payloads.size() > max_payloads)
    {
        return std::unexpected(error{error_code::too_many_payloads});
    }
    std::size_t size = 0;
    for (std::size_t i = 0; i < payloads.size(); ++i)
    {
        const auto& payload = payloads[i];
        if (!valid_payload(payload, i + 1 == payloads.size()) || (response && payload.critical)
            || (inner && payload.type == payload_type::encrypted) || size + payload_header_size > max_message_size
            || payload.body.size() > max_message_size - size - payload_header_size)
        {
            return std::unexpected(error{error_code::invalid_chain});
        }
        if (payload.critical && !known(payload.type))
        {
            return std::unexpected(error{error_code::unsupported_critical_payload, payload.type});
        }
        size += payload_header_size + payload.body.size();
    }

    return size;
}

void wire::write(std::byte& first, std::span<std::byte> out, std::span<const payload_view> payloads)
{
    auto* next = &first;
    std::size_t offset = 0;
    for (const auto& payload : payloads)
    {
        *next = static_cast<std::byte>(payload.type);
        next = &out[offset];
        out[offset] = static_cast<std::byte>(payload.inner);
        out[offset + 1] = payload.critical ? critical_bit : std::byte{};
        const auto length = payload_header_size + payload.body.size();
        detail::store_be(out, offset + 2, static_cast<std::uint16_t>(length));
        std::ranges::copy(payload.body, out.data() + offset + payload_header_size);
        offset += length;
    }
}

void wire::write_header(std::span<std::byte> out, const header& fields)
{
    detail::store_be(out, 0, fields.initiator_spi);
    detail::store_be(out, 8, fields.responder_spi);
    out[17] = std::byte{0x20};
    out[18] = static_cast<std::byte>(fields.exchange);
    out[19] = (fields.initiator ? initiator_bit : std::byte{}) | (fields.response ? response_bit : std::byte{});
    detail::store_be(out, 20, fields.message_id);
    detail::store_be(out, 24, static_cast<std::uint32_t>(out.size()));
}

std::expected<std::vector<std::byte>, error> encode(const header& fields, std::span<const payload_view> payloads)
{
    if (!wire::valid_header(fields))
    {
        return std::unexpected(error{error_code::invalid_header});
    }
    auto length = wire::measure(payloads, fields.response, false);
    if (!length)
    {
        return std::unexpected(length.error());
    }
    if (*length > max_message_size - header_size)
    {
        return std::unexpected(error{error_code::invalid_chain});
    }
    const auto size = header_size + *length;
    std::vector<std::byte> out(size);
    wire::write_header(out, fields);
    wire::write(out[16], std::span(out).subspan(header_size), payloads);
    return out;
}

std::optional<nat_t_datagram> classify_nat_t(std::span<const std::byte> datagram) noexcept
{
    if (datagram.size() == 1 && datagram.front() == std::byte{0xff})
    {
        return nat_t_datagram{nat_t_kind::keepalive, {}};
    }
    if (datagram.size() < 4 || datagram.size() > max_message_size)
    {
        return std::nullopt;
    }
    const auto spi = detail::load_be<std::uint32_t>(datagram, 0);
    if (spi == 0)
    {
        const auto ike = datagram.subspan(4);
        if (valid_envelope(ike) && (ike[17] & std::byte{0xf0}) == std::byte{0x20})
        {
            return nat_t_datagram{nat_t_kind::ike, ike};
        }
    }
    else if (datagram.size() >= 12 && datagram.size() % 4 == 0)
    {
        // At least SPI, sequence number and a word containing the ESP trailer.
        return nat_t_datagram{nat_t_kind::esp, datagram, spi};
    }
    return std::nullopt;
}
} // namespace tau::vpn::ikev2
