#pragma once

#include <bit>
#include <concepts>
#include <cstddef>
#include <cstring>
#include <span>

namespace tau::vpn::detail
{
// IKE and ESP both use network order. Callers check the enclosing record before accessing fixed fields.
template <std::unsigned_integral T>
T load_be(std::span<const std::byte> in, std::size_t offset) noexcept
{
    T value;
    std::memcpy(&value, in.data() + offset, sizeof(value));
    if constexpr (std::endian::native == std::endian::little)
    {
        value = std::byteswap(value);
    }
    return value;
}

template <std::unsigned_integral T>
void store_be(std::span<std::byte> out, std::size_t offset, T value) noexcept
{
    if constexpr (std::endian::native == std::endian::little)
    {
        value = std::byteswap(value);
    }
    std::memcpy(out.data() + offset, &value, sizeof(value));
}
} // namespace tau::vpn::detail
