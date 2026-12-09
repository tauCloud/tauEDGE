#include <pace/crypto/primitives.hpp>

#include <algorithm>
#include <cstring>
#include <random>
#include <stdexcept>

#include <tau/proxy/hysteria2/salamander.hpp>

namespace tau::proxy::hysteria2
{
namespace
{
std::mt19937_64& salt_generator()
{
    // The reference draws salts from math/rand too: they need to vary, not to be secret.
    thread_local std::mt19937_64 engine{std::random_device{}()};
    return engine;
}
} // namespace

salamander::salamander(std::string_view password)
{
    if (password.size() < min_password_size)
    {
        throw std::invalid_argument("Salamander password must be at least 4 bytes");
    }
    const auto* begin = reinterpret_cast<const std::byte*>(password.data());
    password_.assign(begin, begin + password.size());
}

std::array<std::byte, salamander::key_size> salamander::key(std::span<const std::byte, salt_size> salt) const
{
    // One BLAKE2b-256 per packet over password || salt. PACE 1.0.0 allocates a hash context and returns digests as
    // vectors; an output-span digest would keep the packet path allocation-free (TabNahida/PACE#54).
    pace::crypto::hash_context hash(pace::crypto::hash::blake2b_256);
    hash.update(password_);
    hash.update(salt);
    const auto digest = hash.finish();
    std::array<std::byte, key_size> result{};
    std::copy_n(digest.begin(), key_size, result.begin());
    return result;
}

void salamander::obfuscate(
    std::span<const std::byte> payload,
    std::span<const std::byte, salt_size> salt,
    std::vector<std::byte>& out
) const
{
    const auto mask = key(salt);
    out.resize(salt_size + payload.size());
    std::copy(salt.begin(), salt.end(), out.begin());
    for (std::size_t i = 0; i < payload.size(); ++i)
    {
        out[salt_size + i] = payload[i] ^ mask[i % key_size];
    }
}

void salamander::obfuscate(std::vector<std::byte>& datagram) const
{
    std::array<std::byte, salt_size> salt{};
    const auto random = salt_generator()();
    for (std::size_t i = 0; i < salt_size; ++i)
    {
        salt[i] = static_cast<std::byte>(random >> (8 * i));
    }
    const auto mask = key(salt);
    const auto size = datagram.size();
    datagram.resize(size + salt_size);
    // Shift right by the salt while masking, last byte first, so the payload is read before it is overwritten.
    for (std::size_t i = size; i-- > 0;)
    {
        datagram[salt_size + i] = datagram[i] ^ mask[i % key_size];
    }
    std::copy(salt.begin(), salt.end(), datagram.begin());
}

bool salamander::deobfuscate(std::vector<std::byte>& datagram) const
{
    if (datagram.size() <= salt_size)
    {
        return false;
    }
    std::array<std::byte, salt_size> salt{};
    std::copy_n(datagram.begin(), salt_size, salt.begin());
    const auto mask = key(salt);
    const auto size = datagram.size() - salt_size;
    for (std::size_t i = 0; i < size; ++i)
    {
        datagram[i] = datagram[salt_size + i] ^ mask[i % key_size];
    }
    datagram.resize(size);
    return true;
}

obfuscator::obfuscator(std::string_view password)
    : salamander_(std::make_shared<const salamander>(password))
{
}

bool obfuscator::encode(std::vector<std::byte>& datagram) const
{
    if (salamander_)
    {
        salamander_->obfuscate(datagram);
    }
    return true;
}

bool obfuscator::decode(std::vector<std::byte>& datagram) const
{
    return !salamander_ || salamander_->deobfuscate(datagram);
}
} // namespace tau::proxy::hysteria2
