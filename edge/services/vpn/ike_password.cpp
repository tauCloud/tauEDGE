#include <algorithm>
#include <array>
#include <memory>
#include <stdexcept>
#include <string_view>
#include <utility>

#include <openssl/evp.h>
#include <openssl/provider.h>

#include <edge/services/vpn/ike_password.hpp>
#include <tau/vpn/ike_wire.hpp>

namespace tau::edge::services::vpn
{
namespace
{
namespace ike = tau::vpn::ikev2;
using pace::crypto::secret_buffer;
using tau::vpn::detail::load_be;
using tau::vpn::detail::store_be;
using byte = std::byte;
using bytes = std::span<const byte>;
using packet = std::vector<byte>;

bytes ascii(std::string_view text)
{
    return std::as_bytes(std::span(text));
}

// RFC 2759 and RFC 3079 require legacy algorithms. Never enable the legacy
// provider on the default context used by the rest of the node.
struct legacy_context
{
    std::unique_ptr<OSSL_LIB_CTX, decltype(&OSSL_LIB_CTX_free)> lib{OSSL_LIB_CTX_new(), OSSL_LIB_CTX_free};
    std::unique_ptr<OSSL_PROVIDER, decltype(&OSSL_PROVIDER_unload)> provider{nullptr, OSSL_PROVIDER_unload};
    std::unique_ptr<EVP_MD, decltype(&EVP_MD_free)> md{nullptr, EVP_MD_free};
    std::unique_ptr<EVP_CIPHER, decltype(&EVP_CIPHER_free)> des{nullptr, EVP_CIPHER_free};

    legacy_context()
    {
        if (!lib)
        {
            throw std::bad_alloc();
        }
        provider.reset(OSSL_PROVIDER_load(lib.get(), "legacy"));
        md.reset(EVP_MD_fetch(lib.get(), "MD4", "provider=legacy"));
        des.reset(EVP_CIPHER_fetch(lib.get(), "DES-ECB", "provider=legacy"));
        if (!provider || !md || !des)
        {
            throw std::invalid_argument("EAP-MSCHAPv2 requires the OpenSSL legacy provider");
        }
    }

    secret_buffer digest(bytes data) const
    {
        secret_buffer result(16);
        unsigned length = 0;
        if (EVP_Digest(
                data.data(),
                data.size(),
                reinterpret_cast<unsigned char*>(result.data()),
                &length,
                md.get(),
                nullptr
            ) != 1
            || length != 16)
        {
            throw std::runtime_error("EAP credential provider failed");
        }
        return result;
    }

    bool verify(bytes hash, bytes challenge, bytes response) const
    {
        secret_buffer padded(21), expected(24), key(8);
        std::ranges::fill(std::span(padded), byte{});
        std::ranges::copy(hash, padded.data());
        for (unsigned block = 0; block < 3; ++block)
        {
            // Expand seven bytes into eight DES octets, skipping parity bits.
            std::ranges::fill(std::span(key), byte{});
            for (unsigned bit = 0; bit < 56; ++bit)
            {
                const auto value =
                    (std::to_integer<unsigned>(padded.data()[block * 7 + bit / 8]) >> (7 - bit % 8)) & 1U;
                key.data()[bit / 7] |= static_cast<byte>(value << (7 - bit % 7));
            }
            std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(
                EVP_CIPHER_CTX_new(),
                EVP_CIPHER_CTX_free
            );
            int n = 0;
            if (!ctx
                || EVP_EncryptInit_ex(
                       ctx.get(),
                       des.get(),
                       nullptr,
                       reinterpret_cast<const unsigned char*>(key.data()),
                       nullptr
                   ) != 1
                || EVP_CIPHER_CTX_set_padding(ctx.get(), 0) != 1
                || EVP_EncryptUpdate(
                       ctx.get(),
                       reinterpret_cast<unsigned char*>(expected.data() + block * 8),
                       &n,
                       reinterpret_cast<const unsigned char*>(challenge.data()),
                       8
                   ) != 1
                || n != 8)
            {
                return false;
            }
        }
        return pace::crypto::constant_time_equal(expected, response);
    }
};

secret_buffer sha1(std::initializer_list<bytes> parts)
{
    auto hash = pace::crypto::legacy::sha1_context();
    for (auto part : parts)
    {
        hash.update(part);
    }
    secret_buffer digest(20);
    hash.finish(digest);
    return digest;
}

secret_buffer export_msk(bytes twice, bytes proof)
{
    const auto master = sha1({twice, proof, ascii("This is the MPPE Master Key")});
    std::array<byte, 40> zero{}, pad{};
    pad.fill(byte{0xf2});
    const auto derive = [&](std::string_view label)
    { return sha1({bytes(master).first(16), zero, ascii(label), pad}); };
    auto receive = derive("On the client side, this is the send key; on the server side, it is the receive key.");
    auto send = derive("On the client side, this is the receive key; on the server side, it is the send key.");
    secret_buffer msk(64);
    std::ranges::fill(std::span(msk), byte{});
    std::ranges::copy(bytes(receive).first(16), msk.data());
    std::ranges::copy(bytes(send).first(16), msk.data() + 16);
    return msk;
}

packet request(unsigned id, unsigned opcode, bytes message)
{
    packet out(9 + message.size());
    out[0] = byte{1};
    out[1] = static_cast<byte>(id);
    store_be(out, 2, static_cast<std::uint16_t>(out.size()));
    out[4] = byte{26};
    out[5] = static_cast<byte>(opcode);
    out[6] = byte{1};
    store_be(out, 7, static_cast<std::uint16_t>(out.size() - 5));
    std::ranges::copy(message, out.begin() + 9);
    return out;
}

struct exchange
{
    std::array<byte, 16> challenge{};
    secret_buffer msk;
    unsigned step = 0;

    std::optional<ike::eap_step> process(
        bytes input,
        const legacy_context& crypto,
        bytes hash,
        bytes user,
        bytes server
    )
    {
        const auto stage = step++;
        if (stage == 0 && input.empty())
        {
            pace::crypto::random_bytes(challenge);
            packet message{byte{16}};
            message.insert(message.end(), challenge.begin(), challenge.end());
            message.insert(message.end(), server.begin(), server.end());
            return ike::eap_step{request(1, 1, message), {}};
        }
        if (input.size() < 6 || input[0] != byte{2} || input[1] != static_cast<byte>(stage)
            || load_be<std::uint16_t>(input, 2) != input.size() || input[4] != byte{26})
        {
            return {};
        }
        if (stage == 2 && input.size() == 6 && input[5] == byte{3} && msk.size() == 64)
        {
            return ike::eap_step{{byte{3}, byte{2}, byte{}, byte{4}}, std::move(msk)};
        }
        if (stage != 1 || input.size() != 59 + user.size() || input[5] != byte{2} || input[6] != byte{1}
            || load_be<std::uint16_t>(input, 7) != input.size() - 5 || input[9] != byte{49} || input[58] != byte{}
            || !std::ranges::equal(input.subspan(59), user)
            || !std::ranges::all_of(input.subspan(26, 8), [](auto b) { return b == byte{}; }))
        {
            return {};
        }
        const auto challenge_hash = sha1({input.subspan(10, 16), challenge, user});
        const auto proof = input.subspan(34, 24);
        if (!crypto.verify(hash, bytes(challenge_hash).first(8), proof))
        {
            return {};
        }
        const auto twice = crypto.digest(hash);
        const auto digest = sha1({twice, proof, ascii("Magic server to client signing constant")});
        const auto signature =
            sha1({digest, bytes(challenge_hash).first(8), ascii("Pad to make it do more than one iteration")});
        constexpr std::string_view digits = "0123456789ABCDEF";
        packet message{byte{'S'}, byte{'='}};
        for (auto b : bytes(signature))
        {
            message.push_back(static_cast<byte>(digits[std::to_integer<unsigned>(b) >> 4]));
            message.push_back(static_cast<byte>(digits[std::to_integer<unsigned>(b) & 15]));
        }
        msk = export_msk(twice, proof);
        return ike::eap_step{request(2, 3, message), {}};
    }
};
} // namespace

std::function<ike::eap_method()> password_method(std::string user, std::string server, bytes password)
{
    if (user.empty() || user.size() > 256 || server.empty() || server.size() > 256 || password.size() < 32
        || password.size() > 256
        || !std::ranges::all_of(password, [](auto b) { return b >= byte{0x21} && b <= byte{0x7e}; }))
    {
        throw std::invalid_argument(
            "EAP-MSCHAPv2 requires a device-specific printable ASCII secret of 32 to 256 bytes"
        );
    }
    static const legacy_context provider;
    secret_buffer unicode(password.size() * 2);
    for (std::size_t i = 0; i < password.size(); ++i)
    {
        unicode.data()[2 * i] = password[i];
        unicode.data()[2 * i + 1] = byte{};
    }
    auto hash = std::make_shared<secret_buffer>(provider.digest(unicode));
    return [user = std::move(user), server = std::move(server), hash]
    {
        return [user, server, hash, state = std::make_shared<exchange>()](bytes input)
        { return state->process(input, provider, *hash, ascii(user), ascii(server)); };
    };
}
} // namespace tau::edge::services::vpn
