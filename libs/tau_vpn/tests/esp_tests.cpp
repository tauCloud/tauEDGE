#include <algorithm>
#include <charconv>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <type_traits>

#include <doctest/doctest.h>
#include <tau/vpn/esp.hpp>

using namespace tau::vpn::esp;

namespace
{
constexpr std::uint32_t spi = 0x12345678;

std::vector<std::byte> hex(std::string_view digits)
{
    std::vector<std::byte> bytes;
    while (!digits.empty())
    {
        std::uint8_t value = 0;
        if (digits.size() < 2 || std::from_chars(digits.data(), digits.data() + 2, value, 16).ptr != digits.data() + 2)
        {
            throw std::invalid_argument("bad test vector");
        }
        bytes.push_back(static_cast<std::byte>(value));
        digits.remove_prefix(2);
    }
    return bytes;
}

const auto keymat = hex("000102030405060708090a0b0c0d0e0f10111213");
static_assert(!std::is_copy_constructible_v<outbound_sa>);
static_assert(!std::is_copy_constructible_v<inbound_sa>);
} // namespace

TEST_CASE("ESP AES-GCM-16 opens independent IPsec vectors with arbitrary explicit IVs")
{
    // draft-mcgrew-gcm-test-01 section 4, second and third ESP packets (non-ESN).
    SUBCASE("AES-128, unpadded")
    {
        inbound_sa sa(0xa5f8, hex("feffe9928665731c6d6a8f9467308308cafebabe"));
        const auto packet =
            hex("0000a5f80000000afacedbaddecaf888deb22cd9b07c72c16e3a65beeb8df304"
                "a5a5897d33ae530f1ba76d5d114d2a5c3de81827c10e9a4f51330d0eec416642"
                "cfbb85a5b47e48a4ec3b9ba95d918bd183b70d3aa8bc6ee4c309e9d85a41ad4a");
        const auto result = sa.open(packet);
        REQUIRE(result);
        CHECK(result->next_header == 1);
        CHECK(
            result->payload
            == hex(
                "4500003e698f000080114dccc0a80102c0a801010a980035002a2343b2d00100"
                "0001000000000000037369700963796265726369747902646b0000010001"
            )
        );
    }
    SUBCASE("AES-256, padded")
    {
        inbound_sa sa(0x4a2cbfe3, hex("abbccddef00112233445566778899aababbccddef00112233445566778899aab11223344"));
        const auto packet =
            hex("4a2cbfe3000000020102030405060708ff425c9b724599df7a3bcd510194e00d"
                "6a78107f1b0b1cbf06efae9d65a5d763748a637985771d347f0545659f14e99d"
                "ef842d8eb335f4eecfdbf831824b4c4915956c96");
        const auto result = sa.open(packet);
        REQUIRE(result);
        CHECK(result->next_header == 1);
        CHECK(
            result->payload
            == hex(
                "4500003069a6400080062690c0a801029389155e0a9e008b2dc57ee000000000"
                "7002400020bf0000020405b401010402"
            )
        );
    }
}

TEST_CASE("ESP AES-GCM seal matches CryptoKit and rejects authenticated malformed trailers")
{
    // Independent CryptoKit AES.GCM vectors, AAD = SPI || seq, nonce = 10111213 || uint64_be(seq).
    const auto expected = hex("12345678000000010000000000000001a0ab3a4fba162c1213d393156c3717e9631be13016685c93");
    outbound_sa sender(spi, keymat);
    const auto packet = sender.seal(hex("feedc0de"), 4);
    REQUIRE(packet);
    CHECK(*packet == expected);
    inbound_sa receiver(spi, keymat);
    CHECK(receiver.open(expected));
    // Plaintexts feedc0de09020204 (incorrect padding), feedc0de01020704 (oversized padding).
    CHECK_FALSE(receiver.open(hex("1234567800000002000000000000000286d8009acaef0dd49fbad111ed0db92694aa64e9dea2bd18")));
    CHECK_FALSE(receiver.open(hex("12345678000000030000000000000003913fdd8e3f16f184e351e4bdd7685aded0a0d5b002cce603")));
    // Sequence zero is forbidden even with a valid tag and trailer.
    CHECK_FALSE(receiver.open(hex("123456780000000000000000000000009f6bb8ec4a6270aceffdc499d4a72c5b683bab93bb6d51a4")));
}

TEST_CASE("ESP failed authentication cannot consume a sequence or advance the window")
{
    outbound_sa sender(spi, keymat);
    inbound_sa receiver(spi, keymat);
    const auto packet = sender.seal(hex("60123456"), 41);
    REQUIRE(packet);
    for (std::size_t i = 0; i < packet->size(); ++i)
    {
        auto forged = *packet;
        forged[i] ^= std::byte{0x80};
        CHECK_FALSE(receiver.open(forged));
        CHECK_FALSE(receiver.open(std::span(*packet).first(i)));
    }
    auto wrong_salt = keymat;
    wrong_salt.back() ^= std::byte{1};
    CHECK_FALSE(inbound_sa(spi, wrong_salt).open(*packet));
    CHECK_FALSE(inbound_sa(spi + 1, keymat).open(*packet));
    const auto result = receiver.open(*packet);
    REQUIRE(result);
    CHECK(result->next_header == 41);
    CHECK(result->payload == hex("60123456"));
    CHECK_FALSE(receiver.open(*packet));
}

TEST_CASE("ESP replay window admits reordered packets once and evicts the exact lower boundary")
{
    const std::vector<std::byte> key(36, std::byte{0x33});
    outbound_sa sender(spi, key);
    inbound_sa receiver(spi, key);
    std::vector<std::vector<std::byte>> packets;
    for (std::size_t i = 0; i < 2 * replay_window + 1; ++i)
    {
        const auto packet = sender.seal(std::vector<std::byte>(i + 1), 4);
        REQUIRE(packet);
        packets.push_back(*packet);
    }
    CHECK(receiver.open(packets[replay_window]));
    CHECK_FALSE(receiver.open(packets[0]));
    CHECK(receiver.open(packets[1]));
    CHECK_FALSE(receiver.open(packets[1]));
    CHECK(receiver.open(packets[replay_window - 1]));
    CHECK(receiver.open(packets[2 * replay_window])); // Forward gap exactly 64.
    CHECK_FALSE(receiver.open(packets[replay_window]));
    CHECK(receiver.open(packets[replay_window + 1]));
    CHECK_FALSE(receiver.open(packets[replay_window + 1]));
}

TEST_CASE("ESP limits SA inputs, packet size and sequence numbers without wrapping")
{
    CHECK_THROWS_AS(outbound_sa(0, keymat), std::invalid_argument);
    CHECK_THROWS_AS(inbound_sa(255, keymat), std::invalid_argument);
    CHECK_THROWS_AS(inbound_sa(spi, {}), std::invalid_argument);
    CHECK_THROWS_AS(outbound_sa(spi, std::vector<std::byte>(28)), std::invalid_argument);
    outbound_sa sender(spi, keymat, std::numeric_limits<std::uint32_t>::max() - 1);
    inbound_sa receiver(spi, keymat);
    const std::vector<std::byte> largest(65498, std::byte{0x42});
    const auto oversized = sender.seal(std::vector<std::byte>(largest.size() + 1), 4);
    REQUIRE_FALSE(oversized);
    CHECK(oversized.error() == seal_error::packet_too_large);
    const auto packet = sender.seal(largest, 4);
    REQUIRE(packet);
    REQUIRE(packet->size() == 65532);
    CHECK(std::ranges::equal(std::span(*packet).subspan(4, 12), hex("ffffffff00000000ffffffff")));
    const auto result = receiver.open(*packet);
    REQUIRE(result);
    CHECK(result->payload == largest);
    CHECK_FALSE(receiver.open(std::vector<std::byte>(max_packet_size + 1)));
    for (int i = 0; i < 2; ++i)
    {
        const auto exhausted = sender.seal({}, 59);
        REQUIRE_FALSE(exhausted);
        CHECK(exhausted.error() == seal_error::rekey_required);
    }
}

TEST_CASE("ESP discards dummy packets and round trips all padding widths")
{
    const std::vector<std::byte> key(36, std::byte{0x44});
    outbound_sa sender(spi, key);
    inbound_sa receiver(spi, key);
    const auto dummy = sender.seal({}, 59);
    REQUIRE(dummy);
    CHECK_FALSE(receiver.open(*dummy));
    for (std::size_t size = 20; size < 24; ++size)
    {
        const std::vector<std::byte> bytes(size, std::byte{0x45});
        const auto packet = sender.seal(bytes, 4);
        REQUIRE(packet);
        CHECK(packet->size() % 4 == 0);
        const auto result = receiver.open(*packet);
        REQUIRE(result);
        CHECK(result->payload == bytes);
    }
}
