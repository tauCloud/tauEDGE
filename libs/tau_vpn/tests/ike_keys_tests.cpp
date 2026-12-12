#include <algorithm>
#include <charconv>
#include <stdexcept>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <tau/vpn/esp.hpp>
#include <tau/vpn/ike_keys.hpp>

namespace
{
using namespace tau::vpn::ikev2;

std::vector<std::byte> hex(std::string_view text)
{
    std::vector<std::byte> result;
    while (!text.empty())
    {
        std::uint8_t value = 0;
        if (text.size() < 2 || std::from_chars(text.data(), text.data() + 2, value, 16).ptr != text.data() + 2)
        {
            throw std::invalid_argument("bad test vector");
        }
        result.push_back(static_cast<std::byte>(value));
        text.remove_prefix(2);
    }
    return result;
}

TEST_CASE("IKEv2 keys: NIST ACVP SHA2-256 IKE and first Child SA key streams")
{
    // NIST ACVP-Server IKEv2Tests.cs, "IKEv2 SHA2-256" at c719d09. Compare prefixes of the published
    // DKM and DKMChildSA, split according to RFC 5282 and RFC 4106 for 128-bit AES-GCM.
    const auto ni =
        hex("0a58fea9c1d4fee2e74e1aad6fb02dd5f318eb127465a112be8dc3c04d5dba62eae708f9dc1b2362"
            "afd6ba4bda3cf5000f4979fbcbadbcfda9291593829c4e905c21db0c2ee15175ce77a8a0dadf25c7"
            "f175bc53fd91b636a9b3c50b203de9b9d6dc463dcb4048f101e26498ceaed3afbcd931394a7e0993"
            "92dfff82e5d6fa85c2e8a8ab90ad363a66795dc32798847e405acd87988140f973058917273a6b0b"
            "afb962c75e2b1a21e79c08beeb82168bf8b4b57f3dce867bf7862a7b8acbc21be838021913daf643"
            "40c055ed17aaf7b6e1d0ca33ae890ddbdb83f4e615aad5e3bff58c3db70bac81a0dfbabe5391fc62"
            "bca4659e22a0741e01d8d06e67d9bb41");
    const auto nr =
        hex("e4fdfa68df6171d9eaff8b7b5ad31e7c6098d259f3397c9854cbefe7449b0864c1df16ddece8b265"
            "67560f8d59182a44c19149c2d0d72606a160021ade3d23c7c6936c91a4b6bec37adf38cfc84b851c"
            "68dcee06f81306f63abbefc07e231e3058c49437a557df617eac01663593d2a3e594699284c0a35e"
            "ae6931492ccb2a43db72a600a3899205d681d2b76b1280e456339bb10e0c584aecfdae31c77a4c40"
            "dbcb345f782ac32835d4c220c1e97254ded6a40075dd717b00b69c86a49e801773026536ae02d58a"
            "649827f1ba67610ee936dffd11c9d5a9156631916a0a0046ec0ba42f56f2a18de83d5d71a985b0cc"
            "9eec2c06b3d907ca58454419f374069d");
    const auto dh = hex("9d469de41b4739c7dd01f19aa94f17e48150ae9dbede94832142db19");
    auto nonce_pair = ni;
    nonce_pair.insert(nonce_pair.end(), nr.begin(), nr.end());
    const auto seed = pace::crypto::hmac(pace::crypto::hash::sha256, nonce_pair, dh);
    CHECK(std::ranges::equal(seed, hex("eec13ac67c2e072abb684ab4e7b6ce3e7f400af8b96bed48e113497ed337f8d4")));
    const auto keys = derive_ike_keys(aes_gcm_16::aes_128, {ni, nr, 0xc8de93111750e409ULL, 0x32d51b33508997faULL, dh});
    CHECK(std::ranges::equal(keys.sk_d, hex("bc83518f63b762874ac57947cdfae33a8d9724df0b83ee4b6df38c23fc2ad829")));
    CHECK(std::ranges::equal(keys.sk_ei, hex("f4d70b5a68dd1f5a52416f09758638aedf919c09")));
    CHECK(std::ranges::equal(keys.sk_er, hex("a17c5298cdb703bb75b1005cba0109739aaa4efd")));
    CHECK(std::ranges::equal(keys.sk_pi, hex("2fe7534c95ad05e546e4419931270eddcab68ac1589d7fde47f5b9e8d5b614cb")));
    CHECK(std::ranges::equal(keys.sk_pr, hex("24ec3caf515497a9e99ee6f1b318ff153b539ef071dcaff9b41945dcb780700d")));
    const auto child = derive_first_child_keys(aes_gcm_16::aes_128, keys.sk_d, ni, nr);
    CHECK(std::ranges::equal(child.initiator_to_responder, hex("c725012285d56e53244a9baaaf95abfca543708d")));
    CHECK(std::ranges::equal(child.responder_to_initiator, hex("333a3f3a86ba660e00edd4d489bcd631819fda04")));
}

TEST_CASE("IKEv2 keys: AES-256-GCM preserves a leading zero and crosses PRF block boundaries")
{
    // Independently calculated by iterating Python hmac.digest(..., "sha256") per RFC 7296 section 2.13.
    const auto ni = hex("000102030405060708090a0b0c0d0e0f");
    const auto nr = hex("101112131415161718191a1b1c1d1e1f20");
    const auto dh = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto keys = derive_ike_keys(aes_gcm_16::aes_256, {ni, nr, 0x0102030405060708ULL, 0x191a1b1c1d1e1f20ULL, dh});
    CHECK(std::ranges::equal(keys.sk_d, hex("a3afea3c72e9d5fc724d36f88ddd9bac65f68fb7c43dc907634be16f7dd75ee0")));
    CHECK(
        std::ranges::equal(keys.sk_ei, hex("497ecc4aa4a6dd1bfd26aafbf9fb516a66c6f2ef74a2441fc337ba84192133f9a81a21a6"))
    );
    CHECK(
        std::ranges::equal(keys.sk_er, hex("e90163e78ac07357ffdaa4fe69e5443743c73225b5fa7f64236da0887930c91dd1d42cb3"))
    );
    CHECK(std::ranges::equal(keys.sk_pi, hex("86ce892cf2731c5dbc7dd8099c1bdb1bee9b9dc752046fcdb88f0724f2b9bbc6")));
    CHECK(std::ranges::equal(keys.sk_pr, hex("afb832c6052807b49bf874c35f5777c892515a94aac8e9a889f172be2df120be")));
    const auto child = derive_first_child_keys(aes_gcm_16::aes_256, keys.sk_d, ni, nr);
    CHECK(
        std::ranges::equal(
            child.initiator_to_responder,
            hex("2430cd654f7edae2531c0863531cdaf54d307174f623775b622e53b5f4b8359d52e14b4b")
        )
    );
    CHECK(
        std::ranges::equal(
            child.responder_to_initiator,
            hex("3067f21b762dff3584e0c9871fb7421f3c2f97d51c5542aa792f197377eb8e2e1d7455bd")
        )
    );

    // Only the matching direction can authenticate the packet. No handshake is performed in this test.
    tau::vpn::esp::outbound_sa outbound(0x10203040, child.initiator_to_responder);
    tau::vpn::esp::inbound_sa inbound(0x10203040, child.initiator_to_responder);
    tau::vpn::esp::inbound_sa other(0x10203040, child.responder_to_initiator);
    const auto packet = outbound.seal(hex("01020304"), 17);
    REQUIRE(packet);
    CHECK_FALSE(other.open(*packet));
    const auto clear = inbound.open(*packet);
    REQUIRE(clear);
    CHECK(clear->payload == hex("01020304"));
}

TEST_CASE("IKEv2 keys: reject unsupported algorithms, absent SPIs and invalid key or nonce lengths")
{
    constexpr auto aes = aes_gcm_16::aes_128;
    constexpr auto invalid = static_cast<aes_gcm_16>(192);
    const std::vector<std::byte> bytes(32, std::byte{1});
    const initial_exchange valid{bytes, bytes, 1, 2, bytes};
    CHECK_THROWS_AS((void)derive_ike_keys(invalid, valid), std::invalid_argument);
    CHECK_THROWS_AS((void)derive_first_child_keys(invalid, bytes, bytes, bytes), std::invalid_argument);
    CHECK_THROWS_AS((void)derive_ike_keys(aes, {bytes, bytes, 0, 2, bytes}), std::invalid_argument);
    CHECK_THROWS_AS((void)derive_ike_keys(aes, {bytes, bytes, 1, 0, bytes}), std::invalid_argument);
    for (const auto size : {0, 15, 257})
    {
        const std::vector<std::byte> nonce(static_cast<std::size_t>(size));
        CHECK_THROWS_AS((void)derive_ike_keys(aes, {nonce, bytes, 1, 2, bytes}), std::invalid_argument);
        CHECK_THROWS_AS((void)derive_ike_keys(aes, {bytes, nonce, 1, 2, bytes}), std::invalid_argument);
        CHECK_THROWS_AS((void)derive_first_child_keys(aes, bytes, nonce, bytes), std::invalid_argument);
        CHECK_THROWS_AS((void)derive_first_child_keys(aes, bytes, bytes, nonce), std::invalid_argument);
    }
    for (const auto size : {0, 31, 33})
    {
        const std::vector<std::byte> sk_d(static_cast<std::size_t>(size));
        CHECK_THROWS_AS((void)derive_first_child_keys(aes, sk_d, bytes, bytes), std::invalid_argument);
    }
    for (const auto& dh :
         {std::vector<std::byte>{},
          std::vector<std::byte>(32),
          std::vector<std::byte>(15, std::byte{1}),
          std::vector<std::byte>(1025, std::byte{1})})
    {
        CHECK_THROWS_AS((void)derive_ike_keys(aes, {bytes, bytes, 1, 2, dh}), std::invalid_argument);
    }
}
} // namespace
