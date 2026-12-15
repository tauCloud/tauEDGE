#include <pace/crypto/key_exchange.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <stdexcept>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <tau/vpn/ike_responder.hpp>
#include <tau/vpn/ike_sk.hpp>

namespace
{
using namespace tau::vpn::ikev2;
using bytes = std::span<const std::byte>;
using packet = std::vector<std::byte>;

packet hex(std::string_view text)
{
    packet result;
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

// The uncompressed ECP points and shared X below come from RFC 5903 section 8.1.
// Python hmac.digest(..., "sha256") and Apple CryptoKit AES.GCM independently produced the wire vectors.
const auto init_request =
    hex("010203040506070800000000000000002120220800000000000000a02200002800000024010100030300000c"
        "01000014800e0080030000080200000500000008040000132800004800130000dad0b65394221cf9b051e1fe"
        "ca5787d098dfe637fc90b9ef945d0c37725811805271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58"
        "389e0577b8990bb300000014000102030405060708090a0b0c0d0e0f");
const auto init_response =
    hex("0102030405060708090a0b0c0d0e0f102120222000000000000000b02200002800000024010100030300000c"
        "01000014800e0080030000080200000500000008040000132800004800130000d12dfb5289c8d4f81208b702"
        "70398c342296970a0bccb74c736fc7554494bf6356fbf3ca366cc23e8157854c13c58d6aac23f046ada30f83"
        "53e74f33039872ab00000024101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f");
const auto psk = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
const auto idi = hex("0b000000636c69656e74");
const auto idr = hex("0b000000736572766572");
const auto child = hex("0000002001030402010203040300000c01000014800e00800000000805000000");
const auto tsi = hex("01000000070000100000ffff0a0000010a000001");
const auto tsr = hex("01000000070000100000ffff0a0000020a000002");
const auto request_wire =
    hex("0102030405060708090a0b0c0d0e0f102e20230800000001000000c3230000a70000000000000001b421f15d"
        "21aecdfeee9bae68240d115b1cbccc624177ddd476c6949c3130b325c9f7beb43fe20006423093d5d6ac7190"
        "9bad4cd7134eecb6a2a419cb2ea71ad10d2b1eb0ccd1772d9406003784f8e5bd45d35435be12cccba6748ca5"
        "ade8d314206336e9063393b2d546249635beea6b3e0b5a53b03d4a628d34256eb23e5cd7ad02a65ca02aeff7"
        "cb72765e568a4df11a96f31c19b38fa508d76d");
const auto response_wire =
    hex("0102030405060708090a0b0c0d0e0f102e20232000000001000000772400005b0000000000000001d1b7ae7d"
        "d12527899b14264c75a0a0a70c14199d9a3cdee87eead0df92d0f88b500ef9d3bfb720b0e7365462d98a983e"
        "a2b9f9eb7726abd73c5bba72b3faff8a6b63c293513433a3fb2631a2b05fe7");
const auto sk_ei = hex("b712fad498bd5331490353d06e2ee2b0c18bb4d1");
const auto sk_er = hex("d7818669b6d017b3b15bcca03d620816151f0e3d");
constexpr std::uint64_t spi_i = 0x0102030405060708ULL;
constexpr std::uint64_t spi_r = 0x090a0b0c0d0e0f10ULL;
constexpr header request_fields{spi_i, spi_r, exchange_type::ike_auth, true, false, 1};
constexpr header response_fields{spi_i, spi_r, exchange_type::ike_auth, false, true, 1};
const psk_peer peer{bytes(idi).subspan(4), bytes(idr).subspan(4), psk};

auto auth_request(bytes id, bytes auth)
{
    return std::array{
        payload_view{payload_type::idi, id},
        payload_view{payload_type::auth, auth},
        payload_view{payload_type::sa, child},
        payload_view{payload_type::tsi, tsi},
        payload_view{payload_type::tsr, tsr},
    };
}

TEST_CASE("IKEv2 PSK: RFC 5903 shared X through bidirectional PSK AUTH and SK wire vectors")
{
    const auto ni = bytes(init_request).last(16);
    const auto nr = bytes(init_response).last(32);
    const auto dh = hex("d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de");
    const auto keys = derive_ike_keys(aes_gcm_16::aes_128, {ni, nr, spi_i, spi_r, dh});
    CHECK(std::ranges::equal(keys.sk_ei, sk_ei));
    CHECK(std::ranges::equal(keys.sk_er, sk_er));
    const signed_octets initiator{init_request, nr, keys.sk_pi, idi};
    const signed_octets responder{init_response, ni, keys.sk_pr, idr};
    const auto expected_i = hex("02000000a71deff34e81475541b98fdaf6bb83fc3727d469b45c35eeb7ce52842ddebc9c");
    const auto expected_r = hex("020000000f1fc93ce9dc5ea8df5256ff8eafc9d702d990f2d6ad13079cb4657644b9e618");
    const auto mac_i = make_psk_auth(psk, initiator);
    const auto mac_r = make_psk_auth(psk, responder);
    CHECK(std::ranges::equal(mac_i, expected_i));
    CHECK(std::ranges::equal(mac_r, expected_r));
    CHECK(verify_psk_auth(psk, initiator, expected_i));
    CHECK(verify_psk_auth(psk, responder, expected_r));
    CHECK_FALSE(verify_psk_auth(psk, responder, expected_i));
    auto wrong_psk = psk;
    wrong_psk.back() ^= std::byte{1};
    CHECK_FALSE(verify_psk_auth(wrong_psk, initiator, expected_i));

    const auto request = sk_sender(keys.sk_ei).seal(request_fields, auth_request(idi, mac_i));
    REQUIRE(request);
    CHECK(*request == request_wire);
    const auto notify = hex("0000000e");
    const std::array response{
        payload_view{payload_type::idr, idr},
        payload_view{payload_type::auth, mac_r},
        payload_view{payload_type::notify, notify}
    };
    const auto reply = sk_sender(keys.sk_er).seal(response_fields, response);
    REQUIRE(reply);
    CHECK(*reply == response_wire);
    const auto decoded = open_sk(sk_ei, request_wire);
    REQUIRE(decoded);
    REQUIRE(decoded->view().payloads.size() == 5);
    CHECK(std::ranges::equal(decoded->view().payloads[1].body, expected_i));

    auto altered = init_request;
    altered[19] ^= std::byte{1}; // Ignored reserved bit changes the original SignedOctets.
    CHECK_FALSE(verify_psk_auth(psk, {altered, nr, keys.sk_pi, idi}, expected_i));
    CHECK_FALSE(verify_psk_auth(psk, {init_request, ni, keys.sk_pi, idi}, expected_i));
    CHECK_FALSE(verify_psk_auth(psk, {init_request, nr, keys.sk_pi, idr}, expected_i));
    CHECK_FALSE(verify_psk_auth(psk, initiator, bytes(expected_i).first(35)));
    auto changed = expected_i;
    changed[0] = std::byte{1};
    CHECK_FALSE(verify_psk_auth(psk, initiator, changed));
    CHECK_THROWS_AS((void)make_psk_auth(bytes(psk).first(31), initiator), std::invalid_argument);
    CHECK_THROWS_AS((void)make_psk_auth(psk, {request_wire, nr, keys.sk_pi, idi}), std::invalid_argument);
    CHECK_THROWS_AS((void)make_psk_auth(psk, {init_request, nr, keys.sk_pi, {}}), std::invalid_argument);
}

TEST_CASE("IKEv2 SK: authenticate all bytes, handle arbitrary padding, reject malformed authenticated chains")
{
    const auto padded =
        hex("0102030405060708090a0b0c0d0e0f102e202320000000010000007a2400005e0000000000000002fd96feee"
            "6e845fef683e462ac9c020979f098ec4654699fe815c148a11425fe3ecd43de6a2945abf8c6410565a1350ba"
            "28eab9566295bea8d0b401cd9c92dbd42f900047bfd46d8fc053144cc3823f10470f");
    const auto decoded = open_sk(sk_er, padded);
    REQUIRE(decoded);
    REQUIRE(decoded->view().payloads.size() == 3);
    CHECK(std::ranges::equal(decoded->view().payloads[0].body, idr));
    CHECK_FALSE(open_sk(sk_ei, padded));
    for (std::size_t i = 0; i < padded.size(); ++i)
    {
        auto changed = padded;
        changed[i] ^= std::byte{1};
        CHECK_FALSE(open_sk(sk_er, changed));
        CHECK_FALSE(open_sk(sk_er, bytes(padded).first(i)));
    }
    // Each of these has a valid independent GCM tag.
    CHECK_FALSE(open_sk(
        sk_er,
        hex("0102030405060708090a0b0c0d0e0f102e20232000000001000000390000001d0000000000000003c48850a8"
            "7881e058b6864a803b4ba74970")
    ));
    CHECK_FALSE(open_sk(
        sk_er,
        hex("0102030405060708090a0b0c0d0e0f102e202320000000010000003d2300002100000000000000048f714d4c"
            "eee2001bc4954d565fe01baf2eb84d4d3a")
    ));
    CHECK_FALSE(open_sk(
        sk_er,
        hex("0102030405060708090a0b0c0d0e0f102e20232000000001000000422300002600000000000000055747e1e7"
            "77de15f88e7439e152f32d4254d85a66d985b03bb67f")
    ));
    CHECK_THROWS_AS((void)sk_sender(bytes(sk_er).first(16)), std::invalid_argument);
    CHECK_THROWS_AS((void)open_sk({}, padded), std::invalid_argument);

    sk_sender sender(sk_er);
    CHECK_FALSE(sender.seal({spi_i, 0}, {}));
    CHECK_FALSE(sender.seal(response_fields, std::array{payload_view{payload_type::encrypted, idr}}));
    const header probe{spi_i, spi_r, exchange_type::informational, false, true, 2};
    const auto first = sender.seal(probe, {});
    const auto second = sender.seal(probe, {});
    REQUIRE(first);
    REQUIRE(second);
    CHECK(first->size() == 57);
    CHECK((*first)[39] == std::byte{1});
    CHECK((*second)[39] == std::byte{2});
    const auto empty = open_sk(sk_er, *first);
    REQUIRE(empty);
    CHECK(empty->view().payloads.empty());
    packet large(max_message_size - 57 - 4);
    const auto maximum = sender.seal(probe, std::array{payload_view{payload_type::vendor_id, large}});
    REQUIRE(maximum);
    CHECK(maximum->size() == max_message_size);
    CHECK(open_sk(sk_er, *maximum));
    large.push_back(std::byte{});
    CHECK_FALSE(sender.seal(probe, std::array{payload_view{payload_type::vendor_id, large}}));
}

TEST_CASE("IKEv2 responder: choose one complete proposal, verify alternatives and canonicalize its reply")
{
    const auto decoded = decode(init_request).value();
    auto select = [&](bytes offer, bytes expected)
    {
        auto inner = decoded.payloads;
        inner.front().body = offer;
        psk_responder responder(aes_gcm_16::aes_128, spi_r, peer);
        const auto request = encode(decoded.header, inner).value();
        auto reply = responder.respond_init(request);
        if (expected.empty())
        {
            CHECK_FALSE(reply);
            return;
        }
        REQUIRE(reply);
        auto result = decode(reply->packet);
        REQUIRE(result);
        CHECK(std::ranges::equal(result->payloads.front().body, expected));
        auto retry = responder.respond_init(request);
        REQUIRE(retry);
        CHECK(retry->retransmission);
        CHECK(std::ranges::equal(reply->packet, retry->packet));
    };

    const auto selected = hex("00000024020100030300000c01000014800e008003000008020000050000000804000013");
    // The first proposal only offers AES-256. The second reverses transform order,
    // offers two PRFs and two key lengths, and sets reserved bits in the matching PRF.
    const auto choices =
        hex("02000024010100030300000c01000014800e010003000008020000050000000804000013"
            "00000038020100050300000804000013030000080200000603ff000802ff0005"
            "0300000c01000014800e01000000000c01000014800e0080");
    select(choices, selected);
    const auto none = hex("0000002c010100040300000c01000014800e0080030000080200000503000008030000000000000804000013");
    select(none, none);
    auto separate_integrity = none;
    separate_integrity[35] = std::byte{12};
    select(separate_integrity, {});

    auto mixed = choices;
    mixed[36 + 8 + 7] = std::byte{20}; // Only the wrong-width proposal has group 19.
    select(mixed, {});
    auto first = choices;
    first[18] = std::byte{};
    first[19] = std::byte{128};
    select(first, decoded.payloads[0].body);
    for (auto i : {36U, 39U, 40U, 43U, 44U, 47U, 71U})
    {
        auto bad = first;
        bad[i] ^= std::byte{1};
        select(bad, {}); // A valid first proposal must not hide malformed trailing structures.
    }
    auto truncated = first;
    truncated.pop_back();
    select(truncated, {});
    auto unknown = choices;
    unknown[36 + 8 + 8 + 4] = std::byte{42};
    select(unknown, {});
}

TEST_CASE("IKEv2 responder: reject invalid settings, proposals, groups, nonces and an off-curve peer")
{
    constexpr auto aes = aes_gcm_16::aes_128;
    CHECK_THROWS_AS((void)psk_responder(aes, 0, peer), std::invalid_argument);
    CHECK_THROWS_AS((void)psk_responder(aes, spi_r, {peer.initiator_id, {}, psk}), std::invalid_argument);
    CHECK_THROWS_AS((void)psk_responder(aes, spi_r, {peer.initiator_id, peer.responder_id, {}}), std::invalid_argument);
    CHECK_THROWS_AS((void)psk_responder(static_cast<aes_gcm_16>(192), spi_r, peer), std::invalid_argument);
    psk_responder server(aes, spi_r, peer);
    CHECK_FALSE(server.respond_auth(request_wire));
    CHECK_FALSE(server.respond_init(init_response));
    CHECK_FALSE(server.respond_init(request_wire));
    for (const auto i : {32U, 35U, 36U, 37U, 38U, 39U, 40U, 43U, 44U, 47U, 48U, 49U, 51U, 52U, 59U, 60U, 67U, 73U})
    {
        auto bad = init_request;
        bad[i] ^= std::byte{1};
        CHECK_FALSE(server.respond_init(bad));
    }
    auto invalid = init_request;
    std::fill_n(invalid.begin() + 76, 64, std::byte{});
    CHECK_FALSE(server.respond_init(invalid));

    const auto decoded = decode(init_request);
    REQUIRE(decoded);
    for (const auto size : {15U, 257U})
    {
        packet nonce(size);
        auto payloads = decoded->payloads;
        payloads.back().body = nonce;
        CHECK_FALSE(server.respond_init(encode(decoded->header, payloads).value()));
    }
    auto duplicate = decoded->payloads;
    duplicate.push_back(duplicate.back());
    CHECK_FALSE(server.respond_init(encode(decoded->header, duplicate).value()));
    auto valid = init_request;
    valid[33] = std::byte{1}; // Proposal reserved octet.
    const auto reply = server.respond_init(valid);
    REQUIRE(reply);
    CHECK(reply->packet[33] == std::byte{});
    CHECK_FALSE(server.respond_init(init_request));
}

TEST_CASE("IKEv2 responder: match KE to one offered group and prove the shared secret with AUTH")
{
    for (unsigned group : {14U, 19U, 20U, 31U})
    {
        CAPTURE(group);
        using namespace pace::crypto;
        auto init = decode(init_request).value();
        packet proposal(init.payloads[0].body.begin(), init.payloads[0].body.end());
        packet ke{std::byte{}, static_cast<std::byte>(group), std::byte{}, std::byte{}};
        std::optional<ike_key_exchange> client;
        std::array<std::byte, 32> scalar{};
        if (group == 31)
        {
            random_bytes(scalar);
            auto pub = x25519_public(scalar);
            ke.insert(ke.end(), pub.begin(), pub.end());
        }
        else
        {
            client.emplace(static_cast<ike_group>(group));
            auto pub = client->offer();
            ke.insert(ke.end(), pub.begin(), pub.end());
        }
        init.payloads[0].body = proposal;
        init.payloads[1].body = ke;
        psk_responder server(aes_gcm_16::aes_128, spi_r, peer);
        proposal.back() = group == 19 ? std::byte{20} : std::byte{19};
        CHECK_FALSE(server.respond_init(encode(init.header, init.payloads).value()));
        proposal.back() = static_cast<std::byte>(group);
        init.payloads[1].body = bytes(ke).first(ke.size() - 1);
        CHECK_FALSE(server.respond_init(encode(init.header, init.payloads).value()));
        init.payloads[1].body = ke;
        packet invalid(ke.size());
        invalid[1] = proposal.back();
        if (group != 19)
        {
            init.payloads[1].body = invalid;
            CHECK_FALSE(server.respond_init(encode(init.header, init.payloads).value()));
            init.payloads[1].body = ke;
        }
        const auto request = encode(init.header, init.payloads).value();
        const auto reply = server.respond_init(request);
        REQUIRE(reply);
        const auto response = decode(reply->packet).value();
        REQUIRE(std::ranges::equal(response.payloads[0].body, proposal));
        const auto offer = response.payloads[1].body;
        REQUIRE(offer.size() == ke.size());
        REQUIRE(offer[1] == proposal.back());
        const auto shared = client ? client->finish(offer.subspan(4)) : x25519_shared(scalar, offer.last<32>());
        const auto nr = response.payloads[2].body;
        const auto keys = derive_ike_keys(aes_gcm_16::aes_128, {init.payloads[2].body, nr, spi_i, spi_r, shared});
        const auto auth = make_psk_auth(psk, {request, nr, keys.sk_pi, idi});
        sk_sender sender(keys.sk_ei);
        const auto proof = sender.seal(request_fields, auth_request(idi, auth)).value();
        const auto result = server.respond_auth(proof);
        REQUIRE(result);
        CHECK(open_sk(keys.sk_er, result->packet));
    }
}

void exercise_handshake(aes_gcm_16 aes)
{
    pace::crypto::ike_key_exchange client(pace::crypto::ike_group::ecp256);
    auto request = init_request;
    if (aes == aes_gcm_16::aes_256)
    {
        request[50] = std::byte{1};
        request[51] = std::byte{};
    }
    request[19] |= std::byte{1}; // The original reserved bits have to survive in the AUTH transcript.
    std::ranges::copy(client.offer(), request.begin() + 76);
    psk_responder server(aes, spi_r, peer);
    const auto reply = server.respond_init(request);
    REQUIRE(reply);
    CHECK_FALSE(reply->retransmission);
    const auto repeated = server.respond_init(request);
    REQUIRE(repeated);
    CHECK(repeated->retransmission);
    CHECK(std::ranges::equal(repeated->packet, reply->packet));
    auto changed = request;
    changed.back() ^= std::byte{1};
    CHECK_FALSE(server.respond_init(changed));

    const auto response = decode(reply->packet);
    REQUIRE(response);
    CHECK(response->header.response);
    CHECK_FALSE(response->header.initiator);
    CHECK(response->header.responder_spi == spi_r);
    CHECK(response->header.initiator_spi == spi_i);
    REQUIRE(response->payloads.size() == 3);
    CHECK(std::ranges::equal(response->payloads[0].body, bytes(request).subspan(32, 36)));
    REQUIRE(response->payloads[1].body.size() == 68);
    CHECK(std::ranges::equal(response->payloads[1].body.first(4), hex("00130000")));
    const auto shared = client.finish(response->payloads[1].body.subspan(4));
    const auto ni = bytes(request).last(16);
    const auto nr = response->payloads[2].body;
    REQUIRE(nr.size() == 32);
    const auto keys = derive_ike_keys(aes, {ni, nr, spi_i, spi_r, shared});
    sk_sender client_sender(keys.sk_ei);
    const auto auth = make_psk_auth(psk, {request, nr, keys.sk_pi, idi});
    const auto inner = auth_request(idi, auth);
    const auto valid = client_sender.seal(request_fields, inner).value();

    SUBCASE("an authenticated SK with the wrong peer proof consumes the attempt")
    {
        const auto wrong = make_psk_auth(psk, {changed, nr, keys.sk_pi, idi});
        const auto invalid = client_sender.seal(request_fields, auth_request(idi, wrong)).value();
        CHECK_FALSE(server.respond_auth(invalid));
        CHECK_FALSE(server.respond_auth(valid));
    }
    SUBCASE("a valid SK cannot replace the pre-shared key")
    {
        auto wrong_psk = psk;
        wrong_psk.back() ^= std::byte{1};
        const auto wrong = make_psk_auth(wrong_psk, {request, nr, keys.sk_pi, idi});
        CHECK_FALSE(server.respond_auth(client_sender.seal(request_fields, auth_request(idi, wrong)).value()));
        CHECK_FALSE(server.respond_auth(valid));
    }
    SUBCASE("even a correct proof cannot authenticate a different pinned identity")
    {
        const auto wrong = make_psk_auth(psk, {request, nr, keys.sk_pi, idr});
        CHECK_FALSE(server.respond_auth(client_sender.seal(request_fields, auth_request(idr, wrong)).value()));
    }
    SUBCASE("a duplicate identity cannot replace a mandatory payload")
    {
        auto ambiguous = inner;
        ambiguous.back() = ambiguous.front();
        CHECK_FALSE(server.respond_auth(client_sender.seal(request_fields, ambiguous).value()));
    }
    SUBCASE("authenticate once, then cache the denial")
    {
        for (const auto fields :
             {header{spi_i, spi_r + 1, exchange_type::ike_auth, true, false, 1},
              header{spi_i + 1, spi_r, exchange_type::ike_auth, true, false, 1},
              header{spi_i, spi_r, exchange_type::ike_auth, true, false, 2},
              header{spi_i, spi_r, exchange_type::informational, true, false, 1},
              response_fields})
        {
            CHECK_FALSE(server.respond_auth(client_sender.seal(fields, inner).value()));
        }
        auto forged = valid;
        forged.back() ^= std::byte{1};
        CHECK_FALSE(server.respond_auth(forged));
        const auto result = server.respond_auth(valid);
        REQUIRE(result);
        CHECK_FALSE(result->retransmission);
        const auto clear = open_sk(keys.sk_er, result->packet);
        REQUIRE(clear);
        const auto& message = clear->view();
        CHECK(message.header.response);
        CHECK_FALSE(message.header.initiator);
        CHECK(message.header.message_id == 1);
        REQUIRE(message.payloads.size() == 3);
        CHECK(message.payloads[0].type == payload_type::idr);
        CHECK(std::ranges::equal(message.payloads[0].body, idr));
        CHECK(message.payloads[1].type == payload_type::auth);
        CHECK(verify_psk_auth(psk, {reply->packet, ni, keys.sk_pr, idr}, message.payloads[1].body));
        CHECK_FALSE(server.has_child());
        CHECK(message.payloads[2].type == payload_type::notify);
        CHECK(std::ranges::equal(message.payloads[2].body, hex("0000000e")));
        const auto retry = server.respond_auth(valid);
        REQUIRE(retry);
        CHECK(retry->retransmission);
        CHECK(std::ranges::equal(retry->packet, result->packet));
        CHECK_FALSE(server.respond_auth(client_sender.seal(request_fields, inner).value()));
        CHECK_FALSE(server.respond_auth(forged));
    }
}

TEST_CASE("IKEv2 responder: fresh ECP exchange, pinned PSK identity, Child SA denial and exact retransmissions")
{
    SUBCASE("AES-128")
    {
        exercise_handshake(aes_gcm_16::aes_128);
    }
    SUBCASE("AES-256")
    {
        exercise_handshake(aes_gcm_16::aes_256);
    }
}

const first_child_policy ipv4_policy{aes_gcm_16::aes_128, 0x01020304, 0xa0b0c0d0, hex("0a000001"), hex("0a000002")};
const first_child_policy ipv6_policy{
    aes_gcm_16::aes_256,
    0x01020304,
    0xa0b0c0d0,
    hex("20010db8000000000000000000000001"),
    hex("20010db8000000000000000000000002")
};
const auto from_initiator = hex("4500002000024000401126c90a0000010a00000213881389000cdce874657374");
const auto from_responder = hex("4500002000024000401126c90a0000020a00000113881389000cdce874657374");

struct initiator_state
{
    packet request;
    bytes response;
    ike_keys keys;

    bytes ni() const
    {
        return bytes(request).last(16);
    }

    bytes nr() const
    {
        return response.last(32);
    }
};

initiator_state start_exchange(psk_responder& server)
{
    pace::crypto::ike_key_exchange client(pace::crypto::ike_group::ecp256);
    auto request = init_request;
    std::ranges::copy(client.offer(), request.begin() + 76);
    const auto response = server.respond_init(request).value().packet;
    const auto shared = client.finish(response.subspan(76, 64));
    auto keys =
        derive_ike_keys(aes_gcm_16::aes_128, {bytes(request).last(16), response.last(32), spi_i, spi_r, shared});
    return {std::move(request), response, std::move(keys)};
}

TEST_CASE("IKEv2 and ESP: ChaCha20-Poly1305 and AES-CBC with mandatory HMAC-SHA-256-128")
{
    for (auto suite :
         {cipher_suite::chacha20_poly1305, cipher_suite::aes_cbc_128_sha256, cipher_suite::aes_cbc_256_sha256})
    {
        CAPTURE(static_cast<unsigned>(suite));
        const bool wide = suite == cipher_suite::aes_cbc_256_sha256;
        auto proposal =
            is_cbc(suite)
                ? hex("0000002c010100040300000c0100000c800e00800300000802000005030000080300000c0000000804000013")
                : hex("0000002001010003030000080100001c03000008020000050000000804000013");
        auto esp = is_cbc(suite)
                       ? hex("0000002801030403010203040300000c0100000c800e0080030000080300000c0000000805000000")
                       : hex("0000001c0103040201020304030000080100001c0000000805000000");
        if (wide)
        {
            proposal[18] = esp[22] = std::byte{1};
            proposal[19] = esp[23] = std::byte{};
        }
        auto policy = ipv4_policy;
        policy.cipher = suite;
        psk_responder server(suite, spi_r, peer, policy);
        auto init = decode(init_request).value();
        pace::crypto::ike_key_exchange client(pace::crypto::ike_group::ecp256);
        auto ke = client.offer();
        ke.insert(ke.begin(), 4, std::byte{});
        ke[1] = std::byte{19};
        init.payloads[1].body = ke;
        auto invalid = proposal;
        if (is_cbc(suite))
        {
            invalid[35] = std::byte{}; // NONE instead of the required integrity transform.
        }
        else
        {
            invalid.assign(init.payloads[0].body.begin(), init.payloads[0].body.end());
            invalid[15] = std::byte{28}; // ChaCha must not carry a key length attribute.
        }
        init.payloads[0].body = invalid;
        CHECK_FALSE(server.respond_init(encode(init.header, init.payloads).value()));
        init.payloads[0].body = proposal;
        const auto request = encode(init.header, init.payloads).value();
        const auto reply = server.respond_init(request);
        REQUIRE(reply);
        const auto response = decode(reply->packet).value();
        CHECK(std::ranges::equal(response.payloads[0].body, proposal));
        const auto shared = client.finish(response.payloads[1].body.subspan(4));
        const auto ni = init.payloads[2].body;
        const auto nr = response.payloads[2].body;
        const auto keys = derive_ike_keys(suite, {ni, nr, spi_i, spi_r, shared});
        const auto auth = make_psk_auth(psk, {request, nr, keys.sk_pi, idi});
        sk_sender sender(keys.sk_ei, suite);
        auto inner = auth_request(idi, auth);
        inner[2].body = esp;
        inner[3].body = tsi;
        inner[4].body = tsr;
        const auto proof = sender.seal(request_fields, inner).value();
        for (std::size_t i : {32U, 48U, static_cast<unsigned>(proof.size() - 1)})
        {
            auto tampered = proof;
            tampered[i] ^= std::byte{1};
            CHECK_FALSE(open_sk(keys.sk_ei, tampered, suite));
        }
        if (is_cbc(suite))
        {
            const auto again = sender.seal(request_fields, inner).value();
            CHECK_FALSE(std::ranges::equal(bytes(proof).subspan(32, 16), bytes(again).subspan(32, 16)));
            auto mac = pace::crypto::hmac(
                pace::crypto::hash::sha256,
                bytes(keys.sk_ei).last(32),
                bytes(proof).first(proof.size() - 16)
            );
            CHECK(std::ranges::equal(bytes(mac).first(16), bytes(proof).last(16)));
        }
        else
        {
            CHECK_FALSE(open_sk(keys.sk_ei, proof, cipher_suite::aes_256));
        }
        const auto result = server.respond_auth(proof);
        REQUIRE(result);
        REQUIRE(server.has_child());
        REQUIRE(open_sk(keys.sk_er, result->packet, suite));
        const auto child_keys = derive_first_child_keys(suite, keys.sk_d, ni, nr);
        tau::vpn::esp::outbound_sa send(policy.responder_spi, child_keys.initiator_to_responder, 0, suite);
        tau::vpn::esp::inbound_sa receive(policy.initiator_spi, child_keys.responder_to_initiator, suite);
        const auto inbound = send.seal(from_initiator, 4).value();
        auto forged = inbound;
        forged[8] ^= std::byte{1};
        CHECK_FALSE(server.open_ip(forged));
        CHECK(server.open_ip(inbound).value() == from_initiator);
        CHECK_FALSE(server.open_ip(inbound));
        const auto outbound = server.seal_ip(from_responder).value();
        CHECK(receive.open(outbound).value().payload == from_responder);
    }
}

TEST_CASE("IKEv2 Child SA: require explicit algorithm, non-reserved SPIs and two exact unicast hosts")
{
    constexpr auto aes = aes_gcm_16::aes_128;
    for (const auto& ip :
         {packet{},
          hex("0a0000"),
          hex("00000000"),
          hex("7f000001"),
          hex("e0000001"),
          ipv4_policy.responder_ip,
          ipv6_policy.initiator_ip})
    {
        auto bad = ipv4_policy;
        bad.initiator_ip = ip;
        CHECK_THROWS_AS((void)psk_responder(aes, spi_r, peer, bad), std::invalid_argument);
    }
    for (const auto& ip :
         {packet(16),
          hex("00000000000000000000000000000001"),
          hex("ff020000000000000000000000000001"),
          hex("00000000000000000000ffff0a000001")})
    {
        auto bad = ipv6_policy;
        bad.responder_ip = ip;
        CHECK_THROWS_AS((void)psk_responder(aes, spi_r, peer, bad), std::invalid_argument);
    }
    auto bad = ipv4_policy;
    bad.initiator_spi = 255;
    CHECK_THROWS_AS((void)psk_responder(aes, spi_r, peer, bad), std::invalid_argument);
    bad = ipv4_policy;
    bad.responder_spi = 0;
    CHECK_THROWS_AS((void)psk_responder(aes, spi_r, peer, bad), std::invalid_argument);
    bad = ipv4_policy;
    bad.cipher = static_cast<aes_gcm_16>(192);
    CHECK_THROWS_AS((void)psk_responder(aes, spi_r, peer, bad), std::invalid_argument);
}

TEST_CASE("IKEv2 Child SA: failed authentication never installs the configured pair")
{
    psk_responder server(aes_gcm_16::aes_128, spi_r, peer, ipv4_policy);
    const auto client = start_exchange(server);
    auto proof = make_psk_auth(psk, {client.request, client.nr(), client.keys.sk_pi, idi});
    proof.data()[4] ^= std::byte{1};
    const auto request = sk_sender(client.keys.sk_ei).seal(request_fields, auth_request(idi, proof)).value();
    CHECK_FALSE(server.respond_auth(request));
    CHECK_FALSE(server.has_child());
    CHECK_FALSE(server.seal_ip(from_responder));
    CHECK_FALSE(server.open_ip(request));
}

void check_rejection(bytes proposal, bytes source, bytes destination, bytes expected_notify)
{
    psk_responder server(aes_gcm_16::aes_128, spi_r, peer, ipv4_policy);
    const auto client = start_exchange(server);
    const auto proof = make_psk_auth(psk, {client.request, client.nr(), client.keys.sk_pi, idi});
    auto inner = auth_request(idi, proof);
    inner[2].body = proposal;
    inner[3].body = source;
    inner[4].body = destination;
    sk_sender sender(client.keys.sk_ei);
    const auto request = sender.seal(request_fields, inner).value();
    const auto response = server.respond_auth(request);
    REQUIRE(response);
    const auto clear = open_sk(client.keys.sk_er, response->packet);
    REQUIRE(clear);
    const auto& payloads = clear->view().payloads;
    REQUIRE(payloads.size() == 3);
    CHECK(payloads[2].type == payload_type::notify);
    CHECK(std::ranges::equal(payloads[2].body, expected_notify));
    CHECK_FALSE(server.has_child());
    CHECK_FALSE(server.respond_auth(sender.seal(request_fields, auth_request(idi, proof)).value()));
    CHECK_FALSE(server.has_child());
}

TEST_CASE("IKEv2 pair route: negotiate only the two adjacent hosts without loosening ESP checks")
{
    auto policy = ipv4_policy;
    policy.pair_route = true;
    auto invalid = policy;
    invalid.responder_ip.back() = std::byte{3};
    CHECK_THROWS_AS(psk_responder(aes_gcm_16::aes_128, spi_r, peer, invalid), std::invalid_argument);
    const auto cp = hex("0100000000010000");
    const auto any = hex("01000000070000100000ffff00000000ffffffff");
    const auto pair = hex("01000000070000100000ffff0a0000010a000002");
    for (const bool offered : {false, true})
    {
        psk_responder server(aes_gcm_16::aes_128, spi_r, peer, policy);
        const auto client = start_exchange(server);
        const auto proof = make_psk_auth(psk, {client.request, client.nr(), client.keys.sk_pi, idi});
        const std::array inner{
            payload_view{payload_type::idi, idi},
            payload_view{payload_type::auth, proof},
            payload_view{payload_type::sa, child},
            payload_view{payload_type::tsi, any},
            payload_view{payload_type::tsr, offered ? any : tsr},
            payload_view{payload_type::configuration, cp}
        };
        const auto response = server.respond_auth(sk_sender(client.keys.sk_ei).seal(request_fields, inner).value());
        REQUIRE(response);
        const auto clear = open_sk(client.keys.sk_er, response->packet);
        REQUIRE(clear);
        const auto& fields = clear->view().payloads;
        if (!offered)
        {
            CHECK_FALSE(server.has_child());
            REQUIRE(fields.size() == 3);
            CHECK(std::ranges::equal(fields.back().body, hex("00000026")));
            continue;
        }
        REQUIRE(server.has_child());
        REQUIRE(fields.size() == 6);
        CHECK(std::ranges::equal(fields[4].body, tsi));
        CHECK(std::ranges::equal(fields[5].body, pair));
        const auto keys = derive_first_child_keys(policy.cipher, client.keys.sk_d, client.ni(), client.nr());
        tau::vpn::esp::outbound_sa send(policy.responder_spi, keys.initiator_to_responder);
        auto self = from_initiator;
        self[19] = std::byte{1};
        self[11] = std::byte{0xca}; // Recompute the checksum after changing the destination.
        CHECK_FALSE(server.open_ip(send.seal(self, 4).value()));
        CHECK(server.open_ip(send.seal(from_initiator, 4).value()) == from_initiator);
        const auto rekey = server.request_child_rekey(0x10203040);
        const auto decoded = open_sk(client.keys.sk_er, rekey);
        REQUIRE(decoded);
        REQUIRE(decoded->view().payloads.size() == 5);
        CHECK(std::ranges::equal(decoded->view().payloads[3].body, pair));
    }
}

TEST_CASE("IKEv2 configuration: accept one trailing CFG_REQUEST and reject duplicate requests")
{
    const auto cp = hex("0100000000010000");
    for (const bool duplicate : {false, true})
    {
        psk_responder server(aes_gcm_16::aes_128, spi_r, peer, ipv4_policy);
        const auto client = start_exchange(server);
        const auto proof = make_psk_auth(psk, {client.request, client.nr(), client.keys.sk_pi, idi});
        std::vector<payload_view> inner{
            {payload_type::idi, idi},
            {payload_type::auth, proof},
            {payload_type::sa, child},
            {payload_type::tsi, tsi},
            {payload_type::tsr, tsr},
            {payload_type::configuration, cp}
        };
        if (duplicate)
        {
            inner.insert(inner.begin() + 2, payload_view{payload_type::configuration, cp});
        }
        const auto response = server.respond_auth(sk_sender(client.keys.sk_ei).seal(request_fields, inner).value());
        if (duplicate)
        {
            CHECK_FALSE(response);
            CHECK_FALSE(server.has_child());
            continue;
        }
        REQUIRE(response);
        const auto clear = open_sk(client.keys.sk_er, response->packet);
        REQUIRE(clear);
        const auto& fields = clear->view().payloads;
        REQUIRE(fields.size() == 6);
        CHECK(fields[2].type == payload_type::configuration);
        CHECK(std::ranges::equal(fields[2].body, hex("02000000000100040a000001")));
        CHECK(server.has_child());
    }
}

TEST_CASE("IKEv2 configuration: an address request cannot expand a host pair or accept a malformed range")
{
    const auto request = hex("0100000000010000");
    const auto no_address = hex("00000024");
    const auto bad_range = hex("00000026");
    const auto reject = [&](bytes cp, bytes source, bytes expected)
    {
        psk_responder server(aes_gcm_16::aes_128, spi_r, peer, ipv4_policy);
        const auto client = start_exchange(server);
        const auto proof = make_psk_auth(psk, {client.request, client.nr(), client.keys.sk_pi, idi});
        const std::array inner{
            payload_view{payload_type::idi, idi},
            payload_view{payload_type::auth, proof},
            payload_view{payload_type::configuration, cp},
            payload_view{payload_type::sa, child},
            payload_view{payload_type::tsi, source},
            payload_view{payload_type::tsr, tsr}
        };
        const auto response = server.respond_auth(sk_sender(client.keys.sk_ei).seal(request_fields, inner).value());
        REQUIRE(response);
        const auto clear = open_sk(client.keys.sk_er, response->packet);
        REQUIRE(clear);
        const auto& p = clear->view().payloads;
        REQUIRE(p.size() == 3);
        CHECK(p[2].type == payload_type::notify);
        CHECK(std::ranges::equal(p[2].body, expected));
        CHECK_FALSE(server.has_child());
    };
    for (const auto& malformed :
         {hex(""),
          hex("0200000000010000"),
          hex("0100000000080000"),
          hex("0100000000010001ff"),
          hex("01000000000100000003ffff")})
    {
        reject(malformed, tsi, no_address);
    }
    reject(request, tsr, bad_range);
    auto extra = tsi;
    extra[0] = std::byte{2};
    reject(request, extra, bad_range);
    extra.insert(extra.end(), tsr.begin() + 4, tsr.end());
    extra[23] = std::byte{15};
    reject(request, extra, bad_range);
}

TEST_CASE("IKEv2 Child SA: reject a different SPI, transform, ESN, range, port or address family")
{
    const auto no_proposal = hex("0000000e");
    const auto unacceptable = hex("00000026");
    for (const auto offset : {0U, 3U, 4U, 5U, 6U, 7U, 8U, 12U, 15U, 16U, 19U, 20U, 21U, 22U, 23U, 24U, 27U, 28U, 31U})
    {
        auto invalid = child;
        invalid[offset] ^= std::byte{1};
        check_rejection(invalid, tsi, tsr, no_proposal);
    }
    check_rejection({}, tsi, tsr, no_proposal);
    check_rejection(child, tsr, tsi, unacceptable);
    for (const auto offset : {0U, 4U, 5U, 7U, 9U, 11U, 12U, 19U})
    {
        auto invalid = tsi;
        invalid[offset] ^= std::byte{1};
        check_rejection(child, invalid, tsr, unacceptable);
    }
    auto extra = tsr;
    extra[0] = std::byte{2};
    extra.insert(extra.end(), tsi.begin() + 4, tsi.end());
    check_rejection(child, tsi, extra, unacceptable);
    check_rejection(child, tsi, {}, unacceptable);
}

void exercise_child(bool ipv6)
{
    const auto& policy = ipv6 ? ipv6_policy : ipv4_policy;
    const auto input = ipv6 ? hex("60000000000c114020010db800000000000000000000000120010db80000000000000000000000021388"
                                  "1389000c957674657374")
                            : from_initiator;
    const auto output = ipv6 ? hex("60000000000c114020010db800000000000000000000000220010db8000000000000000000000001138"
                                   "81389000c957674657374")
                             : from_responder;
    const std::uint8_t protocol = ipv6 ? 41 : 4;
    const auto source =
        ipv6 ? hex("01000000080000280000ffff20010db800000000000000000000000120010db8000000000000000000000001") : tsi;
    const auto destination =
        ipv6 ? hex("01000000080000280000ffff20010db800000000000000000000000220010db8000000000000000000000002") : tsr;
    const auto proposal = ipv6 ? hex("0000002001030402010203040300000c01000014800e01000000000805000000") : child;
    const auto selected = ipv6 ? hex("0000002001030402a0b0c0d00300000c01000014800e01000000000805000000")
                               : hex("0000002001030402a0b0c0d00300000c01000014800e00800000000805000000");
    psk_responder server(aes_gcm_16::aes_128, spi_r, peer, policy);
    const auto client = start_exchange(server);
    REQUIRE_FALSE(server.has_child());
    CHECK(server.seal_ip(output).error() == child_send_error::not_established);
    const auto proof = make_psk_auth(psk, {client.request, client.nr(), client.keys.sk_pi, idi});
    auto inner = auth_request(idi, proof);
    inner[2].body = proposal;
    inner[3].body = source;
    inner[4].body = destination;
    sk_sender sender(client.keys.sk_ei);
    const auto request = sender.seal(request_fields, inner).value();
    const auto response = server.respond_auth(request);
    REQUIRE(response);
    REQUIRE_FALSE(response->retransmission);
    REQUIRE(server.has_child());
    const auto clear = open_sk(client.keys.sk_er, response->packet);
    REQUIRE(clear);
    const auto& payloads = clear->view().payloads;
    REQUIRE(payloads.size() == 5);
    CHECK(payloads[0].type == payload_type::idr);
    CHECK(std::ranges::equal(payloads[0].body, idr));
    CHECK(payloads[1].type == payload_type::auth);
    REQUIRE(verify_psk_auth(psk, {client.response, client.ni(), client.keys.sk_pr, idr}, payloads[1].body));
    CHECK(payloads[2].type == payload_type::sa);
    CHECK(std::ranges::equal(payloads[2].body, selected));
    CHECK(payloads[3].type == payload_type::tsi);
    CHECK(std::ranges::equal(payloads[3].body, source));
    CHECK(payloads[4].type == payload_type::tsr);
    CHECK(std::ranges::equal(payloads[4].body, destination));

    const auto keys = derive_first_child_keys(policy.cipher, client.keys.sk_d, client.ni(), client.nr());
    tau::vpn::esp::outbound_sa send(policy.responder_spi, keys.initiator_to_responder);
    tau::vpn::esp::inbound_sa receive(policy.initiator_spi, keys.responder_to_initiator);
    const auto inbound = send.seal(input, protocol).value();
    auto forged = inbound;
    forged.back() ^= std::byte{1};
    CHECK_FALSE(server.open_ip(forged));
    CHECK(server.open_ip(inbound).value() == input);
    CHECK_FALSE(server.open_ip(send.seal(output, protocol).value()));
    CHECK_FALSE(server.open_ip(send.seal(input, ipv6 ? 4 : 41).value()));
    CHECK_FALSE(server.open_ip(send.seal({}, protocol).value()));
    if (!ipv6)
    {
        // Each unauthorized inner datagram has a valid IPv4 header checksum and a valid ESP tag.
        for (const auto& invalid :
             {hex("4500002000024000401126c70a0000030a00000213881389000cdce674657374"),
              hex("4500002000024000401126c80a0000010a00000313881389000cdce774657374"),
              hex("4500002000022000401146c90a0000010a00000213881389000cdce874657374")})
        {
            CHECK_FALSE(server.open_ip(send.seal(invalid, protocol).value()));
        }
    }
    else
    {
        auto unauthorized = input;
        unauthorized[23] = std::byte{3};
        CHECK_FALSE(server.open_ip(send.seal(unauthorized, protocol).value()));
        auto fragment = input;
        fragment[6] = std::byte{44};
        CHECK_FALSE(server.open_ip(send.seal(fragment, protocol).value()));
    }
    auto malformed = output;
    malformed[ipv6 ? 4U : 10U] ^= std::byte{1};
    CHECK_FALSE(server.seal_ip(malformed));
    CHECK_FALSE(server.seal_ip(bytes(output).first(output.size() - 1)));
    CHECK_FALSE(server.seal_ip({}));
    CHECK(server.seal_ip(input).error() == child_send_error::invalid_packet);
    const auto outbound = server.seal_ip(output).value();
    CHECK(outbound[7] == std::byte{1});
    const auto decoded = receive.open(outbound);
    REQUIRE(decoded);
    CHECK(decoded->next_header == protocol);
    CHECK(decoded->payload == output);

    const auto repeated = server.respond_auth(request);
    REQUIRE(repeated);
    CHECK(repeated->retransmission);
    CHECK(std::ranges::equal(repeated->packet, response->packet));
    CHECK_FALSE(server.respond_auth(sender.seal(request_fields, inner).value()));
    CHECK_FALSE(server.open_ip(inbound)); // The cache hit must not reset the inbound replay window.
    CHECK(server.open_ip(send.seal(input, protocol).value()).value() == input);
    const auto next = server.seal_ip(output).value();
    CHECK(next[7] == std::byte{2});
    CHECK(receive.open(next).value().payload == output);
}

TEST_CASE("IKEv2 Child SA: exact tunnel selectors, directional keys, authenticated IP and no reinstallation")
{
    SUBCASE("IPv4, AES-128-GCM")
    {
        exercise_child(false);
    }
    SUBCASE("IPv6, AES-256-GCM under an AES-128-GCM IKE SA")
    {
        exercise_child(true);
    }
}

TEST_CASE("IKEv2 NAT detection: real address and port hashes, mismatches and malformed notifications")
{
    // Python hashlib.sha1(SPIi || SPIr || address || port), network byte order.
    const auto ip = hex("7f000001");
    const nat_endpoints endpoints{ip, 4500, ip, 50000};
    const auto source = hex("000040045f41ba22e9dad6fe8c291cd389a937b4b6d119c7");
    const auto destination = hex("000040056d973c77ad15a9662163d2223dfe626c7ad78d2c");
    auto parsed = decode(init_request).value();
    parsed.payloads.push_back({payload_type::notify, source});
    constexpr auto aes = aes_gcm_16::aes_128;
    psk_responder server(aes, spi_r);
    CHECK_FALSE(server.respond_init(encode(parsed.header, parsed.payloads).value(), endpoints));
    parsed.payloads.push_back({payload_type::notify, destination});
    const auto request = encode(parsed.header, parsed.payloads).value();
    auto duplicate = parsed;
    duplicate.payloads.push_back({payload_type::notify, destination});
    CHECK_FALSE(server.respond_init(encode(duplicate.header, duplicate.payloads).value(), endpoints));
    auto short_hash = parsed;
    short_hash.payloads[3].body = bytes(source).first(23);
    CHECK_FALSE(server.respond_init(encode(short_hash.header, short_hash.payloads).value(), endpoints));
    CHECK_FALSE(server.respond_init(request, nat_endpoints{ip, 0, ip, 50000}));
    const auto reply = server.respond_init(request, endpoints);
    REQUIRE(reply);
    REQUIRE(server.nat_detected().has_value());
    CHECK_FALSE(*server.nat_detected());
    const auto response = decode(reply->packet).value();
    REQUIRE(response.payloads.size() == 5);
    CHECK(std::ranges::equal(response.payloads[3].body, hex("000040044f262a5e3cde2c61f5c0db06c8eeaac6375c1bb9")));
    CHECK(std::ranges::equal(response.payloads[4].body, hex("00004005f02b9b02c8c9259010702184fcea800ff63dd82e")));
    const auto repeated = server.respond_init(request);
    REQUIRE(repeated);
    CHECK(std::ranges::equal(reply->packet, repeated->packet));
    psk_responder translated(aes, spi_r);
    REQUIRE(translated.respond_init(request, nat_endpoints{ip, 4500, ip, 50001}));
    CHECK(translated.nat_detected().value());
    psk_responder unknown(aes, spi_r);
    const auto no_endpoints = unknown.respond_init(request);
    REQUIRE(no_endpoints);
    CHECK_FALSE(unknown.nat_detected().has_value());
    CHECK(decode(no_endpoints->packet)->payloads.size() == 3);
}

packet informational(sk_sender& sender, std::uint32_t id, bytes body = {})
{
    const header fields{spi_i, spi_r, exchange_type::informational, true, false, id};
    if (body.empty())
    {
        return sender.seal(fields, {}).value();
    }
    return sender.seal(fields, std::array{payload_view{payload_type::delete_sa, body}}).value();
}

TEST_CASE("IKEv2 Child rekey: authenticate, reject stale SPIs, bound overlap and share control message IDs")
{
    psk_responder server(aes_gcm_16::aes_128, spi_r, peer, ipv4_policy);
    const auto client = start_exchange(server);
    sk_sender sender(client.keys.sk_ei);
    const auto proof = make_psk_auth(psk, {client.request, client.nr(), client.keys.sk_pi, idi});
    REQUIRE(server.respond_auth(sender.seal(request_fields, auth_request(idi, proof)).value()));
    REQUIRE(server.has_child());
    const auto replace = [&](std::uint32_t id, std::string_view source, std::string_view target, int length = 16)
    {
        const auto notify = hex(source);
        auto offer = child;
        std::ranges::copy(hex(target), offer.begin() + 8);
        const packet fresh(length, std::byte{7});
        const std::array payloads{
            payload_view{payload_type::notify, notify},
            payload_view{payload_type::sa, offer},
            payload_view{payload_type::nonce, fresh},
            payload_view{payload_type::tsi, tsi},
            payload_view{payload_type::tsr, tsr}
        };
        return sender.seal({spi_i, spi_r, exchange_type::create_child_sa, true, false, id}, payloads).value();
    };
    constexpr auto old = "0304400901020304";
    constexpr auto next = "0304400905060708";
    constexpr auto local = 0x55667788u;
    CHECK_FALSE(server.respond_rekey(replace(2, old, "05060708", 15), local));
    CHECK_FALSE(server.respond_rekey(replace(2, old, "05060708", 257), local));
    CHECK_FALSE(server.respond_rekey(replace(2, old, "05060708"), 255));
    CHECK_FALSE(server.respond_rekey(replace(3, old, "05060708"), local));
    const auto rejection = [&](const packet& request, std::string_view expected)
    {
        const auto result = server.respond_rekey(request, local);
        REQUIRE(result);
        CHECK(result->event == handshake_event::none);
        const auto response = open_sk(client.keys.sk_er, result->packet);
        REQUIRE(response);
        REQUIRE(response->view().payloads.size() == 1);
        CHECK(response->view().payloads[0].type == payload_type::notify);
        CHECK(std::ranges::equal(response->view().payloads[0].body, hex(expected)));
    };
    rejection(replace(2, next, "05060708"), "0304002c05060708");
    rejection(replace(3, old, "01020304"), "0000000e");
    const auto request = replace(4, old, "05060708");
    const auto accepted = server.respond_rekey(request, local);
    REQUIRE(accepted);
    CHECK(accepted->event == handshake_event::child_rekeyed);
    CHECK_FALSE(server.respond_informational(request));
    const auto repeat = server.respond_rekey(request, local + 1);
    REQUIRE(repeat);
    CHECK(repeat->retransmission);
    CHECK(repeat->event == handshake_event::none);
    CHECK_FALSE(server.respond_informational(informational(sender, 4)));
    const auto busy = replace(5, next, "090a0b0c");
    const auto result = server.respond_rekey(busy, local + 1);
    REQUIRE(result);
    const auto opened = open_sk(client.keys.sk_er, result->packet);
    REQUIRE(opened);
    REQUIRE(opened->view().payloads.size() == 1);
    CHECK(std::ranges::equal(opened->view().payloads[0].body, hex("0000002b")));
    server.retire_previous();
    CHECK_FALSE(server.respond_rekey(request, local + 1));
    const auto second = server.respond_rekey(replace(6, next, "090a0b0c"), local + 1);
    REQUIRE(second);
    CHECK(second->event == handshake_event::child_rekeyed);
    const auto removed = server.respond_informational(informational(sender, 7, hex("0304000105060708")));
    REQUIRE(removed);
    CHECK(removed->event == handshake_event::previous_child_deleted);
    CHECK(server.has_child());
}

TEST_CASE("IKEv2 shared listener: ID hint has no authority, exact binding, dynamic SPI and authenticated control")
{
    psk_responder server(aes_gcm_16::aes_128, spi_r);
    auto policy = ipv4_policy;
    policy.initiator_spi = 0;
    CHECK_FALSE(server.bind_peer(peer, policy));
    const auto client = start_exchange(server);
    sk_sender sender(client.keys.sk_ei);
    const auto proof = make_psk_auth(psk, {client.request, client.nr(), client.keys.sk_pi, idi});
    const auto base = auth_request(idi, proof);
    std::vector<payload_view> inner(base.begin(), base.end());
    inner.insert(inner.begin() + 1, {payload_type::idr, idr});
    const auto auth = sender.seal(request_fields, inner).value();
    CHECK_FALSE(server.respond_informational(informational(sender, 2)));
    CHECK_FALSE(server.respond_auth(auth));
    auto forged = auth;
    forged.back() ^= std::byte{1};
    CHECK_FALSE(server.pending_identity(forged));
    const auto hint = server.pending_identity(auth);
    REQUIRE(hint);
    CHECK(std::ranges::equal(*hint, peer.initiator_id));
    CHECK_FALSE(server.has_child());
    CHECK_FALSE(server.bind_peer({peer.initiator_id, peer.responder_id, {}}, policy));
    REQUIRE(server.bind_peer(peer, policy));
    CHECK_FALSE(server.bind_peer(peer, policy));

    SUBCASE("different authenticated IDi after lookup")
    {
        const auto wrong = make_psk_auth(psk, {client.request, client.nr(), client.keys.sk_pi, idr});
        CHECK_FALSE(server.respond_auth(sender.seal(request_fields, auth_request(idr, wrong)).value()));
        CHECK_FALSE(server.has_child());
    }
    SUBCASE("different requested responder identity")
    {
        inner[1].body = idi;
        CHECK_FALSE(server.respond_auth(sender.seal(request_fields, inner).value()));
        CHECK_FALSE(server.has_child());
    }
    SUBCASE("reserved dynamic SPI rejected")
    {
        auto invalid = child;
        std::fill_n(invalid.begin() + 8, 4, std::byte{});
        inner[3].body = invalid;
        const auto rejection = server.respond_auth(sender.seal(request_fields, inner).value());
        REQUIRE(rejection);
        CHECK_FALSE(server.has_child());
        CHECK(
            std::ranges::equal(
                open_sk(client.keys.sk_er, rejection->packet)->view().payloads.back().body,
                hex("0000000e")
            )
        );
    }
    SUBCASE("DPD, unknown Child SA, ESP delete, IKE delete and tombstone retries")
    {
        const auto accepted = server.respond_auth(auth);
        REQUIRE(accepted);
        REQUIRE(server.has_child());
        CHECK_FALSE(server.pending_identity(auth));
        CHECK(accepted->packet[39] == std::byte{1});
        const auto dpd = informational(sender, 2);
        auto corrupted = dpd;
        corrupted.back() ^= std::byte{1};
        CHECK_FALSE(server.respond_informational(corrupted));
        CHECK_FALSE(server.respond_informational(informational(sender, 3)));
        CHECK_FALSE(server.respond_informational(informational(sender, 2, hex("01000001"))));
        CHECK_FALSE(server.respond_informational(informational(sender, 2, hex("03040002a0b0c0d0"))));
        const auto live = server.respond_informational(dpd);
        REQUIRE(live);
        CHECK(live->event == handshake_event::none);
        CHECK(live->packet[39] == std::byte{2});
        const auto clear = open_sk(client.keys.sk_er, live->packet);
        REQUIRE(clear);
        CHECK(clear->view().header.response);
        CHECK(clear->view().header.message_id == 2);
        CHECK(clear->view().payloads.empty());
        const auto repeated = server.respond_informational(dpd);
        REQUIRE(repeated);
        CHECK(repeated->retransmission);
        CHECK(std::ranges::equal(live->packet, repeated->packet));
        CHECK_FALSE(server.respond_informational(informational(sender, 2)));
        CHECK_FALSE(server.respond_auth(auth));

        const auto unknown = server.respond_informational(informational(sender, 3, hex("03040001a0b0c0d0")));
        REQUIRE(unknown);
        CHECK(unknown->event == handshake_event::none);
        CHECK(open_sk(client.keys.sk_er, unknown->packet)->view().payloads.empty());
        CHECK_FALSE(server.respond_informational(dpd));
        REQUIRE(server.has_child());

        const auto remove = informational(sender, 4, hex("0304000101020304"));
        const auto removed = server.respond_informational(remove);
        REQUIRE(removed);
        CHECK(removed->event == handshake_event::child_deleted);
        CHECK_FALSE(server.has_child());
        CHECK_FALSE(server.seal_ip(from_responder));
        const auto response = open_sk(client.keys.sk_er, removed->packet);
        REQUIRE(response);
        REQUIRE(response->view().payloads.size() == 1);
        CHECK(response->view().payloads[0].type == payload_type::delete_sa);
        CHECK(std::ranges::equal(response->view().payloads[0].body, hex("03040001a0b0c0d0")));
        const auto retry = server.respond_informational(remove);
        REQUIRE(retry);
        CHECK(retry->event == handshake_event::none);
        CHECK(retry->retransmission);
        CHECK(std::ranges::equal(removed->packet, retry->packet));
        CHECK_FALSE(server.respond_auth(auth));

        const auto close = informational(sender, 5, hex("01000000"));
        const auto closed = server.respond_informational(close);
        REQUIRE(closed);
        CHECK(closed->event == handshake_event::ike_deleted);
        CHECK(open_sk(client.keys.sk_er, closed->packet)->view().payloads.empty());
        CHECK_FALSE(server.respond_informational(informational(sender, 6)));
        const auto final = server.respond_informational(close);
        REQUIRE(final);
        CHECK(final->retransmission);
        CHECK(final->event == handshake_event::none);
        CHECK(std::ranges::equal(closed->packet, final->packet));
    }
    SUBCASE("direct IKE deletion retires the active Child SA")
    {
        REQUIRE(server.respond_auth(auth));
        REQUIRE(server.has_child());
        const auto close = informational(sender, 2, hex("01000000"));
        auto altered = close;
        altered[35] ^= std::byte{1};
        CHECK_FALSE(server.respond_informational(altered));
        REQUIRE(server.has_child());
        const auto done = server.respond_informational(close);
        REQUIRE(done);
        CHECK(done->event == handshake_event::ike_deleted);
        CHECK_FALSE(server.has_child());
        CHECK_FALSE(server.respond_auth(auth));
        CHECK_FALSE(server.respond_init(client.request));
    }
}
} // namespace
