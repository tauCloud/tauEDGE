#include <algorithm>
#include <array>
#include <utility>

#include <doctest/doctest.h>
#include <tau/vpn/ikev2.hpp>

using namespace tau::vpn::ikev2;

namespace
{
constexpr header init{.initiator_spi = 0x0102030405060708ULL};
constexpr std::array data{std::byte{0x11}, std::byte{0x22}};
constexpr auto extension = static_cast<payload_type>(201);
} // namespace

TEST_CASE("IKEv2 RFC 7634 Appendix B: SK points to an inner Notify and terminates the outer chain")
{
    static constexpr char wire[] = "\xc0\xc1\xc2\xc3\xc4\xc5\xc6\xc7\xd0\xd1\xd2\xd3\xd4\xd5\xd6\xd7"
                                   "\x2e\x20\x25\x00\x00\x00\x00\x09\x00\x00\x00\x45\x29\x00\x00\x29"
                                   "\x10\x11\x12\x13\x14\x15\x16\x17\x61\x03\x94\x70\x1f\x8d\x01\x7f"
                                   "\x7c\x12\x92\x48\x89\x6b\x71\xbf\xe2\x52\x36\xef\xd7\xcd\xc6\x70"
                                   "\x66\x90\x63\x15\xb2";
    const auto packet = std::as_bytes(std::span(wire, sizeof(wire) - 1));
    const auto message = decode(packet);
    REQUIRE(message);
    CHECK(message->header.initiator_spi == 0xc0c1c2c3c4c5c6c7ULL);
    CHECK(message->header.responder_spi == 0xd0d1d2d3d4d5d6d7ULL);
    CHECK(message->header.exchange == exchange_type::informational);
    CHECK_FALSE(message->header.initiator);
    CHECK_FALSE(message->header.response);
    CHECK(message->header.message_id == 9);
    REQUIRE(message->payloads.size() == 1);
    const auto& sk = message->payloads.front();
    CHECK(sk.type == payload_type::encrypted);
    CHECK(sk.inner == payload_type::notify);
    CHECK(sk.body.data() == packet.data() + 32);
    CHECK(sk.body.size() == 37);
    const auto encoded = encode(message->header, message->payloads);
    REQUIRE(encoded);
    CHECK(std::ranges::equal(*encoded, packet));

    auto malformed = *encoded;
    malformed[31] = std::byte{40}; // SK ends before the enclosing message.
    CHECK_FALSE(decode(malformed));
    CHECK_FALSE(encode(message->header, std::array{sk, sk}));
    malformed[31] = std::byte{41};
    malformed[28] = std::byte{46}; // Nested SK.
    CHECK_FALSE(decode(malformed));
}

TEST_CASE("IKEv2 retains optional extensions, rejects unknown critical payloads and clears reserved fields")
{
    const std::array chain{
        payload_view{payload_type::sa, data, true},
        payload_view{extension, {}},
        payload_view{payload_type::nonce, data}
    };
    auto wire = encode(init, chain);
    REQUIRE(wire);
    REQUIRE(wire->size() == 44);
    CHECK((*wire)[16] == std::byte{33});
    CHECK((*wire)[19] == std::byte{8});
    CHECK((*wire)[28] == std::byte{201});
    CHECK((*wire)[29] == std::byte{0x80});
    CHECK((*wire)[34] == std::byte{40});
    auto modified = *wire;
    modified[17] = std::byte{0x2f};
    modified[19] = std::byte{0xdf};
    modified[35] = std::byte{0x7f};
    const auto decoded = decode(modified);
    REQUIRE(decoded);
    REQUIRE(decoded->payloads.size() == 3);
    CHECK(decoded->payloads[0].critical);
    CHECK(decoded->payloads[1].type == extension);
    CHECK(decoded->payloads[2].type == payload_type::nonce);
    CHECK(std::ranges::equal(decoded->payloads[2].body, data));
    const auto normalized = encode(decoded->header, decoded->payloads);
    REQUIRE(normalized);
    CHECK(*normalized == *wire);
    modified[35] = std::byte{0x80};
    const auto rejected = decode(modified);
    REQUIRE_FALSE(rejected);
    CHECK(rejected.error().code == error_code::unsupported_critical_payload);
    CHECK(rejected.error().type == extension);
    CHECK_FALSE(encode(init, std::array{payload_view{extension, data, true}}));

    auto response = init;
    response.initiator = false;
    response.response = true;
    CHECK_FALSE(encode(response, chain));
    const auto cookie = encode(response, std::array{payload_view{payload_type::notify, data}});
    REQUIRE(cookie);
    CHECK((*cookie)[19] == std::byte{0x20});
    CHECK(decode(*cookie));
}

TEST_CASE("IKEv2 rejects truncation, inconsistent lengths, invalid SA_INIT headers and trailing bytes")
{
    const auto wire = encode(init, std::array{payload_view{payload_type::sa, data}});
    REQUIRE(wire);
    for (std::size_t size = 0; size < wire->size(); ++size)
    {
        CHECK_FALSE(decode(std::span(*wire).first(size)));
    }
    for (const auto& [offset, value] : std::array<std::pair<int, int>, 11>{
             {{8, 1}, {16, 0}, {17, 0x10}, {18, 0}, {19, 0}, {23, 1}, {27, 33}, {28, 40}, {31, 3}, {31, 5}, {31, 7}}
         })
    {
        auto bad = *wire;
        bad[static_cast<std::size_t>(offset)] = static_cast<std::byte>(value);
        CHECK_FALSE(decode(bad));
    }
    auto zero_spi = *wire;
    std::fill_n(zero_spi.begin(), 8, std::byte{});
    CHECK_FALSE(decode(zero_spi));
    CHECK_FALSE(encode(header{}, {}));
    CHECK_FALSE(encode(init, std::array{payload_view{payload_type::none, {}}}));
}

TEST_CASE("IKEv2 enforces both byte and payload count limits on input and output")
{
    std::vector<payload_view> payloads(max_payloads, payload_view{payload_type::notify, {}});
    auto wire = encode(init, payloads);
    REQUIRE(wire);
    REQUIRE(decode(*wire));
    payloads.push_back(payloads.front());
    CHECK_FALSE(encode(init, payloads));
    (*wire)[wire->size() - 4] = std::byte{41};
    wire->insert(wire->end(), {std::byte{}, std::byte{}, std::byte{}, std::byte{4}});
    (*wire)[27] = static_cast<std::byte>(wire->size() & 0xff);
    const auto too_many = decode(*wire);
    REQUIRE_FALSE(too_many);
    CHECK(too_many.error().code == error_code::too_many_payloads);

    std::vector<std::byte> body(max_message_size - header_size - 4);
    const auto largest = encode(init, std::array{payload_view{payload_type::cert, body}});
    REQUIRE(largest);
    CHECK(largest->size() == max_message_size);
    CHECK(decode(*largest));
    body.push_back(std::byte{});
    CHECK_FALSE(encode(init, std::array{payload_view{payload_type::cert, body}}));
    CHECK_FALSE(decode(std::vector<std::byte>(max_message_size + 1)));
}

TEST_CASE("NAT-T port 4500 recognizes keepalives, strips only IKE markers and preserves ESP")
{
    CHECK_FALSE(classify_nat_t({}));
    CHECK_FALSE(classify_nat_t(std::array{std::byte{0xfe}}));
    const auto keepalive = classify_nat_t(std::array{std::byte{0xff}});
    REQUIRE(keepalive);
    CHECK(keepalive->kind == nat_t_kind::keepalive);
    CHECK(keepalive->packet.empty());
    std::vector<std::byte> datagram(4);
    CHECK_FALSE(classify_nat_t(datagram));
    const auto message = encode(init, std::array{payload_view{payload_type::nonce, data}});
    REQUIRE(message);
    datagram.insert(datagram.end(), message->begin(), message->end());
    const auto ike = classify_nat_t(datagram);
    REQUIRE(ike);
    CHECK(ike->kind == nat_t_kind::ike);
    CHECK(std::ranges::equal(ike->packet, *message));
    datagram.pop_back();
    CHECK_FALSE(classify_nat_t(datagram));
    datagram.resize(36);
    datagram[0] = std::byte{0xff};
    const auto esp = classify_nat_t(datagram);
    REQUIRE(esp);
    CHECK(esp->kind == nat_t_kind::esp);
    CHECK(esp->spi == 0xff000000u);
    CHECK(std::ranges::equal(esp->packet, datagram));
    CHECK_FALSE(classify_nat_t(std::span(datagram).first(8)));
}
