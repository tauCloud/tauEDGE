#include <pace/crypto/primitives.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <stdexcept>
#include <string>
#include <string_view>

#include <doctest/doctest.h>
#include <tau/vpn/wireguard.hpp>

namespace
{
using namespace tau::vpn::wireguard;
using namespace std::chrono_literals;
namespace crypto = pace::crypto;

key fixed(unsigned value)
{
    key result;
    result.fill(static_cast<std::byte>(value));
    return result;
}

const auto alice = fixed(1);
const auto bob = fixed(2);

packet unhex(std::string_view text)
{
    packet result;
    REQUIRE(text.size() % 2 == 0);
    while (!text.empty())
    {
        unsigned value = 0;
        if (std::from_chars(text.data(), text.data() + 2, value, 16).ptr != text.data() + 2)
        {
            throw std::invalid_argument("invalid hexadecimal test vector");
        }
        result.push_back(static_cast<std::byte>(value));
        text.remove_prefix(2);
    }
    return result;
}

// MAC1 needs only the recipient public key. Recompute it so a modified message reaches the Noise checks.
key label(std::string_view prefix, const key& recipient)
{
    crypto::hash_context context(crypto::hash::blake2s_256);
    context.update(std::as_bytes(std::span(prefix)));
    context.update(recipient);
    key result;
    context.finish(result);
    return result;
}

void resign(packet& data, const key& recipient)
{
    const auto mac = crypto::blake2s_mac_128(label("mac1----", recipient), std::span(data).first(data.size() - 32));
    std::ranges::copy(mac, data.end() - 32);
}

packet ipv4()
{
    packet data(23);
    data[0] = std::byte{0x45};
    data[3] = std::byte{23};
    data[20] = std::byte{42};
    return data;
}

void connect(peer& a, peer& b)
{
    const auto reply = b.respond(a.initiate());
    REQUIRE(reply);
    REQUIRE(a.finish(*reply));
    const auto confirm = a.encrypt();
    REQUIRE(confirm);
    REQUIRE(b.decrypt(*confirm));
}

thread_local peer::clock::time_point now{};

peer::clock::time_point read_time() noexcept
{
    return now;
}

TEST_CASE("WireGuard: configuration keys require canonical padded standard Base64")
{
    key decoded{};
    const std::string text = std::string(42, '/') + "8=";
    decode_key(text, decoded);
    CHECK(decoded == fixed(255));
    CHECK_THROWS_AS(decode_key(text.substr(0, 43), decoded), std::invalid_argument);
    CHECK_THROWS_AS(decode_key(std::string(42, '_') + "8=", decoded), std::invalid_argument);
    CHECK_THROWS_AS(decode_key(std::string(42, '/') + "9=", decoded), std::invalid_argument);
    CHECK_THROWS_AS(decode_key(std::string(43, 'A') + "=", decoded), std::invalid_argument);
    CHECK(decoded == fixed(255));
}

TEST_CASE("WireGuard: static key comparison is independent of in-flight handshakes")
{
    peer active(alice, public_key(bob), fixed(3));
    const peer identical(alice, public_key(bob), fixed(3));
    CHECK(active.same_keys(identical));
    (void)active.initiate();
    CHECK(active.same_keys(identical));
    CHECK_FALSE(active.same_keys(peer(fixed(4), public_key(bob), fixed(3))));
    CHECK_FALSE(active.same_keys(peer(alice, public_key(fixed(4)), fixed(3))));
    CHECK_FALSE(active.same_keys(peer(alice, public_key(bob), fixed(4))));
    CHECK_FALSE(active.same_keys(peer(alice, public_key(bob))));
}

TEST_CASE("WireGuard: independent Noise initiation and replay protection")
{
    // Go crypto/ecdh and golang.org/x/crypto v0.59.0. Static keys 01*32 and 02*32, ephemeral 03*32,
    // sender 0x0420abcd, Unix seconds 1700000000. No programmable randomness is needed in the implementation.
    const auto message = unhex(
        "01000000cdab20045dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9"
        "df1c6e0124b3ef220a26599fb2188bb723276fc173af67616c817fc32fd04d68"
        "6d87ec152fac10eed2bda3bb3b6f1eded6977684082284d817fb46b3a99b6be3"
        "bd273ed6533c68635663c21c99296e34deaf1c8f0552374c9a94fe8c27a58982"
        "2b8a14ef00000000000000000000000000000000"
    );
    REQUIRE(initiator_public_key(bob, message) == public_key(alice));
    peer responder(bob, public_key(alice));
    const auto response = responder.respond(message);
    REQUIRE(response);
    CHECK(receiver_index(*response) == 0x0420abcdu);
    CHECK_FALSE(responder.respond(message));
    CHECK_FALSE(responder.ready());
}

TEST_CASE("WireGuard: PSK handshake, key confirmation, both IP versions and empty keepalives")
{
    peer a(alice, public_key(bob), fixed(9));
    peer b(bob, public_key(alice), fixed(9));
    CHECK_FALSE(a.encrypt());
    const auto initiate = a.initiate();
    CHECK(classify(initiate) == message_type::handshake_initiation);
    const auto reply = b.respond(initiate);
    REQUIRE(reply);
    CHECK(classify(*reply) == message_type::handshake_response);
    REQUIRE(receiver_index(*reply));
    CHECK(a.owns(*receiver_index(*reply)));
    CHECK(a.finish(*reply));
    CHECK_FALSE(a.finish(*reply));
    CHECK(a.ready());
    CHECK_FALSE(b.ready());
    CHECK_FALSE(b.encrypt());
    auto confirm = a.encrypt();
    REQUIRE(confirm);
    CHECK(confirm->size() == 32);
    REQUIRE(receiver_index(*confirm));
    CHECK(b.owns(*receiver_index(*confirm)));
    auto forged = *confirm;
    forged.back() ^= std::byte{1};
    CHECK_FALSE(b.decrypt(forged));
    CHECK_FALSE(b.ready());
    CHECK(b.decrypt(*confirm) == packet{});
    CHECK(b.ready());
    CHECK_FALSE(b.decrypt(*confirm));
    const auto ip = ipv4();
    const auto outbound = a.encrypt(ip);
    REQUIRE(outbound);
    CHECK(outbound->size() == 64);
    CHECK(b.decrypt(*outbound) == ip);
    packet v6(41);
    v6[0] = std::byte{0x60};
    v6[5] = std::byte{1};
    const auto inbound = b.encrypt(v6);
    REQUIRE(inbound);
    CHECK(a.decrypt(*inbound) == v6);
    v6[5] = std::byte{2};
    CHECK_FALSE(b.encrypt(v6));
    CHECK_FALSE(b.encrypt(packet(65535)));

    packet large(1419);
    large[0] = std::byte{0x45};
    large[2] = std::byte{0x05};
    large[3] = std::byte{0x8b};
    CHECK_FALSE(a.encrypt(large, 1418));
    const auto capped = a.encrypt(large, 1420);
    REQUIRE(capped);
    CHECK(capped->size() == 1452);
    CHECK(classify(*capped) == message_type::transport_data);
    CHECK(b.decrypt(*capped) == large);
}

TEST_CASE("WireGuard: reject unexpected identities, weak points, invalid proofs and incorrect PSKs")
{
    CHECK_THROWS_AS(peer(key{}, public_key(bob)), std::invalid_argument);
    CHECK_THROWS_AS(peer(alice, key{}), std::invalid_argument);
    CHECK_THROWS_AS(peer(alice, public_key(alice)), std::invalid_argument);
    peer a(alice, public_key(bob));
    peer b(bob, public_key(alice));
    peer stranger(fixed(3), public_key(bob));
    CHECK_FALSE(b.respond(stranger.initiate()));
    CHECK_FALSE(b.respond({}));
    const auto original = a.initiate();
    auto bad = original;
    bad[116] ^= std::byte{1};
    CHECK_FALSE(b.respond(bad));
    CHECK_FALSE(initiator_public_key(bob, bad));
    CHECK_FALSE(initiator_public_key(alice, original));
    for (const auto offset : {40, 88})
    {
        bad = original;
        bad[offset] ^= std::byte{1};
        resign(bad, public_key(bob));
        CHECK_FALSE(b.respond(bad));
    }
    bad = original;
    std::fill_n(bad.begin() + 8, 32, std::byte{});
    resign(bad, public_key(bob));
    CHECK_FALSE(b.respond(bad));
    const auto reply = b.respond(original);
    REQUIRE(reply);
    bad = *reply;
    bad[60] ^= std::byte{1};
    CHECK_FALSE(a.finish(bad));
    for (const auto offset : {8, 12, 44})
    {
        bad = *reply;
        bad[offset] ^= std::byte{1};
        resign(bad, public_key(alice));
        CHECK_FALSE(a.finish(bad));
    }
    CHECK(a.finish(*reply));
    peer wrong(alice, public_key(bob), fixed(8));
    peer verifier(bob, public_key(alice), fixed(9));
    const auto mixed = verifier.respond(wrong.initiate());
    REQUIRE(mixed);
    CHECK_FALSE(wrong.finish(*mixed));
    CHECK_FALSE(wrong.ready());
    CHECK_FALSE(verifier.ready());
}

TEST_CASE("WireGuard: a delayed response cannot restore an abandoned initiation")
{
    now = {};
    peer a(alice, public_key(bob), {}, read_time);
    peer b(bob, public_key(alice), {}, read_time);
    const auto old = b.respond(a.initiate());
    REQUIRE(old);
    REQUIRE(receiver_index(*old));
    now += 90s;
    CHECK_FALSE(a.owns(*receiver_index(*old)));
    CHECK_FALSE(a.finish(*old));
    CHECK_FALSE(a.ready());
    connect(a, b);
    CHECK(a.ready());
    CHECK(b.ready());
}

TEST_CASE("WireGuard: authenticate before committing replay counters and accept out-of-order datagrams once")
{
    peer a(alice, public_key(bob));
    peer b(bob, public_key(alice));
    connect(a, b);
    const auto first = a.encrypt(ipv4());
    const auto later = a.encrypt();
    REQUIRE(first);
    REQUIRE(later);
    for (const auto offset : {1, 4, 14, 16, 63})
    {
        auto altered = *first;
        altered[offset] ^= std::byte{1};
        CHECK_FALSE(b.decrypt(altered));
    }
    CHECK(b.decrypt(*later));
    CHECK(b.decrypt(*first) == ipv4());
    CHECK_FALSE(b.decrypt(*later));
    CHECK_FALSE(b.decrypt(*first));
    const auto old = a.encrypt();
    REQUIRE(old);
    for (int i = 0; i < 8192; ++i)
    {
        (void)a.encrypt();
    }
    const auto advanced = a.encrypt();
    REQUIRE(advanced);
    CHECK(b.decrypt(*advanced));
    CHECK_FALSE(b.decrypt(*old));
}

TEST_CASE("WireGuard: rekey keeps the last receive window and rejects every expired key")
{
    now = {};
    peer a(alice, public_key(bob), {}, read_time);
    peer b(bob, public_key(alice), {}, read_time);
    connect(a, b);
    const auto delayed = a.encrypt(ipv4());
    REQUIRE(delayed);
    now += 120s;
    CHECK(a.needs_rekey());
    CHECK_FALSE(b.needs_rekey());
    const auto older = a.initiate();
    const auto newer = a.initiate();
    const auto reply = b.respond(newer);
    REQUIRE(reply);
    CHECK_FALSE(b.respond(older));
    const auto old_reply = b.encrypt();
    REQUIRE(old_reply);
    CHECK(a.finish(*reply));
    CHECK_FALSE(a.needs_rekey());
    CHECK(a.decrypt(*old_reply));
    const auto confirm = a.encrypt();
    REQUIRE(confirm);
    CHECK(b.decrypt(*confirm));
    CHECK(b.decrypt(*delayed) == ipv4());
    CHECK_FALSE(b.decrypt(*delayed));
    now += 60s;
    CHECK_FALSE(b.owns(*receiver_index(*delayed)));
    const auto late = a.encrypt(ipv4());
    REQUIRE(late);
    now += 120s;
    CHECK_FALSE(b.decrypt(*late));
    CHECK_FALSE(a.ready());
    CHECK_FALSE(b.ready());
    CHECK_FALSE(a.encrypt());
    CHECK_FALSE(b.encrypt());
}

TEST_CASE("WireGuard: cookie replies bind the index and the most recent MAC1")
{
    now = {};
    peer a(alice, public_key(bob), {}, read_time);
    const auto initiation = a.initiate();
    packet reply(cookie_reply_size);
    reply[0] = std::byte{3};
    std::copy_n(initiation.begin() + 4, 4, reply.begin() + 4);
    std::array<std::byte, 16> expected_key;
    expected_key.fill(std::byte{7});
    std::ranges::copy(expected_key, reply.begin() + 32);
    crypto::xchacha20_poly1305 seal(crypto::direction::encrypt, label("cookie--", public_key(bob)));
    seal.seal(std::span(reply).subspan<8, 24>(), std::span(initiation).subspan(116, 16), std::span(reply).subspan(32));
    auto bad = reply;
    bad.back() ^= std::byte{1};
    CHECK_FALSE(a.consume_cookie(bad));
    CHECK(a.consume_cookie(reply));
    CHECK_FALSE(a.consume_cookie(reply));
    const auto retry = a.initiate();
    CHECK(crypto::verify_blake2s_mac_128(expected_key, std::span(retry).first(132), std::span(retry).last(16)));
    now += 120s;
    const auto expired = a.initiate();
    CHECK(std::ranges::all_of(std::span(expired).last(16), [](std::byte c) { return c == std::byte{}; }));
}
} // namespace
