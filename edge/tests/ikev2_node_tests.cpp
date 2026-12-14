#include <pace/runtime.hpp>
#include "config_test_support.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <memory>
#include <string_view>

#include <doctest/doctest.h>
#include <edge/config/diff.hpp>
#include <edge/node/node.hpp>
#include <edge/services/vpn/ikev2.hpp>

namespace
{
using namespace tau::edge::config;
using tau::edge::node::check;
using tau::edge::services::vpn::ikev2_server;
using tau::edge::testing::temp_directory;
using namespace std::chrono_literals;

constexpr std::string_view profile = R"(
[ikev2]
listen = "127.0.0.1:0/udp"
responder_id = "edge"
[[ikev2.peers]]
account_id = "one"
device_id = "phone"
partner = "pc"
key_id = "alice"
address = "10.23.0.1"
psk_file = "alice.psk"
[[ikev2.peers]]
account_id = "one"
device_id = "pc"
partner = "phone"
key_id = "bob"
address = "10.23.0.2"
psk_file = "bob.psk"
)";

std::filesystem::path example(const temp_directory& root)
{
    root.write("conf.d/ike.toml", profile);
    root.write("conf.d/alice.psk", std::string(32, 'a') + "\r\n");
    root.write("conf.d/bob.psk", std::string(256, 'b') + "\n");
    return root.write("node.toml", "[node]\nid = \"demo\"\nservices = [\"vpn\", \"vnet\"]\n");
}

TEST_CASE("IKEv2 node: service inference, fragment-local paths and path-specific configuration failures")
{
    temp_directory root;
    auto settings = load(example(root), check);
    REQUIRE(settings);
    REQUIRE(settings->ikev2);
    CHECK(settings->ikev2->peers[0].psk_file == (root.path() / "conf.d" / "alice.psk").string());
    CHECK(settings->ikev2->aes_bits == 256);
    auto text = to_toml(*settings);
    REQUIRE(text);
    CHECK_FALSE(text->contains(std::string(32, 'a')));
    CHECK(parse(*text) == *settings);
    auto implicit = *settings;
    implicit.node.services.reset();
    implicit.node.roles = {"server"};
    CHECK(validate(implicit).empty());
    CHECK(std::ranges::is_permutation(effective_services(implicit), std::vector<std::string>{"vpn", "vnet"}));

    const auto reject = [&](auto change, std::string_view path)
    {
        auto changed = *settings;
        change(*changed.ikev2);
        CHECK(diff(*settings, changed).node_changed);
        const auto issues = validate(changed);
        CHECK_MESSAGE(std::ranges::any_of(issues, [&](const auto& item) { return item.path == path; }), path);
    };
    reject([](auto& x) { x.listen = "127.0.0.1:500/tcp"; }, "ikev2.listen");
    reject(
        [](auto& x)
        {
            x.listen = "127.0.0.1:4500/udp";
            x.init_port = 4500;
        },
        "ikev2.init_port"
    );
    reject([](auto& x) { x.id_type = "domain"; }, "ikev2.id_type");
    reject(
        [](auto& x)
        {
            x.id_type = "fqdn";
            x.responder_id = "*.test";
        },
        "ikev2.responder_id"
    );
    reject(
        [](auto& x)
        {
            x.id_type = "fqdn";
            x.peers[1].key_id = "bob..test";
        },
        "ikev2.peers[1].key_id"
    );
    reject([](auto& x) { x.auth = "eap-mschapv2"; }, "ikev2.id_type");
    reject([](auto& x) { x.auth = "eap-mschapv2"; }, "ikev2.peers[0].password_file");
    reject([](auto& x) { x.peers[0].password_file = "unexpected"; }, "ikev2.peers[0].password_file");
    reject([](auto& x) { x.auth = "unknown"; }, "ikev2.auth");
    reject([](auto& x) { x.auth = "eap-tls"; }, "ikev2.certificate_path");
    reject([](auto& x) { x.certificate_path = "cert.pem"; }, "ikev2.certificate_path");
    reject([](auto& x) { x.peers[0].certificate_path = "cert.pem"; }, "ikev2.peers[0].psk_file");
    reject(
        [](auto& x)
        {
            x.auth = "certificate";
            x.certificate_path = "a";
            x.key_path = "b";
        },
        "ikev2.peers[0].certificate_path"
    );
    reject([](auto& x) { x.ike_rekey_interval = x.lifetime; }, "ikev2.ike_rekey_interval");
    reject([](auto& x) { x.child_rekey_interval = x.lifetime; }, "ikev2.child_rekey_interval");
    reject([](auto& x) { x.dpd_interval = "0s"; }, "ikev2.dpd_interval");
    reject([](auto& x) { x.dpd_interval = x.idle_timeout; }, "ikev2.dpd_interval");
    reject([](auto& x) { x.cipher = "unknown"; }, "ikev2.cipher");
    reject(
        [](auto& x)
        {
            x.cipher = "chacha20-poly1305";
            x.aes_bits = 128;
        },
        "ikev2.aes_bits"
    );
    reject(
        [](auto& x)
        {
            x.cipher = "aes-cbc-sha256";
            x.mtu = 65451;
        },
        "ikev2.mtu"
    );
    reject([](auto& x) { x.aes_bits = 192; }, "ikev2.aes_bits");
    reject([](auto& x) { x.mtu = 1279; }, "ikev2.mtu");
    reject([](auto& x) { x.idle_timeout = "0s"; }, "ikev2.idle_timeout");
    reject([](auto& x) { x.lifetime = "2m"; }, "ikev2.lifetime");
    reject([](auto& x) { x.lifetime = "48h"; }, "ikev2.lifetime");
    reject([](auto& x) { x.responder_id.clear(); }, "ikev2.responder_id");
    reject([](auto& x) { x.peers.pop_back(); }, "ikev2.peers");
    reject([](auto& x) { x.peers[1].key_id = "alice"; }, "ikev2.peers[1].key_id");
    reject([](auto& x) { x.peers[1].account_id = "elsewhere"; }, "ikev2.peers[0].partner");
    reject([](auto& x) { x.peers[1].address = "::2"; }, "ikev2.peers[0].partner");
    reject([](auto& x) { x.peers[1].address = "10.23.0.1"; }, "ikev2.peers[1].address");
    reject([](auto& x) { x.peers[0].partner = "phone"; }, "ikev2.peers[0].partner");
    reject([](auto& x) { x.peers[1].psk_file = x.peers[0].psk_file; }, "ikev2.peers[1].psk_file");
    settings->node.services = {"vpn"};
    CHECK_FALSE(validate(*settings).empty());
    settings->node.services = {"vnet"};
    CHECK_FALSE(validate(*settings).empty());
}

TEST_CASE("IKEv2 node: per-peer secret material, unicast selectors and immutable running configuration")
{
    temp_directory root;
    const auto file = example(root);
    auto settings = load(file, check);
    REQUIRE(settings);
    SUBCASE("invalid keys")
    {
        for (const auto& key :
             {std::string(),
              std::string(31, 'a'),
              std::string(32, 'a'),
              std::string(257, 'b'),
              std::string(33, '\0'),
              std::string(32, 'x') + "\ny"})
        {
            root.write("conf.d/bob.psk", key);
            const auto loaded = load(file, check);
            REQUIRE_FALSE(loaded);
            CHECK(loaded.error().front().file == (root.path() / "conf.d" / "ike.toml").string());
        }
    }
    SUBCASE("non-unicast and reserved addresses")
    {
        for (const auto* address : {"0.0.0.0", "127.0.0.1", "224.0.0.1", "169.254.1.2"})
        {
            settings->ikev2->peers[0].address = address;
            CHECK_FALSE(check(*settings).empty());
        }
    }
    SUBCASE("restart boundary")
    {
        auto before = std::make_shared<const edge_config>(*settings);
        auto next = std::make_shared<edge_config>(*settings);
        next->ikev2->mtu = 1350;
        pace::run(
            [&]() -> pace::task<void>
            {
                auto node = tau::edge::node::edge_node::create(before, {.tun = false});
                REQUIRE(node);
                const auto result = co_await (*node)->apply(next);
                CHECK_FALSE(result.applied);
                CHECK(result.error.contains("restart"));
                CHECK((*node)->generation() == 1);
            }
        );
    }
}

namespace ike = tau::vpn::ikev2;

std::vector<std::byte> initiation()
{
    // NAT-T marker and the group 19 IKE_SA_INIT vector used by the library tests.
    std::string_view text =
        "00000000010203040506070800000000000000002120220800000000000000a02200002800000024010100030300000c"
        "01000014800e0080030000080200000500000008040000132800004800130000dad0b65394221cf9b051e1fe"
        "ca5787d098dfe637fc90b9ef945d0c37725811805271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58"
        "389e0577b8990bb300000014000102030405060708090a0b0c0d0e0f";
    std::vector<std::byte> packet;
    while (!text.empty())
    {
        unsigned value = 0;
        if (std::from_chars(text.data(), text.data() + 2, value, 16).ec != std::errc{})
        {
            throw std::invalid_argument("invalid IKE test vector");
        }
        packet.push_back(static_cast<std::byte>(value));
        text.remove_prefix(2);
    }
    return packet;
}

TEST_CASE("IKEv2 node: bounded pending handshakes, exact retransmission and expiry without traffic")
{
    using byte = std::byte;
    auto participant = [](const std::string& id, unsigned host, std::size_t partner)
    {
        pace::crypto::secret_buffer key(32);
        std::ranges::fill(key, static_cast<byte>(host));
        return ikev2_server::peer{id, std::move(key), {byte{10}, byte{}, byte{}, static_cast<byte>(host)}, partner};
    };
    ikev2_server server(
        {"edge",
         ike::aes_gcm_16::aes_128,
         1400,
         30s,
         1h,
         {participant("alice", 1, 1), participant("bob", 2, 0)},
         [](std::size_t, std::span<const byte>) { return std::optional<std::size_t>{}; }}
    );
    const pace::udp::endpoint local{"127.0.0.1", 14500}, remote{"127.0.0.1", 4000};
    const auto now = ikev2_server::clock::now();
    auto request = initiation();
    CHECK_FALSE(server.receive({}, local, remote, now));
    CHECK_FALSE(server.receive(std::array{byte{0xff}}, local, remote, now));
    CHECK_FALSE(server.receive(std::span(request).subspan(4), local, remote, now));
    CHECK_FALSE(server.receive(std::span(request).first(request.size() - 1), local, remote, now));
    CHECK(server.session_count() == 0);
    const auto first = server.receive(request, local, remote, now);
    REQUIRE(first);
    CHECK(first->destination.port == remote.port);
    CHECK(first->local_address == local.address);
    auto retry = server.receive(request, local, remote, now + 1s);
    REQUIRE(retry);
    CHECK(first->payload == retry->payload);
    CHECK(server.active_count() == 0);
    CHECK(server.session_count() == 1);
    request.back() ^= byte{1};
    CHECK_FALSE(server.receive(request, local, remote, now + 2s));
    request.back() ^= byte{1};
    for (unsigned i = 2; i <= 9; ++i)
    {
        request[4] = static_cast<byte>(i);
        const auto reply = server.receive(request, local, remote, now + 2s);
        CHECK(reply.has_value() == (i <= 8));
    }
    CHECK(server.session_count() == 8);
    server.expire(now + 15s);
    CHECK(server.session_count() == 7);
    server.expire(now + 17s);
    CHECK(server.session_count() == 0);
    request[4] = byte{1};
    const auto fresh = server.receive(request, local, remote, now + 18s);
    REQUIRE(fresh);
    CHECK(fresh->payload != first->payload);

    const auto key = [&](unsigned n) { return participant("key", n, 0).psk; };
    CHECK_FALSE(server.prepare_rotation({key(1), key(2)}));
    CHECK_THROWS_AS((void)server.prepare_rotation({key(1)}), std::invalid_argument);
    CHECK_THROWS_AS((void)server.prepare_rotation({key(2), key(1)}), std::invalid_argument);
    CHECK_THROWS_AS((void)server.prepare_rotation({key(3), key(3)}), std::invalid_argument);
    auto rotate = server.prepare_rotation({key(3), key(2)});
    REQUIRE(rotate);
    CHECK(server.session_count() == 1);
    rotate();
    CHECK(server.session_count() == 0);
    CHECK_FALSE(server.prepare_rotation({key(3), key(2)}));
}
} // namespace
