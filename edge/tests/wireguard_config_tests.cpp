#include "config_test_support.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/config/diff.hpp>
#include <edge/node/node.hpp>
#include <edge/node/wireguard.hpp>

namespace
{
using namespace tau::edge::config;
using tau::edge::node::check;
using tau::edge::testing::temp_directory;

// Public test material only. The local X25519 pair and first peer are from RFC 7748 section 6.1.
constexpr std::string_view secret = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
constexpr std::string_view local_public = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";
constexpr std::string_view psk = "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVU=";
constexpr std::string_view zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
constexpr std::string_view main_config = R"(
[node]
id = "test"
services = ["vpn", "vnet"]

[vnet]
ipv4_pool = "10.23.0.0/16"
ipv6_pool = "fd23::/48"
)";
constexpr std::string_view responder = R"(
[wireguard]
listen = "127.0.0.1:0/udp"
private_key_file = "../keys/server"

[[wireguard.peers]]
account_id = "home"
device_id = "phone"
public_key = "3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08="
preshared_key_file = "keys/phone"
address = ["10.23.0.1", "fd23::1"]
allow = ["laptop"]

[[wireguard.peers]]
account_id = "home"
device_id = "laptop"
public_key = "e06Qm75//kTEZaIgA31gjuNYl9Me+XLwf3SJLLD3PxM="
address = ["10.23.0.2", "fd23::2"]
allow = []
)";

std::filesystem::path configure(const temp_directory& root)
{
    root.write("keys/server", std::string(secret) + "\r\n");
    root.write("conf.d/keys/phone", std::string(psk) + "\n");
    root.write("conf.d/10-vpn.toml", responder);
    return root.write("node.toml", main_config);
}

TEST_CASE("WireGuard: reload validates all keys and preserves peers with unchanged credentials")
{
    using namespace tau::edge::node;
    temp_directory root;
    const auto original = load(configure(root));
    REQUIRE(original);
    auto active = prepare_wireguard(*original);
    auto next = *original;
    auto& vpn = *next.wireguard;
    CHECK(active->rotate_keys(*prepare_wireguard(next)) == 0);

    SUBCASE("invalid PSK cannot partially commit a public key update")
    {
        vpn.peers[1].public_key = std::string(psk);
        root.write("conf.d/keys/phone", "broken\n");
        CHECK(same_wireguard_topology(*original, next));
        CHECK_THROWS_AS((void)prepare_wireguard(next), std::invalid_argument);
        root.write("conf.d/keys/phone", psk);
        CHECK(active->rotate_keys(*prepare_wireguard(*original)) == 0);
        CHECK(active->rotate_keys(*prepare_wireguard(next)) == 1);
        CHECK(active->rotate_keys(*prepare_wireguard(next)) == 0);
    }
    SUBCASE("rotate private key, PSK or PSK path")
    {
        root.write("conf.d/keys/phone", secret);
        CHECK(active->rotate_keys(*prepare_wireguard(next)) == 1);
        vpn.peers.front().preshared_key_file = root.write("other.psk", secret).string();
        CHECK(same_wireguard_topology(*original, next));
        CHECK(active->rotate_keys(*prepare_wireguard(next)) == 0);
        vpn.peers.front().preshared_key_file.reset();
        CHECK(active->rotate_keys(*prepare_wireguard(next)) == 1);
        vpn.private_key_file = root.write("new.key", psk).string();
        CHECK(same_wireguard_topology(*original, next));
        CHECK(active->rotate_keys(*prepare_wireguard(next)) == 2);
    }
    SUBCASE("changes beyond key material require restart")
    {
        auto reject = [&](auto change)
        {
            auto changed = *original;
            change(changed);
            CHECK_FALSE(same_wireguard_topology(*original, changed));
        };
        reject([](auto& c) { c.wireguard.reset(); });
        reject([](auto& c) { c.vnet.reset(); });
        reject([](auto& c) { ++c.wireguard->mtu; });
        reject([](auto& c) { c.wireguard->listen = "127.0.0.1:9191"; });
        reject([](auto& c) { c.wireguard->peers.pop_back(); });
        reject([](auto& c) { std::ranges::reverse(c.wireguard->peers); });
        reject([](auto& c) { c.wireguard->peers[0].account_id = "changed"; });
        reject([](auto& c) { c.wireguard->peers[0].allow.reset(); });
        reject([](auto& c) { c.wireguard->peers[0].address.clear(); });
        reject([](auto& c) { c.wireguard->peers[0].subnets.emplace_back("192.168.1.0/24"); });
    }
}

bool has_error(const std::vector<problem>& issues, std::string_view path, std::string_view reason = {})
{
    return std::ranges::any_of(issues, [&](const problem& p) { return p.path == path && p.message.contains(reason); });
}

std::string read_file(const std::filesystem::path& path)
{
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), {}};
}

TEST_CASE("WireGuard leases resolve relative to the declaring file and never write on check or startup")
{
    using namespace tau::edge::node;
    temp_directory root;
    const auto main = configure(root);
    root.write("node.toml", main_config.substr(0, main_config.find("[vnet]")));
    root.write(
        "conf.d/20-pool.toml",
        std::string(main_config.substr(main_config.find("[vnet]"))) + "lease_file = 'state/leases.json'\n"
    );
    const auto file = root.path() / "conf.d" / "state" / "leases.json";
    auto marker = file;
    marker += ".lock";
    REQUIRE_FALSE(load(main)); // All static assignments.
    auto peers = std::string(responder);
    const auto start = peers.find("address = ");
    peers.replace(start, peers.find('\n', start) - start, "auto_address = true");
    root.write("conf.d/10-vpn.toml", peers);
    const auto settings = load(main);
    REQUIRE(settings);
    CHECK(settings->vnet->lease_file == file.string());
    CHECK_FALSE(load(main, check));
    CHECK_THROWS((void)update_wireguard_leases(*settings, false));
    CHECK_FALSE(std::filesystem::exists(file));
    CHECK_FALSE(std::filesystem::exists(marker));
    REQUIRE(update_wireguard_leases(*settings, true) == 1);
    REQUIRE(std::filesystem::is_regular_file(marker));
    CHECK(std::filesystem::file_size(marker) == 0);
    const auto snapshot = read_file(file);
    REQUIRE(snapshot.contains("phone"));
    CHECK_FALSE(snapshot.contains("laptop")); // The explicit assignment stays in TOML.
    CHECK_FALSE(snapshot.contains(secret));
    CHECK_FALSE(snapshot.contains(psk));
    CHECK_FALSE(snapshot.contains(settings->wireguard->peers.front().public_key));
    REQUIRE(load(main, check));
    const auto text = to_toml(*settings);
    REQUIRE(text);
    CHECK(parse(*text) == *settings);
    CHECK_THROWS((void)update_wireguard_leases(*settings, true));
    {
        auto active = prepare_wireguard(*settings);
        CHECK(load(main, check));
        CHECK(active->rotate_keys(*prepare_wireguard(*settings)) == 0);
        CHECK_THROWS((void)update_wireguard_leases(*settings, false));
    }
    CHECK(update_wireguard_leases(*settings, false) == 1);
    CHECK(read_file(file) == snapshot);
    // A restored snapshot may predate the lock file. Only the offline editor may create it.
    REQUIRE(std::filesystem::remove(marker));
    REQUIRE(load(main, check));
    {
        auto active = prepare_wireguard(*settings);
        CHECK_FALSE(std::filesystem::exists(marker));
        CHECK_THROWS((void)update_wireguard_leases(*settings, false));
    }
    REQUIRE(update_wireguard_leases(*settings, false) == 1);
    CHECK(std::filesystem::is_regular_file(marker));
    CHECK(read_file(file) == snapshot);
    for (const auto& name :
         {std::string{}, settings->wireguard->private_key_file, *settings->wireguard->peers[0].preshared_key_file})
    {
        auto changed = *settings;
        changed.vnet->lease_file = name;
        CHECK(has_error(validate(changed), "vnet.lease_file"));
    }
    auto shared = *settings;
    shared.accounting.emplace().state_file = (file.parent_path() / "sub/../leases.json").string();
    CHECK(has_error(validate(shared), "vnet.lease_file"));
    shared.vnet->lease_file = file.string() + ".lock";
    CHECK(has_error(validate(shared), "vnet.lease_file"));
    CHECK_FALSE(same_wireguard_topology(*settings, shared));
    shared.vnet->lease_file = file.string();
    shared.accounting->state_file = marker.string();
    CHECK(has_error(validate(shared), "vnet.lease_file"));
    root.write("conf.d/state/leases.json.lock", "unrelated");
    CHECK_FALSE(load(main, check));
    CHECK_THROWS((void)update_wireguard_leases(*settings, false));
    CHECK(read_file(marker) == "unrelated");
    CHECK(read_file(file) == snapshot);
}

TEST_CASE("WireGuard leases retain assigned hosts and refresh atomically only after full node validation")
{
    using namespace tau::edge::node;
    temp_directory root;
    auto settings = load(configure(root));
    REQUIRE(settings);
    auto& pool = *settings->vnet;
    const auto file = root.path() / "leases.json";
    pool.lease_file = file.string();
    pool.ipv4_pool = "10.23.0.0/30";
    pool.per_account_prefix = 30;
    pool.ipv6_pool = "fd23::/125";
    pool.per_account_ipv6_prefix = 126;
    auto& peers = settings->wireguard->peers;
    for (auto& peer : peers)
    {
        peer.allow.reset();
        peer.address.clear();
        peer.auto_address = true;
    }
    auto added = peers.back();
    added.device_id = "a";
    peers.pop_back();
    peers[0].device_id = "e";
    REQUIRE(update_wireguard_leases(*settings, true) == 1);
    const auto snapshot = read_file(file);
    const auto first = wireguard_devices(*settings)[0].addresses;
    peers.push_back(added);
    CHECK_FALSE(check(*settings).empty()); // A new identity cannot borrow another device's allocation.
    CHECK(read_file(file) == snapshot);

    SUBCASE("retained addresses survive adding a colliding peer, reordering and releasing a retired peer")
    {
        REQUIRE(update_wireguard_leases(*settings, false) == 2);
        auto current = wireguard_devices(*settings);
        CHECK(current[0].addresses == first);
        CHECK(current[1].addresses != first);
        {
            auto active = prepare_wireguard(*settings);
            auto alternate = *settings;
            alternate.vnet->lease_file = (root.path() / "other.json").string();
            REQUIRE(update_wireguard_leases(alternate, true) == 2);
            CHECK_THROWS_AS((void)prepare_wireguard(alternate, active.get()), std::invalid_argument);
            CHECK_NOTHROW((void)prepare_wireguard(*settings, active.get()));
        }
        std::ranges::reverse(peers);
        REQUIRE(check(*settings).empty());
        CHECK(wireguard_devices(*settings)[0].addresses == current[1].addresses);
        peers.pop_back();
        CHECK_FALSE(check(*settings).empty());
        REQUIRE(update_wireguard_leases(*settings, false) == 1);
        CHECK(wireguard_devices(*settings)[0].addresses == current[1].addresses);
        CHECK_FALSE(read_file(file).contains(R"("device_id":"e")"));
        return;
    }
    SUBCASE("invalid peer material")
    {
        peers[1].public_key = zero;
    }
    SUBCASE("invalid access policy")
    {
        peers[0].allow = std::vector<std::string>{"missing"};
    }
    SUBCASE("manual address conflicts with an existing lease")
    {
        peers[1].auto_address = false;
        peers[1].address = {first[0].to_string()};
    }
    SUBCASE("account address space exhausted")
    {
        peers.push_back(added);
        peers.back().device_id = "third";
        peers.back().public_key = psk;
    }
    SUBCASE("wrong node")
    {
        settings->node.id = "other";
    }
    SUBCASE("different pool")
    {
        pool.ipv4_pool = "10.23.0.0/29";
    }
    SUBCASE("different prefix length")
    {
        pool.per_account_ipv6_prefix = 125;
    }
    CHECK_THROWS((void)update_wireguard_leases(*settings, false));
    CHECK(read_file(file) == snapshot);
}

TEST_CASE("WireGuard rejects corrupt, linked or foreign lease files without replacing them")
{
    using namespace tau::edge::node;
    temp_directory root;
    auto settings = load(configure(root));
    REQUIRE(settings);
    const auto file = root.path() / "leases.json";
    settings->vnet->lease_file = file.string();
    auto& peer = settings->wireguard->peers[0];
    peer.auto_address = true;
    peer.address.clear();
    REQUIRE(update_wireguard_leases(*settings, true) == 1);
    auto snapshot = read_file(file);
    SUBCASE("same-size edit")
    {
        const auto pos = snapshot.find("phone");
        REQUIRE(pos != std::string::npos);
        snapshot[pos] = 'P';
        root.write("leases.json", snapshot);
    }
    SUBCASE("unrelated file")
    {
        snapshot = std::string(secret);
        root.write("leases.json", snapshot);
    }
    SUBCASE("oversized file")
    {
        snapshot.resize(1024 * 1024 + 1, ' ');
        root.write("leases.json", snapshot);
    }
    SUBCASE("hard link")
    {
        std::filesystem::create_hard_link(file, root.path() / "alias");
    }
#ifndef _WIN32
    SUBCASE("symlink")
    {
        const auto original = root.path() / "original";
        std::filesystem::rename(file, original);
        std::filesystem::create_symlink(original, file);
    }
#endif
    CHECK_FALSE(check(*settings).empty());
    CHECK_THROWS((void)update_wireguard_leases(*settings, false));
    CHECK_THROWS((void)update_wireguard_leases(*settings, true));
    CHECK(read_file(file) == snapshot);
}

TEST_CASE("WireGuard config resolves both key files relative to the drop-in and exports only their paths")
{
    temp_directory root;
    const auto main = configure(root);
    const auto settings = load(main, check);
    REQUIRE(settings);
    REQUIRE(settings->wireguard);
    const auto& vpn = *settings->wireguard;
    CHECK(settings->inbound.empty());
    REQUIRE(vpn.peers.size() == 2);
    CHECK(vpn.private_key_file == (root.path() / "keys" / "server").string());
    CHECK(vpn.peers[0].preshared_key_file == (root.path() / "conf.d" / "keys" / "phone").string());
    CHECK_FALSE(vpn.peers[1].preshared_key_file);
    REQUIRE(vpn.peers[1].allow);
    CHECK(vpn.peers[1].allow->empty());
    const auto text = to_toml(*settings);
    REQUIRE(text);
    CHECK_FALSE(text->contains(secret));
    CHECK_FALSE(text->contains(psk));
    auto restored = parse(*text);
    REQUIRE_MESSAGE(restored, *text);
    REQUIRE(*restored == *settings);
    CHECK(check(*restored).empty());
    CHECK(diff(*settings, *restored).empty());
    restored->wireguard->peers[1].allow.reset();
    CHECK(diff(*settings, *restored).node_changed);
    root.write("conf.d/20-duplicate.toml", responder);
    auto duplicate = load(main, check);
    REQUIRE_FALSE(duplicate);
    CHECK(has_error(duplicate.error(), "wireguard"));
}

TEST_CASE("WireGuard config requires both services and does not enable proxy or gateway listeners")
{
    auto settings = parse(std::string(main_config) + std::string(responder));
    REQUIRE(settings);
    REQUIRE(validate(*settings).empty());
    settings->node.roles = {"server"};
    settings->node.services.reset();
    CHECK(validate(*settings).empty());
    CHECK(effective_services(*settings) == std::vector<std::string>{"vpn", "vnet"});
    settings->node.services = std::vector<std::string>{"vpn"};
    CHECK(has_error(validate(*settings), "wireguard", "vnet"));
    settings->node.services = std::vector<std::string>{"vnet"};
    CHECK(has_error(validate(*settings), "wireguard", "vpn"));
    settings->node.services = std::vector<std::string>{"vpn", "vnet"};
    auto& listener = settings->inbound.emplace_back();
    listener.tag = "other";
    listener.listen = "127.0.0.1:0";
    listener.type = "socks";
    CHECK(has_error(validate(*settings), "inbound[0].type", "proxy"));
    listener.type = "tcp";
    listener.target = "127.0.0.1:80";
    CHECK(has_error(validate(*settings), "inbound[0].type", "gateway"));
}

TEST_CASE("WireGuard config validates listener, peer shape and peer count before reading keys")
{
    auto settings = parse(std::string(main_config) + std::string(responder));
    REQUIRE(settings);
    auto& vpn = *settings->wireguard;
    CHECK(vpn.mtu == 1420);
    for (auto mtu : {0, 1279, 65476})
    {
        vpn.mtu = mtu;
        CHECK(has_error(validate(*settings), "wireguard.mtu"));
    }
    vpn.mtu = 1280;
    REQUIRE(validate(*settings).empty());
    for (auto bind : {"", "localhost:51820", "127.0.0.1:1/tcp", "[::]:65536", "127.0.0.1:51820/quic"})
    {
        vpn.listen = bind;
        CHECK_MESSAGE(has_error(validate(*settings), "wireguard.listen"), bind);
    }
    vpn.listen = "[::1]:51820";
    REQUIRE(validate(*settings).empty());
    const auto valid = vpn.peers.front();
    auto& peer = vpn.peers.front();
    for (auto field : {&wireguard_peer::account_id, &wireguard_peer::device_id, &wireguard_peer::public_key})
    {
        (peer.*field).clear();
        CHECK(has_error(validate(*settings), "wireguard.peers[0]"));
        peer = valid;
    }
    peer.address.clear();
    CHECK(has_error(validate(*settings), "wireguard.peers[0]"));
    peer.address = {"10.23.0.1", "fd23::1", "10.23.0.3"};
    CHECK(has_error(validate(*settings), "wireguard.peers[0]"));
    peer = valid;
    peer.preshared_key_file = "";
    vpn.private_key_file.clear();
    CHECK(has_error(validate(*settings), "wireguard.peers[0]"));
    CHECK(has_error(validate(*settings), "wireguard.private_key_file"));
    vpn.peers.clear();
    CHECK(has_error(validate(*settings), "wireguard.peers"));
    vpn.peers.resize(256, valid);
    CHECK_FALSE(has_error(validate(*settings), "wireguard.peers"));
    vpn.peers.push_back(valid);
    CHECK(has_error(validate(*settings), "wireguard.peers"));
}

TEST_CASE("WireGuard node checks reject the local public key, duplicate peers and invalid key material")
{
    temp_directory root;
    const auto main = configure(root);
    auto settings = load(main, check);
    REQUIRE(settings);
    auto& peers = settings->wireguard->peers;
    const auto original = peers.front().public_key;
    for (const auto key :
         {local_public,
          std::string_view(peers.back().public_key),
          zero,
          std::string_view("AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="), // low order
          std::string_view("3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK09="), // noncanonical padding
          std::string_view("short")})
    {
        peers.front().public_key = key;
        CHECK_MESSAGE(has_error(check(*settings), "wireguard"), key);
    }
    peers.front().public_key = original;
    for (const auto* path : {"keys/server", "conf.d/keys/phone"})
    {
        for (const auto& bad : {std::string(zero), std::string(secret) + " ", std::string(100, 'x')})
        {
            root.write(path, bad);
            const auto result = load(main, check);
            REQUIRE_FALSE(result);
            REQUIRE(has_error(result.error(), "wireguard"));
            CHECK(std::filesystem::path(result.error().front().file).filename() == "10-vpn.toml");
            CHECK_FALSE(result.error().front().message.contains(bad));
        }
        configure(root);
    }
    peers.front().preshared_key_file = (root.path() / "missing").string();
    CHECK(has_error(check(*settings), "wireguard"));
}

TEST_CASE("WireGuard node checks validate static dual-stack assignments and allow lists in the selected pools")
{
    temp_directory root;
    auto settings = load(configure(root), check);
    REQUIRE(settings);
    auto& peers = settings->wireguard->peers;
    for (auto value : {"10.24.0.1", "fd24::1", "10.23.0.1/32", "10.23.0.2", "fd23::2", "invalid"})
    {
        peers.front().address = {value};
        CHECK_MESSAGE(has_error(check(*settings), "wireguard"), value);
    }
    peers.front().address = {"10.23.0.1", "fd23::1"};
    settings->vnet->per_account_prefix = 31;
    CHECK(has_error(validate(*settings), "vnet.per_account_prefix"));
    settings->vnet->per_account_prefix = 24;
    settings->vnet->ipv6_pool = "10.23.0.0/16";
    CHECK(has_error(check(*settings), "wireguard"));
    settings->vnet.reset();
    REQUIRE(check(*settings).empty());
    peers.back().account_id = "other";
    CHECK(has_error(check(*settings), "wireguard", "allow"));
    peers.front().allow.reset();
    peers.back().address = peers.front().address;
    CHECK(check(*settings).empty());
}

TEST_CASE("WireGuard address planning supports a mixed peer table and survives export and reordering")
{
    temp_directory root;
    auto settings = load(configure(root), check);
    REQUIRE(settings);
    auto& peers = settings->wireguard->peers;
    peers[1].address.clear();
    peers[1].auto_address = true;
    peers[1].allow = std::vector<std::string>{"phone"};
    peers[1].subnets = {"192.168.45.0/24", "fd42:45::/64"};
    peers[0].exit_via = "laptop";
    peers[0].exit_routes = {"192.0.2.0/24", "2001:db8::/64"};
    settings->vnet->per_account_ipv6_prefix = 72;
    REQUIRE(validate(*settings).empty());
    REQUIRE(check(*settings).empty());
    const auto plan = tau::edge::node::wireguard_devices(*settings);
    REQUIRE(plan.size() == 2);
    CHECK(plan[0].addresses[0].to_string() == "10.23.0.1");
    CHECK(plan[0].addresses[1].to_string() == "fd23::1");
    REQUIRE(plan[1].addresses.size() == 2);
    CHECK(plan[1].addresses[0].to_string().starts_with("10.23."));
    CHECK(plan[1].addresses[1].to_string().starts_with("fd23:"));
    REQUIRE(plan[0].exit_via == "laptop");
    REQUIRE(plan[0].exit_routes.size() == 2);
    CHECK(plan[0].exit_routes[1].to_string() == "2001:db8::/64");
    REQUIRE(plan[1].subnets.size() == 2);
    CHECK(plan[1].subnets[1].to_string() == "fd42:45::/64");
    const auto text = to_toml(*settings);
    REQUIRE(text);
    CHECK_FALSE(text->contains(secret));
    auto restored = parse(*text);
    REQUIRE_MESSAGE(restored == *settings, *text);
    restored->wireguard->peers[0].exit_routes.pop_back();
    CHECK_FALSE(tau::edge::node::same_wireguard_topology(*settings, *restored));
    restored->wireguard->peers[0].exit_routes = peers[0].exit_routes;
    restored->wireguard->peers[1].subnets.clear();
    CHECK(diff(*settings, *restored).node_changed);
    std::ranges::reverse(peers);
    const auto reversed = tau::edge::node::wireguard_devices(*settings);
    CHECK(reversed[0].addresses == plan[1].addresses);
    CHECK(reversed[1].addresses == plan[0].addresses);
    settings->wireguard.reset();
    CHECK(tau::edge::node::wireguard_devices(*settings).empty());
}

TEST_CASE("WireGuard automatic addresses require usable pools and never silently replace explicit addresses")
{
    temp_directory root;
    auto settings = load(configure(root), check);
    REQUIRE(settings);
    auto& peers = settings->wireguard->peers;
    peers[0].auto_address = true;
    CHECK(has_error(validate(*settings), "wireguard.peers[0]"));
    for (auto& peer : peers)
    {
        peer.auto_address = true;
        peer.address.clear();
    }
    settings->vnet.reset();
    CHECK(has_error(validate(*settings), "wireguard.peers[0].auto_address"));
    auto& vnet = settings->vnet.emplace();
    CHECK(has_error(validate(*settings), "wireguard.peers[0].auto_address"));
    vnet.ipv6_pool = "fd23::/48";
    vnet.per_account_ipv6_prefix = 127;
    CHECK(has_error(validate(*settings), "vnet.per_account_ipv6_prefix"));
    vnet.per_account_ipv6_prefix = 64;
    REQUIRE(check(*settings).empty());
    auto ports = tau::edge::node::wireguard_devices(*settings);
    REQUIRE(ports.front().addresses.size() == 1);
    CHECK(ports.front().addresses.front().size() == 16);
    vnet.ipv6_pool.clear();
    vnet.ipv4_pool = "100.64.0.0/24";
    REQUIRE(check(*settings).empty());
    ports = tau::edge::node::wireguard_devices(*settings);
    REQUIRE(ports.front().addresses.size() == 1);
    CHECK(ports.front().addresses.front().size() == 4);
    for (auto text : {"10.0.0.0/25", "10.1.0.1/24", "fd00::/8", "0.0.0.0/0", "10.0.0.0/08", "invalid"})
    {
        vnet.ipv4_pool = text;
        CHECK_MESSAGE(has_error(check(*settings), "wireguard"), text);
    }
}

TEST_CASE("WireGuard subnet grants require canonical CIDRs, distinct owners and a matching address family")
{
    temp_directory root;
    auto settings = load(configure(root), check);
    REQUIRE(settings);
    auto& peers = settings->wireguard->peers;
    for (auto text : {"bad", "10.0.0.1", "10.0.0.0/32", "10.0.0.1/24", "fd42::1/64", "0.0.0.0/0", "::/0"})
    {
        peers[0].subnets = {text};
        CHECK_MESSAGE(has_error(validate(*settings), "wireguard.peers[0].subnets[0]"), text);
    }
    peers[0].subnets.assign(33, "10.0.0.0/8");
    CHECK(has_error(validate(*settings), "wireguard.peers[0].subnets"));
    peers[0].subnets = {"fd42::/64"};
    peers[1].subnets = {"fd42:0::/64"};
    CHECK(has_error(check(*settings), "wireguard", "duplicate subnet"));
    peers[1].subnets = {"fd42::/72"};
    REQUIRE(check(*settings).empty());
    peers[1].address.resize(1);
    CHECK(has_error(check(*settings), "wireguard", "family"));
}
} // namespace
