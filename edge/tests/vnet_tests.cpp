#include <pace/runtime.hpp>
#include "config_test_support.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <stdexcept>
#include <string>
#include <vector>

#include <doctest/doctest.h>
#include <edge/core/directory.hpp>
#include <edge/services/vnet/addressing.hpp>
#include <edge/services/vnet/direct.hpp>
#include <edge/services/vnet/federation.hpp>
#include <edge/services/vnet/leases.hpp>
#include <edge/services/vnet/switch.hpp>
#include <tau/tun/packet.hpp>

namespace
{
using tau::edge::services::vnet::address_pool;
using tau::edge::services::vnet::assign_addresses;
using tau::edge::services::vnet::device;
using tau::edge::services::vnet::switch_table;
using tau::tun::ip_address;
using tau::tun::ip_prefix;

constexpr auto phone4 = ip_address::v4(10, 20, 0, 1);
constexpr auto laptop4 = ip_address::v4(10, 20, 0, 2);
constexpr auto server4 = ip_address::v4(10, 20, 0, 3);
const auto phone6 = ip_address::parse("fd12:3456::1").value();
const auto laptop6 = ip_address::parse("fd12:3456::2").value();

std::vector<std::byte> udp(ip_address source, ip_address destination, std::uint8_t hop_limit = 64)
{
    std::vector<std::byte> packet;
    tau::tun::build_udp(packet, {source, 1234}, {destination, 4321}, std::array{std::byte{1}}, hop_limit);
    return packet;
}

const device phone{"red", "phone", {phone4, phone6}, std::nullopt};
const device laptop{"red", "laptop", {laptop4, laptop6}, std::nullopt};

pace::crypto::secret_buffer key(unsigned value)
{
    pace::crypto::secret_buffer result(32);
    std::fill(result.begin(), result.end(), std::byte(value));
    return result;
}
} // namespace

TEST_CASE("directory leases reject stale, conflicting and unauthorized snapshots")
{
    using namespace std::chrono_literals;
    using directory = tau::edge::directory_entry<unsigned>;
    const auto now = directory::time_point{} + 1h;
    directory devices({20, 21}, 7s);
    CHECK_FALSE(devices.announce(0, {20}, 7s, now));
    CHECK_FALSE(devices.announce(1, {20}, 0s, now));
    CHECK_FALSE(devices.announce(1, {20}, 8s, now));
    CHECK_FALSE(devices.announce(1, {20}, 7s, directory::time_point::max() - 6s));
    REQUIRE(devices.announce(1, {20}, 7s, now));
    CHECK_FALSE(devices.announce(2, {20, 22}, 7s, now));
    CHECK_FALSE(devices.announce(1, {21}, 7s, now));
    CHECK(devices.revision() == 1);
    CHECK(devices.contains(20, now + 6s));
    CHECK_FALSE(devices.contains(20, now + 7s));
    CHECK(devices.active(now + 8s).empty());
    REQUIRE(devices.announce(2, {21}, 7s, now + 9s));
    CHECK_FALSE(devices.contains(20, now + 9s));
    REQUIRE(devices.announce(2, {21}, 7s, now + 10s));
    CHECK(devices.contains(21, now + 16s));
    devices.disconnect();
    CHECK_FALSE(devices.contains(21, now + 16s));
    CHECK_FALSE(devices.announce(1, {20}, 7s, now + 16s));
    CHECK_FALSE(devices.announce(2, {20}, 7s, now + 16s));
    REQUIRE(devices.announce(2, {21}, 7s, now + 16s));
    REQUIRE(devices.announce(3, {}, 7s, now + 17s));
    CHECK_FALSE(devices.announce(2, {21}, 7s, now + 18s));
    CHECK(devices.active(now + 18s).empty());
}

TEST_CASE("vnet federation scopes identical hosts per account and never routes peer traffic onward")
{
    using namespace tau::edge::services::vnet;
    constexpr auto west = ip_address::v4(10, 20, 0, 20);
    constexpr auto east = ip_address::v4(10, 20, 0, 21);
    constexpr auto north = ip_address::v4(10, 20, 0, 22);
    constexpr auto private_host = ip_address::v4(10, 20, 0, 23);
    const std::vector<membership> accounts{
        {"red", {}, 0, {{"pc", key(1), 20, {}}, {"desk", key(2), 23, {}}}},
        {"blue", {}, 0, {{"pc", key(3), 20, {}}}}
    };
    const std::vector<device> local{
        {"red", "pc", {west}, {}},
        {"blue", "pc", {west}, {}},
        {"red", "desk", {private_host}, {}}
    };
    link_options opts{{}, {}, ip_prefix::parse("10.20.0.0/24").value()};
    opts.node_id = "west";
    opts.links = {
        {"east", "red", key(4), {20}, {21}},
        {"east", "blue", key(5), {20}, {21}},
        {"north", "red", key(6), {20}, {22}}
    };
    const federation routes(opts, accounts, local);
    CHECK(routes.from_peer(0, udp(east, west)) == 0);
    CHECK(routes.from_peer(1, udp(east, west)) == 1);
    CHECK(routes.from_peer(2, udp(north, west)) == 0);
    CHECK_FALSE(routes.from_peer(0, udp(east, north)));
    CHECK_FALSE(routes.from_peer(0, udp(north, west)));
    CHECK_FALSE(routes.from_peer(0, udp(east, private_host)));
    CHECK_FALSE(routes.from_peer(0, udp(ip_address::v4(10, 20, 1, 21), west)));
    CHECK_FALSE(routes.from_peer(0, udp(east, west, 0)));
    CHECK_FALSE(routes.from_peer(0, {}));
    CHECK_FALSE(routes.from_device(0, udp(private_host, east)));
    CHECK_FALSE(routes.from_device(2, udp(private_host, east)));
    CHECK_FALSE(routes.from_device(1, udp(west, north)));
    const auto exported = routes.from_device(1, udp(west, east));
    REQUIRE(exported);
    CHECK(exported->link);
    CHECK(exported->index == 1);
    const auto internal = routes.from_device(2, udp(private_host, west));
    REQUIRE(internal);
    CHECK_FALSE(internal->link);
    CHECK(internal->index == 0);
    CHECK(routes.binding(0) != routes.binding(1));

    auto leased = opts;
    leased.links[0].directory = true;
    federation live(leased, accounts, local);
    auto& directory = live.directory(0);
    CHECK_FALSE(live.from_device(0, udp(west, east)));
    CHECK_FALSE(live.from_peer(0, udp(east, west)));
    CHECK_FALSE(directory.announce(1, {20}, federation::lease));
    REQUIRE(directory.announce(1, {21}, federation::lease));
    CHECK(live.from_device(0, udp(west, east)));
    CHECK(live.from_peer(0, udp(east, west)) == 0);
    CHECK_FALSE(live.from_peer(0, udp(east, north)));
    REQUIRE(directory.announce(2, {}, federation::lease));
    CHECK_FALSE(directory.announce(1, {21}, federation::lease));
    CHECK_FALSE(live.from_device(0, udp(west, east)));
    CHECK_FALSE(live.from_peer(0, udp(east, west)));
    CHECK(live.from_peer(1, udp(east, west)) == 1); // legacy account on the same endpoint
    REQUIRE(directory.announce(3, {21}, federation::lease));
    directory.disconnect();
    CHECK_FALSE(live.from_device(0, udp(west, east)));
    CHECK_FALSE(live.from_peer(0, udp(east, west)));

    auto peer = opts;
    peer.node_id = "east";
    peer.links = {{"west", "red", key(4), {21}, {20}, link_endpoint{}}};
    const std::vector<membership> users{{"red", {}, 0, {{"phone", key(7), 21, {}}}}};
    const std::vector<device> remotes{{"red", "phone", {east}, {}}};
    CHECK(routes.binding(0) == federation(peer, users, remotes).binding(0));
    peer.links[0].remote_hosts.push_back(23);
    CHECK(routes.binding(0) != federation(peer, users, remotes).binding(0));
    const federation expanded(peer, users, remotes);
    std::reverse(peer.links[0].remote_hosts.begin(), peer.links[0].remote_hosts.end());
    CHECK(expanded.binding(0) == federation(peer, users, remotes).binding(0));

    auto invalid = [&](const link_options& config)
    { CHECK_THROWS_AS((void)federation(config, accounts, local), std::invalid_argument); };
    auto dynamic = accounts;
    dynamic[0].devices.clear();
    CHECK_THROWS_AS((void)federation(opts, dynamic, local), std::invalid_argument);
    auto duplicate = opts;
    duplicate.links[2].peer = "east";
    invalid(duplicate);
    auto missing = opts;
    missing.node_id.clear();
    invalid(missing);
    for (auto bad : std::vector<std::vector<unsigned>>{{}, {10}, {255}, {20}, {21, 21}, {22}})
    {
        auto cfg = opts;
        cfg.links[0].remote_hosts = bad;
        invalid(cfg);
    }
    opts.links[0].token = key(5);
    invalid(opts);
    opts.links[0].token = key(1);
    invalid(opts);
}

TEST_CASE("vnet lease editors exclude readers and writers even after replacing the snapshot")
{
    using tau::edge::services::vnet::lease_file;
    using mode = lease_file::mode;
    tau::edge::testing::temp_directory root;
    const auto path = root.path() / "leases.json";
    const std::array pools{address_pool{ip_prefix::parse("10.23.0.0/29").value(), 29}};
    std::vector<device> peers{{"red", "phone", {}, std::nullopt}};
    {
        lease_file init(path, mode::initialize);
        init.assign("node", peers, pools);
        REQUIRE(init.commit() == 1);
    }
    peers[0].addresses.clear();
    peers.push_back({"red", "laptop", {}, std::nullopt});
    {
        lease_file edit(path, mode::refresh);
        edit.assign("node", peers, pools);
        REQUIRE(edit.commit() == 2);
        CHECK_THROWS((void)lease_file(path, mode::read));
        CHECK_THROWS((void)lease_file(path, mode::refresh));
        CHECK_THROWS((void)edit.commit());
        peers[0].addresses.clear();
        peers[1].addresses.clear();
        CHECK_THROWS_AS(edit.assign("node", peers, pools), std::logic_error);
    }
    lease_file read(path, mode::read);
    CHECK_NOTHROW(read.assign("node", peers, pools));
}

TEST_CASE("vnet exit routes authorize only the selected peer, prefixes and direct client addresses")
{
    auto client = phone;
    auto exit = laptop;
    auto other = device{"red", "other", {server4}, std::nullopt};
    client.allow = std::vector<std::string>{"laptop"};
    client.subnets = {ip_prefix::parse("192.168.42.0/24").value()};
    client.exit_via = "laptop";
    client.exit_routes = {ip_prefix::parse("192.0.2.0/24").value(), ip_prefix::parse("2001:db8::8/128").value()};
    exit.allow = std::vector<std::string>{"phone", "other"};
    const switch_table table({client, exit, other});
    const auto v4 = ip_address::v4(192, 0, 2, 8);
    const auto v6 = ip_address::parse("2001:db8::8").value();
    const auto lan = ip_address::v4(192, 168, 42, 1);
    CHECK(table.forward(0, udp(phone4, v4)) == 1);
    CHECK(table.forward(1, udp(v4, phone4)) == 0);
    CHECK(table.forward(0, udp(phone6, v6)) == 1);
    CHECK(table.forward(1, udp(v6, phone6)) == 0);
    CHECK_FALSE(table.forward(0, udp(phone4, ip_address::v4(192, 0, 3, 8))));
    CHECK_FALSE(table.forward(0, udp(lan, v4)));
    CHECK_FALSE(table.forward(1, udp(v4, lan)));
    CHECK_FALSE(table.forward(1, udp(v4, server4)));
    CHECK_FALSE(table.forward(2, udp(server4, v4)));
    CHECK_FALSE(table.forward(2, udp(v4, phone4)));
    CHECK_FALSE(table.forward(0, udp(laptop4, v4)));
    CHECK_FALSE(table.forward(1, udp(server4, phone4)));
    CHECK_FALSE(table.forward(1, udp(v4, ip_address::v4(192, 0, 2, 9))));
    CHECK(table.forward(0, udp(phone4, laptop4)) == 1);

    for (const auto* bad :
         {"0.0.0.0/0",
          "10.1.2.3/32",
          "100.64.0.0/10",
          "127.0.0.1/32",
          "192.0.0.0/8",
          "169.254.0.0/16",
          "224.0.0.0/4",
          "::/0",
          "fd12::/16",
          "fe80::/10",
          "2001:db8::1/64",
          "192.0.2.1/32"})
    {
        auto invalid = client;
        invalid.exit_routes.push_back(ip_prefix::parse(bad).value());
        CHECK_THROWS_AS((void)switch_table({invalid, exit, other}), std::invalid_argument);
    }
    SUBCASE("no implicit grants")
    {
        exit.allow.reset();
    }
    SUBCASE("access to the peer itself is insufficient")
    {
        client.allow.reset();
    }
    SUBCASE("no self routing")
    {
        client.exit_via = "phone";
    }
    SUBCASE("missing exit address family")
    {
        exit.addresses.pop_back();
    }
    SUBCASE("cross account")
    {
        exit.account = "blue";
    }
    SUBCASE("overlapping device IP")
    {
        other.addresses = {v4};
    }
    CHECK_THROWS_AS((void)switch_table({client, exit, other}), std::invalid_argument);
}

TEST_CASE("vnet assigns deterministic dual-stack account prefixes and preserves manually reserved hosts")
{
    const std::array pools{
        address_pool{ip_prefix::parse("100.64.0.0/29").value(), 30},
        address_pool{ip_prefix::parse("fd12:3456::/125").value(), 126}
    };
    std::vector<device> peers{
        {"red", "phone", {}, std::nullopt},
        {"blue", "phone", {}, std::nullopt},
        {"red", "laptop", {}, std::nullopt},
        {"blue", "laptop", {}, std::nullopt},
    };
    auto reversed = peers;
    std::ranges::reverse(reversed);
    assign_addresses(peers, pools);
    assign_addresses(reversed, pools);
    for (std::size_t i = 0; i < peers.size(); ++i)
    {
        REQUIRE(peers[i].addresses.size() == 2);
        CHECK(peers[i].addresses == reversed[peers.size() - i - 1].addresses);
        const auto host = peers[i].addresses[0].bytes[3] & 3;
        CHECK((host == 1 || host == 2));
        CHECK((peers[i].addresses[1].bytes[15] & 3) != 0);
    }
    const switch_table table(peers);
    for (std::size_t i = 0; i < pools.size(); ++i)
    {
        const auto& a = peers[0].addresses[i];
        const auto& b = peers[1].addresses[i];
        const auto& c = peers[2].addresses[i];
        const ip_prefix account{a, pools[i].account_prefix};
        CHECK(pools[i].network.contains(a));
        CHECK(pools[i].network.contains(b));
        CHECK(account.contains(c));
        CHECK_FALSE(account.contains(b));
        CHECK(table.forward(0, udp(a, c)) == 2);
        CHECK_FALSE(table.forward(0, udp(a, b)));
    }
    auto manual = peers[0];
    manual.id = "fixed";
    std::vector<device> mixed{manual, {"red", "phone", {}, std::nullopt}};
    assign_addresses(mixed, pools);
    CHECK(mixed[0].addresses == manual.addresses);
    CHECK(mixed[1].addresses[0] != manual.addresses[0]);
    CHECK(mixed[1].addresses[1] != manual.addresses[1]);
    CHECK_NOTHROW(switch_table{mixed});
}

TEST_CASE("vnet reserves surviving account prefixes and devices before allocating colliding new IDs")
{
    const std::array pools{
        address_pool{ip_prefix::parse("10.1.0.0/29").value(), 30},
        address_pool{ip_prefix::parse("fd12::/125").value(), 126}
    };
    // Both account and device IDs have matching low hash bits. The new ones sort first.
    std::vector<device> previous{{"e", "e", {}, std::nullopt}};
    assign_addresses(previous, pools);
    std::vector<device> next{
        {"a", "a", {}, std::nullopt},
        {"e", "a", {}, std::nullopt},
        {"e", "e", {}, std::nullopt},
    };
    auto transient = next;
    assign_addresses(transient, pools);
    CHECK(transient[0].addresses == previous[0].addresses);
    assign_addresses(next, pools, previous);
    CHECK(next[2].addresses == previous[0].addresses);
    for (std::size_t i = 0; i < pools.size(); ++i)
    {
        const ip_prefix original{previous[0].addresses[i], pools[i].account_prefix};
        CHECK(original.contains(next[1].addresses[i]));
        CHECK_FALSE(original.contains(next[0].addresses[i]));
        CHECK(next[1].addresses[i] != next[2].addresses[i]);
    }
    // Removing earlier IDs cannot cause an existing device to move back into their slots.
    std::vector<device> remaining{{"e", "a", {}, std::nullopt}};
    assign_addresses(remaining, pools, next);
    CHECK(remaining[0].addresses == next[1].addresses);
}

TEST_CASE("vnet validates historical leases before dropping or extending them")
{
    const std::array pools{address_pool{ip_prefix::parse("10.1.0.0/29").value(), 30}};
    const auto lease = [](const char* account, const char* id, unsigned host)
    { return device{account, id, {ip_address::v4(10, 1, 0, static_cast<std::uint8_t>(host))}, std::nullopt}; };
    const auto valid = lease("red", "a", 1);
    const auto rejects = [&](std::vector<device> prior)
    {
        std::vector<device> next{{"red", "a", {}, std::nullopt}};
        CHECK_THROWS_AS(assign_addresses(next, pools, prior), std::invalid_argument);
    };
    rejects({valid, valid});
    rejects({valid, lease("red", "b", 1)});
    rejects({valid, lease("red", "b", 5)});
    rejects({valid, lease("blue", "a", 2)});
    rejects({valid, lease("blue", "b", 4)});
    rejects({lease("red", "a", 3)});
    rejects({lease("red", "a", 10)});
    rejects({device{"red", "a", {phone6}, std::nullopt}});
    rejects({device{"red", "a", {}, std::nullopt}});
    std::vector<device> peers{lease("red", "manual", 1), {"red", "a", {}, std::nullopt}};
    const std::array prior{valid};
    CHECK_THROWS_AS(assign_addresses(peers, pools, prior), std::invalid_argument);
}

TEST_CASE("vnet rejects exhausted prefixes and unsupported automatic address pools")
{
    const std::array tiny{address_pool{ip_prefix::parse("10.1.0.0/30").value(), 30}};
    std::vector<device> devices{{"red", "a", {}, std::nullopt}, {"blue", "a", {}, std::nullopt}};
    auto trial = devices;
    CHECK_THROWS_AS(assign_addresses(trial, tiny), std::invalid_argument);
    std::vector<device> fixed{{"red", "a", {}, std::nullopt}};
    assign_addresses(fixed, tiny);
    const auto first = fixed.front().addresses;
    fixed.front().id = "reserved";
    fixed.push_back({"red", "a", {}, std::nullopt});
    assign_addresses(fixed, tiny);
    CHECK(fixed.front().addresses == first);
    CHECK(fixed.back().addresses != first);
    devices[1] = {"red", "b", {}, std::nullopt};
    devices.push_back({"red", "c", {}, std::nullopt});
    CHECK_THROWS_AS(assign_addresses(devices, tiny), std::invalid_argument);
    for (const auto text :
         {"10.1.0.1/24",
          "10.0.0.0/31",
          "100.0.0.0/8",
          "0.0.0.0/0",
          "198.51.100.0/24",
          "2001:db8::/48",
          "fd00::/7",
          "fe80::/10",
          "::/0"})
    {
        CAPTURE(text);
        const auto cidr = ip_prefix::parse(text).value();
        const std::array invalid{address_pool{cidr, static_cast<std::uint8_t>(cidr.address.size() == 4 ? 30 : 64)}};
        std::vector<device> pending{{"red", "a", {}, std::nullopt}};
        CHECK_THROWS_AS(assign_addresses(pending, invalid), std::invalid_argument);
    }
}

TEST_CASE("vnet uses the same account-scoped longest prefix for source and destination, direct IPs first")
{
    auto a = phone;
    auto b = laptop;
    const auto server6 = ip_address::parse("fd12:3456::3").value();
    device c{"red", "server", {server4, server6}, std::nullopt};
    a.allow = std::vector<std::string>{"laptop", "server"};
    b.allow = std::vector<std::string>{"phone", "server"};
    c.allow = std::vector<std::string>{"phone", "laptop"};
    b.subnets = {ip_prefix::parse("10.20.0.0/16").value(), ip_prefix::parse("fd12:3456::/48").value()};
    c.subnets = {ip_prefix::parse("10.20.0.0/24").value(), ip_prefix::parse("fd12:3456::/64").value()};
    auto blue = a;
    blue.account = "blue";
    blue.allow = std::vector<std::string>{"laptop"};
    auto bridge = b;
    bridge.account = "blue";
    bridge.allow = std::vector<std::string>{"phone"};
    const switch_table table({a, b, c, blue, bridge});
    const auto broad6 = ip_address::parse("fd12:3456:0:1::7").value();
    const auto narrow6 = ip_address::parse("fd12:3456::7").value();
    for (const auto& [host, bridge_ip, broad, narrow] :
         {std::array{phone4, laptop4, ip_address::v4(10, 20, 1, 7), ip_address::v4(10, 20, 0, 7)},
          std::array{phone6, laptop6, broad6, narrow6}})
    {
        CHECK(table.forward(0, udp(host, bridge_ip)) == 1);
        CHECK(table.forward(0, udp(host, broad)) == 1);
        CHECK(table.forward(0, udp(host, narrow)) == 2);
        CHECK(table.forward(3, udp(host, narrow)) == 4);
        CHECK(table.forward(1, udp(broad, host)) == 0);
        CHECK(table.forward(2, udp(narrow, host)) == 0);
        CHECK(table.forward(1, udp(broad, narrow)) == 2);
        CHECK_FALSE(table.forward(1, udp(narrow, host)));
        CHECK_FALSE(table.forward(2, udp(bridge_ip, host)));
        CHECK_FALSE(table.forward(2, udp(broad, host)));
        CHECK_FALSE(table.forward(1, udp(broad, broad)));
    }
    for (const auto& reserved : {ip_address::v4(10, 20, 0, 0), ip_address::v4(10, 20, 0, 255)})
    {
        CHECK_FALSE(table.forward(0, udp(phone4, reserved)));
        CHECK_FALSE(table.forward(2, udp(reserved, phone4)));
    }
    a.allow = std::vector<std::string>{"laptop"};
    const switch_table denied({a, b, c});
    CHECK_FALSE(denied.forward(0, udp(phone6, narrow6))); // Never fall back to laptop.
    CHECK(denied.forward(0, udp(phone6, broad6)) == 1);
}

TEST_CASE("vnet routed packets require explicit sender grants even when direct traffic is allowed")
{
    auto router = laptop;
    router.subnets = {ip_prefix::parse("192.168.12.0/24").value()};
    const auto lan = ip_address::v4(192, 168, 12, 4);
    const switch_table direct({phone, router});
    CHECK(direct.forward(0, udp(phone4, laptop4)) == 1);
    CHECK_FALSE(direct.forward(0, udp(phone4, lan)));
    CHECK_FALSE(direct.forward(1, udp(lan, phone4)));
    router.allow = std::vector<std::string>{"phone"};
    const switch_table one_way({phone, router});
    CHECK(one_way.forward(1, udp(lan, phone4)) == 0);
    CHECK_FALSE(one_way.forward(0, udp(phone4, lan)));
    auto duplicate = phone;
    duplicate.subnets = router.subnets;
    CHECK_THROWS_AS(switch_table({router, duplicate}), std::invalid_argument);
    for (const auto text :
         {"0.0.0.0/0",
          "10.0.0.1/24",
          "10.0.0.0/32",
          "127.0.0.0/8",
          "172.0.0.0/8",
          "192.168.0.0/15",
          "224.0.0.0/4",
          "::/0",
          "fd00::/128",
          "fe80::/64",
          "ff00::/8"})
    {
        CAPTURE(text);
        router.subnets = {ip_prefix::parse(text).value()};
        CHECK_THROWS_AS(switch_table({phone, router}), std::invalid_argument);
    }
}

TEST_CASE("vnet scopes overlapping IPv4, IPv6 and device IDs to the authenticated sender's account")
{
    const switch_table table({
        phone,
        laptop,
        {"blue", "phone", {phone4, phone6}, std::nullopt},
        {"blue", "laptop", {laptop4, laptop6}, std::nullopt},
        {"blue", "server", {server4}, std::nullopt},
    });
    for (const auto& packet : {udp(phone4, laptop4), udp(phone6, laptop6)})
    {
        CHECK(table.forward(0, packet) == 1);
        CHECK(table.forward(2, packet) == 3);
        CHECK_FALSE(table.forward(5, packet));
    }
    CHECK(table.forward(2, udp(phone4, server4)) == 4);
    CHECK_FALSE(table.forward(0, udp(phone4, server4)));
    CHECK_FALSE(table.forward(0, udp(server4, laptop4))); // Source belongs only to a different account.
    CHECK_FALSE(table.forward(2, udp(server4, laptop4))); // Source is another device in this account.
    CHECK_FALSE(table.forward(0, udp(laptop6, laptop6)));
    CHECK_FALSE(table.forward(0, udp(phone4, phone4)));
    CHECK_FALSE(table.forward(0, udp(phone6, phone6)));
    CHECK_FALSE(table.forward(0, udp(phone4, ip_address::v4(192, 0, 2, 1))));
}

TEST_CASE("vnet allow applies to outgoing traffic and distinguishes an empty list from no list")
{
    auto source = phone;
    auto destination = laptop;
    source.allow = std::vector<std::string>{"laptop"};
    destination.allow = std::vector<std::string>{};
    const switch_table table({source, destination, {"red", "server", {server4}, std::nullopt}});
    CHECK(table.forward(0, udp(phone4, laptop4)) == 1);
    CHECK(table.forward(0, udp(phone6, laptop6)) == 1);
    CHECK_FALSE(table.forward(0, udp(phone4, server4)));
    CHECK_FALSE(table.forward(1, udp(laptop4, phone4)));
    CHECK_FALSE(table.forward(1, udp(laptop6, phone6)));
    CHECK(table.forward(2, udp(server4, laptop4)) == 1);
    CHECK(table.forward(2, udp(server4, phone4)) == 0);
}

TEST_CASE("vnet rejects ambiguous identities, duplicate address families and invalid allow lists")
{
    CHECK_THROWS_AS(switch_table({{"", "id", {phone4}, std::nullopt}}), std::invalid_argument);
    CHECK_THROWS_AS(switch_table({{"red", "", {phone4}, std::nullopt}}), std::invalid_argument);
    CHECK_THROWS_AS(switch_table({{"red", "id", {}, std::nullopt}}), std::invalid_argument);
    CHECK_THROWS_AS(switch_table({{"red", "id", {phone4, laptop4}, std::nullopt}}), std::invalid_argument);
    CHECK_THROWS_AS(switch_table({{"red", "id", {phone6, laptop6}, std::nullopt}}), std::invalid_argument);
    CHECK_THROWS_AS(switch_table({phone, {"red", "phone", {laptop4}, std::nullopt}}), std::invalid_argument);
    for (const auto& duplicate : {phone4, phone6})
    {
        CHECK_THROWS_AS(switch_table({phone, {"red", "other", {duplicate}, std::nullopt}}), std::invalid_argument);
    }
    for (const auto& allow : std::vector<std::vector<std::string>>{{"phone"}, {"server"}, {"laptop", "laptop"}})
    {
        auto source = phone;
        source.allow = allow;
        CHECK_THROWS_AS(
            switch_table({source, laptop, {"blue", "server", {server4}, std::nullopt}}),
            std::invalid_argument
        );
    }
}

TEST_CASE("vnet rejects non-unicast, local and mapped addresses")
{
    auto malformed = phone4;
    malformed.bytes[15] = 1;
    CHECK_THROWS_AS(switch_table({{"red", "id", {malformed}, std::nullopt}}), std::invalid_argument);
    malformed.version = static_cast<tau::tun::ip_version>(5);
    CHECK_THROWS_AS(switch_table({{"red", "id", {malformed}, std::nullopt}}), std::invalid_argument);
    for (const auto text :
         {"0.0.0.0",
          "127.0.0.1",
          "169.254.0.1",
          "224.0.0.1",
          "255.255.255.255",
          "::",
          "::1",
          "fe80::1",
          "ff02::1",
          "::ffff:192.0.2.1"})
    {
        CAPTURE(text);
        const auto address = ip_address::parse(text);
        REQUIRE(address);
        CHECK_THROWS_AS(switch_table({{"red", "phone", {*address}, std::nullopt}}), std::invalid_argument);
    }
}

TEST_CASE("vnet rejects malformed inner IP, hidden suffixes, extension headers and fragments")
{
    const switch_table table({phone, laptop});
    CHECK_FALSE(table.forward(0, {}));
    for (const auto& [source, destination] : {std::pair{phone4, laptop4}, std::pair{phone6, laptop6}})
    {
        auto packet = udp(source, destination);
        REQUIRE(table.forward(0, packet) == 1);
        CHECK_FALSE(table.forward(0, udp(source, destination, 0)));
        CHECK_FALSE(table.forward(0, std::span(packet).first(packet.size() - 1)));
        packet.push_back(std::byte{});
        REQUIRE(tau::tun::parse_ip(packet));
        CHECK_FALSE(table.forward(0, packet));
        std::vector<std::vector<std::byte>> fragments;
        tau::tun::build_fragments(
            fragments,
            source,
            destination,
            tau::tun::ip_protocol::udp,
            std::array<std::byte, 128>{},
            123,
            96
        );
        REQUIRE(fragments.size() > 1);
        for (const auto& fragment : fragments)
        {
            const auto ip = tau::tun::parse_ip(fragment);
            REQUIRE(ip);
            REQUIRE(ip->fragment);
            CHECK_FALSE(table.forward(0, fragment));
        }
    }
    auto packet = udp(phone4, laptop4);
    packet[10] ^= std::byte{1}; // Bad IPv4 checksum.
    CHECK_FALSE(table.forward(0, packet));
    packet = udp(phone4, laptop4);
    packet.insert(packet.begin() + 20, 4, std::byte{1}); // Four single-byte NOP options.
    packet[0] = std::byte{0x46};
    packet[3] = static_cast<std::byte>(packet.size());
    packet[10] = packet[11] = std::byte{};
    const auto sum = tau::tun::checksum_fold(tau::tun::checksum_partial(std::span(packet).first(24)));
    packet[10] = static_cast<std::byte>(sum >> 8);
    packet[11] = static_cast<std::byte>(sum & 0xff);
    REQUIRE(tau::tun::parse_ip(packet));
    CHECK_FALSE(table.forward(0, packet));
    // An atomic IPv6 fragment parses as a full IP packet. The extension header still disqualifies it.
    std::vector<std::vector<std::byte>> atomic;
    tau::tun::build_fragments(atomic, phone6, laptop6, tau::tun::ip_protocol::udp, std::array<std::byte, 8>{}, 123, 96);
    REQUIRE(atomic.size() == 1);
    const auto ip = tau::tun::parse_ip(atomic.front());
    REQUIRE(ip);
    REQUIRE_FALSE(ip->fragment);
    CHECK_FALSE(table.forward(0, atomic.front()));
}

TEST_CASE("node egress is explicit, external, bound to one device and subordinate to virtual routes")
{
    auto client = phone;
    client.node_routes = {*ip_prefix::parse("0.0.0.0/0"), *ip_prefix::parse("2001:db8::/64")};
    client.allow = std::vector<std::string>{"laptop"};
    client.exit_via = "laptop";
    client.exit_routes = {*ip_prefix::parse("192.0.2.128/25")};
    auto peer = laptop;
    peer.allow = std::vector<std::string>{"phone"};
    const switch_table table({client, peer});
    const auto remote = ip_address::v4(192, 0, 2, 7);
    CHECK(table.node_egress(0, udp(phone4, remote), false));
    CHECK(table.node_egress(0, udp(remote, phone4), true));
    CHECK_FALSE(table.node_egress(1, udp(laptop4, remote), false));
    CHECK_FALSE(table.node_egress(0, udp(laptop4, remote), false));
    CHECK_FALSE(table.node_egress(0, udp(remote, laptop4), true));
    CHECK_FALSE(table.node_egress(0, udp(phone4, remote, 0), false));
    CHECK_FALSE(table.node_egress(0, udp(phone4, ip_address::v4(192, 0, 2, 129)), false));
    CHECK(table.node_egress(0, udp(phone6, *ip_address::parse("2001:db8::1")), false));
    CHECK_FALSE(table.node_egress(0, udp(phone6, *ip_address::parse("2001:db8:1::1")), false));
    for (const auto* ip : {"10.20.0.2", "127.0.0.1", "169.254.169.254", "100.64.0.1", "224.0.0.1", "0.0.0.0"})
    {
        CHECK_FALSE(table.node_egress(0, udp(phone4, *ip_address::parse(ip)), false));
    }
    client.node_routes = {*ip_prefix::parse("127.0.0.0/8")};
    CHECK_THROWS_AS(switch_table({client, peer}), std::invalid_argument);
}

TEST_CASE("node egress needs an explicit private grant for upstream networks")
{
    auto client = phone;
    client.node_routes = {*ip_prefix::parse("10.77.1.0/24")};
    const switch_table table({client, laptop});
    const auto remote = ip_address::v4(10, 77, 1, 12);
    CHECK(table.node_egress(0, udp(phone4, remote), false));
    CHECK(table.node_egress(0, udp(remote, phone4), true));
    CHECK_FALSE(table.node_egress(0, udp(phone4, ip_address::v4(10, 77, 2, 12)), false));
    CHECK_FALSE(table.node_egress(1, udp(laptop4, remote), false));
}

TEST_CASE("vnet: WireGuard direct paths require current grants and the authorized inner source")
{
    using namespace tau::edge::services::vnet;
    using namespace std::chrono_literals;
    pace::run(
        [](pace::io_context&) -> pace::task<void>
        {
            const auto a = ip_address::v4(10, 77, 0, 11);
            const auto b = ip_address::v4(10, 77, 0, 12);
            direct_paths left(a, {"127.0.0.1", 1}, "127.0.0.1");
            direct_paths right(b, {"127.0.0.1", 1}, "127.0.0.1");
            auto public_key = [](const direct_paths& item)
            {
                peer_key key;
                auto data = item.registration();
                std::copy(data.begin() + 1, data.end(), key.begin());
                return key;
            };
            auto payload = udp(a, b);
            auto reply = udp(b, a);
            REQUIRE_FALSE(co_await left.send(payload));
            auto to_right = grant(12, right.endpoint(), public_key(right));
            auto to_left = grant(11, left.endpoint(), public_key(left));
            co_await left.update(to_right);
            co_await right.update(to_left);
            packet received, returned;
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(left.receive([&](packet_view bytes)
                                                   { returned.assign(bytes.begin(), bytes.end()); }));
                    (void)group.spawn(right.receive([&](packet_view bytes)
                                                    { received.assign(bytes.begin(), bytes.end()); }));
                    (void)group.spawn(left.maintain());
                    (void)group.spawn(right.maintain());
                    for (unsigned i = 0; i < 100 && received.empty(); ++i)
                    {
                        co_await pace::sleep_for(40ms);
                        (void)co_await left.send(payload);
                    }
                    REQUIRE(received == payload);
                    REQUIRE(co_await right.send(reply));
                    for (unsigned i = 0; i < 50 && returned.empty(); ++i)
                    {
                        co_await pace::sleep_for(10ms);
                    }
                    CHECK(returned == reply);
                    // Several tasks share the UDP socket. Overlapping sends must queue instead of failing the link.
                    unsigned delivered = 0;
                    co_await pace::with_task_group(
                        [&](pace::task_group& senders) -> pace::task<void>
                        {
                            for (unsigned i = 0; i < 32; ++i)
                            {
                                (void)senders.spawn(
                                    [&]() -> pace::task<void> { delivered += co_await left.send(payload); }
                                );
                            }
                            co_return;
                        }
                    );
                    CHECK(delivered == 32);
                    auto forged = udp(phone4, b);
                    CHECK_FALSE(co_await left.send(forged));
                    packet revoke{std::byte(control::withdraw), std::byte{12}};
                    co_await left.update(revoke);
                    CHECK_FALSE(co_await left.send(payload));
                    co_await left.update(to_right);
                    CHECK_FALSE(co_await left.send(payload));
                    group.cancel();
                }
            );
        }
    );
}
