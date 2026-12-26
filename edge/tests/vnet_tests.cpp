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
using tau::edge::services::vnet::device;
using tau::tun::ip_address;
using tau::tun::ip_prefix;

constexpr auto phone4 = ip_address::v4(10, 20, 0, 1);
constexpr auto laptop4 = ip_address::v4(10, 20, 0, 2);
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
