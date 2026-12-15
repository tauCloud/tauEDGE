// The TUN engine on a real device: kernel TCP and UDP sockets talk to addresses routed into the device and are
// answered by the engine's handlers. Needs root/administrator (and wintun.dll beside the binary on Windows), so it
// only runs with TAUEDGE_PRIVILEGED=1.
#include <pace/net/tcp.hpp>
#include <pace/net/udp.hpp>

#include <algorithm>
#include <cstdlib>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <edge/core/tun/tun_inbound.hpp>
#include <edge/tests/tun_test_support.hpp>
#include <tau/tun/device.hpp>

using namespace tun_test;

namespace
{
bool privileged()
{
    const char* value = std::getenv("TAUEDGE_PRIVILEGED");
    return value && std::string_view(value) == "1";
}
} // namespace

TEST_CASE("tun engine on a real device: kernel TCP echo and UDP at MTU 9000 (TAUEDGE_PRIVILEGED=1)")
{
    if (!privileged())
    {
        MESSAGE("skipped: set TAUEDGE_PRIVILEGED=1 and run as root/administrator");
        return;
    }
    tau::tun::device_config config;
#if defined(__linux__)
    config.name = "tauedge-test0";
#elif defined(_WIN32)
    config.name = "tauEDGE-test";
#endif
    config.mtu = 9000;
    config.addresses = {*tau::tun::ip_prefix::parse("10.92.0.1/24"), *tau::tun::ip_prefix::parse("fd00:92::1/64")};
    config.routes = {*tau::tun::ip_prefix::parse("10.93.0.0/24"), *tau::tun::ip_prefix::parse("fd00:93::/64")};
    auto device = tau::tun::device::create(config);
    REQUIRE_MESSAGE(device, (device ? "" : device.error().message()));

    test_handler handler;
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            tau::edge::tun::device_packet_io packets(io, *device);
            tau::edge::tun::tun_inbound engine(packets, "tun", tau::edge::tun::default_stack_config(), handler);
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(engine.run());
                    while (!engine.running())
                    {
                        co_await pace::yield();
                    }
                    // The host can also send unrelated traffic through the new adapter.
                    // Match each probe by its transport, local port and routed destination.
                    using namespace tau::edge;
                    std::vector<session_meta> probes;
                    co_await pace::with_deadline(
                        pace::deadline::after(120s),
                        [&]() -> pace::task<void>
                        {
                            for (const char* address : {"10.93.0.1", "fd00:93::1"})
                            {
                                auto client = co_await pace::tcp::connect({address, port::echo}, {.context = &io});
                                probes.push_back({
                                    .transport = network::tcp,
                                    .source = {"", client.local_endpoint().port},
                                    .destination = {address, port::echo},
                                });
                                bool ok = false;
                                co_await echo_transfer(client, 8 << 20, 256 * 1024, ok);
                                CHECK_MESSAGE(ok, address);
                                client.close();

                                auto socket = pace::udp::open(io);
                                const auto payload = bytes("datagram through the engine");
                                (void)co_await socket.send(payload, {address, 53});
                                auto reply = co_await socket.receive();
                                probes.push_back({
                                    .transport = network::udp,
                                    .source = {"", socket.local_endpoint().port},
                                    .destination = {address, 53},
                                });
                                CHECK(text(reply.data) == "datagram through the engine");
                                CHECK(reply.sender.port == 53);
                            }
                        }
                    );
                    CHECK(handler.streams_finished == 2);
                    for (const auto& probe : probes)
                    {
                        INFO(
                            probe.destination.host << ":" << probe.destination.port << " from port "
                                                   << probe.source.port
                        );
                        const auto matches = std::ranges::count_if(
                            handler.sessions,
                            [&](const session_meta& session)
                            {
                                return session.transport == probe.transport && session.source.port == probe.source.port
                                       && session.destination == probe.destination;
                            }
                        );
                        CHECK(matches == 1);
                    }
                    engine.stop();
                }
            );
        }
    );
    device->close();
}
