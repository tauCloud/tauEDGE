// The TUN engine on a real device: kernel TCP and UDP sockets talk to addresses routed into the device and are
// answered by the engine's handlers. Needs root/administrator (and wintun.dll beside the binary on Windows), so it
// only runs with TAUEDGE_PRIVILEGED=1.
#include <pace/net/tcp.hpp>
#include <pace/net/udp.hpp>

#include <cstdlib>
#include <string_view>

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
                    co_await pace::with_deadline(
                        pace::deadline::after(120s),
                        [&]() -> pace::task<void>
                        {
                            for (const char* address : {"10.93.0.1", "fd00:93::1"})
                            {
                                auto client = co_await pace::tcp::connect({address, port::echo}, {.context = &io});
                                bool ok = false;
                                co_await echo_transfer(client, 8 << 20, 256 * 1024, ok);
                                CHECK_MESSAGE(ok, address);
                                client.close();

                                auto socket = pace::udp::open(io);
                                const auto payload = bytes("datagram through the engine");
                                (void)co_await socket.send(payload, {address, 53});
                                auto reply = co_await socket.receive();
                                CHECK(text(reply.data) == "datagram through the engine");
                                CHECK(reply.sender.port == 53);
                            }
                        }
                    );
                    CHECK(handler.streams_finished == 2);
                    CHECK(handler.sessions.size() == 4);
                    engine.stop();
                }
            );
        }
    );
    device->close();
}
