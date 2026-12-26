#include "hysteria2/loopback_support.hpp"

#include <tau/wave/peer_path.hpp>

TEST_CASE("hysteria2 carries TCP and UDP over one ICE mapping with an injected listener")
{
    using path = tau::wave::peer_path<destination>;
    using tau::wave::peer_grant;
    using tau::wave::peer_offer;
    using role = pace::p2p::ice_role;
    echo_handler handler;
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            auto a = co_await peer_offer::gather(pace::udp::socket(io, loopback(0)));
            auto b = co_await peer_offer::gather(pace::udp::socket(io, loopback(0)));
            const auto client_endpoint = a.socket.local_endpoint();
            const auto server_endpoint = b.socket.local_endpoint();
            const destination from{tau::proxy::ipv4_address{{127, 0, 0, 1}}, client_endpoint.port};
            const destination to{tau::proxy::ipv4_address{{127, 0, 0, 1}}, server_endpoint.port};
            auto deadline = pace::deadline::after(10s);
            peer_grant client_grant{b.local, {server_endpoint}, deadline, role::controlling};
            peer_grant server_grant{a.local, {client_endpoint}, deadline, role::controlled};
            co_await pace::with_task_group(
                {.deadline = deadline},
                [&](pace::task_group& readers) -> pace::task<void>
                {
                    auto opening = readers.spawn(path::open(readers, to, std::move(a), std::move(client_grant)));
                    auto incoming = co_await path::open(readers, from, std::move(b), std::move(server_grant));
                    auto outgoing = co_await std::move(opening);
                    hy2::server server(server_settings(), handler);
                    pace::quic::io::injected port{
                        .local = server_endpoint,
                        .send = [&](std::span<const std::byte> data,
                                    pace::udp::endpoint peer,
                                    pace::udp::packet_info) -> pace::task<std::size_t>
                        {
                            REQUIRE(peer.port == client_endpoint.port);
                            co_await incoming->send(from, data);
                            co_return data.size();
                        }
                    };
                    auto listener = server.listen_on(io, std::move(port));
                    hy2::datagram_transport transport;
                    transport.server = to;
                    transport.open = [&]() -> pace::task<std::unique_ptr<tau::proxy::datagram_session>>
                    { co_return std::move(outgoing); };
                    co_await pace::with_task_group(
                        [&](pace::task_group& group) -> pace::task<void>
                        {
                            (void)group.spawn(server.serve(*listener));
                            (void)group.spawn(
                                [&]() -> pace::task<void>
                                {
                                    std::vector<std::byte> data(65536);
                                    for (;;)
                                    {
                                        const auto packet = co_await incoming->receive(data);
                                        REQUIRE(packet.peer == from);
                                        listener->inject(std::span(data).first(packet.size), client_endpoint);
                                    }
                                }
                            );
                            hy2::client client(io, client_settings(0), transport);
                            auto stream = co_await client.connect({std::string("example.com"), 80});
                            const auto reply = co_await echo(*stream, "encrypted stream");
                            CHECK(reply == "encrypted stream");
                            auto udp = co_await client.open_datagram();
                            co_await udp->send({std::string("example.net"), 53}, bytes("query"));
                            std::array<std::byte, 64> response{};
                            const auto packet = co_await udp->receive(response);
                            CHECK(text(std::span(response).first(packet.size)) == "query");
                            client.close();
                            listener->close();
                            group.cancel();
                        }
                    );
                    co_await incoming->shutdown();
                }
            );
        }
    );
    CHECK(handler.sessions == 1);
    CHECK(handler.users == std::vector<std::string>{"alice", "alice"});
}
