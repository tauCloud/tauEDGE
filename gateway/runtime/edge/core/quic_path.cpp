#include <pace/quic/custom_policies.hpp>

#include <edge/core/detail/address.hpp>
#include <edge/core/detail/quic_path.hpp>
#include <tau/transfer/detour_socket.hpp>

namespace tau::edge::detail
{
namespace
{
struct routed_policies : pace::quic::default_policies
{
    using packet_io = transfer::detour_socket<target>;
};
} // namespace

pace::task<pace::quic::connection_base> connect_quic(
    std::unique_ptr<datagram_session> session,
    target server,
    pace::tls::config tls
)
{
    // QUIC needs a numeric endpoint. Only the outbound resolves a domain and
    // sends the packets. The nominal address is never handed to a system socket.
    pace::udp::endpoint peer{is_numeric_host(server.host) ? server.host : "192.0.2.1", server.port};
    auto name = server.host;
    auto& io = session->context();
    using socket = routed_policies::packet_io;
    auto connection = [&]
    {
        socket::offer({std::move(session), std::move(server), peer});
        struct withdraw
        {
            ~withdraw()
            {
                socket::withdraw();
            }
        } guard;
        return pace::quic::basic_connection<routed_policies>(io, tls);
    }();
    co_await connection.connect(std::move(peer), std::move(name));
    co_return std::move(connection);
}
} // namespace tau::edge::detail
