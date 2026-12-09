#include "vision_stream.hpp"

namespace tau::proxy::vless::detail
{
std::unique_ptr<tau::proxy::stream> make_vision_server_stream(
    std::unique_ptr<xtls_connection> connection,
    read_buffer,
    const tau::proxy::uuid&
)
{
    connection->close();
    throw_protocol_error("VLESS: xtls-rprx-vision is not implemented yet");
}
} // namespace tau::proxy::vless::detail
