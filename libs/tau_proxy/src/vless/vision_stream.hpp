#pragma once

#include <memory>

#include <tau/proxy/uuid.hpp>
#include <tau/proxy/vless/detail/io.hpp>
#include <tau/proxy/vless/xtls.hpp>

namespace tau::proxy::vless::detail
{
/// The server side of a VLESS request with the xtls-rprx-vision flow: unpads what the client sends, pads what the
/// server sends, and switches each direction to the raw transport when Vision says so. Also sends the response
/// header with the first write. `sent_id` is the user id exactly as the client sent it (Vision prefixes it).
std::unique_ptr<tau::proxy::stream> make_vision_server_stream(
    std::unique_ptr<xtls_connection> connection,
    read_buffer leftover,
    const tau::proxy::uuid& sent_id
);
/// The client side: pads what the client sends, unpads what it reads after the response header. `request` (the VLESS
/// request header) goes out with the first write.
std::unique_ptr<tau::proxy::stream> make_vision_client_stream(
    std::unique_ptr<xtls_connection> connection,
    std::vector<std::byte> request,
    const tau::proxy::uuid& id
);
} // namespace tau::proxy::vless::detail
