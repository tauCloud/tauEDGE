#pragma once

#include "tls13.hpp"

#include <optional>

#include <tau/proxy/reality/reality.hpp>
#include <tau/proxy/vless/detail/io.hpp>

namespace tau::proxy::reality
{
using vless::detail::read_buffer;

/// The record layer of an authenticated connection.
struct connection::state
{
    state(
        pace::tcp::stream stream,
        read_buffer unread,
        tls13::traffic_keys read_keys,
        tls13::traffic_keys write_keys,
        client_info who,
        std::uint64_t sent
    )
        : transport(std::move(stream))
        , rx(std::move(unread))
        , reader(std::move(read_keys))
        , writer(std::move(write_keys))
        , info(std::move(who))
        , bytes_sent(sent)
    {
    }

    pace::tcp::stream transport;
    /// Transport bytes not yet processed by TLS.
    read_buffer rx;
    tls13::traffic_keys reader;
    tls13::traffic_keys writer;
    client_info info;
    /// The plaintext of the record being returned: a view into rx, whose record is consumed once it is drained.
    std::span<std::byte> plaintext{};
    std::size_t record_size = 0;
    bool read_closed = false;
    bool raw_read = false;
    bool raw_write = false;
    bool key_update_pending = false;
    std::vector<std::byte> tx;
    /// Go's dynamic record sizing state (crypto/tls maxPayloadSizeForWrite), so records grow as the reference's do.
    std::uint64_t bytes_sent = 0;
    std::uint32_t packets_sent = 0;
};
} // namespace tau::proxy::reality
