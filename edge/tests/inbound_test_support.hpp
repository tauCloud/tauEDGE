#pragma once

// Shared by the proxy inbound tests: a handler that echoes, and a helper that serves an inbound around a test body.

#include <pace/net.hpp>
#include <pace/runtime.hpp>

#include <array>
#include <cstddef>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <edge/core/outbound.hpp>
#ifndef TAUEDGE_GATEWAY_ONLY
#include <edge/core/inbound/proxy_inbound.hpp>
#endif

namespace tau::edge::testing
{
/// Records every session and echoes it: stream bytes back to the client, datagrams back as from the destination
/// they were sent to.
class echo_handler : public session_handler
{
public:
    pace::task<void> handle_stream(session_meta session, std::unique_ptr<stream> client) override
    {
        streams.push_back(std::move(session));
        try
        {
            std::array<std::byte, 4096> buffer{};
            while (const auto count = co_await client->read_some(buffer))
            {
                co_await client->write_all(std::span(buffer).first(count));
            }
            co_await client->shutdown_write();
        }
        catch (const std::exception&)
        {
        }
        ++streams_ended;
    }

    pace::task<void> handle_datagram(session_meta session, std::unique_ptr<datagram_session> client) override
    {
        datagrams.push_back(std::move(session));
        try
        {
            std::array<std::byte, 2048> buffer{};
            while (true)
            {
                const auto datagram = co_await client->receive(buffer);
                co_await client->send(datagram.peer, std::span(buffer).first(datagram.size));
            }
        }
        catch (const std::exception&)
        {
        }
        ++datagrams_ended;
    }

    std::vector<session_meta> streams;
    std::vector<session_meta> datagrams;
    int streams_ended = 0;
    int datagrams_ended = 0;
};

/// Runs `inbound` while `body(inbound)` runs, then stops it and waits for run() to return.
template <class Inbound, class Body>
pace::task<void> serving(Inbound& inbound, Body body)
{
    co_await pace::with_task_group(
        [&](pace::task_group& group) -> pace::task<void>
        {
            auto running = group.spawn(inbound.run());
            co_await body();
            inbound.stop();
            co_await std::move(running);
        }
    );
}

/// Reads from `connection` until `text` has arrived; returns everything read.
template <class Stream>
pace::task<std::string> read_until(Stream& connection, std::string_view text)
{
    std::string received;
    std::array<std::byte, 1024> buffer{};
    while (received.find(text) == std::string::npos)
    {
        const auto count = co_await connection.read_some(buffer);
        if (count == 0)
        {
            break;
        }
        received.append(pace::as_string_view(std::span(buffer).first(count)));
    }
    co_return received;
}

/// Writes `text`, then reads back as many bytes.
template <class Stream>
pace::task<std::string> echo_once(Stream& connection, std::string text)
{
    co_await connection.write_all(pace::as_bytes(text));
    const auto reply = co_await pace::read_exact(connection, text.size());
    co_return std::string(pace::as_string_view(reply));
}
} // namespace tau::edge::testing
