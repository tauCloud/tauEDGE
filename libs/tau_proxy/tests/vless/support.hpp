#pragma once

#include <pace/net/tcp.hpp>
#include <pace/runtime/run.hpp>
#include <pace/runtime/task_group.hpp>
#include <pace/runtime/this_context.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <tau/proxy/session.hpp>

namespace tau::proxy::testing
{
inline std::vector<std::byte> bytes(std::initializer_list<int> values)
{
    std::vector<std::byte> out;
    for (const int v : values)
    {
        out.push_back(static_cast<std::byte>(v));
    }
    return out;
}

inline std::vector<std::byte> bytes(std::string_view text)
{
    const auto view = std::as_bytes(std::span(text.data(), text.size()));
    return {view.begin(), view.end()};
}

inline std::vector<std::byte> from_hex(std::string_view hex)
{
    std::vector<std::byte> out;
    auto nibble = [](char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
    {
        if (hex[i] == ' ')
        {
            --i;
            continue;
        }
        out.push_back(static_cast<std::byte>(nibble(hex[i]) << 4 | nibble(hex[i + 1])));
    }
    return out;
}

inline std::vector<std::byte> concat(std::initializer_list<std::span<const std::byte>> parts)
{
    std::vector<std::byte> out;
    for (const auto part : parts)
    {
        out.insert(out.end(), part.begin(), part.end());
    }
    return out;
}

inline std::string text(std::span<const std::byte> data)
{
    return {reinterpret_cast<const char*>(data.data()), data.size()};
}

/// Reads until end of stream (or `limit` bytes).
template <class Stream>
pace::task<std::vector<std::byte>> read_all(Stream& stream, std::size_t limit = 1 << 24)
{
    std::vector<std::byte> out;
    std::array<std::byte, 4096> buffer{};
    while (out.size() < limit)
    {
        const auto count = co_await stream.read_some(buffer);
        if (count == 0)
        {
            break;
        }
        out.insert(out.end(), buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(count));
    }
    co_return out;
}

/// Reads exactly `size` bytes.
template <class Stream>
pace::task<std::vector<std::byte>> read_n(Stream& stream, std::size_t size)
{
    std::vector<std::byte> out(size);
    std::size_t have = 0;
    while (have < size)
    {
        const auto count = co_await stream.read_some(std::span(out).subspan(have));
        if (count == 0)
        {
            throw std::runtime_error("unexpected end of stream");
        }
        have += count;
    }
    co_return out;
}

/// A loopback service base: a listener on 127.0.0.1 with a free port. Services are shared with the tasks that accept
/// and serve, so that nothing they use goes away under a pending operation.
struct loopback_service
{
    explicit loopback_service(pace::io_context& io)
        : listener(pace::tcp::listen(io, {"127.0.0.1", 0}))
    {
    }

    [[nodiscard]] pace::tcp::endpoint endpoint() const
    {
        return {"127.0.0.1", listener.local_endpoint().port};
    }

    pace::tcp::listener listener;
};

template <class Service>
pace::task<void> serve_connection(std::shared_ptr<Service> service, pace::tcp::stream connection)
{
    try
    {
        co_await service->serve(std::move(connection));
    }
    catch (...)
    {
    }
}

template <class Service>
pace::task<void> accept_connections(std::shared_ptr<Service> service)
{
    try
    {
        for (;;)
        {
            auto connection = co_await service->listener.accept();
            service->listener.context().spawn(serve_connection(service, std::move(connection)));
        }
    }
    catch (...)
    {
    }
}

/// Creates a service and starts accepting: Service(io, args...) must derive from loopback_service and have
/// task<void> serve(pace::tcp::stream).
template <class Service, class... Args>
std::shared_ptr<Service> start(pace::io_context& io, Args&&... args)
{
    auto service = std::make_shared<Service>(io, std::forward<Args>(args)...);
    io.spawn(accept_connections(service));
    return service;
}

/// Waits (up to about two seconds) until `condition()` holds: for counters the server updates after the client is done.
template <class Condition>
pace::task<bool> eventually(Condition condition)
{
    for (int i = 0; i < 400 && !condition(); ++i)
    {
        co_await pace::this_context().sleep_for(std::chrono::milliseconds(5));
    }
    co_return condition();
}

/// An echo handler: streams are echoed back until end of stream; datagrams are sent back to their peer with
/// `prefix` prepended.
class echo_handler final : public server_handler
{
public:
    std::vector<destination> stream_targets;
    std::vector<std::string> users;
    int datagram_sessions = 0;
    int datagram_sessions_ended = 0;
    std::string prefix;

    pace::task<void> handle_stream(std::unique_ptr<stream> client, destination target, std::string user) override
    {
        stream_targets.push_back(target);
        users.push_back(user);
        std::array<std::byte, 4096> buffer{};
        for (;;)
        {
            const auto count = co_await client->read_some(buffer);
            if (count == 0)
            {
                break;
            }
            co_await client->write_all(std::span(buffer).first(count));
        }
        co_await client->shutdown_write();
    }

    pace::task<void> handle_datagram(std::unique_ptr<datagram_session> session, std::string user) override
    {
        ++datagram_sessions;
        users.push_back(user);
        std::array<std::byte, 65536> buffer{};
        try
        {
            for (;;)
            {
                const auto got = co_await session->receive(buffer);
                std::vector<std::byte> reply = bytes(prefix);
                reply.insert(reply.end(), buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(got.size));
                co_await session->send(got.peer, reply);
            }
        }
        catch (const std::exception&)
        {
        }
        ++datagram_sessions_ended;
    }
};
} // namespace tau::proxy::testing
