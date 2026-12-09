#pragma once

// Helpers shared by the TUN engine tests: a session handler whose behaviour depends on the destination port, a
// deterministic byte pattern, and endpoint shorthands.

#include <pace/net/stream_io.hpp>
#include <pace/runtime.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <vector>

#include <edge/core/outbound.hpp>
#include <edge/core/tun/tun_inbound.hpp>

namespace tun_test
{
using namespace std::chrono_literals;

inline tau::tun::endpoint ep(std::string_view address, std::uint16_t port)
{
    return {*tau::tun::ip_address::parse(address), port};
}

/// Byte `offset` of an endless pseudo-random stream, so a reader can check any slice without the writer's buffer.
inline std::byte pattern_at(std::uint64_t offset) noexcept
{
    std::uint64_t x = offset * 0x9E3779B97F4A7C15ull;
    x ^= x >> 29;
    return static_cast<std::byte>(x >> 17);
}

inline void fill_pattern(std::span<std::byte> out, std::uint64_t offset) noexcept
{
    for (std::size_t i = 0; i < out.size(); ++i)
    {
        out[i] = pattern_at(offset + i);
    }
}

inline bool matches_pattern(std::span<const std::byte> data, std::uint64_t offset) noexcept
{
    for (std::size_t i = 0; i < data.size(); ++i)
    {
        if (data[i] != pattern_at(offset + i))
        {
            return false;
        }
    }
    return true;
}

inline std::vector<std::byte> bytes(std::string_view text)
{
    const auto* data = reinterpret_cast<const std::byte*>(text.data());
    return {data, data + text.size()};
}

inline std::string_view text(std::span<const std::byte> data)
{
    return {reinterpret_cast<const char*>(data.data()), data.size()};
}

inline void put_u64(std::span<std::byte, 8> out, std::uint64_t value) noexcept
{
    for (int i = 0; i < 8; ++i)
    {
        out[static_cast<std::size_t>(i)] = static_cast<std::byte>(value >> (56 - 8 * i));
    }
}

inline std::uint64_t get_u64(std::span<const std::byte, 8> in) noexcept
{
    std::uint64_t value = 0;
    for (auto b : in)
    {
        value = value << 8 | std::to_integer<std::uint64_t>(b);
    }
    return value;
}

/// Sends `total` bytes of pattern while reading the echo back, both checked.
template <pace::byte_stream Stream>
pace::task<void> echo_transfer(Stream& client, std::uint64_t total, std::size_t chunk, bool& ok)
{
    co_await pace::with_task_group(
        [&](pace::task_group& group) -> pace::task<void>
        {
            (void)group.spawn(
                [&]() -> pace::task<void>
                {
                    std::vector<std::byte> buffer(chunk);
                    for (std::uint64_t sent = 0; sent < total;)
                    {
                        const auto size = static_cast<std::size_t>(std::min<std::uint64_t>(chunk, total - sent));
                        fill_pattern(std::span(buffer).first(size), sent);
                        co_await client.write_all(std::span(buffer).first(size));
                        sent += size;
                    }
                    co_await client.shutdown_write();
                }
            );
            std::vector<std::byte> buffer(chunk);
            std::uint64_t received = 0;
            bool good = true;
            while (const auto count = co_await client.read_some(buffer))
            {
                good = good && matches_pattern(std::span(buffer).first(count), received);
                received += count;
            }
            ok = good && received == total;
        }
    );
}

namespace port
{
inline constexpr std::uint16_t echo = 7;
inline constexpr std::uint16_t sink = 9;    ///< Reads to EOF checking the pattern; answers with the byte count.
inline constexpr std::uint16_t source = 19; ///< Reads a length, sends that much pattern, shuts down, reads to EOF.
inline constexpr std::uint16_t fail = 13;   ///< Reads one byte, then the handler throws.
inline constexpr std::uint16_t hold = 25;   ///< Writes `hold_bytes`, then reads until an error.
inline constexpr std::uint16_t refuse = 81; ///< defer_tcp_accept: reject with ICMP host unreachable.
} // namespace port

/// The handler under test. Everything runs on one context, so plain members are enough.
class test_handler final : public tau::edge::session_handler
{
public:
    std::vector<tau::edge::session_meta> sessions;
    std::vector<std::error_code> stream_errors;
    std::vector<std::error_code> datagram_errors;
    std::size_t streams_finished = 0;
    std::size_t streams_holding = 0;
    std::uint64_t sink_bytes = 0;
    bool sink_pattern_ok = true;
    std::uint64_t source_trailing_bytes = 0;
    std::size_t hold_bytes = 64 * 1024;
    pace::io_context* seen_context = nullptr;

    pace::task<void> handle_stream(tau::edge::session_meta meta, std::unique_ptr<tau::edge::stream> client) override
    {
        sessions.push_back(meta);
        seen_context = &client->context();
        try
        {
            switch (meta.destination.port)
            {
                case port::sink:
                    co_await sink(*client);
                    break;
                case port::source:
                    co_await source(*client);
                    break;
                case port::fail:
                {
                    std::array<std::byte, 1> one{};
                    (void)co_await client->read_some(one);
                    throw std::runtime_error("handler failure");
                }
                case port::hold:
                    co_await hold(*client);
                    break;
                case port::refuse:
                    tau::edge::tun::as_tcp_stream(*client)->reject(tau::tun::unreachable_reason::host);
                    co_return;
                default:
                    co_await echo(*client);
                    break;
            }
            ++streams_finished;
        }
        catch (const std::system_error& e)
        {
            stream_errors.push_back(e.code());
            throw;
        }
    }

    pace::task<void> handle_datagram(
        tau::edge::session_meta meta,
        std::unique_ptr<tau::edge::datagram_session> client
    ) override
    {
        sessions.push_back(meta);
        std::vector<std::byte> buffer(65536);
        try
        {
            for (;;)
            {
                const auto got = co_await client->receive(buffer);
                co_await client->send(got.peer, std::span(buffer).first(got.size));
            }
        }
        catch (const std::system_error& e)
        {
            datagram_errors.push_back(e.code());
        }
    }

private:
    static pace::task<void> echo(tau::edge::stream& client)
    {
        std::vector<std::byte> buffer(64 * 1024);
        while (const auto count = co_await client.read_some(buffer))
        {
            co_await client.write_all(std::span(buffer).first(count));
        }
        co_await client.shutdown_write();
    }

    pace::task<void> sink(tau::edge::stream& client)
    {
        std::vector<std::byte> buffer(256 * 1024);
        std::uint64_t total = 0;
        while (const auto count = co_await client.read_some(buffer))
        {
            sink_pattern_ok = sink_pattern_ok && matches_pattern(std::span(buffer).first(count), total);
            total += count;
        }
        sink_bytes = total;
        std::array<std::byte, 8> reply{};
        put_u64(reply, total);
        co_await client.write_all(reply);
        co_await client.shutdown_write();
    }

    pace::task<void> source(tau::edge::stream& client)
    {
        std::array<std::byte, 8> request{};
        co_await pace::read_exact(client, request);
        const auto total = get_u64(request);
        std::vector<std::byte> buffer(256 * 1024);
        for (std::uint64_t sent = 0; sent < total;)
        {
            const auto size = static_cast<std::size_t>(std::min<std::uint64_t>(buffer.size(), total - sent));
            fill_pattern(std::span(buffer).first(size), sent);
            co_await client.write_all(std::span(buffer).first(size));
            sent += size;
        }
        co_await client.shutdown_write();
        // Reading goes on after our FIN: the half-close.
        while (const auto count = co_await client.read_some(buffer))
        {
            source_trailing_bytes += count;
        }
    }

    pace::task<void> hold(tau::edge::stream& client)
    {
        std::vector<std::byte> data(hold_bytes, std::byte{0x42});
        co_await client.write_all(data);
        ++streams_holding;
        std::array<std::byte, 4096> buffer{};
        while (co_await client.read_some(buffer))
        {
        }
    }
};

/// The peer engine never accepts sessions: the "kernel" only opens connections.
class refusing_handler final : public tau::edge::session_handler
{
public:
    std::size_t calls = 0;

    pace::task<void> handle_stream(tau::edge::session_meta, std::unique_ptr<tau::edge::stream>) override
    {
        ++calls;
        co_return;
    }

    pace::task<void> handle_datagram(tau::edge::session_meta, std::unique_ptr<tau::edge::datagram_session>) override
    {
        ++calls;
        co_return;
    }
};
} // namespace tun_test
