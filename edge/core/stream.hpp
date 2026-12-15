#pragma once

#include <pace/net/stream_io.hpp>
#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <cstddef>
#include <memory>
#include <span>
#include <type_traits>
#include <utility>

namespace tau::edge
{
/// A type-erased pace::byte_stream: what inbounds hand to the router and outbounds return. It satisfies
/// pace::byte_stream itself, so pace::relay and the helpers in <pace/net/stream_io.hpp> take it directly.
class stream
{
public:
    virtual ~stream() = default;

    virtual pace::task<std::size_t> read_some(std::span<std::byte> buffer) = 0;
    virtual pace::task<void> write_all(std::span<const std::byte> bytes) = 0;
    virtual pace::task<void> shutdown_write() = 0;
    virtual void close() noexcept = 0;
    [[nodiscard]] virtual pace::io_context& context() const noexcept = 0;
};

static_assert(pace::byte_stream<stream>);

/// Wraps any pace::byte_stream (pace::tcp::stream, pace::tls::stream, …) as a stream.
template <pace::byte_stream Stream, std::size_t ReadLimit = std::dynamic_extent>
class stream_adapter final : public stream
{
public:
    explicit stream_adapter(Stream inner)
        : inner_(std::move(inner))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        static_assert(ReadLimit > 0);
        if constexpr (ReadLimit != std::dynamic_extent)
        {
            if (buffer.size() > ReadLimit)
            {
                buffer = buffer.first(ReadLimit);
            }
        }
        return inner_.read_some(buffer);
    }

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        return inner_.write_all(bytes);
    }

    pace::task<void> shutdown_write() override
    {
        return inner_.shutdown_write();
    }

    void close() noexcept override
    {
        inner_.close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return inner_.context();
    }

    [[nodiscard]] Stream& get() noexcept
    {
        return inner_;
    }

private:
    Stream inner_;
};

template <pace::byte_stream Stream>
[[nodiscard]] std::unique_ptr<stream> make_stream(Stream inner)
{
    return std::make_unique<stream_adapter<std::remove_cvref_t<Stream>>>(std::move(inner));
}
} // namespace tau::edge
