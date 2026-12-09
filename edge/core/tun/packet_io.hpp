#pragma once

#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <span>
#include <system_error>
#include <vector>

#include <edge/core/tun/wakeup.hpp>
#include <tau/tun/device.hpp>

namespace tau::edge::tun
{
/// Receives the packets of one read_batch() call. The span is only valid during the call.
class packet_sink
{
public:
    virtual void on_packet(std::span<const std::byte> packet) = 0;

protected:
    ~packet_sink() = default;
};

/// Where the engine's IP packets come from and go to: a TUN device, one queue of a multi-queue device, or an
/// in-memory link in tests. Used from the thread running context() only.
class packet_io
{
public:
    virtual ~packet_io() = default;

    [[nodiscard]] virtual pace::io_context& context() const noexcept = 0;
    /// The largest packet the other side accepts; the engine never sends larger ones.
    [[nodiscard]] virtual std::uint16_t mtu() const noexcept = 0;

    /// Completes when read_batch() may find packets (spurious wakes are allowed). Throws std::system_error:
    /// operation_canceled on cancellation or stop, or the platform's error.
    virtual pace::task<void> wait_readable() = 0;
    /// Hands up to `max_packets` packets to `sink` without waiting; returns how many. 0 means nothing is waiting:
    /// call wait_readable() before the next call. An error is fatal for the device.
    virtual std::expected<std::size_t, std::error_code> read_batch(packet_sink& sink, std::size_t max_packets) = 0;
    /// Writes packets in order without waiting; returns how many were taken (fewer, possibly 0, when the queue
    /// towards the other side is full: retry the rest later). An error is fatal for the device.
    virtual std::expected<std::size_t, std::error_code> write_batch(
        std::span<const std::span<const std::byte>> packets
    ) = 0;
};

/// packet_io over a tau::tun::device (or one queue of it), borrowed. Waits with io_context::wait_readable on
/// POSIX and io_context::wait_handle on Windows.
class device_packet_io final : public packet_io
{
public:
    device_packet_io(pace::io_context& io, tau::tun::device& device);
    /// Unregisters the descriptor from the context (io_context::release_socket), so the device can be closed
    /// afterwards. Destroy it on the context's thread, or when no thread runs the context.
    ~device_packet_io() override;
    device_packet_io(const device_packet_io&) = delete;
    device_packet_io& operator=(const device_packet_io&) = delete;

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return *io_;
    }

    [[nodiscard]] std::uint16_t mtu() const noexcept override;
    pace::task<void> wait_readable() override;
    std::expected<std::size_t, std::error_code> read_batch(packet_sink& sink, std::size_t max_packets) override;
    std::expected<std::size_t, std::error_code> write_batch(
        std::span<const std::span<const std::byte>> packets
    ) override;

    [[nodiscard]] tau::tun::device& device() const noexcept
    {
        return *device_;
    }

private:
    pace::io_context* io_;
    tau::tun::device* device_;
    std::vector<std::byte> buffer_;
};

class memory_link;

/// One end of a memory_link: packets written here are read at the other end.
class memory_packet_io final : public packet_io
{
public:
    memory_packet_io(const memory_packet_io&) = delete;
    memory_packet_io& operator=(const memory_packet_io&) = delete;
    ~memory_packet_io() override = default;

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return readable_.context();
    }

    [[nodiscard]] std::uint16_t mtu() const noexcept override
    {
        return mtu_;
    }

    pace::task<void> wait_readable() override;
    std::expected<std::size_t, std::error_code> read_batch(packet_sink& sink, std::size_t max_packets) override;
    /// Copies packets into the other end's queue until it holds `capacity` packets; packets larger than the MTU
    /// are taken and dropped, as a device would.
    std::expected<std::size_t, std::error_code> write_batch(
        std::span<const std::span<const std::byte>> packets
    ) override;

    /// Packets waiting to be read at this end.
    [[nodiscard]] std::size_t queued() const noexcept
    {
        return queue_.size();
    }

    /// Packets written here so far, and packets refused because the other end's queue was full.
    [[nodiscard]] std::uint64_t written() const noexcept
    {
        return written_;
    }

    [[nodiscard]] std::uint64_t refused() const noexcept
    {
        return refused_;
    }

private:
    friend class memory_link;
    memory_packet_io(pace::io_context& io, std::uint16_t mtu, std::size_t capacity);

    detail::wakeup readable_;
    std::uint16_t mtu_;
    std::size_t capacity_;
    memory_packet_io* peer_ = nullptr;
    std::deque<std::vector<std::byte>> queue_;
    std::vector<std::vector<std::byte>> spare_;
    std::uint64_t written_ = 0;
    std::uint64_t refused_ = 0;
};

/// Two packet_io ends joined back to back on one context, for tests: an engine at one end and a second stack (or
/// raw packets) at the other.
class memory_link
{
public:
    explicit memory_link(pace::io_context& io, std::uint16_t mtu = 9000, std::size_t capacity = 8192);
    memory_link(const memory_link&) = delete;
    memory_link& operator=(const memory_link&) = delete;

    [[nodiscard]] memory_packet_io& first() noexcept
    {
        return first_;
    }

    [[nodiscard]] memory_packet_io& second() noexcept
    {
        return second_;
    }

private:
    memory_packet_io first_;
    memory_packet_io second_;
};
} // namespace tau::edge::tun
