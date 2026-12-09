#include <utility>

#include <edge/core/tun/packet_io.hpp>

namespace tau::edge::tun
{
namespace
{
// Large enough for any IP packet; with Linux offload the device splits TSO reads into MTU-sized packets itself.
constexpr std::size_t read_buffer_size = 65536;
} // namespace

device_packet_io::device_packet_io(pace::io_context& io, tau::tun::device& device)
    : io_(&io)
    , device_(&device)
    , buffer_(read_buffer_size)
{
}

device_packet_io::~device_packet_io()
{
#ifndef _WIN32
    io_->release_socket(device_->wait_handle());
#endif
}

std::uint16_t device_packet_io::mtu() const noexcept
{
    return device_->mtu();
}

pace::task<void> device_packet_io::wait_readable()
{
#ifdef _WIN32
    co_await io_->wait_handle(device_->wait_handle());
#else
    co_await io_->wait_readable(device_->wait_handle());
#endif
}

std::expected<std::size_t, std::error_code> device_packet_io::read_batch(packet_sink& sink, std::size_t max_packets)
{
    std::size_t count = 0;
    while (count < max_packets)
    {
        auto size = device_->read(buffer_);
        if (!size)
        {
            if (size.error() == std::errc::operation_would_block)
            {
                break;
            }
            if (size.error() == std::errc::message_size)
            {
                continue; // dropped by the device; the next one may fit
            }
            return std::unexpected(size.error());
        }
        sink.on_packet(std::span<const std::byte>(buffer_).first(*size));
        ++count;
    }
    return count;
}

std::expected<std::size_t, std::error_code> device_packet_io::write_batch(
    std::span<const std::span<const std::byte>> packets
)
{
    if (packets.empty())
    {
        return 0;
    }
    auto written = device_->write_batch(packets);
    if (!written)
    {
        if (written.error() == std::errc::operation_would_block)
        {
            return 0;
        }
        return std::unexpected(written.error());
    }
    return *written;
}

memory_packet_io::memory_packet_io(pace::io_context& io, std::uint16_t mtu, std::size_t capacity)
    : readable_(io)
    , mtu_(mtu)
    , capacity_(capacity)
{
}

pace::task<void> memory_packet_io::wait_readable()
{
    while (queue_.empty())
    {
        co_await readable_.wait();
    }
}

std::expected<std::size_t, std::error_code> memory_packet_io::read_batch(packet_sink& sink, std::size_t max_packets)
{
    std::size_t count = 0;
    while (count < max_packets && !queue_.empty())
    {
        auto packet = std::move(queue_.front());
        queue_.pop_front();
        sink.on_packet(packet);
        ++count;
        if (spare_.size() < 256)
        {
            packet.clear();
            spare_.push_back(std::move(packet));
        }
    }
    return count;
}

std::expected<std::size_t, std::error_code> memory_packet_io::write_batch(
    std::span<const std::span<const std::byte>> packets
)
{
    auto& target = *peer_;
    std::size_t count = 0;
    for (const auto packet : packets)
    {
        if (target.queue_.size() >= target.capacity_)
        {
            ++refused_;
            break;
        }
        ++count;
        ++written_;
        if (packet.size() > mtu_)
        {
            continue;
        }
        std::vector<std::byte> copy;
        if (!target.spare_.empty())
        {
            copy = std::move(target.spare_.back());
            target.spare_.pop_back();
        }
        copy.assign(packet.begin(), packet.end());
        target.queue_.push_back(std::move(copy));
    }
    if (count > 0)
    {
        target.readable_.notify();
    }
    return count;
}

memory_link::memory_link(pace::io_context& io, std::uint16_t mtu, std::size_t capacity)
    : first_(io, mtu, capacity)
    , second_(io, mtu, capacity)
{
    first_.peer_ = &second_;
    second_.peer_ = &first_;
}
} // namespace tau::edge::tun
