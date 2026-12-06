// POSIX descriptor I/O shared by Linux, Android, macOS, iOS and FreeBSD.
#ifndef _WIN32

#include "device_impl.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

namespace tau::tun
{
namespace
{
std::error_code errno_code(int value = errno) noexcept
{
    if (value == EAGAIN || value == EWOULDBLOCK)
    {
        return std::make_error_code(std::errc::operation_would_block);
    }
    return {value, std::generic_category()};
}

std::uint32_t family_header(std::span<const std::byte> packet) noexcept
{
    const auto version = std::to_integer<unsigned>(packet[0]) >> 4;
    return htonl(version == 6 ? AF_INET6 : AF_INET);
}
} // namespace

namespace detail
{
std::expected<std::size_t, std::error_code> read_packet(device::implementation& impl, std::span<std::byte> buffer)
{
#if defined(__linux__) && !defined(__ANDROID__)
    if (impl.offload)
    {
        return offload_read(impl, buffer);
    }
#endif
    for (;;)
    {
        ssize_t received;
        if (impl.packet_framing == framing::address_family)
        {
            std::uint32_t header = 0;
            iovec parts[2] = {{&header, sizeof(header)}, {buffer.data(), buffer.size()}};
            received = ::readv(impl.handle, parts, 2);
            if (received >= 0)
            {
                if (received < static_cast<ssize_t>(sizeof(header)))
                {
                    continue; // runt frame: nothing usable
                }
                received -= static_cast<ssize_t>(sizeof(header));
            }
        }
        else
        {
            received = ::read(impl.handle, buffer.data(), buffer.size());
        }
        if (received < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return std::unexpected(errno_code());
        }
        if (received == 0 && buffer.empty())
        {
            return std::unexpected(std::make_error_code(std::errc::message_size));
        }
        return static_cast<std::size_t>(received);
    }
}

std::expected<void, std::error_code> write_packet(device::implementation& impl, std::span<const std::byte> packet)
{
#if defined(__linux__) && !defined(__ANDROID__)
    if (impl.offload)
    {
        return offload_write(impl, packet);
    }
#endif
    for (;;)
    {
        ssize_t sent;
        if (impl.packet_framing == framing::address_family)
        {
            std::uint32_t header = family_header(packet);
            iovec parts[2] = {{&header, sizeof(header)},
                              {const_cast<std::byte*>(packet.data()), packet.size()}};
            sent = ::writev(impl.handle, parts, 2);
        }
        else
        {
            sent = ::write(impl.handle, packet.data(), packet.size());
        }
        if (sent < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            // A full utun/tun queue reports ENOBUFS: the caller may retry later or drop, like a full socket.
            return std::unexpected(errno == ENOBUFS ? std::make_error_code(std::errc::operation_would_block)
                                                    : errno_code());
        }
        return {};
    }
}

std::expected<std::size_t, std::error_code> write_packets(device::implementation& impl,
                                                          std::span<const std::span<const std::byte>> packets)
{
#if defined(__linux__) && !defined(__ANDROID__)
    if (impl.offload)
    {
        return offload_write_batch(impl, packets);
    }
#endif
    std::size_t written = 0;
    for (const auto& packet : packets)
    {
        if (auto result = write_packet(impl, packet); !result)
        {
            if (written > 0 && result.error() == std::errc::operation_would_block)
            {
                break;
            }
            return std::unexpected(result.error());
        }
        ++written;
    }
    return written;
}

void close_device(device::implementation& impl) noexcept
{
    if (impl.on_close)
    {
        impl.on_close();
        impl.on_close = nullptr;
    }
    if (impl.handle >= 0 && impl.owns_handle)
    {
        ::close(impl.handle);
    }
    impl.handle = -1;
}
} // namespace detail

std::expected<device, std::error_code> device::adopt(native_handle descriptor, framing packet_framing,
                                                     std::uint16_t mtu, bool take_ownership)
{
    if (descriptor < 0)
    {
        return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
    }
    const int flags = ::fcntl(descriptor, F_GETFL);
    if (flags < 0 || ::fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) < 0)
    {
        return std::unexpected(std::error_code(errno, std::generic_category()));
    }
    auto impl = std::make_unique<implementation>();
    impl->handle = descriptor;
    impl->owns_handle = take_ownership;
    impl->packet_framing = packet_framing;
    impl->mtu = mtu;
    return device(std::move(impl));
}
} // namespace tau::tun

#endif
