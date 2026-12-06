#pragma once

// Internal: a minimal synchronous rtnetlink client (device_linux.cpp, route_linux.cpp).
#if defined(__linux__) && !defined(__ANDROID__)

// <net/if.h> before the kernel headers so glibc's libc-compat suppresses duplicate definitions.
#include <net/if.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace tau::tun::detail
{
class netlink
{
public:
    netlink()
    {
        fd_ = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
        if (fd_ >= 0)
        {
            sockaddr_nl local{};
            local.nl_family = AF_NETLINK;
            // The kernel answers at once; the timeout only turns a request that is never answered into an error.
            timeval timeout{5, 0};
            if (::bind(fd_, reinterpret_cast<sockaddr*>(&local), sizeof(local)) < 0 ||
                ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0)
            {
                ::close(fd_);
                fd_ = -1;
            }
        }
    }
    ~netlink()
    {
        if (fd_ >= 0)
        {
            ::close(fd_);
        }
    }
    netlink(const netlink&) = delete;
    netlink& operator=(const netlink&) = delete;

    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }

    /// A request under construction: header, fixed body, attributes.
    struct message
    {
        std::vector<std::byte> bytes;

        message(std::uint16_t type, std::uint16_t flags, const void* body, std::size_t body_size)
        {
            bytes.resize(NLMSG_SPACE(body_size));
            nlmsghdr header{};
            header.nlmsg_type = type;
            header.nlmsg_flags = static_cast<std::uint16_t>(flags | NLM_F_REQUEST | NLM_F_ACK);
            std::memcpy(bytes.data(), &header, sizeof(header));
            std::memcpy(bytes.data() + NLMSG_HDRLEN, body, body_size);
        }

        void attribute(std::uint16_t type, const void* data, std::size_t size)
        {
            const std::size_t offset = NLMSG_ALIGN(bytes.size());
            bytes.resize(offset + RTA_SPACE(size));
            rtattr header{};
            header.rta_type = type;
            header.rta_len = static_cast<unsigned short>(RTA_LENGTH(size));
            std::memcpy(bytes.data() + offset, &header, sizeof(header));
            std::memcpy(bytes.data() + offset + RTA_LENGTH(0), data, size);
        }

        void attribute_u32(std::uint16_t type, std::uint32_t value) { attribute(type, &value, sizeof(value)); }
    };

    /// Send a request and wait for its acknowledgement.
    std::error_code request(message& request)
    {
        return exchange(request, nullptr);
    }

    /// Send a dump request; `each` sees every reply message before NLMSG_DONE.
    std::error_code dump(message& request, const std::function<void(const nlmsghdr&)>& each)
    {
        // Not through the constructor's flags: NLM_F_DUMP shares bits with NLM_F_REPLACE and NLM_F_EXCL.
        auto* header = reinterpret_cast<nlmsghdr*>(request.bytes.data());
        header->nlmsg_flags = static_cast<std::uint16_t>((header->nlmsg_flags & ~NLM_F_ACK) | NLM_F_DUMP);
        return exchange(request, &each);
    }

private:
    static std::error_code os_error(int value = errno) noexcept
    {
        return {value, std::generic_category()};
    }

    std::error_code exchange(message& request, const std::function<void(const nlmsghdr&)>* each)
    {
        auto* header = reinterpret_cast<nlmsghdr*>(request.bytes.data());
        header->nlmsg_len = static_cast<std::uint32_t>(request.bytes.size());
        header->nlmsg_seq = ++sequence_;
        sockaddr_nl kernel{};
        kernel.nl_family = AF_NETLINK;
        if (::sendto(fd_, request.bytes.data(), request.bytes.size(), 0, reinterpret_cast<sockaddr*>(&kernel),
                     sizeof(kernel)) < 0)
        {
            return os_error();
        }
        std::vector<std::byte> reply(32 * 1024);
        for (;;)
        {
            const ssize_t received = ::recv(fd_, reply.data(), reply.size(), 0);
            if (received < 0)
            {
                if (errno == EINTR)
                {
                    continue;
                }
                return os_error();
            }
            auto remaining = static_cast<int>(received);
            for (auto* message = reinterpret_cast<nlmsghdr*>(reply.data()); NLMSG_OK(message, remaining);
                 message = NLMSG_NEXT(message, remaining))
            {
                if (message->nlmsg_seq != sequence_)
                {
                    continue;
                }
                if (message->nlmsg_type == NLMSG_DONE)
                {
                    return {};
                }
                if (message->nlmsg_type == NLMSG_ERROR)
                {
                    const auto* error = static_cast<const nlmsgerr*>(NLMSG_DATA(message));
                    return error->error == 0 ? std::error_code{} : os_error(-error->error);
                }
                if (each)
                {
                    (*each)(*message);
                }
            }
        }
    }

    int fd_ = -1;
    std::uint32_t sequence_ = 0;
};

/// Attributes of an rtnetlink message after its fixed body of `body_size` bytes.
template <class Function>
void for_each_attribute(const nlmsghdr& message, std::size_t body_size, Function&& each)
{
    const auto* first = reinterpret_cast<const std::byte*>(NLMSG_DATA(&message)) + NLMSG_ALIGN(body_size);
    int remaining = static_cast<int>(message.nlmsg_len) - static_cast<int>(NLMSG_SPACE(body_size));
    for (auto* attribute = reinterpret_cast<const rtattr*>(first); RTA_OK(attribute, remaining);
         attribute = RTA_NEXT(attribute, remaining))
    {
        each(*attribute);
    }
}
} // namespace tau::tun::detail

#endif
