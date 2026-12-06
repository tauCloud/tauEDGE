// Windows: default route lookup and change notifications through the IP Helper API, IP_UNICAST_IF.
#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "route_impl.hpp"

#include <winsock2.h>
#include <ws2ipdef.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include <cstring>
#include <limits>

namespace tau::tun
{
namespace
{
std::error_code win32_error(DWORD value) noexcept
{
    return {static_cast<int>(value), std::system_category()};
}

std::string narrow(const wchar_t* text)
{
    const int size = ::WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (size <= 1)
    {
        return {};
    }
    std::string out(static_cast<std::size_t>(size - 1), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, text, -1, out.data(), size, nullptr, nullptr);
    return out;
}

std::optional<ip_address> from_sockaddr(const SOCKADDR_INET& address)
{
    ip_address out;
    if (address.si_family == AF_INET)
    {
        std::memcpy(out.bytes.data(), &address.Ipv4.sin_addr, 4);
    }
    else if (address.si_family == AF_INET6)
    {
        out.version = ip_version::v6;
        std::memcpy(out.bytes.data(), &address.Ipv6.sin6_addr, 16);
    }
    else
    {
        return std::nullopt;
    }
    for (auto byte : out.bytes)
    {
        if (byte != 0)
        {
            return out;
        }
    }
    return std::nullopt; // unspecified next hop: an on-link route
}

void NETIOAPI_API_ on_route_change(PVOID context, PMIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE)
{
    auto* impl = static_cast<route_monitor::implementation*>(context);
    impl->generation.fetch_add(1, std::memory_order_release);
    ::SetEvent(impl->handle);
}

void NETIOAPI_API_ on_interface_change(PVOID context, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE)
{
    auto* impl = static_cast<route_monitor::implementation*>(context);
    impl->generation.fetch_add(1, std::memory_order_release);
    ::SetEvent(impl->handle);
}
} // namespace

std::expected<egress_interface, std::error_code> default_interface(ip_version version, std::uint32_t exclude_index)
{
    const ADDRESS_FAMILY family = version == ip_version::v4 ? AF_INET : AF_INET6;
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    if (const auto status = ::GetIpForwardTable2(family, &table); status != NO_ERROR)
    {
        return std::unexpected(win32_error(status));
    }
    std::optional<egress_interface> best;
    std::uint64_t best_metric = std::numeric_limits<std::uint64_t>::max();
    for (ULONG i = 0; i < table->NumEntries; ++i)
    {
        const auto& row = table->Table[i];
        if (row.DestinationPrefix.PrefixLength != 0 || row.InterfaceIndex == exclude_index)
        {
            continue;
        }
        MIB_IPINTERFACE_ROW interface_row;
        ::InitializeIpInterfaceEntry(&interface_row);
        interface_row.Family = family;
        interface_row.InterfaceLuid = row.InterfaceLuid;
        if (::GetIpInterfaceEntry(&interface_row) != NO_ERROR || !interface_row.Connected)
        {
            continue;
        }
        MIB_IF_ROW2 link{};
        link.InterfaceLuid = row.InterfaceLuid;
        if (::GetIfEntry2(&link) != NO_ERROR || link.OperStatus != IfOperStatusUp)
        {
            continue;
        }
        // The effective metric Windows compares: route metric plus interface metric.
        const std::uint64_t metric = std::uint64_t{row.Metric} + interface_row.Metric;
        if (metric >= best_metric)
        {
            continue;
        }
        wchar_t alias[NDIS_IF_MAX_STRING_SIZE + 1] = {};
        NET_LUID luid = row.InterfaceLuid;
        if (::ConvertInterfaceLuidToAlias(&luid, alias, NDIS_IF_MAX_STRING_SIZE + 1) != NO_ERROR)
        {
            continue;
        }
        best_metric = metric;
        best = egress_interface{narrow(alias), row.InterfaceIndex, from_sockaddr(row.NextHop)};
    }
    ::FreeMibTable(table);
    if (!best)
    {
        return std::unexpected(std::make_error_code(std::errc::network_unreachable));
    }
    return *best;
}

std::error_code bind_to_interface(native_socket socket, ip_version family, std::uint32_t interface_index)
{
    const auto handle = static_cast<SOCKET>(socket);
    // IP_UNICAST_IF takes the index in network byte order, IPV6_UNICAST_IF in host order.
    const DWORD v4_index = ::htonl(interface_index);
    const DWORD v6_index = interface_index;
    if (family == ip_version::v6)
    {
        if (::setsockopt(handle, IPPROTO_IPV6, IPV6_UNICAST_IF, reinterpret_cast<const char*>(&v6_index),
                         sizeof(v6_index)) == SOCKET_ERROR)
        {
            return win32_error(static_cast<DWORD>(::WSAGetLastError()));
        }
        // Dual-stack sockets: best effort.
        (void)::setsockopt(handle, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<const char*>(&v4_index),
                           sizeof(v4_index));
        return {};
    }
    if (::setsockopt(handle, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<const char*>(&v4_index),
                     sizeof(v4_index)) == SOCKET_ERROR)
    {
        return win32_error(static_cast<DWORD>(::WSAGetLastError()));
    }
    return {};
}

std::error_code set_socket_mark(native_socket, std::uint32_t)
{
    return std::make_error_code(std::errc::operation_not_supported);
}

route_monitor::implementation::~implementation()
{
    // CancelMibChangeNotify2 waits for running callbacks, so none touches this object afterwards.
    if (route_notification)
    {
        ::CancelMibChangeNotify2(route_notification);
    }
    if (interface_notification)
    {
        ::CancelMibChangeNotify2(interface_notification);
    }
    if (handle)
    {
        ::CloseHandle(handle);
    }
}

namespace detail
{
std::expected<std::unique_ptr<route_monitor::implementation>, std::error_code> create_route_monitor()
{
    auto impl = std::make_unique<route_monitor::implementation>();
    impl->handle = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!impl->handle)
    {
        return std::unexpected(win32_error(::GetLastError()));
    }
    HANDLE notification = nullptr;
    if (const auto status = ::NotifyRouteChange2(AF_UNSPEC, on_route_change, impl.get(), FALSE, &notification);
        status != NO_ERROR)
    {
        return std::unexpected(win32_error(status));
    }
    impl->route_notification = notification;
    notification = nullptr;
    if (const auto status =
            ::NotifyIpInterfaceChange(AF_UNSPEC, on_interface_change, impl.get(), FALSE, &notification);
        status != NO_ERROR)
    {
        return std::unexpected(win32_error(status));
    }
    impl->interface_notification = notification;
    return impl;
}

bool drain_monitor(route_monitor::implementation& impl) noexcept
{
    // Reset before reading the counter: a callback after the reset sets the event again, so nothing is lost.
    ::ResetEvent(impl.handle);
    const auto generation = impl.generation.load(std::memory_order_acquire);
    const bool changed = generation != impl.seen;
    impl.seen = generation;
    return changed;
}
} // namespace detail
} // namespace tau::tun

#endif
