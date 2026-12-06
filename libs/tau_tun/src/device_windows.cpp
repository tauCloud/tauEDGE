// Windows TUN devices through Wintun (wintun.dll, loaded at run time and distributed separately under its
// prebuilt-binaries license) and the IP Helper API for MTU, addresses and routes.
#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "device_impl.hpp"

#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include <cstring>
#include <mutex>

namespace tau::tun
{
namespace
{
// The Wintun 0.14 C API, declared here so the GPL/MIT wintun.h header is not needed.
using adapter_handle = void*;
using session_handle = void*;

struct wintun_api
{
    HMODULE module = nullptr;
    adapter_handle(WINAPI* create_adapter)(LPCWSTR name, LPCWSTR tunnel_type, const GUID* requested) = nullptr;
    adapter_handle(WINAPI* open_adapter)(LPCWSTR name) = nullptr;
    void(WINAPI* close_adapter)(adapter_handle adapter) = nullptr;
    void(WINAPI* get_adapter_luid)(adapter_handle adapter, NET_LUID* luid) = nullptr;
    session_handle(WINAPI* start_session)(adapter_handle adapter, DWORD capacity) = nullptr;
    void(WINAPI* end_session)(session_handle session) = nullptr;
    HANDLE(WINAPI* get_read_wait_event)(session_handle session) = nullptr;
    BYTE*(WINAPI* receive_packet)(session_handle session, DWORD* size) = nullptr;
    void(WINAPI* release_receive_packet)(session_handle session, const BYTE* packet) = nullptr;
    BYTE*(WINAPI* allocate_send_packet)(session_handle session, DWORD size) = nullptr;
    void(WINAPI* send_packet)(session_handle session, const BYTE* packet) = nullptr;
};

constexpr DWORD ring_capacity = 0x400000; // 4 MiB, a power of two within Wintun's limits

std::error_code win32_error(DWORD value = ::GetLastError()) noexcept
{
    return {static_cast<int>(value), std::system_category()};
}

template <class Function>
bool resolve(HMODULE module, Function& target, const char* name)
{
    target = reinterpret_cast<Function>(reinterpret_cast<void*>(::GetProcAddress(module, name)));
    return target != nullptr;
}

// Loads wintun.dll once per process from the application directory or System32 (never the current directory).
const wintun_api* load_wintun(std::error_code& error)
{
    static wintun_api api;
    static std::error_code load_error;
    static std::once_flag once;
    std::call_once(once, [] {
        api.module = ::LoadLibraryExW(L"wintun.dll", nullptr,
                                      LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!api.module)
        {
            load_error = win32_error();
            return;
        }
        const bool ok = resolve(api.module, api.create_adapter, "WintunCreateAdapter") &&
                        resolve(api.module, api.open_adapter, "WintunOpenAdapter") &&
                        resolve(api.module, api.close_adapter, "WintunCloseAdapter") &&
                        resolve(api.module, api.get_adapter_luid, "WintunGetAdapterLUID") &&
                        resolve(api.module, api.start_session, "WintunStartSession") &&
                        resolve(api.module, api.end_session, "WintunEndSession") &&
                        resolve(api.module, api.get_read_wait_event, "WintunGetReadWaitEvent") &&
                        resolve(api.module, api.receive_packet, "WintunReceivePacket") &&
                        resolve(api.module, api.release_receive_packet, "WintunReleaseReceivePacket") &&
                        resolve(api.module, api.allocate_send_packet, "WintunAllocateSendPacket") &&
                        resolve(api.module, api.send_packet, "WintunSendPacket");
        if (!ok)
        {
            load_error = win32_error(ERROR_PROC_NOT_FOUND);
            ::FreeLibrary(api.module);
            api.module = nullptr;
        }
    });
    error = load_error;
    return api.module ? &api : nullptr;
}

std::wstring widen(const std::string& text)
{
    if (text.empty())
    {
        return {};
    }
    const int size = ::MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    std::wstring out(static_cast<std::size_t>(size), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size);
    return out;
}

// A stable GUID per adapter name, so Windows keeps one network profile instead of creating a new one each run.
GUID guid_for(const std::string& name)
{
    std::uint64_t a = 1469598103934665603ull;
    std::uint64_t b = 0x9e3779b97f4a7c15ull;
    for (unsigned char c : name)
    {
        a = (a ^ c) * 1099511628211ull;
        b = (b ^ c) * 0x100000001b3ull + 0x7f4a7c15;
    }
    GUID guid{};
    guid.Data1 = static_cast<unsigned long>(a);
    guid.Data2 = static_cast<unsigned short>(a >> 32);
    guid.Data3 = static_cast<unsigned short>(((a >> 48) & 0x0fff) | 0x4000); // version 4 layout
    for (int i = 0; i < 8; ++i)
    {
        guid.Data4[i] = static_cast<unsigned char>(b >> (8 * i));
    }
    guid.Data4[0] = static_cast<unsigned char>((guid.Data4[0] & 0x3f) | 0x80);
    return guid;
}

void to_sockaddr(const ip_address& address, SOCKADDR_INET& out)
{
    std::memset(&out, 0, sizeof(out));
    if (address.version == ip_version::v4)
    {
        out.Ipv4.sin_family = AF_INET;
        std::memcpy(&out.Ipv4.sin_addr, address.bytes.data(), 4);
    }
    else
    {
        out.Ipv6.sin6_family = AF_INET6;
        std::memcpy(&out.Ipv6.sin6_addr, address.bytes.data(), 16);
    }
}

std::error_code set_mtu(const NET_LUID& luid, ADDRESS_FAMILY family, std::uint16_t mtu)
{
    MIB_IPINTERFACE_ROW row;
    ::InitializeIpInterfaceEntry(&row);
    row.Family = family;
    row.InterfaceLuid = luid;
    if (const auto status = ::GetIpInterfaceEntry(&row); status != NO_ERROR)
    {
        return status == ERROR_NOT_FOUND ? std::error_code{} : win32_error(status); // family disabled
    }
    row.NlMtu = mtu;
    if (family == AF_INET)
    {
        row.SitePrefixLength = 0; // SetIpInterfaceEntry rejects IPv4 rows with a site prefix
    }
    const auto status = ::SetIpInterfaceEntry(&row);
    return status == NO_ERROR ? std::error_code{} : win32_error(status);
}

// An on-link route through the adapter: created (an existing one is fine) or deleted (a missing one is fine).
std::error_code change_route(const NET_LUID& luid, const ip_prefix& prefix, bool add)
{
    const auto network = prefix.network();
    MIB_IPFORWARD_ROW2 row;
    ::InitializeIpForwardEntry(&row);
    row.InterfaceLuid = luid;
    to_sockaddr(network.address, row.DestinationPrefix.Prefix);
    row.DestinationPrefix.PrefixLength = network.length;
    ip_address any;
    any.version = network.address.version;
    to_sockaddr(any, row.NextHop); // unspecified next hop: on-link
    row.Metric = 0;
    row.Protocol = static_cast<NL_ROUTE_PROTOCOL>(MIB_IPPROTO_NETMGMT);
    if (add)
    {
        const auto status = ::CreateIpForwardEntry2(&row);
        return status == NO_ERROR || status == ERROR_OBJECT_ALREADY_EXISTS ? std::error_code{} : win32_error(status);
    }
    const auto status = ::DeleteIpForwardEntry2(&row);
    return status == NO_ERROR || status == ERROR_NOT_FOUND ? std::error_code{} : win32_error(status);
}

std::error_code configure(const device_config& config, const NET_LUID& luid)
{
    for (auto family : {static_cast<ADDRESS_FAMILY>(AF_INET), static_cast<ADDRESS_FAMILY>(AF_INET6)})
    {
        if (auto error = set_mtu(luid, family, config.mtu))
        {
            return error;
        }
    }
    for (const auto& prefix : config.addresses)
    {
        MIB_UNICASTIPADDRESS_ROW row;
        ::InitializeUnicastIpAddressEntry(&row);
        row.InterfaceLuid = luid;
        to_sockaddr(prefix.address, row.Address);
        row.OnLinkPrefixLength = prefix.length;
        row.DadState = IpDadStatePreferred;
        const auto status = ::CreateUnicastIpAddressEntry(&row);
        if (status != NO_ERROR && status != ERROR_OBJECT_ALREADY_EXISTS)
        {
            return win32_error(status);
        }
    }
    for (const auto& prefix : config.routes)
    {
        if (auto error = change_route(luid, prefix, true))
        {
            return error;
        }
    }
    return {};
}

// device::set_routes(): add first, then remove.
std::error_code update_routes(const NET_LUID& luid, const std::vector<ip_prefix>& add,
                              const std::vector<ip_prefix>& remove)
{
    for (const auto& prefix : add)
    {
        if (auto error = change_route(luid, prefix, true))
        {
            return error;
        }
    }
    for (const auto& prefix : remove)
    {
        if (auto error = change_route(luid, prefix, false))
        {
            return error;
        }
    }
    return {};
}
} // namespace

namespace detail
{
std::expected<implementation_ptr, std::error_code> create_device(const device_config& config)
{
    std::error_code load_error;
    const auto* api = load_wintun(load_error);
    if (!api)
    {
        return std::unexpected(load_error);
    }
    const std::string name = config.name.empty() ? "tauEDGE" : config.name;
    const auto wide_name = widen(name);
    const auto wide_type = widen(config.tunnel_type);
    const GUID guid = guid_for(name);
    adapter_handle adapter = api->create_adapter(wide_name.c_str(), wide_type.c_str(), &guid);
    if (!adapter)
    {
        // A previous run that died may have left the adapter behind: reuse it.
        adapter = api->open_adapter(wide_name.c_str());
        if (!adapter)
        {
            return std::unexpected(win32_error());
        }
    }
    NET_LUID luid{};
    api->get_adapter_luid(adapter, &luid);
    if (auto error = configure(config, luid))
    {
        api->close_adapter(adapter);
        return std::unexpected(error);
    }
    session_handle session = api->start_session(adapter, ring_capacity);
    if (!session)
    {
        const auto error = win32_error();
        api->close_adapter(adapter);
        return std::unexpected(error);
    }
    auto impl = std::make_unique<device::implementation>();
    impl->adapter = adapter;
    impl->session = session;
    impl->handle = api->get_read_wait_event(session);
    impl->name = name;
    impl->mtu = config.mtu;
    impl->luid = luid.Value;
    NET_IFINDEX index = 0;
    if (::ConvertInterfaceLuidToIndex(&luid, &index) == NO_ERROR)
    {
        impl->index = index;
    }
    impl->route_change = [luid](const std::vector<ip_prefix>& add, const std::vector<ip_prefix>& remove,
                                const std::vector<ip_prefix>&) { return update_routes(luid, add, remove); };
    return impl;
}

std::expected<std::size_t, std::error_code> read_packet(device::implementation& impl, std::span<std::byte> buffer)
{
    std::error_code ignored;
    const auto* api = load_wintun(ignored);
    DWORD size = 0;
    BYTE* packet = api->receive_packet(impl.session, &size);
    if (!packet)
    {
        const DWORD error = ::GetLastError();
        if (error == ERROR_NO_MORE_ITEMS)
        {
            return std::unexpected(std::make_error_code(std::errc::operation_would_block));
        }
        return std::unexpected(win32_error(error));
    }
    if (size > buffer.size())
    {
        api->release_receive_packet(impl.session, packet);
        return std::unexpected(std::make_error_code(std::errc::message_size));
    }
    std::memcpy(buffer.data(), packet, size);
    api->release_receive_packet(impl.session, packet);
    return static_cast<std::size_t>(size);
}

std::expected<void, std::error_code> write_packet(device::implementation& impl, std::span<const std::byte> packet)
{
    std::error_code ignored;
    const auto* api = load_wintun(ignored);
    BYTE* slot = api->allocate_send_packet(impl.session, static_cast<DWORD>(packet.size()));
    if (!slot)
    {
        const DWORD error = ::GetLastError();
        if (error == ERROR_BUFFER_OVERFLOW)
        {
            return std::unexpected(std::make_error_code(std::errc::operation_would_block)); // ring full
        }
        return std::unexpected(win32_error(error));
    }
    std::memcpy(slot, packet.data(), packet.size());
    api->send_packet(impl.session, slot);
    return {};
}

std::expected<std::size_t, std::error_code> write_packets(device::implementation& impl,
                                                          std::span<const std::span<const std::byte>> packets)
{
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
    std::error_code ignored;
    const auto* api = load_wintun(ignored);
    if (impl.on_close)
    {
        impl.on_close();
        impl.on_close = nullptr;
    }
    if (api && impl.session)
    {
        api->end_session(impl.session); // also closes the read-wait event
    }
    if (api && impl.adapter)
    {
        api->close_adapter(impl.adapter); // removes an adapter this process created
    }
    impl.session = nullptr;
    impl.adapter = nullptr;
    impl.handle = nullptr;
}
} // namespace detail

std::expected<device, std::error_code> device::adopt(native_handle, framing, std::uint16_t, bool)
{
    return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
}
} // namespace tau::tun

#endif
