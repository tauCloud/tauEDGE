// Windows DNS: the adapter's own servers (SetInterfaceDnsSettings) plus Name Resolution Policy Table rules, so
// queries for the matched names (or every name, for a full tunnel) cannot be answered by another interface.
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

#include <string>

namespace tau::tun::detail
{
namespace
{
// SetInterfaceDnsSettings (Windows 10 2004+), declared locally so older SDK headers (and MinGW) build, and
// resolved at run time so older Windows still loads the library.
struct interface_dns_settings
{
    ULONG Version;
    ULONG64 Flags;
    PWSTR Domain;
    PWSTR NameServer;
    PWSTR SearchList;
    ULONG RegistrationEnabled;
    ULONG RegisterAdapterName;
    ULONG EnableLLMNR;
    ULONG QueryAdapterName;
    PWSTR ProfileNameServer;
};
constexpr ULONG settings_version1 = 1;
constexpr ULONG64 setting_ipv6 = 0x1;
constexpr ULONG64 setting_nameserver = 0x2;
constexpr ULONG64 setting_searchlist = 0x4;
using set_interface_dns_settings = DWORD(WINAPI*)(GUID, const interface_dns_settings*);

// Local NRPT rules (the Group Policy location, when present, overrides these).
constexpr wchar_t nrpt_root[] = L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig";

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

std::error_code win32_error(LSTATUS value)
{
    return {static_cast<int>(value), std::system_category()};
}

std::wstring rule_prefix(const std::string& device_name)
{
    return widen("tauEDGE-" + device_name + "-");
}

// Removes this device's rules, including ones left behind by a crashed process.
void delete_rules(const std::wstring& prefix)
{
    HKEY root = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, nrpt_root, 0, KEY_READ | KEY_WRITE, &root) != ERROR_SUCCESS)
    {
        return;
    }
    std::vector<std::wstring> stale;
    wchar_t name[256];
    for (DWORD index = 0;; ++index)
    {
        DWORD length = static_cast<DWORD>(std::size(name));
        if (::RegEnumKeyExW(root, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
        {
            break;
        }
        if (std::wstring_view(name, length).starts_with(prefix))
        {
            stale.emplace_back(name, length);
        }
    }
    for (const auto& key : stale)
    {
        ::RegDeleteKeyW(root, key.c_str());
    }
    ::RegCloseKey(root);
}

std::error_code add_rule(const std::wstring& key_name, const std::wstring& namespace_name, const std::wstring& servers)
{
    HKEY key = nullptr;
    const std::wstring path = std::wstring(nrpt_root) + L"\\" + key_name;
    LSTATUS status = ::RegCreateKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, nullptr, REG_OPTION_VOLATILE,
                                       KEY_WRITE, nullptr, &key, nullptr);
    if (status != ERROR_SUCCESS)
    {
        return win32_error(status);
    }
    const DWORD version = 2;
    const DWORD options = 8; // GenericDNSServers holds the servers for this namespace
    std::wstring names = namespace_name;
    names.push_back(L'\0'); // REG_MULTI_SZ: one string, then the list terminator
    names.push_back(L'\0');
    const std::wstring empty;
    const auto bytes = [](const std::wstring& text) {
        return static_cast<DWORD>((text.size() + 1) * sizeof(wchar_t));
    };
    status = ::RegSetValueExW(key, L"Version", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&version), sizeof(version));
    if (status == ERROR_SUCCESS)
    {
        status = ::RegSetValueExW(key, L"Name", 0, REG_MULTI_SZ, reinterpret_cast<const BYTE*>(names.data()),
                                  static_cast<DWORD>(names.size() * sizeof(wchar_t)));
    }
    if (status == ERROR_SUCCESS)
    {
        status = ::RegSetValueExW(key, L"GenericDNSServers", 0, REG_SZ, reinterpret_cast<const BYTE*>(servers.c_str()),
                                  bytes(servers));
    }
    if (status == ERROR_SUCCESS)
    {
        status = ::RegSetValueExW(key, L"ConfigOptions", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&options),
                                  sizeof(options));
    }
    if (status == ERROR_SUCCESS)
    {
        status = ::RegSetValueExW(key, L"IPSECCARestriction", 0, REG_SZ, reinterpret_cast<const BYTE*>(empty.c_str()),
                                  bytes(empty));
    }
    ::RegCloseKey(key);
    return status == ERROR_SUCCESS ? std::error_code{} : win32_error(status);
}

void flush_resolver_cache()
{
    if (HMODULE dnsapi = ::LoadLibraryExW(L"dnsapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32))
    {
        using flush = BOOL(WINAPI*)();
        if (auto function = reinterpret_cast<flush>(reinterpret_cast<void*>(::GetProcAddress(dnsapi, "DnsFlushResolverCache"))))
        {
            function();
        }
        ::FreeLibrary(dnsapi);
    }
}

std::error_code set_interface_servers(const GUID& guid, const dns_settings& settings, bool v6)
{
    static const auto function = [] {
        HMODULE iphlpapi = ::GetModuleHandleW(L"iphlpapi.dll");
        if (!iphlpapi)
        {
            iphlpapi = ::LoadLibraryExW(L"iphlpapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        }
        return iphlpapi ? reinterpret_cast<set_interface_dns_settings>(
                              reinterpret_cast<void*>(::GetProcAddress(iphlpapi, "SetInterfaceDnsSettings")))
                        : nullptr;
    }();
    if (!function)
    {
        return std::make_error_code(std::errc::operation_not_supported); // Windows older than 10 2004
    }
    std::string servers;
    for (const auto& server : settings.servers)
    {
        if ((server.version == ip_version::v6) == v6)
        {
            servers += (servers.empty() ? "" : ",") + server.to_string();
        }
    }
    std::string search;
    for (const auto& domain : settings.search_domains)
    {
        search += (search.empty() ? "" : ",") + domain;
    }
    std::wstring wide_servers = widen(servers);
    std::wstring wide_search = widen(search);
    interface_dns_settings value{};
    value.Version = settings_version1;
    value.Flags = setting_nameserver | (v6 ? setting_ipv6 : setting_searchlist);
    value.NameServer = wide_servers.data();
    value.SearchList = wide_search.data();
    const DWORD status = function(guid, &value);
    return status == NO_ERROR ? std::error_code{} : win32_error(static_cast<LSTATUS>(status));
}
} // namespace

std::error_code apply_dns(device::implementation& impl, const dns_settings& settings)
{
    NET_LUID luid{};
    luid.Value = impl.luid;
    GUID guid{};
    if (const auto status = ::ConvertInterfaceLuidToGuid(&luid, &guid); status != NO_ERROR)
    {
        return win32_error(static_cast<LSTATUS>(status));
    }
    const std::wstring prefix = rule_prefix(impl.name);
    delete_rules(prefix);
    for (bool v6 : {false, true})
    {
        if (auto error = set_interface_servers(guid, settings, v6))
        {
            return error;
        }
    }
    std::wstring servers;
    for (const auto& server : settings.servers)
    {
        servers += (servers.empty() ? L"" : L";") + widen(server.to_string());
    }
    std::vector<std::wstring> namespaces;
    if (settings.match_domains.empty())
    {
        namespaces.push_back(L".");
    }
    for (const auto& domain : settings.match_domains)
    {
        namespaces.push_back(L"." + widen(domain));
    }
    for (std::size_t i = 0; i < namespaces.size(); ++i)
    {
        if (auto error = add_rule(prefix + std::to_wstring(i), namespaces[i], servers))
        {
            delete_rules(prefix);
            return error;
        }
    }
    flush_resolver_cache();
    impl.dns_revert = [guid, prefix] {
        delete_rules(prefix);
        dns_settings none;
        set_interface_servers(guid, none, false);
        set_interface_servers(guid, none, true);
        flush_resolver_cache();
    };
    return {};
}
} // namespace tau::tun::detail

#endif
