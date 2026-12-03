// macOS DNS through SystemConfiguration's dynamic store.
#if defined(__APPLE__)

#include <TargetConditionals.h>

#if TARGET_OS_OSX

#include "device_impl.hpp"

#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>

namespace tau::tun::detail
{
namespace
{
// Owns one CoreFoundation reference.
template <class T>
struct cf
{
    T value = nullptr;
    cf() = default;
    explicit cf(T owned)
        : value(owned)
    {
    }
    cf(const cf&) = delete;
    cf& operator=(const cf&) = delete;
    ~cf()
    {
        if (value)
        {
            CFRelease(value);
        }
    }
    explicit operator bool() const noexcept { return value != nullptr; }
};

CFStringRef make_string(const std::string& text)
{
    return CFStringCreateWithCString(nullptr, text.c_str(), kCFStringEncodingUTF8);
}

CFArrayRef make_array(const std::vector<std::string>& items)
{
    CFMutableArrayRef array = CFArrayCreateMutable(nullptr, 0, &kCFTypeArrayCallBacks);
    for (const auto& item : items)
    {
        cf<CFStringRef> text(make_string(item));
        CFArrayAppendValue(array, text.value);
    }
    return array;
}

std::vector<std::string> server_strings(const dns_settings& settings)
{
    std::vector<std::string> out;
    for (const auto& server : settings.servers)
    {
        out.push_back(server.to_string());
    }
    return out;
}

std::string to_string(CFStringRef text)
{
    char buffer[256] = {};
    if (!text || !CFStringGetCString(text, buffer, sizeof(buffer), kCFStringEncodingUTF8))
    {
        return {};
    }
    return buffer;
}
} // namespace

std::error_code apply_dns(device::implementation& impl, const dns_settings& settings)
{
    if (impl.name.empty())
    {
        return std::make_error_code(std::errc::operation_not_supported);
    }
    // The store stays open while the settings are active: temporary values vanish with the session, so a
    // crashed process leaves no supplemental resolver behind.
    SCDynamicStoreRef store = SCDynamicStoreCreate(nullptr, CFSTR("tauEDGE"), nullptr, nullptr);
    if (!store)
    {
        return std::make_error_code(std::errc::io_error);
    }
    cf<CFMutableDictionaryRef> dns(
        CFDictionaryCreateMutable(nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
    {
        cf<CFArrayRef> servers(make_array(server_strings(settings)));
        CFDictionarySetValue(dns.value, kSCPropNetDNSServerAddresses, servers.value);
    }
    if (!settings.search_domains.empty())
    {
        cf<CFArrayRef> search(make_array(settings.search_domains));
        CFDictionarySetValue(dns.value, kSCPropNetDNSSearchDomains, search.value);
    }

    if (!settings.match_domains.empty())
    {
        // Split DNS: a supplemental resolver for the match domains only.
        cf<CFArrayRef> matches(make_array(settings.match_domains));
        CFDictionarySetValue(dns.value, kSCPropNetDNSSupplementalMatchDomains, matches.value);
        cf<CFStringRef> key(make_string("State:/Network/Service/tauEDGE-" + impl.name + "/DNS"));
        if (!SCDynamicStoreAddTemporaryValue(store, key.value, dns.value) &&
            !SCDynamicStoreSetValue(store, key.value, dns.value))
        {
            CFRelease(store);
            return std::make_error_code(std::errc::io_error);
        }
        const std::string key_text = to_string(key.value);
        impl.dns_revert = [store, key_text] {
            cf<CFStringRef> stale(make_string(key_text));
            SCDynamicStoreRemoveValue(store, stale.value);
            CFRelease(store);
        };
        return {};
    }

    // Full tunnel: take over the primary service's resolvers and put the original back on revert.
    cf<CFPropertyListRef> global(SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/IPv4")));
    CFStringRef primary = global && CFGetTypeID(global.value) == CFDictionaryGetTypeID()
                              ? static_cast<CFStringRef>(CFDictionaryGetValue(
                                    static_cast<CFDictionaryRef>(global.value), kSCDynamicStorePropNetPrimaryService))
                              : nullptr;
    if (!primary)
    {
        CFRelease(store);
        return std::make_error_code(std::errc::network_unreachable); // no primary service to override
    }
    const std::string key_text = "State:/Network/Service/" + to_string(primary) + "/DNS";
    cf<CFStringRef> key(make_string(key_text));
    CFPropertyListRef original = SCDynamicStoreCopyValue(store, key.value); // kept for the revert
    if (!SCDynamicStoreSetValue(store, key.value, dns.value))
    {
        if (original)
        {
            CFRelease(original);
        }
        CFRelease(store);
        return std::make_error_code(std::errc::io_error);
    }
    impl.dns_revert = [store, key_text, original] {
        cf<CFStringRef> target(make_string(key_text));
        if (original)
        {
            SCDynamicStoreSetValue(store, target.value, original);
            CFRelease(original);
        }
        else
        {
            SCDynamicStoreRemoveValue(store, target.value);
        }
        CFRelease(store);
    };
    return {};
}
} // namespace tau::tun::detail

#endif
#endif
