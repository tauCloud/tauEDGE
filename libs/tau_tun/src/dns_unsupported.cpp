// Platforms whose DNS is configured elsewhere: Android (VpnService.Builder), iOS (NEPacketTunnelNetworkSettings),
// and FreeBSD until its support is finished (docs/PLAN.md, M9).
#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#if defined(__ANDROID__) || defined(__FreeBSD__) || (defined(__APPLE__) && !TARGET_OS_OSX)

#include "device_impl.hpp"

namespace tau::tun::detail
{
std::error_code apply_dns(device::implementation&, const dns_settings&)
{
    return std::make_error_code(std::errc::operation_not_supported);
}
} // namespace tau::tun::detail

#endif
