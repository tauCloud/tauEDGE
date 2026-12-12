#pragma once

#include <string>
#include <string_view>

namespace tau::edge::detail
{
/// A dual-stack socket reports IPv4 peers as ::ffff:a.b.c.d. Sessions use plain IPv4.
[[nodiscard]] std::string unmap_ipv4(std::string address);

/// True for "", "0.0.0.0" and "::" (any IPv6 spelling of the unspecified address).
[[nodiscard]] bool is_unspecified_host(std::string_view host);

/// Whether two hosts name the same numeric address (comparing parsed addresses, so "::1" equals "0:0::1", and
/// "::ffff:1.2.3.4" equals "1.2.3.4"). Two names compare as text. A name and an address never match.
[[nodiscard]] bool same_host(std::string_view a, std::string_view b);

/// True when `host` is a numeric IPv4 or IPv6 address.
[[nodiscard]] bool is_numeric_host(std::string_view host);
} // namespace tau::edge::detail
