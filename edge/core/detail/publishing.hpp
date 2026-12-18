#pragma once

#include <charconv>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

#include <tau/tun/address.hpp>

namespace tau::edge::detail
{
enum class backend_protocol
{
    http,
    https,
    h2,
    h2c,
    h3,
};

/// Remove only recognized scheme prefixes. The remaining authority must include a port.
[[nodiscard]] inline backend_protocol http_backend(std::string_view& address)
{
    if (address.starts_with("h2c://"))
    {
        address.remove_prefix(6);
        return backend_protocol::h2c;
    }
    if (address.starts_with("https://"))
    {
        address.remove_prefix(8);
        return backend_protocol::https;
    }
    if (address.starts_with("h2://") || address.starts_with("h3://"))
    {
        const auto version = address[1];
        address.remove_prefix(5);
        return version == '2' ? backend_protocol::h2 : backend_protocol::h3;
    }
    if (address.starts_with("http://"))
    {
        address.remove_prefix(7);
    }
    return backend_protocol::http;
}

/// Shared by configuration and request matching. The caller strips any HTTP authority brackets and port.
/// TLS SNI uses DNS names only. Empty hosts are handled separately by HTTP wildcard routes.
[[nodiscard]] inline std::optional<std::string> canonical_route_host(std::string_view host, bool dns_only = false)
{
    if (host.ends_with('.') && !host.contains(':'))
    {
        host.remove_suffix(1);
    }
    if (host.empty() || host.size() > 253)
    {
        return std::nullopt;
    }
    if (const auto ip = tau::tun::ip_address::parse(host))
    {
        if (dns_only)
        {
            return std::nullopt;
        }
        return ip->to_string();
    }

    // DNS labels use ASCII letters, digits and interior hyphens. Reject malformed numeric addresses
    // instead of silently treating them as DNS names.
    if (host.find_first_not_of("0123456789.") == std::string_view::npos)
    {
        return std::nullopt;
    }
    std::string result(host);
    std::size_t length = 0;
    char previous = 0;
    for (char& c : result)
    {
        if (c == '.')
        {
            if (length == 0 || previous == '-')
            {
                return std::nullopt;
            }
            length = 0;
        }
        else
        {
            if (c >= 'A' && c <= 'Z')
            {
                c = static_cast<char>(c - 'A' + 'a');
            }
            if (++length > 63 || !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (c == '-' && length > 1)))
            {
                return std::nullopt;
            }
        }
        previous = c;
    }
    if (length == 0 || previous == '-')
    {
        return std::nullopt;
    }
    return result;
}

/// Validate the path alone, without a query or fragment. Keep the original bytes for forwarding.
/// A single trailing slash is immaterial for segment-prefix matching.
[[nodiscard]] inline std::optional<std::string_view> canonical_route_path(std::string_view path) noexcept
{
    if (!path.starts_with('/') || path.contains("//") || path.contains("/./") || path.contains("/../")
        || path.ends_with("/.") || path.ends_with("/..") || path.find_first_of("?#\\") != std::string_view::npos)
    {
        return std::nullopt;
    }
    for (std::size_t i = 0; i < path.size(); ++i)
    {
        const auto c = static_cast<unsigned char>(path[i]);
        if (c <= 32 || c == 127)
        {
            return std::nullopt;
        }
        if (c == '%')
        {
            if (path.size() - i < 3)
            {
                return std::nullopt;
            }
            const auto* digits = path.data() + i + 1;
            unsigned value = 0;
            const auto [end, error] = std::from_chars(digits, digits + 2, value, 16);
            if (error != std::errc{} || end != digits + 2 || value < 32 || value == 127 || value == '/' || value == '\\'
                || value == '.')
            {
                return std::nullopt;
            }
            i += 2;
        }
    }
    if (path.size() > 1 && path.ends_with('/'))
    {
        path.remove_suffix(1);
    }
    return path;
}
} // namespace tau::edge::detail
