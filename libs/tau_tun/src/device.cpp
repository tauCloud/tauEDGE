#include "device_impl.hpp"
#include "route_impl.hpp"

#include <algorithm>
#include <charconv>
#include <iterator>
#include <format>

namespace tau::tun
{
namespace detail
{
std::array<std::uint8_t, 16> prefix_mask(ip_version version, std::uint8_t length) noexcept
{
    std::array<std::uint8_t, 16> mask{};
    const std::size_t bits = std::min<std::size_t>(length, version == ip_version::v4 ? 32 : 128);
    for (std::size_t i = 0; i < bits / 8; ++i)
    {
        mask[i] = 0xff;
    }
    if (bits % 8)
    {
        mask[bits / 8] = static_cast<std::uint8_t>(0xff << (8 - bits % 8));
    }
    return mask;
}
} // namespace detail

std::optional<std::string> detail::normalize_domain(std::string_view domain)
{
    while (domain.starts_with('.'))
    {
        domain.remove_prefix(1);
    }
    while (domain.ends_with('.'))
    {
        domain.remove_suffix(1);
    }
    if (domain.empty() || domain.size() > 253)
    {
        return std::nullopt;
    }
    std::string out;
    out.reserve(domain.size());
    for (char c : domain)
    {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
                        c == '.' || c == '_';
        if (!ok)
        {
            return std::nullopt;
        }
        out += static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
    }
    return out;
}

std::optional<ip_prefix> ip_prefix::parse(std::string_view text)
{
    const auto slash = text.find('/');
    auto address = ip_address::parse(text.substr(0, slash));
    if (!address)
    {
        return std::nullopt;
    }
    const unsigned maximum = address->version == ip_version::v4 ? 32 : 128;
    unsigned length = maximum;
    if (slash != std::string_view::npos)
    {
        const auto digits = text.substr(slash + 1);
        const auto [next, error] = std::from_chars(digits.data(), digits.data() + digits.size(), length);
        if (digits.empty() || error != std::errc{} || next != digits.data() + digits.size() || length > maximum)
        {
            return std::nullopt;
        }
    }
    return ip_prefix{*address, static_cast<std::uint8_t>(length)};
}

std::string ip_prefix::to_string() const
{
    return std::format("{}/{}", address.to_string(), length);
}

ip_prefix ip_prefix::network() const noexcept
{
    const auto mask = detail::prefix_mask(address.version, length);
    ip_prefix result = *this;
    for (std::size_t i = 0; i < 16; ++i)
    {
        result.address.bytes[i] &= mask[i];
    }
    return result;
}

bool ip_prefix::contains(const ip_address& other) const noexcept
{
    if (other.version != address.version)
    {
        return false;
    }
    const auto mask = detail::prefix_mask(address.version, length);
    for (std::size_t i = 0; i < 16; ++i)
    {
        if ((other.bytes[i] & mask[i]) != (address.bytes[i] & mask[i]))
        {
            return false;
        }
    }
    return true;
}

device::device(std::unique_ptr<implementation> impl) noexcept
    : impl_(std::move(impl))
{
}

device::device(device&&) noexcept = default;

device& device::operator=(device&& other) noexcept
{
    if (this != &other)
    {
        close();
        impl_ = std::move(other.impl_);
    }
    return *this;
}

device::~device()
{
    close();
}

std::expected<device, std::error_code> device::create(const device_config& config)
{
    for (const auto* list : {&config.addresses, &config.routes, &config.excluded_routes})
    {
        for (const auto& prefix : *list)
        {
            if (prefix.length > (prefix.address.version == ip_version::v4 ? 32 : 128))
            {
                return std::unexpected(std::make_error_code(std::errc::invalid_argument));
            }
        }
    }
#if !defined(__linux__) || defined(__ANDROID__)
    if (config.policy_routing)
    {
        return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
    }
#endif
    device_config effective = config;
    effective.routes = detail::device_routes(config);
    effective.excluded_routes.clear();
    auto impl = detail::create_device(effective);
    if (!impl)
    {
        return std::unexpected(impl.error());
    }
    (*impl)->routes = effective.routes;
    (*impl)->policy_routing = config.policy_routing.has_value();
    device result(std::move(*impl));
    if (config.dns)
    {
        if (auto applied = result.set_dns(*config.dns); !applied)
        {
            return std::unexpected(applied.error());
        }
    }
    return result;
}

std::expected<void, std::error_code> device::set_dns(const dns_settings& settings)
{
    if (!impl_)
    {
        return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
    }
    if (settings.servers.empty())
    {
        return std::unexpected(std::make_error_code(std::errc::invalid_argument));
    }
    dns_settings normalized;
    normalized.servers = settings.servers;
    for (const auto* list : {&settings.search_domains, &settings.match_domains})
    {
        for (const auto& domain : *list)
        {
            auto clean = detail::normalize_domain(domain);
            if (!clean)
            {
                return std::unexpected(std::make_error_code(std::errc::invalid_argument));
            }
            (list == &settings.search_domains ? normalized.search_domains : normalized.match_domains)
                .push_back(std::move(*clean));
        }
    }
    clear_dns();
    if (auto error = detail::apply_dns(*impl_, normalized))
    {
        return std::unexpected(error);
    }
    return {};
}

void device::clear_dns() noexcept
{
    if (impl_ && impl_->dns_revert)
    {
        auto revert = std::move(impl_->dns_revert);
        impl_->dns_revert = nullptr;
        revert();
    }
}

std::error_code device::update_egress()
{
    if (!impl_)
    {
        return std::make_error_code(std::errc::bad_file_descriptor);
    }
    return impl_->egress_update ? impl_->egress_update() : std::error_code{};
}

native_handle device::wait_handle() const noexcept
{
    return impl_->handle;
}

const std::string& device::name() const noexcept
{
    return impl_->name;
}

std::uint16_t device::mtu() const noexcept
{
    return impl_->mtu;
}

std::uint32_t device::index() const noexcept
{
    return impl_->index;
}

std::expected<std::size_t, std::error_code> device::read(std::span<std::byte> buffer)
{
    if (!impl_)
    {
        return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
    }
    return detail::read_packet(*impl_, buffer);
}

std::expected<void, std::error_code> device::write(std::span<const std::byte> packet)
{
    if (!impl_)
    {
        return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
    }
    if (packet.empty())
    {
        return std::unexpected(std::make_error_code(std::errc::invalid_argument));
    }
    return detail::write_packet(*impl_, packet);
}

void device::close() noexcept
{
    clear_dns();
    if (impl_)
    {
        detail::close_device(*impl_);
        impl_.reset();
    }
}
std::expected<std::size_t, std::error_code> device::write_batch(std::span<const std::span<const std::byte>> packets)
{
    if (!impl_)
    {
        return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
    }
    if (packets.empty())
    {
        return 0;
    }
    for (const auto& packet : packets)
    {
        if (packet.empty())
        {
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        }
    }
    return detail::write_packets(*impl_, packets);
}

std::error_code device::set_routes(const std::vector<ip_prefix>& routes, const std::vector<ip_prefix>& excluded_routes)
{
    if (!impl_)
    {
        return std::make_error_code(std::errc::bad_file_descriptor);
    }
    if (!impl_->route_change)
    {
        return std::make_error_code(std::errc::operation_not_supported);
    }
    for (const auto* list : {&routes, &excluded_routes})
    {
        for (const auto& prefix : *list)
        {
            if (prefix.length > (prefix.address.version == ip_version::v4 ? 32 : 128))
            {
                return std::make_error_code(std::errc::invalid_argument);
            }
        }
    }
    device_config wanted_config;
    wanted_config.routes = routes;
    wanted_config.excluded_routes = excluded_routes;
    if (impl_->policy_routing)
    {
        wanted_config.policy_routing = linux_policy_routing{};
    }
    auto wanted = detail::device_routes(wanted_config);
    std::ranges::sort(wanted);
    wanted.erase(std::unique(wanted.begin(), wanted.end()), wanted.end());
    auto current = impl_->routes;
    std::ranges::sort(current);
    std::vector<ip_prefix> add;
    std::vector<ip_prefix> remove;
    std::ranges::set_difference(wanted, current, std::back_inserter(add));
    std::ranges::set_difference(current, wanted, std::back_inserter(remove));
    if (add.empty() && remove.empty())
    {
        return {};
    }
    if (auto error = impl_->route_change(add, remove, wanted))
    {
        return error;
    }
    impl_->routes = std::move(wanted);
    return {};
}

device_statistics device::statistics() const noexcept
{
    return impl_ ? impl_->statistics : device_statistics{};
}

const std::vector<ip_prefix>& device::installed_routes() const noexcept
{
    static const std::vector<ip_prefix> none;
    return impl_ ? impl_->routes : none;
}
} // namespace tau::tun
