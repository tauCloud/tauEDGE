#include <algorithm>
#include <charconv>
#include <stdexcept>

#include <edge/route/rule.hpp>
#include <tau/tun/device.hpp>

namespace tau::edge::route
{
namespace
{
char lower(char c) noexcept
{
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

std::uint16_t parse_port(std::string_view text, std::uint16_t fallback, std::string_view whole)
{
    if (text.empty())
    {
        return fallback;
    }
    std::uint16_t value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size())
    {
        throw std::invalid_argument("bad port range: " + std::string(whole));
    }
    return value;
}

bool contains_text(const std::vector<std::string>& values, std::string_view value)
{
    return std::ranges::find(values, value) != values.end();
}
} // namespace

std::string normalize_domain(std::string_view domain)
{
    if (domain.ends_with('.'))
    {
        domain.remove_suffix(1);
    }
    std::string result(domain);
    std::ranges::transform(result, result.begin(), lower);
    return result;
}

tau::tun::ip_address unmap_ipv4(const tau::tun::ip_address& address) noexcept
{
    if (address.version != tau::tun::ip_version::v6)
    {
        return address;
    }
    const auto& b = address.bytes;
    if (std::all_of(b.begin(), b.begin() + 10, [](std::uint8_t x) { return x == 0; }) && b[10] == 0xff && b[11] == 0xff)
    {
        return tau::tun::ip_address::v4(b[12], b[13], b[14], b[15]);
    }
    return address;
}

bool is_private_address(const tau::tun::ip_address& raw) noexcept
{
    const auto address = unmap_ipv4(raw);
    const auto& b = address.bytes;
    if (address.version == tau::tun::ip_version::v4)
    {
        return b[0] == 0                                                      // unspecified ("this network")
               || b[0] == 10                                                  // RFC 1918
               || b[0] == 127                                                 // loopback
               || (b[0] == 169 && b[1] == 254)                                // link-local
               || (b[0] == 172 && (b[1] & 0xf0) == 16)                        // RFC 1918
               || (b[0] == 192 && b[1] == 168)                                // RFC 1918
               || (b[0] >= 224 && b[0] <= 239)                                // multicast
               || (b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255); // limited broadcast
    }
    const bool zero_prefix = std::all_of(b.begin(), b.begin() + 15, [](std::uint8_t x) { return x == 0; });
    return (zero_prefix && (b[15] == 0 || b[15] == 1)) // :: and ::1
           || (b[0] & 0xfe) == 0xfc                    // fc00::/7
           || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)  // fe80::/10
           || b[0] == 0xff;                            // multicast
}

// ---- domain_set ----------------------------------------------------------------------------------------------------

void domain_set::add_domain(std::string_view name)
{
    exact_.insert(normalize_domain(name));
}

void domain_set::add_suffix(std::string_view suffix)
{
    if (suffix.starts_with('.'))
    {
        subdomains_.insert(normalize_domain(suffix.substr(1)));
    }
    else
    {
        suffix_.insert(normalize_domain(suffix));
    }
}

void domain_set::add_keyword(std::string_view keyword)
{
    keywords_.push_back(normalize_domain(keyword));
}

void domain_set::add_regex(std::string_view expression)
{
    try
    {
        regexes_.emplace_back(std::string(expression), std::regex::ECMAScript | std::regex::optimize);
    }
    catch (const std::regex_error& error)
    {
        throw std::invalid_argument("bad domain_regex '" + std::string(expression) + "': " + error.what());
    }
}

bool domain_set::matches(std::string_view domain) const
{
    if (domain.empty())
    {
        return false;
    }
    if (exact_.contains(domain) || suffix_.contains(domain))
    {
        return true;
    }
    if (!suffix_.empty() || !subdomains_.empty())
    {
        for (auto dot = domain.find('.'); dot != std::string_view::npos; dot = domain.find('.', dot + 1))
        {
            const auto rest = domain.substr(dot + 1);
            if (suffix_.contains(rest) || subdomains_.contains(rest))
            {
                return true;
            }
        }
    }
    for (const auto& keyword : keywords_)
    {
        if (domain.find(keyword) != std::string_view::npos)
        {
            return true;
        }
    }
    for (const auto& expression : regexes_)
    {
        if (std::regex_search(domain.begin(), domain.end(), expression))
        {
            return true;
        }
    }
    return false;
}

bool domain_set::empty() const noexcept
{
    return exact_.empty() && suffix_.empty() && subdomains_.empty() && keywords_.empty() && regexes_.empty();
}

// ---- ip_set --------------------------------------------------------------------------------------------------------

void ip_set::add(std::string_view text)
{
    const auto prefix = tau::tun::ip_prefix::parse(text);
    if (!prefix)
    {
        throw std::invalid_argument("bad IP prefix: " + std::string(text));
    }
    add(prefix->address, prefix->length);
}

void ip_set::add(const tau::tun::ip_address& raw, unsigned prefix_length)
{
    auto address = raw;
    if (address.version == tau::tun::ip_version::v6)
    {
        const auto unmapped = unmap_ipv4(address);
        if (unmapped.version == tau::tun::ip_version::v4)
        {
            address = unmapped;
            prefix_length = prefix_length >= 96 ? prefix_length - 96 : 0;
        }
    }
    const unsigned bits = address.version == tau::tun::ip_version::v4 ? 32 : 128;
    if (prefix_length > bits)
    {
        throw std::invalid_argument("IP prefix length over " + std::to_string(bits));
    }
    key low{};
    key high{};
    for (unsigned i = 0; i < bits / 8; ++i)
    {
        const unsigned kept = prefix_length > i * 8 ? std::min(8u, prefix_length - i * 8) : 0;
        const auto mask = static_cast<std::uint8_t>(kept == 0 ? 0 : 0xff << (8 - kept));
        low[i] = static_cast<std::uint8_t>(address.bytes[i] & mask);
        high[i] = static_cast<std::uint8_t>(low[i] | static_cast<std::uint8_t>(~mask));
    }
    auto& ranges = address.version == tau::tun::ip_version::v4 ? v4_ : v6_;
    ranges.emplace_back(low, high);
    sorted_ = false;
}

void ip_set::optimize()
{
    for (auto* ranges : {&v4_, &v6_})
    {
        std::ranges::sort(*ranges);
        std::vector<range> merged;
        for (const auto& item : *ranges)
        {
            if (!merged.empty() && item.first <= merged.back().second)
            {
                merged.back().second = std::max(merged.back().second, item.second);
            }
            else
            {
                merged.push_back(item);
            }
        }
        *ranges = std::move(merged);
    }
    sorted_ = true;
}

bool ip_set::contains(const tau::tun::ip_address& raw) const
{
    const auto address = unmap_ipv4(raw);
    const auto& ranges = address.version == tau::tun::ip_version::v4 ? v4_ : v6_;
    const key& value = address.bytes;
    if (!sorted_)
    {
        return std::ranges::any_of(
            ranges,
            [&](const range& item) { return item.first <= value && value <= item.second; }
        );
    }
    // The last range starting at or below the address.
    auto after = std::ranges::upper_bound(ranges, value, {}, &range::first);
    if (after == ranges.begin())
    {
        return false;
    }
    return value <= std::prev(after)->second;
}

bool ip_set::empty() const noexcept
{
    return v4_.empty() && v6_.empty();
}

// ---- port_set ------------------------------------------------------------------------------------------------------

void port_set::add(std::uint16_t port)
{
    ranges_.emplace_back(port, port);
}

void port_set::add_range(std::string_view text)
{
    const auto colon = text.find(':');
    if (colon == std::string_view::npos || text.find(':', colon + 1) != std::string_view::npos)
    {
        throw std::invalid_argument("bad port range (want \"from:to\"): " + std::string(text));
    }
    const auto from = parse_port(text.substr(0, colon), 0, text);
    const auto to = parse_port(text.substr(colon + 1), 65535, text);
    if (from > to)
    {
        throw std::invalid_argument("port range runs backwards: " + std::string(text));
    }
    ranges_.emplace_back(from, to);
}

bool port_set::contains(std::uint16_t port) const noexcept
{
    return std::ranges::any_of(ranges_, [port](const auto& item) { return item.first <= port && port <= item.second; });
}

bool port_set::empty() const noexcept
{
    return ranges_.empty();
}

// ---- rule_matcher --------------------------------------------------------------------------------------------------

struct rule_matcher::fields
{
    std::vector<std::string> inbound;
    std::vector<edge::network> network;
    domain_set domains;
    ip_set addresses;
    bool address_private = false;
    ip_set sources;
    bool source_private = false;
    port_set ports;
    port_set source_ports;
    std::vector<std::string> users;
    std::vector<std::string> accounts;
    std::vector<std::string> devices;
    std::vector<std::string> protocols;
};

rule_matcher::rule_matcher(const rule_condition& condition)
    : logical_(condition.logical)
    , invert_(condition.invert)
{
    const auto& c = condition;
    const bool has_fields = !c.inbound.empty() || !c.network.empty() || !c.domain.empty() || !c.domain_suffix.empty()
                            || !c.domain_keyword.empty() || !c.domain_regex.empty() || !c.ip_cidr.empty()
                            || c.ip_is_private || !c.source_ip_cidr.empty() || c.source_ip_is_private || !c.port.empty()
                            || !c.port_range.empty() || !c.source_port.empty() || !c.source_port_range.empty()
                            || !c.user.empty() || !c.account_id.empty() || !c.device_id.empty() || !c.protocol.empty();
    if (logical_)
    {
        if (c.rules.empty())
        {
            throw std::invalid_argument("logical rule without sub-rules");
        }
        if (has_fields)
        {
            throw std::invalid_argument("logical rule with match fields of its own (put them in a sub-rule)");
        }
        rules_.reserve(c.rules.size());
        for (const auto& sub : c.rules)
        {
            rules_.emplace_back(sub);
            uses_address_ = uses_address_ || rules_.back().uses_destination_address();
        }
        return;
    }
    if (!c.rules.empty())
    {
        throw std::invalid_argument("sub-rules in a rule that is not logical");
    }
    fields_ = std::make_unique<fields>();
    auto& f = *fields_;
    f.inbound = c.inbound;
    f.network = c.network;
    for (const auto& item : c.domain)
    {
        f.domains.add_domain(item);
    }
    for (const auto& item : c.domain_suffix)
    {
        f.domains.add_suffix(item);
    }
    for (const auto& item : c.domain_keyword)
    {
        f.domains.add_keyword(item);
    }
    for (const auto& item : c.domain_regex)
    {
        f.domains.add_regex(item);
    }
    for (const auto& item : c.ip_cidr)
    {
        f.addresses.add(item);
    }
    f.addresses.optimize();
    f.address_private = c.ip_is_private;
    for (const auto& item : c.source_ip_cidr)
    {
        f.sources.add(item);
    }
    f.sources.optimize();
    f.source_private = c.source_ip_is_private;
    for (const auto item : c.port)
    {
        f.ports.add(item);
    }
    for (const auto& item : c.port_range)
    {
        f.ports.add_range(item);
    }
    for (const auto item : c.source_port)
    {
        f.source_ports.add(item);
    }
    for (const auto& item : c.source_port_range)
    {
        f.source_ports.add_range(item);
    }
    f.users = c.user;
    if (contains_text(c.account_id, ""))
    {
        throw std::invalid_argument("account_id entries must not be empty");
    }
    if (contains_text(c.device_id, ""))
    {
        throw std::invalid_argument("device_id entries must not be empty");
    }
    f.accounts = c.account_id;
    f.devices = c.device_id;
    f.protocols = c.protocol;
    uses_address_ = !f.addresses.empty() || f.address_private;
}

rule_matcher::rule_matcher(rule_matcher&&) noexcept = default;
rule_matcher& rule_matcher::operator=(rule_matcher&&) noexcept = default;
rule_matcher::~rule_matcher() = default;

bool rule_matcher::uses_destination_address() const noexcept
{
    return uses_address_;
}

bool rule_matcher::matches(const match_context& context) const
{
    bool result = false;
    if (logical_ == logical_mode::all)
    {
        result = std::ranges::all_of(rules_, [&](const rule_matcher& sub) { return sub.matches(context); });
    }
    else if (logical_ == logical_mode::any)
    {
        result = std::ranges::any_of(rules_, [&](const rule_matcher& sub) { return sub.matches(context); });
    }
    else
    {
        result = matches_fields(context);
    }
    return result != invert_;
}

bool rule_matcher::matches_fields(const match_context& context) const
{
    const auto& f = *fields_;
    if (!f.inbound.empty() && !contains_text(f.inbound, context.inbound_tag))
    {
        return false;
    }
    if (!f.network.empty() && std::ranges::find(f.network, context.transport) == f.network.end())
    {
        return false;
    }
    if (!f.users.empty() && !contains_text(f.users, context.user))
    {
        return false;
    }
    if (!f.accounts.empty() && (context.user.empty() || !contains_text(f.accounts, context.account_id)))
    {
        return false;
    }
    if (!f.devices.empty() && (context.user.empty() || !contains_text(f.devices, context.device_id)))
    {
        return false;
    }
    if (!f.protocols.empty() && !contains_text(f.protocols, context.protocol))
    {
        return false;
    }
    if (!f.ports.empty() && !f.ports.contains(context.destination_port))
    {
        return false;
    }
    if (!f.source_ports.empty() && !f.source_ports.contains(context.source_port))
    {
        return false;
    }
    if (!f.sources.empty() || f.source_private)
    {
        const auto& source = context.source_address;
        const bool hit = source
                         && ((!f.sources.empty() && f.sources.contains(*source))
                             || (f.source_private && is_private_address(*source)));
        if (!hit)
        {
            return false;
        }
    }
    const bool has_destination_group = !f.domains.empty() || !f.addresses.empty() || f.address_private;
    if (has_destination_group)
    {
        bool hit = !f.domains.empty() && f.domains.matches(context.domain);
        for (const auto& address : context.destination_addresses)
        {
            if (hit)
            {
                break;
            }
            hit = (!f.addresses.empty() && f.addresses.contains(address))
                  || (f.address_private && is_private_address(address));
        }
        if (!hit)
        {
            return false;
        }
    }
    return true;
}
} // namespace tau::edge::route
