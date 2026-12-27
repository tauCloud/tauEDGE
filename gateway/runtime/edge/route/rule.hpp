#pragma once

#include <pace/net/address.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <regex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#include <edge/core/session.hpp>

namespace tau::edge::route
{
/// How a logical rule combines its sub-rules.
enum class logical_mode
{
    all, ///< sing-box `mode = "and"`
    any, ///< sing-box `mode = "or"`
};

/// The match part of a route or DNS rule, modelled on sing-box's rule fields. Plain data: the configuration fills
/// it, rule_matcher compiles it.
///
/// A default rule (`logical` empty) matches when every group below that has entries matches, as in sing-box:
///   (domain || domain_suffix || domain_keyword || domain_regex || ip_cidr || ip_is_private)
///   && (port || port_range) && (source_ip_cidr || source_ip_is_private) && (source_port || source_port_range)
///   && inbound && network && user && account_id && device_id && protocol.
/// A rule with no field set matches everything. A logical rule combines `rules` with `logical` and must leave the
/// other fields empty. `invert` negates either kind.
struct rule_condition
{
    /// Set for a logical rule.
    std::optional<logical_mode> logical{};
    /// A logical rule's sub-rules (default or logical).
    std::vector<rule_condition> rules{};

    /// Inbound tags.
    std::vector<std::string> inbound{};
    /// tcp and/or udp.
    std::vector<edge::network> network{};
    /// Whole domain names (case-insensitive; a trailing dot is ignored).
    std::vector<std::string> domain{};
    /// "example.com" matches example.com and its subdomains; ".example.com" matches the subdomains only.
    std::vector<std::string> domain_suffix{};
    /// Substrings of the domain.
    std::vector<std::string> domain_keyword{};
    /// ECMAScript regular expressions searched in the domain.
    std::vector<std::string> domain_regex{};
    /// Destination prefixes ("10.0.0.0/8", "2001:db8::/32", or a bare address).
    std::vector<std::string> ip_cidr{};
    /// Destination is loopback, private (RFC 1918, fc00::/7), link-local, multicast or unspecified.
    bool ip_is_private = false;
    /// Source prefixes.
    std::vector<std::string> source_ip_cidr{};
    /// Source is private, as ip_is_private.
    bool source_ip_is_private = false;
    /// Destination ports.
    std::vector<std::uint16_t> port{};
    /// Destination port ranges: "1000:2000", ":2000" (from 0), "1000:" (to 65535).
    std::vector<std::string> port_range{};
    /// Source ports.
    std::vector<std::uint16_t> source_port{};
    /// Source port ranges, as port_range.
    std::vector<std::string> source_port_range{};
    /// Authenticated users (session_meta::user).
    std::vector<std::string> user{};
    /// Exact identifiers associated with an authenticated user. An unmapped identifier cannot match.
    std::vector<std::string> account_id{};
    std::vector<std::string> device_id{};
    /// Sniffed protocols: "tls", "http", "quic", "dns".
    std::vector<std::string> protocol{};
    /// Negates the rule's result.
    bool invert = false;
};

/// What the router does with a session a rule matched (sing-box 1.11 rule actions, limited to these three).
enum class action_type
{
    route,      ///< Hand the session to `rule_action::outbound`.
    reject,     ///< Close the session.
    hijack_dns, ///< Answer the session as DNS through the router's DNS query handler.
};

struct rule_action
{
    action_type type = action_type::route;
    /// The outbound tag, for route.
    std::string outbound{};
};

/// One route rule: when `condition` matches, `action`.
struct route_rule
{
    rule_condition condition{};
    rule_action action{};
    std::optional<std::string> table{};
    std::optional<std::string> lookup{};
};

/// What a rule looks at. Views borrow from the caller for the duration of the match.
struct match_context
{
    std::string_view inbound_tag{};
    edge::network transport = edge::network::tcp;
    /// The destination domain, normalized (lowercase, no trailing dot): the session's own when it names a domain,
    /// or the sniffed one. Empty when there is none.
    std::string_view domain{};
    /// The destination addresses: the session's numeric destination, or what the domain resolved to. Address
    /// fields match when any of them matches.
    std::span<const pace::net::ip_address> destination_addresses{};
    std::uint16_t destination_port = 0;
    std::optional<pace::net::ip_address> source_address{};
    std::uint16_t source_port = 0;
    std::string_view user{};
    std::string_view account_id{};
    std::string_view device_id{};
    /// The sniffed protocol; empty when none.
    std::string_view protocol{};
};

/// Hashes std::string and std::string_view alike, for heterogeneous lookup.
struct string_hash
{
    using is_transparent = void;

    [[nodiscard]] std::size_t operator()(std::string_view text) const noexcept
    {
        return std::hash<std::string_view>{}(text);
    }
};

/// A set of strings looked up by std::string_view.
using string_set = std::unordered_set<std::string, string_hash, std::equal_to<>>;

/// Domain matching for large lists: exact names and suffixes are hash sets, so a lookup costs one probe per label
/// of the domain; keywords and regular expressions are scanned.
class domain_set
{
public:
    void add_domain(std::string_view name);
    /// sing-box semantics: "example.com" covers the name and its subdomains, ".example.com" the subdomains only.
    void add_suffix(std::string_view suffix);
    void add_keyword(std::string_view keyword);
    /// Throws std::invalid_argument for an invalid expression.
    void add_regex(std::string_view expression);

    /// `domain` must be normalized (see normalize_domain()).
    [[nodiscard]] bool matches(std::string_view domain) const;
    [[nodiscard]] bool empty() const noexcept;

private:
    string_set exact_;
    string_set suffix_;     ///< The name itself or any subdomain.
    string_set subdomains_; ///< Strict subdomains only.
    std::vector<std::string> keywords_;
    std::vector<std::regex> regexes_;
};

/// A set of IPv4 and IPv6 prefixes, merged into sorted ranges and searched in O(log n).
class ip_set
{
public:
    /// "a.b.c.d/n", "v6/n" or a bare address. Throws std::invalid_argument for anything else.
    void add(std::string_view prefix);
    void add(const pace::net::ip_address& address, unsigned prefix_length);
    /// Sorts and merges the ranges; call once after the last add(). contains() works before it too, by a scan.
    void optimize();
    /// IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) match as IPv4.
    [[nodiscard]] bool contains(const pace::net::ip_address& address) const;
    [[nodiscard]] bool empty() const noexcept;

private:
    using key = std::array<std::uint8_t, 16>;
    using range = std::pair<key, key>;

    std::vector<range> v4_;
    std::vector<range> v6_;
    bool sorted_ = true;
};

/// Port lists and ranges.
class port_set
{
public:
    void add(std::uint16_t port);
    /// "a:b", ":b", "a:". Throws std::invalid_argument for anything else.
    void add_range(std::string_view range);
    [[nodiscard]] bool contains(std::uint16_t port) const noexcept;
    [[nodiscard]] bool empty() const noexcept;

private:
    std::vector<std::pair<std::uint16_t, std::uint16_t>> ranges_;
};

/// Loopback, RFC 1918 / fc00::/7, link-local, multicast or unspecified (Go's net/netip notion of non-public).
[[nodiscard]] bool is_private_address(const pace::net::ip_address& address) noexcept;
/// ::ffff:a.b.c.d as a.b.c.d; anything else unchanged.
[[nodiscard]] pace::net::ip_address unmap_ipv4(const pace::net::ip_address& address) noexcept;
/// Lowercase ASCII, without a trailing dot.
[[nodiscard]] std::string normalize_domain(std::string_view domain);

/// A rule_condition compiled for matching. Immutable after construction, so one matcher may serve every thread.
class rule_matcher
{
public:
    /// Throws std::invalid_argument naming the bad field (CIDR, port range, regular expression, a logical rule
    /// without sub-rules or with fields of its own).
    explicit rule_matcher(const rule_condition& condition);
    rule_matcher(rule_matcher&&) noexcept;
    rule_matcher& operator=(rule_matcher&&) noexcept;
    ~rule_matcher();

    [[nodiscard]] bool matches(const match_context& context) const;
    /// Whether ip_cidr or ip_is_private appears in this rule or a sub-rule: matching it needs destination addresses.
    [[nodiscard]] bool uses_destination_address() const noexcept;

private:
    struct fields;
    [[nodiscard]] bool matches_fields(const match_context& context) const;

    std::optional<logical_mode> logical_;
    std::vector<rule_matcher> rules_;
    std::unique_ptr<fields> fields_;
    bool invert_ = false;
    bool uses_address_ = false;
};
} // namespace tau::edge::route
