#include <stdexcept>
#include <string>
#include <vector>

#include <doctest/doctest.h>
#include <edge/route/rule.hpp>

using tau::edge::network;
using tau::edge::route::domain_set;
using tau::edge::route::ip_set;
using tau::edge::route::logical_mode;
using tau::edge::route::match_context;
using tau::edge::route::rule_condition;
using tau::edge::route::rule_matcher;
using tau::tun::ip_address;

namespace
{
ip_address ip(std::string_view text)
{
    return *ip_address::parse(text);
}

/// A TCP session to `domain` (may be empty) and/or `address` on `port`.
struct session_view
{
    std::string domain;
    std::vector<ip_address> addresses;
    std::uint16_t port = 443;
    std::string inbound = "mixed-in";
    network transport = network::tcp;
    std::optional<ip_address> source = ip("192.168.1.10");
    std::uint16_t source_port = 50000;
    std::string user;
    std::string protocol;

    [[nodiscard]] match_context context() const
    {
        return {
            .inbound_tag = inbound,
            .transport = transport,
            .domain = domain,
            .destination_addresses = addresses,
            .destination_port = port,
            .source_address = source,
            .source_port = source_port,
            .user = user,
            .protocol = protocol,
        };
    }
};

bool matches(const rule_condition& condition, const session_view& session)
{
    return rule_matcher(condition).matches(session.context());
}
} // namespace

TEST_CASE("route rules: domain, domain_suffix, domain_keyword, domain_regex")
{
    const rule_condition exact{.domain = {"Example.COM."}};
    CHECK(matches(exact, {.domain = "example.com"}));
    CHECK_FALSE(matches(exact, {.domain = "www.example.com"}));

    const rule_condition suffix{.domain_suffix = {"example.com"}};
    CHECK(matches(suffix, {.domain = "example.com"}));
    CHECK(matches(suffix, {.domain = "a.b.example.com"}));
    CHECK_FALSE(matches(suffix, {.domain = "badexample.com"}));
    CHECK_FALSE(matches(suffix, {.domain = "example.org"}));

    const rule_condition subdomains{.domain_suffix = {".example.com"}};
    CHECK_FALSE(matches(subdomains, {.domain = "example.com"}));
    CHECK(matches(subdomains, {.domain = "www.example.com"}));

    const rule_condition tld{.domain_suffix = {"cn"}};
    CHECK(matches(tld, {.domain = "baidu.cn"}));
    CHECK_FALSE(matches(tld, {.domain = "cn.example.com"}));

    const rule_condition keyword{.domain_keyword = {"google"}};
    CHECK(matches(keyword, {.domain = "www.google.co.jp"}));
    CHECK_FALSE(matches(keyword, {.domain = "example.com"}));

    const rule_condition regex{.domain_regex = {"^ads?\\d*\\."}};
    CHECK(matches(regex, {.domain = "ads3.example.com"}));
    CHECK_FALSE(matches(regex, {.domain = "news.example.com"}));
    CHECK_THROWS_AS(rule_matcher(rule_condition{.domain_regex = {"(unclosed"}}), std::invalid_argument);

    // A domain rule does not match a session that has only an address.
    CHECK_FALSE(matches(suffix, {.addresses = {ip("93.184.216.34")}}));
}

TEST_CASE("route rules: a large suffix list stays exact")
{
    domain_set set;
    for (int i = 0; i < 20000; ++i)
    {
        set.add_suffix("site" + std::to_string(i) + ".example");
    }
    CHECK(set.matches("www.site19999.example"));
    CHECK(set.matches("site0.example"));
    CHECK_FALSE(set.matches("site20000.example"));
    CHECK_FALSE(set.matches("example"));
}

TEST_CASE("route rules: ip_cidr and ip_is_private")
{
    const rule_condition cidr{.ip_cidr = {"10.0.0.0/8", "2001:db8::/32", "198.51.100.7"}};
    CHECK(matches(cidr, {.addresses = {ip("10.20.30.40")}}));
    CHECK(matches(cidr, {.addresses = {ip("2001:db8:1::5")}}));
    CHECK(matches(cidr, {.addresses = {ip("198.51.100.7")}}));
    CHECK_FALSE(matches(cidr, {.addresses = {ip("198.51.100.8")}}));
    CHECK_FALSE(matches(cidr, {.addresses = {ip("11.0.0.1")}}));
    // IPv4-mapped IPv6 matches as IPv4; any of several resolved addresses is enough.
    CHECK(matches(cidr, {.addresses = {ip("::ffff:10.1.1.1")}}));
    CHECK(matches(cidr, {.addresses = {ip("8.8.8.8"), ip("10.9.9.9")}}));
    CHECK_FALSE(matches(cidr, {.domain = "example.com"}));
    CHECK_THROWS_AS(rule_matcher(rule_condition{.ip_cidr = {"10.0.0.0/33"}}), std::invalid_argument);
    CHECK_THROWS_AS(rule_matcher(rule_condition{.ip_cidr = {"not-an-ip"}}), std::invalid_argument);

    const rule_condition private_only{.ip_is_private = true};
    for (const auto* text :
         {"10.1.2.3",
          "172.16.0.1",
          "192.168.0.1",
          "127.0.0.1",
          "169.254.1.1",
          "::1",
          "fd00::1",
          "fe80::1",
          "224.0.0.251",
          "0.0.0.0"})
    {
        CAPTURE(text);
        CHECK(matches(private_only, {.addresses = {ip(text)}}));
    }
    for (const auto* text : {"8.8.8.8", "172.32.0.1", "2606:4700::1111", "100.64.0.1"})
    {
        CAPTURE(text);
        CHECK_FALSE(matches(private_only, {.addresses = {ip(text)}}));
    }

    // Domain and address fields form one group: either may match.
    const rule_condition either{.domain_suffix = {"example.com"}, .ip_cidr = {"10.0.0.0/8"}};
    CHECK(matches(either, {.domain = "example.com"}));
    CHECK(matches(either, {.addresses = {ip("10.0.0.1")}}));
    CHECK_FALSE(matches(either, {.domain = "example.org", .addresses = {ip("8.8.8.8")}}));
}

TEST_CASE("route rules: ip_set merges overlapping prefixes")
{
    ip_set set;
    set.add("10.0.0.0/16");
    set.add("10.0.128.0/17");
    set.add("10.0.255.255");
    set.add("10.1.0.0/16");
    set.add("::/0");
    set.optimize();
    CHECK(set.contains(ip("10.0.200.1")));
    CHECK(set.contains(ip("10.1.255.255")));
    CHECK_FALSE(set.contains(ip("10.2.0.0")));
    CHECK_FALSE(set.contains(ip("9.255.255.255")));
    CHECK(set.contains(ip("2001:db8::1")));
}

TEST_CASE("route rules: source_ip_cidr, ports, source ports")
{
    CHECK(matches({.source_ip_cidr = {"192.168.1.0/24"}}, {}));
    CHECK_FALSE(matches({.source_ip_cidr = {"192.168.2.0/24"}}, {}));
    CHECK(matches({.source_ip_is_private = true}, {}));
    CHECK_FALSE(matches({.source_ip_is_private = true}, {.source = ip("8.8.4.4")}));
    CHECK_FALSE(matches({.source_ip_cidr = {"0.0.0.0/0"}}, {.source = std::nullopt}));

    CHECK(matches({.port = {80, 443}}, {.port = 443}));
    CHECK_FALSE(matches({.port = {80}}, {.port = 443}));
    CHECK(matches({.port_range = {"1000:2000"}}, {.port = 1500}));
    CHECK(matches({.port_range = {":1000"}}, {.port = 22}));
    CHECK(matches({.port_range = {"60000:"}}, {.port = 65535}));
    CHECK_FALSE(matches({.port_range = {"1000:2000"}}, {.port = 2001}));
    // port and port_range form one group.
    CHECK(matches({.port = {22}, .port_range = {"8000:8100"}}, {.port = 8080}));
    CHECK_THROWS_AS(rule_matcher(rule_condition{.port_range = {"2000:1000"}}), std::invalid_argument);
    CHECK_THROWS_AS(rule_matcher(rule_condition{.port_range = {"80"}}), std::invalid_argument);
    CHECK_THROWS_AS(rule_matcher(rule_condition{.port_range = {"1:70000"}}), std::invalid_argument);

    CHECK(matches({.source_port = {50000}}, {}));
    CHECK(matches({.source_port_range = {"49152:65535"}}, {}));
    CHECK_FALSE(matches({.source_port_range = {"1:1023"}}, {}));
}

TEST_CASE("route rules: inbound, network, user, protocol, and AND across groups")
{
    CHECK(matches({.inbound = {"tun-in", "mixed-in"}}, {}));
    CHECK_FALSE(matches({.inbound = {"tun-in"}}, {}));
    CHECK(matches({.network = {network::udp}}, {.transport = network::udp}));
    CHECK_FALSE(matches({.network = {network::udp}}, {}));
    CHECK(matches({.user = {"alice"}}, {.user = "alice"}));
    CHECK_FALSE(matches({.user = {"alice"}}, {.user = "bob"}));
    CHECK(matches({.protocol = {"tls", "quic"}}, {.protocol = "quic"}));
    CHECK_FALSE(matches({.protocol = {"tls"}}, {}));

    const rule_condition combined{.network = {network::tcp}, .domain_suffix = {"example.com"}, .port = {443}};
    CHECK(matches(combined, {.domain = "www.example.com", .port = 443}));
    CHECK_FALSE(matches(combined, {.domain = "www.example.com", .port = 80}));
    CHECK_FALSE(matches(combined, {.domain = "www.example.com", .port = 443, .transport = network::udp}));

    // No field at all: matches everything.
    CHECK(matches({}, {}));
}

TEST_CASE("route rules: invert and logical and/or")
{
    CHECK_FALSE(matches({.port = {443}, .invert = true}, {.port = 443}));
    CHECK(matches({.port = {443}, .invert = true}, {.port = 80}));

    const rule_condition both{
        .logical = logical_mode::all,
        .rules = {{.domain_suffix = {"example.com"}}, {.port = {443}}},
    };
    CHECK(matches(both, {.domain = "example.com", .port = 443}));
    CHECK_FALSE(matches(both, {.domain = "example.com", .port = 80}));

    const rule_condition either{
        .logical = logical_mode::any,
        .rules = {{.domain_suffix = {"example.com"}}, {.port = {22}}},
    };
    CHECK(matches(either, {.domain = "other.net", .port = 22}));
    CHECK(matches(either, {.domain = "example.com", .port = 80}));
    CHECK_FALSE(matches(either, {.domain = "other.net", .port = 80}));

    // Nested, with an inverted sub-rule and an inverted logical rule.
    const rule_condition nested{
        .logical = logical_mode::all,
        .rules = {either, {.protocol = {"quic"}, .invert = true}},
        .invert = true,
    };
    CHECK_FALSE(matches(nested, {.domain = "example.com", .protocol = "tls"}));
    CHECK(matches(nested, {.domain = "example.com", .protocol = "quic"}));
    CHECK(rule_matcher(nested).uses_destination_address() == false);
    CHECK(rule_matcher(
              rule_condition{.logical = logical_mode::any, .rules = {{.ip_is_private = true}}}
    ).uses_destination_address());

    CHECK_THROWS_AS(rule_matcher(rule_condition{.logical = logical_mode::all}), std::invalid_argument);
    CHECK_THROWS_AS(
        rule_matcher(rule_condition{.logical = logical_mode::all, .rules = {{.port = {1}}}, .port = {2}}),
        std::invalid_argument
    );
}

TEST_CASE("route rules: authenticated accounts and devices are exact independent conditions")
{
    const rule_matcher policy(
        rule_condition{
            .user = {"alice", "bob"},
            .account_id = {"staff", "family"},
            .device_id = {"laptop", "phone"},
        }
    );
    CHECK(policy.matches({.user = "alice", .account_id = "staff", .device_id = "laptop"}));
    CHECK(policy.matches({.user = "bob", .account_id = "family", .device_id = "phone"}));
    CHECK_FALSE(policy.matches({.user = "carol", .account_id = "staff", .device_id = "laptop"}));
    CHECK_FALSE(policy.matches({.user = "alice", .account_id = "Staff", .device_id = "laptop"}));
    CHECK_FALSE(policy.matches({.user = "alice", .account_id = "staff", .device_id = "Phone"}));
    CHECK_FALSE(policy.matches({.user = "alice", .account_id = "staff"}));
    CHECK_FALSE(policy.matches({.user = "alice", .device_id = "phone"}));

    const rule_matcher either(
        rule_condition{
            .logical = logical_mode::any,
            .rules = {{.account_id = {"staff"}}, {.device_id = {"phone"}}},
        }
    );
    CHECK(either.matches({.user = "bob", .account_id = "staff"}));
    CHECK(either.matches({.user = "alice", .account_id = "family", .device_id = "phone"}));
    CHECK_FALSE(either.matches({.user = "staff"}));
    CHECK_FALSE(either.matches({}));
    CHECK_FALSE(either.matches({.account_id = "staff", .device_id = "phone"}));

    CHECK_THROWS_AS(rule_matcher(rule_condition{.account_id = {""}}), std::invalid_argument);
    CHECK_THROWS_AS(rule_matcher(rule_condition{.device_id = {"phone", ""}}), std::invalid_argument);
    CHECK_THROWS_AS(
        rule_matcher(rule_condition{.logical = logical_mode::all, .rules = {{.port = {443}}}, .device_id = {"phone"}}),
        std::invalid_argument
    );
}
