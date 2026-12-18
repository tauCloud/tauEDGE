#include <algorithm>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/config/diff.hpp>
#include <edge/core/detail/publishing.hpp>

using namespace tau::edge::config;

namespace
{
bool has_problem(const std::vector<problem>& problems, std::string_view path, std::string_view text = {})
{
    return std::ranges::any_of(
        problems,
        [&](const problem& item) { return item.path == path && item.message.contains(text); }
    );
}

constexpr std::string_view web = R"(
[node]
id = "web"
services = ["gateway"]

[[inbound]]
tag = "site"
type = "reverse_proxy"
listen = "0.0.0.0:8080/tcp"

[[inbound.routes]]
host = "Example.org."
path = "/api/"
target = "127.0.0.1:5000"

[[inbound.routes]]
target = "[::1]:5001"
)";
} // namespace

TEST_CASE("publishing: HTTP routes, HTTPS certificates and SNI routes round-trip across drop-ins")
{
    const source files[] = {
        {"tauedge.toml", std::string(web)},
        {"conf.d/secure.toml", R"(
[[inbound]]
tag = "encrypted"
type = "reverse_proxy"
listen = "[::1]:8443"
target = "localhost:8081"
[inbound.tls]
certificate_path = "site.pem"
key_path = "site.key"
alpn = ["http/1.1"]
[[inbound.routes]]
host = "api.example.org"
target = "localhost:8082"

[[inbound]]
tag = "passthrough"
type = "tls_passthrough"
listen = "127.0.0.1:443"
[[inbound.routes]]
host = "secure.example.org"
target = "127.0.0.1:8443"
)"},
    };
    const auto config = parse_sources(files);
    REQUIRE_MESSAGE(config, (config ? "" : config.error().front().message));
    REQUIRE(config->inbound.size() == 3);
    for (const auto& inbound : config->inbound)
    {
        CHECK(is_gateway_inbound(inbound));
        CHECK(is_publishing_inbound(inbound));
        CHECK_FALSE(is_udp_listener(inbound));
        REQUIRE(inbound.routes);
    }
    const auto& routes = *config->inbound.front().routes;
    REQUIRE(routes.size() == 2);
    CHECK(routes[0].host == "Example.org.");
    CHECK(routes[0].path == "/api/");
    CHECK(routes[1].host.empty());
    CHECK(routes[1].path == "/");
    const auto& tls = config->inbound[1].tls;
    REQUIRE(tls);
    CHECK(tls->certificate_path == std::filesystem::path("conf.d/site.pem").make_preferred().string());
    CHECK(tls->key_path == std::filesystem::path("conf.d/site.key").make_preferred().string());
    auto text = to_toml(*config);
    REQUIRE(text);
    auto next = parse(*text);
    REQUIRE_MESSAGE(next, *text);
    REQUIRE(*next == *config);
    CHECK(validate(*next).empty());
    next->inbound[2].routes->front().target = "localhost:9443";
    CHECK(diff(*config, *next).inbounds_changed == std::vector<std::string>{"passthrough"});
}

TEST_CASE("publishing: require a gateway service, TCP listener and a default or routed backend")
{
    for (const auto type : {"reverse_proxy", "tls_passthrough"})
    {
        auto config = parse(web);
        REQUIRE(config);
        auto& inbound = config->inbound.front();
        inbound.type = type;
        inbound.routes.reset();
        CHECK(has_problem(validate(*config), "inbound[0].target"));
        inbound.target = "backend.example.org:9090";
        CHECK(validate(*config).empty());
        config->node.services.reset();
        config->node.roles = {"server"};
        CHECK(effective_services(*config) == std::vector<std::string>{"gateway"});
        config->node.services = std::vector<std::string>{"proxy"};
        inbound.listen = "127.0.0.1:0/udp";
        inbound.upstream = "servers";
        inbound.sniff = false;
        inbound.sniff_override_destination = true;
        inbound.sniff_timeout = "100ms";
        inbound.udp = false;
        inbound.users.emplace();
        inbound.mtu = 1500;
        const auto problems = validate(*config);
        CHECK(has_problem(problems, "inbound[0].type", "gateway"));
        CHECK(has_problem(problems, "inbound[0].listen", "TCP"));
        for (auto key : {"upstream", "sniff", "sniff_override_destination", "sniff_timeout", "udp", "users", "mtu"})
        {
            CHECK_MESSAGE(has_problem(problems, std::string("inbound[0].") + key), key);
        }
    }
}

TEST_CASE("publishing: backend checks apply to every route and the default")
{
    auto config = parse(web);
    REQUIRE(config);
    auto& inbound = config->inbound.front();
    inbound.target = "127.0.0.1:8080";
    auto& routes = *inbound.routes;
    routes[0].target = "[::ffff:127.0.0.1]:8080";
    routes[1].target = "0.0.0.0:80";
    auto problems = validate(*config);
    CHECK(has_problem(problems, "inbound[0].target", "loop"));
    CHECK(has_problem(problems, "inbound[0].routes[0].target", "loop"));
    CHECK(has_problem(problems, "inbound[0].routes[1].target", "wildcard"));
    for (auto value : {"", "ftp://example.org:8080", "name:0", "bad host:80", "*.example.org:80"})
    {
        routes[0].target = value;
        CHECK_MESSAGE(has_problem(validate(*config), "inbound[0].routes[0].target"), value);
    }
    inbound.type = "tcp";
    CHECK(has_problem(validate(*config), "inbound[0].routes"));
}

TEST_CASE("publishing: exact hosts, port-free IPv6 and segment prefixes have canonical keys")
{
    using tau::edge::detail::canonical_route_host;
    using tau::edge::detail::canonical_route_path;
    CHECK(canonical_route_host("Example.Org.") == "example.org");
    CHECK(canonical_route_host("0:0:0:0:0:0:0:1") == "::1");
    CHECK(canonical_route_path("/") == "/");
    CHECK(canonical_route_path("/docs/") == "/docs");
    CHECK(canonical_route_path("/.well-known/a%20b") == "/.well-known/a%20b");
    auto config = parse(web);
    REQUIRE(config);
    auto& routes = *config->inbound.front().routes;
    routes[1].host = "example.ORG";
    routes[1].path = "/api";
    CHECK(has_problem(validate(*config), "inbound[0].routes[1].path", "duplicate"));
    routes[1].path = "/api/v2";
    CHECK(validate(*config).empty());
    routes[0].host = "::1";
    routes[1].host = "0::1";
    routes[1].path = "/api";
    CHECK(has_problem(validate(*config), "inbound[0].routes[1].path", "duplicate"));
    routes[1].host = "127.0.0.1";
    CHECK(validate(*config).empty());
    for (auto host : {"*", "*.test", "bad host", "bad:80", "a..b", ".a", "-a", "a-.b", "a..", "[::1]", "300.0.0.1"})
    {
        routes[1].host = host;
        CHECK_MESSAGE(has_problem(validate(*config), "inbound[0].routes[1].host"), host);
    }
    CHECK_FALSE(canonical_route_host(std::string(64, 'a') + ".test"));
}

TEST_CASE("publishing: reject ambiguous paths before matching or accepting configuration")
{
    auto config = parse(web);
    REQUIRE(config);
    auto& route = config->inbound.front().routes->front();
    for (auto path :
         {"",
          "relative",
          "/a?b",
          "/a#b",
          "/a\\b",
          "/a b",
          "/a//b",
          "/.",
          "/..",
          "/a/./b",
          "/a/../b",
          "/a/%2F",
          "/a/%5c",
          "/%2e.",
          "/a/%00",
          "/a/%7f",
          "/a/%",
          "/a/%2",
          "/a/%zx"})
    {
        route.path = path;
        CHECK_MESSAGE(has_problem(validate(*config), "inbound[0].routes[0].path"), path);
    }
}

TEST_CASE("publishing: TLS passthrough routes use SNI only and never terminate TLS")
{
    auto config = parse(web);
    REQUIRE(config);
    auto& inbound = config->inbound.front();
    inbound.type = "tls_passthrough";
    inbound.tls.emplace();
    auto problems = validate(*config);
    CHECK(has_problem(problems, "inbound[0].tls"));
    CHECK(has_problem(problems, "inbound[0].routes[0].path"));
    CHECK(has_problem(problems, "inbound[0].routes[1].host"));
    inbound.tls.reset();
    auto& routes = *inbound.routes;
    routes[0].path = "/";
    for (auto host : {"127.0.0.1", "::1", "example.org:443", "*.example.org"})
    {
        routes[1].host = host;
        CHECK_MESSAGE(has_problem(validate(*config), "inbound[0].routes[1].host"), host);
    }
    routes[1].host = "example.ORG";
    CHECK(has_problem(validate(*config), "inbound[0].routes[1].host", "duplicate"));
    routes[1].host = "mail.example.org";
    CHECK(validate(*config).empty());
}

TEST_CASE("publishing: reverse proxy TLS requires one certificate, one key and consistent ALPN")
{
    auto config = parse(web);
    REQUIRE(config);
    auto& tls = config->inbound.front().tls.emplace();
    tls.enabled = false;
    tls.alpn = std::vector<std::string>{"h2", "h2"};
    auto problems = validate(*config);
    for (auto key : {"enabled", "certificate", "key", "alpn"})
    {
        CHECK_MESSAGE(has_problem(problems, std::string("inbound[0].tls.") + key), key);
    }
    tls.enabled = true;
    tls.alpn.reset();
    tls.certificate = "pem";
    tls.key = "key";
    CHECK(validate(*config).empty());
    tls.certificate_path = "chain.pem";
    tls.key_path = "private.key";
    problems = validate(*config);
    CHECK(has_problem(problems, "inbound[0].tls.certificate_path"));
    CHECK(has_problem(problems, "inbound[0].tls.key_path"));
}

TEST_CASE("publishing: file roots are source relative and independent of upstream authorities")
{
    const source files[] = {{"conf.d/site.toml", R"(
[node]
id = "site"
services = ["gateway"]
[[inbound]]
type = "reverse_proxy"
tag = "web"
listen = "127.0.0.1:8080"
files = {root = "www"}
upstream_ca_file = "ca.pem"
[[inbound.routes]]
path = "/assets"
files = {root = "../public"}
[[inbound.routes]]
path = "/api"
target = "h2://localhost:9443"
)"}};
    auto config = parse_sources(files);
    REQUIRE_MESSAGE(config, (config ? "" : config.error().front().message));
    auto& site = config->inbound.front();
    CHECK(site.files->root == std::filesystem::path("conf.d/www").make_preferred().string());
    CHECK(site.routes->front().files->root == "public");
    CHECK(site.upstream_ca_file == std::filesystem::path("conf.d/ca.pem").make_preferred().string());
    CHECK(validate(*config).empty());
    auto text = to_toml(*config);
    REQUIRE(text);
    auto roundtrip = parse(*text);
    REQUIRE_MESSAGE(roundtrip, *text);
    CHECK(*roundtrip == *config);
    site.target = "localhost:8888";
    site.files->index = "../index.html";
    site.files->max_file_bytes = 0;
    site.files->cache_control = "ok\r\n";
    site.routes->front().target = "localhost:8443";
    site.http3_port = 443;
    auto problems = validate(*config);
    for (const auto* key :
         {"files", "files.index", "files.max_file_bytes", "files.cache_control", "routes[0].files", "http3_port"})
    {
        CHECK_MESSAGE(has_problem(problems, std::string("inbound[0].") + key), key);
    }
}

TEST_CASE("publishing: HTTP versions match their transports and reject only same-transport loops")
{
    auto cfg = parse(web);
    REQUIRE(cfg);
    auto& site = cfg->inbound.front();
    site.h2c = true;
    site.target = "h2c://127.0.0.1:8081";
    CHECK(validate(*cfg).empty());
    auto& tls = site.tls.emplace();
    tls.certificate = "pem";
    tls.key = "key";
    tls.alpn = std::vector<std::string>{"h2", "http/1.1"};
    CHECK(has_problem(validate(*cfg), "inbound[0].h2c"));
    site.h2c.reset();
    site.target = "h3://127.0.0.1:8080";
    site.http3_port = 8080;
    CHECK(validate(*cfg).empty());
    site.http3_port.reset();
    tls.alpn = std::vector<std::string>{"h3"};
    CHECK(has_problem(validate(*cfg), "inbound[0].listen"));
    site.listen = "0.0.0.0:8080/udp";
    CHECK(has_problem(validate(*cfg), "inbound[0].target", "loop"));
    site.target = "https://127.0.0.1:8080";
    CHECK(validate(*cfg).empty());
    tls.alpn = std::vector<std::string>{"h2"};
    CHECK(has_problem(validate(*cfg), "inbound[0].tls.alpn"));
    site.tls.reset();
    CHECK(has_problem(validate(*cfg), "inbound[0].listen"));
}
