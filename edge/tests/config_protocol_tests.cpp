// The configuration of the protocol servers and clients (anytls, vless, hysteria2): parsing, every validation
// problem with its path and message, what node::check adds (files, certificates), and the mapping onto the adapters'
// options.
#include "protocol_test_support.hpp"

#include <algorithm>
#include <chrono>
#include <format>
#include <string>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/node/build.hpp>
#include <edge/node/node.hpp>

using namespace std::chrono_literals;
namespace config = tau::edge::config;
namespace node = tau::edge::node;
using tau::edge::testing::ca_file;
using tau::edge::testing::certificate_file;
using tau::edge::testing::key_file;

namespace
{
std::vector<config::problem> problems_of(const std::string& toml, bool node_checks = false)
{
    auto parsed = config::parse(toml);
    REQUIRE_MESSAGE(parsed, (parsed ? "" : parsed.error().front().message));
    auto problems = config::validate(*parsed);
    if (node_checks)
    {
        const auto more = node::check(*parsed);
        problems.insert(problems.end(), more.begin(), more.end());
    }
    for (const auto& problem : problems)
    {
        MESSAGE(problem.path << ": " << problem.message);
    }
    return problems;
}

/// The message of the problem at `path`, or empty.
std::string message_at(const std::vector<config::problem>& problems, std::string_view path)
{
    const auto found = std::ranges::find(problems, path, &config::problem::path);
    return found == problems.end() ? std::string() : found->message;
}

bool has_problem(const std::vector<config::problem>& problems, std::string_view path)
{
    return std::ranges::any_of(problems, [&](const config::problem& p) { return p.path == path; });
}

constexpr std::string_view header = R"(
[node]
id = "protocols"
roles = ["server", "client"]
)";

std::string with_header(std::string_view body)
{
    return std::string(header) + std::string(body);
}

std::string tls_files()
{
    return std::format("certificate_path = \"{}\"\nkey_path = \"{}\"\n", certificate_file(), key_file());
}
} // namespace

TEST_CASE("protocol config: a complete server and client configuration validates, maps and round-trips")
{
    const auto private_key = tau::proxy::reality::format_key(tau::proxy::reality::x25519_key{std::byte{1}});
    const auto toml = with_header(
        std::format(
            R"(
[[inbound]]
tag = "anytls-in"
type = "anytls"
listen = "127.0.0.1:8443"
handshake_timeout = "5s"
users = [{{ name = "alice", password = "a-secret" }}, {{ password = "b-secret" }}]
padding_scheme = ["stop=2", "0=10-20", "1=100-200"]

[inbound.tls]
{0}alpn = ["h2", "http/1.1"]

[[inbound]]
tag = "vless-in"
type = "vless"
listen = "[::]:443"
users = [{{ name = "carol", uuid = "b831381d-6324-4d53-ad4f-8cda48b30811", flow = "xtls-rprx-vision" }},
         {{ name = "dave", uuid = "dave-string-id" }}]
fallback = "127.0.0.1:8080"

[inbound.reality]
dest = "www.example.com:443"
server_names = ["www.example.com", ""]
private_key = "{1}"
short_id = ["0123456789abcdef", ""]
max_time_difference = "90s"

[[inbound]]
tag = "vless-tls"
type = "vless"
listen = "127.0.0.1:8444"
users = [{{ uuid = "5783a3e7-e373-51cd-8642-c83782b807c5", flow = "xtls-rprx-vision" }}]

[inbound.tls]
{0}
[[inbound]]
tag = "hy2-in"
type = "hysteria2"
listen = "127.0.0.1:8443/udp"
users = [{{ name = "erin", password = "e-secret" }}]
up_mbps = 100
down_mbps = 200
ignore_client_bandwidth = true
obfs = {{ type = "salamander", password = "obfs-password" }}
masquerade = {{ type = "string", status_code = 200, content = "hello", content_type = "text/html" }}

[inbound.tls]
{0}
[[outbound]]
tag = "direct"
type = "direct"

[[outbound]]
tag = "anytls-out"
type = "anytls"
server = "proxy.example.com:443"
password = "a-secret"
idle_session_check_interval = "10s"
idle_session_timeout = "1m"
min_idle_session = 2
tls = {{ server_name = "proxy.example.com", alpn = ["h2"], certificate_path = "{2}" }}

[[outbound]]
tag = "vless-out"
type = "vless"
server = "192.0.2.1"
server_port = 443
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
flow = "xtls-rprx-vision"
packet_encoding = "none"
detour = "direct"
tls = {{ enabled = true, server_name = "proxy.example.com", insecure = true }}

[[outbound]]
tag = "hy2-out"
type = "hysteria2"
server = "192.0.2.2:443"
server_ports = ["443", "20000:20003"]
hop_interval = "15s"
password = "e-secret"
up_mbps = 50
down_mbps = 400
obfs = {{ type = "salamander", password = "obfs-password" }}
tls = {{ server_name = "proxy.example.com", insecure = true }}
)",
            tls_files(),
            private_key,
            ca_file()
        )
    );
    const auto problems = problems_of(toml, true);
    CHECK(problems.empty());
    auto parsed = config::parse(toml);
    REQUIRE(parsed);
    const auto& inbounds = parsed->inbound;
    const auto& outbounds = *parsed->outbound;

    const auto anytls = node::make_anytls_inbound_options(inbounds[0]);
    CHECK(anytls.listener.tag == "anytls-in");
    CHECK(anytls.listener.listen.port == 8443);
    CHECK(anytls.listener.handshake_timeout == 5s);
    REQUIRE(anytls.server.users.size() == 2);
    CHECK(anytls.server.users[0].name == "alice");
    CHECK(anytls.server.users[0].password == "a-secret");
    CHECK(anytls.server.users[1].name.empty());
    CHECK(anytls.server.padding_scheme == "stop=2\n0=10-20\n1=100-200");
    CHECK(anytls.server.tls.alpn == std::vector<std::string>{"h2", "http/1.1"});
    CHECK(anytls.server.tls.certificate_pem.starts_with("-----BEGIN CERTIFICATE-----"));

    const auto vless = node::make_vless_inbound_options(inbounds[1]);
    REQUIRE(vless.server.users.size() == 2);
    CHECK(vless.server.users[0].flow == "xtls-rprx-vision");
    CHECK(vless.server.users[1].id == *tau::proxy::uuid::parse_id("dave-string-id"));
    CHECK_FALSE(vless.tls);
    REQUIRE(vless.reality);
    CHECK(vless.reality->dest.to_string() == "www.example.com:443");
    CHECK(vless.reality->server_names.size() == 2);
    CHECK(vless.reality->short_ids.size() == 2);
    CHECK(vless.reality->max_time_diff == 90s);
    REQUIRE(vless.fallback);
    CHECK(vless.fallback->port == 8080);
    const auto vless_tls = node::make_vless_inbound_options(inbounds[2]);
    CHECK(vless_tls.tls);
    CHECK(vless_tls.server.users.front().flow == "xtls-rprx-vision");
    CHECK_FALSE(vless_tls.reality);
    CHECK_FALSE(vless_tls.fallback);

    const auto hysteria2 = node::make_hysteria2_inbound_options(inbounds[3]);
    CHECK(hysteria2.listen.port == 8443);
    CHECK(hysteria2.server.up == 100u * 125000u);
    CHECK(hysteria2.server.down == 200u * 125000u);
    CHECK(hysteria2.server.ignore_client_bandwidth);
    CHECK(hysteria2.server.use_cubic);
    auto bbr = inbounds[3];
    bbr.congestion_control = "bbr";
    CHECK_FALSE(node::make_hysteria2_inbound_options(bbr).server.use_cubic);
    CHECK(hysteria2.server.obfs_password == "obfs-password");
    CHECK(static_cast<bool>(hysteria2.server.masquerade));
    REQUIRE(hysteria2.server.users.size() == 1);
    CHECK(hysteria2.server.users[0].name == "erin");

    const auto anytls_out = node::make_anytls_options(outbounds[1]);
    CHECK(anytls_out.server.host == "proxy.example.com");
    CHECK(anytls_out.server.port == 443);
    CHECK(anytls_out.idle_session_check_interval == 10s);
    CHECK(anytls_out.idle_session_timeout == 1min);
    CHECK(anytls_out.min_idle_sessions == 2);
    CHECK(anytls_out.client_name.starts_with("tauEDGE/"));
    CHECK(anytls_out.tls.alpn == std::vector<std::string>{"h2"});
    CHECK(anytls_out.tls.certificate_path == ca_file());

    const auto vless_out = node::make_vless_options(outbounds[2]);
    CHECK(vless_out.server.port == 443);
    CHECK(vless_out.flow == "xtls-rprx-vision");
    CHECK(vless_out.packet_encoding == tau::proxy::vless::packet_encoding::none);
    CHECK(vless_out.tls.enabled);
    CHECK(vless_out.tls.insecure);

    const auto hysteria2_out = node::make_hysteria2_options(outbounds[3]);
    CHECK(hysteria2_out.hop_ports == std::vector<std::uint16_t>{443, 20000, 20001, 20002, 20003});
    CHECK(hysteria2_out.hop_interval == 15s);
    CHECK(hysteria2_out.up == 50u * 125000u);
    CHECK(hysteria2_out.down == 400u * 125000u);
    CHECK(hysteria2_out.obfs_password == "obfs-password");

    CHECK(node::outbound_uses(outbounds[2]) == std::vector<std::string>{"direct"});

    // The pipeline builds the outbounds; a hysteria2 outbound without detour keeps its own socket.
    node::pipeline built(std::make_shared<const config::edge_config>(*parsed));
    auto* hy2 = dynamic_cast<tau::edge::hysteria2_outbound*>(built.outbounds().find("hy2-out"));
    REQUIRE(hy2);
    CHECK(hy2->detour() == nullptr);
    auto* anytls_built = dynamic_cast<tau::edge::anytls_outbound*>(built.outbounds().find("anytls-out"));
    REQUIRE(anytls_built);
    CHECK(&anytls_built->detour() == &built.direct());

    // Written back as TOML and read again, the configuration is the same.
    const auto text = config::to_toml(*parsed);
    REQUIRE(text);
    const auto again = config::parse(*text);
    REQUIRE_MESSAGE(again, *text);
    CHECK(*again == *parsed);
}

TEST_CASE("protocol config: Vision cannot run on an unencrypted VLESS connection")
{
    const auto problems = problems_of(with_header(R"(
[[inbound]]
tag = "plain"
type = "vless"
listen = "127.0.0.1:0"
users = [{ uuid = "bob", flow = "xtls-rprx-vision" }]
tls = { enabled = false }

[[outbound]]
tag = "plain-out"
type = "vless"
server = "127.0.0.1:443"
uuid = "bob"
flow = "xtls-rprx-vision"
tls = { server_name = "localhost" }
)"));
    CHECK(has_problem(problems, "inbound[0].users[0].flow"));
    CHECK(has_problem(problems, "outbound[0].flow"));
}

TEST_CASE("protocol config: inbound problems are located and explained")
{
    auto problems = problems_of(with_header(R"(
[[inbound]]
tag = "anytls-in"
type = "anytls"
listen = "127.0.0.1:443/udp"
users = [{ username = "x", password = "same" }, { password = "same" }, { name = "nobody" }]
padding_scheme = ["0=1-2"]
fallback = "127.0.0.1:80"

[[inbound]]
tag = "vless-in"
type = "vless"
listen = "127.0.0.1:443"
users = [{ uuid = "this string is longer than thirty bytes" }, { password = "p" },
         { uuid = "b831381d-6324-4d53-ad4f-8cda48b30811", flow = "xtls-rprx-vision" },
         { uuid = "b831381d-6324-4d53-ad4f-8cda48b30811", flow = "xtls-rprx-direct" },
         { uuid = "b831381d-6324-0000-ad4f-8cda48b30811" }]
fallback = "nowhere"
padding_scheme = ["stop=1"]

[inbound.tls]
certificate = "inline"
certificate_path = "file.pem"

[[inbound]]
tag = "reality-in"
type = "vless"
listen = "127.0.0.1:444"
users = [{ uuid = "00000000-0000-0000-0000-000000000001" }]

[inbound.tls]
certificate = "x"
key = "y"

[inbound.reality]
dest = "www.example.com"
server_names = []
private_key = "not-a-key"
short_id = ["abc", "0123456789abcdef01"]
max_time_difference = "soon"

[[inbound]]
tag = "hy2-in"
type = "hysteria2"
listen = "127.0.0.1:443/tcp"
congestion_control = "invalid"
users = []
obfs = { type = "xor", password = "abc" }
masquerade = { type = "file", url = "/var/www" }

[inbound.tls]
enabled = false
key_path = "key.pem"
alpn = ["h3"]

[[inbound]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1:2080"
users = [{ username = "u", password = "p", name = "n", uuid = "u" }]
up_mbps = 10
)"));
    // anytls
    CHECK(message_at(problems, "inbound[0].listen") == "anytls inbounds listen on TCP");
    CHECK(message_at(problems, "inbound[0].tls").starts_with("required"));
    CHECK(has_problem(problems, "inbound[0].users[0].username"));
    CHECK(message_at(problems, "inbound[0].users[1].password") == "the same password as another user");
    CHECK(message_at(problems, "inbound[0].users[2].password") == "required");
    CHECK(has_problem(problems, "inbound[0].padding_scheme"));
    CHECK(message_at(problems, "inbound[0].fallback") == "not used by anytls inbounds");
    // vless
    CHECK(message_at(problems, "inbound[1].users[4].uuid") == "the same id as another user");
    CHECK(message_at(problems, "inbound[1].users[0].uuid") == "a UUID, or a string of 1-30 bytes");
    CHECK(message_at(problems, "inbound[1].users[1].uuid") == "required");
    CHECK(has_problem(problems, "inbound[1].users[1].password"));
    CHECK_FALSE(has_problem(problems, "inbound[1].users[2].flow")); // Vision is valid with TLS.
    CHECK(message_at(problems, "inbound[1].users[3].uuid") == "the same id as another user");
    CHECK(message_at(problems, "inbound[1].users[3].flow").starts_with("unknown flow"));
    CHECK(has_problem(problems, "inbound[1].fallback"));
    CHECK(message_at(problems, "inbound[1].padding_scheme") == "not used by vless inbounds");
    CHECK(has_problem(problems, "inbound[1].tls.certificate_path")); // both certificate and certificate_path
    CHECK(has_problem(problems, "inbound[1].tls.key"));
    CHECK(message_at(problems, "inbound[2].reality").starts_with("REALITY replaces TLS"));
    CHECK(has_problem(problems, "inbound[2].reality.dest"));
    CHECK(has_problem(problems, "inbound[2].reality.server_names"));
    CHECK(message_at(problems, "inbound[2].reality.private_key").find("not-a-key") == std::string::npos);
    CHECK(has_problem(problems, "inbound[2].reality.private_key"));
    CHECK(has_problem(problems, "inbound[2].reality.short_id[0]"));
    CHECK(has_problem(problems, "inbound[2].reality.short_id[1]"));
    CHECK(has_problem(problems, "inbound[2].reality.max_time_difference"));
    // hysteria2
    CHECK(message_at(problems, "inbound[3].listen") == "hysteria2 inbounds listen on UDP");
    CHECK(message_at(problems, "inbound[3].users") == "hysteria2 inbounds need at least one user");
    CHECK(message_at(problems, "inbound[3].tls.enabled") == "hysteria2 always runs over TLS");
    CHECK(has_problem(problems, "inbound[3].tls.certificate"));
    CHECK(message_at(problems, "inbound[3].tls.alpn") == "hysteria2 always uses h3");
    CHECK(has_problem(problems, "inbound[3].congestion_control"));
    CHECK(has_problem(problems, "inbound[3].obfs.type"));
    CHECK(message_at(problems, "inbound[3].obfs.password") == "at least 4 bytes");
    CHECK(has_problem(problems, "inbound[3].masquerade.type"));
    // mixed
    CHECK(message_at(problems, "inbound[4].users[0].name") == "not used by mixed inbounds");
    CHECK(has_problem(problems, "inbound[4].users[0].uuid"));
    CHECK(message_at(problems, "inbound[4].up_mbps") == "not used by mixed inbounds");
}

TEST_CASE("protocol config: outbound problems are located and explained")
{
    const auto problems = problems_of(with_header(R"(
[[outbound]]
tag = "anytls"
type = "anytls"
server = "192.0.2.1:443"
username = "nobody"
idle_session_timeout = "never"
tls = { enabled = false, reality = { enabled = true, public_key = "k" } }

[[outbound]]
tag = "vision"
type = "vless"
server = "192.0.2.1:443"
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
flow = "xtls-rprx-vision"
packet_encoding = "packetaddr"
obfs = { type = "salamander", password = "abcd" }

[[outbound]]
tag = "no-uuid"
type = "vless"
server = "192.0.2.1"

[[outbound]]
tag = "hy2"
type = "hysteria2"
server = "192.0.2.1:443"
password = "p"
server_ports = ["20000:", "x"]
detour = "anytls"
tls = { alpn = ["h3"] }

[[outbound]]
tag = "hy2-interval"
type = "hysteria2"
server = "192.0.2.1:443"
hop_interval = "5s"
)"));
    CHECK(message_at(problems, "outbound[0].password") == "required");
    CHECK(message_at(problems, "outbound[0].username") == "not used by anytls outbounds");
    CHECK(has_problem(problems, "outbound[0].idle_session_timeout"));
    CHECK(message_at(problems, "outbound[0].tls.enabled") == "anytls always runs over TLS");
    CHECK(has_problem(problems, "outbound[0].tls.reality"));
    CHECK(has_problem(problems, "outbound[0].tls.reality.public_key"));
    CHECK(message_at(problems, "outbound[1].flow").find("tls.enabled = true") != std::string::npos);
    CHECK(message_at(problems, "outbound[1].packet_encoding").starts_with("unknown packet encoding"));
    CHECK(message_at(problems, "outbound[1].obfs") == "not used by vless outbounds");
    CHECK(message_at(problems, "outbound[2].uuid") == "required");
    CHECK(has_problem(problems, "outbound[2].server")); // no port
    CHECK(has_problem(problems, "outbound[3].server_ports"));
    CHECK(message_at(problems, "outbound[3].tls.alpn") == "hysteria2 always uses h3");
    CHECK(message_at(problems, "outbound[4].hop_interval") == "only used with server_ports");
    CHECK(message_at(problems, "outbound[4].password") == "required");

    // Port hopping and a detour exclude each other.
    const auto hopping = problems_of(with_header(R"(
[[outbound]]
tag = "direct"
type = "direct"

[[outbound]]
tag = "hy2"
type = "hysteria2"
server = "192.0.2.1:443"
password = "p"
server_ports = ["20000:20010"]
detour = "direct"
)"));
    CHECK(message_at(hopping, "outbound[1].server_ports").find("remove detour") != std::string::npos);
}

TEST_CASE("protocol config: node::check reads certificates and keys")
{
    auto problems = problems_of(
        with_header(R"(
[[inbound]]
tag = "anytls-in"
type = "anytls"
listen = "127.0.0.1:0"
users = [{ password = "p" }]

[inbound.tls]
certificate_path = "/nonexistent/tauedge/cert.pem"
key_path = "/nonexistent/tauedge/key.pem"

[[inbound]]
tag = "hy2-in"
type = "hysteria2"
listen = "127.0.0.1:0"
users = [{ password = "p" }]

[inbound.tls]
certificate = "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n"
key = "garbage"

[[inbound]]
tag = "reality-in"
type = "vless"
listen = "127.0.0.1:0"
users = [{ uuid = "00000000-0000-0000-0000-000000000001" }]

[inbound.reality]
dest = "127.0.0.1:443"
server_names = ["localhost"]
private_key_file = "/nonexistent/tauedge/reality.key"
short_id = [""]
)"),
        true
    );
    CHECK(message_at(problems, "inbound[0]").find("cannot read the certificate file") != std::string::npos);
    CHECK(has_problem(problems, "inbound[1]"));
    CHECK(message_at(problems, "inbound[2]").find("cannot read the REALITY key file") != std::string::npos);
}

TEST_CASE("protocol config: server_ports")
{
    CHECK(config::parse_server_ports({"443"}) == std::vector<std::uint16_t>{443});
    CHECK(config::parse_server_ports({"5:3"}).has_value() == false);
    CHECK(config::parse_server_ports({"3:5", "4", "1"}) == std::vector<std::uint16_t>{1, 3, 4, 5});
    CHECK_FALSE(config::parse_server_ports({}));
    CHECK_FALSE(config::parse_server_ports({":30"}));
    CHECK_FALSE(config::parse_server_ports({"0"}));
    CHECK_FALSE(config::parse_server_ports({"65536"}));
}

TEST_CASE("VLESS REALITY clients require authenticated TLS with an explicit server name")
{
    auto parsed = config::parse(with_header(R"(
[[outbound]]
tag = "client"
type = "vless"
server = "192.0.2.1:443"
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
flow = "xtls-rprx-vision"
[outbound.tls]
enabled = true
server_name = "example.org"
[outbound.tls.reality]
public_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
short_id = "0123"
)"));
    REQUIRE(parsed);
    REQUIRE(config::validate(*parsed).empty());
    auto& client = parsed->outbound->front();
    auto options = node::make_vless_options(client);
    REQUIRE(options.reality);
    CHECK(options.reality->short_id[1] == std::byte{0x23});
    client.tls->insecure = true;
    client.tls->server_name = "127.0.0.1";
    client.tls->reality->short_id = "f";
    const auto errors = config::validate(*parsed);
    CHECK(has_problem(errors, "outbound[0].tls.reality"));
    CHECK(has_problem(errors, "outbound[0].tls.server_name"));
    CHECK(has_problem(errors, "outbound[0].tls.reality.short_id"));
}
