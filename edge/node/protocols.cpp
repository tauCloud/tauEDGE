// The configuration of the M2 protocol servers and clients (anytls, vless, hysteria2) mapped onto the options of
// edge/core's inbound and outbound adapters and tau_proxy's structs. Files named by the configuration (certificates,
// keys) are read here; their paths were made absolute against the configuration file when it was loaded.

#include <pace/crypto/certificates.hpp>
#include <pace/http_client/client.hpp>
#include <pace/runtime/ascii.hpp>

#include <algorithm>
#include <cctype>
#include <format>
#include <stdexcept>
#include <utility>

#include <edge/core/version.hpp>
#include <edge/node/build.hpp>
#include <edge/node/credentials.hpp>
#include <tau/proxy/anytls/padding.hpp>

namespace tau::edge::node
{
namespace
{
/// 1 Mbps in bytes per second, as sing-box converts up_mbps/down_mbps.
constexpr std::uint64_t bytes_per_mbps = 125'000;

std::string trimmed(std::string text)
{
    const auto space = [](unsigned char c) { return std::isspace(c) != 0; };
    while (!text.empty() && space(static_cast<unsigned char>(text.back())))
    {
        text.pop_back();
    }
    const auto first = std::ranges::find_if_not(text, space);
    text.erase(text.begin(), first);
    return text;
}

proxy_inbound_options listener_options(const config::inbound_config& inbound)
{
    auto listen = config::parse_listen(inbound.listen);
    if (!listen)
    {
        throw std::invalid_argument(listen.error());
    }
    proxy_inbound_options options;
    options.tag = inbound.tag;
    options.listen = pace::tcp::endpoint{listen->host, listen->port};
    options.dual_stack = inbound.dual_stack.value_or(true) && listen->wildcard();
    if (options.dual_stack)
    {
        options.listen.address = "::";
    }
    options.handshake_timeout = duration_or(inbound.handshake_timeout, std::chrono::seconds(10));
    return options;
}

target server_target(const config::outbound_config& outbound)
{
    if (!outbound.server)
    {
        throw std::invalid_argument("server is required");
    }
    auto server = config::parse_server(*outbound.server, outbound.server_port);
    if (!server)
    {
        throw std::invalid_argument(server.error());
    }
    return target{.host = std::move(server->host), .port = server->port};
}

tau::proxy::reality::server_options reality_options(const config::reality_config& reality)
{
    tau::proxy::reality::server_options options;
    auto dest = tau::proxy::parse_destination(reality.dest);
    if (!dest || dest->port == 0)
    {
        throw std::invalid_argument("reality.dest must be host:port");
    }
    options.dest = std::move(*dest);
    options.server_names = reality.server_names;
    const auto key_text = reality.private_key
                              ? *reality.private_key
                              : trimmed(read_file(reality.private_key_file.value_or(""), "REALITY key"));
    const auto key = tau::proxy::reality::parse_key(key_text);
    if (!key)
    {
        throw std::invalid_argument("reality: the private key is not an X25519 key in base64url");
    }
    options.private_key = *key;
    for (const auto& text : reality.short_id)
    {
        const auto id = tau::proxy::reality::parse_short_id(text);
        if (!id)
        {
            throw std::invalid_argument(std::format("reality: invalid short id \"{}\"", text));
        }
        options.short_ids.push_back(*id);
    }
    options.max_time_diff = duration_or(reality.max_time_difference, std::chrono::milliseconds(0));
    return options;
}

/// A fixed answer, for masquerade type "string".
pace::task<pace::http::response> answer_with(pace::http::response response)
{
    co_return response;
}

/// The same path fetched from `base`, for masquerade type "proxy".
pace::task<pace::http::response> fetch_from(std::string base, pace::http::request request)
{
    pace::http::request outgoing;
    outgoing.method = request.method;
    outgoing.body = std::move(request.body);
    for (const auto& field : request.headers)
    {
        if (!pace::ascii::iequals(field.name, "host") && !field.name.starts_with(':'))
        {
            outgoing.headers.push_back(field);
        }
    }
    while (base.ends_with('/'))
    {
        base.pop_back();
    }
    auto target = request.target.empty() ? std::string("/") : request.target;
    if (!target.starts_with('/'))
    {
        target.insert(target.begin(), '/');
    }
    try
    {
        auto fetched = co_await pace::http::async_fetch(base + target, std::move(outgoing));
        pace::http::response response;
        response.status = fetched.status;
        response.body = std::move(fetched.body);
        response.content_type = std::move(fetched.content_type);
        co_return response;
    }
    catch (const std::exception&)
    {
        co_return pace::http::text("502 bad gateway\n", 502);
    }
}

pace::http::handler masquerade_handler(const config::masquerade_config& masquerade)
{
    if (masquerade.type == "string")
    {
        pace::http::response response;
        response.status = masquerade.status_code.value_or(200);
        response.body = masquerade.content.value_or("");
        if (masquerade.content_type)
        {
            response.content_type = *masquerade.content_type;
        }
        return [response](pace::http::request) { return answer_with(response); };
    }
    if (masquerade.type == "proxy" && masquerade.url)
    {
        return [base = *masquerade.url](pace::http::request request) { return fetch_from(base, std::move(request)); };
    }
    throw std::invalid_argument(std::format("unknown masquerade type \"{}\"", masquerade.type));
}

void apply_tls(outbound_tls_options& options, const config::outbound_tls_config& tls)
{
    options.server_name = tls.server_name.value_or("");
    options.insecure = tls.insecure.value_or(false);
    options.alpn = tls.alpn.value_or(std::vector<std::string>{});
    options.certificate_path = tls.certificate_path.value_or("");
    options.certificate_pem = tls.certificate.value_or("");
}
} // namespace

std::vector<tau::proxy::anytls::user> make_anytls_users(const config::inbound_config& inbound)
{
    std::vector<tau::proxy::anytls::user> users;
    for (const auto& user : inbound.users.value_or(std::vector<config::user_config>{}))
    {
        users.push_back({.name = user.name.value_or(""), .password = user.password.value_or("")});
    }
    return users;
}

std::vector<tau::proxy::vless::user> make_vless_users(const config::inbound_config& inbound)
{
    std::vector<tau::proxy::vless::user> users;
    for (const auto& user : inbound.users.value_or(std::vector<config::user_config>{}))
    {
        const auto id = tau::proxy::uuid::parse_id(user.uuid.value_or(""));
        if (!id)
        {
            throw std::invalid_argument("a user's uuid is not a UUID or a string of 1-30 bytes");
        }
        users.push_back({.name = user.name.value_or(""), .id = *id, .flow = user.flow.value_or("")});
    }
    return users;
}

std::vector<tau::proxy::hysteria2::user> make_hysteria2_users(const config::inbound_config& inbound)
{
    std::vector<tau::proxy::hysteria2::user> users;
    for (const auto& user : inbound.users.value_or(std::vector<config::user_config>{}))
    {
        users.push_back({.name = user.name.value_or(""), .password = user.password.value_or("")});
    }
    return users;
}

anytls_inbound_options make_anytls_inbound_options(const config::inbound_config& inbound)
{
    anytls_inbound_options options;
    options.listener = listener_options(inbound);
    options.server.users = make_anytls_users(inbound);
    if (inbound.padding_scheme)
    {
        std::string scheme;
        for (const auto& line : *inbound.padding_scheme)
        {
            scheme += scheme.empty() ? line : "\n" + line;
        }
        options.server.padding_scheme = std::move(scheme);
    }
    auto [certificate, key] = server_pem(inbound);
    options.server.tls.enabled = true;
    options.server.tls.certificate_pem = std::move(certificate);
    options.server.tls.private_key_pem = std::move(key);
    options.server.tls.alpn = inbound.tls->alpn.value_or(std::vector<std::string>{});
    return options;
}

vless_inbound_options make_vless_inbound_options(const config::inbound_config& inbound)
{
    vless_inbound_options options;
    options.listener = listener_options(inbound);
    options.server.users = make_vless_users(inbound);
    if (inbound.tls && inbound.tls->enabled.value_or(true))
    {
        pace::tls::config tls;
        tls.identity = make_server_credentials(inbound);
        tls.alpn = inbound.tls->alpn.value_or(std::vector<std::string>{});
        options.tls = std::move(tls);
    }
    if (inbound.reality)
    {
        options.reality = reality_options(*inbound.reality);
    }
    if (inbound.fallback)
    {
        auto fallback = config::parse_server(*inbound.fallback, std::nullopt);
        if (!fallback)
        {
            throw std::invalid_argument("fallback: " + fallback.error());
        }
        options.fallback = target{.host = std::move(fallback->host), .port = fallback->port};
    }
    return options;
}

static detail::realm_options make_realm(const config::realm_config& realm)
{
    detail::realm_options options;
    auto ep = config::parse_listen(realm.endpoint).value();
    options.endpoint = {ep.host, ep.port};
    options.name = realm.server_name;
    options.id = realm.id;
    options.token = trimmed(read_file(realm.token_file, "realm token"));
    if (options.token.empty())
    {
        throw std::invalid_argument("empty realm token");
    }
    if (!realm.ca_file.empty())
    {
        options.ca = read_file(realm.ca_file, "realm CA");
    }
    if (!realm.bind.empty())
    {
        auto local = config::parse_listen(realm.bind).value();
        options.bind = {local.host, local.port};
    }
    for (auto& value : realm.stun)
    {
        auto addr = config::parse_listen(value).value();
        options.stun.push_back({addr.host, addr.port});
    }
    for (auto& value : realm.allow)
    {
        auto prefix = tau::tun::ip_prefix::parse(value);
        if (!prefix)
        {
            throw std::invalid_argument("invalid realm.allow prefix");
        }
        options.allow.push_back(*prefix);
    }
    return options;
}

hysteria2_inbound_options make_hysteria2_inbound_options(const config::inbound_config& inbound)
{
    auto listen = config::parse_listen(inbound.listen);
    if (!listen)
    {
        throw std::invalid_argument(listen.error());
    }
    hysteria2_inbound_options options;
    options.tag = inbound.tag;
    options.listen.address = listen->host;
    options.listen.port = listen->port;
    options.dual_stack = inbound.dual_stack.value_or(true) && listen->wildcard();
    if (options.dual_stack)
    {
        options.listen.address = "::";
    }
    auto [certificate, key] = server_pem(inbound);
    options.server.certificate_pem = std::move(certificate);
    options.server.private_key_pem = std::move(key);
    options.server.users = make_hysteria2_users(inbound);
    if (inbound.realm)
    {
        options.realm = make_realm(*inbound.realm);
    }
    if (inbound.obfs)
    {
        options.server.obfs_password = inbound.obfs->password;
    }
    options.server.up = std::uint64_t{inbound.up_mbps.value_or(0)} * bytes_per_mbps;
    options.server.down = std::uint64_t{inbound.down_mbps.value_or(0)} * bytes_per_mbps;
    options.server.ignore_client_bandwidth = inbound.ignore_client_bandwidth.value_or(false);
    options.server.use_cubic = inbound.congestion_control.value_or("cubic") == "cubic";
    if (inbound.masquerade)
    {
        options.server.masquerade = masquerade_handler(*inbound.masquerade);
    }
    return options;
}

outbound_tls_options make_outbound_tls(const config::outbound_config& outbound)
{
    outbound_tls_options options;
    if (outbound.tls)
    {
        options.enabled = outbound.tls->enabled.value_or(false);
        apply_tls(options, *outbound.tls);
    }
    return options;
}

anytls_options make_anytls_options(const config::outbound_config& outbound)
{
    anytls_options options;
    options.server = server_target(outbound);
    options.password = outbound.password.value_or("");
    options.tls = make_outbound_tls(outbound);
    options.tls.enabled = true;
    options.idle_session_check_interval =
        duration_or(outbound.idle_session_check_interval, options.idle_session_check_interval);
    options.idle_session_timeout = duration_or(outbound.idle_session_timeout, options.idle_session_timeout);
    options.min_idle_sessions = outbound.min_idle_session.value_or(0);
    options.client_name = std::format("tauEDGE/{}", version);
    options.connect_timeout = duration_or(outbound.connect_timeout, options.connect_timeout);
    return options;
}

vless_options make_vless_options(const config::outbound_config& outbound)
{
    vless_options options;
    options.server = server_target(outbound);
    const auto id = tau::proxy::uuid::parse_id(outbound.uuid.value_or(""));
    if (!id)
    {
        throw std::invalid_argument("uuid is not a UUID or a string of 1-30 bytes");
    }
    options.id = *id;
    options.flow = outbound.flow.value_or("");
    options.packet_encoding = outbound.packet_encoding.value_or("xudp") == "none"
                                  ? tau::proxy::vless::packet_encoding::none
                                  : tau::proxy::vless::packet_encoding::xudp;
    options.tls = make_outbound_tls(outbound);
    if (outbound.tls && outbound.tls->reality)
    {
        const auto& auth = *outbound.tls->reality;
        options.reality = tau::proxy::reality::client_options{
            tau::proxy::reality::parse_key(auth.public_key.value()).value(),
            tau::proxy::reality::parse_short_id(auth.short_id.value_or("")).value()
        };
    }
    options.connect_timeout = duration_or(outbound.connect_timeout, options.connect_timeout);
    return options;
}

hysteria2_options make_hysteria2_options(const config::outbound_config& outbound)
{
    hysteria2_options options;
    options.server = server_target(outbound);
    if (outbound.server_ports)
    {
        auto ports = config::parse_server_ports(*outbound.server_ports);
        if (!ports)
        {
            throw std::invalid_argument("server_ports: " + ports.error());
        }
        options.hop_ports = std::move(*ports);
    }
    options.hop_interval = duration_or(outbound.hop_interval, options.hop_interval);
    options.password = outbound.password.value_or("");
    if (outbound.realm)
    {
        options.realm = make_realm(*outbound.realm);
    }
    if (outbound.obfs)
    {
        options.obfs_password = outbound.obfs->password;
    }
    options.up = std::uint64_t{outbound.up_mbps.value_or(0)} * bytes_per_mbps;
    options.down = std::uint64_t{outbound.down_mbps.value_or(0)} * bytes_per_mbps;
    options.tls = make_outbound_tls(outbound);
    options.tls.enabled = true;
    options.connect_timeout = duration_or(outbound.connect_timeout, options.connect_timeout);
    return options;
}
} // namespace tau::edge::node
