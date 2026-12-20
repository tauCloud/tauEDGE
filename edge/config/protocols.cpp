// validate() for the protocol servers and clients of M2: the anytls, vless and hysteria2 inbounds (users, TLS,
// REALITY, fallback, padding, bandwidth, obfuscation, masquerade) and outbounds (credentials, TLS, packet encoding,
// session pool, port hopping). What needs files or a platform (certificates, key files) is checked by edge/node.

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <format>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <edge/config/config.hpp>
#include <edge/config/detail/checks.hpp>
#include <edge/core/detail/publishing.hpp>
#include <tau/proxy/anytls/padding.hpp>
#include <tau/proxy/reality/reality.hpp>
#include <tau/proxy/uuid.hpp>
#include <tau/proxy/vless/protocol.hpp>

namespace tau::edge::config
{
namespace detail
{
namespace
{
constexpr std::string_view packet_encodings[] = {"xudp", "none"};
constexpr std::string_view masquerade_types[] = {"string", "proxy"};

/// The accounts of an anytls, vless or hysteria2 inbound.
void check_server_users(std::vector<problem>& out, const std::string& path, const inbound_config& inbound)
{
    if (!inbound.users || inbound.users->empty())
    {
        out.push_back({path + ".users", std::format("{} inbounds need at least one user", inbound.type)});
        return;
    }
    const bool vless = inbound.type == "vless";
    std::set<std::string> secrets;
    std::set<tau::proxy::uuid> ids;
    for (std::size_t i = 0; i < inbound.users->size(); ++i)
    {
        const auto& user = (*inbound.users)[i];
        const auto user_path = std::format("{}.users[{}]", path, i);
        const auto unused = [&](bool set, std::string_view key)
        {
            if (set)
            {
                out.push_back(
                    {std::format("{}.{}", user_path, key), std::format("not used by {} inbounds", inbound.type)}
                );
            }
        };
        unused(user.username.has_value(), "username");
        if (vless)
        {
            unused(user.password.has_value(), "password");
            if (!user.uuid)
            {
                out.push_back({user_path + ".uuid", "required"});
            }
            else if (const auto id = tau::proxy::uuid::parse_id(*user.uuid); !id)
            {
                out.push_back({user_path + ".uuid", "a UUID, or a string of 1-30 bytes"});
            }
            else if (!ids.insert(tau::proxy::vless::user_key(*id)).second)
            {
                out.push_back({user_path + ".uuid", "the same id as another user"});
            }
            if (user.flow && !user.flow->empty() && *user.flow != tau::proxy::vless::flow_vision)
            {
                out.push_back(
                    {user_path + ".flow",
                     std::format(
                         "unknown flow \"{}\" (expected \"\" or \"{}\")",
                         *user.flow,
                         tau::proxy::vless::flow_vision
                     )}
                );
            }
            else if (
                user.flow == tau::proxy::vless::flow_vision && !inbound.reality
                && (!inbound.tls || !inbound.tls->enabled.value_or(true))
            )
            {
                out.push_back({user_path + ".flow", "xtls-rprx-vision needs TLS 1.3 or REALITY"});
            }
        }
        else
        {
            unused(user.uuid.has_value(), "uuid");
            unused(user.flow.has_value(), "flow");
            if (!user.password || user.password->empty())
            {
                out.push_back({user_path + ".password", "required"});
            }
            else if (!secrets.insert(*user.password).second)
            {
                out.push_back({user_path + ".password", "the same password as another user"});
            }
        }
    }
}

void check_reality(std::vector<problem>& out, const std::string& path, const reality_config& reality)
{
    if (const auto dest = tau::proxy::parse_destination(reality.dest); !dest || dest->port == 0)
    {
        out.push_back({path + ".dest", "must be host:port (the site REALITY borrows, e.g. www.example.com:443)"});
    }
    if (reality.server_names.empty())
    {
        out.push_back({path + ".server_names", "at least one server name"});
    }
    if (reality.private_key && reality.private_key_file)
    {
        out.push_back({path + ".private_key_file", "give private_key or private_key_file, not both"});
    }
    else if (!reality.private_key && !reality.private_key_file)
    {
        out.push_back({path + ".private_key", "required (private_key or private_key_file)"});
    }
    else if (reality.private_key && !tau::proxy::reality::parse_key(*reality.private_key))
    {
        // The key itself is never repeated in a message.
        out.push_back(
            {path + ".private_key",
             "not an X25519 key (32 bytes in base64url, as `tauedge generate reality-keypair` prints)"}
        );
    }
    else if (reality.private_key_file && reality.private_key_file->empty())
    {
        out.push_back({path + ".private_key_file", "must not be empty"});
    }
    if (reality.short_id.empty())
    {
        out.push_back({path + ".short_id", "at least one short id (\"\" accepts the empty one)"});
    }
    for (std::size_t i = 0; i < reality.short_id.size(); ++i)
    {
        if (!tau::proxy::reality::parse_short_id(reality.short_id[i]))
        {
            out.push_back({std::format("{}.short_id[{}]", path, i), "0 to 16 hex digits, an even number of them"});
        }
    }
    if (reality.max_time_difference)
    {
        check_duration(out, path + ".max_time_difference", *reality.max_time_difference);
    }
}

void check_realm(std::vector<problem>& out, const std::string& path, const realm_config& realm, std::string_view bind)
{
    auto server = parse_listen(realm.endpoint);
    auto local = parse_listen(bind);
    if (!server || server->wildcard() || !server->port || server->transport
        || (realm.server_name.empty() && server->host != "127.0.0.1" && server->host != "::1"))
    {
        out.push_back({path + ".realm.endpoint", "expected IP:port and server_name for TLS outside loopback"});
    }
    if (!local || local->wildcard())
    {
        out.push_back({path + ".realm", "a concrete local IP:port is required"});
    }
    if (realm.id.empty() || realm.id.size() > 128
        || realm.id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
               != std::string::npos
        || realm.token_file.empty() || realm.allow.empty() || realm.stun.size() > 4
        || (!realm.ca_file.empty() && realm.server_name.empty()))
    {
        out.push_back({path + ".realm", "invalid id, token_file, allow, stun or TLS settings"});
    }
    for (auto& value : realm.stun)
    {
        auto ep = parse_listen(value);
        if (!ep || !ep->port || ep->wildcard() || ep->transport)
        {
            out.push_back({path + ".realm.stun", "expected IP:port"});
        }
    }
}

void check_obfs(std::vector<problem>& out, const std::string& path, const obfs_config& obfs)
{
    if (obfs.type != "salamander")
    {
        out.push_back({path + ".type", "only \"salamander\" is supported"});
    }
    if (obfs.password.size() < 4)
    {
        out.push_back({path + ".password", "at least 4 bytes"});
    }
}

void check_masquerade(std::vector<problem>& out, const std::string& path, const masquerade_config& masquerade)
{
    if (!contains(masquerade_types, masquerade.type))
    {
        out.push_back(
            {path + ".type", std::format("unknown type \"{}\" (expected {})", masquerade.type, join(masquerade_types))}
        );
        return;
    }
    const bool proxy = masquerade.type == "proxy";
    const auto unused = [&](bool set, std::string_view key)
    {
        if (set)
        {
            out.push_back({std::format("{}.{}", path, key), std::format("not used by type = \"{}\"", masquerade.type)});
        }
    };
    unused(proxy && masquerade.status_code.has_value(), "status_code");
    unused(proxy && masquerade.content.has_value(), "content");
    unused(proxy && masquerade.content_type.has_value(), "content_type");
    unused(!proxy && masquerade.url.has_value(), "url");
    if (masquerade.status_code && (*masquerade.status_code < 200 || *masquerade.status_code > 599))
    {
        out.push_back({path + ".status_code", "must be between 200 and 599"});
    }
    if (proxy
        && (!masquerade.url || !(masquerade.url->starts_with("http://") || masquerade.url->starts_with("https://"))))
    {
        out.push_back({path + ".url", "an http:// or https:// URL"});
    }
}

/// The TLS settings of a client (outbound).
void check_client_tls(std::vector<problem>& out, const std::string& path, const outbound_config& outbound)
{
    if (!outbound.tls)
    {
        return;
    }
    const auto& tls = *outbound.tls;
    const auto tls_path = path + ".tls";
    if (tls.enabled == false && (outbound.type == "anytls" || outbound.type == "hysteria2"))
    {
        out.push_back({tls_path + ".enabled", std::format("{} always runs over TLS", outbound.type)});
    }
    if (tls.server_name && tls.server_name->empty())
    {
        out.push_back({tls_path + ".server_name", "must not be empty (remove the key for the server's host)"});
    }
    if (tls.certificate && tls.certificate_path)
    {
        out.push_back({tls_path + ".certificate_path", "give certificate or certificate_path, not both"});
    }
    if (tls.alpn && outbound.type == "hysteria2")
    {
        out.push_back({tls_path + ".alpn", "hysteria2 always uses h3"});
    }
    if (tls.reality)
    {
        const auto& auth = *tls.reality;
        const auto field = tls_path + ".reality";
        if (outbound.type != "vless" || !tls.enabled.value_or(false) || !auth.enabled.value_or(true))
        {
            out.push_back({field, "requires a VLESS outbound with TLS and REALITY enabled"});
        }
        if (!tls.server_name || !edge::detail::canonical_route_host(*tls.server_name, true))
        {
            out.push_back({tls_path + ".server_name", "REALITY requires a DNS server name"});
        }
        if (tls.insecure.value_or(false) || tls.certificate || tls.certificate_path || tls.alpn)
        {
            out.push_back({field, "REALITY controls peer verification and ALPN"});
        }
        const auto key = tau::proxy::reality::parse_key(auth.public_key.value_or(""));
        if (!key || *key == tau::proxy::reality::x25519_key{})
        {
            out.push_back({field + ".public_key", "expected a nonzero X25519 public key in base64url"});
        }
        if (!tau::proxy::reality::parse_short_id(auth.short_id.value_or("")))
        {
            out.push_back({field + ".short_id", "expected 0 to 8 bytes in hexadecimal"});
        }
    }
}
} // namespace

void check_protocol_inbound(
    std::vector<problem>& out,
    const std::string& path,
    const inbound_config& inbound,
    bool delegated
)
{
    if (!contains(protocol_inbound_types, inbound.type))
    {
        return;
    }
    if (!delegated || inbound.users)
    {
        check_server_users(out, path, inbound);
    }
    const auto tls_path = path + ".tls";
    if (inbound.type == "anytls" || inbound.type == "hysteria2")
    {
        if (!inbound.tls)
        {
            out.push_back(
                {tls_path, std::format("required: {} servers terminate TLS (certificate and key)", inbound.type)}
            );
        }
        else
        {
            if (inbound.tls->enabled == false)
            {
                out.push_back({tls_path + ".enabled", std::format("{} always runs over TLS", inbound.type)});
            }
            check_server_tls(out, tls_path, *inbound.tls);
            if (inbound.type == "hysteria2" && inbound.tls->alpn)
            {
                out.push_back({tls_path + ".alpn", "hysteria2 always uses h3"});
            }
        }
    }
    if (inbound.type == "anytls" && inbound.padding_scheme)
    {
        std::string scheme;
        for (const auto& line : *inbound.padding_scheme)
        {
            scheme += scheme.empty() ? line : "\n" + line;
        }
        if (auto parsed = tau::proxy::anytls::padding_scheme::parse(scheme); !parsed)
        {
            out.push_back({path + ".padding_scheme", parsed.error()});
        }
    }
    if (inbound.type == "vless")
    {
        const bool tls = inbound.tls && inbound.tls->enabled.value_or(true);
        if (tls && inbound.reality)
        {
            out.push_back({path + ".reality", "REALITY replaces TLS: remove [inbound.tls] (or set enabled = false)"});
        }
        if (tls)
        {
            check_server_tls(out, tls_path, *inbound.tls);
        }
        if (inbound.reality)
        {
            check_reality(out, path + ".reality", *inbound.reality);
        }
        if (inbound.fallback)
        {
            if (auto fallback = parse_server(*inbound.fallback, std::nullopt); !fallback)
            {
                out.push_back({path + ".fallback", fallback.error()});
            }
        }
    }
    if (inbound.type == "hysteria2")
    {
        if (inbound.realm)
        {
            check_realm(out, path, *inbound.realm, inbound.listen);
        }
        if (inbound.obfs)
        {
            check_obfs(out, path + ".obfs", *inbound.obfs);
        }
        if (inbound.masquerade)
        {
            check_masquerade(out, path + ".masquerade", *inbound.masquerade);
        }
    }
}

void check_protocol_outbound(std::vector<problem>& out, const std::string& path, const outbound_config& outbound)
{
    check_client_tls(out, path, outbound);
    if (outbound.type == "anytls" || outbound.type == "hysteria2")
    {
        if (!outbound.password || outbound.password->empty())
        {
            out.push_back({path + ".password", "required"});
        }
    }
    if (outbound.type == "anytls")
    {
        if (outbound.idle_session_check_interval)
        {
            check_duration(out, path + ".idle_session_check_interval", *outbound.idle_session_check_interval);
        }
        if (outbound.idle_session_timeout)
        {
            check_duration(out, path + ".idle_session_timeout", *outbound.idle_session_timeout);
        }
    }
    if (outbound.type == "vless")
    {
        if (!outbound.uuid)
        {
            out.push_back({path + ".uuid", "required"});
        }
        else if (!tau::proxy::uuid::parse_id(*outbound.uuid))
        {
            out.push_back({path + ".uuid", "a UUID, or a string of 1-30 bytes"});
        }
        if (outbound.flow == tau::proxy::vless::flow_vision)
        {
            if (!outbound.tls || !outbound.tls->enabled.value_or(false))
            {
                out.push_back({path + ".flow", "xtls-rprx-vision needs TLS 1.3 (set tls.enabled = true)"});
            }
        }
        else if (outbound.flow && !outbound.flow->empty())
        {
            out.push_back({path + ".flow", std::format("unknown flow \"{}\"", *outbound.flow)});
        }
        if (outbound.packet_encoding && !contains(packet_encodings, *outbound.packet_encoding))
        {
            out.push_back(
                {path + ".packet_encoding",
                 std::format(
                     "unknown packet encoding \"{}\" (expected {})",
                     *outbound.packet_encoding,
                     join(packet_encodings)
                 )}
            );
        }
    }
    if (outbound.type == "hysteria2")
    {
        if (outbound.realm)
        {
            check_realm(out, path, *outbound.realm, outbound.realm->bind);
            if (outbound.detour || outbound.server_ports || (outbound.tls && outbound.tls->insecure.value_or(false)))
            {
                out.push_back({path + ".realm", "requires verified TLS and a dedicated socket without hopping"});
            }
        }
        if (outbound.obfs)
        {
            check_obfs(out, path + ".obfs", *outbound.obfs);
        }
        if (outbound.server_ports)
        {
            if (auto ports = parse_server_ports(*outbound.server_ports); !ports)
            {
                out.push_back({path + ".server_ports", ports.error()});
            }
            if (outbound.detour)
            {
                out.push_back({path + ".server_ports", "port hopping needs the outbound's own socket (remove detour)"});
            }
        }
        if (outbound.hop_interval)
        {
            if (!outbound.server_ports)
            {
                out.push_back({path + ".hop_interval", "only used with server_ports"});
            }
            check_duration(out, path + ".hop_interval", *outbound.hop_interval);
        }
    }
}
} // namespace detail

std::expected<std::vector<std::uint16_t>, std::string> parse_server_ports(const std::vector<std::string>& entries)
{
    if (entries.empty())
    {
        return std::unexpected("at least one port or range");
    }
    std::vector<std::uint16_t> ports;
    for (const auto& entry : entries)
    {
        const auto colon = entry.find(':');
        if (colon == std::string::npos)
        {
            unsigned value = 0;
            const auto [end, error] = std::from_chars(entry.data(), entry.data() + entry.size(), value);
            if (error != std::errc{} || end != entry.data() + entry.size() || value == 0 || value > 65535)
            {
                return std::unexpected(
                    std::format("invalid port \"{}\" (1-65535, or a range such as 20000:30000)", entry)
                );
            }
            ports.push_back(static_cast<std::uint16_t>(value));
            continue;
        }
        auto range = parse_port_range(entry);
        if (!range)
        {
            return std::unexpected(range.error());
        }
        if (colon == 0 || colon + 1 == entry.size())
        {
            return std::unexpected(std::format("a port range needs both ends: \"{}\"", entry));
        }
        for (unsigned port = range->first; port <= range->last; ++port)
        {
            ports.push_back(static_cast<std::uint16_t>(port));
        }
    }
    std::ranges::sort(ports);
    ports.erase(std::ranges::unique(ports).begin(), ports.end());
    return ports;
}
} // namespace tau::edge::config
