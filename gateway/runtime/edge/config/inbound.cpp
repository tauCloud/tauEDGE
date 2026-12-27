// Per-inbound field checks and TLS termination are shared by all build profiles.
#include <algorithm>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <edge/config/detail/checks.hpp>

namespace tau::edge::config::detail
{
namespace
{
/// Which inbound types use a field, for "not used by <type> inbounds".
struct inbound_field
{
    std::string_view key;
    bool set;
    std::vector<std::string_view> types;
};

/// One of two alternatives (PEM text or a file) must be given, and not both.
void check_one_of(
    std::vector<problem>& out,
    const std::string& path,
    const std::optional<std::string>& text,
    std::string_view text_key,
    const std::optional<std::string>& file,
    std::string_view file_key
)
{
    if (text && file)
    {
        out.push_back(
            {std::format("{}.{}", path, file_key), std::format("give {} or {}, not both", text_key, file_key)}
        );
    }
    else if (!text && !file)
    {
        out.push_back({std::format("{}.{}", path, text_key), std::format("required ({} or {})", text_key, file_key)});
    }
    else if ((text && text->empty()) || (file && file->empty()))
    {
        out.push_back({std::format("{}.{}", path, text ? text_key : file_key), "must not be empty"});
    }
}
} // namespace

/// The server certificate of an inbound that terminates TLS.
void check_server_tls(std::vector<problem>& out, const std::string& path, const inbound_tls_config& tls)
{
    check_one_of(out, path, tls.certificate, "certificate", tls.certificate_path, "certificate_path");
    check_one_of(out, path, tls.key, "key", tls.key_path, "key_path");
}

bool valid_http3_gateway(std::string_view authority)
{
    const auto address = parse_listen(authority);
    if (!address || !address->port || address->transport)
    {
        return false;
    }
    return authority == std::format("127.0.0.1:{}", address->port)
           || authority == std::format("[::1]:{}", address->port);
}

void check_inbound_fields(std::vector<problem>& out, const std::string& path, const inbound_config& inbound)
{
    const inbound_field fields[] = {
        {"h2c", inbound.h2c.has_value(), {"reverse_proxy"}},
        {"http3_port", inbound.http3_port.has_value(), {"reverse_proxy"}},
        {"files", inbound.files.has_value(), {"reverse_proxy", "hysteria2"}},
        {"upstream_ca_file", inbound.upstream_ca_file.has_value(), {"reverse_proxy", "hysteria2"}},
        {"client_ca_file", inbound.client_ca_file.has_value(), {"reverse_proxy"}},
        {"upstream_certificate_path", inbound.upstream_certificate_path.has_value(), {"reverse_proxy"}},
        {"upstream_key_path", inbound.upstream_key_path.has_value(), {"reverse_proxy"}},
        {"tls", inbound.tls.has_value(), {"reverse_proxy", "anytls", "vless", "hysteria2"}},
        {"reality", inbound.reality.has_value(), {"vless"}},
        {"fallback", inbound.fallback.has_value(), {"vless"}},
        {"padding_scheme", inbound.padding_scheme.has_value(), {"anytls"}},
        {"up_mbps", inbound.up_mbps.has_value(), {"hysteria2"}},
        {"down_mbps", inbound.down_mbps.has_value(), {"hysteria2"}},
        {"obfs", inbound.obfs.has_value(), {"hysteria2"}},
        {"congestion_control", inbound.congestion_control.has_value(), {"hysteria2"}},
        {"ignore_client_bandwidth", inbound.ignore_client_bandwidth.has_value(), {"hysteria2"}},
        {"masquerade", inbound.masquerade.has_value(), {"hysteria2"}},
        {"http3_gateway", inbound.http3_gateway.has_value(), {"hysteria2"}},
    };
    for (const auto& field : fields)
    {
        if (field.set && std::ranges::find(field.types, inbound.type) == field.types.end())
        {
            out.push_back(
                {std::format("{}.{}", path, field.key), std::format("not used by {} inbounds", inbound.type)}
            );
        }
    }
    if (inbound.type == "hysteria2" && inbound.congestion_control && *inbound.congestion_control != "cubic"
        && *inbound.congestion_control != "bbr")
    {
        out.push_back({path + ".congestion_control", "expected cubic or bbr"});
    }
    if ((inbound.max_request_bytes || inbound.max_response_bytes) && inbound.type != "reverse_proxy"
        && !inbound.shared_http3())
    {
        out.push_back({path, "HTTP body limits require an HTTP site"});
    }
    if (inbound.shared_http3() && (inbound.obfs || inbound.masquerade))
    {
        out.push_back({path, "HTTP/3 sharing excludes obfs and masquerade"});
    }
    if (inbound.http3_gateway)
    {
        if (!valid_http3_gateway(*inbound.http3_gateway))
        {
            out.push_back({path + ".http3_gateway", "expected 127.0.0.1:port or [::1]:port with a nonzero port"});
        }
        if (inbound.obfs || inbound.masquerade || inbound.realm || inbound.shared_http3())
        {
            out.push_back({path + ".http3_gateway", "cannot combine with obfs, masquerade, realm or embedded sites"});
        }
    }
    if (inbound.type == "hysteria2" && inbound.upstream_ca_file && !inbound.shared_http3())
    {
        out.push_back({path + ".upstream_ca_file", "requires a shared HTTP/3 site"});
    }
    if (inbound.h2c.value_or(false)
        && (is_udp_listener(inbound) || (inbound.tls && inbound.tls->enabled.value_or(true))))
    {
        out.push_back({path + ".h2c", "requires a cleartext TCP listener"});
    }
    if (inbound.http3_port && (!*inbound.http3_port || !inbound.tls || is_udp_listener(inbound)))
    {
        out.push_back({path + ".http3_port", "advertise a nonzero UDP port on an HTTPS TCP listener"});
    }
    if (inbound.upstream_ca_file && (inbound.upstream_ca_file->empty() || inbound.upstream_ca_file->contains('\0')))
    {
        out.push_back({path + ".upstream_ca_file", "expected a CA certificate file"});
    }
    if (inbound.client_ca_file
        && (inbound.client_ca_file->empty() || inbound.client_ca_file->contains('\0') || !inbound.tls
            || !inbound.tls->enabled.value_or(true) || is_udp_listener(inbound) || inbound.http3_port))
    {
        out.push_back({path + ".client_ca_file", "requires a client CA file and a dedicated TLS TCP listener"});
    }
    if (inbound.upstream_certificate_path || inbound.upstream_key_path)
    {
        const auto missing = [](const std::optional<std::string>& file)
        { return !file || file->empty() || file->contains('\0'); };
        if (missing(inbound.upstream_certificate_path))
        {
            out.push_back({path + ".upstream_certificate_path", "expected the client certificate file"});
        }
        if (missing(inbound.upstream_key_path))
        {
            out.push_back({path + ".upstream_key_path", "expected the client private key file"});
        }
        if (!inbound.upstream_ca_file)
        {
            out.push_back({path + ".upstream_ca_file", "peer authentication requires an explicit origin CA"});
        }
        // This client identity belongs to a single, explicitly encrypted destination. Never infer a peer
        // from a request, a pool, a tunnel registration or another route.
        const auto count = inbound.routes ? inbound.routes->size() : 0;
        const bool single = !inbound.files && (inbound.target ? count == 0 : count == 1);
        if (!single || is_udp_listener(inbound) || inbound.http3_port)
        {
            out.push_back({path + ".upstream_certificate_path", "requires a TCP listener with exactly one origin"});
        }
        else
        {
            const auto& target = inbound.target ? *inbound.target : inbound.routes->front().target;
            if (!target.starts_with("https://") && !target.starts_with("h2://"))
            {
                out.push_back({path + ".upstream_certificate_path", "requires an https:// or h2:// origin"});
            }
        }
    }
    if (inbound.type == "reverse_proxy" && is_udp_listener(inbound) && !inbound.tls)
    {
        out.push_back({path + ".listen", "HTTP/3 requires TLS on UDP, use TCP for plain HTTP"});
    }
    if (inbound.type == "reverse_proxy" && inbound.tls)
    {
        const auto& tls = *inbound.tls;
        if (tls.enabled == false)
        {
            out.push_back({path + ".tls.enabled", "remove [inbound.tls] for plain HTTP"});
        }
        if (tls.alpn)
        {
            const auto& list = *tls.alpn;
            const bool valid = is_udp_listener(inbound)
                                   ? list.size() == 1 && list.front() == "h3"
                                   : !list.empty() && list.size() <= 2
                                         && (list.size() == 1 || list.front() != list.back())
                                         && std::ranges::all_of(
                                             list,
                                             [](const auto& item) { return item == "h2" || item == "http/1.1"; }
                                         );
            if (!valid)
            {
                out.push_back({path + ".tls.alpn", "expected h2 and/or http/1.1 on TCP, or h3 on UDP"});
            }
        }
        check_server_tls(out, path + ".tls", tls);
    }
}
} // namespace tau::edge::config::detail
