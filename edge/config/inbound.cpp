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

void check_inbound_fields(std::vector<problem>& out, const std::string& path, const inbound_config& inbound)
{
    const inbound_field fields[] = {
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
    if (inbound.type == "reverse_proxy" && inbound.tls)
    {
        const auto& tls = *inbound.tls;
        if (tls.enabled == false)
        {
            out.push_back({path + ".tls.enabled", "remove [inbound.tls] for plain HTTP"});
        }
        if (tls.alpn && (tls.alpn->size() != 1 || tls.alpn->front() != "http/1.1"))
        {
            out.push_back({path + ".tls.alpn", "reverse_proxy supports only http/1.1"});
        }
        check_server_tls(out, path + ".tls", tls);
    }
}
} // namespace tau::edge::config::detail
