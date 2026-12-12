#include <format>
#include <map>
#include <set>
#include <string_view>
#include <tuple>

#include <edge/config/detail/checks.hpp>
#include <edge/core/detail/address.hpp>
#include <edge/core/detail/publishing.hpp>

namespace tau::edge::config::detail
{
void check_tunnels(std::vector<problem>& out, const std::vector<tunnel_config>& tunnels)
{
    std::set<std::string_view> tags;

    struct registration
    {
        const tunnel_config* first = nullptr;
        std::set<std::string_view> tokens;
    };

    std::map<std::pair<std::string, std::uint16_t>, registration> endpoints;
    std::set<std::tuple<std::string, std::uint16_t, bool>> handoffs;
    for (std::size_t i = 0; i < tunnels.size(); ++i)
    {
        const auto& entry = tunnels[i];
        const auto path = std::format("tunnel[{}]", i);
        const bool unique = !entry.tag.empty() && entry.tag.size() <= 255 && tags.insert(entry.tag).second;
        if (!unique)
        {
            out.push_back({path + ".tag", "expected a unique name of 1 to 255 bytes"});
        }
        const auto endpoint = parse_listen(entry.endpoint);
        const auto local = parse_listen(entry.local);
        const bool web = entry.protocol == "frp" && (entry.network == "http" || entry.network == "https");
        if (web ? !edge::detail::canonical_route_host(entry.domain, true) : !entry.domain.empty())
        {
            out.push_back({path + ".domain", "frp http and https require exactly one DNS name"});
        }
        if (entry.protocol == "frp")
        {
            if (!web && entry.role == "client" && !entry.remote_port.value_or(0))
            {
                out.push_back({path + ".remote_port", "an frp client needs an explicit nonzero published port"});
            }
            if (entry.pool_size)
            {
                out.push_back({path + ".pool_size", "frp work connections are requested on demand"});
            }
        }
        else if (entry.protocol != "tauedge")
        {
            out.push_back({path + ".protocol", "expected tauedge or frp"});
        }
        if (entry.tcp_mux && entry.protocol != "frp")
        {
            out.push_back({path + ".tcp_mux", "only valid for frp"});
        }
        if (entry.remote_port && (entry.role != "client" || entry.protocol != "frp" || web))
        {
            out.push_back({path + ".remote_port", "only valid on an frp tcp or udp client"});
        }
        const bool udp = entry.network == "udp";
        if (!udp && !web && entry.network != "tcp")
        {
            out.push_back({path + ".network", "expected tcp or udp, or http/https with frp"});
        }
        if (!endpoint || !endpoint->port || endpoint->transport == transport::udp)
        {
            out.push_back({path + ".endpoint", "expected a numeric IP and a nonzero TCP port"});
        }
        else if (entry.role == "client" && edge::detail::is_unspecified_host(endpoint->host))
        {
            out.push_back({path + ".endpoint", "a client requires a concrete server address"});
        }
        if (!local || !local->port || (local->transport && (*local->transport == transport::udp) != udp)
            || (local->host != "127.0.0.1" && local->host != "::1"))
        {
            out.push_back({path + ".local", "expected 127.0.0.1 or ::1 and a nonzero port matching network"});
        }
        else if (!udp && endpoint && endpoint->port == local->port && endpoint->host == local->host)
        {
            out.push_back({path + ".local", "the local service and the tunnel endpoint must differ"});
        }
        if (entry.token_file.empty())
        {
            out.push_back({path + ".token_file", "required"});
        }
        for (const auto* file : {&entry.token_file, &entry.certificate_path, &entry.key_path, &entry.ca_file})
        {
            if (file->contains('\0'))
            {
                out.push_back({path, "invalid file path"});
                break;
            }
        }
        if (entry.role == "server")
        {
            // Do not attribute duplicate endpoints or tokens to an already rejected label.
            if (unique && endpoint)
            {
                auto& group = endpoints[{endpoint->host, endpoint->port}];
                if (!group.first)
                {
                    group.first = &entry;
                }
                else if (entry.protocol == "frp" || group.first->protocol == "frp")
                {
                    out.push_back({path + ".endpoint", "frp requires its own TLS endpoint per service"});
                }
                if (entry.certificate_path != group.first->certificate_path || entry.key_path != group.first->key_path)
                {
                    out.push_back(
                        {path, "server labels sharing an endpoint must use the same certificate and key files"}
                    );
                }
                if (!group.tokens.insert(entry.token_file).second)
                {
                    out.push_back(
                        {path + ".token_file", "server labels sharing an endpoint require independent tokens"}
                    );
                }
                if (group.tokens.size() > 32)
                {
                    out.push_back({path + ".endpoint", "at most 32 server labels per endpoint"});
                }
            }
            if (unique && local && !handoffs.emplace(local->host, local->port, udp).second)
            {
                out.push_back({path + ".local", "each server label needs an exclusive local address and transport"});
            }
            if (entry.certificate_path.empty() || entry.key_path.empty())
            {
                out.push_back({path, "a server needs certificate_path and key_path"});
            }
            if (!entry.ca_file.empty() || !entry.server_name.empty() || entry.pool_size)
            {
                out.push_back({path, "ca_file, server_name and pool_size are client-only"});
            }
        }
        else if (entry.role == "client")
        {
            if (!entry.certificate_path.empty() || !entry.key_path.empty())
            {
                out.push_back({path, "certificate_path and key_path are server-only"});
            }
            if (!entry.server_name.empty() && !tau::edge::detail::canonical_route_host(entry.server_name))
            {
                out.push_back({path + ".server_name", "expected a certificate host name"});
            }
            if (entry.pool_size && (*entry.pool_size == 0 || *entry.pool_size > 64))
            {
                out.push_back({path + ".pool_size", "expected 1 to 64"});
            }
        }
        else
        {
            out.push_back({path + ".role", "expected server or client"});
        }
    }
}
} // namespace tau::edge::config::detail
