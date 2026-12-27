#include <pace/net/address.hpp>

#include <chrono>
#include <format>
#include <map>
#include <set>
#include <string_view>
#include <utility>

#include <edge/config/detail/checks.hpp>

namespace tau::edge::config::detail
{
void check_ikev2(std::vector<problem>& out, const ikev2_config& settings)
{
    using namespace std::chrono_literals;
    using key = std::pair<std::string_view, std::string_view>;
    const bool dns = settings.id_type == "fqdn";
    if (!dns && settings.id_type != "key_id")
    {
        out.push_back({"ikev2.id_type", "expected key_id or fqdn"});
    }
    const auto valid_id = [dns](std::string_view id)
    {
        if (dns)
        {
            if (id.empty() || id.size() > 253 || id.back() == '.')
            {
                return false;
            }
            while (!id.empty())
            {
                const auto dot = id.find('.');
                const auto label = id.substr(0, dot);
                if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-'
                    || label.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") != std::string_view::npos)
                {
                    return false;
                }
                if (dot == std::string_view::npos)
                {
                    break;
                }
                id.remove_prefix(dot + 1);
            }
            return true;
        }
        return !id.empty() && id.size() <= 256 && id.find_first_of("\r\n\0", 0, 3) == std::string_view::npos;
    };
    const bool psk = settings.auth == "psk";
    const bool password = settings.auth == "eap-mschapv2";
    if (password && settings.id_type != "fqdn")
    {
        out.push_back({"ikev2.id_type", "eap-mschapv2 requires the gateway and device FQDNs"});
    }
    if (!psk && !password && settings.auth != "certificate" && settings.auth != "eap-tls")
    {
        out.push_back({"ikev2.auth", "expected psk, certificate, eap-tls or eap-mschapv2"});
    }
    if (settings.certificate_path.empty() != psk || settings.key_path.empty() != psk
        || settings.certificate_path.contains('\0') || settings.key_path.contains('\0'))
    {
        out.push_back(
            {"ikev2.certificate_path", "certificate and key paths must be set for non-PSK authentication only"}
        );
    }
    const auto bind = parse_listen(settings.listen);
    if (!bind || bind->transport == transport::tcp)
    {
        out.push_back({"ikev2.listen", "expected a numeric IP address and UDP port for IKE and ESP"});
    }
    if (bind && bind->port && settings.init_port == bind->port)
    {
        out.push_back({"ikev2.init_port", "initial IKE and NAT-T ports must be distinct"});
    }
    if (!valid_id(settings.responder_id))
    {
        out.push_back({"ikev2.responder_id", "expected 1 to 256 ID bytes or a lowercase DNS name for fqdn"});
    }
    if (settings.cipher != "aes-gcm" && settings.cipher != "chacha20-poly1305" && settings.cipher != "aes-cbc-sha256")
    {
        out.push_back({"ikev2.cipher", "expected aes-gcm, aes-cbc-sha256 or chacha20-poly1305"});
    }
    if (settings.cipher == "chacha20-poly1305" && settings.aes_bits != 256)
    {
        out.push_back({"ikev2.aes_bits", "omit aes_bits for chacha20-poly1305"});
    }
    else if (settings.aes_bits != 128 && settings.aes_bits != 256)
    {
        out.push_back({"ikev2.aes_bits", "expected 128 or 256"});
    }
    // Leave room for ESP, the explicit IV, padding, the trailer and the authentication tag.
    const bool cbc = settings.cipher == "aes-cbc-sha256";
    if (settings.mtu < 1280 || settings.mtu > (cbc ? 65450U : 65467U))
    {
        out.push_back(
            {"ikev2.mtu",
             cbc ? "expected an inner MTU between 1280 and 65450" : "expected an inner MTU between 1280 and 65467"}
        );
    }
    const auto idle = parse_duration(settings.idle_timeout);
    const auto lifetime = parse_duration(settings.lifetime);
    if (!idle || *idle < 1s || *idle > 24h)
    {
        out.push_back({"ikev2.idle_timeout", "expected a duration between 1s and 24h"});
    }
    if (settings.dpd_interval)
    {
        const auto dpd = parse_duration(*settings.dpd_interval);
        if (!dpd || *dpd < 1s || !idle || *dpd >= *idle)
        {
            out.push_back({"ikev2.dpd_interval", "expected at least 1s and less than idle_timeout"});
        }
    }
    if (settings.child_rekey_interval)
    {
        const auto interval = parse_duration(*settings.child_rekey_interval);
        if (!interval || *interval < 1s || !lifetime || *interval >= *lifetime)
        {
            out.push_back({"ikev2.child_rekey_interval", "expected at least 1s and less than lifetime"});
        }
    }
    if (settings.ike_rekey_interval)
    {
        const auto interval = parse_duration(*settings.ike_rekey_interval);
        if (!interval || *interval < 1s || !lifetime || *interval >= *lifetime)
        {
            out.push_back({"ikev2.ike_rekey_interval", "expected at least 1s and less than lifetime"});
        }
    }
    if (!lifetime || *lifetime < 1s || *lifetime > 24h || (idle && *lifetime < *idle))
    {
        out.push_back({"ikev2.lifetime", "expected 1s to 24h, at least as long as idle_timeout"});
    }
    if (settings.peers.size() < 2 || settings.peers.size() > 256 || settings.peers.size() % 2 != 0)
    {
        out.push_back({"ikev2.peers", "expected 1 to 128 host pairs"});
        return;
    }
    std::map<key, const ikev2_peer*> devices;
    std::set<std::string_view> identities, paths;
    std::set<std::pair<std::string_view, std::string>> addresses;
    for (std::size_t i = 0; i < settings.peers.size(); ++i)
    {
        const auto& peer = settings.peers[i];
        const auto path = std::format("ikev2.peers[{}]", i);
        if (!valid_id(peer.account_id) || !valid_id(peer.device_id)
            || !devices.emplace(key{peer.account_id, peer.device_id}, &peer).second)
        {
            out.push_back({path, "expected an account and a distinct device ID within it"});
        }
        if (!valid_id(peer.key_id) || peer.key_id == settings.responder_id || !identities.insert(peer.key_id).second)
        {
            out.push_back({path + ".key_id", "expected a distinct ID of the configured type"});
        }
        if (password)
        {
            if (!peer.psk_file.empty() || !peer.certificate_path.empty() || peer.password_file.empty()
                || peer.password_file.contains('\0') || !paths.insert(peer.password_file).second)
            {
                out.push_back({path + ".password_file", "expected only a distinct password file for each device"});
            }
        }
        else if (!peer.password_file.empty())
        {
            out.push_back({path + ".password_file", "password credentials require eap-mschapv2"});
        }
        else if (!psk)
        {
            if (!peer.psk_file.empty() || peer.certificate_path.empty() || peer.certificate_path.contains('\0')
                || !paths.insert(peer.certificate_path).second)
            {
                out.push_back(
                    {path + ".certificate_path", "expected a distinct pinned peer certificate without a PSK"}
                );
            }
        }
        else if (
            !peer.certificate_path.empty() || peer.psk_file.empty() || peer.psk_file.contains('\0')
            || !paths.insert(peer.psk_file).second
        )
        {
            out.push_back({path + ".psk_file", "expected a separate PSK file for each device"});
        }
        const auto ip = pace::net::ip_address::parse(peer.address);
        if (!ip || !addresses.emplace(peer.account_id, ip->to_string()).second)
        {
            out.push_back({path + ".address", "expected a unique numeric host address within the account"});
        }
    }
    for (std::size_t i = 0; i < settings.peers.size(); ++i)
    {
        const auto& peer = settings.peers[i];
        const auto partner = devices.find({peer.account_id, peer.partner});
        if (partner == devices.end() || peer.partner == peer.device_id || partner->second->partner != peer.device_id
            || peer.address.contains(':') != partner->second->address.contains(':'))
        {
            out.push_back(
                {std::format("ikev2.peers[{}].partner", i),
                 "expected a reciprocal device in the same account and IP family"}
            );
        }
    }
}
} // namespace tau::edge::config::detail
