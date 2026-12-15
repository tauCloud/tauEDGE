#include <pace/crypto/primitives.hpp>
#include <pace/runtime/this_context.hpp>

#include <algorithm>
#include <format>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <utility>

#include <edge/core/log.hpp>
#include <edge/node/credentials.hpp>
#include <edge/node/ikev2.hpp>
#include <edge/services/vnet/switch.hpp>
#include <edge/services/vpn/ike_certificate.hpp>
#include <edge/services/vpn/ikev2.hpp>

namespace tau::edge::node
{
namespace
{
using services::vpn::ikev2_server;
using namespace std::chrono_literals;

pace::crypto::secret_buffer load_device_secret(const std::string& path)
{
    pace::crypto::secret_buffer buffer(259);
    std::ifstream file(path, std::ios::binary);
    file.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
    if (file.bad() || !file.eof())
    {
        throw std::invalid_argument("unreadable or oversized IKEv2 device secret file");
    }
    auto key = std::span(buffer).first(static_cast<std::size_t>(file.gcount()));
    if (!key.empty() && key.back() == std::byte{'\n'})
    {
        key = key.first(key.size() - 1);
    }
    if (!key.empty() && key.back() == std::byte{'\r'})
    {
        key = key.first(key.size() - 1);
    }
    if (key.size() < 32 || key.size() > 256
        || std::ranges::any_of(
            key,
            [](auto c) { return c == std::byte{} || c == std::byte{'\r'} || c == std::byte{'\n'}; }
        ))
    {
        throw std::invalid_argument("expected one line of 32 to 256 non-NUL device secret bytes");
    }
    pace::crypto::secret_buffer result;
    result.assign(key);
    return result;
}

auto load_peer_key(const config::ikev2_config& settings, std::size_t index)
{
    try
    {
        return load_device_secret(settings.peers[index].psk_file);
    }
    catch (const std::invalid_argument& error)
    {
        throw std::invalid_argument(std::format("peers[{}].psk_file: {}", index, error.what()));
    }
}

std::shared_ptr<ikev2_server> prepare(const config::ikev2_config& settings)
{
    using name = std::pair<std::string_view, std::string_view>;
    std::map<name, std::size_t> devices;
    std::vector<services::vnet::device> ports;
    for (const auto& peer : settings.peers)
    {
        const auto address = tun::ip_address::parse(peer.address);
        if (!address || !devices.emplace(name{peer.account_id, peer.device_id}, ports.size()).second)
        {
            throw std::invalid_argument("invalid IKEv2 device address or duplicate device");
        }
        ports.push_back({peer.account_id, peer.device_id, {*address}, std::vector<std::string>{peer.partner}});
    }
    using cipher = tau::vpn::ikev2::cipher_suite;
    auto selected = static_cast<cipher>(settings.aes_bits);
    if (settings.cipher == "chacha20-poly1305")
    {
        selected = cipher::chacha20_poly1305;
    }
    else if (settings.cipher == "aes-cbc-sha256")
    {
        selected = settings.aes_bits == 128 ? cipher::aes_cbc_128_sha256 : cipher::aes_cbc_256_sha256;
    }
    ikev2_server::options options{
        .id = settings.responder_id,
        .cipher = selected,
        .mtu = settings.mtu,
        .idle = config::parse_duration(settings.idle_timeout).value_or(0ms),
        .lifetime = config::parse_duration(settings.lifetime).value_or(0ms),
        .peers = {},
        .forward = [table = services::vnet::switch_table(ports)](std::size_t sender, std::span<const std::byte> ip)
        { return table.forward(sender, ip); }
    };
    options.fqdn = settings.id_type == "fqdn";
    options.mobike = settings.mobike;
    options.partner_dns = settings.partner_dns;
    if (settings.ike_rekey_interval)
    {
        options.ike_rekey_interval = config::parse_duration(*settings.ike_rekey_interval).value();
    }
    if (settings.child_rekey_interval)
    {
        options.child_rekey_interval = config::parse_duration(*settings.child_rekey_interval).value();
    }
    if (settings.dpd_interval)
    {
        options.dpd_interval = config::parse_duration(*settings.dpd_interval).value();
    }
    std::shared_ptr<const pace::crypto::credentials> identity;
    std::set<std::array<std::byte, 32>> pins;
    if (settings.auth != "psk")
    {
        identity = pace::crypto::credentials::from_pem_files(settings.certificate_path, settings.key_path);
        pins.insert(pace::crypto::spki_sha256(identity->chain().front()));
    }
    for (const auto& peer : settings.peers)
    {
        const auto i = options.peers.size();
        pace::crypto::secret_buffer key;
        std::shared_ptr<const tau::vpn::ikev2::certificate_auth> certificate;
        pace::crypto::secret_buffer password_tag;
        if (settings.auth == "eap-mschapv2")
        {
            const auto password = load_device_secret(peer.password_file);
            password_tag.resize(32);
            pace::crypto::digest(pace::crypto::hash::sha256, password, password_tag);
            if (std::ranges::any_of(
                    options.peers,
                    [&](const auto& other)
                    { return pace::crypto::constant_time_equal(password_tag, other.password_tag); }
                ))
            {
                throw std::invalid_argument("each device must have a distinct EAP secret");
            }
            certificate =
                services::vpn::ike_password_certificate(identity, settings.responder_id, peer.key_id, password);
        }
        else if (identity)
        {
            certificate = services::vpn::ike_certificate(
                identity,
                settings.key_path,
                read_file(peer.certificate_path, "IKEv2 peer certificate"),
                settings.auth == "eap-tls",
                options.fqdn ? settings.responder_id : "",
                options.fqdn ? peer.key_id : ""
            );
            if (!pins.insert(pace::crypto::spki_sha256(certificate->pinned)).second)
            {
                throw std::invalid_argument(std::format("peers[{}] must use a distinct certificate key", i));
            }
        }
        else
        {
            key = load_peer_key(settings, i);
            if (std::ranges::any_of(
                    options.peers,
                    [&](const auto& other) { return pace::crypto::constant_time_equal(key, other.psk); }
                ))
            {
                throw std::invalid_argument(std::format("peers[{}] must use a distinct PSK", i));
            }
        }
        const auto bytes = std::as_bytes(ports[i].addresses.front().view());
        options.peers.push_back(
            {peer.key_id,
             std::move(key),
             {bytes.begin(), bytes.end()},
             devices.at({peer.account_id, peer.partner}),
             std::move(certificate),
             std::move(password_tag),
             peer.pair_route}
        );
    }
    return std::make_shared<ikev2_server>(std::move(options));
}

pace::task<void> serve(
    std::shared_ptr<ikev2_server> server,
    pace::udp::socket socket,
    std::optional<pace::udp::socket> other,
    bool init_only
)
{
    co_await server->run(std::move(socket), std::move(other), init_only);
}
} // namespace

void check_ikev2(const config::edge_config& config, std::vector<config::problem>& errors)
{
    if (!config.ikev2)
    {
        return;
    }
    try
    {
        (void)prepare(*config.ikev2);
    }
    catch (const std::exception& error)
    {
        errors.push_back({"ikev2", error.what()});
    }
}

std::function<void()> prepare_ikev2_rotation(const config::ikev2_config& settings, ikev2_server& service)
{
    if (settings.auth != "psk")
    {
        if (!service.same_certificates(*prepare(settings)))
        {
            throw std::invalid_argument("IKEv2 certificate or EAP credential changes require a restart");
        }
        return {};
    }
    std::vector<pace::crypto::secret_buffer> keys;
    keys.reserve(settings.peers.size());
    for (std::size_t i = 0; i < settings.peers.size(); ++i)
    {
        keys.push_back(load_peer_key(settings, i));
    }
    return service.prepare_rotation(std::move(keys));
}

std::shared_ptr<ikev2_server> start_ikev2(const config::edge_config& config, pace::task_group& tasks)
{
    if (!config.ikev2)
    {
        return {};
    }
    const auto& settings = *config.ikev2;
    auto service = prepare(settings);
    const auto bind = config::parse_listen(settings.listen).value();
    const bool wildcard = bind.wildcard();
    const auto open = [&](std::uint16_t port, bool init_only)
    {
        pace::udp::socket socket(pace::this_context(), {bind.host, port}, {.packet_info = wildcard});
        const bool dual = wildcard && settings.dual_stack.value_or(config.node.dual_stack);
        std::optional<pace::udp::socket> other;
        if (dual)
        {
            // Keep packet_info and NAT detection hashes in the actual address family.
            other.emplace(
                pace::udp::socket(
                    pace::this_context(),
                    {bind.host == "::" ? "0.0.0.0" : "::", socket.local_endpoint().port},
                    {.packet_info = true}
                )
            );
        }
        log::info(
            "{} listening on {} port {} for {} peers",
            init_only ? "IKEv2 INIT" : "IKEv2",
            dual ? "IPv4+IPv6" : bind.host,
            socket.local_endpoint().port,
            settings.peers.size()
        );
        (void)tasks.spawn(serve(service, std::move(socket), std::move(other), init_only));
    };
    if (settings.init_port)
    {
        open(*settings.init_port, true);
    }
    open(bind.port, false);
    return service;
}
} // namespace tau::edge::node
