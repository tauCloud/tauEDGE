#include <pace/crypto/primitives.hpp>
#include <pace/runtime/this_context.hpp>

#include <algorithm>
#include <format>
#include <fstream>
#include <map>
#include <memory>
#include <stdexcept>
#include <utility>

#include <edge/core/log.hpp>
#include <edge/node/ikev2.hpp>
#include <edge/services/vnet/switch.hpp>
#include <edge/services/vpn/ikev2.hpp>

namespace tau::edge::node
{
namespace
{
using services::vpn::ikev2_server;
using namespace std::chrono_literals;

pace::crypto::secret_buffer load_psk(const std::string& path)
{
    pace::crypto::secret_buffer buffer(259);
    std::ifstream file(path, std::ios::binary);
    file.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
    if (file.bad() || !file.eof())
    {
        throw std::invalid_argument("unreadable or oversized IKEv2 PSK file");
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
        throw std::invalid_argument("expected one line of 32 to 256 non-NUL PSK bytes");
    }
    pace::crypto::secret_buffer result;
    result.assign(key);
    return result;
}

auto load_peer_key(const config::ikev2_config& settings, std::size_t index)
{
    try
    {
        return load_psk(settings.peers[index].psk_file);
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
    using cipher = tau::vpn::ikev2::aes_gcm_16;
    ikev2_server::options options{
        .id = settings.responder_id,
        .cipher = static_cast<cipher>(settings.aes_bits),
        .mtu = settings.mtu,
        .idle = config::parse_duration(settings.idle_timeout).value_or(0ms),
        .lifetime = config::parse_duration(settings.lifetime).value_or(0ms),
        .peers = {},
        .forward = [table = services::vnet::switch_table(ports)](std::size_t sender, std::span<const std::byte> ip)
        { return table.forward(sender, ip); }
    };
    for (const auto& peer : settings.peers)
    {
        const auto i = options.peers.size();
        auto key = load_peer_key(settings, i);
        if (std::ranges::any_of(
                options.peers,
                [&](const auto& other) { return pace::crypto::constant_time_equal(key, other.psk); }
            ))
        {
            throw std::invalid_argument(std::format("peers[{}] must use a distinct PSK", i));
        }
        const auto bytes = std::as_bytes(ports[i].addresses.front().view());
        options.peers.push_back(
            {peer.key_id, std::move(key), {bytes.begin(), bytes.end()}, devices.at({peer.account_id, peer.partner})}
        );
    }
    return std::make_shared<ikev2_server>(std::move(options));
}

pace::task<void> serve(std::shared_ptr<ikev2_server> server, pace::udp::socket socket)
{
    co_await server->run(std::move(socket));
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
    pace::udp::socket socket(pace::this_context(), {bind.host, bind.port}, {.packet_info = wildcard});
    const bool dual = wildcard && settings.dual_stack.value_or(config.node.dual_stack);
    if (dual)
    {
        // Keep packet_info and NAT detection hashes in the actual address family.
        pace::udp::socket other(
            pace::this_context(),
            {bind.host == "::" ? "0.0.0.0" : "::", socket.local_endpoint().port},
            {.packet_info = true}
        );
        (void)tasks.spawn(serve(service, std::move(other)));
    }
    log::info(
        "IKEv2 listening on {} port {} for {} peers",
        dual ? "IPv4+IPv6" : bind.host,
        socket.local_endpoint().port,
        settings.peers.size()
    );
    (void)tasks.spawn(serve(service, std::move(socket)));
    return service;
}
} // namespace tau::edge::node
