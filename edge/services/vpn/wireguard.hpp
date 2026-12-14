#pragma once

#include <pace/net/udp.hpp>

#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <edge/core/outbound.hpp>
#include <tau/vpn/wireguard.hpp>

namespace tau::edge::services::vpn
{
namespace wg = tau::vpn::wireguard;

/// One responder on a UDP socket. An authenticated peer's numeric index is its port on the node's packet switch.
class wireguard
{
public:
    using route = std::function<std::optional<std::size_t>(std::size_t, std::span<const std::byte>)>;
    using address_plan = std::vector<std::vector<std::string>>;
    wireguard(const wg::key& private_key, std::size_t mtu, route forward);

    wireguard(const wg::key& private_key, std::size_t mtu, route forward, address_plan addresses)
        : wireguard(private_key, mtu, std::move(forward))
    {
        addresses_ = std::move(addresses);
    }

    ~wireguard();
    wireguard(const wireguard&) = delete;
    wireguard& operator=(const wireguard&) = delete;

    void add_peer(const wg::key& public_key, const wg::key& preshared_key);

    /// The immutable addresses of each switch port when a lease file was used.
    [[nodiscard]] const address_plan& leased_addresses() const noexcept
    {
        return addresses_;
    }

    /// Swap a fully prepared responder into the running socket on its context, between packets.
    /// The caller validates that the same switch port still represents the same device.
    [[nodiscard]] std::size_t rotate_keys(wireguard& prepared) noexcept;
    using filter = std::function<bool(std::size_t, std::span<const std::byte>, bool)>;
    /// Attach an isolated userspace stack to the last registered peer.
    void enable_egress(std::string tag, std::string user, filter permitted);
    pace::task<void> run(pace::udp::socket socket, session_handler* handler = nullptr);

private:
    struct egress;
    std::map<std::size_t, std::unique_ptr<egress>> exits_;

    struct peer_state
    {
        wg::peer session;
        std::optional<pace::udp::endpoint> endpoint;
    };

    struct output
    {
        wg::packet payload;
        pace::udp::endpoint destination;
    };

    std::optional<output> process(std::span<const std::byte> bytes, const pace::udp::endpoint& source);
    wg::key private_key_;
    std::size_t mtu_;
    route forward_;
    address_plan addresses_;
    std::vector<peer_state> peers_;
    std::map<wg::key, std::size_t> index_;
    std::chrono::steady_clock::time_point refreshed_{};
    double tokens_ = 64;
};
} // namespace tau::edge::services::vpn
