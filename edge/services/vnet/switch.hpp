#pragma once

#include <array>
#include <cstddef>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

#include <tau/tun/device.hpp>

namespace tau::edge::services::vnet
{
struct device
{
    std::string account;
    std::string id;
    std::vector<tau::tun::ip_address> addresses;
    std::optional<std::vector<std::string>> allow;
    std::vector<tau::tun::ip_prefix> subnets{};
    std::optional<std::string> exit_via{};
    std::vector<tau::tun::ip_prefix> exit_routes{};
    std::vector<tau::tun::ip_prefix> node_routes{};
};

/// Static virtual networks. Port numbers are local to this immutable table and correspond to authenticated peers.
/// Addresses may overlap across accounts. No default route, host forwarding or implicit subnet ownership.
class switch_table
{
public:
    explicit switch_table(const std::vector<device>& devices);

    /// Verify an entire inner IP packet and look up the destination in the sender's account.
    [[nodiscard]] std::optional<std::size_t> forward(std::size_t sender, std::span<const std::byte> packet) const;

    /// Match a verified direct source and an external TCP/UDP destination.
    /// In reverse, check stack output against the same grant before encryption.
    [[nodiscard]] bool node_egress(std::size_t sender, std::span<const std::byte> packet, bool reverse) const;

private:
    struct port
    {
        std::size_t account;
        std::optional<std::set<std::size_t>> allowed;
        std::optional<std::size_t> exit_via{};
        std::vector<tau::tun::ip_prefix> exit_routes{};
        std::vector<tau::tun::ip_prefix> node_routes{};

        [[nodiscard]] bool uses_exit_for(const tau::tun::ip_address& ip) const;
    };

    struct branch
    {
        std::array<std::size_t, 2> children{};
        std::optional<std::size_t> owner;
    };

    struct match
    {
        std::size_t owner;
        bool routed;
    };

    void add_subnet(std::size_t account, const tau::tun::ip_prefix& prefix, std::size_t index);
    [[nodiscard]] std::optional<match> lookup(std::size_t account, const tau::tun::ip_address& ip) const;

    std::vector<port> ports_;
    std::map<std::pair<std::size_t, tau::tun::ip_address>, std::size_t> routes_;
    std::map<std::pair<std::size_t, tau::tun::ip_version>, std::size_t> roots_;
    std::vector<branch> branches_;
};
} // namespace tau::edge::services::vnet
