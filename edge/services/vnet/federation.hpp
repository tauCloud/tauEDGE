#pragma once

#include <array>
#include <bitset>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <edge/services/vnet/dynamic.hpp>
#include <edge/services/vnet/switch.hpp>

namespace tau::edge::services::vnet
{
/// Account switch for local sessions and explicitly granted, single-hop node connections.
class federation
{
public:
    /// The index names either a local device or a node connection, never a transit route.
    struct target
    {
        std::size_t index;
        bool link;
    };

    /// Validate grants and add one virtual switch port for each authorized remote address.
    federation(const link_options& options, const std::vector<membership>& accounts, const std::vector<device>& local);

    /// Scope a challenge to both nodes, their roles, the account and the complete bilateral grant.
    [[nodiscard]] const std::string& binding(std::size_t link) const;

    /// Check source ownership and resolve the target for a locally authenticated device.
    [[nodiscard]] std::optional<target> from_device(std::size_t index, std::span<const std::byte> data) const;

    /// Received peer frames can reach only the explicitly shared local devices of this account.
    [[nodiscard]] std::optional<std::size_t> from_peer(std::size_t link, std::span<const std::byte> data) const;

private:
    struct mapping
    {
        std::bitset<256> local;
        std::array<std::optional<std::size_t>, 256> remote{};
        std::string binding;
    };

    std::vector<device> extend(
        const link_options& options,
        const std::vector<membership>& accounts,
        const std::vector<device>& local
    );

    std::size_t local_count_;
    std::vector<mapping> mappings_;
    std::vector<std::size_t> owners_;
    switch_table routes_;
};
} // namespace tau::edge::services::vnet
