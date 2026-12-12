#pragma once

#include <cstddef>
#include <filesystem>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

#include <edge/services/vnet/addressing.hpp>

namespace tau::edge::services::vnet
{
/// One immutable installation while a switch is running, or one offline edit. Readers coexist.
class lease_file
{
public:
    enum class mode
    {
        read,
        initialize,
        refresh
    };

    lease_file(std::filesystem::path file, mode access);
    ~lease_file();

    /// Populate the proposed plan in memory. A read requires a complete, exact match.
    void assign(std::string_view node, std::vector<device>& devices, std::span<const address_pool> pools);
    /// Publish only after the caller has validated the entire proposed configuration.
    [[nodiscard]] std::size_t commit();

private:
    struct storage;
    std::unique_ptr<storage> state_;
};
} // namespace tau::edge::services::vnet
