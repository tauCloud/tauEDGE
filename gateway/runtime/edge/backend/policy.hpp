#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <edge/config/config.hpp>

namespace tau::edge::backend
{
/// An authoritative replacement of just the sections delegated to this backend.
/// Credentials are keyed by existing inbound tag. The backend cannot add a listener or an outbound.
struct policy
{
    std::uint64_t revision = 0;
    std::optional<std::map<std::string, std::vector<config::user_config>>> users;
    std::optional<std::vector<config::account_config>> limits;
    std::optional<config::route_config> routes;

    friend bool operator==(const policy&, const policy&) = default;
};

/// Errors do not include the body, which can contain passwords.
[[nodiscard]] policy parse_policy(std::string_view json, const std::vector<std::string>& managed);
/// A conditional request can return a complete document or changes based on exactly the applied revision.
/// Nullopt asks the caller to retry once without an ETag. Invalid operations throw before any publication.
[[nodiscard]] std::optional<policy> parse_update(
    std::string_view json,
    const std::vector<std::string>& managed,
    const policy& applied
);
[[nodiscard]] config::edge_config overlay(const config::edge_config& local, const policy& remote);
} // namespace tau::edge::backend
