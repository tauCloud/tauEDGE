#pragma once

#include <string>
#include <vector>

#include <edge/config/config.hpp>

namespace tau::edge::config
{
/// What changed between two configurations, by tag. A running node uses it to update only what changed: start the
/// added listeners, stop the removed ones, rebuild the changed ones; existing connections keep the snapshot they
/// started with.
struct config_diff
{
    /// Inbound tags only in the new configuration, in its order.
    std::vector<std::string> inbounds_added;
    /// Inbound tags only in the old configuration, in its order.
    std::vector<std::string> inbounds_removed;
    /// Inbound tags in both whose settings differ, in the new order.
    std::vector<std::string> inbounds_changed;
    /// The same for outbound tags. A configuration without [[outbound]] has the implicit direct outbound
    /// (implicit_outbound_tag), so adding a first explicit outbound tagged differently removes it.
    std::vector<std::string> outbounds_added;
    std::vector<std::string> outbounds_removed;
    std::vector<std::string> outbounds_changed;
    /// The default (first) outbound is another tag.
    bool default_outbound_changed = false;
    /// The first direct outbound (default detour for proxies and DNS) is another tag.
    bool primary_direct_changed = false;
    /// [[upstream]] definitions changed, even if the listeners referencing them stayed the same.
    bool upstream_changed = false;
    /// [route] differs (rules, final, sniff defaults, resolve strategy).
    bool route_changed = false;
    /// [dns] differs.
    bool dns_changed = false;
    /// [log] differs (applied in place).
    bool log_changed = false;
    /// [[account]] quotas and revocations apply without rebinding.
    bool accounts_changed = false;
    bool tunnels_changed = false;
    /// [node], [backend], [accounting] or [vnet] differ: service constraints apply on reload, other node settings on
    /// restart.
    bool node_changed = false;

    /// Whether nothing changed.
    [[nodiscard]] bool empty() const noexcept;

    friend bool operator==(const config_diff&, const config_diff&) = default;
};

/// Compares two configurations by tag (see config_diff). Entries with duplicate tags (which validate() rejects)
/// compare by their first occurrence.
[[nodiscard]] config_diff diff(const edge_config& before, const edge_config& after);
} // namespace tau::edge::config
