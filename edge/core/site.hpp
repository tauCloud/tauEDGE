#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace tau::edge
{
/// Counters live for one listener. Storage and outstanding requests are current gauges.
/// Timing includes the complete streamed exchange; local replies and cache hits never start an exchange.
struct site_statistics
{
    std::uint64_t cache_hits = 0;
    std::uint64_t cache_misses = 0;
    std::uint64_t cache_entries = 0;
    std::uint64_t cache_bytes = 0;
    std::uint64_t pending = 0;
    std::uint64_t upstream_requests = 0;
    std::uint64_t upstream_errors = 0;
    std::uint64_t upstream_us = 0;
    std::uint64_t switches = 0;
    std::uint64_t stale_fills = 0;
    std::uint64_t fill_skips = 0;
};

/// A version is scoped to an exact canonical path inside a site epoch.
struct object_revision
{
    std::string path;
    std::uint64_t version = 0;
    friend bool operator==(const object_revision&, const object_revision&) = default;
};

/// Opt-in identity and policy for a single native service grant.
struct site_grant
{
    std::string peer;
    std::string account;
    std::string site;
    unsigned lease_seconds = 15;

    // Local edge policy. The publisher cannot change these.
    unsigned priority = 100;
    std::string region;
    unsigned bandwidth_mbps = 1000;
    unsigned max_inflight = 64;

    // Full origin snapshot. Only the publisher sets these.
    std::uint64_t revision = 1;
    std::uint64_t site_version = 1;
    unsigned load_percent = 0;
    bool withdrawn = false;
    std::optional<std::vector<object_revision>> objects;

    friend bool operator==(const site_grant&, const site_grant&) = default;
};
} // namespace tau::edge
