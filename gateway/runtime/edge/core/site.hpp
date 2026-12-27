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

} // namespace tau::edge
