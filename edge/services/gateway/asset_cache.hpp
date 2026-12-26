#pragma once

#include <pace/gateway/services.hpp>
#include <pace/http/body.hpp>

#include <chrono>
#include <optional>
#include <string>
#include <unordered_set>

#include <edge/core/outbound.hpp>
#include <edge/core/site.hpp>

namespace tau::edge::services::gateway
{
/// One instance per configured route. PACE's automatic proxy cache excludes routed transports.
class asset_cache
{
public:
    asset_cache(std::size_t budget, std::size_t object_limit, std::chrono::seconds ttl);
    /// Includes obsolete versions until the bounded cache physically evicts them.
    [[nodiscard]] pace::gateway::cache_statistics storage() const;

private:
    friend class asset_exchange;
    pace::gateway::response_cache entries_;
    std::size_t object_limit_;
    // A separate allowance bounds concurrent fills on the single listening context.
    std::size_t fill_budget_;
    // At most one writer per key. Other requests stream independently without overwriting a newer fill.
    std::unordered_set<std::string> filling_;
    std::chrono::seconds ttl_;
};

/// Observe an eligible exchange without buffering the origin stream before delivery.
class asset_exchange
{
public:
    asset_exchange(asset_cache& cache, site_statistics& counters);
    ~asset_exchange();
    asset_exchange(const asset_exchange&) = delete;
    asset_exchange& operator=(const asset_exchange&) = delete;
    /// Limit this feature to anonymous reads of public, versioned paths.
    static bool eligible(const pace::http::request& request);
    /// Called only after authorization, including on cache hits.
    std::optional<pace::http::response> lookup(
        const http_scope& scope,
        const session_meta& session,
        const std::optional<http_origin>& origin,
        const pace::http::request& request
    );
    /// Forward the head, each chunk and trailers immediately, retaining at most the configured object limit.
    pace::http::body_writer observe(pace::http::body_writer& output);
    /// Called after successful upstream and downstream completion.
    void commit(bool current);

private:
    asset_cache& cache_;
    site_statistics& counters_;
    std::string key_;
    std::optional<pace::http::response> snapshot_;
    std::chrono::steady_clock::time_point started_;
    std::chrono::seconds age_{};
    std::chrono::seconds lifetime_{};
    std::size_t reserved_ = 0;
    bool complete_ = false;
};
} // namespace tau::edge::services::gateway
