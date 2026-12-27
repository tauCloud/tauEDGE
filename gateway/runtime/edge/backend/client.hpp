#pragma once

#include <pace/runtime/task.hpp>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <edge/backend/ledger.hpp>
#include <edge/backend/policy.hpp>
#include <edge/core/sessions.hpp>

namespace tau::edge::backend
{
struct heartbeat
{
    std::uint64_t revision;
    std::uint64_t published_revision;
    std::uint64_t applied_revision;
    std::uint64_t generation;
    std::size_t retired_generations;
    std::vector<std::string> pending_restart;
    session_counters totals;
    bool sync_ok;
};

/// Validate the URL and read the local credential material without touching the ledger or making a request.
void check_settings(const config::backend_config& settings);

/// Offline migration within the same logical control plane. Neither configuration is modified.
[[nodiscard]] migration_result migrate_backend(
    const config::edge_config& current,
    const config::edge_config& next,
    std::optional<std::uint64_t> expected_seq,
    bool preview
);

/// One per node with [accounting]. Without an enabled [backend] only local checkpointing is active.
/// The storage context serializes disk work independently of listener I/O. The node owns all network tasks.
class client
{
public:
    explicit client(const config::edge_config& local);
    ~client();
    client(const client&) = delete;
    client& operator=(const client&) = delete;

    /// Only at startup, before run().
    void restore(session_registry& sessions);
    /// Commit the selected period only after binding all startup listeners.
    void activate();
    [[nodiscard]] std::optional<policy> cached_policy() const;

    pace::task<void> checkpoint(const session_registry& sessions);
    /// Only after all other tasks have joined.
    void flush(const session_registry& sessions);

    pace::task<void> announce(const config::edge_config& effective, std::uint64_t revision);
    pace::task<void> status(heartbeat value);
    pace::task<std::optional<policy>> fetch(const std::optional<policy>& applied);
    pace::task<void> persist(const policy& applied);
    /// A node that successfully started in reporting-only mode must forget old delegated credentials.
    pace::task<void> clear_policy();
    /// Returns the confirmed sequence or zero when nothing was due.
    pace::task<std::uint64_t> report(const session_registry& sessions);

private:
    struct impl;
    std::unique_ptr<impl> state_;
};
} // namespace tau::edge::backend
