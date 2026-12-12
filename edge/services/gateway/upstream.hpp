#pragma once

#include <pace/runtime/cancellation.hpp>
#include <pace/runtime/task_group.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <edge/core/session.hpp>

namespace tau::edge::services::gateway
{
struct probe_options
{
    std::chrono::milliseconds interval;
    std::chrono::milliseconds timeout{2000};
    unsigned failure_threshold = 2;
    unsigned recovery_threshold = 1;
};

struct upstream_status
{
    target address;
    bool healthy = true;
    std::uint64_t selections = 0;
    std::uint64_t probes = 0;
    std::uint64_t failed_probes = 0;
};

/// One group, shared by its listeners on the node's listening context. A selection is a value snapshot:
/// subsequent probes and configuration updates cannot move a live connection or UDP association.
class upstream_pool final : public std::enable_shared_from_this<upstream_pool>
{
public:
    enum class strategy
    {
        round_robin,
        failover,
    };

    upstream_pool(
        std::string tag,
        std::vector<target> targets,
        strategy policy = strategy::round_robin,
        std::optional<probe_options> probe = std::nullopt
    );

    /// Pick one healthy member. For TCP, also provide up to two more candidates in retry order.
    [[nodiscard]] std::optional<target> select(std::vector<target>* alternatives = nullptr);
    /// Start optional TCP probes once, after all new listeners have bound. The group joins them on shutdown.
    void start(pace::task_group& group);
    /// End this group's probes on removal or replacement.
    void stop() noexcept;
    /// Snapshot for diagnostics on the listening context.
    [[nodiscard]] std::vector<upstream_status> status() const;

private:
    struct member
    {
        upstream_status status;
        unsigned consecutive = 0;
    };

    pace::task<void> monitor(member& endpoint);
    void record(member& endpoint, bool succeeded);

    std::string tag_;
    std::vector<member> members_;
    strategy policy_;
    std::optional<probe_options> probe_;
    std::size_t cursor_ = 0;
    bool started_ = false;
    pace::cancellation_source stop_;
};

using pool_ptr = std::shared_ptr<upstream_pool>;
} // namespace tau::edge::services::gateway
