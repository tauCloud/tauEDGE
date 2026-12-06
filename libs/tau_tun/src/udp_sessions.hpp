#pragma once

// Internal: the stack's UDP session table (RFC 4787 mapping, filtering and timers).
#include <tau/tun/stack.hpp>

#include <list>
#include <optional>
#include <unordered_map>
#include <vector>

namespace tau::tun::detail
{
class udp_sessions
{
public:
    struct closed
    {
        connection_id id;
        endpoint device;
        endpoint first_remote;
    };

    explicit udp_sessions(const udp_config& config)
        : config_(config)
    {
    }

    /// A datagram from `device` to `remote`: the session id, created with `new_id` when there is none. A new
    /// session past the limit closes the least recently active one into `evicted`.
    connection_id on_outbound(const endpoint& device, const endpoint& remote, time_point now, connection_id new_id,
                              std::vector<closed>& evicted);

    enum class verdict
    {
        no_session,
        allowed,
        filtered,
    };
    /// A reply from `remote` to `device`: whether the session's filtering lets it through. Allowed replies
    /// keep the session alive.
    verdict on_inbound(const endpoint& remote, const endpoint& device, time_point now);

    /// End a session; false if there is none.
    bool close(connection_id id);
    /// Close sessions idle past their timeout into `expired`.
    void expire(time_point now, std::vector<closed>& expired);
    [[nodiscard]] std::optional<time_point> next_deadline() const;
    [[nodiscard]] std::size_t size() const noexcept { return sessions_.size(); }

private:
    struct session
    {
        endpoint device;
        std::vector<endpoint> remotes; // oldest first; the first destination stays at the front
        endpoint first_remote;
        time_point last{};
        bool dns = false;
        std::list<connection_id>::iterator position;
    };

    // Sessions in order of last activity, one list per timeout so each list is also in deadline order.
    std::list<connection_id>& queue(const session& s) { return s.dns ? dns_queue_ : queue_; }
    [[nodiscard]] std::chrono::milliseconds timeout(const session& s) const
    {
        return s.dns ? config_.dns_idle_timeout : config_.idle_timeout;
    }
    void touch(connection_id id, session& s, time_point now);
    closed erase(connection_id id);
    [[nodiscard]] std::optional<connection_id> oldest() const;

    udp_config config_;
    std::unordered_map<connection_id, session> sessions_;
    std::unordered_map<endpoint, connection_id, endpoint_hash> by_device_;
    std::list<connection_id> queue_;
    std::list<connection_id> dns_queue_;
};
} // namespace tau::tun::detail
