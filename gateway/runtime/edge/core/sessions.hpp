#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <edge/core/outbound.hpp>
#include <edge/core/traffic.hpp>

namespace tau::edge
{
/// Exact identity. An empty user matches only anonymous sessions on this inbound.
struct session_limit
{
    std::string inbound_tag;
    std::string user;
    bool blocked = false;
    /// Shared across TCP and UDP on all workers. Zero means unlimited.
    std::size_t max_sessions = 0;
    /// A stable local mapping for the authenticated name. A device needs an account.
    std::string account_id{};
    std::string device_id{};
    /// Payload rates shared by this (inbound, user) across TCP, UDP and all workers. Zero disables shaping.
    std::uint32_t uplink_bytes_per_second = 0;
    std::uint32_t downlink_bytes_per_second = 0;
    std::chrono::sys_seconds expires_at = std::chrono::sys_seconds::max();
};

struct session_counters
{
    std::uint64_t sessions = 0;
    std::size_t active = 0;
    std::uint64_t uplink_bytes = 0;
    std::uint64_t downlink_bytes = 0;
};

struct active_session
{
    /// The inbound snapshot before sniffing or upstream retries. Includes the initial target and retry candidates.
    session_meta meta;
    std::uint64_t uplink_bytes = 0;
    std::uint64_t downlink_bytes = 0;
    bool cancel_requested = false;
};

template <class Row>
struct session_page
{
    std::size_t total = 0;
    std::vector<Row> items;
};

namespace detail
{
struct session_registry_state;
} // namespace detail

/// One index per node, shared across configuration generations and I/O contexts. All operations are thread-safe.
/// Count only at the handler boundary, after the inbound handshake. UDP counts the payload accepted by send(),
/// including any later best-effort loss. Failed transport operations contribute no bytes. If a stream write
/// exceeds the quota, its successfully written prefix counts and write_all reports permission_denied.
class session_registry
{
public:
    /// Keep cumulative per-user counters for at most this many idle (inbound, user) pairs, most recently closed
    /// first. Active users are always present. Eviction never subtracts from the lifetime node totals.
    explicit session_registry(std::size_t idle_users = 1024);
    session_registry(const session_registry&) = delete;
    session_registry& operator=(const session_registry&) = delete;

    /// Atomically replaces all rules without resetting counters. Blocking, reassigning a credential or reducing
    /// its account's quota below committed traffic cancels live sessions. Concurrency caps govern new admissions.
    /// Throws std::invalid_argument on duplicate keys, empty inbound tags or invalid identity mappings.
    void set_limits(std::vector<session_limit> limits, std::vector<account_limit> accounts = {});

    /// Revoke due policies and cancel their existing sessions. The node runs this once per second.
    /// Admission also checks wall time so a new request cannot slip through between sweeps.
    std::size_t expire(std::chrono::sys_seconds now);

    /// Register before routing so cancellation also interrupts a pending outbound dial. Reads are uplink.
    /// Blocked and excess sessions close without entering the handler or changing counters.
    pace::task<void> handle_stream(session_handler& next, session_meta session, std::unique_ptr<stream> client);
    pace::task<void> handle_datagram(
        session_handler& next,
        session_meta session,
        std::unique_ptr<datagram_session> client
    );

    /// Only unlimited, unmapped HTTP backends may keep one registration across requests.
    [[nodiscard]] bool unrestricted(const session_meta& session) const;

    /// Admit an HTTP request before routing or dialing. Cancellation covers the dial and all subsequent I/O.
    pace::task<std::unique_ptr<stream>> connect_stream(session_handler& next, session_meta session, std::string host);

    pace::task<std::unique_ptr<datagram_session>> connect_datagram(
        session_handler& next,
        session_meta session,
        std::string host,
        std::shared_ptr<void> generation
    );

    /// For HTTP requests driven by the inbound itself. Register a connected backend instead of a client stream.
    /// Writes are uplink and reads are downlink. A denied backend closes and returns null. Use and destroy the
    /// result on its owning context.
    [[nodiscard]] std::unique_ptr<stream> track_backend(const session_meta& session, std::unique_ptr<stream> backend);

    [[nodiscard]] std::vector<active_session> active() const;
    [[nodiscard]] session_page<active_session> active_page(std::size_t offset, std::size_t limit) const;
    [[nodiscard]] session_counters totals() const;
    [[nodiscard]] session_counters totals(std::string_view inbound_tag, std::string_view user) const;

    /// Cumulative mapped traffic, including restored history and live sessions, independent of idle-user eviction.
    /// Reservations for writes still in progress are excluded. Unmapped sessions have no ledger entries.
    [[nodiscard]] std::vector<traffic_record> traffic() const;
    /// A filtered count and page from the same snapshot. A period of zero selects legacy rows.
    [[nodiscard]] session_page<traffic_record> traffic_page(
        std::size_t offset,
        std::size_t limit,
        std::optional<std::uint64_t> period = {}
    ) const;
    [[nodiscard]] std::uint64_t billing_period() const;
    /// Only the active period counts towards account totals and quota.
    [[nodiscard]] session_counters account_totals(std::string_view account_id) const;
    /// Select a nondecreasing period before restore or the first session. Zero keeps the legacy cumulative mode.
    void set_billing_period(std::uint64_t period);
    /// One-time startup restore before admitting any session. Rejects future periods, duplicate identities,
    /// empty required fields, an oversized ledger or overflowing totals. Process-local totals() are unaffected.
    void restore_traffic(std::vector<traffic_record> records);

    /// Requests cancellation for the sessions present now and returns the number newly cancelled. Closing the
    /// transport runs on its own context. Future sessions and other inbounds with the same user are unaffected.
    std::size_t cancel_user(std::string_view inbound_tag, std::string_view user);

    /// Cancel all matching mapped credentials across inbounds. An empty account never matches anonymous users.
    std::size_t cancel_account(std::string_view account_id, std::string_view device_id = {});
    bool cancel_session(std::uint64_t id);

private:
    std::shared_ptr<detail::session_registry_state> state_;
};
} // namespace tau::edge
