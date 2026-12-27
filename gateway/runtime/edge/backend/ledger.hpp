#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <edge/core/traffic.hpp>

namespace tau::edge::backend
{
struct traffic_batch
{
    std::uint64_t seq = 0;
    std::vector<traffic_record> records;

    friend bool operator==(const traffic_batch&, const traffic_batch&) = default;
};

struct migration_result
{
    std::uint64_t acknowledged_seq;
    std::uint64_t pending_seq;
    std::size_t records;
    bool cached_policy;
};

struct restore_preview
{
    std::uint64_t period;   ///< Zero denotes legacy cumulative usage.
    std::size_t records;    ///< Number of archived rows to insert.
    std::size_t file_bytes; ///< Exact encoded size of the resulting ledger, including the checksum.
};

/// One writer per file. Hold for the lifetime of the node and serialize calls. The sibling .lock file
/// remains across restarts. Invalid or unreadable state and failed writes throw.
class ledger
{
public:
    /// A local-only ledger and one reporting to a particular backend must never share a sequence or history.
    ledger(std::filesystem::path file, std::string node_id, std::string_view reporting_url = {});
    ~ledger();
    ledger(ledger&&) noexcept;
    ledger& operator=(ledger&&) noexcept;
    ledger(const ledger&) = delete;
    ledger& operator=(const ledger&) = delete;

    /// Authenticate and re-encrypt any cached policy while holding the exclusive ledger lock.
    /// A destination change additionally requires a fully reconciled ledger.
    [[nodiscard]] static migration_result rebind(
        std::filesystem::path file,
        std::string node_id,
        std::string_view source,
        std::string_view destination,
        std::optional<std::uint64_t> expected_seq,
        bool preview,
        const std::function<std::string(std::string)>& reseal
    );

    /// Offline only. Export an entire past period to a new file, then remove its rows from the ledger.
    /// Period zero selects legacy cumulative records. The reporting destination must match exactly.
    /// A reporting ledger must have fully acknowledged every selected row. Returns the number archived.
    [[nodiscard]] static std::size_t archive_period(
        std::filesystem::path file,
        std::string node_id,
        std::string_view reporting_url,
        std::uint64_t period,
        std::filesystem::path output
    );

    /// Offline only. Restore a complete older period only against this ledger's unconsumed archive
    /// receipt. The archive stays intact. Current usage, outstanding batches and sequences are unchanged.
    [[nodiscard]] static std::size_t restore_period(
        std::filesystem::path file,
        std::string node_id,
        std::string_view reporting_url,
        std::filesystem::path input
    );

    /// Validate the whole restore against an existing, exclusively locked ledger and serialize the
    /// result in memory. No files are created or written. A later restore revalidates from scratch.
    [[nodiscard]] static restore_preview preview_restore(
        std::filesystem::path file,
        std::string node_id,
        std::string_view reporting_url,
        std::filesystem::path input
    );

    /// Persist a nondecreasing period even before the first session. Zero is the legacy cumulative period.
    void set_billing_period(std::uint64_t period);
    [[nodiscard]] std::uint64_t billing_period() const noexcept;
    [[nodiscard]] std::vector<traffic_record> totals() const;
    /// Complete cumulative snapshot. Past periods are immutable and current counters cannot decrease.
    void checkpoint(std::vector<traffic_record> absolute_totals);
    /// Persist a new delta or recover the exact outstanding delta until the corresponding acknowledgement.
    [[nodiscard]] std::optional<traffic_batch> pending();
    [[nodiscard]] bool acknowledge(std::uint64_t seq);

    /// Opaque encrypted policy, initially empty. Up to 2 MiB before encoding.
    [[nodiscard]] std::string policy() const;
    void set_policy(std::string encrypted);

private:
    struct storage;
    std::unique_ptr<storage> storage_;
};
} // namespace tau::edge::backend
