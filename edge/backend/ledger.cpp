#include <pace/crypto/primitives.hpp>
#include <pace/net/buffer.hpp>
#include <pace/runtime/base64.hpp>

#include <algorithm>
#include <array>
#include <fstream>
#include <iterator>
#include <limits>
#include <span>
#include <stdexcept>
#include <string_view>
#include <tuple>
#include <utility>

#include <edge/backend/json.hpp>
#include <edge/backend/ledger.hpp>
#include <edge/core/detail/local_file.hpp>
#include <edge/core/log.hpp>

namespace tau::edge::backend
{
// Glaze's aggregate reflection requires these types to have external linkage.
namespace ledger_format
{
struct counters
{
    std::uint64_t sessions = 0;
    std::uint64_t uplink_bytes = 0;
    std::uint64_t downlink_bytes = 0;

    friend bool operator==(const counters&, const counters&) = default;
};

// All three counters share one immutable identity. A checkpoint can increase total without changing
// either the acknowledged baseline or the delta already offered to the backend.
struct entry
{
    traffic_record total;
    counters acknowledged;
    counters pending;

    friend bool operator==(const entry&, const entry&) = default;
};

struct archive_receipt
{
    std::uint64_t period = 0;
    std::string sha256;
};

struct snapshot
{
    unsigned version = 1;
    std::string node_id;
    std::string reporting_url_sha256;
    std::uint64_t acknowledged_seq = 0;
    std::uint64_t pending_seq = 0;
    std::vector<entry> rows;
    std::string policy_base64;
    std::optional<std::uint64_t> billing_period;
    // After pruning the last acknowledged row we must still retain the batch sequence across restarts.
    std::optional<std::uint64_t> archived_at_seq;
    // Only successful, still-pruned exports can be restored. Omit the field in older or empty ledgers.
    std::optional<std::vector<archive_receipt>> archive_receipts;
};

struct period_archive
{
    unsigned version = 2;
    std::string node_id;
    std::string reporting_url_sha256;
    std::uint64_t period = 0;
    std::uint64_t acknowledged_seq = 0;
    std::string archive_id; // Fresh per export, even if a period is restored and exported unchanged.
    std::vector<traffic_record> records;
};

struct envelope
{
    std::string sha256;
    glz::raw_json_view data;
};
} // namespace ledger_format

namespace
{
namespace fs = std::filesystem;
using detail::files::local_file;
using detail::files::publish;
using detail::files::publish_mode;
using ledger_format::archive_receipt;
using ledger_format::counters;
using ledger_format::envelope;
using ledger_format::snapshot;
constexpr std::size_t max_receipts = 16384;
constexpr std::size_t max_file_bytes = 32 * 1024 * 1024;
constexpr std::size_t max_policy_bytes = 2 * 1024 * 1024;

struct footprint
{
    std::size_t identity_bytes = 0;
    std::size_t file_bytes = 0;
};

unsigned warning_level(std::size_t used, std::size_t limit)
{
    // Round each threshold up to the first whole record or byte that reaches it.
    if (used >= limit)
    {
        return 100;
    }
    if (used >= limit - limit / 20)
    {
        return 95;
    }
    return used >= limit - limit / 5 ? 80 : 0;
}

auto key(const traffic_record& record)
{
    return std::tie(record.period, record.account_id, record.device_id, record.inbound_tag, record.user);
}

counters counts(const traffic_record& record)
{
    return {record.sessions, record.uplink_bytes, record.downlink_bytes};
}

// Checked subtraction also bounds the addition at acknowledgement, even with UINT64_MAX totals.
counters difference(const counters& total, const counters& baseline)
{
    if (total.sessions < baseline.sessions || total.uplink_bytes < baseline.uplink_bytes
        || total.downlink_bytes < baseline.downlink_bytes)
    {
        throw std::invalid_argument("ledger: inconsistent or decreasing traffic counters");
    }
    return {
        total.sessions - baseline.sessions,
        total.uplink_bytes - baseline.uplink_bytes,
        total.downlink_bytes - baseline.downlink_bytes,
    };
}

bool canonical_base64(std::string_view value, std::size_t bytes)
{
    if (value.size() != 4 * ((bytes + 2) / 3))
    {
        return false;
    }
    const auto decoded = pace::base64::decode(value);
    return decoded && decoded->size() == bytes;
}

std::string decode_policy(std::string_view encoded)
{
    if (encoded.size() > 4 * ((max_policy_bytes + 2) / 3))
    {
        throw std::length_error("ledger: excessive encrypted policy length");
    }
    // PACE validates the alphabet and tail bits. The on-disk format also requires padding.
    const auto policy = pace::base64::decode(encoded);
    if (encoded.size() % 4 || !policy || policy->size() > max_policy_bytes)
    {
        throw std::runtime_error("ledger: invalid encrypted policy");
    }
    return std::string(pace::as_string_view(*policy));
}

std::uint64_t period_of(const ledger_format::entry& row) noexcept
{
    return row.total.period.value_or(0);
}

void validate_receipts(const snapshot& state)
{
    if (!state.archive_receipts)
    {
        return;
    }
    const auto& receipts = *state.archive_receipts;
    if (receipts.empty() || receipts.size() > max_receipts)
    {
        throw std::invalid_argument("ledger: invalid archive receipt count");
    }
    std::optional<std::uint64_t> previous;
    for (const auto& receipt : receipts)
    {
        if (receipt.period >= state.billing_period.value_or(0) || (previous && *previous >= receipt.period)
            || !canonical_base64(receipt.sha256, 32)
            || std::ranges::binary_search(state.rows, receipt.period, {}, period_of))
        {
            throw std::invalid_argument("ledger: invalid or conflicting archive receipt");
        }
        previous = receipt.period;
    }
}

// Return the identity budget already charged by validation. No second pass over the strings is needed.
std::size_t validate(const snapshot& state)
{
    if (state.version != 1 || state.node_id.empty() || state.rows.size() > max_traffic_records)
    {
        throw std::invalid_argument("ledger: invalid version, node or record count");
    }
    if (state.pending_seq != 0 && state.pending_seq - 1 != state.acknowledged_seq)
    {
        throw std::invalid_argument("ledger: invalid batch sequence");
    }
    if (state.billing_period == 0)
    {
        throw std::invalid_argument("ledger: zero billing period must be omitted");
    }
    if (state.archived_at_seq
        && (!state.billing_period || !*state.archived_at_seq || *state.archived_at_seq > state.acknowledged_seq))
    {
        throw std::invalid_argument("ledger: invalid archived batch sequence");
    }
    bool acknowledged = state.archived_at_seq.has_value();
    bool pending = false;
    detail::traffic_period_totals sum;
    const traffic_record* previous = nullptr;
    std::size_t remaining = max_traffic_identity_bytes;
    for (const auto& row : state.rows)
    {
        const auto& record = row.total;
        if (record.period == 0 || record.period > state.billing_period)
        {
            throw std::invalid_argument("ledger: invalid or future billing period");
        }
        if (record.account_id.empty() || record.inbound_tag.empty() || record.user.empty()
            || (previous && key(*previous) >= key(record)))
        {
            throw std::invalid_argument("ledger: missing, duplicate or unordered identity");
        }
        previous = &record;
        if (!reserve_traffic_identity(remaining, record.account_id, record.device_id, record.inbound_tag, record.user))
        {
            throw std::length_error("ledger: identities exceed file size budget");
        }
        if (!sum.add(record.period, record.sessions, record.uplink_bytes, record.downlink_bytes))
        {
            throw std::overflow_error("ledger: node traffic counters overflow");
        }
        (void)difference(difference(counts(record), row.acknowledged), row.pending);
        acknowledged |= row.acknowledged != counters{};
        pending |= row.pending != counters{};
    }
    if (acknowledged != (state.acknowledged_seq != 0) || pending != (state.pending_seq != 0))
    {
        throw std::invalid_argument("ledger: inconsistent batch counters");
    }
    validate_receipts(state);
    return max_traffic_identity_bytes - remaining;
}

std::string checksum(std::string_view text)
{
    const auto digest = pace::crypto::digest(pace::crypto::hash::sha256, std::as_bytes(std::span(text)));
    return pace::base64::encode(digest);
}

std::string encode(const auto& value)
{
    auto text = glz::write<json_options{}>(value);
    if (!text || text->size() > max_file_bytes)
    {
        throw std::runtime_error("ledger: failed to encode snapshot within 32 MiB");
    }
    return std::move(*text);
}

std::string serialize(const snapshot& state, footprint& usage)
{
    usage.identity_bytes = validate(state);
    const auto text = encode(state);
    auto result = encode(envelope{checksum(text), text});
    usage.file_bytes = result.size();
    return result;
}

template <class T>
T decode_document(std::string_view text, std::string* digest = nullptr)
{
    // Only accept the complete JSON written by this format. This also rules out duplicate keys,
    // trailing bytes and lossy number conversions. Check the digest before decoding any rows.
    constexpr glz::opts strict{.error_on_missing_keys = true};
    envelope wire;
    T state;
    if (glz::read<strict>(wire, text) || encode(wire) != text || checksum(wire.data.str) != wire.sha256
        || glz::read<strict>(state, wire.data.str) || encode(state) != wire.data.str)
    {
        throw std::runtime_error("ledger: corrupted or incomplete JSON document");
    }
    if (digest)
    {
        *digest = std::move(wire.sha256);
    }
    return state;
}

snapshot load(const fs::path& file, std::string_view node_id, footprint& usage)
{
    const auto text = local_file(file, local_file::mode::reader, "ledger").read(max_file_bytes);
    auto state = decode_document<snapshot>(text);
    if (state.node_id != node_id)
    {
        throw std::runtime_error("ledger: snapshot belongs to a different node");
    }
    (void)decode_policy(state.policy_base64);
    usage = {validate(state), text.size()};
    return state;
}

fs::path absolute_path(fs::path file)
{
    if (file.filename().empty() || file.filename() == "." || file.filename() == ".."
        || file.native().find(fs::path::value_type{}) != fs::path::string_type::npos)
    {
        throw std::invalid_argument("ledger: invalid file path");
    }
    return fs::absolute(file);
}

fs::path prepare(fs::path file, const std::string& node_id, bool allow_create)
{
    if (node_id.empty() || node_id.size() > 255)
    {
        throw std::invalid_argument("ledger: invalid node id");
    }
    file = absolute_path(std::move(file));
    if (allow_create)
    {
        fs::create_directories(file.parent_path());
    }
    else if (!fs::is_regular_file(fs::symlink_status(file)))
    {
        throw std::runtime_error("ledger: offline operation requires an existing regular snapshot");
    }
    return file;
}

void verify_archive(const fs::path& file, std::string_view expected)
{
    if (!fs::is_regular_file(fs::symlink_status(file)) || fs::hard_link_count(file) != 1
        || fs::file_size(file) != expected.size())
    {
        throw std::runtime_error("ledger: invalid new archive file");
    }
    std::ifstream input(file, std::ios::binary);
    std::array<char, 8192> buffer;
    while (!expected.empty())
    {
        const auto size = std::min(buffer.size(), expected.size());
        if (!input.read(buffer.data(), static_cast<std::streamsize>(size))
            || expected.substr(0, size) != std::string_view(buffer.data(), size))
        {
            throw std::runtime_error("ledger: archive verification failed");
        }
        expected.remove_prefix(size);
    }
}
} // namespace

struct ledger::storage
{
    enum class access
    {
        runtime,
        offline,
        existing
    };

    storage(fs::path path, std::string node_id, std::string_view reporting_url, access mode = access::runtime)
        : file(prepare(std::move(path), node_id, mode == access::runtime))
        , lock(
              fs::path(file) += ".lock",
              mode == access::existing ? local_file::mode::editor : local_file::mode::lock,
              "ledger"
          )
    {
        footprint usage;
        const auto status = fs::symlink_status(file);
        // Keep a stable marker even when the data inode is replaced by a checkpoint.
        const bool first_start = lock.size() == 0;
        const auto destination = reporting_url.empty() ? std::string{} : checksum(reporting_url);
        if (mode == access::runtime && !fs::exists(status) && first_start)
        {
            current.node_id = std::move(node_id);
            current.reporting_url_sha256 = destination;
            publish(file, serialize(current, usage), "ledger");
        }
        else if (fs::is_regular_file(status) && fs::hard_link_count(file) == 1)
        {
            current = load(file, node_id, usage);
            if (current.reporting_url_sha256 != destination)
            {
                throw std::runtime_error("ledger: reporting destination changed, explicit migration required");
            }
        }
        else
        {
            throw std::runtime_error("ledger: missing or non-regular snapshot");
        }
        if (first_start)
        {
            if (mode == access::existing)
            {
                throw std::runtime_error("ledger: offline operation requires an initialized lock file");
            }
            lock.write_and_sync("1");
        }
        if (mode == access::runtime)
        {
            warn_capacity(usage);
        }
    }

    void commit(snapshot next)
    {
        footprint usage;
        publish(file, serialize(next, usage), "ledger");
        current = std::move(next);
        warn_capacity(usage);
    }

    // Track each high-water mark independently. Receipt and policy changes can move the serialized
    // size back and forth across a threshold without changing the record or identity budget.
    void warn_capacity(footprint usage) noexcept
    {
        if (log::current_level() > log::level::warn)
        {
            return;
        }
        const std::array levels{
            warning_level(current.rows.size(), max_traffic_records),
            warning_level(usage.identity_bytes, max_traffic_identity_bytes),
            warning_level(usage.file_bytes, max_file_bytes)
        };
        bool notify = false;
        for (std::size_t i = 0; i < levels.size(); ++i)
        {
            if (levels[i] > warned[i])
            {
                warned[i] = levels[i];
                notify = true;
            }
        }
        if (!notify)
        {
            return;
        }
        try
        {
            log::warn(
                "ledger capacity high (records={}/{}, identity_bytes={}/{}, file_bytes={}/{}). "
                "Consider archiving completed billing periods offline.",
                current.rows.size(),
                max_traffic_records,
                usage.identity_bytes,
                max_traffic_identity_bytes,
                usage.file_bytes,
                max_file_bytes
            );
        }
        catch (...)
        {
            // A log sink failure must not turn a durable commit into a reported write failure.
        }
    }

    fs::path file;
    local_file lock;
    snapshot current;
    std::array<unsigned, 3> warned{};
};

ledger::ledger(std::filesystem::path file, std::string node_id, std::string_view reporting_url)
    : storage_(std::make_unique<storage>(std::move(file), std::move(node_id), reporting_url))
{
}

ledger::~ledger() = default;
ledger::ledger(ledger&&) noexcept = default;
ledger& ledger::operator=(ledger&&) noexcept = default;

migration_result ledger::rebind(
    fs::path file,
    std::string node_id,
    std::string_view source,
    std::string_view destination,
    std::optional<std::uint64_t> expected_seq,
    bool preview,
    const std::function<std::string(std::string)>& reseal
)
{
    if (source.empty() || destination.empty())
    {
        throw std::invalid_argument("ledger: migration requires two enabled backends");
    }
    storage owner(std::move(file), std::move(node_id), source, storage::access::existing);
    auto& state = owner.current;
    if (expected_seq && *expected_seq != state.acknowledged_seq)
    {
        throw std::invalid_argument("ledger: last acknowledged sequence does not match");
    }
    if (source != destination)
    {
        if (!preview && !expected_seq)
        {
            throw std::invalid_argument("ledger: confirm the destination with --ack-seq before switching URLs");
        }
        if (state.pending_seq
            || std::ranges::any_of(state.rows, [](const auto& row) { return counts(row.total) != row.acknowledged; }))
        {
            throw std::runtime_error("ledger: settle all traffic before switching URLs");
        }
        if (state.archive_receipts)
        {
            throw std::runtime_error("ledger: restore outstanding archives before switching URLs");
        }
        state.reporting_url_sha256 = checksum(destination);
    }
    const bool cached = !state.policy_base64.empty();
    if (cached)
    {
        const auto encrypted = reseal(decode_policy(state.policy_base64));
        if (encrypted.empty() || encrypted.size() > max_policy_bytes)
        {
            throw std::length_error("ledger: invalid re-encrypted policy size");
        }
        state.policy_base64 = pace::base64::encode(encrypted);
    }
    const migration_result result{state.acknowledged_seq, state.pending_seq, state.rows.size(), cached};
    footprint usage;
    const auto text = serialize(state, usage);
    if (!preview && (cached || source != destination))
    {
        publish(owner.file, text, "ledger");
    }
    return result;
}

std::size_t ledger::archive_period(
    fs::path file,
    std::string node_id,
    std::string_view reporting_url,
    std::uint64_t period,
    fs::path output
)
{
    output = absolute_path(std::move(output));
    // Keep the node's exclusive lock from loading the source up to and including the final directory sync.
    storage owner(std::move(file), std::move(node_id), reporting_url, storage::access::offline);
    auto& state = owner.current;
    if (period >= state.billing_period.value_or(0))
    {
        throw std::invalid_argument("ledger: only a completed billing period may be archived");
    }
    const bool local = state.reporting_url_sha256.empty() && !state.acknowledged_seq && !state.pending_seq;
    std::array<std::byte, 16> id{};
    pace::crypto::random_bytes(id);
    ledger_format::period_archive archive{
        .node_id = state.node_id,
        .reporting_url_sha256 = state.reporting_url_sha256,
        .period = period,
        .acknowledged_seq = state.acknowledged_seq,
        .archive_id = pace::base64::encode(id),
    };
    std::erase_if(
        state.rows,
        [&](const auto& row)
        {
            if (row.total.period.value_or(0) != period)
            {
                return false;
            }
            if (row.pending != counters{}
                || (!local && (row.acknowledged == counters{} || row.acknowledged != counts(row.total))))
            {
                throw std::runtime_error("ledger: billing period has outstanding traffic");
            }
            if (row.acknowledged != counters{})
            {
                state.archived_at_seq = state.acknowledged_seq;
            }
            archive.records.push_back(row.total);
            return true;
        }
    );
    if (archive.records.empty())
    {
        throw std::invalid_argument("ledger: no records for the selected billing period");
    }

    // Prepare and size-check both complete files first. A crash between publications leaves two copies.
    const auto body = encode(archive);
    const auto digest = checksum(body);
    const auto text = encode(envelope{digest, body});
    if (!state.archive_receipts)
    {
        state.archive_receipts.emplace();
    }
    auto& receipts = *state.archive_receipts;
    if (receipts.size() >= max_receipts)
    {
        throw std::length_error("ledger: archive receipt limit reached");
    }
    const auto position = std::ranges::lower_bound(receipts, period, {}, &archive_receipt::period);
    receipts.insert(position, archive_receipt{period, digest});
    footprint usage;
    const auto remaining = serialize(state, usage);
    publish(output, text, "ledger", publish_mode::create);
    verify_archive(output, text);
    publish(owner.file, remaining, "ledger");
    owner.warn_capacity(usage);
    return archive.records.size();
}

namespace
{
// Merge only into the caller's private snapshot. Preview and publication must apply exactly the
// same checks, including one-time receipt binding and any existing pending acknowledgement.
std::pair<std::uint64_t, std::size_t> merge_archive(snapshot& state, const local_file& source)
{
    if (!state.archive_receipts)
    {
        throw std::invalid_argument("ledger: no outstanding archive receipts");
    }
    std::string digest;
    auto archive = decode_document<ledger_format::period_archive>(source.read(max_file_bytes), &digest);
    if (archive.version != 2 || archive.node_id != state.node_id
        || archive.reporting_url_sha256 != state.reporting_url_sha256
        || archive.period >= state.billing_period.value_or(0) || !canonical_base64(archive.archive_id, 16))
    {
        throw std::invalid_argument("ledger: invalid archive version, identity, destination or period");
    }

    // The digest inside an archive alone says nothing about whether this ledger exported it.
    auto& receipts = *state.archive_receipts;
    const auto receipt = std::ranges::lower_bound(receipts, archive.period, {}, &archive_receipt::period);
    if (receipt == receipts.end() || receipt->period != archive.period || receipt->sha256 != digest)
    {
        throw std::invalid_argument("ledger: archive does not match an outstanding receipt");
    }
    const bool local = archive.acknowledged_seq == 0;
    if ((local && (!state.reporting_url_sha256.empty() || state.acknowledged_seq || state.pending_seq))
        || archive.acknowledged_seq > state.archived_at_seq.value_or(0))
    {
        throw std::invalid_argument("ledger: archive has no matching acknowledgement history");
    }
    if (archive.records.empty() || archive.records.size() > max_traffic_records - state.rows.size())
    {
        throw std::length_error("ledger: invalid or excessive restored row count");
    }

    // validate_receipts already rules out any resident row in this period. Insert as a contiguous
    // block so that validation can reject duplicate or out-of-order archive rows instead of sorting them.
    std::vector<ledger_format::entry> restored;
    restored.reserve(archive.records.size());
    for (auto& record : archive.records)
    {
        const auto total = counts(record);
        if (record.period.value_or(0) != archive.period || (!local && total == counters{}))
        {
            throw std::invalid_argument("ledger: incorrect period or unsettled archive row");
        }
        restored.push_back({std::move(record), local ? counters{} : total, {}});
    }
    auto where = std::ranges::lower_bound(state.rows, archive.period, {}, period_of);
    state.rows.insert(where, std::make_move_iterator(restored.begin()), std::make_move_iterator(restored.end()));
    receipts.erase(receipt);
    if (receipts.empty())
    {
        state.archive_receipts.reset();
    }
    return {archive.period, archive.records.size()};
}
} // namespace

restore_preview ledger::preview_restore(
    fs::path file,
    std::string node_id,
    std::string_view reporting_url,
    fs::path input
)
{
    input = absolute_path(std::move(input));
    storage owner(std::move(file), std::move(node_id), reporting_url, storage::access::existing);
    const local_file source(input, local_file::mode::reader, "ledger archive");
    const auto [period, records] = merge_archive(owner.current, source);
    footprint usage;
    (void)serialize(owner.current, usage);
    return {period, records, usage.file_bytes};
}

std::size_t ledger::restore_period(fs::path file, std::string node_id, std::string_view reporting_url, fs::path input)
{
    input = absolute_path(std::move(input));
    storage owner(std::move(file), std::move(node_id), reporting_url, storage::access::offline);
    const local_file source(input, local_file::mode::reader, "ledger archive");
    const auto records = merge_archive(owner.current, source).second;
    // Existing rows retain their exact pending deltas and acknowledged baselines. Commit the restored
    // history and consume its receipt in one validated publication under the node's exclusive lock.
    owner.commit(std::move(owner.current));
    return records;
}

std::uint64_t ledger::billing_period() const noexcept
{
    return storage_->current.billing_period.value_or(0);
}

void ledger::set_billing_period(std::uint64_t period)
{
    const auto previous = billing_period();
    if (period < previous)
    {
        throw std::invalid_argument("ledger: billing period cannot decrease");
    }
    if (period > previous)
    {
        auto next = storage_->current;
        next.billing_period = period;
        storage_->commit(std::move(next));
    }
}

std::vector<traffic_record> ledger::totals() const
{
    std::vector<traffic_record> result;
    result.reserve(storage_->current.rows.size());
    for (const auto& row : storage_->current.rows)
    {
        result.push_back(row.total);
    }
    return result;
}

void ledger::checkpoint(std::vector<traffic_record> absolute_totals)
{
    if (absolute_totals.size() > max_traffic_records)
    {
        throw std::length_error("ledger: too many traffic identities");
    }
    if (!std::ranges::is_sorted(absolute_totals, {}, key))
    {
        std::ranges::sort(absolute_totals, {}, key);
    }
    const auto& current = storage_->current;
    if (std::ranges::equal(absolute_totals, current.rows, {}, {}, &ledger_format::entry::total))
    {
        return;
    }
    auto previous = current.rows.begin();
    auto next = current;
    next.rows.clear();
    next.rows.reserve(absolute_totals.size());
    for (auto& total : absolute_totals)
    {
        if (total.period != current.billing_period && (previous == current.rows.end() || previous->total != total))
        {
            throw std::invalid_argument("ledger: traffic changed outside the current billing period");
        }
        auto& row = next.rows.emplace_back();
        if (previous != current.rows.end() && key(previous->total) == key(total))
        {
            (void)difference(counts(total), counts(previous->total));
            row.acknowledged = previous->acknowledged;
            row.pending = previous->pending;
            ++previous;
        }
        row.total = std::move(total);
    }
    if (previous != current.rows.end())
    {
        throw std::invalid_argument("ledger: checkpoint omitted an existing identity");
    }
    storage_->commit(std::move(next));
}

std::optional<traffic_batch> ledger::pending()
{
    if (storage_->current.pending_seq == 0)
    {
        if (std::ranges::all_of(
                storage_->current.rows,
                [](const auto& row) { return counts(row.total) == row.acknowledged; }
            ))
        {
            return std::nullopt;
        }
        auto next = storage_->current;
        if (next.acknowledged_seq == std::numeric_limits<std::uint64_t>::max())
        {
            throw std::overflow_error("ledger: batch sequence exhausted");
        }
        next.pending_seq = next.acknowledged_seq + 1;
        for (auto& row : next.rows)
        {
            row.pending = difference(counts(row.total), row.acknowledged);
        }
        storage_->commit(std::move(next));
    }
    traffic_batch batch{.seq = storage_->current.pending_seq};
    for (const auto& row : storage_->current.rows)
    {
        if (row.pending != counters{})
        {
            auto& record = batch.records.emplace_back(row.total);
            record.sessions = row.pending.sessions;
            record.uplink_bytes = row.pending.uplink_bytes;
            record.downlink_bytes = row.pending.downlink_bytes;
        }
    }
    return batch;
}

bool ledger::acknowledge(std::uint64_t seq)
{
    if (!seq || storage_->current.pending_seq != seq)
    {
        return false;
    }
    auto next = storage_->current;
    for (auto& row : next.rows)
    {
        row.acknowledged.sessions += row.pending.sessions;
        row.acknowledged.uplink_bytes += row.pending.uplink_bytes;
        row.acknowledged.downlink_bytes += row.pending.downlink_bytes;
        row.pending = {};
    }
    next.acknowledged_seq = seq;
    next.pending_seq = 0;
    storage_->commit(std::move(next));
    return true;
}

std::string ledger::policy() const
{
    return decode_policy(storage_->current.policy_base64);
}

void ledger::set_policy(std::string encrypted)
{
    if (encrypted.size() > max_policy_bytes)
    {
        throw std::length_error("ledger: encrypted policy exceeds 2 MiB");
    }
    auto next = storage_->current;
    next.policy_base64 = pace::base64::encode(encrypted);
    if (next.policy_base64 != storage_->current.policy_base64)
    {
        storage_->commit(std::move(next));
    }
}
} // namespace tau::edge::backend
