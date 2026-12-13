#include <pace/crypto/primitives.hpp>
#include "config_test_support.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <doctest/doctest.h>
#include <edge/backend/json.hpp>
#include <edge/backend/ledger.hpp>
#include <edge/core/log.hpp>
#include <edge/core/sessions.hpp>
#include <glaze/base64/base64.hpp>

namespace
{
namespace fs = std::filesystem;
namespace logging = tau::edge::log;
using tau::edge::traffic_record;
using tau::edge::backend::ledger;
using tau::edge::backend::traffic_batch;
using tau::edge::testing::temp_directory;

struct warning_capture
{
    logging::level previous = logging::current_level();
    std::vector<std::string> messages;
    bool fail = false;

    warning_capture()
    {
        logging::set_level(logging::level::warn);
        logging::set_sink(
            [](void* context, logging::level level, std::string_view message)
            {
                auto& sink = *static_cast<warning_capture*>(context);
                if (level == logging::level::warn)
                {
                    sink.messages.emplace_back(message);
                    if (sink.fail)
                    {
                        throw std::runtime_error("log failure");
                    }
                }
            },
            this
        );
    }

    ~warning_capture()
    {
        logging::set_sink(nullptr, nullptr);
        logging::set_level(previous);
    }
};

std::string contents(const fs::path& file)
{
    std::ifstream input(file, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), {}};
}

// Recompute the checksum so these tests exercise the on-disk invariants independently of corruption checks.
std::string change_field(std::string text, std::string_view before, std::string_view after)
{
    const auto begin = text.find("\"data\":");
    REQUIRE(begin != std::string::npos);
    std::string body = text.substr(begin + 7);
    body.pop_back();
    const auto position = body.find(before);
    REQUIRE(position != std::string::npos);
    body.replace(position, before.size(), after);
    const auto hash = pace::crypto::digest(pace::crypto::hash::sha256, std::as_bytes(std::span(body)));
    const auto digest = glz::write_base64({reinterpret_cast<const char*>(hash.data()), hash.size()});
    return "{\"sha256\":\"" + digest + "\",\"data\":" + body + "}";
}
} // namespace

TEST_CASE("ledger migration holds the exclusive lock and never creates a missing ledger")
{
    temp_directory dir;
    const auto path = dir.path() / "state.json";
    auto rebind = [&](bool preview) { return ledger::rebind(path, "node", "old", "new", 0, preview, {}); };
    CHECK_THROWS((void)rebind(true));
    CHECK_THROWS((void)rebind(false));
    CHECK_FALSE(fs::exists(path));
    CHECK_FALSE(fs::exists(dir.path() / "state.json.lock"));
    {
        ledger active(path, "node", "old");
        CHECK_THROWS((void)rebind(true));
        CHECK_THROWS((void)rebind(false));
    }
    const auto initial = contents(path);
    CHECK_FALSE(rebind(true).cached_policy);
    CHECK(contents(path) == initial);
    CHECK(rebind(false).acknowledged_seq == 0);
    CHECK_THROWS((void)ledger(path, "node", "old"));
    CHECK_NOTHROW((void)ledger(path, "node", "new"));
}

TEST_CASE("ledger migration prevents orphaning usage and receipts while allowing a same-URL key change")
{
    temp_directory dir;
    const auto path = dir.path() / "state.json";
    const auto archive = dir.path() / "past.json";
    const traffic_record row{"team", "phone", "a", "alice", 1, 100, 200};
    {
        ledger state(path, "node", "old");
        state.set_policy("original");
        state.checkpoint({row});
    }
    auto move = [&](std::uint64_t seq)
    { return ledger::rebind(path, "node", "old", "new", seq, false, [](std::string) { return "new"; }); };
    const auto unreported = contents(path);
    CHECK_THROWS((void)move(0)); // Not yet included in a batch.
    CHECK(contents(path) == unreported);
    {
        ledger state(path, "node", "old");
        REQUIRE(state.pending());
        REQUIRE(state.acknowledge(1));
        state.set_billing_period(1);
    }
    REQUIRE(ledger::archive_period(path, "node", "old", 0, archive) == 1);
    const auto before = contents(path);
    CHECK_THROWS((void)move(1));
    CHECK_THROWS((void)ledger::rebind(path, "node", "old", "old", 1, false, [](std::string) { return std::string{}; }));
    CHECK(contents(path) == before);
    const auto rotated =
        ledger::rebind(path, "node", "old", "old", 1, false, [](std::string data) { return data + " rotated"; });
    CHECK(rotated.cached_policy);
    REQUIRE(ledger::restore_period(path, "node", "old", archive) == 1);
    REQUIRE(move(1).records == 1);
    ledger migrated(path, "node", "new");
    CHECK(migrated.totals() == std::vector{row});
    CHECK_FALSE(migrated.pending());
    CHECK(migrated.policy() == "new");
}

TEST_CASE("ledger: in-flight deltas survive later snapshots, policy changes and restarts")
{
    temp_directory dir;
    const auto path = dir.path() / "nested" / "state.json";
    const traffic_record first{"group", "phone", "a", "alice", 1, 100, 200};
    const traffic_record next{"group", "phone", "a", "alice", 1, 450, 250};
    const traffic_record other{"group", "", "b", "alice", 2, 10, 80};
    const traffic_batch original{1, {first}};
    const std::string ciphertext("opaque\0\xff", 8);
    {
        ledger file(path, "node-a");
        CHECK(file.totals().empty());
        CHECK(file.policy().empty());
        CHECK_FALSE(file.pending());
        file.checkpoint({first});
        CHECK_FALSE(file.acknowledge(1)); // A checkpoint alone never creates a batch.
    }
    {
        ledger file(path, "node-a");
        CHECK(file.totals() == std::vector{first});
        CHECK(file.pending() == original);
        file.set_policy(ciphertext);
        file.checkpoint({next, other});
        CHECK(file.pending() == original);
        CHECK_FALSE(file.acknowledge(0));
        CHECK_FALSE(file.acknowledge(2));
    }
    {
        ledger file(path, "node-a");
        CHECK(file.policy() == ciphertext);
        CHECK(file.totals() == std::vector{other, next});
        CHECK(file.pending() == original);
        CHECK(file.acknowledge(1));
        CHECK_FALSE(file.acknowledge(1));
    }
    {
        ledger file(path, "node-a");
        const traffic_record delta{"group", "phone", "a", "alice", 0, 350, 50};
        CHECK(file.pending() == traffic_batch{2, {other, delta}});
        CHECK_FALSE(file.acknowledge(1));
        CHECK(file.acknowledge(2));
        file.checkpoint({other, next});
        CHECK_FALSE(file.pending());
    }
    ledger reopened(path, "node-a");
    CHECK_FALSE(reopened.pending());
    CHECK(reopened.policy() == ciphertext);
    const traffic_record new_user{"team", "tablet", "a", "bob", 1};
    reopened.checkpoint({other, new_user, next});
    CHECK(reopened.pending() == traffic_batch{3, {new_user}});
}

TEST_CASE("ledger capacity: warn on durable growth and restore, check only the remaining rows after archive")
{
    temp_directory dir;
    const auto path = dir.path() / "private-path";
    constexpr auto threshold = tau::edge::max_traffic_records - tau::edge::max_traffic_records / 5;
    warning_capture warnings;
    {
        ledger file(path, "private-node");
        std::vector<traffic_record> rows{{"private-account", "private-device", "private-tag", "private-user", 1}};
        file.checkpoint(rows);
        file.set_billing_period(1);
        for (std::size_t i = 1; i < threshold - 1; ++i)
        {
            rows.push_back({"account", "", "in", std::to_string(i), 1, 2, 3, 1});
        }
        file.checkpoint(rows);
        CHECK(warnings.messages.empty());
        rows.push_back({"account", "", "in", "next", 1, 2, 3, 1});
        fs::rename(path, dir.path() / "saved");
        REQUIRE(fs::create_directory(path));
        CHECK_THROWS(file.checkpoint(rows));
        CHECK(warnings.messages.empty());
        REQUIRE(fs::remove(path));
        fs::rename(dir.path() / "saved", path);
        file.checkpoint(rows);
        REQUIRE(warnings.messages.size() == 1);
        const auto& message = warnings.messages.front();
        CHECK(message.contains("ledger capacity high"));
        CHECK(message.contains("records=" + std::to_string(threshold) + "/16384"));
        CHECK(message.contains("file_bytes=" + std::to_string(fs::file_size(path)) + "/33554432"));
        CHECK_FALSE(message.contains("private-"));
        ++rows.back().uplink_bytes;
        rows.push_back({"account", "", "in", "last", 1, 2, 3, 1});
        file.checkpoint(std::move(rows));
        file.set_billing_period(2);
        CHECK(warnings.messages.size() == 1);
    }
    CHECK(ledger(path, "private-node").billing_period() == 2);
    REQUIRE(warnings.messages.size() == 2);
    CHECK(warnings.messages.back().contains("records=" + std::to_string(threshold + 1) + "/"));
    CHECK(ledger::archive_period(path, "private-node", "", 0, dir.path() / "old") == 1);
    REQUIRE(warnings.messages.size() == 3);
    CHECK(warnings.messages.back().contains("records=" + std::to_string(threshold) + "/"));
    CHECK(ledger::archive_period(path, "private-node", "", 1, dir.path() / "history") == threshold);
    CHECK(ledger(path, "private-node").totals().empty());
    CHECK(warnings.messages.size() == 3);
}

TEST_CASE("ledger capacity: identity budget counts escaped bytes and escalates only at the next threshold")
{
    temp_directory dir;
    warning_capture warnings;
    ledger file(dir.path() / "usage", "node");
    constexpr auto limit = tau::edge::max_traffic_identity_bytes;
    constexpr auto first = limit - limit / 5;
    constexpr auto second = limit - limit / 20;
    // Newlines cost six bytes in the conservative budget but only two in the actual JSON.
    const auto identity = [](const char* tag, std::size_t size)
    {
        std::string user((size - 2) / 6, '\n');
        user.append((size - 2) % 6, 'x');
        return traffic_record{"a", "", tag, std::move(user), 1};
    };
    std::vector<traffic_record> rows{identity("a", first - 3)};
    file.checkpoint(rows);
    CHECK(warnings.messages.empty());
    rows.push_back(identity("b", 3));
    file.checkpoint(rows);
    REQUIRE(warnings.messages.size() == 1);
    CHECK(warnings.messages.back().contains("identity_bytes=" + std::to_string(first) + "/18874368"));
    rows.push_back(identity("c", second - first));
    file.checkpoint(rows);
    REQUIRE(warnings.messages.size() == 2);
    CHECK(warnings.messages.back().contains("identity_bytes=" + std::to_string(second) + "/18874368"));
    rows.push_back(identity("d", limit - second));
    warnings.fail = true;
    CHECK_NOTHROW(file.checkpoint(rows));
    REQUIRE(warnings.messages.size() == 3);
    CHECK(warnings.messages.back().contains("identity_bytes=18874368/18874368"));
    CHECK(file.totals() == rows);
}

TEST_CASE("ledger capacity: persisted bytes can trigger an independent warning on a new pending batch")
{
    temp_directory dir;
    const auto path = dir.path() / "usage";
    warning_capture warnings;
    ledger file(path, "private-node", "https://private-url.invalid");
    file.set_billing_period(1);
    file.set_policy(std::string(2 * 1024 * 1024, 'p'));
    constexpr auto share = tau::edge::max_traffic_identity_bytes / tau::edge::max_traffic_records;
    constexpr std::uint64_t count = 100'000'000'000'000;
    std::vector<traffic_record> rows;
    for (std::size_t i = 0; i < tau::edge::max_traffic_records; ++i)
    {
        auto id = std::to_string(i);
        rows.push_back({"a", "", id, std::string(share - id.size() - 1, 'x'), count, count, count, 1});
    }
    file.checkpoint(std::move(rows));
    constexpr auto limit = 32u * 1024 * 1024;
    CHECK(fs::file_size(path) < limit - limit / 5);
    REQUIRE(warnings.messages.size() == 1); // Both identity thresholds crossed in one commit.
    REQUIRE(file.pending());
    CHECK(fs::file_size(path) >= limit - limit / 5);
    REQUIRE(warnings.messages.size() == 2);
    CHECK(warnings.messages.back().contains("file_bytes=" + std::to_string(fs::file_size(path)) + "/33554432"));
    CHECK_FALSE(warnings.messages.back().contains("private-"));
    REQUIRE(file.acknowledge(1));
    CHECK(warnings.messages.size() == 2);
}

TEST_CASE("ledger: a legacy pending batch survives period changes and its ACK leaves later usage intact")
{
    temp_directory dir;
    const auto path = dir.path() / "state";
    const traffic_record legacy{"team", "phone", "in", "user", 1, 10, 12};
    const traffic_record final{"team", "phone", "in", "user", 1, 15, 12};
    const traffic_record first{"team", "phone", "in", "user", 1, 4, 6, 7};
    const traffic_record next{"team", "phone", "in", "user", 1, 3, 2, 8};
    const traffic_batch original{1, {legacy}};
    {
        ledger file(path, "node");
        file.set_billing_period(0);
        file.checkpoint({legacy});
        REQUIRE(file.pending() == original);
        file.checkpoint({final});
        CHECK_FALSE(contents(path).contains("period"));
    }
    {
        ledger file(path, "node");
        file.set_billing_period(7);
        CHECK(file.pending() == original);
        file.checkpoint({first, final});
        auto changed = final;
        ++changed.sessions;
        CHECK_THROWS_AS(file.checkpoint({changed, first}), std::invalid_argument);
        CHECK_THROWS_AS(file.checkpoint({final, first, next}), std::invalid_argument);
        CHECK(file.pending() == original);
    }
    const traffic_record delta{"team", "phone", "in", "user", 0, 5, 0};
    const traffic_batch second{2, {delta, first}};
    {
        ledger file(path, "node");
        file.set_billing_period(7);
        CHECK(file.totals() == std::vector{final, first});
        const auto retry = file.pending();
        REQUIRE(retry == original);
        const auto json = glz::write<tau::edge::backend::json_options{}>(*retry);
        REQUIRE(json);
        CHECK(
            *json
            == R"({"seq":1,"records":[{"account_id":"team","device_id":"phone","inbound_tag":"in",)"
               R"("user":"user","sessions":1,"uplink_bytes":10,"downlink_bytes":12}]})"
        );
        REQUIRE(file.acknowledge(1));
        CHECK(file.pending() == second);
        file.set_billing_period(8);
        file.checkpoint({next, first, final});
        CHECK_FALSE(file.acknowledge(1));
    }
    ledger file(path, "node");
    CHECK(file.totals() == std::vector{final, first, next});
    CHECK(file.pending() == second);
    REQUIRE(file.acknowledge(2));
    const auto latest = file.pending();
    REQUIRE(latest == traffic_batch{3, {next}});
    const auto json = glz::write<tau::edge::backend::json_options{}>(*latest);
    REQUIRE(json);
    CHECK(json->contains(R"("period":8)"));
    CHECK(file.acknowledge(3));
    CHECK_FALSE(file.pending());
}

TEST_CASE("ledger: an empty billing period cannot roll back after restart")
{
    temp_directory dir;
    const auto path = dir.path() / "state";
    constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
    const traffic_record prior{"team", "", "in", "user", maximum, maximum, 0, 1};
    const traffic_record next{"team", "", "in", "user", 1, 0, 5, 2};
    {
        ledger file(path, "node");
        file.set_billing_period(1);
        file.checkpoint({prior});
        file.set_billing_period(2);
    }
    const auto saved = contents(path);
    {
        ledger file(path, "node");
        CHECK_THROWS_AS(file.set_billing_period(1), std::invalid_argument);
        CHECK_THROWS_AS(file.set_billing_period(0), std::invalid_argument);
        file.set_billing_period(2);
        CHECK(contents(path) == saved);
        file.checkpoint({next, prior});
        CHECK(file.pending() == traffic_batch{1, {prior, next}});
    }
    const auto updated = contents(path);
    dir.write("state", change_field(updated, "\"billing_period\":2", "\"billing_period\":1"));
    CHECK_THROWS(ledger(path, "node"));
    dir.write("state", change_field(updated, "\"period\":1", "\"period\":0"));
    CHECK_THROWS(ledger(path, "node"));
}

TEST_CASE("ledger: checkpoint rejects duplicate, missing, oversized and regressing identities")
{
    temp_directory dir;
    const auto path = dir.path() / "state";
    ledger file(path, "node");
    CHECK_THROWS(file.checkpoint({{"", "device", "in", "user"}}));
    CHECK_THROWS(file.checkpoint({{"team", "device", "", "user"}}));
    CHECK_THROWS(file.checkpoint({{"team", "device", "in", ""}}));
    CHECK_THROWS_AS(
        file.checkpoint(std::vector<traffic_record>(tau::edge::max_traffic_records + 1)),
        std::length_error
    );
    constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
    CHECK_THROWS_AS(file.checkpoint({{"team", "", "in", "a", 1, maximum, 1}}), std::overflow_error);
    CHECK_THROWS_AS(
        file.checkpoint({{"team", "", "in", "a", maximum}, {"team", "", "in", "b", 1}}),
        std::overflow_error
    );
    CHECK_THROWS_AS(
        file.checkpoint({{"team", "", "in", "a", 1, maximum}, {"team", "", "in", "b", 1, 0, 1}}),
        std::overflow_error
    );
    const traffic_record row{"team", "device", "in", "name", 1, maximum - 4, 3};
    file.checkpoint({row});
    CHECK_THROWS(file.checkpoint({row, row}));
    CHECK_THROWS(file.checkpoint({}));
    CHECK_THROWS(file.checkpoint({{"team", "device", "in", "name", 2, maximum - 3, 2}}));
    CHECK(file.totals() == std::vector{row});
    CHECK(file.pending() == traffic_batch{1, {row}});
    CHECK(file.acknowledge(1));
    auto updated = row;
    ++updated.uplink_bytes;
    file.checkpoint({updated});
    CHECK(file.pending() == traffic_batch{2, {{"team", "device", "in", "name", 0, 1, 0}}});
    CHECK(file.acknowledge(2));
    CHECK_FALSE(file.pending());
}

TEST_CASE("ledger: exclusive lock follows replacement and state belongs to one node")
{
    temp_directory dir;
    const auto path = dir.path() / "usage.json";
    CHECK_THROWS_AS(ledger(path, ""), std::invalid_argument);
    {
        ledger owner(path, "node");
        CHECK_THROWS_AS(ledger(path, "node"), std::system_error);
        owner.checkpoint({{"a", "", "x", "user", 1}});
        REQUIRE(owner.pending());
        CHECK_THROWS_AS(ledger(path, "other"), std::system_error);
        REQUIRE(owner.acknowledge(1));
        CHECK_THROWS_AS(ledger(path, "node"), std::system_error);
    }
    CHECK_THROWS(ledger(path, "other"));
    CHECK_NOTHROW(ledger(path, "node"));
    fs::remove(path);
    CHECK_THROWS(ledger(path, "node"));
    CHECK_FALSE(fs::exists(path));
}

TEST_CASE("ledger: escaped control bytes in an identity survive a restart")
{
    temp_directory dir;
    const auto path = dir.path() / "state";
    const traffic_record row{"group", "phone", "a", "name\x01\t\"\\", 1, 10, 20};
    {
        ledger file(path, "node");
        file.checkpoint({row});
    }
    CHECK(contents(path).contains("\\u0001"));
    CHECK(ledger(path, "node").totals() == std::vector{row});
}

TEST_CASE("ledger: pending usage is bound to one destination and local counters stay local")
{
    temp_directory dir;
    const auto path = dir.path() / "usage";
    const auto local = dir.path() / "private";
    const auto url = "https://panel.invalid/api/v1";
    const traffic_record row{"team", "phone", "in", "alice", 1, 2, 3};
    {
        ledger reporting(path, "node", url);
        reporting.checkpoint({row});
        REQUIRE(reporting.pending());
        ledger offline(local, "node");
        offline.checkpoint({row});
    }
    CHECK_THROWS_AS(ledger(local, "node", url), std::runtime_error);
    CHECK_THROWS_AS(ledger(path, "node"), std::runtime_error);
    CHECK_THROWS_AS(ledger(path, "node", "https://other.invalid/api/v1"), std::runtime_error);
    CHECK_THROWS_AS(ledger(path, "node", "https://panel.invalid/api/v2"), std::runtime_error);
    CHECK(ledger(local, "node").totals() == std::vector{row});
    CHECK(ledger(path, "node", url).pending() == traffic_batch{1, {row}});
}

TEST_CASE("ledger: corrupt, incomplete and inconsistent files fail closed without being overwritten")
{
    temp_directory dir;
    const auto path = dir.path() / "state";
    {
        ledger file(path, "node");
        file.checkpoint({{"team", "phone", "in", "user", 2, 12, 20}});
        REQUIRE(file.pending());
    }
    const auto saved = contents(path);
    auto altered = saved;
    altered.at(altered.find("phone")) = 'P';
    for (const auto& bad :
         {std::string{},
          saved.substr(0, saved.size() / 2),
          saved + "{}",
          altered,
          change_field(saved, "\"version\":1", "\"version\":2"),
          change_field(saved, "\"pending_seq\":1", "\"pending_seq\":3"),
          change_field(saved, "\"uplink_bytes\":12", "\"uplink_bytes\":11")})
    {
        dir.write("state", bad);
        CHECK_THROWS(ledger(path, "node"));
        CHECK(contents(path) == bad);
    }
    fs::resize_file(path, 32 * 1024 * 1024 + 1);
    CHECK_THROWS(ledger(path, "node"));
    dir.write("state", saved);
    ledger recovered(path, "node");
    CHECK(recovered.pending() == traffic_batch{1, {{"team", "phone", "in", "user", 2, 12, 20}}});
}

TEST_CASE("ledger: exhausting the sequence space cannot roll over into an old batch")
{
    temp_directory dir;
    const auto path = dir.path() / "usage";
    {
        ledger file(path, "node");
        file.checkpoint({{"team", "", "in", "name", 1}});
        REQUIRE(file.pending());
        REQUIRE(file.acknowledge(1));
    }
    dir.write(
        "usage",
        change_field(contents(path), "\"acknowledged_seq\":1", "\"acknowledged_seq\":18446744073709551615")
    );
    ledger file(path, "node");
    CHECK_FALSE(file.pending());
    file.checkpoint({{"team", "", "in", "name", 2}});
    CHECK_THROWS_AS((void)file.pending(), std::overflow_error);
    CHECK_FALSE(file.acknowledge(1));
}

TEST_CASE("ledger: failed writes do not commit checkpoints, acknowledgements or encrypted policy")
{
    temp_directory dir;
    const auto path = dir.path() / "ledger";
    const auto backup = dir.path() / "backup";
    const std::string ciphertext(2 * 1024 * 1024, '\xff');
    const traffic_record row{"team", "", "in", "alice", 1, 7, 14};
    {
        ledger file(path, "node");
        file.checkpoint({row});
        CHECK(file.pending() == traffic_batch{1, {row}});
        file.set_policy("original");
        fs::rename(path, backup);
        REQUIRE(fs::create_directory(path)); // Force atomic replacement to fail, even as a privileged user.
        CHECK_THROWS((void)file.acknowledge(1));
        CHECK_THROWS(file.set_billing_period(1));
        CHECK_NOTHROW(file.set_billing_period(0));
        CHECK_THROWS(file.checkpoint({{"team", "", "in", "alice", 2, 7, 14}}));
        CHECK_THROWS(file.set_policy("replacement"));
        CHECK(file.policy() == "original");
        CHECK(file.totals() == std::vector{row});
        CHECK(file.pending() == traffic_batch{1, {row}});
        REQUIRE(fs::remove(path));
        fs::rename(backup, path);
        file.set_policy(ciphertext);
        CHECK_THROWS_AS(file.set_policy(ciphertext + "!"), std::length_error);
    }
    ledger file(path, "node");
    CHECK(file.policy() == ciphertext);
    CHECK(file.pending() == traffic_batch{1, {row}});
    CHECK(file.acknowledge(1));
    file.set_policy({});
    CHECK(file.policy().empty());
}

TEST_CASE("ledger archive: old receipts can be pruned without changing an unrelated pending batch or sequence")
{
    temp_directory dir;
    const auto path = dir.path() / "usage.json";
    const auto output = dir.path() / "period-1.json";
    const auto url = "https://example.test/private";
    const traffic_record a{"team", "phone", "in", "alice", 2, 10, 12, 1};
    const traffic_record b{"team", "tablet", "in", "bob", 1, 4, 6, 1};
    const traffic_record current{"team", "phone", "in", "alice", 1, 7, 5, 2};
    const traffic_batch outstanding{2, {current}};
    {
        ledger journal(path, "edge", url);
        journal.set_billing_period(1);
        journal.checkpoint({b, a});
        REQUIRE(journal.pending() == traffic_batch{1, {a, b}});
        REQUIRE(journal.acknowledge(1));
        journal.set_billing_period(2);
        journal.checkpoint({current, a, b});
        journal.set_policy("preserve");
        REQUIRE(journal.pending() == outstanding);
        CHECK_THROWS_AS((void)ledger::archive_period(path, "edge", url, 1, output), std::system_error);
        CHECK_FALSE(fs::exists(output));
    }
    REQUIRE(ledger::archive_period(path, "edge", url, 1, output) == 2);
    const auto archived = contents(output);
    const auto records = glz::write<tau::edge::backend::json_options{}>(std::vector{a, b});
    REQUIRE(records);
    CHECK(archived.ends_with("\"records\":" + *records + "}}"));
    CHECK(archived.contains(R"("node_id":"edge")"));
    CHECK(archived.contains(R"("period":1,"acknowledged_seq":1)"));
    CHECK_FALSE(archived.contains(url));
    CHECK_FALSE(archived.contains("policy_base64"));
    CHECK(change_field(archived, "\"records\"", "\"records\"") == archived);

    const auto saved = contents(path);
    for (const auto* invalid : {"\"archived_at_seq\":0", "\"archived_at_seq\":3"})
    {
        dir.write("usage.json", change_field(saved, "\"archived_at_seq\":1", invalid));
        CHECK_THROWS(ledger(path, "edge", url));
    }
    dir.write("usage.json", saved);
    {
        ledger journal(path, "edge", url);
        CHECK(journal.billing_period() == 2);
        CHECK(journal.policy() == "preserve");
        CHECK(journal.totals() == std::vector{current});
        CHECK_THROWS_AS(journal.checkpoint({a, current}), std::invalid_argument);
        REQUIRE(journal.pending() == outstanding);
        REQUIRE(journal.acknowledge(2));
        CHECK_FALSE(journal.pending());
        journal.set_billing_period(3);
    }
    CHECK_THROWS((void)ledger::archive_period(path, "edge", url, 1, dir.path() / "duplicate"));
    CHECK_FALSE(fs::exists(dir.path() / "duplicate"));
    REQUIRE(ledger::archive_period(path, "edge", url, 2, dir.path() / "period-2.json") == 1);
    ledger journal(path, "edge", url);
    CHECK(journal.totals().empty());
    CHECK_FALSE(journal.pending());
    const traffic_record latest{"team", "phone", "in", "alice", 1, 9, 3, 3};
    journal.checkpoint({latest});
    CHECK(journal.pending() == traffic_batch{3, {latest}});
}

TEST_CASE("ledger archive: refuse unsent, in-flight and partially acknowledged periods as a whole")
{
    temp_directory dir;
    const auto path = dir.path() / "usage";
    const auto output = dir.path() / "history";
    const auto url = "https://example.test";
    const traffic_record sent{"team", "", "a", "alice", 1, 1, 2};
    const traffic_record more{"team", "", "b", "bob", 2, 10, 20};
    {
        ledger journal(path, "edge", url);
        journal.checkpoint({sent});
        journal.set_billing_period(1);
    }
    auto reject = [&]
    {
        const auto before = contents(path);
        CHECK_THROWS((void)ledger::archive_period(path, "edge", url, 0, output));
        CHECK_THROWS((void)ledger::archive_period(path, "edge", "", 0, output));
        CHECK_FALSE(fs::exists(output));
        CHECK(contents(path) == before);
    };
    reject();
    {
        ledger journal(path, "edge", url);
        REQUIRE(journal.pending());
    }
    reject();

    const auto other = dir.path() / "partial";
    {
        ledger journal(other, "edge", url);
        journal.checkpoint({sent});
        REQUIRE(journal.pending());
        REQUIRE(journal.acknowledge(1));
        journal.checkpoint({sent, more});
        journal.set_billing_period(1);
    }
    const auto before = contents(other);
    CHECK_THROWS((void)ledger::archive_period(other, "edge", url, 0, output));
    CHECK(contents(other) == before);
    CHECK_FALSE(fs::exists(output));
    {
        ledger journal(other, "edge", url);
        REQUIRE(journal.pending() == traffic_batch{2, {more}});
        REQUIRE(journal.acknowledge(2));
    }
    CHECK(ledger::archive_period(other, "edge", url, 0, output) == 2);
    CHECK(contents(output).contains(R"("period":0)"));
}

TEST_CASE("ledger archive: local-only legacy history is exported before cleanup and active quotas survive restore")
{
    temp_directory dir;
    const auto path = dir.path() / "usage";
    const auto output = dir.path() / "legacy.json";
    const traffic_record legacy{"team", "phone", "in", "alice", 2, 42, 24};
    const traffic_record active{"team", "phone", "in", "alice", 1, 7, 3, 202612};
    {
        ledger journal(path, "edge");
        journal.checkpoint({legacy});
        CHECK_FALSE(contents(path).contains("period"));
    }
    CHECK_THROWS((void)ledger::archive_period(path, "edge", "", 0, output));
    {
        ledger journal(path, "edge");
        journal.set_billing_period(202612);
        journal.checkpoint({active, legacy});
    }
    const auto before = contents(path);
    CHECK_THROWS((void)ledger::archive_period(path, "wrong", "", 0, output));
    CHECK_THROWS((void)ledger::archive_period(path, "edge", "https://example.test", 0, output));
    for (auto period : {202611U, 202612U, 202613U})
    {
        CHECK_THROWS((void)ledger::archive_period(path, "edge", "", period, output));
    }
    CHECK(contents(path) == before);
    CHECK_FALSE(fs::exists(output));
    CHECK(ledger::archive_period(path, "edge", "", 0, output) == 1);
    const auto exported = contents(output);
    CHECK(exported.contains(R"("reporting_url_sha256":"","period":0,"acknowledged_seq":0)"));
    CHECK(exported.contains(R"("uplink_bytes":42,"downlink_bytes":24)"));
    CHECK_FALSE(exported.contains(R"("period":202612)"));
    ledger journal(path, "edge");
    CHECK(journal.billing_period() == 202612);
    CHECK(journal.totals() == std::vector{active});
    tau::edge::session_registry sessions;
    sessions.set_billing_period(journal.billing_period());
    sessions.restore_traffic(journal.totals());
    CHECK(sessions.traffic() == std::vector{active});
    const auto restored = sessions.account_totals("team");
    CHECK(restored.sessions == 1);
    CHECK(restored.uplink_bytes == 7);
    CHECK(restored.downlink_bytes == 3);
}

TEST_CASE("ledger archive: missing sources and unsafe or unwritable destinations never overwrite state")
{
    temp_directory dir;
    const auto path = dir.path() / "usage";
    const auto output = dir.path() / "archive";
    CHECK_THROWS((void)ledger::archive_period(path, "edge", "", 0, output));
    CHECK_FALSE(fs::exists(path));
    CHECK_FALSE(fs::exists(output));
    {
        ledger journal(path, "edge");
        journal.checkpoint({{"team", "phone", "in", "alice", 1, 9, 3}});
        journal.set_billing_period(1);
    }
    const auto before = contents(path);
    const auto lock = dir.path() / "usage.lock";
    dir.write("archive", "preserve");
    for (const auto& dest : {path, lock, output, dir.path(), dir.path() / "absent" / "file"})
    {
        CHECK_THROWS((void)ledger::archive_period(path, "edge", "", 0, dest));
        CHECK(contents(path) == before);
        CHECK(contents(lock) == "1");
        CHECK(contents(output) == "preserve");
    }
#ifndef _WIN32
    const auto alias = dir.path() / "alias";
    fs::create_symlink(path, alias);
    CHECK_THROWS((void)ledger::archive_period(path, "edge", "", 0, alias));
    CHECK(fs::is_symlink(alias));
    CHECK(contents(path) == before);
#endif
    const auto too_large = dir.write("huge", "x");
    fs::resize_file(too_large, 32 * 1024 * 1024 + 1);
    CHECK_THROWS((void)ledger::archive_period(too_large, "edge", "", 0, dir.path() / "bad"));
    CHECK_FALSE(fs::exists(dir.path() / "bad"));
    CHECK(contents(path) == before);
}

TEST_CASE("ledger restore: acknowledged history joins a newer pending batch without re-reporting old totals")
{
    temp_directory dir;
    const auto path = dir.path() / "usage";
    const auto archive = dir.path() / "period-1";
    const auto url = "https://example.test/tenant";
    const traffic_record a{"team", "phone", "in", "alice", 1, 2, 3, 1};
    const traffic_record b{"team", "tablet", "in", "bob", 2, 4, 5, 1};
    const traffic_record settled{"team", "phone", "in", "alice", 1, 8, 4, 2};
    const traffic_record offered{"team", "phone", "in", "alice", 2, 12, 7, 2};
    const traffic_record newest{"team", "phone", "in", "alice", 3, 14, 11, 2};
    const traffic_batch pending{3, {{"team", "phone", "in", "alice", 1, 4, 3, 2}}};
    {
        ledger state(path, "edge", url);
        state.set_billing_period(1);
        state.checkpoint({b, a});
        REQUIRE(state.pending() == traffic_batch{1, {a, b}});
        REQUIRE(state.acknowledge(1));
        state.set_billing_period(2);
    }
    REQUIRE(ledger::archive_period(path, "edge", url, 1, archive) == 2);
    const auto original = contents(archive);
    {
        ledger state(path, "edge", url);
        state.checkpoint({settled});
        REQUIRE(state.pending() == traffic_batch{2, {settled}});
        REQUIRE(state.acknowledge(2));
        state.checkpoint({offered});
        REQUIRE(state.pending() == pending);
        state.checkpoint({newest});
        state.set_policy("keep encrypted");
        const auto before = contents(path);
        CHECK_THROWS_AS((void)ledger::preview_restore(path, "edge", url, archive), std::system_error);
        CHECK_THROWS_AS((void)ledger::restore_period(path, "edge", url, archive), std::system_error);
        CHECK(contents(path) == before);
    }
    const auto before = contents(path);
    const auto preview = ledger::preview_restore(path, "edge", url, archive);
    CHECK(preview.period == 1);
    CHECK(preview.records == 2);
    CHECK(contents(path) == before);
    CHECK(contents(archive) == original);
    REQUIRE(ledger::restore_period(path, "edge", url, archive) == 2);
    CHECK(contents(archive) == original);
    const auto restored = contents(path);
    CHECK(preview.file_bytes == restored.size());
    CHECK_FALSE(restored.contains("archive_receipts"));
    CHECK_THROWS((void)ledger::preview_restore(path, "edge", url, archive));
    CHECK_THROWS((void)ledger::restore_period(path, "edge", url, archive));
    CHECK(contents(path) == restored);
    ledger state(path, "edge", url);
    CHECK(state.totals() == std::vector{a, b, newest});
    CHECK(state.billing_period() == 2);
    CHECK(state.policy() == "keep encrypted");
    CHECK(state.pending() == pending);
    CHECK_FALSE(state.acknowledge(2));
    REQUIRE(state.acknowledge(3));
    REQUIRE(state.pending() == traffic_batch{4, {{"team", "phone", "in", "alice", 1, 2, 4, 2}}});
    REQUIRE(state.acknowledge(4));
    CHECK_FALSE(state.pending());
    auto changed = a;
    ++changed.sessions;
    CHECK_THROWS_AS(state.checkpoint({changed, b, newest}), std::invalid_argument);
}

TEST_CASE("ledger restore preview: read-only checks never create or repair files or reserve a receipt")
{
    temp_directory dir;
    const auto path = dir.path() / "usage";
    const auto lock = dir.path() / "usage.lock";
    const auto archive = dir.path() / "legacy";
    const auto preview = [&] { return ledger::preview_restore(path, "edge", "", archive); };
    CHECK_THROWS((void)preview());
    CHECK(fs::is_empty(dir.path()));
    {
        ledger original(path, "edge");
        original.checkpoint({{"team", "phone", "in", "alice", 1, 2, 3}});
        original.set_billing_period(1);
    }
    REQUIRE(ledger::archive_period(path, "edge", "", 0, archive) == 1);
    const auto before = contents(path);
    const auto original = contents(archive);
    const auto projected = preview();
    CHECK(projected.period == 0);
    CHECK(projected.records == 1);
    CHECK(preview().file_bytes == projected.file_bytes);
    CHECK_THROWS((void)ledger::preview_restore(path, "other", "", archive));
    CHECK_THROWS((void)ledger::preview_restore(path, "edge", "https://other.test", archive));
    CHECK(contents(path) == before);
    CHECK(contents(archive) == original);

    // Simulate an incomplete backup. Preview must not create a missing marker or initialize an empty one.
    REQUIRE(fs::remove(lock));
    CHECK_THROWS((void)preview());
    CHECK_FALSE(fs::exists(lock));
    dir.write("usage.lock", "");
    CHECK_THROWS((void)preview());
    CHECK(contents(lock).empty());
    CHECK(contents(path) == before);
    CHECK(contents(archive) == original);

    // A real restore verifies the latest archive even after an earlier successful preview.
    dir.write("usage.lock", "1");
    dir.write("legacy", original + " ");
    CHECK_THROWS((void)ledger::restore_period(path, "edge", "", archive));
    CHECK(contents(path) == before);
    dir.write("legacy", original);
    REQUIRE(ledger::restore_period(path, "edge", "", archive) == 1);
    CHECK(fs::file_size(path) == projected.file_bytes);
}

TEST_CASE("ledger restore: legacy and numeric periods are independent, ordered and excluded from the current quota")
{
    temp_directory dir;
    const auto path = dir.path() / "usage";
    const auto legacy_archive = dir.path() / "legacy";
    const auto previous_archive = dir.path() / "previous";
    const auto replacement = dir.path() / "new-export";
    const traffic_record legacy{"team", "phone", "in", "alice", 2, 100, 20};
    const traffic_record previous{"team", "phone", "in", "alice", 3, 200, 30, 1};
    const traffic_record active{"team", "phone", "in", "alice", 1, 4, 5, 2};
    {
        ledger journal(path, "edge");
        journal.checkpoint({legacy});
        journal.set_billing_period(1);
        journal.checkpoint({previous, legacy});
        journal.set_billing_period(2);
        journal.checkpoint({previous, active, legacy});
    }
    const auto intact = contents(path);
    REQUIRE(ledger::archive_period(path, "edge", "", 1, previous_archive) == 1);
    REQUIRE(ledger::archive_period(path, "edge", "", 0, legacy_archive) == 1);
    REQUIRE(ledger::restore_period(path, "edge", "", previous_archive) == 1);
    CHECK(ledger(path, "edge").totals() == std::vector{previous, active});
    CHECK_THROWS((void)ledger::restore_period(path, "edge", "", previous_archive));
    REQUIRE(ledger::archive_period(path, "edge", "", 1, replacement) == 1);
    CHECK(contents(replacement) != contents(previous_archive));
    CHECK_THROWS((void)ledger::restore_period(path, "edge", "", previous_archive));
    REQUIRE(ledger::restore_period(path, "edge", "", legacy_archive) == 1);
    REQUIRE(ledger::restore_period(path, "edge", "", replacement) == 1);
    CHECK(contents(path) == intact);
    ledger journal(path, "edge");
    tau::edge::session_registry sessions;
    sessions.set_billing_period(journal.billing_period());
    sessions.restore_traffic(journal.totals());
    CHECK(sessions.traffic() == std::vector{legacy, previous, active});
    const auto current = sessions.account_totals("team");
    CHECK(current.sessions == 1);
    CHECK(current.uplink_bytes == 4);
    CHECK(current.downlink_bytes == 5);
}

TEST_CASE("ledger restore: require an unconsumed receipt for this exact export even under identical settings")
{
    temp_directory dir;
    const auto path = dir.path() / "first";
    const auto archive = dir.path() / "a";
    const auto other = dir.path() / "b";
    const auto url = "https://example.test/tenant";
    const auto export_period = [&](const fs::path& file, const fs::path& output)
    {
        {
            ledger journal(file, "edge", url);
            journal.set_billing_period(1);
            journal.checkpoint({{"team", "phone", "in", "alice", 1, 2, 3, 1}});
            REQUIRE(journal.pending());
            REQUIRE(journal.acknowledge(1));
            journal.set_billing_period(2);
        }
        REQUIRE(ledger::archive_period(file, "edge", url, 1, output) == 1);
    };
    export_period(path, archive);
    export_period(dir.path() / "second", other);
    const auto before = contents(path);
    const auto exported = contents(archive);
    CHECK(exported.contains(R"("version":2)"));
    CHECK(exported.contains(R"("archive_id":)"));
    CHECK_FALSE(exported.contains(url));
    CHECK_THROWS((void)ledger::restore_period(path, "edge", url, other));
    CHECK_THROWS((void)ledger::restore_period(path, "wrong", url, archive));
    CHECK_THROWS((void)ledger::restore_period(path, "edge", "https://example.test/other", archive));
    CHECK_THROWS((void)ledger::restore_period(path, "edge", "", archive));
    CHECK_THROWS((void)ledger::restore_period(dir.path() / "missing", "edge", url, archive));
    CHECK_FALSE(fs::exists(dir.path() / "missing"));
    CHECK_THROWS((void)ledger::restore_period(path, "edge", url, path));
    CHECK_THROWS((void)ledger::restore_period(path, "edge", url, dir.path() / "missing"));
    CHECK_THROWS((void)ledger::restore_period(path, "edge", url, dir.path()));
    auto damaged = exported;
    damaged.at(damaged.find("phone")) = 'X';
    for (const auto& bad :
         {std::string{},
          exported.substr(0, exported.size() / 2),
          exported + " ",
          damaged,
          change_field(exported, R"("version":2)", R"("version":1)"),
          change_field(exported, R"("period":1)", R"("period":2)"),
          change_field(exported, R"("node_id":"edge")", R"("node_id":"other")"),
          change_field(exported, R"("sessions":1)", R"("sessions":9)"),
          change_field(exported, R"("acknowledged_seq":1)", R"("acknowledged_seq":2)")})
    {
        const auto rejected = dir.write("broken", bad);
        CHECK_THROWS((void)ledger::restore_period(path, "edge", url, rejected));
        CHECK(contents(path) == before);
        CHECK(contents(rejected) == bad);
    }
    const auto oversized = dir.write("oversized", "x");
    fs::resize_file(oversized, 32 * 1024 * 1024 + 1);
    CHECK_THROWS((void)ledger::restore_period(path, "edge", url, oversized));
#ifndef _WIN32
    const auto alias = dir.path() / "alias";
    fs::create_symlink(archive, alias);
    CHECK_THROWS((void)ledger::restore_period(path, "edge", url, alias));
    const auto hard = dir.path() / "hard";
    fs::create_hard_link(archive, hard);
    CHECK_THROWS((void)ledger::restore_period(path, "edge", url, archive));
    fs::remove(hard);
#endif
    CHECK(contents(path) == before);
    CHECK(contents(archive) == exported);
    REQUIRE(ledger::restore_period(path, "edge", url, archive) == 1);
    CHECK_FALSE(ledger(path, "edge", url).pending());
}

TEST_CASE("ledger restore: a filled record budget leaves the receipt and active period intact")
{
    temp_directory dir;
    const auto path = dir.path() / "usage";
    const auto archive = dir.path() / "legacy";
    {
        ledger journal(path, "edge");
        journal.checkpoint({{"team", "", "in", "previous", 1}});
        journal.set_billing_period(1);
    }
    REQUIRE(ledger::archive_period(path, "edge", "", 0, archive) == 1);
    {
        warning_capture warnings;
        ledger journal(path, "edge");
        std::vector<traffic_record> rows;
        rows.reserve(tau::edge::max_traffic_records);
        for (std::size_t i = 0; i < tau::edge::max_traffic_records; ++i)
        {
            rows.push_back({"team", "", "in", std::to_string(i), 1, 2, 3, 1});
        }
        journal.checkpoint(std::move(rows));
    }
    const auto before = contents(path);
    CHECK_THROWS_AS((void)ledger::preview_restore(path, "edge", "", archive), std::length_error);
    CHECK_THROWS_AS((void)ledger::restore_period(path, "edge", "", archive), std::length_error);
    CHECK(contents(path) == before);
    CHECK(before.contains("archive_receipts"));
}

TEST_CASE("ledger restore: archive invariants still apply after recomputing both file checksums")
{
    temp_directory dir;
    const auto path = dir.path() / "usage";
    const auto archive = dir.path() / "history";
    const auto url = "https://example.test";
    const traffic_record old{"team", "phone", "in", "alice", 1, 2, 3, 1};
    {
        ledger journal(path, "edge", url);
        journal.set_billing_period(1);
        journal.checkpoint({old});
        REQUIRE(journal.pending());
        REQUIRE(journal.acknowledge(1));
        journal.set_billing_period(2);
    }
    REQUIRE(ledger::archive_period(path, "edge", url, 1, archive) == 1);
    const auto snapshot = contents(path);
    const auto exported = contents(archive);
    const auto row = glz::write<tau::edge::backend::json_options{}>(old).value();
    auto wrong_period = old;
    wrong_period.period = 2;
    const auto other = glz::write<tau::edge::backend::json_options{}>(wrong_period).value();
    const auto digest = [](const std::string& doc)
    { return doc.substr(std::string_view(R"({"sha256":")").size(), 44); };
    for (const auto& invalid :
         {change_field(exported, R"("acknowledged_seq":1)", R"("acknowledged_seq":0)"),
          change_field(exported, R"("acknowledged_seq":1)", R"("acknowledged_seq":2)"),
          change_field(exported, row, other),
          change_field(exported, row, row + "," + row),
          change_field(exported, row, "")})
    {
        const auto bound = change_field(snapshot, digest(exported), digest(invalid));
        dir.write("usage", bound);
        dir.write("history", invalid);
        CHECK_THROWS((void)ledger::preview_restore(path, "edge", url, archive));
        CHECK_THROWS((void)ledger::restore_period(path, "edge", url, archive));
        CHECK(contents(path) == bound);
    }
    dir.write("history", exported);
    // A receipt for a period whose rows are already resident must never permit a partial merge.
    auto conflict = snapshot;
    const auto rows = R"("rows":[])";
    const auto resident =
        R"("rows":[{"total":)" + row
        + R"(,"acknowledged":{"sessions":1,"uplink_bytes":2,"downlink_bytes":3},"pending":{"sessions":0,"uplink_bytes":0,"downlink_bytes":0}}])";
    conflict = change_field(conflict, rows, resident);
    dir.write("usage", conflict);
    CHECK_THROWS_AS(ledger(path, "edge", url), std::invalid_argument);
    CHECK_THROWS((void)ledger::restore_period(path, "edge", url, archive));
    CHECK(contents(path) == conflict);
}
