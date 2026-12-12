#pragma once

#include <pace/runtime/channel.hpp>
#include <pace/runtime/io_context.hpp>
#include <pace/runtime/runtime.hpp>
#include <pace/runtime/snapshot.hpp>
#include <pace/runtime/task.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>

#include <edge/config/config.hpp>

namespace tau::edge::config
{
/// How a reload ended.
enum class reload_status
{
    applied,   ///< The files changed into a valid configuration: a new revision is published.
    unchanged, ///< The files parse to the configuration in effect: nothing is published.
    rejected,  ///< Parsing or validation failed: the configuration in effect stays.
};

/// The outcome of one reload, as returned by config_source::reload() and sent to subscribers.
struct reload_event
{
    reload_status status = reload_status::unchanged;
    /// The revision in effect after the reload.
    std::uint64_t revision = 0;
    /// The configuration in effect after the reload (the previous one when rejected).
    std::shared_ptr<const edge_config> config;
    /// Why it was rejected, located in the files.
    std::vector<problem> problems;
};

/// Settings of a config_source.
struct source_options
{
    /// Checks run after validate() on every load, such as node::check (platform support).
    checker extra;
    /// watch(): quiet time after the last file event before reloading, since editors write in several steps.
    std::chrono::milliseconds debounce{200};
    /// Periodic fallback if a directory watch is unavailable or misses events.
    std::chrono::milliseconds rescan{2000};
};

/// The configuration of a running node: the main file plus conf.d (load()), held as an immutable snapshot that
/// is replaced as a whole on reload. Readers on the node's contexts take snapshot().get() without locking and keep
/// the shared_ptr for as long as a connection needs its configuration; a reload never changes a published
/// edge_config. A reload that fails to parse or validate keeps the configuration in effect and logs its problems.
///
/// Reloads happen on demand (reload(), e.g. on SIGHUP) and, while watch() runs, when the files change. Each
/// applied reload increments revision() (the first load is revision 1); subscribe() and wait_for_revision() follow
/// them. diff() of the previous and new configuration tells what to update.
class config_source
{
public:
    /// Loads `file` and its conf.d and publishes the result as revision 1 to each of `contexts` (which need not run
    /// yet). Fails with the problems of the files.
    [[nodiscard]] static std::expected<std::unique_ptr<config_source>, std::vector<problem>> open(
        std::filesystem::path file,
        const std::vector<pace::io_context*>& contexts,
        source_options options = {}
    );
    /// open() for every context of `workers`.
    [[nodiscard]] static std::expected<std::unique_ptr<config_source>, std::vector<problem>> open(
        std::filesystem::path file,
        pace::runtime& workers,
        source_options options = {}
    );

    config_source(const config_source&) = delete;
    config_source& operator=(const config_source&) = delete;
    /// Stops; watch() must have returned before.
    ~config_source();

    /// The main file.
    [[nodiscard]] const std::filesystem::path& file() const noexcept;
    /// The published configuration. On one of the contexts, get() is the lock-free read.
    [[nodiscard]] const pace::snapshot<edge_config>& snapshot() const noexcept;
    /// The configuration in effect, from any thread.
    [[nodiscard]] std::shared_ptr<const edge_config> current() const;
    /// A consistent configuration and revision pair, including during a concurrent reload.
    [[nodiscard]] reload_event current_event() const;
    /// The revision in effect: 1 after open(), incremented by every applied reload. Thread-safe.
    [[nodiscard]] std::uint64_t revision() const noexcept;
    /// The files the configuration in effect was read from (config_files() at that load).
    [[nodiscard]] std::vector<std::filesystem::path> files() const;

    /// Reads the files again now, from any thread (reloads run one at a time). Publishes the result if it is valid
    /// and differs from the configuration in effect; logs the outcome. Subscribers get every applied or rejected
    /// reload.
    reload_event reload();

    /// Watches the main file and conf.d (each drop-in, the directory itself, and a listing every
    /// options.rescan), and reloads once no change has been seen for options.debounce. Runs on the calling context
    /// until stop() or cancellation; one watch() at a time.
    [[nodiscard]] pace::task<void> watch();

    /// Ends watch() and closes every subscription. From any thread; idempotent.
    void stop();

    /// A queue on `owner` receiving every later applied or rejected reload. When full, the oldest event is
    /// dropped: each event carries the configuration in effect, so the latest one is enough. Close the channel to
    /// unsubscribe; stop() closes it.
    /// With valid_only, receive applied and unchanged loads instead. This lets the node retry a failed bind
    /// when the same configuration is loaded again, without a rejected edit displacing a valid revision.
    [[nodiscard]] pace::channel<reload_event> subscribe(
        pace::io_context& owner,
        std::size_t capacity = 8,
        bool valid_only = false
    );

    /// Waits on the calling context until revision() exceeds `after`, and returns it. Returns revision() at once
    /// if it already does, and after stop().
    [[nodiscard]] pace::task<std::uint64_t> wait_for_revision(std::uint64_t after);

private:
    config_source(
        std::filesystem::path file,
        pace::snapshot<edge_config> published,
        std::vector<std::filesystem::path> files,
        source_options options
    );

    void notify(const reload_event& event);

    std::filesystem::path file_;
    source_options options_;
    pace::snapshot<edge_config> snapshot_;
    std::atomic<std::uint64_t> revision_{1};
    mutable std::mutex reload_mutex_; ///< One reload at a time.
    mutable std::mutex mutex_;        ///< Guards the members below.
    std::vector<std::filesystem::path> files_;

    struct subscription
    {
        pace::channel<reload_event> channel;
        bool valid_only;
    };

    std::vector<subscription> subscribers_;
    bool stopped_ = false;
    bool watching_ = false;
    std::optional<pace::channel<int>> stop_signal_; ///< Closed by stop() to end watch().
};
} // namespace tau::edge::config
