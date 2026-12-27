#include <pace/runtime/file_watch.hpp>
#include <pace/runtime/task_group.hpp>
#include <pace/runtime/this_context.hpp>

#include <algorithm>
#include <format>
#include <map>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/config/reload.hpp>
#include <edge/core/log.hpp>

namespace tau::edge::config
{
namespace
{
std::string describe(const problem& item)
{
    std::string text = item.file;
    if (!item.path.empty())
    {
        text += (text.empty() ? "" : ": ") + item.path;
    }
    return text.empty() ? item.message : std::format("{}: {}", text, item.message);
}

/// One file_watch and its task. `done` is set when the task ended (watch closed, directory gone, ...).
struct watched_path
{
    std::shared_ptr<pace::file_watch> watch;
    std::shared_ptr<bool> done;
};

/// Marks the configuration dirty at every event of `watch`, until it is closed, cancelled or fails.
template <typename Watch>
pace::task<void> follow(std::shared_ptr<Watch> watch, std::shared_ptr<bool> done, pace::channel<int> dirty)
{
    bool failed = false;
    try
    {
        for (;;)
        {
            co_await watch->wait();
            static_cast<void>(dirty.try_send(0));
        }
    }
    catch (const std::system_error& error)
    {
        // operation_canceled: closed by the next sync, or the watch is stopping. Anything else (the watched
        // directory went away) is a change: the next sync re-creates the watch when it can.
        failed = error.code() != std::errc::operation_canceled;
    }
    catch (const std::exception&)
    {
        failed = true;
    }
    *done = true;
    if (failed)
    {
        static_cast<void>(dirty.try_send(0));
    }
}
} // namespace

config_source::config_source(
    std::filesystem::path file,
    pace::snapshot<edge_config> published,
    std::vector<std::filesystem::path> files,
    source_options options
)
    : file_(std::move(file))
    , options_(std::move(options))
    , snapshot_(std::move(published))
    , files_(std::move(files))
{
}

std::expected<std::unique_ptr<config_source>, std::vector<problem>> config_source::open(
    std::filesystem::path file,
    const std::vector<pace::io_context*>& contexts,
    source_options options
)
{
    std::vector<std::filesystem::path> files;
    auto loaded = load(file, options.extra, &files);
    if (!loaded)
    {
        return std::unexpected(std::move(loaded.error()));
    }
    pace::snapshot<edge_config> published(contexts, std::make_shared<const edge_config>(std::move(*loaded)));
    return std::unique_ptr<config_source>(
        new config_source(std::move(file), std::move(published), std::move(files), std::move(options))
    );
}

std::expected<std::unique_ptr<config_source>, std::vector<problem>> config_source::open(
    std::filesystem::path file,
    pace::runtime& workers,
    source_options options
)
{
    std::vector<pace::io_context*> contexts;
    for (std::size_t i = 0; i < workers.size(); ++i)
    {
        contexts.push_back(&workers.context(i));
    }
    return open(std::move(file), contexts, std::move(options));
}

config_source::~config_source()
{
    stop();
}

const std::filesystem::path& config_source::file() const noexcept
{
    return file_;
}

const pace::snapshot<edge_config>& config_source::snapshot() const noexcept
{
    return snapshot_;
}

std::shared_ptr<const edge_config> config_source::current() const
{
    return snapshot_.load();
}

reload_event config_source::current_event() const
{
    std::scoped_lock serial(reload_mutex_);
    return {.revision = revision(), .config = current()};
}

std::uint64_t config_source::revision() const noexcept
{
    return revision_.load();
}

std::vector<std::filesystem::path> config_source::files() const
{
    std::scoped_lock lock(mutex_);
    return files_;
}

reload_event config_source::reload()
{
    std::scoped_lock serial(reload_mutex_);
    std::vector<std::filesystem::path> files;
    auto loaded = load(file_, options_.extra, &files);
    auto previous = snapshot_.load();
    reload_event event;
    if (!loaded)
    {
        event.status = reload_status::rejected;
        event.revision = revision_.load();
        event.config = std::move(previous);
        event.problems = std::move(loaded.error());
        log::error("configuration reload rejected, revision {} stays in effect:", event.revision);
        for (const auto& item : event.problems)
        {
            log::error("  {}", describe(item));
        }
    }
    else if (previous && *previous == *loaded)
    {
        {
            std::scoped_lock lock(mutex_);
            files_ = std::move(files);
        }
        event.status = reload_status::unchanged;
        event.revision = revision_.load();
        event.config = std::move(previous);
        log::debug("configuration reloaded: unchanged (revision {})", event.revision);
    }
    else
    {
        auto next = std::make_shared<const edge_config>(std::move(*loaded));
        {
            std::scoped_lock lock(mutex_);
            files_ = files;
        }
        snapshot_.publish(next);
        event.status = reload_status::applied;
        event.revision = revision_.fetch_add(1) + 1;
        event.config = std::move(next);
        log::info("configuration revision {} published ({} file(s))", event.revision, files.size());
    }
    notify(event);
    return event;
}

void config_source::notify(const reload_event& event)
{
    std::scoped_lock lock(mutex_);
    std::erase_if(subscribers_, [](const subscription& entry) { return entry.channel.closed(); });
    for (auto& entry : subscribers_)
    {
        const auto skip = entry.valid_only ? reload_status::rejected : reload_status::unchanged;
        if (event.status != skip)
        {
            static_cast<void>(entry.channel.try_send(event));
        }
    }
}

pace::channel<reload_event> config_source::subscribe(pace::io_context& owner, std::size_t capacity, bool valid_only)
{
    pace::channel<reload_event> channel(owner, capacity, pace::overflow_policy::drop_oldest);
    std::scoped_lock lock(mutex_);
    if (stopped_)
    {
        channel.close();
        return channel;
    }
    std::erase_if(subscribers_, [](const subscription& entry) { return entry.channel.closed(); });
    subscribers_.push_back({channel, valid_only});
    return channel;
}

pace::task<std::uint64_t> config_source::wait_for_revision(std::uint64_t after)
{
    auto events = subscribe(pace::this_context(), 1); // before reading revision(): no applied reload is missed

    struct closer
    {
        pace::channel<reload_event>& channel;

        explicit closer(pace::channel<reload_event>& subscription)
            : channel(subscription)
        {
        }

        closer(const closer&) = delete;
        closer& operator=(const closer&) = delete;

        ~closer()
        {
            channel.close();
        }
    } unsubscribe{events};

    for (;;)
    {
        if (const auto now = revision(); now > after)
        {
            co_return now;
        }
        auto event = co_await events.receive();
        if (!event)
        {
            co_return revision(); // stopped
        }
    }
}

void config_source::stop()
{
    std::vector<subscription> subscribers;
    std::optional<pace::channel<int>> signal;
    {
        std::scoped_lock lock(mutex_);
        stopped_ = true;
        subscribers.swap(subscribers_);
        signal = stop_signal_;
    }
    if (signal)
    {
        signal->close();
    }
    for (auto& entry : subscribers)
    {
        entry.channel.close();
    }
}

pace::task<void> config_source::watch()
{
    auto& io = pace::this_context();
    pace::channel<int> stop_signal(io, 1);
    {
        std::scoped_lock lock(mutex_);
        if (watching_)
        {
            throw std::logic_error("config_source::watch() is already running");
        }
        if (stopped_)
        {
            co_return;
        }
        watching_ = true;
        stop_signal_ = stop_signal;
    }

    struct reset
    {
        config_source& self;

        explicit reset(config_source& source)
            : self(source)
        {
        }

        reset(const reset&) = delete;
        reset& operator=(const reset&) = delete;

        ~reset()
        {
            std::scoped_lock lock(self.mutex_);
            self.watching_ = false;
            self.stop_signal_.reset();
        }
    } on_exit{*this};

    // Every file event lands here; the loop below reloads once they stop for a debounce interval.
    pace::channel<int> dirty(io, 1, pace::overflow_policy::drop_oldest);
    std::map<std::filesystem::path, watched_path> watches;
    std::shared_ptr<pace::directory_watch> directory;
    std::shared_ptr<bool> directory_done;
    std::vector<std::filesystem::path> listed;
    const auto close_all = [&]
    {
        if (directory)
        {
            directory->close();
        }
        for (auto& [path, entry] : watches)
        {
            entry.watch->close();
        }
    };

    co_await pace::with_task_group(
        [&](pace::task_group& group) -> pace::task<void>
        {
            // The watches wanted: the main file, conf.d's own name (its creation and removal; entry changes on
            // kqueue platforms), and each drop-in. A watch whose directory is missing is retried at the next sync.
            const auto sync = [&]
            {
                // Arm before listing. Keep individual watches too, including for writers beyond kqueue's
                // per-directory file limit. The parent name watch detects creation of a missing conf.d.
                if (!directory || *directory_done)
                {
                    try
                    {
                        directory = std::make_shared<pace::directory_watch>(io, drop_in_directory(file_));
                        directory_done = std::make_shared<bool>(false);
                        (void)group.spawn(follow(directory, directory_done, dirty));
                    }
                    catch (const std::system_error& error)
                    {
                        log::debug("cannot watch drop-in directory: {}", error.what());
                    }
                }
                listed = config_files(file_);
                std::vector<std::filesystem::path> wanted = listed;
                wanted.push_back(drop_in_directory(file_));
                for (auto it = watches.begin(); it != watches.end();)
                {
                    if (*it->second.done || std::ranges::find(wanted, it->first) == wanted.end())
                    {
                        it->second.watch->close();
                        it = watches.erase(it);
                    }
                    else
                    {
                        ++it;
                    }
                }
                for (const auto& path : wanted)
                {
                    if (watches.contains(path))
                    {
                        continue;
                    }
                    std::shared_ptr<pace::file_watch> watch;
                    try
                    {
                        watch = std::make_shared<pace::file_watch>(io, path);
                    }
                    catch (const std::exception& error)
                    {
                        log::debug("cannot watch {}: {}", path.string(), error.what());
                        continue;
                    }
                    auto done = std::make_shared<bool>(false);
                    watches.emplace(path, watched_path{watch, done});
                    static_cast<void>(group.spawn(follow(watch, done, dirty)));
                }
            };

            static_cast<void>(group.spawn(
                [&]() -> pace::task<void>
                {
                    // Until stop() closes the signal.
                    while (co_await stop_signal.receive())
                    {
                    }
                    close_all();
                    dirty.close();
                    group.cancel();
                }
            ));
            static_cast<void>(group.spawn(
                [&]() -> pace::task<void>
                {
                    for (;;)
                    {
                        co_await pace::sleep_for(options_.rescan);
                        if (config_files(file_) != listed)
                        {
                            static_cast<void>(dirty.try_send(0));
                        }
                    }
                }
            ));

            sync();
            // An edit between open() and arming the watches produces no notification. Re-read the
            // watched files once, including edits that leave every filename unchanged. Send changes
            // through the regular debounce and validation path. An identical configuration should
            // neither retry a listener bind nor refresh the same certificate a second time at startup.
            {
                std::scoped_lock serial(reload_mutex_);
                std::vector<std::filesystem::path> paths;
                const auto latest = load(file_, {}, &paths);
                if (!latest || *latest != *snapshot_.load())
                {
                    static_cast<void>(dirty.try_send(0));
                }
                else
                {
                    std::scoped_lock lock(mutex_);
                    files_ = std::move(paths);
                }
            }
            for (;;)
            {
                if (!co_await dirty.receive())
                {
                    break;
                }
                // Debounce: wait until a whole interval passes without a new event (bounded, for a file that is
                // written continuously).
                for (int round = 0; round < 50; ++round)
                {
                    co_await pace::sleep_for(options_.debounce);
                    if (!dirty.try_receive())
                    {
                        break;
                    }
                }
                static_cast<void>(reload());
                sync();
            }
        }
    );
    close_all();
}
} // namespace tau::edge::config
