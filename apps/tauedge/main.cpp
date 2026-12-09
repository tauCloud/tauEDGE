#include <pace/runtime.hpp>

#include <cstdio>
#include <filesystem>
#include <optional>
#include <print>
#include <span>
#include <string_view>

#include <edge/config/config.hpp>
#include <edge/core/log.hpp>
#include <edge/core/version.hpp>
#include <edge/node/tun_client.hpp>

namespace
{
namespace config = tau::edge::config;
namespace log = tau::edge::log;
namespace node = tau::edge::node;

constexpr std::string_view usage = R"(usage:
  tauedge run -c <file>            run a node
  tauedge check -c <file> [--dump] validate a configuration with its conf.d/*.toml drop-ins (--dump prints the
                                   merged configuration as TOML)
  tauedge --version
)";

struct options
{
    std::string_view command;
    std::optional<std::filesystem::path> config_file;
    bool dump = false;
};

std::optional<options> parse_arguments(std::span<char*> arguments)
{
    if (arguments.empty())
    {
        return std::nullopt;
    }
    options result{.command = arguments.front()};
    for (std::size_t i = 1; i < arguments.size(); ++i)
    {
        const std::string_view argument = arguments[i];
        if ((argument == "-c" || argument == "--config") && i + 1 < arguments.size())
        {
            result.config_file = arguments[++i];
        }
        else if (argument == "--dump" && result.command == "check")
        {
            result.dump = true;
        }
        else
        {
            std::println(stderr, "unknown argument: {}", argument);
            return std::nullopt;
        }
    }
    return result;
}

/// Prints each problem as "file: path: message"; the file is the one the problem is in (the main file or a conf.d
/// drop-in), `file` when the problem names none.
void print_problems(const std::filesystem::path& file, const std::vector<config::problem>& problems)
{
    for (const auto& problem : problems)
    {
        const auto where = problem.file.empty() ? file.string() : problem.file;
        if (problem.path.empty())
        {
            std::println(stderr, "{}: {}", where, problem.message);
        }
        else
        {
            std::println(stderr, "{}: {}: {}", where, problem.path, problem.message);
        }
    }
}

/// Loads and validates the file and its conf.d drop-ins, then checks what this platform can run (node::check(): a
/// TUN device needs an address, policy routing is Linux-only, ...).
std::optional<config::edge_config> load_config(const std::filesystem::path& file)
{
    auto loaded = config::load(file, node::check);
    if (!loaded)
    {
        print_problems(file, loaded.error());
        return std::nullopt;
    }
    return std::move(*loaded);
}

int check(const options& opts)
{
    const auto loaded = load_config(*opts.config_file);
    if (!loaded)
    {
        return 1;
    }
    if (opts.dump)
    {
        auto text = config::to_toml(*loaded);
        if (!text)
        {
            std::println(stderr, "cannot serialize configuration: {}", text.error());
            return 1;
        }
        std::print("{}", *text);
        return 0;
    }
    const auto files = config::config_files(*opts.config_file);
    const auto outbounds = config::outbound_tags(*loaded).size();
    std::println(
        "{}: ok ({} inbound{}, {} outbound{}, {} file{})",
        opts.config_file->string(),
        loaded->inbound.size(),
        loaded->inbound.size() == 1 ? "" : "s",
        outbounds,
        outbounds == 1 ? "" : "s",
        files.size(),
        files.size() == 1 ? "" : "s"
    );
    return 0;
}

void apply_log_level(const config::edge_config& configuration)
{
    log::level level = log::level::info;
    if (!log::parse_level(configuration.log.level, level))
    {
        level = log::level::info; // validate() already rejects unknown levels
    }
    log::set_level(level);
}

/// Returns at SIGINT or SIGTERM (Ctrl-C, closing the console on Windows). SIGHUP reloads the configuration, of which
/// only the log level applies to a running node.
pace::task<void> wait_for_stop(const std::filesystem::path& file, config::edge_config& loaded)
{
    using pace::process_signal;
    pace::signal_set signals(
        pace::this_context(),
        {process_signal::hangup, process_signal::interrupt, process_signal::terminate}
    );
    for (;;)
    {
        const auto signal = co_await signals.wait();
        if (signal != process_signal::hangup)
        {
            log::info("received {}, stopping", pace::to_string(signal));
            co_return;
        }
        log::info("received SIGHUP, reloading {}", file.string());
        auto reloaded = config::load(file);
        if (!reloaded)
        {
            for (const auto& problem : reloaded.error())
            {
                log::error("reload rejected: {} {}", problem.path, problem.message);
            }
            continue;
        }
        loaded = std::move(*reloaded);
        apply_log_level(loaded);
        log::info("configuration reloaded: {} inbound(s); TUN settings apply at the next start", loaded.inbound.size());
    }
}

/// Context 0 of the runtime: the TUN client until a stop signal or a fatal error, then the runtime's stop.
pace::task<void> serve_tun(
    node::tun_client& client,
    pace::runtime& workers,
    const std::filesystem::path& file,
    config::edge_config& loaded,
    int& status
)
{
    try
    {
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> pace::task<void>
            {
                (void)group.spawn(client.run(workers)); // a fatal device error cancels the signal wait below
                co_await wait_for_stop(file, loaded);
                client.stop();
            }
        );
    }
    catch (const std::exception& error)
    {
        log::error("TUN client failed: {}", error.what());
        status = 1;
    }
    workers.stop();
}

int run_tun(const std::filesystem::path& file, config::edge_config& loaded)
{
    auto client = node::tun_client::create(loaded);
    if (!client)
    {
        log::error("{}", client.error());
        return 1;
    }
    int status = 0;
    {
        pace::runtime workers((*client)->workers());
        workers.context(0).spawn(serve_tun(**client, workers, file, loaded, status));
        workers.run_on_current_thread();
        client->reset(); // closes the device, removing its routes and DNS settings, while the contexts exist
    }
    log::info("tauedge stopped");
    return status;
}

int run(const options& opts)
{
    const auto file = *opts.config_file;
    auto loaded = load_config(file);
    if (!loaded)
    {
        return 1;
    }
    apply_log_level(*loaded);
    log::info(
        "tauedge {} node \"{}\" starting with {} inbound(s)",
        tau::edge::version,
        loaded->node.id,
        loaded->inbound.size()
    );
    if (node::find_tun_inbound(*loaded))
    {
        return run_tun(file, *loaded);
    }
    log::warn(
        "no inbound of this configuration runs in this build yet (only type = \"tun\" does); idle until "
        "stopped"
    );
    return pace::run(
        [&]() -> pace::task<int>
        {
            co_await wait_for_stop(file, *loaded);
            co_return 0;
        }
    );
}
} // namespace

int main(int argc, char** argv)
{
    const std::span<char*> arguments(argv + 1, static_cast<std::size_t>(argc > 0 ? argc - 1 : 0));
    if (!arguments.empty()
        && (std::string_view(arguments.front()) == "--version" || std::string_view(arguments.front()) == "-V"))
    {
        std::println("tauedge {}", tau::edge::version);
        return 0;
    }
    const auto opts = parse_arguments(arguments);
    if (!opts || (opts->command != "run" && opts->command != "check") || !opts->config_file)
    {
        std::print(stderr, "{}", usage);
        return 2;
    }
    try
    {
        return opts->command == "check" ? check(*opts) : run(*opts);
    }
    catch (const std::exception& error)
    {
        log::error("fatal: {}", error.what());
        return 1;
    }
}
