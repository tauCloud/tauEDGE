#include <pace/crypto/primitives.hpp>
#include <pace/runtime.hpp>
#include <pace/runtime/base64.hpp>
#include "command.hpp"

#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <format>
#include <memory>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <edge/backend/client.hpp>
#include <edge/backend/ledger.hpp>
#include <edge/config/config.hpp>
#include <edge/config/reload.hpp>
#include <edge/core/log.hpp>
#include <edge/core/version.hpp>
#include <edge/node/node.hpp>

namespace
{
namespace config = tau::edge::config;
namespace log = tau::edge::log;
namespace node = tau::edge::node;

constexpr std::string_view usage =
    R"(usage:
  )" TAU_COMMAND R"( run -c <file>            run a node
  )" TAU_COMMAND R"( cluster check|serve|sync|watch|status|members -c <cluster.toml>
  )" TAU_COMMAND R"( mesh check|serve -c <mesh.toml>
  )" TAU_COMMAND R"( mesh maintain -c <adapter.toml> --pid N
  )" TAU_COMMAND R"( mesh status|discover|monitor|publish|withdraw|write|invalidate -c <adapter.toml>
                                   [--route ID] [--since HASH] [--version N] [--until UNIX_TIME]
  )" TAU_COMMAND R"( migrate-backend -c <current> --to <next> [--ack-seq N] [--dry-run]
                                   rotate the token or move an offline ledger to a reconciled backend URL
  )" TAU_COMMAND R"( archive -c <file> --period N --output <new-file>
                                   export and remove a settled, closed billing period while offline
  )" TAU_COMMAND R"( restore -c <file> --input <archive-file> [--dry-run]
                                   restore a period to its original offline ledger or preview without writing
  )" TAU_COMMAND
    R"( check -c <file> [--dump] validate a configuration with its conf.d/*.toml drop-ins (--dump prints the
                                   merged configuration as TOML)
)"
    R"(  )" TAU_COMMAND R"( --features                print the services compiled into this executable
  )" TAU_COMMAND R"( --version
)";

struct options
{
    std::string_view command;
    std::optional<std::filesystem::path> config_file;
    bool dump = false;
    bool addresses = false;
    bool initialize_leases = false;
    bool dry_run = false;
    std::optional<std::uint64_t> period;
    std::optional<std::uint64_t> ack_seq;
    std::optional<std::filesystem::path> destination;
    std::optional<std::filesystem::path> output;
    std::optional<std::filesystem::path> input;
};

std::optional<options> parse_arguments(std::span<char*> arguments)
{
    if (arguments.empty())
    {
        return std::nullopt;
    }
    options result{.command = arguments.front()};
    if (result.command != "run" && result.command != "check" && result.command != "archive"
        && result.command != "restore" && result.command != "migrate-backend")
    {
        return std::nullopt;
    }
    for (std::size_t i = 1; i < arguments.size(); ++i)
    {
        const std::string_view argument = arguments[i];
        if ((argument == "-c" || argument == "--config") && !result.config_file && i + 1 < arguments.size())
        {
            result.config_file = arguments[++i];
        }
        else if (argument == "--dump" && result.command == "check" && !result.addresses && !result.dump)
        {
            result.dump = true;
        }
        else if (
            result.command == "migrate-backend" && i + 1 < arguments.size() && argument == "--to" && !result.destination
        )
        {
            result.destination = arguments[++i];
        }
        else if (
            i + 1 < arguments.size()
            && ((result.command == "archive" && argument == "--period" && !result.period)
                || (result.command == "migrate-backend" && argument == "--ack-seq" && !result.ack_seq))
        )
        {
            const std::string_view text = arguments[++i];
            std::uint64_t value{};
            const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
            if (error != std::errc{} || end != text.data() + text.size())
            {
                return std::nullopt;
            }
            (result.command == "archive" ? result.period : result.ack_seq) = value;
        }
        else if (result.command == "archive" && i + 1 < arguments.size() && argument == "--output" && !result.output)
        {
            result.output = arguments[++i];
        }
        else if (result.command == "restore" && i + 1 < arguments.size() && argument == "--input" && !result.input)
        {
            result.input = arguments[++i];
        }
        else if (
            (result.command == "restore" || result.command == "migrate-backend") && argument == "--dry-run"
            && !result.dry_run
        )
        {
            result.dry_run = true;
        }
        else
        {
            std::println(stderr, "unknown argument: {}", argument);
            return std::nullopt;
        }
    }
    if ((result.command == "archive" && (!result.period || !result.output || result.output->empty()))
        || (result.command == "migrate-backend" && (!result.destination || result.destination->empty()))
        || (result.command == "restore" && (!result.input || result.input->empty())))
    {
        return std::nullopt;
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
std::optional<config::edge_config> load_config(
    const std::filesystem::path& file,
    std::vector<std::filesystem::path>* files = nullptr
)
{
    auto loaded = config::load(file, node::check, files);
    if (!loaded)
    {
        print_problems(file, loaded.error());
        return std::nullopt;
    }
    return std::move(*loaded);
}

std::string service_names(const config::edge_config& configuration)
{
    std::string names;
    for (const auto& service : config::effective_services(configuration))
    {
        names += names.empty() ? service : ", " + service;
    }
    return names;
}

int maintain_ledger(const options& opts)
{
    // Archive and restore only need the ledger binding. Migration also checks the new transport.
    const auto loaded = config::load(*opts.config_file);
    if (!loaded)
    {
        print_problems(*opts.config_file, loaded.error());
        return 1;
    }
    if (!loaded->accounting)
    {
        std::println(stderr, "{} requires [accounting]", opts.command);
        return 1;
    }
    if (opts.command == "migrate-backend")
    {
        const auto next = config::load(*opts.destination);
        if (!next)
        {
            print_problems(*opts.destination, next.error());
            return 1;
        }
        const auto result = tau::edge::backend::migrate_backend(*loaded, *next, opts.ack_seq, opts.dry_run);
        std::println(
            "Backend migration {} (acknowledged_seq={}, pending_seq={}, records={}, cached_policy={})",
            opts.dry_run ? "preview" : "complete",
            result.acknowledged_seq,
            result.pending_seq,
            result.records,
            result.cached_policy
        );
        return 0;
    }
    const auto& backend = loaded->backend;
    const auto url = backend && backend->enabled ? std::string_view(backend->url) : std::string_view{};
    if (opts.command == "restore")
    {
        if (opts.dry_run)
        {
            const auto preview = tau::edge::backend::ledger::preview_restore(
                loaded->accounting->state_file,
                loaded->node.id,
                url,
                *opts.input
            );
            std::println(
                "restore preview: period {}, {} record{}, {} bytes after restore",
                preview.period,
                preview.records,
                preview.records == 1 ? "" : "s",
                preview.file_bytes
            );
            return 0;
        }
        const auto restored = tau::edge::backend::ledger::restore_period(
            loaded->accounting->state_file,
            loaded->node.id,
            url,
            *opts.input
        );
        std::println("Restored {} record(s) from {}", restored, opts.input->string());
        return 0;
    }
    const auto rows = tau::edge::backend::ledger::archive_period(
        loaded->accounting->state_file,
        loaded->node.id,
        url,
        *opts.period,
        *opts.output
    );
    std::println("Archived {} record(s) from period {} to {}", rows, *opts.period, opts.output->string());
    return 0;
}

int check(const options& opts)
{
    std::vector<std::filesystem::path> files;
    const auto loaded = load_config(*opts.config_file, &files);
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
    const auto outbounds = config::outbound_tags(*loaded).size();
    std::println(
        "{}: ok ({} inbound{}, {} outbound{}, {} file{}, services [{}])",
        opts.config_file->string(),
        loaded->inbound.size(),
        loaded->inbound.size() == 1 ? "" : "s",
        outbounds,
        outbounds == 1 ? "" : "s",
        files.size(),
        files.size() == 1 ? "" : "s",
        service_names(*loaded)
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

/// Returns at SIGINT or SIGTERM (Ctrl-C, closing the console on Windows). SIGHUP reloads the configuration (Windows
/// has none: saving the files reloads it there, as everywhere).
pace::task<void> wait_for_stop(config::config_source& source)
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
        log::info("received SIGHUP, reloading {}", source.file().string());
        (void)source.reload(); // logs the outcome; the node applies it through follow()
    }
}

/// Watches the configuration files; a failure only ends the watching (SIGHUP still reloads).
pace::task<void> watch_files(config::config_source& source)
{
    try
    {
        co_await source.watch();
    }
    catch (const std::system_error& error)
    {
        if (error.code() != std::errc::operation_canceled)
        {
            log::warn("watching {} failed, reload with SIGHUP: {}", source.file().string(), error.what());
        }
    }
    catch (const std::exception& error)
    {
        log::warn("watching {} failed, reload with SIGHUP: {}", source.file().string(), error.what());
    }
}

/// Context 0 of the runtime: the node, reloads and the stop signal; then the runtime's stop.
pace::task<void> serve(node::edge_node& running, config::config_source& source, pace::runtime& workers, int& status)
{
    try
    {
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> pace::task<void>
            {
                // The files may have changed since the node was built from them.
                (void)co_await running.apply(source.current());
                (void)group.spawn(running.run(workers, &source)); // a failure cancels the signal wait below
                (void)group.spawn(running.follow(source));
                (void)group.spawn(watch_files(source));
                co_await wait_for_stop(source);
                running.stop();
                source.stop();
            }
        );
    }
    catch (const std::exception& error)
    {
        log::error("node failed: {}", error.what());
        status = 1;
    }
    source.stop();
    workers.stop();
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
        TAU_COMMAND " {} node \"{}\" starting with {} inbound(s), services [{}]",
        tau::edge::version,
        loaded->node.id,
        loaded->inbound.size(),
        service_names(*loaded)
    );
    auto created = node::edge_node::create(std::make_shared<const config::edge_config>(std::move(*loaded)));
    if (!created)
    {
        log::error("{}", created.error());
        return 1;
    }
    int status = 0;
    {
        pace::runtime workers((*created)->workers());
        auto source = config::config_source::open(file, workers, config::source_options{.extra = node::check});
        if (!source)
        {
            print_problems(file, source.error());
            return 1;
        }
        workers.context(0).spawn(serve(**created, **source, workers, status));
        workers.run_on_current_thread();
        created->reset(); // closes the TUN device, removing its routes and DNS settings, while the contexts exist
    }
    log::info(TAU_COMMAND " stopped");
    return status;
}
} // namespace

int tau_node_main(int argc, char** argv)
{
    const std::span<char*> arguments(argv + 1, static_cast<std::size_t>(argc > 0 ? argc - 1 : 0));
    if (arguments.size() == 1 && std::string_view(arguments.front()) == "--help")
    {
        std::print("{}", usage);
        return 0;
    }
    if (!arguments.empty()
        && (std::string_view(arguments.front()) == "--version" || std::string_view(arguments.front()) == "-V"))
    {
        std::println(TAU_COMMAND " {}", tau::edge::version);
        return 0;
    }
    if (arguments.size() == 1 && std::string_view(arguments.front()) == "--features")
    {
        std::println(
            TAU_COMMAND " gateway"
#if defined(TAU_GATEWAY_TIDE)
                        " anytls-outbound vless-tls-outbound vision reality-client hysteria2-outbound"
#endif
        );
        return 0;
    }
    const auto opts = parse_arguments(arguments);
    if (!opts || !opts->config_file)
    {
        std::print(stderr, "{}", usage);
        return 2;
    }
    try
    {
        if (opts->command == "archive" || opts->command == "restore" || opts->command == "migrate-backend")
        {
            return maintain_ledger(*opts);
        }
        return opts->command == "check" ? check(*opts) : run(*opts);
    }
    catch (const std::exception& error)
    {
        log::error("fatal: {}", error.what());
        return 1;
    }
}
