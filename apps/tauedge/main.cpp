#include <edge/config/config.hpp>
#include <edge/core/log.hpp>
#include <edge/core/version.hpp>

#include <pace/runtime/run.hpp>
#include <pace/runtime/signal.hpp>

#include <cstdio>
#include <filesystem>
#include <optional>
#include <print>
#include <span>
#include <string_view>

namespace
{
namespace config = tau::edge::config;
namespace log = tau::edge::log;

constexpr std::string_view usage = R"(usage:
  tauedge run -c <file>            run a node
  tauedge check -c <file> [--dump] validate a configuration (--dump prints the normalized TOML)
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

void print_problems(const std::filesystem::path& file, const std::vector<config::problem>& problems)
{
    for (const auto& problem : problems)
    {
        if (problem.path.empty())
        {
            std::println(stderr, "{}: {}", file.string(), problem.message);
        }
        else
        {
            std::println(stderr, "{}: {}: {}", file.string(), problem.path, problem.message);
        }
    }
}

std::optional<config::edge_config> load_config(const std::filesystem::path& file)
{
    auto loaded = config::load(file);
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
    std::println("{}: ok ({} inbound{})", opts.config_file->string(), loaded->inbound.size(),
                 loaded->inbound.size() == 1 ? "" : "s");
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

int run(const options& opts)
{
    const auto file = *opts.config_file;
    auto loaded = load_config(file);
    if (!loaded)
    {
        return 1;
    }
    apply_log_level(*loaded);
    log::info("tauedge {} node \"{}\" starting with {} inbound(s)", tau::edge::version, loaded->node.id,
              loaded->inbound.size());

    return pace::run([&]() -> pace::task<int> {
        using pace::process_signal;
        for (;;)
        {
            const auto signal = co_await pace::wait_for_signal(
                {process_signal::hangup, process_signal::interrupt, process_signal::terminate});
            if (signal != process_signal::hangup)
            {
                log::info("received {}, stopping", pace::signal_name(signal));
                co_return 0;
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
            *loaded = std::move(*reloaded);
            apply_log_level(*loaded);
            log::info("configuration reloaded: {} inbound(s)", loaded->inbound.size());
        }
    });
}
} // namespace

int main(int argc, char** argv)
{
    const std::span<char*> arguments(argv + 1, static_cast<std::size_t>(argc > 0 ? argc - 1 : 0));
    if (!arguments.empty() && (std::string_view(arguments.front()) == "--version" ||
                               std::string_view(arguments.front()) == "-V"))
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
