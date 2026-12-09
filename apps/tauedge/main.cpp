#include <pace/crypto/primitives.hpp>
#include <pace/runtime.hpp>

#include <array>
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

#include <edge/config/config.hpp>
#include <edge/config/reload.hpp>
#include <edge/core/log.hpp>
#include <edge/core/version.hpp>
#include <edge/node/node.hpp>
#include <tau/proxy/reality/reality.hpp>
#include <tau/proxy/uuid.hpp>

namespace
{
namespace config = tau::edge::config;
namespace log = tau::edge::log;
namespace node = tau::edge::node;

constexpr std::string_view usage = R"(usage:
  tauedge run -c <file>            run a node
  tauedge check -c <file> [--dump] validate a configuration with its conf.d/*.toml drop-ins (--dump prints the
                                   merged configuration as TOML)
  tauedge generate reality-keypair a REALITY X25519 key pair and a short id (the server's reality.private_key and
                                   short_id; clients configure the public key)
  tauedge generate uuid            a random UUID (a vless user id)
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
                (void)group.spawn(running.run(workers)); // a failure cancels the signal wait below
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
        "tauedge {} node \"{}\" starting with {} inbound(s)",
        tau::edge::version,
        loaded->node.id,
        loaded->inbound.size()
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
    log::info("tauedge stopped");
    return status;
}
} // namespace

/// `tauedge generate <what>`: key material for configurations, printed to stdout.
int generate(std::string_view what)
{
    if (what == "reality-keypair")
    {
        tau::proxy::reality::x25519_key key{};
        pace::crypto::random_bytes(key);
        // Clamped as X25519 does anyway (RFC 7748), and as Xray's x25519 command prints it.
        key[0] &= std::byte{248};
        key[31] &= std::byte{127};
        key[31] |= std::byte{64};
        std::array<std::byte, 8> short_id{};
        pace::crypto::random_bytes(short_id);
        std::string hex;
        for (const auto value : short_id)
        {
            hex += std::format("{:02x}", std::to_integer<unsigned>(value));
        }
        std::println("PrivateKey: {}", tau::proxy::reality::format_key(key));
        std::println("PublicKey: {}", tau::proxy::reality::format_key(tau::proxy::reality::public_key_of(key)));
        std::println("ShortId: {}", hex);
        return 0;
    }
    if (what == "uuid")
    {
        tau::proxy::uuid id;
        pace::crypto::random_bytes(std::as_writable_bytes(std::span(id.bytes)));
        id.bytes[6] = static_cast<std::uint8_t>((id.bytes[6] & 0x0f) | 0x40); // version 4
        id.bytes[8] = static_cast<std::uint8_t>((id.bytes[8] & 0x3f) | 0x80); // RFC 4122 variant
        std::println("{}", id.to_string());
        return 0;
    }
    std::print(stderr, "{}", usage);
    return 2;
}

int main(int argc, char** argv)
{
    const std::span<char*> arguments(argv + 1, static_cast<std::size_t>(argc > 0 ? argc - 1 : 0));
    if (!arguments.empty()
        && (std::string_view(arguments.front()) == "--version" || std::string_view(arguments.front()) == "-V"))
    {
        std::println("tauedge {}", tau::edge::version);
        return 0;
    }
    if (arguments.size() == 2 && std::string_view(arguments.front()) == "generate")
    {
        return generate(arguments[1]);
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
