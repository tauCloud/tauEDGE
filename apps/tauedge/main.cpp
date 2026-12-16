#include <pace/crypto/primitives.hpp>
#include <pace/runtime.hpp>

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
#ifndef TAUEDGE_GATEWAY_ONLY
#include "enroll.hpp"
#include "vnet.hpp"

#include <edge/backend/json.hpp>
#include <edge/node/wireguard.hpp>
#include <glaze/base64/base64.hpp>
#include <tau/proxy/reality/reality.hpp>
#include <tau/proxy/uuid.hpp>
#include <tau/vpn/wireguard.hpp>
#endif

#ifndef TAUEDGE_GATEWAY_ONLY
namespace tau::edge::cli
{
struct address_entry
{
    std::string account_id;
    std::string device_id;
    std::vector<std::string> address;
    std::vector<std::string> subnets;
    std::optional<std::string> exit_via;
    std::vector<std::string> exit_routes;
    std::optional<std::string> egress_tag{};
    std::vector<std::string> node_routes{};
};
} // namespace tau::edge::cli
#endif

namespace
{
namespace config = tau::edge::config;
namespace log = tau::edge::log;
namespace node = tau::edge::node;

constexpr std::string_view usage =
    R"(usage:
  tauedge run -c <file>            run a node
  tauedge migrate-backend -c <current> --to <next> [--ack-seq N] [--dry-run]
                                   rotate the token or move an offline ledger to a reconciled backend URL
  tauedge archive -c <file> --period N --output <new-file>
                                   export and remove a settled, closed billing period while offline
  tauedge restore -c <file> --input <archive-file> [--dry-run]
                                   restore a period to its original offline ledger or preview without writing
  tauedge check -c <file> [--dump] validate a configuration with its conf.d/*.toml drop-ins (--dump prints the
                                   merged configuration as TOML)
)"
#ifndef TAUEDGE_GATEWAY_ONLY
    R"(  tauedge enroll <action> <settings.json>  device registration and sing-box profiles (run tauedge enroll for actions)
  tauedge vnet serve|join <settings.json>  dynamic account-scoped IP network over TLS
  tauedge check -c <file> --addresses   show the WireGuard address plan as JSON
  tauedge leases -c <file> [--init]  refresh offline WireGuard leases, or create a new file with --init
  tauedge generate reality-keypair a REALITY X25519 key pair and a short id (the server's reality.private_key and
                                   short_id; clients configure the public key)
  tauedge generate uuid            a random UUID (a vless user id)
  tauedge generate wireguard-keypair   a WireGuard private key and its public key in Base64
)"
#endif
    R"(  tauedge --version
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
    if (
        result.command != "run" && result.command != "check" && result.command != "archive"
        && result.command != "restore" && result.command != "migrate-backend"
#ifndef TAUEDGE_GATEWAY_ONLY
        && result.command != "leases"
#endif
    )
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
#ifndef TAUEDGE_GATEWAY_ONLY
        else if (argument == "--addresses" && result.command == "check" && !result.dump && !result.addresses)
        {
            result.addresses = true;
        }
        else if (result.command == "leases" && argument == "--init" && !result.initialize_leases)
        {
            result.initialize_leases = true;
        }
#endif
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
#ifndef TAUEDGE_GATEWAY_ONLY
    if (opts.addresses)
    {
        using tau::edge::cli::address_entry;
        std::vector<address_entry> entries;
        for (const auto& device : node::wireguard_devices(*loaded))
        {
            auto& row = entries.emplace_back(address_entry{device.account, device.id, {}, {}, device.exit_via, {}});
            row.egress_tag = loaded->wireguard->peers[entries.size() - 1].egress_tag;
            for (const auto& route : device.node_routes)
            {
                row.node_routes.push_back(route.to_string());
            }
            for (const auto& route : device.exit_routes)
            {
                row.exit_routes.push_back(route.to_string());
            }
            for (const auto& address : device.addresses)
            {
                row.address.push_back(address.to_string());
            }
            for (const auto& subnet : device.subnets)
            {
                row.subnets.push_back(subnet.to_string());
            }
        }
        auto text = glz::write<tau::edge::backend::json_options{}>(entries);
        if (!text)
        {
            std::println(stderr, "cannot serialize WireGuard address plan");
            return 1;
        }
        std::println("{}", *text);
        return 0;
    }
#endif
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
        "tauedge {} node \"{}\" starting with {} inbound(s), services [{}]",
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
    log::info("tauedge stopped");
    return status;
}
} // namespace

#ifndef TAUEDGE_GATEWAY_ONLY
/// `tauedge generate <what>`: key material for configurations, printed to stdout.
int generate(std::string_view what)
{
    if (what == "wireguard-keypair")
    {
        tau::vpn::wireguard::key secret{};
        pace::crypto::random_bytes(secret);
        secret[0] &= std::byte{248};
        secret[31] &= std::byte{127};
        secret[31] |= std::byte{64};
        const auto encode = [](const auto& bytes)
        { return glz::write_base64({reinterpret_cast<const char*>(bytes.data()), bytes.size()}); };
        std::println("PrivateKey: {}", encode(secret));
        std::println("PublicKey: {}", encode(tau::vpn::wireguard::public_key(secret)));
        pace::crypto::erase(secret);
        return 0;
    }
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

#endif
int main(int argc, char** argv)
{
    const std::span<char*> arguments(argv + 1, static_cast<std::size_t>(argc > 0 ? argc - 1 : 0));
    if (!arguments.empty()
        && (std::string_view(arguments.front()) == "--version" || std::string_view(arguments.front()) == "-V"))
    {
        std::println("tauedge {}", tau::edge::version);
        return 0;
    }
#ifndef TAUEDGE_GATEWAY_ONLY
    if (arguments.size() == 2 && std::string_view(arguments.front()) == "generate")
    {
        return generate(arguments[1]);
    }
    if (!arguments.empty() && std::string_view(arguments.front()) == "vnet")
    {
        try
        {
            return tau::edge::cli::vnet(arguments.subspan(1));
        }
        catch (const std::exception& error)
        {
            std::println(stderr, "vnet: {}", error.what());
            return 1;
        }
    }
    if (!arguments.empty() && std::string_view(arguments.front()) == "enroll")
    {
        try
        {
            return tau::edge::cli::enroll(arguments.subspan(1));
        }
        catch (const std::exception& error)
        {
            std::println(stderr, "enrollment: {}", error.what());
            return 1;
        }
    }
#endif
    const auto opts = parse_arguments(arguments);
    if (!opts || !opts->config_file)
    {
        std::print(stderr, "{}", usage);
        return 2;
    }
    try
    {
#ifndef TAUEDGE_GATEWAY_ONLY
        if (opts->command == "leases")
        {
            const auto loaded = config::load(*opts->config_file);
            if (!loaded)
            {
                print_problems(*opts->config_file, loaded.error());
                return 1;
            }
            const auto count = node::update_wireguard_leases(*loaded, opts->initialize_leases);
            std::println("Saved {} automatic WireGuard lease(s)", count);
            return 0;
        }
#endif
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
