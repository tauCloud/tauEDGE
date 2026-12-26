#include "node.hpp"

#include <algorithm>
#include <exception>
#include <format>
#include <optional>
#include <system_error>
#include <thread>
#include <utility>

#include <edge/core/log.hpp>
#include <edge/core/version.hpp>
#include <edge/node/pipeline.hpp>

namespace tau::edge::mobile
{
namespace
{
std::int64_t steady_now_ms() noexcept
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

failure make_failure(error_code code, std::string message)
{
    return failure{code, std::move(message)};
}

// One engine per attached descriptor. Each session waits for the one before it to finish, so a replaced
// descriptor is released from the context before the next is awaited (the numbers may be the same).
pace::task<void> engine_session(
    engine_context& context,
    std::shared_ptr<tau::tun::device> device,
    pace::cancellation_token token,
    std::optional<pace::channel<int>> previous,
    pace::channel<int> done
)
{
    try
    {
        if (previous)
        {
            static_cast<void>(co_await previous->receive()); // ends when the previous session closes it
        }
        if (!token.cancelled())
        {
            co_await pace::with_cancellation(token, [&context, &device]() { return run_tun_engine(context, *device); });
        }
    }
    catch (const std::system_error& error)
    {
        if (error.code() != std::errc::operation_canceled)
        {
            log::error("TUN engine stopped: {}", error.what());
        }
    }
    catch (const std::exception& error)
    {
        log::error("TUN engine stopped: {}", error.what());
    }
#ifndef _WIN32
    context.io.release_socket(device->wait_handle());
#endif
    context.counters.tcp_connections.store(0, std::memory_order_relaxed);
    context.counters.udp_sessions.store(0, std::memory_order_relaxed);
    done.close();
}

void apply_log_level(const config::edge_config& configuration)
{
    log::level level = log::level::info;
    if (log::parse_level(configuration.log.level, level))
    {
        log::set_level(level);
    }
}
} // namespace

tau::tun::stack_config make_stack_config(const limits& value)
{
    tau::tun::stack_config stack;
    stack.tcp.max_connections = value.max_tcp_connections;
    stack.tcp.send_buffer = value.tcp_send_buffer;
    stack.tcp.receive_buffer = value.tcp_receive_buffer;
    stack.udp.max_sessions = value.max_udp_sessions;
    stack.max_reassembly_bytes = value.max_reassembly_bytes;
    return stack;
}

struct node::runtime
{
    runtime(
        const config::edge_config& configuration,
        const limits& memory,
        protect_function protect,
        engine_counters& counters
    )
        : context{io, configuration, make_stack_config(memory), std::move(protect), counters, {}}
    {
    }

    /// Runtime thread only: replace the running engine with one for `device` (null: none).
    void replace_engine(std::shared_ptr<tau::tun::device> device)
    {
        engine_cancel.request_cancellation();
        engine_cancel = pace::cancellation_source();
        if (!device)
        {
            return;
        }
        pace::channel<int> done(io, 1);
        io.spawn(engine_session(context, std::move(device), engine_cancel.token(), last_done, done));
        last_done = std::move(done);
    }

    pace::io_context io;
    engine_context context;
    pace::cancellation_source engine_cancel;     ///< Runtime thread only.
    std::optional<pace::channel<int>> last_done; ///< Runtime thread only.
    std::thread thread;
};

node::node(config::edge_config configuration)
    : config_(std::move(configuration))
{
}

node::~node()
{
    static_cast<void>(stop());
}

result<std::unique_ptr<node>> node::create(std::string_view toml)
{
    auto parsed = config::parse(toml);
    std::vector<config::problem> problems;
    if (!parsed)
    {
        problems = std::move(parsed.error());
    }
    else
    {
        problems = config::validate(*parsed);
        const auto& services = parsed->node.services;
        if (services && std::ranges::find(*services, "tun") == services->end())
        {
            problems.push_back({"node.services", "libtauedge needs the tun service"});
        }
        if ((services && std::ranges::find(*services, "gateway") != services->end())
            || std::ranges::any_of(parsed->inbound, config::is_gateway_inbound))
        {
            problems.push_back({"node.services", "gateway listeners require the tauedge executable"});
        }
        if (
#ifdef TAU_PORT_CONFIG
            parsed->tunnel ||
#endif
            (services && std::ranges::find(*services, "tunnel") != services->end())
        )
        {
            problems.push_back({"tunnel", "reverse tunnels require the tauedge executable"});
        }
        if (parsed->management || parsed->wireguard || parsed->ikev2
            || (services
                && (std::ranges::find(*services, "vpn") != services->end()
                    || std::ranges::find(*services, "vnet") != services->end())))
        {
            problems.push_back({"node.services", "management, VPN and VNet services require the tauedge executable"});
        }
        if (parsed->account || parsed->accounting || (parsed->backend && parsed->backend->enabled))
        {
            problems.push_back(
                {"accounting", "account limits and backend synchronization require the tauedge executable"}
            );
        }
        if (problems.empty())
        {
            problems = tau::edge::node::check_pipeline(*parsed);
        }
    }
    if (!problems.empty())
    {
        std::string message;
        for (const auto& problem : problems)
        {
            if (!message.empty())
            {
                message += '\n';
            }
            message += problem.path.empty() ? problem.message : std::format("{}: {}", problem.path, problem.message);
        }
        return std::unexpected(make_failure(error_code::invalid_config, std::move(message)));
    }
    return std::unique_ptr<node>(new node(std::move(*parsed)));
}

void node::join_runtime()
{
    if (!runtime_)
    {
        return;
    }
    runtime_->io.stop();
    runtime_->thread.join();
    runtime_.reset(); // destroys the context and what it still owns: sessions hold their devices
    started_at_ms_.store(0, std::memory_order_relaxed);
}

result<> node::start()
{
    std::unique_lock lock(mutex_);
    if (runtime_ && running_.load(std::memory_order_acquire))
    {
        return std::unexpected(make_failure(error_code::invalid_state, "the node is already running"));
    }
    join_runtime(); // a runtime that ended on an error
    apply_log_level(config_);
    try
    {
        auto created = std::make_unique<runtime>(config_, limits_, protect_, counters_);
        if (device_)
        {
            created->io.post([state = created.get(), device = device_]() mutable
                             { state->replace_engine(std::move(device)); });
        }
        running_.store(true, std::memory_order_release);
        started_at_ms_.store(steady_now_ms(), std::memory_order_relaxed);
        created->thread = std::thread(
            [this, state = created.get()]
            {
                try
                {
                    state->io.run();
                }
                catch (const std::exception& error)
                {
                    log::error("node runtime stopped: {}", error.what());
                }
                running_.store(false, std::memory_order_release);
            }
        );
        runtime_ = std::move(created);
    }
    catch (const std::system_error& error)
    {
        running_.store(false, std::memory_order_release);
        started_at_ms_.store(0, std::memory_order_relaxed);
        return std::unexpected(make_failure(error_code::system, error.what()));
    }
    lock.unlock(); // a log callback may look at the statistics
    log::info("tauedge {} node \"{}\" started", tau::edge::version, config_.node.id);
    return {};
}

result<> node::stop()
{
    std::unique_lock lock(mutex_);
    if (!runtime_)
    {
        return {};
    }
    if (runtime_->thread.get_id() == std::this_thread::get_id())
    {
        return std::unexpected(make_failure(error_code::invalid_state, "stop() called on the node's runtime thread"));
    }
    join_runtime();
    lock.unlock();
    log::info("node \"{}\" stopped", config_.node.id);
    return {};
}

result<> node::set_limits(const limits& value)
{
    if (value.max_tcp_connections == 0 || value.max_udp_sessions == 0 || value.tcp_send_buffer < 4096
        || value.tcp_receive_buffer < 4096)
    {
        return std::unexpected(make_failure(
            error_code::invalid_argument,
            "connection and session limits must be positive and TCP buffers at "
            "least 4096 bytes"
        ));
    }
    const std::lock_guard lock(mutex_);
    if (runtime_)
    {
        return std::unexpected(make_failure(error_code::invalid_state, "limits can only change while stopped"));
    }
    limits_ = value;
    return {};
}

result<> node::set_protect(protect_function protect)
{
    const std::lock_guard lock(mutex_);
    if (runtime_)
    {
        return std::unexpected(
            make_failure(error_code::invalid_state, "the protect callback can only change while stopped")
        );
    }
    if (protect && config_.dns && config_.dns->servers)
    {
        for (const auto& server : *config_.dns->servers)
        {
            const auto address = config::parse_dns_address(server.address);
            if (address
                && (address->scheme == config::dns_scheme::local
                    || (address->is_domain && (!server.bootstrap || server.bootstrap->empty()))))
            {
                return std::unexpected(make_failure(
                    error_code::invalid_config,
                    std::format("{}: protected DNS needs a numeric upstream or bootstrap addresses", server.tag)
                ));
            }
        }
    }
    if (protect && config_.outbound)
    {
        for (const auto& outbound : *config_.outbound)
        {
            if (outbound.type == "hysteria2" && outbound.server_ports)
            {
                return std::unexpected(make_failure(
                    error_code::invalid_config,
                    std::format("{}: remove server_ports, the port hopping socket cannot be protected", outbound.tag)
                ));
            }
        }
    }
    protect_ = std::move(protect);
    return {};
}

void node::post_device(std::shared_ptr<tau::tun::device> device)
{
    if (!runtime_ || !running_.load(std::memory_order_acquire))
    {
        return; // picked up by the next start()
    }
    try
    {
        runtime_->io.post([state = runtime_.get(), device = std::move(device)]() mutable
                          { state->replace_engine(std::move(device)); });
    }
    catch (const std::system_error&)
    {
        // The runtime is stopping on its own; the next start() uses the stored device.
    }
}

result<> node::attach_tun(int descriptor, std::uint32_t mtu, tau::tun::framing packet_framing, bool take_ownership)
{
    if (mtu < 576 || mtu > 65535)
    {
        return std::unexpected(
            make_failure(error_code::invalid_argument, std::format("MTU {} outside 576..65535", mtu))
        );
    }
#ifdef _WIN32
    static_cast<void>(descriptor);
    static_cast<void>(packet_framing);
    static_cast<void>(take_ownership);
    return std::unexpected(make_failure(error_code::unsupported, "TUN descriptors are not supported on Windows"));
#else
    const std::lock_guard lock(mutex_);
    if (device_ && device_owned_ && device_->wait_handle() == descriptor)
    {
        return std::unexpected(make_failure(
            error_code::invalid_argument,
            std::format("descriptor {} is already attached and owned", descriptor)
        ));
    }
    auto adopted = tau::tun::device::adopt(descriptor, packet_framing, static_cast<std::uint16_t>(mtu), take_ownership);
    if (!adopted)
    {
        const auto error = adopted.error();
        if (error == std::errc::bad_file_descriptor)
        {
            return std::unexpected(
                make_failure(error_code::bad_descriptor, std::format("descriptor {} is not open", descriptor))
            );
        }
        if (error == std::errc::operation_not_supported)
        {
            return std::unexpected(make_failure(error_code::unsupported, error.message()));
        }
        return std::unexpected(
            make_failure(error_code::system, std::format("descriptor {}: {}", descriptor, error.message()))
        );
    }
    device_ = std::make_shared<tau::tun::device>(std::move(*adopted));
    device_owned_ = take_ownership;
    attached_.store(true, std::memory_order_relaxed);
    post_device(device_);
    return {};
#endif
}

result<> node::detach_tun()
{
    const std::lock_guard lock(mutex_);
    if (!device_)
    {
        return {};
    }
    // A running engine keeps its reference until it has released the descriptor; the last owner closes it.
    device_.reset();
    device_owned_ = false;
    attached_.store(false, std::memory_order_relaxed);
    post_device(nullptr);
    return {};
}

void node::notify_network_change(std::string interface_name)
{
    network_changes_.fetch_add(1, std::memory_order_relaxed);
    const std::lock_guard lock(mutex_);
    if (!runtime_ || !running_.load(std::memory_order_acquire))
    {
        return;
    }
    try
    {
        runtime_->io.post(
            [state = runtime_.get(), name = std::move(interface_name)]
            {
                if (state->context.on_network_change)
                {
                    state->context.on_network_change(name);
                }
            }
        );
    }
    catch (const std::system_error&)
    {
        // Stopping: nothing left to re-establish.
    }
}

statistics node::stats() const noexcept
{
    statistics out;
    out.running = running_.load(std::memory_order_acquire);
    out.tun_attached = attached_.load(std::memory_order_relaxed);
    const auto started = started_at_ms_.load(std::memory_order_relaxed);
    if (out.running && started != 0)
    {
        out.uptime = std::chrono::milliseconds(steady_now_ms() - started);
    }
    constexpr auto relaxed = std::memory_order_relaxed;
    out.tun_packets_in = counters_.tun_packets_in.load(relaxed);
    out.tun_packets_out = counters_.tun_packets_out.load(relaxed);
    out.tun_bytes_in = counters_.tun_bytes_in.load(relaxed);
    out.tun_bytes_out = counters_.tun_bytes_out.load(relaxed);
    out.tun_packets_dropped = counters_.tun_packets_dropped.load(relaxed);
    out.tcp_connections = counters_.tcp_connections.load(relaxed);
    out.udp_sessions = counters_.udp_sessions.load(relaxed);
    out.network_changes = network_changes_.load(relaxed);
    return out;
}
} // namespace tau::edge::mobile
