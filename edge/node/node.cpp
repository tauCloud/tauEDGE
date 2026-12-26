#include <algorithm>
#include <chrono>
#include <exception>
#include <format>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <tuple>
#include <utility>

#include <edge/config/diff.hpp>
#include <edge/core/detail/owned_stream.hpp>
#include <edge/core/detail/session_text.hpp>
#include <edge/core/log.hpp>
#include <edge/core/outbound/block.hpp>
#include <edge/node/build.hpp>
#include <edge/node/credentials.hpp>
#ifndef TAUEDGE_GATEWAY_ONLY
#include <edge/core/inbound/hysteria2.hpp>
#include <edge/node/ikev2.hpp>
#endif
#include <edge/node/listeners.hpp>
#include <edge/node/management.hpp>
#include <edge/node/node.hpp>
#include <edge/services/gateway/publisher.hpp>

namespace tau::edge::node
{
namespace
{
#if !defined(TAUEDGE_GATEWAY_ONLY) && !defined(_WIN32)
bool parallel_proxy(const config::inbound_config& settings)
{
    return settings.type == "anytls" || (settings.type == "vless" && !settings.reality);
}

std::size_t proxy_workers(const config::node_config& config)
{
    return config.proxy_workers.value_or(std::clamp(std::thread::hardware_concurrency(), 1u, 4u));
}
#endif

const config::inbound_config* find_inbound(const config::edge_config& config, std::string_view tag)
{
    const auto found = std::ranges::find(config.inbound, tag, &config::inbound_config::tag);
    return found == config.inbound.end() ? nullptr : &*found;
}

/// The same listener on the port it was actually bound to, when the configuration leaves the choice to the system.
config::inbound_config pin_port(config::inbound_config settings, std::uint16_t port)
{
    if (const auto address = config::parse_listen(settings.listen); address && address->port == 0)
    {
        const auto slash = settings.listen.rfind('/');
        const auto transport = slash == std::string::npos ? std::string() : settings.listen.substr(slash);
        settings.listen = detail::format_target({address->host, port}) + transport;
    }
    return settings;
}

std::string join(const std::vector<std::string>& tags)
{
    std::string text;
    for (const auto& tag : tags)
    {
        text += text.empty() ? tag : ", " + tag;
    }
    return text;
}

std::vector<session_limit> session_limits(const config::edge_config& config)
{
    std::vector<session_limit> limits;
    for (const auto& inbound : config.inbound)
    {
        if (!inbound.users)
        {
            continue;
        }
        for (const auto& user : *inbound.users)
        {
            if (user.max_sessions || user.blocked.value_or(false) || user.account_id || user.uplink_bytes_per_second
                || user.downlink_bytes_per_second || user.expires_at)
            {
                const auto& name = is_proxy_inbound(inbound) ? user.username : user.name;
                limits.push_back({
                    .inbound_tag = inbound.tag,
                    .user = name.value(),
                    .blocked = user.blocked.value_or(false),
                    .max_sessions = user.max_sessions.value_or(0),
                    .account_id = user.account_id.value_or(""),
                    .device_id = user.device_id.value_or(""),
                    .uplink_bytes_per_second = user.uplink_bytes_per_second.value_or(0),
                    .downlink_bytes_per_second = user.downlink_bytes_per_second.value_or(0),
                    .expires_at = user.expires_at ? std::chrono::sys_seconds(std::chrono::seconds(*user.expires_at))
                                                  : std::chrono::sys_seconds::max(),
                });
            }
        }
    }
    if (config.wireguard)
    {
        for (const auto& peer : config.wireguard->peers)
        {
            if (peer.egress_tag)
            {
                limits.push_back(
                    {.inbound_tag = *peer.egress_tag,
                     .user = peer.device_id,
                     .account_id = peer.account_id,
                     .device_id = peer.device_id}
                );
            }
        }
    }
    return limits;
}

std::vector<account_limit> account_limits(const config::edge_config& config)
{
    std::vector<account_limit> limits;
    if (config.account)
    {
        for (const auto& account : *config.account)
        {
            limits.push_back(
                {account.id, account.quota_bytes.value_or(0), account.max_sessions.value_or(0), account.blocked}
            );
        }
    }
    return limits;
}

void apply_log_level(const config::edge_config& config)
{
    log::level level = log::level::info;
    if (log::parse_level(config.log.level, level))
    {
        log::set_level(level);
    }
}
} // namespace

std::vector<config::problem> check(const config::edge_config& config)
{
    std::vector<config::problem> problems;
    if (config.management)
    {
        if (const auto issue = check_management(*config.management))
        {
            problems.push_back(*issue);
        }
    }
    if (config.backend && config.backend->enabled)
    {
        try
        {
            backend::check_settings(*config.backend);
        }
        catch (const std::exception& error)
        {
            problems.push_back({"backend", error.what()});
        }
    }
#if !defined(__linux__)
    if (config.outbound)
    {
        for (std::size_t i = 0; i < config.outbound->size(); ++i)
        {
            if ((*config.outbound)[i].routing_mark)
            {
                problems.push_back({std::format("outbound[{}].routing_mark", i), "Linux only"});
            }
        }
    }
#endif
#ifndef TAUEDGE_GATEWAY_ONLY
    check_tunnels(config, problems);
    check_wireguard(config, problems);
    check_ikev2(config, problems);
    if (const auto index = find_tun_inbound(config))
    {
        if (auto plan = plan_tun(config, *index); !plan)
        {
            problems.insert(problems.end(), plan.error().begin(), plan.error().end());
        }
    }
#endif
    for (std::size_t i = 0; i < config.inbound.size(); ++i)
    {
        const auto& inbound = config.inbound[i];
        if (inbound.type == "reverse_proxy" || inbound.shared_http3())
        {
            try
            {
                check_web_options(inbound);
            }
            catch (const std::exception& error)
            {
                problems.push_back({std::format("inbound[{}]", i), error.what()});
            }
        }
    }
    auto built = check_pipeline(config);
    problems.insert(problems.end(), built.begin(), built.end());
    return problems;
}

/// Hands each session to the generation current when it starts, and keeps that generation until it ends.
class edge_node::dispatcher final : public session_handler
{
public:
    dispatcher(edge_node& owner, bool tun)
        : owner_(owner)
        , tun_(tun)
    {
    }

    std::optional<target> registered_origin(std::string_view tag) const override
    {
#ifndef TAUEDGE_GATEWAY_ONLY
        if (const auto it = owner_.tunnels_.find(tag); it != owner_.tunnels_.end())
        {
            return it->second.instance->http_origin();
        }
#else
        (void)tag;
#endif
        return {};
    }

#ifndef TAUEDGE_GATEWAY_ONLY
    std::optional<http_origin> select_origin(std::span<const std::string> tags, std::string_view path) const override
    {
        const auto generation = owner_.current();
        const auto& region = generation->configuration().node.region;
        std::optional<http_origin> selected;
        std::tuple<unsigned, bool, std::uint64_t> best{};
        for (const auto& tag : tags)
        {
            auto it = owner_.tunnels_.find(tag);
            if (it == owner_.tunnels_.end())
            {
                continue;
            }
            const auto& service = *it->second.instance;
            auto address = service.http_origin();
            if (!address)
            {
                continue;
            }
            auto state = service.origin();
            if (!state)
            {
                return http_origin{std::move(*address), tag};
            }
            if (!state->live || state->failures || state->load_percent >= 100 || state->pending >= state->max_inflight)
            {
                continue;
            }
            // After local policy, prefer a nearby origin and estimate the cost of one more exchange.
            const auto cost = state->load_percent * 10000ULL + state->pending * 500000ULL / state->max_inflight
                              + std::min<std::uint64_t>(state->latency_us, 250000) + 1000000ULL / state->bandwidth_mbps;
            const auto score = std::tuple{state->priority, !region.empty() && region != state->region, cost};
            if (!selected || score < best)
            {
                best = score;
                selected = http_origin{
                    std::move(*address),
                    tag,
                    state->site_version,
                    service.object_version(path),
                    service.registration()
                };
            }
        }
        return selected;
    }

    bool origin_current(const http_origin& origin, std::string_view path) const override
    {
        auto it = owner_.tunnels_.find(origin.tag);
        if (it == owner_.tunnels_.end())
        {
            return false;
        }
        const auto& service = *it->second.instance;
        const auto state = service.origin();
        if (service.registration() != origin.registration)
        {
            return false;
        }
        if (!state)
        {
            return origin.site_version == 0;
        }
        return state->live && state->site_version == origin.site_version
               && service.object_version(path) == origin.object_version;
    }

    bool origin_started(const http_origin& origin) noexcept override
    {
        auto it = owner_.tunnels_.find(origin.tag);
        return it != owner_.tunnels_.end() && it->second.instance->registration() == origin.registration
               && it->second.instance->started();
    }

    void origin_finished(const http_origin& origin, std::uint64_t elapsed_us, bool success) noexcept override
    {
        if (auto it = owner_.tunnels_.find(origin.tag);
            it != owner_.tunnels_.end() && it->second.instance->registration() == origin.registration)
        {
            it->second.instance->finished(elapsed_us, success);
        }
    }
#endif

    pace::task<std::optional<http_scope>> authorize_http(session_meta session, std::string host) override
    {
        auto generation = owner_.current();
        const auto& config = generation->configuration();
        // Only reuse decisions that are deterministic for the lifetime of this pipeline. DNS-based CIDR
        // matches and selectors (even nested detours) can change without a configuration reload.
        if ((config.route && config.route->resolve_strategy && *config.route->resolve_strategy != "never")
            || (config.outbound
                && std::ranges::any_of(
                    *config.outbound,
                    [](const auto& item) { return item.type == "selector" || item.type == "urltest"; }
                ))
            || !owner_.sessions_.unrestricted(session))
        {
            co_return std::nullopt;
        }
        // A local refusal is not a transport failure. Reject it before PACE selects or evicts a connection.
        auto* selected = co_await generation->router().http_outbound_for(session, std::move(host));
        if (dynamic_cast<block_outbound*>(selected))
        {
            throw std::system_error(std::make_error_code(std::errc::permission_denied));
        }
        const std::lock_guard lock(owner_.mutex_);
        if (generation != owner_.current_)
        {
            co_return std::nullopt;
        }
        co_return http_scope{owner_.status_.generation, std::string(selected->tag())};
    }

    pace::task<std::unique_ptr<stream>> connect_stream(session_meta session, std::string host) override
    {
        if (!session.registered_origin.empty() && registered_origin(session.registered_origin) != session.destination)
        {
            throw std::system_error(std::make_error_code(std::errc::host_unreachable));
        }
        auto generation = owner_.current();
        auto backend =
            co_await owner_.sessions_.connect_stream(generation->router(), std::move(session), std::move(host));
        co_return make_stream(detail::owned_stream(std::move(backend), std::move(generation)));
    }

    pace::task<std::unique_ptr<datagram_session>> connect_datagram(session_meta session, std::string host) override
    {
        auto generation = owner_.current();
        co_return co_await owner_.sessions_
            .connect_datagram(generation->router(), std::move(session), std::move(host), generation);
    }

    pace::task<void> handle_stream(session_meta session, std::unique_ptr<stream> client) override
    {
        const auto generation = owner_.current();
        auto& next = tun_ ? generation->tun_handler() : generation->handler();
        co_await owner_.sessions_.handle_stream(next, std::move(session), std::move(client));
    }

    pace::task<void> handle_datagram(session_meta session, std::unique_ptr<datagram_session> client) override
    {
        const auto generation = owner_.current();
        auto& next = tun_ ? generation->tun_handler() : generation->handler();
        co_await owner_.sessions_.handle_datagram(next, std::move(session), std::move(client));
    }

private:
    edge_node& owner_;
    bool tun_;
};

/// A running inbound and its task in run()'s group.
struct edge_node::listener
{
    config::inbound_config config;
    /// Closed once it failed, and empty after an attempt to bind it again failed too.
    std::unique_ptr<inbound> running;
    target address; ///< The last bound address.
    bool serving = false;
    std::uint64_t failures = 0;
    std::chrono::sys_seconds failed_at{};
    pace::cancellation_source stopping; ///< Ends the wait to bind it again.
    std::optional<pace::join_handle<void>> done;
};

edge_node::edge_node(std::shared_ptr<pipeline> first, node_options options)
    : options_(options)
    , listener_handler_(std::make_unique<dispatcher>(*this, false))
    , tun_handler_(std::make_unique<dispatcher>(*this, true))
    , current_(std::move(first))
    , initial_node_(current_->configuration().node)
    , initial_backend_(current_->configuration().backend)
    , initial_accounting_(current_->configuration().accounting)
    , initial_vnet_(current_->configuration().vnet)
{
    sessions_.set_limits(session_limits(current_->configuration()), account_limits(current_->configuration()));
    if (const auto index = find_tun_inbound(current_->configuration()))
    {
        initial_tun_ = current_->configuration().inbound[*index];
    }
}

edge_node::~edge_node()
{
    listeners_.clear();
#ifndef TAUEDGE_GATEWAY_ONLY
    tun_.reset(); // closes the device while the generations' outbounds still exist
#endif
}

std::expected<std::unique_ptr<edge_node>, std::string> edge_node::create(
    std::shared_ptr<const config::edge_config> config,
    node_options options
)
{
    if (!config)
    {
        return std::unexpected("no configuration");
    }
    if (const auto problems = config::validate(*config); !problems.empty())
    {
        return std::unexpected(std::format("{}: {}", problems.front().path, problems.front().message));
    }
    pipeline_options settings;
#ifndef TAUEDGE_GATEWAY_ONLY
    std::unique_ptr<tun_client> tun;
    if (options.tun && find_tun_inbound(*config))
    {
        auto created = tun_client::create(*config);
        if (!created)
        {
            return std::unexpected(std::move(created.error()));
        }
        tun = std::move(*created);
    }
    settings.default_interface = tun ? tun->egress_interface() : std::nullopt;
#endif
    std::unique_ptr<edge_node> node;
    try
    {
        auto first = std::make_shared<pipeline>(config, settings);
        node.reset(new edge_node(std::move(first), options));
        node->initialize_control(config);
    }
    catch (const std::exception& error)
    {
        return std::unexpected(std::string(error.what()));
    }
#ifndef TAUEDGE_GATEWAY_ONLY
    node->tun_ = std::move(tun);
#endif
    node->default_interface_ = settings.default_interface;
    return node;
}

std::size_t edge_node::workers() const noexcept
{
#ifndef TAUEDGE_GATEWAY_ONLY
    std::size_t count = tun_ ? tun_->workers() : 1;
#ifndef _WIN32
    // Multi-queue TUN opens one device queue per runtime context. Respect its
    // explicitly configured count when the two services share a runtime.
    if (count == 1 && std::ranges::any_of(current()->configuration().inbound, parallel_proxy))
    {
        count = std::max(count, proxy_workers(initial_node_));
    }
#endif
    return count;
#else
    return 1;
#endif
}

std::shared_ptr<pipeline> edge_node::current() const
{
    const std::lock_guard lock(mutex_);
    return current_;
}

std::uint64_t edge_node::generation() const noexcept
{
    const std::lock_guard lock(mutex_);
    return status_.generation;
}

runtime_status edge_node::status() const
{
    const std::lock_guard lock(mutex_);
    auto result = status_;
    result.retired_generations = retired_.size();
    const auto& config = current_->configuration();
    const auto pending = [&](bool changed, std::string_view path)
    {
        if (changed)
        {
            result.pending_restart.emplace_back(path);
        }
    };
    pending(initial_node_.id != config.node.id, "node.id");
    pending(initial_node_.roles != config.node.roles, "node.roles");
    pending(initial_backend_ != config.backend, "backend");
    pending(initial_accounting_ != config.accounting, "accounting");
    pending(initial_vnet_ != config.vnet, "vnet");
    const auto index = find_tun_inbound(config);
    pending(index ? initial_tun_ != config.inbound[*index] : initial_tun_.has_value(), "tun");
    return result;
}

std::optional<pace::tcp::endpoint> edge_node::listening(std::string_view tag) const
{
    for (const auto& entry : listeners_)
    {
        if (entry->config.tag == tag && entry->serving)
        {
            return pace::tcp::endpoint{entry->address.host, entry->address.port};
        }
    }
    return std::nullopt;
}

std::vector<listener_status> edge_node::listeners() const
{
    std::vector<listener_status> result;
    result.reserve(listeners_.size());
    for (const auto& entry : listeners_)
    {
        result.push_back(
            {.tag = entry->config.tag,
             .type = entry->config.type,
             .address = entry->address,
             .udp = config::is_udp_listener(entry->config),
             .serving = entry->serving,
             .failures = entry->failures,
             .failed_at = entry->failed_at}
        );
    }
    // Restarted listeners move to the end of the table. Keep pages stable.
    std::ranges::sort(result, {}, &listener_status::tag);
    return result;
}

std::string edge_node::distribution_metrics() const
{
    std::string result;
    const auto label = [](std::string_view tag)
    {
        std::string escaped;
        for (char c : tag)
        {
            if (c == '\n')
            {
                escaped += "\\n";
            }
            else
            {
                if (c == '\\' || c == '"')
                {
                    escaped += '\\';
                }
                escaped += c;
            }
        }
        return escaped;
    };
    for (const auto& entry : listeners_)
    {
        std::optional<site_statistics> stats;
        if (auto* site = dynamic_cast<const services::gateway::http_publisher*>(entry->running.get()))
        {
            stats = site->statistics();
        }
#ifndef TAUEDGE_GATEWAY_ONLY
        else if (auto* shared = dynamic_cast<const hysteria2_inbound*>(entry->running.get()))
        {
            stats = shared->website_statistics();
        }
#endif
        if (!stats)
        {
            continue;
        }
        const auto key = label(entry->config.tag);
        const auto metric = [&](std::string_view name, auto value)
        { result += std::format("tauedge_site_{}{{site=\"{}\"}} {}\n", name, key, value); };
        const auto& s = *stats;
        metric("cache_hits_total", s.cache_hits);
        metric("cache_misses_total", s.cache_misses);
        auto lookups = s.cache_hits + s.cache_misses;
        metric("cache_hit_ratio", lookups ? static_cast<double>(s.cache_hits) / static_cast<double>(lookups) : 0.0);
        metric("cache_bytes", s.cache_bytes);
        metric("cache_entries", s.cache_entries);
        metric("pending", s.pending);
        metric("upstream_requests_total", s.upstream_requests);
        metric("upstream_errors_total", s.upstream_errors);
        metric("upstream_seconds_total", static_cast<double>(s.upstream_us) / 1e6);
        metric("switches_total", s.switches);
        metric("stale_fills_total", s.stale_fills);
        metric("fill_skips_total", s.fill_skips);
    }
#ifndef TAUEDGE_GATEWAY_ONLY
    for (const auto& [tag, item] : tunnels_)
    {
        auto info = item.instance->origin();
        if (!info)
        {
            continue;
        }
        const auto key = label(tag);
        const auto metric = [&](std::string_view name, auto value)
        { result += std::format("tauedge_origin_{}{{tunnel=\"{}\"}} {}\n", name, key, value); };
        metric("live", int(info->live));
        metric("revision", info->revision);
        metric("site_version", info->site_version);
        metric("pending", info->pending);
        metric("latency_seconds", static_cast<double>(info->latency_us) / 1e6);
        metric("load_percent", info->load_percent);
        metric("bandwidth_mbps", info->bandwidth_mbps);
        metric("cooldown", int(info->failures != 0));
    }
#endif
    return result;
}

std::uint64_t edge_node::listener_failures() const noexcept
{
    return listener_failures_;
}

std::optional<services::gateway::udp_status> edge_node::udp_status(std::string_view tag) const
{
    for (const auto& entry : listeners_)
    {
        if (entry->config.tag == tag)
        {
            if (const auto* metrics = dynamic_cast<const services::gateway::udp_metrics*>(entry->running.get()))
            {
                return metrics->status();
            }
            break;
        }
    }
    return std::nullopt;
}

std::vector<services::gateway::upstream_status> edge_node::upstream_status(std::string_view tag) const
{
    const auto it = upstreams_.find(tag);
    if (it == upstreams_.end())
    {
        return {};
    }
    return it->second->status();
}

bool edge_node::tunnel_available(std::string_view tag) const
{
#ifndef TAUEDGE_GATEWAY_ONLY
    const auto found = tunnels_.find(tag);
    return found != tunnels_.end() && found->second.instance->available();
#else
    (void)tag;
    return false;
#endif
}

void edge_node::install(std::shared_ptr<pipeline> next)
{
    const std::lock_guard lock(mutex_);
    // Simple pipelines own no background work. Their last session can release them on any context.
    // Keep TUN generations reachable for interface changes and retain context-bound clients until shutdown.
    if (tun() || current_->requires_shutdown())
    {
        retired_.push_back(current_);
    }
    current_ = std::move(next);
    ++status_.generation;
    status_.applied_revision = 0;
}

void edge_node::collect_retired()
{
    std::vector<std::shared_ptr<pipeline>> released;
    const std::lock_guard lock(mutex_);
    std::erase_if(
        retired_,
        [&](auto& generation)
        {
            if (generation.use_count() != 1 || !generation->try_retire())
            {
                return false;
            }
            released.push_back(std::move(generation));
            return true;
        }
    );
    // Destructors run after unlocking, on context 0.
}

void edge_node::on_egress(std::optional<unsigned> index)
{
    std::vector<std::shared_ptr<pipeline>> generations;
    {
        const std::lock_guard lock(mutex_);
        default_interface_ = index;
        generations = retired_;
        generations.push_back(current_);
    }
    for (const auto& generation : generations)
    {
        generation->set_default_interface(index);
    }
}

std::shared_ptr<edge_node::listener> edge_node::bind_listener(
    const config::inbound_config& inbound,
    const upstream_table& upstreams
)
{
    auto entry = std::make_shared<listener>();
    entry->config = inbound;
    auto settings = inbound;
    settings.dual_stack = inbound.dual_stack.value_or(current()->configuration().node.dual_stack);
    entry->running = options_.make(pace::this_context(), settings, *listener_handler_, upstreams);
    entry->address = entry->running->bound_address();
    entry->serving = true;
#if !defined(TAUEDGE_GATEWAY_ONLY) && !defined(_WIN32)
    if (runtime_ && parallel_proxy(settings))
    {
        auto& tcp = dynamic_cast<tcp_inbound&>(*entry->running);
        const auto count = std::min(runtime_->size(), proxy_workers(initial_node_));
        for (std::size_t i = 1; i < count; ++i)
        {
            auto& context = runtime_->context(i);
            if (settings.type == "anytls")
            {
                auto options = make_anytls_inbound_options(settings);
                options.listener.worker = true;
                tcp.add_worker(std::make_unique<anytls_inbound>(context, std::move(options), *listener_handler_));
            }
            else
            {
                auto options = make_vless_inbound_options(settings);
                options.listener.worker = true;
                tcp.add_worker(std::make_unique<vless_inbound>(context, std::move(options), *listener_handler_));
            }
        }
    }
#endif
    return entry;
}

void edge_node::start_listener(std::shared_ptr<listener> entry)
{
    const auto& inbound = entry->config;
    if (entry->serving)
    {
        log::info(
            "{}: {} inbound listening on {}{}",
            inbound.tag,
            inbound.type,
            detail::format_target(entry->address),
            config::is_udp_listener(inbound) ? "/udp" : ""
        );
    }
    if (group_)
    {
        entry->done = group_->spawn(serve_listener(entry));
    }
    listeners_.push_back(std::move(entry));
}

pace::task<void> edge_node::serve_listener(std::shared_ptr<listener> entry)
{
    constexpr auto healthy = std::chrono::minutes(1);
    const auto first = options_.listener_retry;
    const auto cancelled = co_await pace::this_task::cancellation();
    const auto stopped = [&] { return cancelled.cancelled() || entry->stopping.token().cancelled(); };
    auto delay = first;
    for (;;)
    {
        if (entry->serving)
        {
            const auto started = std::chrono::steady_clock::now();
            std::string reason = "it ended unexpectedly";
            try
            {
                co_await entry->running->run();
            }
            catch (const std::exception& error)
            {
                reason = error.what();
            }
            if (stopped())
            {
                co_return;
            }
            record_failure(*entry);
            if (std::chrono::steady_clock::now() - started >= healthy)
            {
                delay = first;
            }
            log::error("{}: listener failed, restarting it in {} ms: {}", entry->config.tag, delay.count(), reason);
        }
        const auto wait = delay;
        delay = std::min(delay * 2, first * 32);
        std::string reason;
        try
        {
            co_await pace::with_cancellation(entry->stopping.token(), [&]() { return rebind_listener(*entry, wait); });
        }
        catch (const std::exception& error)
        {
            reason = error.what();
        }
        if (stopped())
        {
            co_return;
        }
        if (!entry->serving)
        {
            log::warn(
                "{}: cannot restart the listener, retrying in {} ms: {}",
                entry->config.tag,
                delay.count(),
                reason
            );
        }
    }
}

pace::task<void> edge_node::rebind_listener(listener& entry, std::chrono::milliseconds delay)
{
    co_await pace::sleep_for(delay);
    // From here on no reload is using the failed listener, and nothing below suspends.
    const auto guard = co_await listener_updates_->scoped_lock();
    entry.running.reset();
    auto fresh = bind_listener(pin_port(entry.config, entry.address.port), upstreams_);
    entry.running = std::move(fresh->running);
    entry.address = std::move(fresh->address);
    entry.serving = true;
    log::info(
        "{}: {} inbound listening on {}{} again",
        entry.config.tag,
        entry.config.type,
        detail::format_target(entry.address),
        config::is_udp_listener(entry.config) ? "/udp" : ""
    );
}

void edge_node::record_failure(listener& entry)
{
    entry.serving = false;
    ++entry.failures;
    entry.failed_at = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
    ++listener_failures_;
}

pace::task<void> edge_node::stop_listener(std::string_view tag)
{
    const auto found = std::ranges::find_if(listeners_, [&](const auto& entry) { return entry->config.tag == tag; });
    if (found == listeners_.end())
    {
        co_return;
    }
    auto entry = *found;
    listeners_.erase(found);
    entry->stopping.request_cancellation();
    if (entry->running)
    {
        entry->running->stop();
    }
    if (entry->done)
    {
        auto done = std::move(*entry->done);
        entry->done.reset();
        co_await std::move(done);
    }
    log::info("{}: {} inbound stopped", entry->config.tag, entry->config.type);
}

pace::task<void> edge_node::run(pace::runtime& workers, config::config_source* source)
{
    if (stop_requested_.load(std::memory_order_relaxed))
    {
        co_return;
    }
    std::exception_ptr failure;
    try
    {
        co_await pace::with_cancellation(
            stop_source_.token(),
            [this, &workers, source]()
            {
                return pace::with_task_group(
                    [this, &workers, source](pace::task_group& group) -> pace::task<void>
                    {
                        struct detach
                        {
                            edge_node& owner;

                            ~detach()
                            {
                                owner.group_ = nullptr;
                                owner.runtime_ = nullptr;
                            }
                        } guard{*this};

                        if (local_)
                        {
                            co_await bootstrap_control();
                        }
                        runtime_ = &workers;
                        listener_updates_.emplace(pace::this_context());
                        group_ = &group;
                        auto generation = current();
                        auto prepared = prepare_upstreams(generation->configuration(), {});
                        if (const auto& management = generation->configuration().management)
                        {
                            management_keys_ = start_management(*management, *this, source, *listener_handler_, group);
                        }
#ifndef TAUEDGE_GATEWAY_ONLY
                        auto tunnels = prepare_tunnels(generation->configuration(), {});
                        wireguard_ = start_wireguard(generation->configuration(), group, *listener_handler_);
                        ikev2_ = start_ikev2(generation->configuration(), group);
#endif
                        for (const auto& inbound : generation->configuration().inbound)
                        {
                            if (is_listener_inbound(inbound))
                            {
                                start_listener(bind_listener(inbound, prepared));
                            }
                            else if (inbound.type != "tun")
                            {
                                log::warn(
                                    "{}: {} inbounds are not supported by this build yet",
                                    inbound.tag,
                                    inbound.type
                                );
                            }
                        }
                        activate_upstreams(upstreams_, std::move(prepared), group);
#ifndef TAUEDGE_GATEWAY_ONLY
                        activate_tunnels(tunnels_, std::move(tunnels), group);
                        if (tun_)
                        {
                            (void)group.spawn(tun_->run(
                                workers,
                                *tun_handler_,
                                [this](std::optional<unsigned> index) { on_egress(index); }
                            ));
                        }
                        else if (find_tun_inbound(generation->configuration()) && options_.tun)
                        {
                            log::warn("the TUN inbound starts with the node: restart it to create the device");
                        }
#else
                        (void)workers;
#endif
                        generation.reset();
                        if (control_)
                        {
                            co_await start_control(group);
                        }
                        for (;;)
                        {
                            co_await pace::sleep_for(std::chrono::seconds(1));
                            sessions_.expire(
                                std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now())
                            );
                            collect_retired();
                        }
                    }
                );
            }
        );
    }
    catch (const std::system_error& error)
    {
        if (error.code() != std::errc::operation_canceled || !stop_requested_.load(std::memory_order_relaxed))
        {
            failure = std::current_exception();
        }
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    listeners_.clear();
    management_keys_.reset();
#ifndef TAUEDGE_GATEWAY_ONLY
    tunnels_.clear();
    wireguard_.reset();
    ikev2_.reset();
#endif
    if (control_)
    {
        // All handlers and storage operations have joined. Do not let cancellation skip this write.
        try
        {
            control_->flush(sessions_);
        }
        catch (const std::exception& error)
        {
            if (!failure)
            {
                throw;
            }
            log::error("final accounting checkpoint failed: {}", error.what());
        }
    }
    if (failure)
    {
        std::rethrow_exception(failure);
    }
}

void edge_node::stop() noexcept
{
    stop_requested_.store(true, std::memory_order_relaxed);
    stop_source_.request_cancellation();
#ifndef TAUEDGE_GATEWAY_ONLY
    if (tun_)
    {
        tun_->stop();
    }
#endif
}

pace::task<apply_result> edge_node::apply(std::shared_ptr<const config::edge_config> next)
{
    return apply_revision(std::move(next), 0);
}

pace::task<apply_result> edge_node::apply_revision(
    std::shared_ptr<const config::edge_config> next,
    std::uint64_t revision
)
{
    pace::async_mutex::guard update;
    if (local_)
    {
        update = co_await update_mutex().scoped_lock();
    }
    if (revision)
    {
        const std::lock_guard lock(mutex_);
        status_.published_revision = revision;
    }
    auto effective = next;
    apply_result result;
    if (next && (control_ || next->accounting || (next->backend && next->backend->enabled))
        && (next->node.id != initial_node_.id || next->backend != initial_backend_
            || next->accounting != initial_accounting_))
    {
        result.error = "restart required to change an active accounting file, backend or node ID";
    }
    else if (next && policy_)
    {
        try
        {
            effective = std::make_shared<const config::edge_config>(backend::overlay(*next, *policy_));
        }
        catch (const std::invalid_argument& error)
        {
            result.error = error.what();
        }
    }
    if (result.error.empty())
    {
        result = co_await apply_configuration(std::move(effective), true);
        if (result.applied && local_)
        {
            local_ = std::move(next);
        }
    }
    else
    {
        log::error("configuration not applied: {}", result.error);
    }
    {
        const std::lock_guard lock(mutex_);
        status_.last_apply_error = result.error;
        if (result.applied)
        {
            status_.applied_revision = revision;
        }
    }
    co_return result;
}

pace::task<apply_result> edge_node::apply_configuration(
    std::shared_ptr<const config::edge_config> next,
    bool local_reload
)
{
    apply_result result;
    if (!next)
    {
        result.error = "no configuration";
        co_return result;
    }
    // Direct callers may bypass config_source. Validate even an empty diff, which collapses duplicate tags.
    if (const auto problems = config::validate(*next); !problems.empty())
    {
        result.error = std::format("{}: {}", problems.front().path, problems.front().message);
        log::error("configuration not applied: {}", result.error);
        co_return result;
    }
    pace::async_mutex::guard listener_update;
    if (group_)
    {
        listener_update = co_await listener_updates_->scoped_lock();
    }
    auto before = current();
    const auto& old_config = before->configuration();
    if (next->node.proxy_workers != old_config.node.proxy_workers)
    {
        result.error = "restart required to change node.proxy_workers";
        co_return result;
    }
    const auto has_directory = [](const auto& config)
    {
        return config.tunnel
               && std::ranges::any_of(*config.tunnel, [](const auto& t) { return t.directory.has_value(); });
    };
    if (next->node.id != old_config.node.id && (has_directory(*next) || has_directory(old_config)))
    {
        result.error = "restart required to change the identity of a directory node";
        co_return result;
    }
    if (next->node.dual_stack != old_config.node.dual_stack)
    {
        result.error = "restart required to change node.dual_stack";
        log::error("configuration not applied: {}", result.error);
        co_return result;
    }
    if (next->management != old_config.management)
    {
        result.error = "restart required to change the management listener";
        log::error("configuration not applied: {}", result.error);
        co_return result;
    }
#ifndef TAUEDGE_GATEWAY_ONLY
    if (old_config.ikev2 != next->ikev2)
    {
        result.error = "restart required to change IKEv2";
        log::error("configuration not applied: {}", result.error);
        co_return result;
    }
    if (!same_wireguard_topology(old_config, *next))
    {
        result.error = "restart required to change WireGuard topology or its virtual network";
        log::error("configuration not applied: {}", result.error);
        co_return result;
    }
#endif
    const auto changes = config::diff(old_config, *next);
    // A SIGHUP can replace a document root or PEM file without changing the TOML or its published revision.
    const auto refresh_publication = [](const config::inbound_config& item)
    {
        return item.type == "reverse_proxy"
               && (item.upstream_ca_file || item.files
                   || (item.routes
                       && std::ranges::any_of(*item.routes, [](const auto& route) { return route.files.has_value(); }))
                   || (item.tls && item.tls->enabled.value_or(true)
                       && (item.tls->certificate_path || item.tls->key_path)));
    };
    const bool refresh = group_ && std::ranges::any_of(next->inbound, refresh_publication);
    const bool refresh_tunnels = group_ && next->tunnel && !next->tunnel->empty();
    const bool refresh_wireguard = group_ && next->wireguard.has_value();
    const bool refresh_ikev2 = local_reload && group_ && next->ikev2.has_value();
    const bool refresh_management = local_reload && management_keys_ && next->management;
    if (changes.empty() && !refresh && !refresh_tunnels && !refresh_wireguard && !refresh_management && !refresh_ikev2)
    {
        result.applied = true;
        co_return result;
    }

    if (tun() && next->node.services && std::ranges::find(*next->node.services, "tun") == next->node.services->end())
    {
        result.error = "node.services: disabling a running TUN device requires a restart";
        log::error("configuration not applied: {}", result.error);
        co_return result;
    }
    // Removing a TUN entry only takes effect at restart. A direct probe would still traverse the live device.
    if (tun() && next->upstream
        && std::ranges::any_of(
            *next->upstream,
            [](const auto& upstream) { return upstream.health_interval.has_value(); }
        ))
    {
        result.error = "upstream.health_interval: restart without the running TUN before enabling direct TCP probes";
        log::error("configuration not applied: {}", result.error);
        co_return result;
    }
    pipeline_options settings;
    {
        const std::lock_guard lock(mutex_);
        settings.default_interface = default_interface_;
    }
    settings.previous = before.get();
    std::shared_ptr<pipeline> built;
    upstream_table next_upstreams;
    std::function<void()> rotate_management;
#ifndef TAUEDGE_GATEWAY_ONLY
    tunnel_update next_tunnels;
    std::function<void()> rotate_ikev2;
    std::shared_ptr<services::vpn::wireguard> next_wireguard;
#endif
    try
    {
        built = changes.empty() ? before : std::make_shared<pipeline>(next, settings);
        if (refresh_management)
        {
            rotate_management = prepare_management_rotation(*next->management, management_keys_);
        }
#ifndef TAUEDGE_GATEWAY_ONLY
        if (refresh_ikev2 && ikev2_)
        {
            rotate_ikev2 = prepare_ikev2_rotation(*next->ikev2, *ikev2_);
        }
        if (next->wireguard && (refresh_wireguard || old_config.wireguard != next->wireguard))
        {
            next_wireguard = prepare_wireguard(*next, wireguard_.get());
        }
#endif
        if (group_)
        {
            next_upstreams = prepare_upstreams(*next, upstreams_, &old_config);
#ifndef TAUEDGE_GATEWAY_ONLY
            if (changes.tunnels_changed || refresh_tunnels)
            {
                next_tunnels = prepare_tunnels(*next, tunnels_, &old_config);
            }
#endif
        }
    }
    catch (const std::exception& error)
    {
        result.error = error.what();
        log::error("configuration not applied, the previous one stays in effect: {}", result.error);
        co_return result;
    }
    if (old_config.node.id != next->node.id || old_config.node.roles != next->node.roles
        || old_config.backend != next->backend || old_config.accounting != next->accounting
        || old_config.vnet != next->vnet)
    {
        log::warn("node identity, roles, [accounting], [backend] and [vnet] changes apply at the next start");
    }

    // Plan the changes without touching the live user tables, listeners or pipeline.
    std::vector<std::string> tags = changes.inbounds_removed;
    tags.insert(tags.end(), changes.inbounds_changed.begin(), changes.inbounds_changed.end());
    tags.insert(tags.end(), changes.inbounds_added.begin(), changes.inbounds_added.end());
    if ((changes.upstream_changed || refresh) && group_)
    {
        for (const auto& listener : next->inbound)
        {
            if (std::ranges::find(tags, listener.tag) == tags.end()
                && (refresh_publication(listener)
                    || (listener.upstream
                        && upstreams_.at(*listener.upstream) != next_upstreams.at(*listener.upstream))))
            {
                tags.push_back(listener.tag);
            }
        }
    }
    std::vector<const config::inbound_config*> to_start;
    std::vector<std::pair<std::shared_ptr<listener>, const config::inbound_config*>> to_update;

    struct departure
    {
        config::inbound_config original;
        target address;
        bool reused = false;
        bool stopped = false;
    };

    std::vector<departure> to_stop;
    for (const auto& tag : tags)
    {
        const auto* old_inbound = find_inbound(old_config, tag);
        const auto* new_inbound = find_inbound(*next, tag);
        if ((old_inbound && old_inbound->type == "tun") || (new_inbound && new_inbound->type == "tun"))
        {
            log::warn("{}: TUN device changes apply at the next start (its sessions use the new rules now)", tag);
            // Still start or stop a socket listener when a tag changes between TUN and a listener.
        }
        const bool wanted = new_inbound && is_listener_inbound(*new_inbound);
        const auto running =
            std::ranges::find_if(listeners_, [&](const auto& entry) { return entry->config.tag == tag; });
        const bool active = running != listeners_.end();
        auto action = active && wanted ? compare_listener((*running)->config, *new_inbound) : listener_change::restart;
        if (action == listener_change::keep
            && (refresh_publication(*new_inbound)
                || (new_inbound->upstream
                    && upstreams_.at(*new_inbound->upstream) != next_upstreams.at(*new_inbound->upstream))))
        {
            action = listener_change::update;
        }
        if (action == listener_change::update)
        {
            to_update.emplace_back(*running, new_inbound);
            result.updated.push_back(tag);
        }
        else if (active && action == listener_change::restart)
        {
            to_stop.push_back({(*running)->config, (*running)->address});
            (wanted ? result.restarted : result.stopped).push_back(tag);
            if (wanted)
            {
                to_start.push_back(new_inbound);
            }
        }
        else if (!active && wanted)
        {
            result.started.push_back(tag);
            to_start.push_back(new_inbound);
        }
        else if (!active && new_inbound && new_inbound->type != "tun")
        {
            log::warn("{}: {} inbounds are not supported by this build yet", tag, new_inbound->type);
        }
    }
    std::vector<std::shared_ptr<listener>> prepared;
    std::vector<std::function<void()>> updates;
    if (group_)
    {
        // Bind new ports first. Delay ports currently held by a departing listener (including port swaps).
        std::vector<const config::inbound_config*> deferred;
        std::string_view binding;
        try
        {
            for (const auto& [entry, inbound] : to_update)
            {
                binding = inbound->tag;
                // A listener that is waiting for its port takes the new settings when it is bound again.
                updates.push_back(
                    entry->running ? prepare_listener_update(*entry->running, *inbound, next_upstreams) : [] {}
                );
            }
            for (const auto* inbound : to_start)
            {
                binding = inbound->tag;
                const auto address = config::parse_listen(inbound->listen);
                bool reused = false;
                for (auto& old : to_stop)
                {
                    if (address && address->port == old.address.port
                        && config::is_udp_listener(old.original) == config::is_udp_listener(*inbound))
                    {
                        old.reused = true;
                        reused = true;
                    }
                }
                if (reused)
                {
                    deferred.push_back(inbound);
                }
                else
                {
                    prepared.push_back(bind_listener(*inbound, next_upstreams));
                }
            }
            for (auto& old : to_stop)
            {
                if (old.reused)
                {
                    binding = old.original.tag;
                    co_await stop_listener(binding);
                    old.stopped = true;
                }
            }
            for (const auto* inbound : deferred)
            {
                binding = inbound->tag;
                prepared.push_back(bind_listener(*inbound, next_upstreams));
            }
        }
        catch (const std::exception& error)
        {
            result = {};
            result.error = std::format("{}: {}", binding, error.what());
            prepared.clear();
            for (const auto& old : to_stop)
            {
                if (!old.stopped || !group_ || stop_requested_.load(std::memory_order_relaxed))
                {
                    continue;
                }
                std::shared_ptr<listener> restored;
                try
                {
                    // Reclaim the actual port even when the old configuration asked for an ephemeral one.
                    restored = bind_listener(pin_port(old.original, old.address.port), upstreams_);
                }
                catch (const std::exception& failure)
                {
                    result.error += std::format("; cannot restore {} yet: {}", old.original.tag, failure.what());
                    restored = std::make_shared<listener>();
                    restored->address = old.address;
                    record_failure(*restored);
                }
                restored->config = old.original;
                start_listener(std::move(restored));
            }
            log::error("configuration not applied: {}", result.error);
            co_return result;
        }
        for (const auto& old : to_stop)
        {
            if (!old.stopped)
            {
                co_await stop_listener(old.original.tag);
            }
        }
        if (!group_ || stop_requested_.load(std::memory_order_relaxed))
        {
            co_return apply_result{.error = "node stopping"};
        }
    }
    for (std::size_t i = 0; i < to_update.size(); ++i)
    {
        const auto& [entry, inbound] = to_update[i];
        updates[i]();
        entry->config = *inbound;
        log::info("{}: {} inbound updated in place", inbound->tag, inbound->type);
    }
    if (!changes.empty())
    {
        sessions_.set_limits(session_limits(*next), account_limits(*next));
    }
    if (changes.log_changed)
    {
        apply_log_level(*next);
    }
#ifndef TAUEDGE_GATEWAY_ONLY
    // The route monitor may have run while stop_listener() was suspended.
    if (tun_)
    {
        built->set_default_interface(tun_->egress_interface());
    }
#endif
    if (group_)
    {
        activate_upstreams(upstreams_, std::move(next_upstreams), *group_);
#ifndef TAUEDGE_GATEWAY_ONLY
        if (changes.tunnels_changed || refresh_tunnels)
        {
            activate_tunnels(tunnels_, std::move(next_tunnels), *group_);
        }
        if (rotate_ikev2)
        {
            rotate_ikev2();
            log::info("IKEv2 pre-shared keys rotated");
        }
        if (wireguard_ && next_wireguard)
        {
            const auto rotated = wireguard_->rotate_keys(*next_wireguard);
            next_wireguard.reset();
            if (rotated)
            {
                log::info("WireGuard keys rotated, reset {} peer sessions", rotated);
            }
        }
#endif
    }
    if (!changes.empty())
    {
        install(built);
    }
    if (old_config.node.services != next->node.services)
    {
        log::info("enabled services [{}]", join(config::effective_services(*next)));
    }
    if (rotate_management)
    {
        rotate_management();
        log::info("management signing keys rotated");
    }
    result.applied = true;
    before.reset();
    collect_retired();

    for (auto& entry : prepared)
    {
        start_listener(std::move(entry));
    }
    log::info(
        "configuration applied (generation {}): inbounds started [{}], stopped [{}], restarted [{}], updated "
        "[{}]; outbounds +{} -{} ~{}{}{}",
        generation(),
        join(result.started),
        join(result.stopped),
        join(result.restarted),
        join(result.updated),
        changes.outbounds_added.size(),
        changes.outbounds_removed.size(),
        changes.outbounds_changed.size(),
        changes.route_changed ? "; route changed" : "",
        changes.dns_changed ? "; dns changed" : ""
    );
    co_return result;
}

pace::task<void> edge_node::follow(config::config_source& source)
{
    auto events = source.subscribe(pace::this_context(), 1, true);
    // Subscribe before reading: a publication during startup must not fall into the gap.
    auto initial = source.current_event();
    const auto first_revision = initial.revision;
    (void)co_await apply_revision(std::move(initial.config), first_revision);
    for (;;)
    {
        auto event = co_await events.receive();
        if (!event)
        {
            co_return;
        }
        if (event->config && event->revision >= first_revision)
        {
            (void)co_await apply_revision(std::move(event->config), event->revision);
        }
    }
}
} // namespace tau::edge::node
