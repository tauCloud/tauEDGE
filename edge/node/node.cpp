#include <algorithm>
#include <chrono>
#include <exception>
#include <format>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/config/diff.hpp>
#include <edge/core/detail/session_text.hpp>
#include <edge/core/inbound/anytls.hpp>
#include <edge/core/inbound/http.hpp>
#include <edge/core/inbound/hysteria2.hpp>
#include <edge/core/inbound/mixed.hpp>
#include <edge/core/inbound/socks.hpp>
#include <edge/core/inbound/vless.hpp>
#include <edge/core/log.hpp>
#include <edge/node/build.hpp>
#include <edge/node/node.hpp>

namespace tau::edge::node
{
namespace
{
const config::inbound_config* find_inbound(const config::edge_config& config, std::string_view tag)
{
    const auto found = std::ranges::find(config.inbound, tag, &config::inbound_config::tag);
    return found == config.inbound.end() ? nullptr : &*found;
}

/// `inbound` without its sniff settings, which the router reads (they need no new listener).
config::inbound_config without_sniff(config::inbound_config inbound)
{
    inbound.sniff.reset();
    inbound.sniff_override_destination.reset();
    inbound.sniff_timeout.reset();
    return inbound;
}

/// Whether two inbounds need different listeners: anything but the sniff settings changed.
bool listener_changed(const config::inbound_config& before, const config::inbound_config& after)
{
    return without_sniff(before) != without_sniff(after);
}

/// Whether only the users changed (and the sniff settings), on an inbound that can take a new user table running.
bool only_users_changed(const config::inbound_config& before, const config::inbound_config& after)
{
    if (after.type != "anytls" && after.type != "vless")
    {
        return false;
    }
    auto same = without_sniff(before);
    same.users = after.users;
    return same == without_sniff(after);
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
    if (const auto index = find_tun_inbound(config))
    {
        if (auto plan = plan_tun(config, *index); !plan)
        {
            problems.insert(problems.end(), plan.error().begin(), plan.error().end());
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

    pace::task<void> handle_stream(session_meta session, std::unique_ptr<stream> client) override
    {
        const auto generation = owner_.current();
        auto& next = tun_ ? generation->tun_handler() : generation->handler();
        co_await next.handle_stream(std::move(session), std::move(client));
    }

    pace::task<void> handle_datagram(session_meta session, std::unique_ptr<datagram_session> client) override
    {
        const auto generation = owner_.current();
        auto& next = tun_ ? generation->tun_handler() : generation->handler();
        co_await next.handle_datagram(std::move(session), std::move(client));
    }

private:
    edge_node& owner_;
    bool tun_;
};

/// A running inbound and its task in run()'s group.
struct edge_node::listener
{
    config::inbound_config config;
    std::unique_ptr<inbound> running;
    std::optional<pace::join_handle<void>> done;
};

edge_node::edge_node(std::shared_ptr<pipeline> first, node_options options)
    : options_(options)
    , proxy_handler_(std::make_unique<dispatcher>(*this, false))
    , tun_handler_(std::make_unique<dispatcher>(*this, true))
    , current_(std::move(first))
{
}

edge_node::~edge_node()
{
    listeners_.clear();
    tun_.reset(); // closes the device while the generations' outbounds still exist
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
    pipeline_options settings;
    settings.default_interface = tun ? tun->egress_interface() : std::nullopt;
    std::shared_ptr<pipeline> first;
    try
    {
        first = std::make_shared<pipeline>(config, settings);
    }
    catch (const std::exception& error)
    {
        return std::unexpected(std::string(error.what()));
    }
    std::unique_ptr<edge_node> node(new edge_node(std::move(first), options));
    node->tun_ = std::move(tun);
    node->default_interface_ = settings.default_interface;
    return node;
}

std::size_t edge_node::workers() const noexcept
{
    return tun_ ? tun_->workers() : 1;
}

std::shared_ptr<pipeline> edge_node::current() const
{
    const std::lock_guard lock(mutex_);
    return current_;
}

std::uint64_t edge_node::generation() const noexcept
{
    const std::lock_guard lock(mutex_);
    return generation_;
}

std::optional<pace::tcp::endpoint> edge_node::listening(std::string_view tag) const
{
    for (const auto& entry : listeners_)
    {
        if (entry->config.tag == tag)
        {
            const auto bound = entry->running->bound_address();
            return pace::tcp::endpoint{bound.host, bound.port};
        }
    }
    return std::nullopt;
}

void edge_node::install(std::shared_ptr<pipeline> next)
{
    const std::lock_guard lock(mutex_);
    retired_.push_back(std::exchange(current_, std::move(next)));
    ++generation_;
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

void edge_node::start_listener(const config::inbound_config& inbound)
{
    auto entry = std::make_shared<listener>();
    entry->config = inbound;
    auto& io = pace::this_context();
    if (inbound.type == "anytls")
    {
        entry->running = std::make_unique<anytls_inbound>(io, make_anytls_inbound_options(inbound), *proxy_handler_);
    }
    else if (inbound.type == "vless")
    {
        entry->running = std::make_unique<vless_inbound>(io, make_vless_inbound_options(inbound), *proxy_handler_);
    }
    else if (inbound.type == "hysteria2")
    {
        entry->running =
            std::make_unique<hysteria2_inbound>(io, make_hysteria2_inbound_options(inbound), *proxy_handler_);
    }
    else if (inbound.type == "mixed")
    {
        entry->running = std::make_unique<mixed_inbound>(io, make_proxy_inbound_options(inbound), *proxy_handler_);
    }
    else if (inbound.type == "socks")
    {
        entry->running = std::make_unique<socks_inbound>(io, make_proxy_inbound_options(inbound), *proxy_handler_);
    }
    else
    {
        entry->running = std::make_unique<http_inbound>(io, make_proxy_inbound_options(inbound), *proxy_handler_);
    }
    const auto bound = entry->running->bound_address();
    log::info(
        "{}: {} inbound listening on {}{}",
        inbound.tag,
        inbound.type,
        detail::format_target(bound),
        inbound.type == "hysteria2" ? "/udp" : ""
    );
    if (group_)
    {
        entry->done = group_->spawn(serve_listener(entry));
    }
    listeners_.push_back(std::move(entry));
}

pace::task<void> edge_node::serve_listener(std::shared_ptr<listener> entry)
{
    try
    {
        co_await entry->running->run();
    }
    catch (const std::system_error& error)
    {
        if (error.code() != std::errc::operation_canceled)
        {
            log::error("{}: listener failed: {}", entry->config.tag, error.what());
        }
    }
    catch (const std::exception& error)
    {
        log::error("{}: listener failed: {}", entry->config.tag, error.what());
    }
}

void edge_node::update_users(listener& entry, const config::inbound_config& next)
{
    if (auto* anytls = dynamic_cast<anytls_inbound*>(entry.running.get()))
    {
        anytls->update_users(make_anytls_users(next));
    }
    else if (auto* vless = dynamic_cast<vless_inbound*>(entry.running.get()))
    {
        vless->set_users(make_vless_users(next));
    }
    entry.config = next;
    log::info("{}: {} inbound users updated ({} users)", next.tag, next.type, next.users ? next.users->size() : 0);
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
    entry->running->stop();
    if (entry->done)
    {
        auto done = std::move(*entry->done);
        entry->done.reset();
        co_await std::move(done);
    }
    log::info("{}: {} inbound stopped", entry->config.tag, entry->config.type);
}

pace::task<void> edge_node::run(pace::runtime& workers)
{
    if (stop_requested_.load(std::memory_order_relaxed))
    {
        co_return;
    }
    try
    {
        co_await pace::with_cancellation(
            stop_source_.token(),
            [this, &workers]()
            {
                return pace::with_task_group(
                    [this, &workers](pace::task_group& group) -> pace::task<void>
                    {
                        struct detach
                        {
                            edge_node& owner;

                            ~detach()
                            {
                                owner.group_ = nullptr;
                            }
                        } guard{*this};

                        group_ = &group;
                        const auto generation = current();
                        for (const auto& inbound : generation->configuration().inbound)
                        {
                            if (is_listener_inbound(inbound))
                            {
                                start_listener(inbound);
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
                        for (;;)
                        {
                            co_await pace::sleep_for(std::chrono::hours(1));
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
            listeners_.clear();
            throw;
        }
    }
    listeners_.clear();
}

void edge_node::stop() noexcept
{
    stop_requested_.store(true, std::memory_order_relaxed);
    stop_source_.request_cancellation();
    if (tun_)
    {
        tun_->stop();
    }
}

pace::task<apply_result> edge_node::apply(std::shared_ptr<const config::edge_config> next)
{
    apply_result result;
    const auto before = current();
    const auto& old_config = before->configuration();
    const auto changes = config::diff(old_config, *next);
    if (changes.empty())
    {
        result.applied = true;
        co_return result;
    }

    pipeline_options settings;
    {
        const std::lock_guard lock(mutex_);
        settings.default_interface = default_interface_;
    }
    settings.previous = before.get();
    std::shared_ptr<pipeline> built;
    try
    {
        built = std::make_shared<pipeline>(next, settings);
    }
    catch (const std::exception& error)
    {
        result.error = error.what();
        log::error("configuration not applied, the previous one stays in effect: {}", result.error);
        co_return result;
    }
    if (changes.log_changed)
    {
        apply_log_level(*next);
    }
    install(built);
    result.applied = true;

    // What only the next start applies.
    if (changes.node_changed)
    {
        log::warn("[node], [backend] and [vnet] changes apply at the next start");
    }
    const auto is_tun = [&](const std::string& tag)
    {
        const auto* old_inbound = find_inbound(old_config, tag);
        const auto* new_inbound = find_inbound(*next, tag);
        return (old_inbound && old_inbound->type == "tun") || (new_inbound && new_inbound->type == "tun");
    };

    // Listeners: stop what went or changed, then start what came or changed (a port may move between them).
    std::vector<std::string> tags = changes.inbounds_removed;
    tags.insert(tags.end(), changes.inbounds_changed.begin(), changes.inbounds_changed.end());
    tags.insert(tags.end(), changes.inbounds_added.begin(), changes.inbounds_added.end());
    std::vector<const config::inbound_config*> to_start;
    for (const auto& tag : tags)
    {
        if (is_tun(tag))
        {
            log::warn("{}: TUN inbound changes apply at the next start (its sessions use the new rules now)", tag);
            continue;
        }
        const auto* new_inbound = find_inbound(*next, tag);
        const bool wanted = new_inbound && is_listener_inbound(*new_inbound);
        const auto running =
            std::ranges::find_if(listeners_, [&](const auto& entry) { return entry->config.tag == tag; });
        const bool active = running != listeners_.end();
        if (active && wanted && listener_changed((*running)->config, *new_inbound)
            && only_users_changed((*running)->config, *new_inbound))
        {
            update_users(**running, *new_inbound);
            result.updated.push_back(tag);
        }
        else if (active && (!wanted || listener_changed((*running)->config, *new_inbound)))
        {
            co_await stop_listener(tag);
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
    if (group_)
    {
        for (const auto* inbound : to_start)
        {
            try
            {
                start_listener(*inbound);
            }
            catch (const std::exception& error)
            {
                log::error("{}: cannot listen: {}", inbound->tag, error.what());
                result.error += std::format("{}{}: {}", result.error.empty() ? "" : "; ", inbound->tag, error.what());
                std::erase(result.started, inbound->tag);
                std::erase(result.restarted, inbound->tag);
            }
        }
    }
    log::info(
        "configuration applied (generation {}): inbounds started [{}], stopped [{}], restarted [{}], users updated "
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
    auto events = source.subscribe(pace::this_context());
    for (;;)
    {
        auto event = co_await events.receive();
        if (!event)
        {
            co_return;
        }
        if (event->status == config::reload_status::applied && event->config)
        {
            (void)co_await apply(event->config);
        }
    }
}
} // namespace tau::edge::node
