#include <pace/runtime/on.hpp>
#include <pace/runtime/task_group.hpp>

#include <stdexcept>
#include <utility>

#include <edge/core/tun/tun_workers.hpp>

namespace tau::edge::tun
{
tun_inbound_group::tun_inbound_group(
    std::string tag,
    tau::tun::stack_config config,
    session_handler& handler,
    tun_inbound_options options
)
    : tag_(std::move(tag))
    , config_(std::move(config))
    , handler_(handler)
    , options_(options)
{
}

tun_inbound& tun_inbound_group::add(packet_io& io)
{
    auto config = config_;
    if (config.seed)
    {
        *config.seed += engines_.size(); // distinct initial sequence numbers per stack
    }
    engines_.push_back(std::make_unique<tun_inbound>(io, tag_, std::move(config), handler_, options_));
    return *engines_.back();
}

pace::task<void> tun_inbound_group::run()
{
    if (engines_.empty())
    {
        throw std::logic_error("tau::edge::tun::tun_inbound_group::run() without engines");
    }
    co_await pace::with_task_group(
        [this](pace::task_group& group) -> pace::task<void>
        {
            for (auto& engine : engines_)
            {
                (void)group.spawn(pace::on(engine->context(), engine->run()));
            }
            co_return;
        }
    );
}

void tun_inbound_group::stop() noexcept
{
    for (auto& engine : engines_)
    {
        engine->stop();
    }
}

#if defined(__linux__)
std::expected<device_queues, std::error_code> open_device_queues(pace::runtime& workers, tau::tun::device& device)
{
    device_queues queues;
    queues.extra.reserve(workers.size() - 1);
    for (std::size_t i = 1; i < workers.size(); ++i)
    {
        auto queue = device.open_queue();
        if (!queue)
        {
            return std::unexpected(queue.error());
        }
        queues.extra.push_back(std::move(*queue));
    }
    queues.io.push_back(std::make_unique<device_packet_io>(workers.context(0), device));
    for (std::size_t i = 1; i < workers.size(); ++i)
    {
        queues.io.push_back(std::make_unique<device_packet_io>(workers.context(i), queues.extra[i - 1]));
    }
    return queues;
}
#endif
} // namespace tau::edge::tun
