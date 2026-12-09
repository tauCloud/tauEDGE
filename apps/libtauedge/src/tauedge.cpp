// The C surface of tauedge.h over mobile::node. No exception crosses it: every entry point catches and maps to a
// status, and the message goes to the calling thread's last error.

#include "node.hpp"

#include <algorithm>
#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <new>
#include <string>

#include <edge/core/log.hpp>
#include <edge/core/version.hpp>
#include <tauedge.h>

struct tauedge_node
{
    std::unique_ptr<tau::edge::mobile::node> node;
};

namespace
{
namespace mobile = tau::edge::mobile;
namespace log = tau::edge::log;

thread_local std::string last_error;

tauedge_status fail(tauedge_status status, std::string message)
{
    try
    {
        last_error = std::move(message);
    }
    catch (...)
    {
        last_error.clear();
    }
    return status;
}

tauedge_status to_status(mobile::error_code code) noexcept
{
    switch (code)
    {
        case mobile::error_code::invalid_argument:
            return TAUEDGE_ERROR_INVALID_ARGUMENT;
        case mobile::error_code::invalid_config:
            return TAUEDGE_ERROR_INVALID_CONFIG;
        case mobile::error_code::invalid_state:
            return TAUEDGE_ERROR_INVALID_STATE;
        case mobile::error_code::bad_descriptor:
            return TAUEDGE_ERROR_BAD_DESCRIPTOR;
        case mobile::error_code::unsupported:
            return TAUEDGE_ERROR_UNSUPPORTED;
        case mobile::error_code::system:
            return TAUEDGE_ERROR_SYSTEM;
        case mobile::error_code::internal:
            return TAUEDGE_ERROR_INTERNAL;
    }
    return TAUEDGE_ERROR_INTERNAL;
}

tauedge_status report(const mobile::result<>& outcome)
{
    if (outcome)
    {
        return TAUEDGE_OK;
    }
    return fail(to_status(outcome.error().code), outcome.error().message);
}

/// Run `body` (returning tauedge_status) with exceptions mapped to TAUEDGE_ERROR_INTERNAL.
template <class Body>
tauedge_status guarded(Body&& body) noexcept
{
    try
    {
        return body();
    }
    catch (const std::bad_alloc&)
    {
        return fail(TAUEDGE_ERROR_INTERNAL, "out of memory");
    }
    catch (const std::exception& error)
    {
        return fail(TAUEDGE_ERROR_INTERNAL, error.what());
    }
    catch (...)
    {
        return fail(TAUEDGE_ERROR_INTERNAL, "unknown exception");
    }
}

tauedge_status null_argument(const char* name)
{
    return fail(TAUEDGE_ERROR_INVALID_ARGUMENT, std::string(name) + " is null");
}

// The process-wide log callback. Replaced under log_mutex; edge::log stops calling the old one before
// set_sink() returns, so the old record can be freed right after.
struct log_target
{
    tauedge_log_fn callback;
    void* context;
};

std::mutex log_mutex;
std::unique_ptr<log_target> current_log_target;

void forward_log(void* context, log::level severity, std::string_view message)
{
    const auto* target = static_cast<const log_target*>(context);
    tauedge_log_level level = TAUEDGE_LOG_INFO;
    switch (severity)
    {
        case log::level::debug:
            level = TAUEDGE_LOG_DEBUG;
            break;
        case log::level::info:
            level = TAUEDGE_LOG_INFO;
            break;
        case log::level::warn:
            level = TAUEDGE_LOG_WARN;
            break;
        case log::level::error:
            level = TAUEDGE_LOG_ERROR;
            break;
    }
    try
    {
        const std::string text(message); // NUL-terminated copy
        target->callback(target->context, level, text.c_str());
    }
    catch (...)
    {
        // Out of memory while logging: drop the message.
    }
}

mobile::limits from_c(const tauedge_limits& in) noexcept
{
    mobile::limits out;
    out.max_tcp_connections = in.max_tcp_connections;
    out.max_udp_sessions = in.max_udp_sessions;
    out.tcp_send_buffer = in.tcp_send_buffer;
    out.tcp_receive_buffer = in.tcp_receive_buffer;
    out.max_reassembly_bytes = in.max_reassembly_bytes;
    return out;
}
} // namespace

extern "C"
{
    const char* tauedge_version(void)
    {
        static const std::string version(tau::edge::version);
        return version.c_str();
    }

    const char* tauedge_status_string(int status)
    {
        switch (status)
        {
            case TAUEDGE_OK:
                return "ok";
            case TAUEDGE_ERROR_INVALID_ARGUMENT:
                return "invalid argument";
            case TAUEDGE_ERROR_INVALID_CONFIG:
                return "invalid configuration";
            case TAUEDGE_ERROR_INVALID_STATE:
                return "invalid state";
            case TAUEDGE_ERROR_BAD_DESCRIPTOR:
                return "bad descriptor";
            case TAUEDGE_ERROR_UNSUPPORTED:
                return "not supported on this platform";
            case TAUEDGE_ERROR_SYSTEM:
                return "system error";
            case TAUEDGE_ERROR_INTERNAL:
                return "internal error";
        }
        return "unknown status";
    }

    const char* tauedge_last_error(void)
    {
        return last_error.c_str();
    }

    void tauedge_set_log_callback(tauedge_log_fn callback, void* context)
    {
        try
        {
            const std::lock_guard lock(log_mutex);
            std::unique_ptr<log_target> replacement;
            if (callback != nullptr)
            {
                replacement = std::make_unique<log_target>(log_target{callback, context});
                log::set_sink(&forward_log, replacement.get());
            }
            else
            {
                log::set_sink(nullptr, nullptr);
            }
            current_log_target = std::move(replacement);
        }
        catch (...)
        {
            // Out of memory: keep the previous target.
        }
    }

    void tauedge_set_log_level(int level)
    {
        switch (level)
        {
            case TAUEDGE_LOG_DEBUG:
                log::set_level(log::level::debug);
                break;
            case TAUEDGE_LOG_INFO:
                log::set_level(log::level::info);
                break;
            case TAUEDGE_LOG_WARN:
                log::set_level(log::level::warn);
                break;
            case TAUEDGE_LOG_ERROR:
                log::set_level(log::level::error);
                break;
        }
    }

    void tauedge_default_limits(tauedge_limits* limits)
    {
        if (limits == nullptr)
        {
            return;
        }
        const mobile::limits defaults;
        limits->size = sizeof(tauedge_limits);
        limits->max_tcp_connections = defaults.max_tcp_connections;
        limits->max_udp_sessions = defaults.max_udp_sessions;
        limits->tcp_send_buffer = defaults.tcp_send_buffer;
        limits->tcp_receive_buffer = defaults.tcp_receive_buffer;
        limits->max_reassembly_bytes = defaults.max_reassembly_bytes;
    }

    tauedge_status tauedge_create(const char* config_toml, tauedge_node** out)
    {
        return guarded(
            [&]
            {
                if (out == nullptr)
                {
                    return null_argument("out");
                }
                *out = nullptr;
                if (config_toml == nullptr)
                {
                    return null_argument("config_toml");
                }
                auto created = mobile::node::create(config_toml);
                if (!created)
                {
                    return fail(to_status(created.error().code), created.error().message);
                }
                *out = new tauedge_node{std::move(*created)};
                return TAUEDGE_OK;
            }
        );
    }

    void tauedge_destroy(tauedge_node* node)
    {
        try
        {
            delete node;
        }
        catch (...)
        {
            // ~node does not throw; nothing to report to.
        }
    }

    tauedge_status tauedge_start(tauedge_node* node)
    {
        return guarded([&] { return node == nullptr ? null_argument("node") : report(node->node->start()); });
    }

    tauedge_status tauedge_stop(tauedge_node* node)
    {
        return guarded([&] { return node == nullptr ? null_argument("node") : report(node->node->stop()); });
    }

    tauedge_status tauedge_set_limits(tauedge_node* node, const tauedge_limits* limits)
    {
        return guarded(
            [&]
            {
                if (node == nullptr)
                {
                    return null_argument("node");
                }
                if (limits == nullptr)
                {
                    return null_argument("limits");
                }
                if (limits->size < sizeof(tauedge_limits))
                {
                    return fail(TAUEDGE_ERROR_INVALID_ARGUMENT, "limits->size is smaller than sizeof(tauedge_limits)");
                }
                return report(node->node->set_limits(from_c(*limits)));
            }
        );
    }

    tauedge_status tauedge_set_protect_callback(tauedge_node* node, tauedge_protect_fn callback, void* context)
    {
        return guarded(
            [&]
            {
                if (node == nullptr)
                {
                    return null_argument("node");
                }
                mobile::protect_function protect;
                if (callback != nullptr)
                {
                    // Only Android protects sockets, and its descriptors are ints.
                    protect = [callback, context](pace::native_socket_type socket)
                    { return callback(context, static_cast<int>(socket)) != 0; };
                }
                return report(node->node->set_protect(std::move(protect)));
            }
        );
    }

    tauedge_status tauedge_attach_tun(tauedge_node* node, int fd, uint32_t mtu, int framing, int take_ownership)
    {
        return guarded(
            [&]
            {
                if (node == nullptr)
                {
                    return null_argument("node");
                }
                tau::tun::framing packet_framing = tau::tun::framing::none;
                switch (framing)
                {
                    case TAUEDGE_FRAMING_NONE:
                        packet_framing = tau::tun::framing::none;
                        break;
                    case TAUEDGE_FRAMING_ADDRESS_FAMILY:
                        packet_framing = tau::tun::framing::address_family;
                        break;
                    default:
                        return fail(TAUEDGE_ERROR_INVALID_ARGUMENT, "unknown framing");
                }
                return report(node->node->attach_tun(fd, mtu, packet_framing, take_ownership != 0));
            }
        );
    }

    tauedge_status tauedge_detach_tun(tauedge_node* node)
    {
        return guarded([&] { return node == nullptr ? null_argument("node") : report(node->node->detach_tun()); });
    }

    int tauedge_find_utun_descriptor(void)
    {
#if defined(__APPLE__)
        try
        {
            return tau::tun::device::find_utun_descriptor().value_or(-1);
        }
        catch (...)
        {
            return -1;
        }
#else
        return -1;
#endif
    }

    tauedge_status tauedge_notify_network_change(tauedge_node* node, const char* interface_name)
    {
        return guarded(
            [&]
            {
                if (node == nullptr)
                {
                    return null_argument("node");
                }
                node->node->notify_network_change(
                    interface_name == nullptr ? std::string() : std::string(interface_name)
                );
                return TAUEDGE_OK;
            }
        );
    }

    tauedge_status tauedge_get_stats(const tauedge_node* node, tauedge_stats* stats)
    {
        return guarded(
            [&]
            {
                if (node == nullptr)
                {
                    return null_argument("node");
                }
                if (stats == nullptr)
                {
                    return null_argument("stats");
                }
                if (stats->size < sizeof(std::uint32_t))
                {
                    return fail(TAUEDGE_ERROR_INVALID_ARGUMENT, "stats->size is not set");
                }
                const auto current = node->node->stats();
                tauedge_stats full{};
                full.size = sizeof(tauedge_stats);
                full.running = current.running ? 1 : 0;
                full.tun_attached = current.tun_attached ? 1 : 0;
                full.uptime_ms = static_cast<std::uint64_t>(current.uptime.count());
                full.tun_packets_in = current.tun_packets_in;
                full.tun_packets_out = current.tun_packets_out;
                full.tun_bytes_in = current.tun_bytes_in;
                full.tun_bytes_out = current.tun_bytes_out;
                full.tun_packets_dropped = current.tun_packets_dropped;
                full.tcp_connections = current.tcp_connections;
                full.udp_sessions = current.udp_sessions;
                full.network_changes = current.network_changes;
                // An older caller's smaller struct gets the fields it knows; `size` reports how much was written.
                const std::size_t written = std::min<std::size_t>(stats->size, sizeof(tauedge_stats));
                std::memcpy(stats, &full, written);
                stats->size = static_cast<std::uint32_t>(written);
                return TAUEDGE_OK;
            }
        );
    }

} // extern "C"
