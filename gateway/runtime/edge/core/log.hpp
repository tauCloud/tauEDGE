#pragma once

#include <format>
#include <string_view>

namespace tau::edge::log
{
enum class level
{
    debug,
    info,
    warn,
    error,
};

/// Messages below this level are dropped. Not synchronized: set it before starting workers.
void set_level(level minimum) noexcept;
[[nodiscard]] level current_level() noexcept;
/// Parse "debug" / "info" / "warn" / "error".
[[nodiscard]] bool parse_level(std::string_view text, level& out) noexcept;

/// Where messages go instead of stderr (the mobile C API forwards them to the app). The sink runs on the thread
/// that logs, one call at a time, and must not log itself. Null restores stderr.
using sink_function = void (*)(void* context, level severity, std::string_view message);
void set_sink(sink_function sink, void* context) noexcept;

void write(level severity, std::string_view message);

template <class... Args>
void debug(std::format_string<Args...> format, Args&&... args)
{
    if (current_level() <= level::debug)
    {
        write(level::debug, std::format(format, std::forward<Args>(args)...));
    }
}

template <class... Args>
void info(std::format_string<Args...> format, Args&&... args)
{
    if (current_level() <= level::info)
    {
        write(level::info, std::format(format, std::forward<Args>(args)...));
    }
}

template <class... Args>
void warn(std::format_string<Args...> format, Args&&... args)
{
    if (current_level() <= level::warn)
    {
        write(level::warn, std::format(format, std::forward<Args>(args)...));
    }
}

template <class... Args>
void error(std::format_string<Args...> format, Args&&... args)
{
    write(level::error, std::format(format, std::forward<Args>(args)...));
}
} // namespace tau::edge::log
