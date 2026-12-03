#include <edge/core/log.hpp>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <print>

namespace tau::edge::log
{
namespace
{
std::atomic<level> minimum_level{level::info};
std::mutex output_mutex;

std::string_view name(level severity) noexcept
{
    switch (severity)
    {
    case level::debug:
        return "DEBUG";
    case level::info:
        return "INFO";
    case level::warn:
        return "WARN";
    case level::error:
        return "ERROR";
    }
    return "?";
}
} // namespace

void set_level(level value) noexcept
{
    minimum_level.store(value, std::memory_order_relaxed);
}

level current_level() noexcept
{
    return minimum_level.load(std::memory_order_relaxed);
}

bool parse_level(std::string_view text, level& out) noexcept
{
    if (text == "debug")
    {
        out = level::debug;
    }
    else if (text == "info")
    {
        out = level::info;
    }
    else if (text == "warn")
    {
        out = level::warn;
    }
    else if (text == "error")
    {
        out = level::error;
    }
    else
    {
        return false;
    }
    return true;
}

void write(level severity, std::string_view message)
{
    const auto now = std::chrono::floor<std::chrono::milliseconds>(std::chrono::system_clock::now());
    const std::lock_guard lock(output_mutex);
    std::println(stderr, "{:%FT%T}Z {:5} {}", now, name(severity), message);
}
} // namespace tau::edge::log
