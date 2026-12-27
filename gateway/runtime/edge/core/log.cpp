#include <atomic>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <print>

#include <edge/core/log.hpp>

namespace tau::edge::log
{
namespace
{
std::atomic<level> minimum_level{level::info};
std::mutex output_mutex;
// Guarded by output_mutex, so a sink being replaced is never called afterwards.
sink_function output_sink = nullptr;
void* output_context = nullptr;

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

void set_sink(sink_function sink, void* context) noexcept
{
    const std::lock_guard lock(output_mutex);
    output_sink = sink;
    output_context = context;
}

void write(level severity, std::string_view message)
{
    const std::lock_guard lock(output_mutex);
    if (output_sink != nullptr)
    {
        output_sink(output_context, severity, message);
        return;
    }
    const auto now = std::chrono::floor<std::chrono::milliseconds>(std::chrono::system_clock::now());
    std::println(stderr, "{:%FT%T}Z {:5} {}", now, name(severity), message);
}
} // namespace tau::edge::log
