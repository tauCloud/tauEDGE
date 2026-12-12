#pragma once

// Temporary configuration directories for the config tests.

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>

namespace tau::edge::testing
{
/// A fresh directory under the system's temporary directory, removed with everything in it at destruction.
class temp_directory
{
public:
    temp_directory()
    {
        static std::atomic<unsigned> counter{0};
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        path_ = std::filesystem::temp_directory_path()
                / ("tauedge-config-test-" + std::to_string(stamp) + "-" + std::to_string(counter++));
        std::filesystem::create_directories(path_);
    }

    temp_directory(const temp_directory&) = delete;
    temp_directory& operator=(const temp_directory&) = delete;

    ~temp_directory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept
    {
        return path_;
    }

    /// Writes `text` to `relative` (creating its directories) and returns the full path.
    std::filesystem::path write(const std::filesystem::path& relative, std::string_view text) const
    {
        const auto file = (path_ / relative).lexically_normal();
        std::filesystem::create_directories(file.parent_path());
        std::ofstream stream(file, std::ios::binary | std::ios::trunc);
        stream << text;
        return file;
    }

private:
    std::filesystem::path path_;
};
} // namespace tau::edge::testing
