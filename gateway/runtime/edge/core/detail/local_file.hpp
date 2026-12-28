#pragma once

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace tau::edge::detail::files
{
namespace fs = std::filesystem;

// A reader can lose the last name of its open file when a publisher
// atomically replaces the path. Never interpret the detached bytes as current.
struct unlinked_snapshot : std::runtime_error
{
    using std::runtime_error::runtime_error;
};

[[noreturn]] inline void io_failure(std::string_view owner, const char* operation)
{
#ifdef _WIN32
    const auto error = std::error_code(static_cast<int>(::GetLastError()), std::system_category());
#else
    const auto error = std::error_code(errno, std::generic_category());
#endif
    throw std::system_error(error, std::string(owner) + ": " + operation);
}

class local_file
{
public:
    enum class mode
    {
        lock,      ///< Stable sibling marker for a writer that repeatedly replaces a data file.
        temporary, ///< Exclusive creation for atomic publication.
        reader,    ///< Shared read of a single snapshot. Hold the handle to prevent cooperating editors.
        editor     ///< Exclusive read of an existing snapshot for one atomic replacement.
    };

    local_file(const fs::path& path, mode access, std::string_view owner)
        : owner_(owner)
    {
        const bool snapshot = access == mode::reader || access == mode::editor;
#ifdef _WIN32
        const DWORD sharing = access == mode::reader ? FILE_SHARE_READ : access == mode::editor ? FILE_SHARE_DELETE : 0;
        handle_ = ::CreateFileW(
            path.c_str(),
            snapshot ? GENERIC_READ : GENERIC_READ | GENERIC_WRITE,
            sharing,
            nullptr,
            snapshot               ? OPEN_EXISTING
            : access == mode::lock ? OPEN_ALWAYS
                                   : CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr
        );
        if (handle_ == INVALID_HANDLE_VALUE)
        {
            io_failure(owner_, "open file");
        }
#else
        const auto flags = O_CLOEXEC | O_NOFOLLOW | (snapshot ? O_RDONLY : O_WRONLY | O_CREAT)
                           | (access == mode::temporary ? O_EXCL : O_NONBLOCK);
        fd_ = ::open(path.c_str(), flags, 0600);
        if (fd_ == -1)
        {
            io_failure(owner_, "open file");
        }
        const auto lock = access == mode::reader ? LOCK_SH : LOCK_EX;
        if (access != mode::temporary && ::flock(fd_, lock | LOCK_NB) != 0)
        {
            const int error = errno;
            ::close(fd_);
            throw std::system_error(error, std::generic_category(), owner_ + ": lock file");
        }
#endif
    }

    local_file(const local_file&) = delete;
    local_file& operator=(const local_file&) = delete;

    ~local_file()
    {
#ifdef _WIN32
        ::CloseHandle(handle_);
#else
        ::close(fd_);
#endif
    }

    [[nodiscard]] std::uintmax_t size() const
    {
#ifdef _WIN32
        BY_HANDLE_FILE_INFORMATION info{};
        if (!::GetFileInformationByHandle(handle_, &info))
        {
            io_failure(owner_, "inspect lock file");
        }
        if (info.nNumberOfLinks != 1
            || (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)))
        {
            throw std::runtime_error(owner_ + ": invalid lock file");
        }
        return static_cast<std::uintmax_t>(info.nFileSizeHigh) << 32 | info.nFileSizeLow;
#else
        struct stat info{};
        if (::fstat(fd_, &info) != 0)
        {
            io_failure(owner_, "inspect lock file");
        }
        if (S_ISREG(info.st_mode) && info.st_nlink == 0)
        {
            throw unlinked_snapshot(owner_ + ": snapshot unlinked during read");
        }
        if (!S_ISREG(info.st_mode) || info.st_nlink != 1)
        {
            throw std::runtime_error(owner_ + ": invalid lock file");
        }
        return static_cast<std::uintmax_t>(info.st_size);
#endif
    }

    // Read through the locked handle. A separately opened path could name a different snapshot.
    [[nodiscard]] std::string read(std::size_t limit) const
    {
        const auto length = size();
        if (!length || length > limit)
        {
            throw std::runtime_error(owner_ + ": invalid snapshot size");
        }
        std::string text(static_cast<std::size_t>(length), '\0');
        std::size_t offset = 0;
        while (offset < text.size())
        {
#ifdef _WIN32
            DWORD count = 0;
            if (!::ReadFile(handle_, text.data() + offset, static_cast<DWORD>(text.size() - offset), &count, nullptr))
#else
            const auto count = ::read(fd_, text.data() + offset, text.size() - offset);
            if (count < 0 && errno == EINTR)
            {
                continue;
            }
            if (count < 0)
#endif
            {
                io_failure(owner_, "read");
            }
            if (count == 0)
            {
                throw std::runtime_error(owner_ + ": short read");
            }
            offset += static_cast<std::size_t>(count);
        }
        if (size() != length)
        {
            throw std::runtime_error(owner_ + ": file changed while reading");
        }
        return text;
    }

    void write_and_sync(std::string_view text)
    {
        while (!text.empty())
        {
#ifdef _WIN32
            DWORD written = 0;
            if (!::WriteFile(handle_, text.data(), static_cast<DWORD>(text.size()), &written, nullptr))
#else
            const auto written = ::write(fd_, text.data(), text.size());
            if (written < 0 && errno == EINTR)
            {
                continue;
            }
            if (written < 0)
#endif
            {
                io_failure(owner_, "write");
            }
            if (written == 0)
            {
                throw std::runtime_error(owner_ + ": short write");
            }
            text.remove_prefix(static_cast<std::size_t>(written));
        }
#ifdef _WIN32
        if (!::FlushFileBuffers(handle_))
#else
        if (::fsync(fd_) != 0)
#endif
        {
            io_failure(owner_, "flush file");
        }
    }

private:
    std::string owner_;
#ifdef _WIN32
    HANDLE handle_ = INVALID_HANDLE_VALUE;
#else
    int fd_ = -1;
#endif
};

enum class publish_mode
{
    replace,
    create
};

inline void publish(
    const fs::path& file,
    std::string_view text,
    std::string_view owner,
    publish_mode mode = publish_mode::replace
)
{
    auto temporary = file;
    temporary += ".tmp-" + std::to_string(std::random_device{}());
    bool remove = false;
    try
    {
        {
            local_file output(temporary, local_file::mode::temporary, owner);
            remove = true;
            output.write_and_sync(text);
        }
#ifdef _WIN32
        const auto flags = MOVEFILE_WRITE_THROUGH | (mode == publish_mode::replace ? MOVEFILE_REPLACE_EXISTING : 0);
        if (!::MoveFileExW(temporary.c_str(), file.c_str(), flags))
        {
            io_failure(owner, "publish file");
        }
#else
        if (mode == publish_mode::create)
        {
            // A same-directory hard link publishes a fully synced file without ever replacing another writer.
            if (::link(temporary.c_str(), file.c_str()) != 0 || ::unlink(temporary.c_str()) != 0)
            {
                io_failure(owner, "publish new file");
            }
        }
        else if (::rename(temporary.c_str(), file.c_str()) != 0)
        {
            io_failure(owner, "replace snapshot");
        }
#endif
        remove = false;
#ifndef _WIN32
        const int dir = ::open(file.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dir == -1)
        {
            io_failure(owner, "open directory");
        }
        const auto result = ::fsync(dir);
        const int error = errno;
        ::close(dir);
        if (result != 0)
        {
            throw std::system_error(error, std::generic_category(), std::string(owner) + ": flush directory");
        }
#endif
    }
    catch (...)
    {
        if (remove)
        {
            std::error_code ignored;
            fs::remove(temporary, ignored);
        }
        throw;
    }
}
} // namespace tau::edge::detail::files
