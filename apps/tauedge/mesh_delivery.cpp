#include <pace/runtime.hpp>
#include "mesh.hpp"

#include <charconv>
#include <random>

#include <edge/config/config.hpp>
#include <edge/node/node.hpp>
#ifndef _WIN32
#include <signal.h>
#include <sys/wait.h>

#include <spawn.h>
#ifdef __APPLE__
#include <crt_externs.h>
#else
extern char** environ;
#endif
#endif
namespace tau::mesh
{
using namespace std::chrono_literals;

namespace
{
// No shell or inherited diagnostics. A cancelled validation must also reap its child.
struct validator
{
#ifdef _WIN32
    PROCESS_INFORMATION process{};

    explicit validator(fs::path bin, const fs::path& input)
    {
        bin += ".exe";
        auto args = L"\"" + bin.wstring() + L"\" check -c \"" + input.wstring() + L"\"";
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        check(
            ::CreateProcessW(
                bin.c_str(),
                args.data(),
                nullptr,
                nullptr,
                FALSE,
                CREATE_NO_WINDOW,
                nullptr,
                nullptr,
                &startup,
                &process
            )
            != 0
        );
    }

    bool done()
    {
        auto status = ::WaitForSingleObject(process.hProcess, 0);
        if (status == WAIT_TIMEOUT)
        {
            return false;
        }
        DWORD code = 1;
        check(status == WAIT_OBJECT_0 && ::GetExitCodeProcess(process.hProcess, &code) && code == 0);
        return true;
    }

    ~validator()
    {
        if (::WaitForSingleObject(process.hProcess, 0) == WAIT_TIMEOUT)
        {
            ::TerminateProcess(process.hProcess, 1);
            ::WaitForSingleObject(process.hProcess, 1000);
        }
        ::CloseHandle(process.hProcess);
        ::CloseHandle(process.hThread);
    }
#else
    pid_t pid = -1;

    explicit validator(const fs::path& bin, const fs::path& input)
    {
        std::string program = bin.string(), command = "check", arg = "-c", file = input.string();
        char* argv[] = {program.data(), command.data(), arg.data(), file.data(), nullptr};
        posix_spawn_file_actions_t actions;
        check(posix_spawn_file_actions_init(&actions) == 0);
#ifdef __APPLE__
        auto env = *_NSGetEnviron();
#else
        auto env = environ;
#endif
        bool ok = posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0) == 0
                  && posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0) == 0
                  && posix_spawn_file_actions_adddup2(&actions, 1, 2) == 0
                  && posix_spawn(&pid, bin.c_str(), &actions, nullptr, argv, env) == 0;
        posix_spawn_file_actions_destroy(&actions);
        check(ok);
    }

    bool done()
    {
        int status = 0;
        auto result = ::waitpid(pid, &status, WNOHANG);
        if (!result || (result < 0 && errno == EINTR))
        {
            return false;
        }
        pid = -1;
        check(result > 0 && WIFEXITED(status) && !WEXITSTATUS(status), "service rejected delivery");
        return true;
    }

    ~validator()
    {
        if (pid > 0)
        {
            ::kill(pid, SIGKILL);
            while (::waitpid(pid, nullptr, 0) < 0 && errno == EINTR)
            {
            }
        }
    }
#endif
};

struct temporary
{
    fs::path path;

    ~temporary()
    {
        std::error_code ec;
        fs::remove(path, ec);
    }
};
} // namespace

pace::task<void> stage(const fs::path& root, const deployment& d, number version, std::function<void()> recheck)
{
    check(version > 0);
    auto directory = root / d.directory;
    auto base = "tauedge-" + d.program + "-" + d.instance + ".managed";
    auto dest = directory / (base + ".toml");
    local_file lock(directory / (base + ".lock"), local_file::mode::lock, "delivery");
    (void)lock.size();
    auto cfg = edge::config::load(root / d.config, edge::node::check);
    check(cfg && cfg->delivery);
    auto selected = [&](const auto& v) { return v.service == d.program && v.instance == d.instance; };
    auto& entries = *cfg->delivery;
    check(std::ranges::count_if(entries, selected) == 1);
    auto& entry = *std::ranges::find_if(entries, selected);
    check(entry.revision == static_cast<std::uint64_t>(version) && fs::path(entry.source).filename() == entry.source);
    auto marker = "# tauedge-managed-v1 " + d.program + " " + d.instance + " ";
    auto data = marker + std::to_string(version) + "\n" + read(directory / entry.source, 4 * limit);
    std::optional<local_file> editor;
    if (fs::exists(fs::symlink_status(dest)))
    {
        editor.emplace(dest, local_file::mode::editor, "delivery");
        auto prev = editor->read(4 * limit + 256);
        if (prev == data)
        {
            co_return;
        }
        check(prev.starts_with(marker));
        number rev = 0;
        auto [end, ec] = std::from_chars(prev.data() + marker.size(), prev.data() + prev.size(), rev);
        check(ec == std::errc{} && end != prev.data() + prev.size() && *end == '\n' && rev > 0 && version > rev);
    }
    auto path = directory / (".tauedge-" + std::to_string(std::random_device{}()) + ".tmp");
    files::publish(path, data, "delivery", files::publish_mode::create);
    temporary cleanup{path};
    validator process(root / d.bin_dir / ("tau" + d.program), path);
    while (!process.done())
    {
        co_await pace::sleep_for(15ms);
    }
    check(read(path, 4 * limit + 256) == data);
    recheck();
    files::publish(dest, data, "delivery", editor ? files::publish_mode::replace : files::publish_mode::create);
}
} // namespace tau::mesh
