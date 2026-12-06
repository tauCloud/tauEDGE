// FreeBSD DNS: resolvconf(8) from the base system (openresolv). A full tunnel registers the device's resolvers
// exclusively (-x), so resolv.conf lists only them until the device closes; split DNS needs a local resolver
// that openresolv feeds per domain (local_unbound), which the base system does not run by default.
#if defined(__FreeBSD__)

#include "device_impl.hpp"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <spawn.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern char** environ;

namespace tau::tun::detail
{
namespace
{
// Runs resolvconf with `input` on its standard input; returns its exit status, or -1 if it could not run.
int resolvconf(const std::vector<std::string>& arguments, const std::string& input)
{
    char path[] = "/tmp/tauedge-resolvconf.XXXXXX";
    const int fd = ::mkstemp(path);
    if (fd < 0)
    {
        return -1;
    }
    (void)::write(fd, input.data(), input.size());
    ::close(fd);
    std::vector<char*> argv{const_cast<char*>("/sbin/resolvconf")};
    for (const auto& argument : arguments)
    {
        argv.push_back(const_cast<char*>(argument.c_str()));
    }
    argv.push_back(nullptr);
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, path, O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    pid_t pid = 0;
    const int spawned = ::posix_spawn(&pid, argv[0], &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    ::unlink(path);
    if (spawned != 0)
    {
        return -1;
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0)
    {
        if (errno != EINTR)
        {
            return -1;
        }
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
} // namespace

std::error_code apply_dns(device::implementation& impl, const dns_settings& settings)
{
    if (!settings.match_domains.empty() || impl.name.empty())
    {
        return std::make_error_code(std::errc::operation_not_supported);
    }
    std::string conf;
    for (const auto& server : settings.servers)
    {
        conf += "nameserver " + server.to_string() + "\n";
    }
    if (!settings.search_domains.empty())
    {
        conf += "search";
        for (const auto& domain : settings.search_domains)
        {
            conf += " " + domain;
        }
        conf += "\n";
    }
    const std::string name = impl.name;
    // A crashed process may have left this interface's entry; -a replaces it.
    if (resolvconf({"-x", "-a", name}, conf) != 0)
    {
        return std::make_error_code(std::errc::operation_not_supported); // resolvconf missing or refusing
    }
    impl.dns_revert = [name] { (void)resolvconf({"-d", name}, {}); };
    return {};
}
} // namespace tau::tun::detail

#endif
