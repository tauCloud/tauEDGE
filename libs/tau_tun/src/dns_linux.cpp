// Linux DNS: systemd-resolved per-link settings through resolvectl, or a managed /etc/resolv.conf.
#if defined(__linux__) && !defined(__ANDROID__)

#include "device_impl.hpp"

#include <array>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <fstream>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

namespace tau::tun::detail
{
namespace
{
constexpr const char* resolv_conf = "/etc/resolv.conf";
constexpr const char* resolv_backup = "/etc/resolv.conf.tauedge-backup";

// Runs a command without a shell; returns its exit status, or -1 if it could not run.
int run(const std::vector<std::string>& arguments)
{
    std::vector<char*> argv;
    for (const auto& argument : arguments)
    {
        argv.push_back(const_cast<char*>(argument.c_str()));
    }
    argv.push_back(nullptr);
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    pid_t pid = 0;
    const int spawned = ::posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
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

bool resolved_running()
{
    struct stat info{};
    return ::stat("/run/systemd/resolve", &info) == 0 && S_ISDIR(info.st_mode) &&
           run({"resolvectl", "status", "--no-pager"}) == 0;
}

std::error_code apply_resolved(device::implementation& impl, const dns_settings& settings)
{
    const std::string& link = impl.name;
    std::vector<std::string> dns{"resolvectl", "dns", link};
    for (const auto& server : settings.servers)
    {
        dns.push_back(server.to_string());
    }
    // Routing domains ("~name") select the link; plain names are search domains. "~." takes every query.
    std::vector<std::string> domains{"resolvectl", "domain", link};
    if (settings.match_domains.empty())
    {
        domains.push_back("~.");
    }
    for (const auto& domain : settings.match_domains)
    {
        domains.push_back("~" + domain);
    }
    for (const auto& domain : settings.search_domains)
    {
        domains.push_back(domain);
    }
    const std::vector<std::string> route{"resolvectl", "default-route", link,
                                         settings.match_domains.empty() ? "yes" : "no"};
    const std::array<const std::vector<std::string>*, 3> commands{&dns, &domains, &route};
    for (const auto* command : commands)
    {
        if (run(*command) != 0)
        {
            run({"resolvectl", "revert", link});
            return std::make_error_code(std::errc::io_error);
        }
    }
    impl.dns_revert = [link] { run({"resolvectl", "revert", link}); };
    return {};
}

// Puts back a resolv.conf saved by an earlier run (normal close or crash).
void restore_resolv_conf()
{
    struct stat info{};
    if (::lstat(resolv_backup, &info) == 0)
    {
        std::rename(resolv_backup, resolv_conf);
    }
}

std::error_code apply_resolv_conf(device::implementation& impl, const dns_settings& settings)
{
    if (!settings.match_domains.empty())
    {
        return std::make_error_code(std::errc::operation_not_supported); // resolv.conf cannot split by domain
    }
    restore_resolv_conf();
    // rename() keeps a symlinked resolv.conf a symlink when it is restored.
    if (std::rename(resolv_conf, resolv_backup) != 0 && errno != ENOENT)
    {
        return {errno, std::generic_category()};
    }
    {
        std::ofstream file(resolv_conf, std::ios::trunc);
        file << "# Managed by tauEDGE for " << impl.name << "; restored when the tunnel closes.\n";
        for (const auto& server : settings.servers)
        {
            file << "nameserver " << server.to_string() << '\n';
        }
        if (!settings.search_domains.empty())
        {
            file << "search";
            for (const auto& domain : settings.search_domains)
            {
                file << ' ' << domain;
            }
            file << '\n';
        }
        if (!file)
        {
            restore_resolv_conf();
            return std::make_error_code(std::errc::io_error);
        }
    }
    impl.dns_revert = [] { restore_resolv_conf(); };
    return {};
}
} // namespace

std::error_code apply_dns(device::implementation& impl, const dns_settings& settings)
{
    if (impl.name.empty())
    {
        return std::make_error_code(std::errc::operation_not_supported); // adopted descriptor without a name
    }
    if (resolved_running())
    {
        return apply_resolved(impl, settings);
    }
    return apply_resolv_conf(impl, settings);
}
} // namespace tau::tun::detail

#endif
