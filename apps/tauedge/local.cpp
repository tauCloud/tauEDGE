// The mesh process owns authorization. This private pipe carries one bounded
// JSON line per exchange and the UID reported by PACE, never a caller-supplied ID.
#include <pace/net/local.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/run.hpp>

#include <array>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>

#ifndef _WIN32
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#endif

namespace
{
using namespace std::chrono_literals;
constexpr std::size_t max_line = 8192;

pace::task<std::string> read_line(pace::local::stream& channel)
{
    std::array<std::byte, 1024> chunk;
    std::string line;
    for (;;)
    {
        const auto size = co_await channel.read_some(chunk);
        if (!size || line.size() + size > max_line)
        {
            throw std::invalid_argument("invalid local message size");
        }
        line.append(reinterpret_cast<const char*>(chunk.data()), size);
        if (line.contains('\n'))
        {
            if (line.find('\n') != line.size() - 1)
            {
                throw std::invalid_argument("expected a single local message");
            }
            co_return line;
        }
    }
}

std::string input_line()
{
    std::array<char, max_line + 1> data{};
    if (!std::cin.getline(data.data(), data.size()) || std::cin.eof()
        || std::cin.gcount() > static_cast<std::streamsize>(max_line))
    {
        throw std::runtime_error("invalid control pipe");
    }
    return std::string(data.data(), std::cin.gcount() - 1) + "\n";
}

pace::task<void> call(std::string path, std::uint64_t owner, std::string request)
{
    auto channel = co_await pace::local::connect(std::move(path));
    if (channel.peer_credentials().uid != owner)
    {
        throw std::runtime_error("unexpected local server uid");
    }
    co_await channel.write_all(std::as_bytes(std::span(request)));
    std::cout << (co_await read_line(channel)) << std::flush;
}

#ifndef _WIN32
pace::task<void> serve(std::string path)
{
    auto listener = pace::local::listen(std::move(path));
    std::cout << "ready\n" << std::flush;
    // The broker serializes local management calls. Check its pipe even when
    // idle, so exiting the parent releases the listener and its owned pathname.
    pollfd parent{0, POLLIN, 0};
    while (::poll(&parent, 1, 0) == 0)
    {
        try
        {
            auto stream = co_await pace::with_deadline(pace::deadline::after(250ms), listener.accept());
            try
            {
                const auto uid = stream.peer_credentials().uid;
                auto message = co_await pace::with_deadline(pace::deadline::after(2s), read_line(stream));
                std::cout << uid << ' ' << message << std::flush;
                if (!std::cout)
                {
                    co_return;
                }
                auto response = input_line();
                co_await pace::with_deadline(
                    pace::deadline::after(2s),
                    stream.write_all(std::as_bytes(std::span(response)))
                );
            }
            catch (const std::invalid_argument&)
            {
                // Reject a malformed request without interrupting other clients.
            }
            catch (const std::system_error&)
            {
                // Missing credentials, deadline, or a disconnected local client.
            }
        }
        catch (const std::system_error& e)
        {
            if (e.code() != std::errc::timed_out)
            {
                throw;
            }
        }
    }
}
#endif
} // namespace

int tau_local_main(int argc, char** argv)
{
    try
    {
        if (!pace::local::peer_credentials_supported())
        {
            throw std::runtime_error("local peer credentials unavailable");
        }
#ifndef _WIN32
        ::signal(SIGPIPE, SIG_IGN);
        if (argc == 3 && std::string_view(argv[1]) == "mesh-listen")
        {
            ::umask(0077);
            pace::run(serve(argv[2]));
            return 0;
        }
#endif
        if (argc == 4 && std::string_view(argv[1]) == "mesh-call")
        {
            const std::string_view text = argv[3];
            std::uint64_t uid{};
            const auto result = std::from_chars(text.data(), text.data() + text.size(), uid);
            if (result.ec == std::errc{} && result.ptr == text.data() + text.size())
            {
                pace::run(pace::with_deadline(pace::deadline::after(10s), call(argv[2], uid, input_line())));
                return 0;
            }
        }
        return 2;
    }
    catch (const std::exception&)
    {
        std::fputs("local mesh channel unavailable\n", stderr);
        return 1;
    }
}
