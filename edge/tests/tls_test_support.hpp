#pragma once

// PACE-only TLS fixtures shared by gateway publication and proxy protocol tests.
#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include <pace/tls.hpp>

#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <utility>

namespace tau::edge::testing
{
inline const std::string protocol_test_data = TAUEDGE_TEST_DATA;

/// The test certificate for localhost and 127.0.0.1, its key and the CA that signed it, as TOML paths.
inline std::string certificate_file()
{
    return protocol_test_data + "/tls/localhost.pem";
}

inline std::string key_file()
{
    return protocol_test_data + "/tls/localhost.key";
}

inline std::string ca_file()
{
    return protocol_test_data + "/tls/ca.pem";
}

/// Accept TLS echo sessions and count successful handshakes.
inline pace::task<void> serve_site(pace::tcp::listener listener, pace::tls::config config, std::shared_ptr<int> count)
{
    const auto session =
        [](pace::tcp::stream client, pace::tls::config config, std::shared_ptr<int> count) -> pace::task<void>
    {
        try
        {
            pace::tls::stream secured(std::move(client), std::move(config), pace::tls::role::server);
            co_await secured.handshake();
            ++*count;
            std::array<std::byte, 4096> buffer{};
            while (const auto size = co_await secured.read_some(buffer))
            {
                co_await secured.write_all(std::span(buffer).first(size));
            }
        }
        catch (const std::exception&)
        {
        }
    };
    try
    {
        while (true)
        {
            listener.context().spawn(session(co_await listener.accept(), config, count));
        }
    }
    catch (const std::exception&)
    {
    }
}
} // namespace tau::edge::testing
