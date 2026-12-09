#pragma once

// Loopback helpers for the AnyTLS tests.

#include <pace/net.hpp>
#include <pace/runtime.hpp>

#include <array>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <tau/proxy/anytls/client.hpp>
#include <tau/proxy/anytls/server.hpp>

namespace tau::proxy::anytls::testing
{
// A test-only certificate for localhost / 127.0.0.1 / ::1, signed by a test CA (valid until 2126); the same pair as
// edge/tests/data/tls.
inline constexpr std::string_view test_ca_pem = R"(-----BEGIN CERTIFICATE-----
MIIBTjCB9qADAgECAgkA6QITcMxzkaEwCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwP
dGF1RURHRSB0ZXN0IENBMCAXDTI2MTIwOTA0NTkxMFoYDzIxMjYxMTE1MDQ1OTEw
WjAaMRgwFgYDVQQDDA90YXVFREdFIHRlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAS2t0DZoMdHtH+UxBPVSIDd5ed0ZpSxuigQzEwKpJwEj7ldVbEDe9yC
XlGe8IAEAm2yGcQDmeVv00haFYUM9M0noyMwITAPBgNVHRMBAf8EBTADAQH/MA4G
A1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNHADBEAiBgYPkchVNvqWlIkFUK/akt
qjg1KhgWvnWkgw/It5V6kwIgOUcwus5BojkNMCHLtO3bfKYRwp9umk4KdvnWLes0
cA8=
-----END CERTIFICATE-----
)";

inline constexpr std::string_view test_certificate_pem = R"(-----BEGIN CERTIFICATE-----
MIIBijCCATCgAwIBAgIJAPlH+/V+CDNgMAoGCCqGSM49BAMCMBoxGDAWBgNVBAMM
D3RhdUVER0UgdGVzdCBDQTAgFw0yNjEyMDkwNDU5MTBaGA8yMTI2MTExNTA0NTkx
MFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcD
QgAERIArFsaWdpfrtEiqNJyM0IPM+8/oOWnxQc190SetvjwAeZemKT1S7nqEE8rN
0D0nyrqAP2IeXyqiJaPaAs43jKNjMGEwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8E
BAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwLAYDVR0RBCUwI4IJbG9jYWxob3N0
hwR/AAABhxAAAAAAAAAAAAAAAAAAAAABMAoGCCqGSM49BAMCA0gAMEUCIFHoDWD3
SlR7A3ruum9c+kQzAxnmmdR6uSTyyFpMXCymAiEA/5IfpBsQIOX7vRLQ+aRbR1pF
R+BZXn2CQYIu0PdFBWA=
-----END CERTIFICATE-----
)";

inline constexpr std::string_view test_key_pem = R"(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg1HC7ASj5jfovHvPx
cqaIGWF8xETgOiv2NAG2IcgNZAihRANCAAREgCsWxpZ2l+u0SKo0nIzQg8z7z+g5
afFBzX3RJ62+PAB5l6YpPVLueoQTys3QPSfKuoA/Yh5fKqIlo9oCzjeM
-----END PRIVATE KEY-----
)";

/// 127.0.0.1:`port` (built field by field: GCC warns about partial aggregate initialization).
inline pace::tcp::endpoint loopback(std::uint16_t port)
{
    pace::tcp::endpoint endpoint;
    endpoint.address = "127.0.0.1";
    endpoint.port = port;
    return endpoint;
}

inline std::vector<std::byte> bytes_of(std::string_view text)
{
    const auto view = std::as_bytes(std::span(text));
    return {view.begin(), view.end()};
}

inline std::string text_of(std::span<const std::byte> bytes)
{
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

/// The std::error_code a task fails with; empty when it succeeds.
template <class T>
pace::task<std::error_code> failure_of(pace::task<T> work)
{
    try
    {
        (void)co_await std::move(work);
    }
    catch (const std::system_error& error)
    {
        co_return error.code();
    }
    co_return std::error_code{};
}

/// Echoes streams and datagrams; records what it was asked for.
class echo_handler final : public server_handler
{
public:
    struct record
    {
        destination target;
        std::string user;
    };

    std::vector<record> streams;
    /// The connection_info::source of every stream, in order.
    std::vector<std::optional<destination>> sources;
    std::vector<std::string> datagram_users;
    /// When set, streams to this port are closed at once without being touched.
    std::uint16_t refuse_port = 0;
    /// When set, streams to this port are not read until `release` is set.
    std::uint16_t hold_port = 0;
    bool release = false;

    pace::task<void> handle_stream_from(
        std::unique_ptr<stream> client,
        destination target,
        std::string user,
        connection_info from
    ) override
    {
        sources.push_back(from.source);
        return handle_stream(std::move(client), std::move(target), std::move(user));
    }

    pace::task<void> handle_stream(std::unique_ptr<stream> client, destination target, std::string user) override
    {
        streams.push_back({target, std::move(user)});
        if (refuse_port && target.port == refuse_port)
        {
            client->close();
            co_return;
        }
        if (hold_port && target.port == hold_port)
        {
            while (!release)
            {
                co_await client->context().sleep_for(std::chrono::milliseconds(10));
            }
        }
        std::vector<std::byte> buffer(64 * 1024);
        try
        {
            while (const auto size = co_await client->read_some(buffer))
            {
                co_await client->write_all(std::span(buffer).first(size));
            }
            co_await client->shutdown_write();
        }
        catch (const std::exception&)
        {
        }
    }

    pace::task<void> handle_datagram(std::unique_ptr<datagram_session> session, std::string user) override
    {
        datagram_users.push_back(std::move(user));
        std::vector<std::byte> buffer(64 * 1024);
        try
        {
            while (true)
            {
                const auto received = co_await session->receive(buffer);
                co_await session->send(received.peer, std::span(buffer).first(received.size));
            }
        }
        catch (const std::exception&)
        {
        }
    }
};

/// Runs `server` on `listener` until the context stops; owns both.
inline pace::task<void> run_server(
    pace::tcp::listener listener,
    std::shared_ptr<server> instance,
    std::shared_ptr<echo_handler> handler
)
{
    try
    {
        co_await instance->serve(listener);
    }
    catch (const std::exception&)
    {
    }
    (void)handler;
}

struct running_server
{
    std::uint16_t port = 0;
    std::shared_ptr<server> instance;
    std::shared_ptr<echo_handler> handler;
};

inline server_options test_server_options(bool tls = true)
{
    server_options options;
    options.users = {{"alice", "password"}, {"bob", "hunter2"}};
    options.tls.enabled = tls;
    if (tls)
    {
        options.tls.certificate_pem = std::string(test_certificate_pem);
        options.tls.private_key_pem = std::string(test_key_pem);
    }
    return options;
}

/// Starts a server on 127.0.0.1 with an echo handler.
inline running_server start_server(pace::io_context& io, server_options options)
{
    auto listener = pace::tcp::listen(io, loopback(0));
    running_server result;
    result.port = listener.local_endpoint().port;
    result.handler = std::make_shared<echo_handler>();
    result.instance = std::make_shared<server>(std::move(options), *result.handler);
    io.spawn(run_server(std::move(listener), result.instance, result.handler));
    return result;
}

inline destination local(std::uint16_t port)
{
    return destination{ipv4_address{{127, 0, 0, 1}}, port};
}

inline client_options test_client_options(std::uint16_t server_port, std::string password = "password", bool tls = true)
{
    client_options options;
    options.password = std::move(password);
    options.server = local(server_port);
    options.tls.enabled = tls;
    if (tls)
    {
        options.tls.server_name = "localhost";
        options.tls.ca_pem = std::string(test_ca_pem);
    }
    return options;
}

/// Writes `text` and reads as many bytes back.
inline pace::task<std::string> round_trip(stream& connection, std::string text)
{
    co_await connection.write_all(std::as_bytes(std::span(text)));
    std::string reply(text.size(), '\0');
    co_await pace::read_exact(connection, std::as_writable_bytes(std::span(reply)));
    co_return reply;
}

/// A transport that records every write_all call (one call = one "packet" of the padding scheme).
class recording_stream final : public stream
{
public:
    recording_stream(std::unique_ptr<stream> inner, std::shared_ptr<std::vector<std::vector<std::byte>>> writes)
        : inner_(std::move(inner))
        , writes_(std::move(writes))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        return inner_->read_some(buffer);
    }

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        writes_->emplace_back(bytes.begin(), bytes.end());
        return inner_->write_all(bytes);
    }

    pace::task<void> shutdown_write() override
    {
        return inner_->shutdown_write();
    }

    void close() noexcept override
    {
        inner_->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return inner_->context();
    }

private:
    std::unique_ptr<stream> inner_;
    std::shared_ptr<std::vector<std::vector<std::byte>>> writes_;
};

inline pace::task<std::unique_ptr<stream>> dial_recorded(
    std::uint16_t port,
    std::shared_ptr<std::vector<std::vector<std::byte>>> writes
)
{
    auto connection = co_await pace::tcp::connect(loopback(port));
    co_return std::make_unique<recording_stream>(make_stream(std::move(connection)), std::move(writes));
}
} // namespace tau::proxy::anytls::testing
