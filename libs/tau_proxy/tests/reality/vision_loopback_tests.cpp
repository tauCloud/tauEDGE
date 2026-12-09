// TLS in VLESS (xtls-rprx-vision) in REALITY over loopback: the test client is PACE's TLS client for the REALITY
// handshake, detached and resumed as a reality::connection so that Vision can leave the outer TLS per direction.

#include "reality_support.hpp"

#include <doctest/doctest.h>
#include <tau/proxy/vless/client.hpp>
#include <tau/proxy/vless/server.hpp>

using namespace tau::proxy;
using namespace tau::proxy::testing;

namespace
{
const auto vision_id = *uuid::parse("b831381d-6324-4d53-ad4f-8cda48b30811");

/// Owns a tau::proxy::stream as a pace::byte_stream value (for pace::tls::stream's generic transport).
class owned_stream
{
public:
    explicit owned_stream(std::unique_ptr<stream> inner)
        : inner_(std::move(inner))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer)
    {
        return inner_->read_some(buffer);
    }

    pace::task<void> write_all(std::span<const std::byte> bytes)
    {
        return inner_->write_all(bytes);
    }

    pace::task<void> shutdown_write()
    {
        return inner_->shutdown_write();
    }

    void close() noexcept
    {
        inner_->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept
    {
        return inner_->context();
    }

private:
    std::unique_ptr<stream> inner_;
};

/// Counts how each direction of the outer connection was used.
struct usage
{
    int tls_reads = 0;
    int tls_writes = 0;
    int raw_reads = 0;
    int raw_writes = 0;
};

class counting_connection final : public vless::xtls_connection
{
public:
    counting_connection(std::unique_ptr<vless::xtls_connection> inner, std::shared_ptr<usage> counts)
        : inner_(std::move(inner))
        , counts_(std::move(counts))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        ++counts_->tls_reads;
        return inner_->read_some(buffer);
    }

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        ++counts_->tls_writes;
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

    [[nodiscard]] bool is_tls13() const noexcept override
    {
        return inner_->is_tls13();
    }

    pace::task<std::size_t> read_raw(std::span<std::byte> buffer) override
    {
        ++counts_->raw_reads;
        return inner_->read_raw(buffer);
    }

    pace::task<void> write_raw(std::span<const std::byte> bytes) override
    {
        ++counts_->raw_writes;
        return inner_->write_raw(bytes);
    }

private:
    std::unique_ptr<vless::xtls_connection> inner_;
    std::shared_ptr<usage> counts_;
};

/// Serves the inner TLS (what the destination site would be) on every VLESS stream: echoes application data.
class inner_tls_handler final : public server_handler
{
public:
    pace::task<void> handle_stream(std::unique_ptr<stream> client, destination target, std::string user) override
    {
        targets.push_back(target);
        users.push_back(user);
        try
        {
            pace::tls::config config;
            config.identity = site_credentials();
            pace::tls::stream tls(owned_stream(std::move(client)), config);
            co_await tls.handshake();
            std::array<std::byte, 16384> buffer{};
            for (;;)
            {
                const auto count = co_await tls.read_some(buffer);
                if (count == 0)
                {
                    break;
                }
                co_await tls.write_all(std::span(buffer).first(count));
            }
            co_await tls.shutdown_write();
        }
        catch (const std::exception& error)
        {
            failures.emplace_back(error.what());
        }
    }

    pace::task<void> handle_datagram(std::unique_ptr<datagram_session>, std::string) override
    {
        co_return;
    }

    std::vector<destination> targets;
    std::vector<std::string> users;
    std::vector<std::string> failures;
};

/// REALITY in front of a VLESS server whose handler terminates the inner TLS.
struct vision_front : loopback_service
{
    vision_front(pace::io_context& io, reality::server_options options)
        : loopback_service(io)
        , front(std::move(options))
        , vless_server(make_users(), handler)
    {
    }

    static vless::server_options make_users()
    {
        vless::server_options options;
        options.users.push_back({"bob", vision_id, std::string(vless::flow_vision)});
        return options;
    }

    pace::task<void> serve(pace::tcp::stream connection)
    {
        try
        {
            auto authenticated = co_await front.accept(std::move(connection));
            if (authenticated)
            {
                co_await vless_server.serve(std::unique_ptr<vless::xtls_connection>(std::move(authenticated)));
            }
        }
        catch (const std::exception& error)
        {
            failures.emplace_back(error.what());
        }
    }

    reality::server front;
    inner_tls_handler handler;
    vless::server vless_server;
    std::vector<std::string> failures;
};

struct tls_site_stub : loopback_service
{
    explicit tls_site_stub(pace::io_context& io)
        : loopback_service(io)
    {
        config.identity = site_credentials();
    }

    pace::task<void> serve(pace::tcp::stream connection)
    {
        try
        {
            pace::tls::stream tls(std::move(connection), config);
            co_await tls.handshake();
            (void)co_await read_all(tls);
        }
        catch (const std::exception&)
        {
        }
    }

    pace::tls::config config;
};

std::vector<std::byte> secret_from_log(const std::vector<std::string>& lines, std::string_view label)
{
    for (const auto& line : lines)
    {
        if (line.starts_with(label))
        {
            return from_hex(line.substr(line.rfind(' ') + 1));
        }
    }
    return {};
}

/// The REALITY handshake with PACE's TLS client, then the connection resumed on tau_proxy's record layer.
pace::task<std::unique_ptr<vless::xtls_connection>> reality_vision_connect(
    pace::tcp::endpoint server,
    const reality_client_options& options,
    std::shared_ptr<usage> counts
)
{
    reality_client client;
    auto config = client.config(options);
    auto lines = std::make_shared<std::vector<std::string>>();
    config.key_log = [lines](std::string_view line) { lines->emplace_back(line); };
    config.tls13_ciphers = {pace::crypto::cipher::aes_128_gcm};
    pace::tls::stream tls(co_await pace::tcp::connect(server), std::move(config), pace::tls::role::client);
    co_await tls.handshake(options.server_name);
    REQUIRE(client.verified(tls));
    auto detached = co_await tls.detach();
    const auto read_secret = secret_from_log(*lines, "SERVER_TRAFFIC_SECRET_0");
    const auto write_secret = secret_from_log(*lines, "CLIENT_TRAFFIC_SECRET_0");
    REQUIRE(read_secret.size() == 32);
    auto connection =
        reality::connection::resume(std::move(detached.transport), detached.unread, 0x1301, read_secret, write_secret);
    co_return std::make_unique<counting_connection>(std::move(connection), std::move(counts));
}
} // namespace

TEST_CASE("vision: TLS in VLESS in REALITY switches both directions to direct copy")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto site = start<tls_site_stub>(io);
            reality::x25519_key private_key{};
            pace::crypto::random_bytes(private_key);
            reality::server_options options;
            options.dest = {ipv4_address{{127, 0, 0, 1}}, site->listener.local_endpoint().port};
            options.server_names = {"www.example.com"};
            options.private_key = private_key;
            options.short_ids = {reality::short_id{}};
            auto service = start<vision_front>(io, std::move(options));

            reality_client_options client_options;
            client_options.server_public = reality::public_key_of(private_key);
            auto counts = std::make_shared<usage>();
            auto outer = co_await reality_vision_connect(service->endpoint(), client_options, counts);

            vless::client client({vision_id, std::string(vless::flow_vision), vless::packet_encoding::xudp});
            auto tunnel = co_await client.connect(std::move(outer), *parse_destination("www.example.net:443"));

            pace::tls::config inner_config;
            inner_config.insecure_skip_verify = true;
            pace::tls::stream inner(owned_stream(std::move(tunnel)), inner_config, pace::tls::role::client);
            co_await inner.handshake("www.example.net");

            // Several round trips, small and large, through the inner TLS.
            for (const std::size_t size : {5, 3000, 100000})
            {
                std::vector<std::byte> payload(size);
                for (std::size_t i = 0; i < size; ++i)
                {
                    payload[i] = static_cast<std::byte>((i * 31 + size) & 0xff);
                }
                std::vector<std::byte> echoed;
                co_await pace::with_task_group(
                    [&](pace::task_group& group) -> pace::task<void>
                    {
                        auto writer = group.spawn(inner.write_all(payload));
                        while (echoed.size() < payload.size())
                        {
                            std::array<std::byte, 16384> buffer{};
                            const auto count = co_await inner.read_some(buffer);
                            REQUIRE(count > 0);
                            echoed.insert(
                                echoed.end(),
                                buffer.begin(),
                                buffer.begin() + static_cast<std::ptrdiff_t>(count)
                            );
                        }
                        co_await std::move(writer);
                    }
                );
                CHECK(echoed == payload);
            }
            co_await inner.shutdown_write();
            CHECK((co_await read_all(inner)).empty());

            // Both directions left the outer TLS: the client wrote and read raw records.
            CHECK(counts->raw_writes > 0);
            CHECK(counts->raw_reads > 0);
            CHECK(counts->tls_writes >= 2);
            REQUIRE(service->handler.targets.size() == 1);
            CHECK(service->handler.targets[0] == *parse_destination("www.example.net:443"));
            CHECK(service->handler.users[0] == "bob");
            CHECK(service->handler.failures.empty());
            CHECK(service->failures.empty());
        }
    );
}

TEST_CASE("vision: non-TLS payloads end the padding and still arrive intact")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto site = start<tls_site_stub>(io);
            reality::x25519_key private_key{};
            pace::crypto::random_bytes(private_key);
            reality::server_options options;
            options.dest = {ipv4_address{{127, 0, 0, 1}}, site->listener.local_endpoint().port};
            options.server_names = {"www.example.com"};
            options.private_key = private_key;
            options.short_ids = {reality::short_id{}};
            auto service = start<vision_front>(io, std::move(options));

            reality_client_options client_options;
            client_options.server_public = reality::public_key_of(private_key);
            auto counts = std::make_shared<usage>();
            auto outer = co_await reality_vision_connect(service->endpoint(), client_options, counts);
            vless::client client({vision_id, std::string(vless::flow_vision), vless::packet_encoding::xudp});
            auto tunnel = co_await client.connect(std::move(outer), *parse_destination("www.example.net:443"));
            // The handler expects TLS; plain bytes make its handshake fail, which must surface as a clean end.
            co_await tunnel->write_all(bytes("not tls at all, just bytes"));
            co_await tunnel->shutdown_write();
            (void)co_await read_all(*tunnel);
            CHECK(co_await eventually([&] { return service->handler.failures.size() == 1; }));
            CHECK(counts->raw_writes == 0);
        }
    );
}
