#pragma once

#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <edge/core/session.hpp>
#include <edge/core/site.hpp>

namespace tau::edge::services::tunnel
{
/// A single fixed service. The server listens on both addresses. The client initiates every connection
/// to the TLS endpoint and forwards each assignment to its own fixed loopback address.
struct options
{
    bool server = false;
    std::string tag;
    target endpoint;
    target local;
    std::string token;
    std::string certificate_pem;
    std::string key_pem;
    std::string server_name;
    std::string ca_pem;
    std::size_t pool_size = 4;
    /// Local handoff only. Work connections always use TLS over TCP.
    std::string network = "tcp";
    bool frp = false;
    std::uint16_t remote_port = 0;
    std::string domain;
    bool tcp_mux = false;
    bool dual_stack = false;
    bool visitor = false;
    std::string secret, bind, fallback;
    std::vector<target> stun;
    std::vector<std::string> allow;
    bool xtcp_native_tls = false;
    bool xtcp_random_ports = false;
    std::string node_id{};
    std::optional<site_grant> directory{};
};

/// Validate addresses, credentials and trust configuration without opening a socket.
void validate(const options& settings);
/// Validate a group of server labels, including the certificate chain and independent HMAC keys.
void validate_group(std::vector<options> entries);

struct origin_status
{
    std::string peer, account, site, region;
    bool live = false;
    std::uint64_t revision = 0, site_version = 0, latency_us = 0;
    unsigned priority = 0, bandwidth_mbps = 0, load_percent = 0;
    unsigned pending = 0, max_inflight = 0, failures = 0;
};

class service;
class frp_service;

/// A single TLS endpoint with an explicit local allowlist. All operations except stop() run on its context.
class registration_server
{
public:
    registration_server(pace::io_context& io, target endpoint, bool dual_stack = false);
    ~registration_server();
    registration_server(const registration_server&) = delete;
    registration_server& operator=(const registration_server&) = delete;
    [[nodiscard]] const target& endpoint() const noexcept;

    struct member
    {
        service* item;
        /// Existing labels may keep their local sockets while refreshing credentials.
        std::optional<options> refresh;
    };

    /// Validate and stage a full replacement, including credentials, before changing the live endpoint.
    [[nodiscard]] std::function<void()> prepare_update(std::vector<member> members);
    pace::task<void> run();
    void stop() noexcept;

private:
    struct state;
    std::shared_ptr<state> state_;
};

class service
{
public:
    /// Bind the fixed local address. A standalone server also binds its own TLS endpoint.
    service(pace::io_context& io, options settings, registration_server* shared = nullptr);
    ~service();
    service(const service&) = delete;
    service& operator=(const service&) = delete;

    /// Run once on the owning context. Joins all workers and active relays on exit.
    pace::task<void> run();
    /// Thread-safe. Also interrupts pending dials, handshakes and relays.
    void stop() noexcept;
    /// Whether an authenticated, idle work connection exists. Thread-safe.
    [[nodiscard]] bool available() const noexcept;

    /// Local handoff of an authenticated and idle native TCP server, on its owning context.
    [[nodiscard]] std::optional<target> http_origin() const;

    /// Inspect a leased origin. A plain, unversioned registration has no directory status.
    [[nodiscard]] std::optional<origin_status> origin() const;
    [[nodiscard]] std::uint64_t object_version(std::string_view path) const;
    [[nodiscard]] std::shared_ptr<const void> registration() const noexcept;
    bool started() noexcept;
    void finished(std::uint64_t elapsed_us, bool success) noexcept;

    /// Server only, on the owning context. Prepare new credentials without changing the live service.
    /// The returned commit revokes every old connection without rebinding. Empty when credentials match.
    [[nodiscard]] std::function<void()> prepare_update(options next);

private:
    friend class registration_server;
    struct state;
    std::shared_ptr<state> state_;
    std::shared_ptr<registration_server> standalone_;
    std::shared_ptr<frp_service> frp_;
};
} // namespace tau::edge::services::tunnel
