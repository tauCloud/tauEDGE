#pragma once

#include <pace/net/udp.hpp>

#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <tau/vpn/ike_responder.hpp>

namespace tau::edge::services::vpn
{
/// One event loop owns every SA. The node provides an immutable, account-scoped packet switch.
class ikev2_server
{
public:
    using clock = std::chrono::steady_clock;
    using route = std::function<std::optional<std::size_t>(std::size_t, std::span<const std::byte>)>;

    struct peer
    {
        std::string id;
        pace::crypto::secret_buffer psk;
        std::vector<std::byte> address;
        std::size_t partner;
        std::shared_ptr<const tau::vpn::ikev2::certificate_auth> certificate{};
        pace::crypto::secret_buffer password_tag{};
        bool pair_route = false;
    };

    struct options
    {
        std::string id;
        tau::vpn::ikev2::cipher_suite cipher;
        std::size_t mtu;
        std::chrono::milliseconds idle, lifetime;
        std::vector<peer> peers;
        route forward;
        bool fqdn = false;
        std::chrono::milliseconds dpd_interval{};
        bool mobike = false;
        bool partner_dns = false;
        std::chrono::milliseconds child_rekey_interval{};
        std::chrono::milliseconds ike_rekey_interval{};
    };

    struct output
    {
        std::vector<std::byte> payload;
        pace::udp::endpoint destination;
        std::string local_address;
    };

    explicit ikev2_server(options settings);
    ~ikev2_server();
    ikev2_server(const ikev2_server&) = delete;
    ikev2_server& operator=(const ikev2_server&) = delete;

    /// Local and remote addresses must be the actual endpoints of this UDP datagram.
    [[nodiscard]] std::optional<output> receive(
        std::span<const std::byte> datagram,
        const pace::udp::endpoint& local,
        const pace::udp::endpoint& remote,
        clock::time_point now,
        bool init_only = false
    );
    void expire(clock::time_point now);
    [[nodiscard]] std::vector<output> poll(clock::time_point now);
    /// Stage a same-topology PSK update on the owning loop. Invoke the returned
    /// callback once after the rest of the reload succeeds, while the server is live.
    [[nodiscard]] std::function<void()> prepare_rotation(std::vector<pace::crypto::secret_buffer> keys);
    [[nodiscard]] std::size_t session_count() const noexcept;
    [[nodiscard]] std::size_t active_count() const noexcept;
    [[nodiscard]] bool same_certificates(const ikev2_server& other) const;
    pace::task<void> run(pace::udp::socket socket, std::optional<pace::udp::socket> other = {}, bool init_only = false);

private:
    struct state;
    std::unique_ptr<state> state_;
};
} // namespace tau::edge::services::vpn
