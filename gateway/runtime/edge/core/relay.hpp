#pragma once

#include <pace/net/relay.hpp>
#include <pace/runtime/task.hpp>

#include <chrono>
#include <memory>

#include <edge/core/outbound.hpp>

namespace tau::edge
{
struct relay_handler_options
{
    /// TCP: idle_timeout ends a connection with no bytes either way; linger bounds the other direction after the
    /// first half-close.
    pace::relay_options tcp{
        .idle_timeout = std::chrono::minutes(5),
        .linger = std::chrono::seconds(30),
        .a_to_b = {.initial = 16 * 1024, .maximum = 64 * 1024},
        .b_to_a = {.initial = 16 * 1024, .maximum = 64 * 1024},
    };
    /// UDP: a session with no datagram either way for this long ends.
    std::chrono::milliseconds udp_idle_timeout{std::chrono::minutes(1)};
};

/// Sends every session to one outbound: the stand-in for the router until edge/route exists (M1). Failures are
/// logged, never thrown, since the inbound spawns these tasks as roots and an escaping exception would stop the
/// whole context.
class relay_handler final : public session_handler
{
public:
    explicit relay_handler(outbound& target, relay_handler_options options = {});

    pace::task<void> handle_stream(session_meta session, std::unique_ptr<stream> client) override;
    /// Attempt a connection and relay. False only for a retryable dial failure before accessing the client.
    /// On false the caller may route another destination. On true the session has ended.
    pace::task<bool> try_stream(const session_meta& session, stream& client);
    pace::task<void> handle_datagram(session_meta session, std::unique_ptr<datagram_session> client) override;

private:
    outbound& outbound_;
    relay_handler_options options_;
};

/// Moves datagrams both ways until either session ends or neither has carried a datagram for `idle_timeout`, then
/// closes both. Datagrams from the client go to the peer they name; replies go back to the client as if from the
/// peer that sent them. Ends normally in all those cases; throws only for its own cancellation.
pace::task<void> pump_datagrams(
    datagram_session& client,
    datagram_session& remote,
    std::chrono::milliseconds idle_timeout
);
} // namespace tau::edge
