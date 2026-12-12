#pragma once

#include <pace/tls/stream.hpp>

#include <edge/services/tunnel/tunnel.hpp>

namespace tau::edge::services::tunnel
{
/// frp v1 over TLS. A dedicated endpoint admits a single configured proxy name, protocol and port.
class frp_service
{
public:
    frp_service(pace::io_context& io, options settings, pace::tls::config tls);
    pace::task<void> run();
    void stop() noexcept;
    [[nodiscard]] bool available() const noexcept;
    [[nodiscard]] std::function<void()> prepare_update(options next, pace::tls::config tls);

private:
    struct state;
    std::shared_ptr<state> state_;
};
} // namespace tau::edge::services::tunnel
