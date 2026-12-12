#pragma once

#include <pace/net/any_stream.hpp>
#include <pace/tls/stream.hpp>

#include <memory>

namespace tau::proxy::frp
{
/// frp v1's yamux profile. The client opens all streams, the first one carries Login.
/// Run on the TLS context in a task group alongside the application. Cancellation ends
/// every stream, but a reset or deadline on one stream leaves the session usable.
class yamux
{
public:
    enum class role
    {
        client,
        server
    };

    yamux(pace::tls::stream transport, role side);
    yamux(const yamux&) = delete;
    yamux& operator=(const yamux&) = delete;

    pace::task<void> run();
    pace::task<pace::any_stream> open();
    pace::task<pace::any_stream> accept();
    /// Server only. Before the login is authenticated, permit only the control stream.
    void allow_work();

private:
    struct state;
    std::shared_ptr<state> state_;
};
} // namespace tau::proxy::frp
