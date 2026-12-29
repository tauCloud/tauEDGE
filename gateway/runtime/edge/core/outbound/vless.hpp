#pragma once

#include <pace/tls.hpp>

#include <edge/core/outbound/direct.hpp>
#include <edge/core/outbound/tls.hpp>
#include <tau/proxy/reality/client.hpp>
#include <tau/proxy/vless/client.hpp>

namespace tau::edge
{
struct vless_options
{
    target server;
    tau::proxy::uuid id;
    std::string flow;
    std::optional<tau::proxy::reality::client_options> reality;
    outbound_tls_options tls;
    std::chrono::milliseconds connect_timeout{10000};
};

// A client only. Keep the TLS 1.3 stream available to the Vision codec.
class vless_outbound final : public outbound
{
public:
    vless_outbound(std::string tag, vless_options options, outbound* detour = nullptr);

    std::string_view tag() const noexcept override
    {
        return tag_;
    }

    pace::task<std::unique_ptr<stream>> connect(const session_meta& session) override;
    pace::task<std::unique_ptr<datagram_session>> open_datagram(const session_meta& session) override;

private:
    pace::task<std::unique_ptr<stream>> transport(session_meta hop);
    struct dial_trace;
    pace::task<std::unique_ptr<tau::proxy::vless::xtls_connection>> outer(
        session_meta hop,
        dial_trace* trace = nullptr
    );

    std::string tag_;
    vless_options options_;
    tau::proxy::vless::client client_;
    pace::tls::config tls_;
    std::unique_ptr<direct_outbound> direct_;
    outbound* detour_;
};
} // namespace tau::edge
