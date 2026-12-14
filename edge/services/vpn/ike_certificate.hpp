#pragma once

#include <memory>
#include <string>

#include <tau/vpn/ike_responder.hpp>

namespace tau::edge::services::vpn
{
/// Exact leaf pins. Each EAP exchange has its own TLS machine and exporter.
[[nodiscard]] std::shared_ptr<const tau::vpn::ikev2::certificate_auth> ike_certificate(
    std::shared_ptr<const pace::crypto::credentials> server,
    const std::string& key_path,
    const std::string& peer_pem,
    bool eap
);
} // namespace tau::edge::services::vpn
