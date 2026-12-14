#pragma once

#include <functional>
#include <string>

#include <tau/vpn/ike_responder.hpp>

namespace tau::edge::services::vpn
{
/// Per-device EAP authenticator. Only used after signing the gateway's IKE_AUTH.
std::function<tau::vpn::ikev2::eap_method()> password_method(
    std::string user,
    std::string server,
    std::span<const std::byte> password
);
} // namespace tau::edge::services::vpn
