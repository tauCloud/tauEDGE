#pragma once

#include <pace/crypto/certificates.hpp>

#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include <edge/config/config.hpp>

namespace tau::edge::node
{
[[nodiscard]] std::string read_file(const std::string& path, std::string_view what);
[[nodiscard]] std::pair<std::string, std::string> server_pem(const config::inbound_config& inbound);
[[nodiscard]] std::shared_ptr<const pace::crypto::credentials> make_server_credentials(
    const config::inbound_config& inbound
);
} // namespace tau::edge::node
