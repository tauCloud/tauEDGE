#pragma once

#include <pace/crypto/primitives.hpp>
#include <pace/net/tcp.hpp>
#include <pace/tls.hpp>

#include <functional>
#include <string>
#include <vector>

#include <tau/tun/device.hpp>

namespace tau::edge::services::vnet
{
struct credential
{
    std::string id;
    pace::crypto::secret_buffer token;
    unsigned host;
    std::function<bool()> revoked;
};

struct membership
{
    std::string account;
    pace::crypto::secret_buffer token;
    unsigned capacity;
    std::vector<credential> devices{};
    bool direct = false;
    bool gateway_metered = false;
};

struct link_options
{
    pace::tcp::endpoint endpoint;
    pace::tls::config tls;
    tau::tun::ip_prefix pool;
    bool direct = false;
};

/// One owner event loop per account switch. Each connection owns its own queue.
pace::task<void> serve(const link_options& options, const std::vector<membership>& accounts);
pace::task<void> join(
    const link_options& options,
    const std::string& server_name,
    const pace::crypto::secret_buffer& token
);
} // namespace tau::edge::services::vnet
