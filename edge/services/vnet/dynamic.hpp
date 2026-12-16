#pragma once

#include <pace/crypto/primitives.hpp>
#include <pace/net/tcp.hpp>
#include <pace/tls.hpp>

#include <string>
#include <vector>

#include <tau/tun/device.hpp>

namespace tau::edge::services::vnet
{
struct membership
{
    std::string account;
    pace::crypto::secret_buffer token;
    unsigned capacity;
};

struct link_options
{
    pace::tcp::endpoint endpoint;
    pace::tls::config tls;
    tau::tun::ip_prefix pool;
};

/// One owner event loop per account switch. Each connection owns its own queue.
pace::task<void> serve(const link_options& options, const std::vector<membership>& accounts);
pace::task<void> join(
    const link_options& options,
    const std::string& server_name,
    const pace::crypto::secret_buffer& token
);
} // namespace tau::edge::services::vnet
