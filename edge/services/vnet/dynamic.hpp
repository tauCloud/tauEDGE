#pragma once

#include <pace/crypto/primitives.hpp>
#include <pace/net/tcp.hpp>
#include <pace/tls.hpp>

#include <functional>
#include <memory>
#include <optional>
#include <set>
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

/// Active side of a node link. The other side accepts it on the VNet listener.
struct link_endpoint
{
    pace::tcp::endpoint endpoint;
    std::string server_name;
    std::shared_ptr<const pace::crypto::trust_store> trust;
};

/// One bilateral grant. Both sides must agree on the account and the exact sets of fixed IPv4 hosts.
struct federation_link
{
    std::string peer;
    std::string account;
    pace::crypto::secret_buffer token;
    std::vector<unsigned> local_hosts;
    std::vector<unsigned> remote_hosts;
    std::optional<link_endpoint> dial{};
    /// Omitted when the two nodes partition a single address pool.
    std::optional<tau::tun::ip_prefix> remote_subnet{};
    /// Require authenticated, leased snapshots of live fixed hosts on both sides.
    bool directory = false;
    /// A local deny marker overrides both live and future registrations.
    std::function<bool()> revoked{};
};

struct link_options
{
    pace::tcp::endpoint endpoint;
    pace::tls::config tls;
    tau::tun::ip_prefix pool;
    bool direct = false;
    std::string node_id{};
    std::vector<federation_link> links{};
    /// Explicit client-side host routes for authorized devices outside the local pool.
    std::set<tau::tun::ip_address> peer_routes{};
};

/// One owner event loop per account switch. Each connection owns its own queue.
pace::task<void> serve(const link_options& options, const std::vector<membership>& accounts);
pace::task<void> join(
    const link_options& options,
    const std::string& server_name,
    const pace::crypto::secret_buffer& token
);
} // namespace tau::edge::services::vnet
