#include <pace/crypto/primitives.hpp>
#include <pace/net/buffer.hpp>

#include <algorithm>
#include <stdexcept>
#include <utility>

#include <edge/core/inbound/detail/protocols.hpp>
#include <edge/core/inbound/proxy_inbound.hpp>

namespace tau::edge
{
namespace
{
void validate(const proxy_inbound_options& options)
{
    if (options.handshake_timeout <= std::chrono::milliseconds::zero())
    {
        throw std::invalid_argument("proxy inbound: handshake_timeout must be positive");
    }
    for (const auto& user : options.users)
    {
        if (user.username.empty() || user.username.size() > 255 || user.username.find(':') != std::string::npos)
        {
            throw std::invalid_argument("proxy inbound: a username needs 1 to 255 bytes and no ':'");
        }
        if (user.password.empty() || user.password.size() > 255)
        {
            throw std::invalid_argument("proxy inbound: a password needs 1 to 255 bytes");
        }
    }
}
} // namespace

proxy_inbound::proxy_inbound(
    pace::io_context& io,
    proxy_inbound_options options,
    session_handler& handler,
    std::string_view type
)
    : tcp_inbound(
          io,
          (validate(options), options.tag),
          options.listen,
          handler,
          options.max_connections,
          options.dual_stack,
          options.worker
      )
    , options_(std::move(options))
    , type_(type)
{
}

proxy_inbound::~proxy_inbound() = default;

pace::task<void> proxy_inbound::handle_connection(pace::tcp::stream client)
{
    return serve(std::move(client), pace::deadline::after(options_.handshake_timeout));
}

std::string_view proxy_inbound::type() const noexcept
{
    return type_;
}

const proxy_inbound_options& proxy_inbound::options() const noexcept
{
    return options_;
}

namespace detail
{
std::chrono::milliseconds remaining(pace::deadline until) noexcept
{
    const auto left = std::chrono::ceil<std::chrono::milliseconds>(until.time() - pace::deadline::clock::now());
    return std::max(left, std::chrono::milliseconds(1));
}

bool check_user(const std::vector<proxy_user>& users, std::string_view username, std::string_view password) noexcept
{
    bool found = false;
    for (const auto& user : users)
    {
        // Both comparisons always run, so the time does not tell which one failed.
        const bool name = pace::crypto::constant_time_equal(pace::as_bytes(user.username), pace::as_bytes(username));
        const bool secret = pace::crypto::constant_time_equal(pace::as_bytes(user.password), pace::as_bytes(password));
        found = found || (name && secret);
    }
    return found;
}
} // namespace detail
} // namespace tau::edge
