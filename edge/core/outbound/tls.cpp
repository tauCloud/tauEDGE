#include <pace/tls.hpp>

#include <utility>

#include <edge/core/outbound/proxy_io.hpp>
#include <edge/core/outbound/tls.hpp>

namespace tau::edge::detail
{
pace::task<std::unique_ptr<stream>> start_tls(
    std::unique_ptr<stream> transport,
    const outbound_tls_options& options,
    std::string server_address
)
{
    pace::tls::config config;
    config.alpn = options.alpn;
    config.insecure_skip_verify = options.insecure;
    if (!options.certificate_path.empty())
    {
        pace::tls::load_verify_file(config, options.certificate_path);
    }
    std::string peer_name = options.server_name.empty() ? std::move(server_address) : options.server_name;
    // PACE's TLS runs over any pace::byte_stream (PACE#25); owned_stream makes the type-erased stream one.
    pace::tls::stream secured(owned_stream(std::move(transport)), std::move(config), {}, pace::tls::role::client);
    co_await secured.handshake(std::move(peer_name));
    co_return make_stream(std::move(secured));
}
} // namespace tau::edge::detail
