#include <pace/tls.hpp>

#include <fstream>
#include <iterator>
#include <system_error>
#include <utility>

#include <edge/core/outbound/proxy_io.hpp>
#include <edge/core/outbound/tls.hpp>

namespace tau::edge::detail
{
std::string trusted_pem(const outbound_tls_options& options)
{
    std::string pem;
    if (!options.certificate_path.empty())
    {
        std::ifstream file(options.certificate_path, std::ios::binary);
        if (!file)
        {
            throw std::system_error(
                std::make_error_code(std::errc::no_such_file_or_directory),
                "cannot read " + options.certificate_path
            );
        }
        pem.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
        pem += '\n';
    }
    pem += options.certificate_pem;
    return pem;
}

pace::tls::config make_client_tls_config(const outbound_tls_options& options)
{
    pace::tls::config config;
    config.alpn = options.alpn;
    config.insecure_skip_verify = options.insecure;
    if (const auto pem = trusted_pem(options); !pem.empty())
    {
        pace::tls::load_verify_pem(config, pem);
    }
    return config;
}

pace::task<std::unique_ptr<stream>> start_tls(
    std::unique_ptr<stream> transport,
    const outbound_tls_options& options,
    std::string server_address
)
{
    auto config = make_client_tls_config(options);
    std::string peer_name = options.server_name.empty() ? std::move(server_address) : options.server_name;
    return start_tls(std::move(transport), std::move(config), std::move(peer_name));
}

pace::task<std::unique_ptr<stream>> start_tls(
    std::unique_ptr<stream> transport,
    pace::tls::config config,
    std::string peer_name
)
{
    // PACE's TLS runs over any pace::byte_stream (PACE#25); owned_stream makes the type-erased stream one.
    pace::tls::stream secured(owned_stream(std::move(transport)), std::move(config), {}, pace::tls::role::client);
    co_await secured.handshake(std::move(peer_name));
    co_return make_stream(std::move(secured));
}
} // namespace tau::edge::detail
