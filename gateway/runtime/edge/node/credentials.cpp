#include <format>
#include <fstream>
#include <iterator>
#include <span>
#include <stdexcept>
#include <utility>

#include <edge/node/credentials.hpp>

namespace tau::edge::node
{
std::string read_file(const std::string& path, std::string_view what)
{
    std::ifstream file(path, std::ios::binary);
    if (!file)
    {
        throw std::invalid_argument(std::format("cannot read the {} file \"{}\"", what, path));
    }
    return std::string{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

namespace
{
/// PEM text given inline or in a file.
std::string pem_of(
    const std::optional<std::string>& text,
    const std::optional<std::string>& path,
    std::string_view what
)
{
    if (text)
    {
        return *text;
    }
    if (path)
    {
        return read_file(*path, what);
    }
    throw std::invalid_argument(std::format("no {}", what));
}
} // namespace

/// The server's certificate chain and key from [inbound.tls], as PEM.
std::pair<std::string, std::string> server_pem(const config::inbound_config& inbound)
{
    if (!inbound.tls)
    {
        throw std::invalid_argument("TLS needs a certificate and a key ([inbound.tls])");
    }
    // Certificate first, so its problem is the one reported. MSVC does not evaluate braced initializers left to right.
    auto certificate = pem_of(inbound.tls->certificate, inbound.tls->certificate_path, "certificate");
    auto key = pem_of(inbound.tls->key, inbound.tls->key_path, "key");
    return {std::move(certificate), std::move(key)};
}

std::shared_ptr<const pace::crypto::credentials> make_server_credentials(const config::inbound_config& inbound)
{
    auto [certificate, key] = server_pem(inbound);
    return std::make_shared<const pace::crypto::credentials>(
        pace::crypto::certificates_from_pem(certificate),
        std::as_bytes(std::span(key))
    );
}
} // namespace tau::edge::node
