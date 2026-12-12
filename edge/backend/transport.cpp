#include <pace/crypto/certificates.hpp>
#include <pace/crypto/primitives.hpp>
#include <pace/http1/protocol.hpp>
#include <pace/net/buffer.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/this_context.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <format>
#include <span>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <variant>

#include <edge/backend/signature.hpp>
#include <edge/backend/transport.hpp>
#include <edge/core/detail/publishing.hpp>
#include <tau/proxy/address.hpp>

namespace tau::edge::backend
{
struct transport_settings
{
    std::string origin;
    std::string prefix;
    pace::crypto::secret_buffer token;
    std::shared_ptr<const pace::crypto::trust_store> trust;
};

namespace
{
namespace crypto = pace::crypto;
using namespace std::chrono_literals;

bool valid_path(std::string_view path)
{
    return detail::canonical_route_path(path) && std::ranges::none_of(path, [](unsigned char c) { return c >= 128; });
}

// Keep the original path bytes. The signature and the HTTP request target must agree exactly.
std::size_t origin_length(std::string_view url)
{
    const bool secure = url.starts_with("https://");
    if (!secure && !url.starts_with("http://"))
    {
        throw std::invalid_argument("backend URL requires https:// or http://");
    }
    const auto start = secure ? 8u : 7u;
    const auto end = std::min(url.find('/', start), url.size());
    const auto authority = url.substr(start, end - start);
    const auto address = tau::proxy::parse_destination(authority);
    const bool explicit_port = authority.starts_with('[') ? !authority.ends_with(']') : authority.contains(':');
    if (!address || (explicit_port && address->port == 0)
        || (address->is_domain() && !detail::canonical_route_host(std::get<std::string>(address->host), true)))
    {
        throw std::invalid_argument("invalid backend URL authority");
    }
    if (!secure)
    {
        const auto* ipv4 = std::get_if<tau::proxy::ipv4_address>(&address->host);
        if (!(ipv4 && ipv4->bytes[0] == 127) && tau::proxy::format_host(address->host) != "::1")
        {
            throw std::invalid_argument("plaintext backend requires a numeric loopback address");
        }
    }
    if (end != url.size() && !valid_path(url.substr(end)))
    {
        throw std::invalid_argument("invalid backend URL path");
    }
    return end;
}

pace::task<response> send(
    std::shared_ptr<const transport_settings> settings,
    std::string method,
    std::string path,
    std::string body,
    std::string if_none_match
)
{
    if (method.empty() || method.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ") != std::string::npos
        || !valid_path(path) || std::ranges::any_of(if_none_match, [](unsigned char c) { return c < 32 || c == 127; }))
    {
        throw std::invalid_argument("invalid backend request method, path or If-None-Match");
    }
    const auto target = settings->prefix + path;
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto timestamp = std::to_string(std::chrono::duration_cast<std::chrono::seconds>(now).count());
    std::array<std::byte, 16> random;
    crypto::random_bytes(random);
    const auto nonce = hex(random);
    const auto mac = signature(settings->token, method, target, timestamp, nonce, body);
    pace::http::request outgoing{
        .method = std::move(method),
        .headers =
            {{"Accept", "application/json"},
             {"X-Tau-Timestamp", timestamp},
             {"X-Tau-Nonce", nonce},
             {"X-Tau-Signature", mac}},
        .body = std::move(body)
    };
    if (!outgoing.body.empty())
    {
        outgoing.headers.push_back({"Content-Type", "application/json"});
    }
    if (!if_none_match.empty())
    {
        outgoing.headers.push_back({"If-None-Match", std::move(if_none_match)});
    }

    // PACE's one-shot URL calls never retry or follow Location. Avoid reusing a nonce for a second exchange.
    constexpr pace::http1::limits limits{.max_header_bytes = 16 * 1024, .max_body_bytes = 1024 * 1024};
    constexpr pace::http1::client_options options{.allow_http2 = false};
    pace::tls::config tls;
    tls.trust = settings->trust;
    const auto url = settings->origin + target;
    auto& io = pace::this_context();
    auto operation = settings->origin.starts_with("https://")
                         ? pace::http1::async_fetch(io, tls, url, std::move(outgoing), limits, options)
                         : pace::http1::async_fetch(io, url, std::move(outgoing), limits, options);
    try
    {
        auto reply = co_await pace::with_deadline(pace::deadline::after(10s), std::move(operation));
        co_return response{static_cast<int>(reply.status), std::move(reply.body), std::string(reply.header("ETag"))};
    }
    catch (const std::system_error& error)
    {
        // Preserve cancellation, timeouts and protocol errors without propagating any peer-supplied text.
        throw std::system_error(error.code(), "backend request failed");
    }
}
} // namespace

void validate_base_url(std::string_view url)
{
    (void)origin_length(url);
}

transport::transport(std::string base_url, std::string token, std::string ca_pem)
{
    if (token.empty())
    {
        throw std::invalid_argument("backend token is required");
    }
    auto settings = std::make_shared<transport_settings>();
    settings->token.assign(pace::as_bytes(token));
    crypto::erase(std::as_writable_bytes(std::span(token)));
    const auto offset = origin_length(base_url);
    settings->origin = base_url.substr(0, offset);
    settings->prefix = base_url.substr(offset);
    if (settings->prefix.ends_with('/'))
    {
        settings->prefix.pop_back();
    }
    if (!ca_pem.empty())
    {
        if (!base_url.starts_with("https://"))
        {
            throw std::invalid_argument("backend CA requires HTTPS");
        }
        settings->trust =
            crypto::trust_store(crypto::trust_roots::none).with_roots(crypto::certificates_from_pem(ca_pem));
    }
    settings_ = std::move(settings);
}

pace::task<response> transport::request(
    std::string method,
    std::string path,
    std::string body,
    std::string if_none_match
)
{
    return send(settings_, std::move(method), std::move(path), std::move(body), std::move(if_none_match));
}
} // namespace tau::edge::backend
