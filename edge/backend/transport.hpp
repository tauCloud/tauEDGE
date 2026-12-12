#pragma once

#include <pace/runtime/task.hpp>

#include <memory>
#include <string>
#include <string_view>

namespace tau::edge::backend
{
struct response
{
    int status;
    std::string body;
    std::string etag;
};

/// Throws std::invalid_argument for an invalid URL or plaintext outside numeric loopback.
void validate_base_url(std::string_view url);

struct transport_settings;

/// One signed HTTP exchange per call. Requests retain their settings through completion, including cancellation.
class transport
{
public:
    /// A nonempty PEM bundle replaces the system roots for this backend.
    transport(std::string base_url, std::string token, std::string ca_pem = {});

    /// Append a slash-prefixed path to the base URL's path. Returns all HTTP statuses without following redirects.
    /// The 10 s deadline covers DNS through response completion. The maximum response body is 1 MiB.
    pace::task<response> request(
        std::string method,
        std::string path,
        std::string body = {},
        std::string if_none_match = {}
    );

private:
    std::shared_ptr<const transport_settings> settings_;
};
} // namespace tau::edge::backend
