#pragma once

#include <pace/http/body.hpp>
#include <pace/net/any_stream.hpp>

namespace tau::edge::services::gateway
{
/// One exchange, owned by the handler until both directions have finished.
struct web_exchange
{
    pace::http::body_reader& input;
    pace::http::body_writer& output;
    std::string alt_svc;
    bool head;
    std::optional<std::size_t> length;
    std::size_t upload_left;
    std::size_t download_left;
    bool committed = false;
    bool uploaded = false;
    bool bad_upload = false;
    pace::cancellation_source stop{};
    pace::io_context::timer_handle timer{};

    void progress();
    pace::task<std::string> upload();
    pace::task<void> start(pace::http::response response);
    pace::task<void> write(std::string_view bytes);
    pace::task<void> reply(pace::http::response response);
};

/// Returns true only if both messages ended at a reusable HTTP/1 boundary.
pace::task<bool> exchange_http1(pace::any_stream& stream, const pace::http::request& request, web_exchange& body);
} // namespace tau::edge::services::gateway
