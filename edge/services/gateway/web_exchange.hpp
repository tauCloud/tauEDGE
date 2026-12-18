#pragma once

#include <pace/http/body.hpp>
#include <pace/runtime/io_context.hpp>

namespace tau::edge::services::gateway
{
void strip_headers(pace::http::header_map& fields, std::string* content_type = nullptr);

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
    bool grpc = false;
    pace::http::header_map status_trailers{};
    bool committed = false;
    bool uploaded = false;
    bool bad_upload = false;
    pace::cancellation_source stop{};
    pace::io_context::timer_handle timer{};

    void progress();
    pace::task<std::string> upload();
    pace::task<void> start(pace::http::response response);
    pace::task<void> write(std::string_view bytes);
    pace::http::header_map upload_trailers() const;
    pace::task<void> finish(pace::http::header_map trailers);
    pace::task<void> reply(pace::http::response response);
};

} // namespace tau::edge::services::gateway
