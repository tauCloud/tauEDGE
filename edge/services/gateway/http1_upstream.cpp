#include <pace/runtime/task_group.hpp>

#include <array>
#include <format>
#include <stdexcept>

#include <edge/services/gateway/web_exchange.hpp>
#include <llhttp.h>

namespace tau::edge::services::gateway
{
namespace
{
// PACE 1.2's HTTP/1 client accepts only buffered messages (TabNahida/PACE#62).
// llhttp incrementally deframes one response. Never pipeline or consume a second final response.
struct decoder
{
    llhttp_settings_t callbacks{};
    llhttp_t parser{};
    pace::http::response head{};
    pace::http::header_field field{};
    std::string chunk;
    std::size_t header_bytes = 0;
    unsigned fields = 0;
    unsigned interim = 0;
    bool skip;
    bool final = false;
    bool finished = false;
    bool persistent = false;

    static decoder& state(llhttp_t* p)
    {
        return *static_cast<decoder*>(p->data);
    }

    explicit decoder(bool head_request)
        : skip(head_request)
    {
        llhttp_settings_init(&callbacks);
        callbacks.on_message_begin = [](llhttp_t* p)
        {
            auto& d = state(p);
            if (d.finished)
            {
                return -1;
            }
            d.head = {};
            d.head.content_type.clear();
            return 0;
        };
        callbacks.on_status = [](llhttp_t* p, const char*, std::size_t count)
        { return (state(p).header_bytes += count) > 16384 ? -1 : 0; };
        callbacks.on_header_field = [](llhttp_t* p, const char* bytes, std::size_t count)
        {
            auto& d = state(p);
            if ((d.header_bytes += count) > 16384)
            {
                return -1;
            }
            d.field.name.append(bytes, count);
            return 0;
        };
        callbacks.on_header_value = [](llhttp_t* p, const char* bytes, std::size_t count)
        {
            auto& d = state(p);
            if ((d.header_bytes += count) > 16384)
            {
                return -1;
            }
            d.field.value.append(bytes, count);
            return 0;
        };
        callbacks.on_header_value_complete = [](llhttp_t* p)
        {
            auto& d = state(p);
            if (++d.fields > 100)
            {
                return -1;
            }
            if (!(p->flags & F_TRAILING))
            {
                d.head.headers.push_back(std::move(d.field));
            }
            d.field = {};
            return 0;
        };
        callbacks.on_headers_complete = [](llhttp_t* p)
        {
            auto& d = state(p);
            const unsigned status = p->status_code;
            if (p->http_major != 1 || p->http_minor > 1 || status < 100 || status > 599 || status == 101
                || ((p->flags & F_TRANSFER_ENCODING)
                    && !pace::ascii::iequals(d.head.header("transfer-encoding"), "chunked"))
                || ((status < 200 || status == 204) && (p->flags & (F_CONTENT_LENGTH | F_TRANSFER_ENCODING))))
            {
                return -1;
            }
            if (status < 200)
            {
                return ++d.interim > 8 ? -1 : 1;
            }
            d.final = true;
            d.head.status = status;
            d.persistent = llhttp_should_keep_alive(p) != 0;
            return d.skip ? 1 : 0;
        };
        callbacks.on_body = [](llhttp_t* p, const char* bytes, std::size_t count)
        {
            state(p).chunk.append(bytes, count);
            return 0;
        };
        callbacks.on_message_complete = [](llhttp_t* p)
        {
            auto& d = state(p);
            d.finished = d.final;
            return 0;
        };
        llhttp_init(&parser, HTTP_RESPONSE, &callbacks);
        parser.data = this;
    }
};

pace::task<void> send_body(pace::any_stream& stream, web_exchange& body)
{
    auto remaining = body.length;
    for (;;)
    {
        auto part = co_await body.upload();
        if (remaining)
        {
            if (part.size() > *remaining || (part.empty() && *remaining))
            {
                throw pace::http::protocol_error("invalid upload length");
            }
            *remaining -= part.size();
        }
        if (part.empty())
        {
            break;
        }
        if (!body.length)
        {
            const auto size = std::format("{:x}\r\n", part.size());
            co_await stream.write_all(pace::as_bytes(size));
        }
        co_await stream.write_all(pace::as_bytes(part));
        if (!body.length)
        {
            co_await stream.write_all(pace::as_bytes("\r\n"));
        }
    }
    if (!body.length)
    {
        co_await stream.write_all(pace::as_bytes("0\r\n\r\n"));
    }
}

pace::task<bool> receive(pace::any_stream& stream, web_exchange& body)
{
    decoder response(body.head);
    std::array<char, 32768> bytes;
    bool received = false;
    while (!response.finished)
    {
        const auto count = co_await stream.read_some(std::as_writable_bytes(std::span(bytes)));
        if (!count && !received)
        {
            throw std::system_error(std::make_error_code(std::errc::connection_reset));
        }
        received = true;
        const auto rc = count ? llhttp_execute(&response.parser, bytes.data(), count) : llhttp_finish(&response.parser);
        if (rc != HPE_OK || (!count && !response.finished))
        {
            throw pace::http::protocol_error("invalid or incomplete upstream response");
        }
        if (response.final && !body.committed)
        {
            co_await body.start(std::move(response.head));
        }
        if (!response.chunk.empty())
        {
            co_await body.write(response.chunk);
            response.chunk.clear();
        }
        if (!count)
        {
            co_return false;
        }
    }
    co_return response.persistent;
}
} // namespace

pace::task<bool> exchange_http1(pace::any_stream& stream, const pace::http::request& request, web_exchange& body)
{
    if (request.target.find_first_of(" \r\n\t") != std::string::npos)
    {
        throw std::invalid_argument("invalid HTTP/1 target");
    }
    std::string head = request.method + " " + request.target + " HTTP/1.1\r\n";
    for (const auto& field : request.headers)
    {
        if (field.name.find_first_of(" :\r\n\t") != std::string::npos
            || field.value.find_first_of("\r\n") != std::string::npos)
        {
            throw std::invalid_argument("invalid HTTP/1 field");
        }
        head.append(field.name).append(": ").append(field.value).append("\r\n");
    }
    if (body.length)
    {
        head.append("Content-Length: ").append(std::to_string(*body.length)).append("\r\n");
    }
    else
    {
        head.append("Transfer-Encoding: chunked\r\n");
    }
    head.append("\r\n");

    auto cancellation = pace::this_context().on_cancel(
        co_await pace::this_task::cancellation(),
        [&](std::error_code) { stream.close(); }
    );
    co_await stream.write_all(pace::as_bytes(head));
    if (body.length == 0 || !stream.supports_concurrent_io())
    {
        co_await send_body(stream, body);
        co_return co_await receive(stream, body);
    }
    bool reusable = false;
    bool sent = false;
    co_await pace::with_task_group(
        [&](pace::task_group& group) -> pace::task<void>
        {
            auto abort = pace::this_context().on_cancel(group.token(), [&](std::error_code) { stream.close(); });
            (void)group.spawn(
                [&]() -> pace::task<void>
                {
                    co_await send_body(stream, body);
                    sent = true;
                }
            );
            reusable = co_await receive(stream, body);
            if (!sent)
            {
                group.cancel();
            }
        }
    );
    co_return (sent && reusable);
}
} // namespace tau::edge::services::gateway
