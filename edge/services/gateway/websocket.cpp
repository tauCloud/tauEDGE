#include <pace/crypto/primitives.hpp>
#include <pace/net/buffer.hpp>
#include <pace/net/relay.hpp>
#include <pace/runtime/ascii.hpp>
#include <pace/runtime/base64.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>

#include <edge/core/detail/session_text.hpp>
#include <edge/services/gateway/http_pool.hpp>

namespace tau::edge::services::gateway
{
namespace
{
using namespace std::chrono_literals;
using pace::ascii::iequals;
using pace::http::header_map;
using pace::http::protocol_error;

std::string_view trim(std::string_view text)
{
    const auto start = text.find_first_not_of(" \t");
    return start == text.npos ? std::string_view{} : text.substr(start, text.find_last_not_of(" \t") - start + 1);
}

bool token(std::string_view value)
{
    return !value.empty()
           && std::ranges::all_of(
               value,
               [](unsigned char c)
               {
                   return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                          || std::string_view("!#$%&'*+-.^_`|~").contains(static_cast<char>(c));
               }
           );
}

bool single(const header_map& fields, std::string_view name)
{
    return std::ranges::count_if(fields, [&](const auto& field) { return iequals(field.name, name); }) == 1;
}

bool contains_token(const header_map& fields, std::string_view name, std::string_view expected, bool exact = false)
{
    for (const auto& field : fields)
    {
        if (!iequals(field.name, name))
        {
            continue;
        }
        std::string_view rest = field.value;
        while (!rest.empty())
        {
            const auto comma = rest.find(',');
            const auto value = trim(rest.substr(0, comma));
            if (exact ? value == expected : iequals(value, expected))
            {
                return true;
            }
            if (comma == rest.npos)
            {
                break;
            }
            rest.remove_prefix(comma + 1);
        }
    }
    return false;
}

bool upgrade(const header_map& fields)
{
    return single(fields, "upgrade") && iequals(fields.get("upgrade"), "websocket")
           && contains_token(fields, "connection", "upgrade") && !contains_token(fields, "connection", "close");
}

// PACE 1.2.1 keeps its HTTP/1 Upgrade client private and tied to TCP/TLS (PACE #63).
// Read only the switch head here. Preserve bytes of the first frame from the same read.
pace::task<pace::http::response> read_switch(pace::any_stream& stream, std::string& pending)
{
    constexpr std::size_t limit = 16384;
    std::array<char, 4096> chunk;
    std::size_t end = std::string::npos;
    while (end == std::string::npos)
    {
        const auto offset = pending.size();
        const auto size = co_await stream.read_some(std::as_writable_bytes(std::span(chunk)));
        pending.append(chunk.data(), size);
        end = pending.find("\r\n\r\n", offset > 3 ? offset - 3 : 0);
        if (!size || (end == pending.npos ? pending.size() >= limit : end + 4 > limit))
        {
            throw protocol_error("missing or oversized WebSocket response");
        }
    }
    std::string_view head(pending.data(), end + 2);
    auto line = [&head]
    {
        const auto pos = head.find("\r\n");
        auto value = head.substr(0, pos);
        if (pos == head.npos
            || std::ranges::any_of(value, [](unsigned char c) { return (c < 32 && c != '\t') || c == 127; }))
        {
            throw protocol_error("invalid WebSocket response line");
        }
        head.remove_prefix(pos + 2);
        return value;
    };
    pace::http::response response;
    const auto status = line();
    if (!status.starts_with("HTTP/1.1 ") || status.size() < 13 || status[12] != ' ')
    {
        throw protocol_error("invalid WebSocket response");
    }
    const auto [after, ec] = std::from_chars(status.data() + 9, status.data() + 12, response.status);
    if (ec != std::errc{} || after != status.data() + 12
        || (response.status != 101 && (response.status < 300 || response.status > 599)))
    {
        throw protocol_error("unexpected WebSocket status");
    }
    while (!head.empty())
    {
        auto field = line();
        const auto colon = field.find(':');
        if (colon == field.npos || !token(field.substr(0, colon)) || response.headers.size() >= 100)
        {
            throw protocol_error("invalid WebSocket response field");
        }
        response.headers.push_back({std::string(field.substr(0, colon)), std::string(trim(field.substr(colon + 1)))});
    }
    pending.erase(0, end + 4);
    co_return response;
}
} // namespace

pace::task<void> upgrade_websocket(
    session_handler& handler,
    pace::http::request request,
    session_meta session,
    std::string host,
    detail::backend_protocol protocol,
    std::shared_ptr<const pace::crypto::trust_store> trust,
    web_exchange& body
)
{
    auto& offer = request.headers;
    if (!upgrade(offer))
    {
        throw std::invalid_argument("invalid WebSocket Upgrade");
    }
    strip_headers(offer);
    offer.erase_if([](const auto& f) { return iequals(f.name, "sec-websocket-extensions"); });
    const auto key = request.header("sec-websocket-key");
    const auto decoded = pace::base64::decode(key);
    if (!single(offer, "sec-websocket-key") || key.size() != 24 || !decoded || decoded->size() != 16
        || !single(offer, "sec-websocket-version") || request.header("sec-websocket-version") != "13")
    {
        throw std::invalid_argument("invalid WebSocket key or version");
    }
    const auto challenge = std::string(key) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    const auto accept = pace::base64::encode(pace::crypto::legacy::sha1(pace::as_bytes(challenge)));
    auto wire = "GET " + request.target + " HTTP/1.1\r\nHost: " + detail::format_target(session.destination)
                + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n";
    for (const auto& field : offer)
    {
        wire.append(field.name).append(": ").append(field.value).append("\r\n");
    }
    wire += "\r\n";
    auto origin = co_await dial_web_stream(handler, std::move(session), std::move(host), protocol, std::move(trust));
    co_await origin.write_all(pace::as_bytes(wire));
    std::string pending;
    auto response = co_await read_switch(origin, pending);
    auto& fields = response.headers;
    if (response.status != 101)
    {
        strip_headers(fields, &response.content_type);
        body.committed = true;
        co_await body.reply(std::move(response));
        co_return;
    }
    if (!upgrade(fields) || fields.find("content-length") != fields.end()
        || fields.find("transfer-encoding") != fields.end() || fields.find("sec-websocket-extensions") != fields.end()
        || contains_token(fields, "connection", "sec-websocket-protocol"))
    {
        throw protocol_error("invalid WebSocket switch");
    }
    strip_headers(fields, &response.content_type);
    auto chosen = response.header("sec-websocket-protocol");
    if (!single(fields, "sec-websocket-accept") || response.header("sec-websocket-accept") != accept
        || (fields.find("sec-websocket-protocol") != fields.end()
            && (!single(fields, "sec-websocket-protocol") || !token(chosen)
                || !contains_token(offer, "sec-websocket-protocol", chosen, true))))
    {
        throw protocol_error("invalid WebSocket negotiation");
    }
    fields.push_back({"Upgrade", "websocket"});
    body.committed = true;
    body.uploaded = true;
    auto client = co_await body.output.accept_tunnel(std::move(response));
    if (!pending.empty())
    {
        co_await client.write_all(pace::as_bytes(pending));
    }
    body.timer.cancel();
    constexpr pace::relay_options limits{.idle_timeout = 10min, .linger = 5s};
    (void)co_await pace::relay(client, origin, limits);
}
} // namespace tau::edge::services::gateway
