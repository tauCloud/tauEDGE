#include <pace/http1/protocol.hpp>
#include <pace/net/any_stream.hpp>
#include <pace/net/buffer.hpp>
#include <pace/p2p.hpp>
#include <pace/runtime.hpp>
#include <pace/tls.hpp>

#include <charconv>
#include <deque>

#include <edge/core/detail/realm.hpp>
#include <edge/core/detail/session_text.hpp>
#include <edge/core/log.hpp>
#include <glaze/json.hpp>
#include <tau/proxy/address.hpp>
#include <tau/proxy/hysteria2/realm.hpp>

namespace tau::edge::detail
{
namespace signaling
{
using namespace std::chrono_literals;
namespace realm = tau::proxy::hysteria2::realm;
using pace::task;
using endpoint = pace::udp::endpoint;
using clock = std::chrono::steady_clock;

struct addresses
{
    std::vector<std::string> addresses;
};

struct offer
{
    std::vector<std::string> addresses;
    std::string nonce, obfs;
};

struct registration
{
    std::string session_id;
    int ttl = 0;
};

struct json_options : glz::opts
{
    bool error_on_unknown_keys = false;
    bool validate_trailing_whitespace = true;
};

void check(bool ok)
{
    if (!ok)
    {
        throw std::runtime_error("invalid Realms v1 response");
    }
}

template <class T>
T parse(const std::string& body)
{
    T obj{};
    check(!glz::read<json_options{}>(obj, body));
    return obj;
}

std::string hex(const auto& bytes)
{
    std::string result;
    for (auto b : bytes)
    {
        result += std::format("{:02x}", std::to_integer<unsigned>(b));
    }
    return result;
}

bool unhex(std::string_view value, auto& bytes)
{
    if (value.size() != bytes.size() * 2)
    {
        return false;
    }
    for (auto& b : bytes)
    {
        unsigned n{};
        auto end = value.data() + 2;
        auto res = std::from_chars(value.data(), end, n, 16);
        if (res.ec != std::errc{} || res.ptr != end)
        {
            return false;
        }
        b = std::byte(n);
        value.remove_prefix(2);
    }
    return true;
}

std::vector<endpoint> authorized(const realm_options& options, const offer& data, const endpoint& local)
{
    std::vector<endpoint> peers;
    if (data.addresses.size() > 32)
    {
        return peers;
    }
    for (auto& value : data.addresses)
    {
        auto addr = tau::proxy::parse_destination(value);
        if (!addr || addr->is_domain() || !addr->port
            || (tau::proxy::format_host(addr->host).contains(':') != local.address.contains(':')))
        {
            continue;
        }
        auto ip = tau::tun::ip_address::parse(tau::proxy::format_host(addr->host));
        if (!ip || !std::ranges::any_of(options.allow, [&](auto& prefix) { return prefix.contains(*ip); }))
        {
            continue;
        }
        endpoint peer{ip->to_string(), addr->port};
        if (peer.address == local.address && peer.port == local.port)
        {
            continue;
        }
        peers.push_back(std::move(peer));
        if (peers.size() == 8)
        {
            break;
        }
    }
    return peers;
}

task<addresses> gather(pace::udp::socket& socket, const realm_options& options)
{
    addresses result;
    auto local = co_await pace::p2p::gather(socket, options.stun);
    for (auto& c : local.candidates)
    {
        result.addresses.push_back(format_target({c.address, c.port}));
    }
    co_return result;
}

task<pace::any_stream> dial(const realm_options& opts)
{
    if (opts.name.empty())
    {
        co_return pace::any_stream(co_await pace::tcp::connect(opts.endpoint));
    }
    pace::tls::config tls;
    tls.alpn = {"http/1.1"};
    if (!opts.ca.empty())
    {
        pace::tls::load_verify_pem(tls, opts.ca);
    }
    pace::tls::stream stream(pace::this_context(), tls);
    co_await stream.connect(opts.endpoint, opts.name);
    co_return pace::any_stream(std::move(stream));
}

task<std::string> request(
    const realm_options& opts,
    std::string path,
    const std::string& token,
    std::string body,
    pace::http::request_stream events = {}
)
{
    auto host = opts.name.empty() ? opts.endpoint.address : opts.name;
    bool stream = path == "/events";
    bool remove = !stream && body.empty();
    pace::http::request req{
        .method = stream   ? "GET"
                  : remove ? "DELETE"
                           : "POST",
        .target = "/v1/" + opts.id + path,
        .headers =
            {{"Host", format_target({host, opts.endpoint.port})},
             {"Authorization", "Bearer " + token, true},
             {"Content-Type", "application/json"},
             {"Accept", stream ? "text/event-stream" : "application/json"}},
        .body = std::move(body),
        .keep_alive = false
    };
    pace::http1::limits bounds;
    bounds.max_body_bytes = 32768;
    pace::http1::basic_connection<pace::any_stream> conn(
        co_await pace::with_deadline(pace::deadline::after(5s), dial(opts)),
        bounds
    );
    if (stream)
    {
        (void)co_await conn.request(std::move(req), std::move(events));
        throw std::runtime_error("Realms event stream closed");
    }
    auto resp = co_await pace::with_deadline(pace::deadline::after(10s), conn.request(std::move(req)));
    if (resp.status != ((remove || path.starts_with("/connects/")) ? 204u : 200u))
    {
        throw std::runtime_error(std::format("Realms HTTP {}", resp.status));
    }
    co_return std::move(resp.body);
}

struct pending
{
    std::vector<endpoint> peers;
    realm::metadata keys;
    clock::time_point expires;
    bool answered = false;
};

bool same(const endpoint& a, const endpoint& b)
{
    return a.port == b.port && a.address == b.address;
}

struct agent
{
    realm_server& service;
    const realm_options& options = service.options;
    pace::udp::socket& socket = service.socket;

    // One outstanding transaction per configured STUN server. Only receive() reads the port.
    struct mapping
    {
        endpoint server;
        std::optional<pace::p2p::binding_transaction> query;
        std::optional<endpoint> observed;
        clock::time_point valid_until{};
    };

    std::vector<mapping> mappings;

    addresses local() const
    {
        addresses result;
        auto add = [&](const endpoint& peer)
        {
            auto text = format_target({peer.address, peer.port});
            if (std::ranges::find(result.addresses, text) == result.addresses.end())
            {
                result.addresses.push_back(std::move(text));
            }
        };
        add(socket.local_endpoint());
        for (auto& item : mappings)
        {
            if (item.observed && clock::now() < item.valid_until)
            {
                add(*item.observed);
            }
        }
        return result;
    }

    task<void> discover()
    {
        for (auto& item : mappings)
        {
            item.query.emplace(item.server);
        }
        for (auto delay : {100ms, 200ms, 400ms, 800ms, 500ms})
        {
            bool waiting = false;
            for (auto& item : mappings)
            {
                auto& query = *item.query;
                if (!query.pending())
                {
                    continue;
                }
                waiting = true;
                try
                {
                    (void)co_await socket.send_to(pace::as_bytes(query.request()), query.server());
                }
                catch (const std::system_error& error)
                {
                    if (error.code() == std::errc::operation_canceled)
                    {
                        throw;
                    }
                    query.cancel();
                }
            }
            if (!waiting)
            {
                break;
            }
            co_await pace::sleep_for(delay);
        }
    }

    task<void> refresh()
    {
        for (;;)
        {
            co_await pace::sleep_for(15s);
            co_await discover();
        }
    }

    std::deque<pending> attempts;

    task<void> receive()
    {
        std::array<std::byte, 65536> data{};
        for (;;)
        {
            auto packet = co_await socket.receive_from(data);
            if (packet.truncated)
            {
                continue;
            }
            auto bytes = std::span(data).first(packet.size);
            if (std::ranges::any_of(
                    mappings,
                    [&](auto& item)
                    {
                        if (!item.query || !item.query->consume(packet.sender, pace::as_string_view(bytes)))
                        {
                            return false;
                        }
                        item.observed = item.query->mapped();
                        item.valid_until = clock::now() + 45s;
                        return true;
                    }
                ))
            {
                continue;
            }
            auto ip = tau::tun::ip_address::parse(packet.sender.address);
            if (!ip || !std::ranges::any_of(options.allow, [&](auto& prefix) { return prefix.contains(*ip); }))
            {
                continue;
            }

            bool handled = false;
            for (auto& attempt : attempts)
            {
                if (attempt.expires <= clock::now()
                    || !std::ranges::any_of(attempt.peers, [&](auto& peer) { return same(packet.sender, peer); }))
                {
                    continue;
                }
                auto msg = realm::decode(bytes, attempt.keys);
                if (!msg)
                {
                    continue;
                }
                handled = true;
                attempt.answered = true;
                if (*msg == realm::message::hello)
                {
                    auto ack = realm::encode(realm::message::ack, attempt.keys);
                    (void)co_await socket.send_to(pace::as_result, ack, packet.sender);
                }
                break;
            }
            if (!handled)
            {
                service.listener->inject(bytes, packet.sender);
            }
        }
    }

    task<void> tick()
    {
        for (;;)
        {
            co_await pace::sleep_for(100ms);
            while (!attempts.empty() && attempts.front().expires <= clock::now())
            {
                attempts.pop_front();
            }
            // Only this coroutine removes entries. Snapshot the count across suspensions.
            for (std::size_t i = 0, n = attempts.size(); i < n; i++)
            {
                auto& attempt = attempts[i];
                if (attempt.answered)
                {
                    continue;
                }
                auto hello = realm::encode(realm::message::hello, attempt.keys);
                for (auto& peer : attempt.peers)
                {
                    // An offer can name an unreachable address, and the network can change under an attempt.
                    // Neither may end the listener or skip the remaining candidates.
                    (void)co_await socket.send_to(pace::as_result, hello, peer);
                }
            }
        }
    }

    task<void> heartbeat(registration session)
    {
        for (;;)
        {
            check(session.ttl > 0);
            co_await pace::sleep_for(std::min(60, session.ttl) * 500ms);
            auto data = co_await request(options, "/heartbeat", session.session_id, glz::write_json(local()).value());
            session.ttl = parse<registration>(data).ttl;
        }
    }

    task<void> punch(const std::string& token, const std::string& data)
    {
        if (attempts.size() >= 64 || data.empty())
        {
            co_return;
        }
        auto message = parse<offer>(data);
        realm::metadata keys;
        if (!unhex(message.nonce, keys.nonce) || !unhex(message.obfs, keys.obfs))
        {
            co_return;
        }
        auto peers = authorized(options, message, socket.local_endpoint());
        if (peers.empty() || std::ranges::any_of(attempts, [&](auto& item) { return item.keys.nonce == keys.nonce; }))
        {
            co_return;
        }
        (void)co_await request(options, "/connects/" + message.nonce, token, glz::write_json(local()).value());
        attempts.push_back({std::move(peers), keys, clock::now() + 10s});
    }

    task<void> events(const registration& session)
    {
        pace::http::request_stream stream;
        stream.receive = [&](const pace::http::response& head, pace::http::body_reader& body) -> task<void>
        {
            check(head.status == 200);
            std::string buffer, event, data;
            for (;;)
            {
                auto chunk = co_await body.read();
                if (chunk.empty())
                {
                    co_return;
                }
                buffer += chunk;
                for (;;)
                {
                    auto pos = buffer.find('\n');
                    if (pos == std::string::npos)
                    {
                        break;
                    }
                    auto line = buffer.substr(0, pos);
                    buffer.erase(0, pos + 1);
                    if (line.ends_with('\r'))
                    {
                        line.pop_back();
                    }
                    if (line.empty())
                    {
                        if (event == "punch")
                        {
                            co_await punch(session.session_id, data);
                        }
                        event.clear();
                        data.clear();
                    }
                    else if (line.starts_with("event:"))
                    {
                        event = line.substr(line.starts_with("event: ") ? 7 : 6);
                    }
                    else if (line.starts_with("data:"))
                    {
                        data += line.substr(5) + "\n";
                    }
                    check(data.size() + event.size() <= 32768);
                }
                check(buffer.size() <= 32768);
            }
        };
        (void)co_await request(options, "/events", session.session_id, {}, std::move(stream));
    }

    task<void> signal()
    {
        for (;;)
        {
            std::string token;
            try
            {
                auto session =
                    parse<registration>(co_await request(options, "", options.token, glz::write_json(local()).value()));
                check(!session.session_id.empty());
                token = session.session_id;
                co_await pace::with_task_group(
                    [&](pace::task_group& group)
                    {
                        (void)group.spawn(heartbeat(session));
                        return events(session);
                    }
                );
            }
            catch (const std::exception& e)
            {
                log::debug("Realms registration ended: {}", e.what());
            }
            if (!token.empty())
            {
                try
                {
                    (void)co_await pace::shield(
                        pace::with_deadline(pace::deadline::after(1s), request(options, "", token, {}))
                    );
                }
                catch (const std::exception&)
                {
                }
            }
            co_await pace::sleep_for(1s);
        }
    }
};
} // namespace signaling

using namespace signaling;

task<std::unique_ptr<tau::proxy::datagram_session>> open_realm(realm_options options, tau::proxy::destination server)
{
    pace::udp::socket socket(pace::this_context(), options.bind);
    auto local = co_await gather(socket, options);
    auto keys = realm::generate();
    offer attempt{local.addresses, hex(keys.nonce), hex(keys.obfs)};
    auto response =
        parse<offer>(co_await request(options, "/connect", options.token, glz::write_json(attempt).value()));
    check(response.nonce == attempt.nonce && response.obfs == attempt.obfs);
    auto peers = authorized(options, response, socket.local_endpoint());
    check(!peers.empty());
    co_return co_await realm::open(std::move(socket), std::move(peers), keys, std::move(server));
}

realm_server::realm_server(
    pace::io_context& io,
    tau::proxy::hysteria2::server& server,
    endpoint bind,
    realm_options opts
)
    : options(std::move(opts))
    , socket(io, bind)
    , listener(server.listen_on(io, pace::quic::io::injected::share(socket)))
{
}

void realm_server::close() noexcept
{
    listener->close();
    socket.close();
}

task<void> realm_server::run()
{
    agent state{.service = *this, .mappings = {}, .attempts = {}};
    for (auto& peer : options.stun)
    {
        if (peer.address.contains(':') == socket.local_endpoint().address.contains(':'))
        {
            state.mappings.push_back({peer, {}, {}, {}});
        }
    }
    co_await pace::with_task_group(
        [&](pace::task_group& group) -> task<void>
        {
            (void)group.spawn(state.receive());
            co_await state.discover();
            if (!state.mappings.empty())
            {
                (void)group.spawn(state.refresh());
            }
            (void)group.spawn(state.tick());
            co_await state.signal();
        }
    );
}
} // namespace tau::edge::detail
