#include "server_state.hpp"
#include "vision_stream.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

#include <tau/proxy/vless/server.hpp>
#include <tau/proxy/vless/xtls.hpp>

namespace tau::proxy::vless
{
namespace detail
{
pace::task<void> guarded(pace::task<void> work)
{
    try
    {
        co_await std::move(work);
    }
    catch (...)
    {
    }
}

namespace
{
/// The server side of a tcp request: replays bytes read past the header and prefixes the response header to the
/// first write.
class server_stream final : public tau::proxy::stream
{
public:
    server_stream(std::unique_ptr<tau::proxy::stream> inner, read_buffer leftover)
        : inner_(std::move(inner))
        , leftover_(std::move(leftover))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        if (!leftover_.empty())
        {
            const auto count = leftover_.take(buffer);
            if (leftover_.empty())
            {
                leftover_.shrink(0);
            }
            co_return count;
        }
        co_return co_await inner_->read_some(buffer);
    }

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        if (response_pending_)
        {
            response_pending_ = false;
            std::vector<std::byte> first;
            first.reserve(2 + bytes.size());
            encode_response(first);
            first.insert(first.end(), bytes.begin(), bytes.end());
            co_await inner_->write_all(first);
            co_return;
        }
        co_await inner_->write_all(bytes);
    }

    pace::task<void> shutdown_write() override
    {
        if (response_pending_)
        {
            co_await write_all({});
        }
        co_await inner_->shutdown_write();
    }

    void close() noexcept override
    {
        inner_->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return inner_->context();
    }

private:
    std::unique_ptr<tau::proxy::stream> inner_;
    read_buffer leftover_;
    bool response_pending_ = true;
};

/// The server side of a udp request: length-prefixed packets for one destination.
class server_udp_session final : public datagram_session
{
public:
    server_udp_session(std::unique_ptr<tau::proxy::stream> inner, read_buffer leftover, destination target)
        : inner_(std::move(inner))
        , rx_(std::move(leftover))
        , target_(std::move(target))
    {
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        for (;;)
        {
            const auto packet = decode_packet(rx_.data());
            if (packet)
            {
                const auto size = (std::min)(buffer.size(), packet->payload.size());
                std::memcpy(buffer.data(), packet->payload.data(), size);
                rx_.consume(packet->consumed);
                co_return received{size, target_};
            }
            if (co_await rx_.fill(*inner_) == 0)
            {
                throw_canceled("VLESS: UDP session ended");
            }
        }
    }

    /// Replies always reach the client as if from the request's destination: the udp command has no addresses.
    pace::task<void> send(const destination&, std::span<const std::byte> payload) override
    {
        if (payload.size() > max_packet_size)
        {
            co_return;
        }
        tx_.clear();
        if (response_pending_)
        {
            response_pending_ = false;
            encode_response(tx_);
        }
        encode_packet(tx_, payload);
        co_await inner_->write_all(tx_);
    }

    void close() noexcept override
    {
        inner_->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return inner_->context();
    }

private:
    std::unique_ptr<tau::proxy::stream> inner_;
    read_buffer rx_;
    destination target_;
    std::vector<std::byte> tx_;
    bool response_pending_ = true;
};

/// The largest request header: version, id, addons (length byte and up to 255 bytes), command, port, type and a
/// 255-byte domain.
/// Room for the first read, as Xray reads its first buffer (8 KiB): Vision then sees the same first chunk.
constexpr std::size_t vless_first_read = 8192;

constexpr std::size_t max_request_size = 1 + 16 + 1 + 255 + 1 + 2 + 1 + 1 + 255;

struct authenticated
{
    request_header header;
    vless::user who;
    read_buffer leftover;
};

/// Reads and authenticates the request header. On failure before authentication, fills `rejected` with the reason
/// and every byte read.
template <class Connection>
pace::task<std::optional<authenticated>> read_request(
    server::state& state,
    Connection& connection,
    std::optional<rejected_connection>& rejected
)
{
    read_buffer buffer(1024);
    auto reject = [&](std::string reason)
    {
        rejected.emplace();
        rejected->pre_read.assign(buffer.data().begin(), buffer.data().end());
        rejected->reason = std::move(reason);
    };
    for (;;)
    {
        auto decoded = decode_request(buffer.data());
        if (decoded)
        {
            auto who = state.find(decoded->header.id);
            if (!who)
            {
                reject("VLESS: unknown user " + decoded->header.id.to_string());
                co_return std::nullopt;
            }
            buffer.consume(decoded->consumed);
            co_return authenticated{std::move(decoded->header), std::move(*who), std::move(buffer)};
        }
        if (decoded.error() != parse_error::need_more)
        {
            reject(
                decoded.error() == parse_error::unsupported_version ? "VLESS: not a VLESS request"
                                                                    : "VLESS: malformed request header"
            );
            co_return std::nullopt;
        }
        if (buffer.size() >= max_request_size)
        {
            reject("VLESS: request header too long");
            co_return std::nullopt;
        }
        if (co_await buffer.fill(connection, vless_first_read) == 0)
        {
            reject("VLESS: connection closed inside the request header");
            co_return std::nullopt;
        }
    }
}

[[noreturn]] void refuse(tau::proxy::stream& connection, const char* why)
{
    connection.close();
    throw_protocol_error(why);
}

/// Whether the first bytes after a mux request are an XUDP New frame (session 0, UDP), as Xray's isMuxAndNotXUDP
/// checks; Xray lets users with the Vision flow send those without the flow.
bool is_xudp_start(std::span<const std::byte> first)
{
    return first.size() >= 7 && first[2] == std::byte{0} && first[3] == std::byte{0}
           && std::to_integer<std::uint8_t>(first[6]) == static_cast<std::uint8_t>(mux::network::udp);
}

/// Serves an authenticated request whose connection is a plain stream (no Vision).
pace::task<void> serve_plain(
    std::shared_ptr<server::state> state,
    std::unique_ptr<tau::proxy::stream> connection,
    authenticated request,
    connection_info from
)
{
    auto& io = connection->context();
    const auto& header = request.header;
    switch (header.command)
    {
        case command::tcp:
            io.spawn(guarded(state->handler.handle_stream_from(
                std::make_unique<server_stream>(std::move(connection), std::move(request.leftover)),
                header.target,
                request.who.name,
                std::move(from)
            )));
            co_return;
        case command::udp:
            io.spawn(guarded(state->handler.handle_datagram_from(
                std::make_unique<server_udp_session>(std::move(connection), std::move(request.leftover), header.target),
                request.who.name,
                std::move(from)
            )));
            co_return;
        case command::mux:
        {
            auto wrapped = std::make_unique<server_stream>(std::move(connection), std::move(request.leftover));
            co_await run_mux(std::move(state), std::move(wrapped), std::move(request.who), true, std::move(from));
            co_return;
        }
        case command::reverse:
            break;
    }
    refuse(*connection, "VLESS: the reverse command is not supported");
}

/// The flow checks of Xray's VLESS inbound. Returns an error text or nullptr.
const char* check_flow(const authenticated& request)
{
    const auto& header = request.header;
    if (header.flow == flow_vision)
    {
        if (request.who.flow != flow_vision)
        {
            return "VLESS: the user may not use the xtls-rprx-vision flow";
        }
        if (header.command == command::udp)
        {
            return "VLESS: xtls-rprx-vision does not carry the udp command";
        }
        return nullptr;
    }
    if (!header.flow.empty())
    {
        return "VLESS: unknown flow";
    }
    if (request.who.flow == flow_vision
        && (header.command == command::tcp
            || (header.command == command::mux && !is_xudp_start(request.leftover.data()))))
    {
        return "VLESS: the user must use the xtls-rprx-vision flow";
    }
    return nullptr;
}
} // namespace
} // namespace detail

server::state::state(server_options opts, server_handler& h)
    : handler(h)
    , options(std::move(opts))
{
    set_users(std::move(options.users));
    options.users.clear();
}

void server::state::set_users(std::vector<user> list)
{
    bool vision = false;
    std::map<uuid, user> table;
    for (auto& entry : list)
    {
        vision = vision || entry.flow == flow_vision;
        const auto key = user_key(entry.id);
        if (!table.emplace(key, std::move(entry)).second)
        {
            throw std::invalid_argument("VLESS: duplicate user id after ignoring vlessRoute");
        }
    }
    std::scoped_lock lock(users_mutex);
    users = std::move(table);
    vision_users = vision;
}

std::optional<user> server::state::find(const tau::proxy::uuid& id)
{
    std::scoped_lock lock(users_mutex);
    const auto found = users.find(user_key(id));
    if (found == users.end())
    {
        return std::nullopt;
    }
    return found->second;
}

server::server(server_options options, server_handler& handler)
    : state_(std::make_shared<state>(std::move(options), handler))
{
}

server::~server() = default;

void server::set_users(std::vector<user> users)
{
    state_->set_users(std::move(users));
}

bool server::has_vision_users() const
{
    std::scoped_lock lock(state_->users_mutex);
    return state_->vision_users;
}

pace::task<std::optional<rejected_connection>> server::serve(
    std::unique_ptr<tau::proxy::stream> connection,
    connection_info from
)
{
    std::optional<rejected_connection> rejected;
    auto request = co_await detail::read_request(*state_, *connection, rejected);
    if (!request)
    {
        rejected->connection = std::move(connection);
        co_return rejected;
    }
    from.connection_id = transfer::next_connection_id();
    if (const auto* error = detail::check_flow(*request))
    {
        detail::refuse(*connection, error);
    }
    if (request->header.flow == flow_vision)
    {
        detail::refuse(*connection, "VLESS: xtls-rprx-vision needs a TLS 1.3 or REALITY connection");
    }
    co_await detail::serve_plain(state_, std::move(connection), std::move(*request), std::move(from));
    co_return std::nullopt;
}

pace::task<std::optional<rejected_connection>> server::serve(
    std::unique_ptr<xtls_connection> connection,
    connection_info from
)
{
    std::optional<rejected_connection> rejected;
    auto request = co_await detail::read_request(*state_, *connection, rejected);
    if (!request)
    {
        rejected->connection = std::move(connection);
        co_return rejected;
    }
    from.connection_id = transfer::next_connection_id();
    if (const auto* error = detail::check_flow(*request))
    {
        detail::refuse(*connection, error);
    }
    if (request->header.flow != flow_vision)
    {
        co_await detail::serve_plain(state_, std::move(connection), std::move(*request), std::move(from));
        co_return std::nullopt;
    }
    if (!connection->is_tls13())
    {
        detail::refuse(*connection, "VLESS: xtls-rprx-vision needs TLS 1.3");
    }
    auto& io = connection->context();
    auto vision =
        detail::make_vision_server_stream(std::move(connection), std::move(request->leftover), request->header.id);
    if (request->header.command == command::tcp)
    {
        io.spawn(
            detail::guarded(
                state_->handler
                    .handle_stream_from(std::move(vision), request->header.target, request->who.name, std::move(from))
            )
        );
        co_return std::nullopt;
    }
    // mux: Xray lets Vision users carry only UDP (XUDP) sessions in it.
    co_await detail::run_mux(state_, std::move(vision), std::move(request->who), false, std::move(from));
    co_return std::nullopt;
}
} // namespace tau::proxy::vless
