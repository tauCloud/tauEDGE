#include "session.hpp"

#include <algorithm>
#include <stdexcept>
#include <system_error>
#include <type_traits>

namespace tau::proxy::hysteria2::detail
{
namespace
{
constexpr std::size_t inbox_capacity = 128;
// A TCP request is at most 2 + 2 + 2048 + 2 + 4096 bytes; a response 1 + 2 + 2048 + 2 + 4096.
constexpr std::size_t max_header_bytes = 8192;
constexpr std::size_t read_chunk = 2048;

[[noreturn]] void fail(std::errc code, const char* what)
{
    throw std::system_error(std::make_error_code(code), what);
}

template <class Parse>
auto read_until_parsed(pace::quic::stream& stream, std::vector<std::byte>& rest, Parse parse, const char* what)
    -> pace::task<typename std::invoke_result_t<Parse, std::span<const std::byte>>::value_type>
{
    std::vector<std::byte> buffer = std::move(rest);
    rest.clear();
    for (;;)
    {
        auto parsed = parse(std::span<const std::byte>(buffer));
        if (parsed)
        {
            rest.assign(buffer.begin() + static_cast<std::ptrdiff_t>(parsed->consumed), buffer.end());
            co_return std::move(*parsed);
        }
        if (parsed.error() == parse_error::invalid || buffer.size() >= max_header_bytes)
        {
            fail(std::errc::protocol_error, what);
        }
        const auto used = buffer.size();
        buffer.resize(used + read_chunk);
        const auto count = co_await stream.read_some(std::span<std::byte>(buffer).subspan(used));
        buffer.resize(used + count);
        if (count == 0)
        {
            fail(std::errc::protocol_error, what);
        }
    }
}
} // namespace

pace::task<tcp_request> read_tcp_request(pace::quic::stream& stream, std::vector<std::byte>& rest)
{
    return read_until_parsed(
        stream,
        rest,
        [](std::span<const std::byte> in) { return parse_tcp_request(in); },
        "malformed Hysteria 2 TCP request"
    );
}

pace::task<tcp_response> read_tcp_response(pace::quic::stream& stream, std::vector<std::byte>& rest)
{
    return read_until_parsed(
        stream,
        rest,
        [](std::span<const std::byte> in) { return parse_tcp_response(in); },
        "malformed Hysteria 2 TCP response"
    );
}

session_state::session_state(pace::io_context& io, std::uint32_t session_id)
    : id(session_id)
    , inbox(io, inbox_capacity)
{
}

connection_state::connection_state(pace::http3::handed_off_connection connection, std::string user)
    : connection_(std::move(connection))
    , user_(std::move(user))
{
}

std::shared_ptr<session_state> connection_state::deliver(std::vector<std::byte> datagram, bool create)
{
    const auto message = parse_udp_message(datagram);
    if (!message)
    {
        return {};
    }
    std::shared_ptr<session_state> state, created;
    if (const auto found = sessions_.find(message->header.session_id); found != sessions_.end())
    {
        state = found->second;
    }
    else if (create)
    {
        created = std::make_shared<session_state>(context(), message->header.session_id);
        sessions_.emplace(created->id, created);
        state = created;
    }
    else
    {
        return {};
    }
    state->last_receive = std::chrono::steady_clock::now();
    const auto resolve = [this](std::string_view text) -> const destination*
    {
        if (text != last_target_text_)
        {
            auto parsed = parse_address(text);
            if (!parsed)
            {
                return nullptr;
            }
            last_target_text_.assign(text);
            last_target_ = std::move(*parsed);
        }
        return &last_target_;
    };
    if (message->header.fragment_count <= 1)
    {
        const auto* peer = resolve(message->address);
        if (peer)
        {
            const auto offset = static_cast<std::size_t>(message->data.data() - datagram.data());
            (void)state->inbox.try_send(inbound_datagram{std::move(datagram), offset, *peer});
        }
        return created;
    }
    auto whole = state->defrag.feed(*message);
    if (whole)
    {
        if (const auto* peer = resolve(whole->address))
        {
            (void)state->inbox.try_send(inbound_datagram{std::move(whole->data), 0, *peer});
        }
    }
    return created;
}

std::shared_ptr<session_state> connection_state::add_session(std::uint32_t id)
{
    auto state = std::make_shared<session_state>(context(), id);
    sessions_[id] = state;
    return state;
}

void connection_state::remove_session(const std::shared_ptr<session_state>& state) noexcept
{
    const auto found = sessions_.find(state->id);
    if (found != sessions_.end() && found->second == state)
    {
        sessions_.erase(found);
    }
}

void connection_state::close_sessions() noexcept
{
    for (auto& [id, state] : sessions_)
    {
        state->closed = true;
        state->inbox.close();
    }
    sessions_.clear();
}

void connection_state::expire_sessions(std::chrono::steady_clock::duration timeout) noexcept
{
    const auto now = std::chrono::steady_clock::now();
    std::erase_if(
        sessions_,
        [&](auto& entry)
        {
            auto& state = *entry.second;
            if (now - state.last_receive <= timeout)
            {
                return false;
            }
            state.closed = true;
            state.inbox.close();
            return true;
        }
    );
}

void connection_state::send_datagram(std::span<const std::byte> datagram)
{
    try
    {
        transport().send_datagram(datagram);
    }
    catch (const std::system_error& error)
    {
        // A full send queue or a path MTU that shrank meanwhile: lose the datagram, as UDP would.
        if (error.code() != std::errc::no_buffer_space && error.code() != std::errc::message_size)
        {
            throw;
        }
    }
}

void connection_state::send_udp(std::uint32_t id, const destination& peer, std::span<const std::byte> payload)
{
    if (last_peer_text_.empty() || !(peer == last_peer_))
    {
        last_peer_text_ = format_address(peer);
        last_peer_ = peer;
    }
    const auto& address = last_peer_text_;
    const auto header = udp_header_size(address.size());
    // The reference serializes into a 4096-byte buffer and silently drops what does not fit.
    if (header + payload.size() > max_udp_message_size)
    {
        return;
    }
    const auto budget = transport().max_datagram_size();
    if (budget == 0)
    {
        // The official client omits max_datagram_frame_size when its Chrome parrot is off (quic.disableChromeParrot)
        // and expects the server to assume 1200; PACE 1.0.0 cannot (TabNahida/PACE#54), so its UDP replies cannot
        // be sent. With the parrot (the default) it advertises Chrome's 65536.
        fail(std::errc::operation_not_supported, "the Hysteria 2 peer does not accept QUIC datagrams");
    }
    if (header + payload.size() <= budget)
    {
        send_buffer_.clear();
        encode_udp_message(send_buffer_, {id, 0, 0, 1}, address, payload);
        send_datagram(send_buffer_);
        return;
    }
    const auto pieces = fragment_udp_data(payload, address.size(), budget);
    const auto packet_id = static_cast<std::uint16_t>(random_length(1, 65536));
    for (std::size_t i = 0; i < pieces.size(); ++i)
    {
        send_buffer_.clear();
        encode_udp_message(
            send_buffer_,
            {id, packet_id, static_cast<std::uint8_t>(i), static_cast<std::uint8_t>(pieces.size())},
            address,
            pieces[i]
        );
        send_datagram(send_buffer_);
    }
}

udp_session::udp_session(std::shared_ptr<connection_state> connection, std::shared_ptr<session_state> state)
    : connection_(std::move(connection))
    , state_(std::move(state))
{
}

udp_session::~udp_session()
{
    close();
}

pace::task<datagram_session::received> udp_session::receive(std::span<std::byte> buffer)
{
    auto item = co_await state_->inbox.receive();
    if (!item)
    {
        fail(std::errc::operation_canceled, "Hysteria 2 UDP session closed");
    }
    const auto data = std::span<const std::byte>(item->bytes).subspan(item->offset);
    const auto size = std::min(data.size(), buffer.size());
    std::copy_n(data.begin(), size, buffer.begin());
    co_return received{size, std::move(item->peer)};
}

pace::task<void> udp_session::send(const destination& peer, std::span<const std::byte> payload)
{
    if (state_->closed)
    {
        fail(std::errc::operation_canceled, "Hysteria 2 UDP session closed");
    }
    if (!connection_->transport().is_open())
    {
        fail(std::errc::connection_aborted, "Hysteria 2 connection closed");
    }
    connection_->send_udp(state_->id, peer, payload);
    co_return;
}

void udp_session::close() noexcept
{
    if (!state_->closed)
    {
        state_->closed = true;
        state_->inbox.close();
        connection_->remove_session(state_);
    }
}

pace::io_context& udp_session::context() const noexcept
{
    return connection_->context();
}

quic_stream::quic_stream(
    std::shared_ptr<connection_state> connection,
    pace::quic::stream inner,
    std::vector<std::byte> pending
)
    : connection_(std::move(connection))
    , inner_(std::move(inner))
    , context_(&inner_.context())
    , pending_(std::move(pending))
{
}

void quic_stream::ensure_open() const
{
    if (closed_)
    {
        fail(std::errc::operation_canceled, "Hysteria 2 stream closed");
    }
}

pace::task<std::size_t> quic_stream::read_raw(std::span<std::byte> buffer)
{
    ensure_open();
    if (pending_offset_ < pending_.size())
    {
        const auto size = std::min(buffer.size(), pending_.size() - pending_offset_);
        std::copy_n(pending_.begin() + static_cast<std::ptrdiff_t>(pending_offset_), size, buffer.begin());
        pending_offset_ += size;
        if (pending_offset_ == pending_.size())
        {
            pending_ = {};
            pending_offset_ = 0;
        }
        co_return size;
    }
    co_return co_await inner_.read_some(buffer);
}

pace::task<std::size_t> quic_stream::read_some(std::span<std::byte> buffer)
{
    return read_raw(buffer);
}

pace::task<void> quic_stream::write_all(std::span<const std::byte> bytes)
{
    ensure_open();
    co_await inner_.write_all(bytes);
}

pace::task<void> quic_stream::shutdown_write()
{
    ensure_open();
    if (!write_finished_)
    {
        write_finished_ = true;
        inner_.finish_write();
    }
    co_return;
}

void quic_stream::reset() noexcept
{
    if (!closed_)
    {
        closed_ = true;
        inner_.close();
    }
}

void quic_stream::close() noexcept
{
    if (closed_)
    {
        return;
    }
    closed_ = true;
    try
    {
        if (!write_finished_)
        {
            write_finished_ = true;
            inner_.finish_write();
        }
        // Releasing the handle after FIN still delivers what was written while the connection stays open.
        auto released = std::move(inner_);
    }
    catch (...) // NOLINT(bugprone-empty-catch): the stream is already broken; close() must not throw
    {
        inner_.close();
    }
}

pace::io_context& quic_stream::context() const noexcept
{
    return *context_;
}

pace::task<void> server_stream::respond(bool from_read)
{
    if (response_done_)
    {
        if (response_failed_)
        {
            fail(std::errc::connection_aborted, "Hysteria 2 TCP response failed");
        }
        co_return;
    }
    if (response_started_)
    {
        if (from_read)
        {
            co_return; // a write sends it; the read does not depend on it
        }
        // A read is sending the response: wait for it before writing payload behind it.
        response_gate_.emplace(*context_, 1);
        const auto signal = co_await response_gate_->receive();
        if (!signal || response_failed_)
        {
            fail(std::errc::operation_canceled, "Hysteria 2 stream closed");
        }
        co_return;
    }
    response_started_ = true;
    std::vector<std::byte> response;
    encode_tcp_response(response, true, "Connected", random_length(128, 1024));
    std::exception_ptr failure;
    try
    {
        co_await inner_.write_all(response);
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    response_done_ = true;
    response_failed_ = static_cast<bool>(failure);
    if (response_gate_)
    {
        (void)response_gate_->try_send(true);
    }
    if (failure)
    {
        std::rethrow_exception(failure);
    }
}

pace::task<std::size_t> server_stream::read_some(std::span<std::byte> buffer)
{
    ensure_open();
    co_await respond(true);
    co_return co_await read_raw(buffer);
}

pace::task<void> server_stream::write_all(std::span<const std::byte> bytes)
{
    ensure_open();
    co_await respond(false);
    co_await inner_.write_all(bytes);
}

pace::task<void> server_stream::shutdown_write()
{
    ensure_open();
    co_await respond(false);
    co_await quic_stream::shutdown_write();
}

void server_stream::close() noexcept
{
    if (response_gate_)
    {
        response_gate_->close();
    }
    if (!response_started_)
    {
        reset(); // the handler gave up before using the stream: tell the client the request failed
        return;
    }
    quic_stream::close();
}

client_stream::client_stream(
    std::shared_ptr<connection_state> connection,
    pace::quic::stream inner,
    std::vector<std::byte> pending,
    bool established
)
    : quic_stream(std::move(connection), std::move(inner), std::move(pending))
    , established_(established)
{
}

pace::task<void> client_stream::read_response()
{
    ensure_open();
    auto rest = std::move(pending_);
    if (pending_offset_)
    {
        rest.erase(rest.begin(), rest.begin() + static_cast<std::ptrdiff_t>(pending_offset_));
    }
    pending_offset_ = 0;
    const auto response = co_await read_tcp_response(inner_, rest);
    pending_ = std::move(rest);
    established_ = true;
    if (!response.ok)
    {
        throw std::system_error(
            std::make_error_code(std::errc::connection_refused),
            "Hysteria 2 server refused the connection: " + response.message
        );
    }
}

pace::task<std::size_t> client_stream::read_some(std::span<std::byte> buffer)
{
    if (!established_)
    {
        co_await read_response();
    }
    co_return co_await read_raw(buffer);
}
} // namespace tau::proxy::hysteria2::detail
