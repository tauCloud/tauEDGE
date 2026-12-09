#pragma once

// Internal pieces shared by the Hysteria 2 server and client: the state of an authenticated connection, its UDP
// sessions and the stream wrappers.

#include <pace/http3.hpp>
#include <pace/quic.hpp>
#include <pace/runtime/channel.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include <tau/proxy/hysteria2/protocol.hpp>
#include <tau/proxy/session.hpp>

namespace tau::proxy::hysteria2::detail
{
/// One UDP payload waiting for datagram_session::receive(): `bytes` from `offset` on.
struct inbound_datagram
{
    std::vector<std::byte> bytes;
    std::size_t offset = 0;
    destination peer;
};

/// The receive side of one UDP session.
struct session_state
{
    session_state(pace::io_context& io, std::uint32_t session_id);

    std::uint32_t id;
    pace::channel<inbound_datagram> inbox;
    defragmenter defrag;
    std::chrono::steady_clock::time_point last_receive = std::chrono::steady_clock::now();
    bool closed = false;
};

/// An authenticated Hysteria 2 connection after the HTTP/3 exchange. It keeps the HTTP/3 critical streams open
/// (closing them would end the connection for an HTTP/3 peer) for as long as any stream or session uses it.
class connection_state
{
public:
    connection_state(pace::http3::handed_off_connection connection, std::string user);
    connection_state(const connection_state&) = delete;
    connection_state& operator=(const connection_state&) = delete;

    [[nodiscard]] pace::quic::connection_base& transport() noexcept
    {
        return connection_.transport();
    }

    [[nodiscard]] pace::io_context& context() const noexcept
    {
        return connection_.transport().context();
    }

    [[nodiscard]] const std::string& user() const noexcept
    {
        return user_;
    }

    /// Server: the client's address when the connection was accepted.
    [[nodiscard]] const connection_info& from() const noexcept
    {
        return from_;
    }

    void set_from(connection_info from)
    {
        from_ = std::move(from);
    }

    /// Parses one received QUIC datagram and queues its payload on its session. A message for an unknown
    /// session creates one when `create` is set (server) and is dropped otherwise (client); the new session is
    /// returned. Malformed messages are dropped, as by the reference.
    std::shared_ptr<session_state> deliver(std::vector<std::byte> datagram, bool create);
    /// Registers a session the client opened.
    std::shared_ptr<session_state> add_session(std::uint32_t id);
    /// Forgets `state` (its user closed it).
    void remove_session(const std::shared_ptr<session_state>& state) noexcept;
    /// Closes every session: their pending receives end.
    void close_sessions() noexcept;
    /// Closes the sessions that received nothing for `timeout`.
    void expire_sessions(std::chrono::steady_clock::duration timeout) noexcept;
    /// Sends one UDP payload of session `id` to (client) or from (server) `peer`, fragmenting it like the reference
    /// when it exceeds the connection's DATAGRAM budget. Best effort: what cannot be sent is dropped.
    void send_udp(std::uint32_t id, const destination& peer, std::span<const std::byte> payload);

    /// The next session ID of a client.
    std::uint32_t next_session_id = 1;

private:
    void send_datagram(std::span<const std::byte> datagram);

    pace::http3::handed_off_connection connection_;
    std::string user_;
    connection_info from_;
    std::unordered_map<std::uint32_t, std::shared_ptr<session_state>> sessions_;
    std::vector<std::byte> send_buffer_;
    std::string last_peer_text_;
    destination last_peer_;
    std::string last_target_text_;
    destination last_target_;
};

/// datagram_session over a Hysteria 2 connection.
class udp_session final : public datagram_session
{
public:
    udp_session(std::shared_ptr<connection_state> connection, std::shared_ptr<session_state> state);
    ~udp_session() override;

    pace::task<received> receive(std::span<std::byte> buffer) override;
    pace::task<void> send(const destination& peer, std::span<const std::byte> payload) override;
    void close() noexcept override;
    [[nodiscard]] pace::io_context& context() const noexcept override;

    /// The session ID on the wire.
    [[nodiscard]] std::uint32_t id() const noexcept
    {
        return state_->id;
    }

private:
    std::shared_ptr<connection_state> connection_;
    std::shared_ptr<session_state> state_;
};

/// A proxied TCP stream: a QUIC stream that keeps its connection alive, replays bytes read past the protocol
/// header, and closes gracefully (FIN, as the reference's QStream does) instead of resetting.
class quic_stream : public stream
{
public:
    quic_stream(std::shared_ptr<connection_state> connection, pace::quic::stream inner, std::vector<std::byte> pending);

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override;
    pace::task<void> write_all(std::span<const std::byte> bytes) override;
    pace::task<void> shutdown_write() override;
    void close() noexcept override;
    [[nodiscard]] pace::io_context& context() const noexcept override;

protected:
    /// Reads, serving replayed bytes first.
    pace::task<std::size_t> read_raw(std::span<std::byte> buffer);
    /// Abandons both directions (RESET_STREAM).
    void reset() noexcept;
    void ensure_open() const;

    std::shared_ptr<connection_state> connection_;
    pace::quic::stream inner_;
    pace::io_context* context_;
    std::vector<std::byte> pending_;
    std::size_t pending_offset_ = 0;
    bool write_finished_ = false;
    bool closed_ = false;
};

/// The server's stream: the TCP response ("OK") is sent before the first read or write, so a handler that drops
/// the stream untouched (its dial failed) resets it instead, and a fast-open client sees the failure.
class server_stream final : public quic_stream
{
public:
    using quic_stream::quic_stream;

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override;
    pace::task<void> write_all(std::span<const std::byte> bytes) override;
    pace::task<void> shutdown_write() override;
    void close() noexcept override;

private:
    /// Sends the response once; a write that comes while a read sends it waits for it.
    pace::task<void> respond(bool from_read);

    bool response_started_ = false;
    bool response_done_ = false;
    bool response_failed_ = false;
    std::optional<pace::channel<bool>> response_gate_;
};

/// The client's stream. With fast open the TCP response is read before the first payload byte; a refusal
/// throws std::system_error(connection_refused) from read_some.
class client_stream final : public quic_stream
{
public:
    client_stream(
        std::shared_ptr<connection_state> connection,
        pace::quic::stream inner,
        std::vector<std::byte> pending,
        bool established
    );

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override;

    /// Reads the TCP response; throws std::system_error(connection_refused) with the server's message on refusal
    /// and protocol_error on a malformed response.
    pace::task<void> read_response();

private:
    bool established_;
};

/// Reads a TCP request from `stream`; `rest` receives the bytes read past it. Throws std::system_error
/// (protocol_error) on malformed input or EOF.
pace::task<tcp_request> read_tcp_request(pace::quic::stream& stream, std::vector<std::byte>& rest);
/// Reads a TCP response from `stream`, starting with the bytes already in `rest`; `rest` receives the bytes read
/// past it. Throws std::system_error(protocol_error) on malformed input or EOF.
pace::task<tcp_response> read_tcp_response(pace::quic::stream& stream, std::vector<std::byte>& rest);
} // namespace tau::proxy::hysteria2::detail
