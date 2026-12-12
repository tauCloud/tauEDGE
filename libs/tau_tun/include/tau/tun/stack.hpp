#pragma once

#include <tau/tun/address.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <vector>

namespace tau::tun
{
using clock = std::chrono::steady_clock;
using time_point = clock::time_point;

/// Handle of a TCP connection. Never reused within one stack.
using connection_id = std::uint64_t;

enum class tcp_state
{
    syn_pending,  ///< SYN received, waiting for tcp_accept() or tcp_reject().
    syn_sent,
    syn_received,
    established,
    fin_wait_1,
    fin_wait_2,
    close_wait,
    closing,
    last_ack,
    time_wait,
    closed, ///< Finished, but unread data keeps the handle until it is read.
};

enum class close_reason
{
    normal,  ///< Both directions finished.
    reset,   ///< The peer sent RST.
    timeout, ///< Retransmissions or the handshake gave up.
    refused,     ///< Active open answered with RST.
    unreachable, ///< The handshake was answered with an ICMP destination-unreachable or time-exceeded error.
};

/// How a TCP sender grows and cuts its congestion window.
enum class congestion_control
{
    /// RFC 9438, the default on Linux, Windows and macOS. Its growth depends on time rather than on RTT, so
    /// long, fast paths refill their window faster than with Reno, and it cuts the window less on a loss
    /// (to 0.7 times rather than half).
    cubic,
    /// RFC 5681 and RFC 6582: one segment per RTT; a loss halves the window.
    new_reno,
};

/// Why a destination cannot be reached, for ICMP errors sent to the device.
enum class unreachable_reason
{
    network,    ///< ICMP net unreachable / ICMPv6 no route to destination.
    host,       ///< ICMP host unreachable / ICMPv6 address unreachable.
    port,       ///< Port unreachable: nothing listens there.
    prohibited, ///< Administratively prohibited (blocked by policy).
};

struct tcp_config
{
    std::uint32_t receive_buffer = 256 * 1024; ///< Bytes; also bounds the advertised window.
    std::uint32_t send_buffer = 256 * 1024;    ///< Bytes accepted by tcp_send() but not yet acknowledged.
    std::chrono::milliseconds initial_rto{1000};
    std::chrono::milliseconds min_rto{200};
    std::chrono::milliseconds max_rto{60'000};
    std::chrono::milliseconds delayed_ack{40};
    /// 2*MSL as on Linux. It must exceed the peer's FIN retransmission interval, or a lost final ACK turns a
    /// clean close into RST. Entries hold no buffers; a newer SYN for the same 4-tuple replaces one early.
    std::chrono::milliseconds time_wait{60'000};
    std::chrono::milliseconds accept_timeout{30'000}; ///< How long a SYN may wait for tcp_accept().
    /// How long a closed handle waits in FIN-WAIT-2 for the peer's FIN.
    std::chrono::milliseconds fin_wait_2_timeout{60'000};
    unsigned syn_retries = 5;
    unsigned max_retransmissions = 12;
    std::size_t max_connections = 65'536;
    bool window_scaling = true;
    /// Selective acknowledgements (RFC 2018) with SACK-based loss recovery (RFC 6675).
    bool sack = true;
    /// Timestamps (RFC 7323) for per-ACK RTT measurement.
    bool timestamps = true;
    /// Slow start and loss recovery are the same for both algorithms; they differ in congestion avoidance.
    /// Either way the window grows only while it limits the sender (RFC 7661), so an idle or
    /// application-limited connection does not build up a window it never tested.
    congestion_control congestion = congestion_control::cubic;
    /// HyStart++ (RFC 9406): leave the initial slow start when the RTT starts to rise, before the queue
    /// overflows. Needs timestamps for enough RTT samples.
    bool hystart = true;
    /// Complete handshakes without waiting for tcp_accept(); tcp_incoming is still reported.
    bool auto_accept = false;
    /// Keepalive: after this long without hearing from the peer, probe it every `keepalive_interval` and reset
    /// the connection (close_reason::timeout) once `keepalive_probes` go unanswered. Unset disables it.
    std::optional<std::chrono::milliseconds> keepalive_idle;
    std::chrono::milliseconds keepalive_interval{75'000};
    unsigned keepalive_probes = 9;
};

/// Which replies a UDP session lets through to the device (RFC 4787 section 5 filtering).
enum class udp_filtering
{
    endpoint_independent,       ///< Any remote endpoint may reply (full cone).
    address_dependent,          ///< Only addresses the device sent to (restricted cone).
    address_and_port_dependent, ///< Only address and port pairs the device sent to (port restricted).
};

/// UDP sessions: one per device-side endpoint (endpoint-independent mapping, RFC 4787 REQ-1), so an
/// application can relay a session through one outbound socket.
struct udp_config
{
    /// A session ends after this long without traffic in either direction (RFC 4787 REQ-5: at least 2 minutes).
    std::chrono::milliseconds idle_timeout{120'000};
    /// Shorter for sessions whose first datagram went to port 53: each DNS query usually has its own port.
    std::chrono::milliseconds dns_idle_timeout{10'000};
    udp_filtering filtering = udp_filtering::endpoint_independent;
    /// Beyond this the least recently active session is closed (and reported).
    std::size_t max_sessions = 65'536;
    /// Remote endpoints remembered per session for filtering; the oldest is forgotten first.
    std::size_t max_remotes = 64;
};

struct stack_config
{
    std::uint16_t mtu = 1500;
    tcp_config tcp;
    udp_config udp;
    /// Answer ICMP/ICMPv6 echo requests for any destination (what users expect from a full tunnel).
    bool reply_to_echo = true;
    /// Fragment reassembly limits: incomplete datagrams expire after the timeout; beyond the byte or datagram
    /// limits new fragments are dropped (the oldest datagram is evicted when the datagram limit is hit).
    /// A zero byte or datagram limit disables reassembly.
    std::chrono::milliseconds fragment_timeout{30'000};
    std::size_t max_reassembly_bytes = 1024 * 1024;
    std::size_t max_reassembly_datagrams = 64;
    std::uint8_t hop_limit = 64;
    /// Fixed seed for initial sequence numbers; unset uses std::random_device. Tests only.
    std::optional<std::uint64_t> seed;
};

struct stack_event
{
    enum class kind
    {
        tcp_incoming,    ///< A SYN arrived; call tcp_accept() or tcp_reject() (also reported with auto_accept).
        tcp_established, ///< Handshake complete; data can flow.
        tcp_readable,    ///< Data (or EOF) became available while none was pending; read until tcp_receive() returns 0.
        tcp_writable,    ///< Send buffer space returned after a short tcp_send().
        tcp_closed,      ///< The connection ended; the handle is released. A normal close is reported only after
                         ///< every received byte was read; resets and timeouts discard unread data.
        udp_datagram,    ///< A UDP datagram from the device; `connection` names its session.
        udp_closed,      ///< A UDP session ended (idle timeout or the session limit); not after udp_close().
    };
    kind type = kind::udp_datagram;
    /// TCP: the connection. UDP: the session (same id space as connections, never reused).
    connection_id connection = 0;
    /// TCP: the device-side peer. UDP: the sender (the device-side endpoint).
    endpoint source;
    /// TCP: the endpoint this stack impersonates (the original destination). UDP: the original destination;
    /// for udp_closed, the first destination of the session.
    endpoint destination;
    close_reason reason = close_reason::normal;
    std::vector<std::byte> payload; ///< UDP payload.
};

struct stack_statistics
{
    std::uint64_t packets_in = 0;
    std::uint64_t packets_out = 0;
    std::uint64_t dropped_malformed = 0;
    std::uint64_t dropped_fragments = 0;     ///< Fragments discarded by reassembly limits, overlap or timeout.
    std::uint64_t reassembled_datagrams = 0;
    std::uint64_t dropped_unsupported = 0;
    std::uint64_t tcp_resets_sent = 0;
    std::uint64_t tcp_retransmissions = 0;
    std::uint64_t tcp_paws_rejected = 0;  ///< Segments with an old timestamp (RFC 7323 PAWS).
    /// Loss recoveries undone because the original segment arrived after all: the ACK for the retransmitted
    /// data echoed the original's timestamp (Eifel detection, RFC 3522; response as in RFC 4015).
    std::uint64_t tcp_spurious_recoveries = 0;
    std::uint64_t tcp_keepalive_probes = 0;
    std::uint64_t icmp_errors_applied = 0; ///< ICMP errors that matched a connection (PMTU, unreachable).
    std::uint64_t tcp_connections = 0; ///< Currently tracked, including TIME-WAIT.
    std::uint64_t udp_sessions = 0;    ///< Currently open.
    std::uint64_t udp_filtered = 0;    ///< udp_send() calls refused by a session's filtering.
    std::uint64_t icmp_errors_sent = 0; ///< icmp_unreachable() and tcp_reject() with a reason.
};

/// One TCP connection's state for diagnostics, in the manner of TCP_INFO.
struct tcp_status
{
    tcp_state state = tcp_state::closed;
    std::uint16_t smss = 0;
    std::uint32_t cwnd = 0;                ///< Congestion window, bytes.
    std::optional<std::uint32_t> ssthresh; ///< None until the first congestion event.
    std::uint32_t in_flight = 0;           ///< Sent and not yet acknowledged.
    std::uint32_t send_window = 0;         ///< The peer's advertised window.
    std::size_t send_buffered = 0;         ///< Accepted by tcp_send() and not yet acknowledged.
    std::uint32_t receive_window = 0;      ///< The window last advertised to the peer.
    std::size_t receive_buffered = 0;      ///< Received and not yet read.
    std::chrono::microseconds srtt{0};
    std::chrono::microseconds rttvar{0};
    std::chrono::microseconds rto{0};
    bool in_recovery = false;
    std::uint64_t segments_sent = 0; ///< Every segment, retransmissions and pure ACKs included.
    std::uint64_t retransmissions = 0;
};

/// Which of `count` stacks should handle a packet read from the device, for one stack per thread (count > 0).
/// Every packet of a flow lands in the same stack:
/// - TCP by its device-side and remote endpoints;
/// - UDP, ICMP and fragments by the address pair: fragments carry no ports, and a UDP session and its
///   reassembly need all of them in one stack;
/// - ICMP errors by the flow they quote.
/// TCP fragments go by address pair as well, so in the rare case that the device fragments a TCP segment (it
/// sends with DF and segments to the MSS) the pieces may reach a different stack than the connection.
/// Malformed packets go to stack 0.
[[nodiscard]] std::size_t flow_shard(std::span<const std::byte> packet, std::size_t count) noexcept;
/// The same choice for a flow given by its endpoints: the stack for tcp_connect(local, remote) is
/// `flow_shard(ip_protocol::tcp, remote, local, count)`, since the device sends from `remote` to `local`.
[[nodiscard]] std::size_t flow_shard(std::uint8_t protocol, const endpoint& device_side, const endpoint& remote,
                                     std::size_t count) noexcept;

/// A sans-I/O userspace TCP/IP stack for a TUN device.
///
/// The caller reads IP packets from the device and feeds them to input(), writes every packet returned by
/// pop_output() back to the device, handles pop_event(), and calls advance() at next_deadline(). Nothing here
/// reads clocks, sleeps or touches descriptors; all methods take the current time explicitly. One stack is used
/// by one thread at a time.
///
/// TCP terminates locally: every SYN from the device opens a connection whose local end impersonates the original
/// destination. tcp_connect() opens the reverse direction (towards a host behind the device).
class stack
{
public:
    explicit stack(stack_config config = {});
    ~stack();
    stack(stack&&) noexcept;
    stack& operator=(stack&&) noexcept;
    stack(const stack&) = delete;
    stack& operator=(const stack&) = delete;

    /// Process one IP packet read from the device. Invalid packets are counted and dropped.
    void input(std::span<const std::byte> packet, time_point now);
    /// Run timers that expired at or before `now`. Costs O(log n) per expired timer, not O(connections).
    void advance(time_point now);
    /// The earliest pending timer, if any. It may be early (a timer that was pushed back); advance() then
    /// finds nothing due.
    [[nodiscard]] std::optional<time_point> next_deadline() const;

    /// Next packet to write to the device, in order.
    [[nodiscard]] std::optional<std::vector<std::byte>> pop_output();
    /// Return a packet buffer obtained from pop_output() for reuse.
    void recycle(std::vector<std::byte>&& buffer);
    [[nodiscard]] std::optional<stack_event> pop_event();

    void tcp_accept(connection_id id, time_point now);
    /// Answer a pending SYN with RST, or with an ICMP destination-unreachable error naming `reason` so the
    /// device's connect() fails with that error (ENETUNREACH, EHOSTUNREACH, ...) rather than "refused". The
    /// handle is released without an event.
    void tcp_reject(connection_id id, std::optional<unreachable_reason> reason = std::nullopt);
    /// Open a connection from `local` (impersonated) to `remote` (behind the device).
    [[nodiscard]] std::expected<connection_id, std::errc> tcp_connect(const endpoint& local, const endpoint& remote,
                                                                     time_point now);
    /// Queue bytes; returns how many fit in the send buffer (0 when full or the connection cannot send).
    std::size_t tcp_send(connection_id id, std::span<const std::byte> data, time_point now);
    /// Read received bytes; returns 0 when nothing is available (check tcp_eof()).
    std::size_t tcp_receive(connection_id id, std::span<std::byte> buffer, time_point now);
    /// Send FIN after the queued data; receiving continues.
    void tcp_shutdown(connection_id id, time_point now);
    /// Release the handle: shutdown gracefully, discard later input. Unread data turns the close into RST.
    void tcp_close(connection_id id, time_point now);
    /// Send RST and release the handle immediately.
    void tcp_abort(connection_id id);

    [[nodiscard]] std::optional<tcp_state> tcp_get_state(connection_id id) const;
    [[nodiscard]] std::optional<tcp_status> tcp_get_status(connection_id id) const;
    /// The peer finished sending and every byte has been read.
    [[nodiscard]] bool tcp_eof(connection_id id) const;
    [[nodiscard]] std::size_t tcp_readable(connection_id id) const;
    [[nodiscard]] std::size_t tcp_writable(connection_id id) const;

    /// Send a UDP datagram to the device, fragmenting it when it exceeds the MTU. When `destination` has a
    /// session, the session's filtering decides whether `source` may reply, and a reply keeps the session alive.
    /// Without a session the datagram is sent as is: the stack is not a firewall. Returns false if it was
    /// filtered, exceeds the 65,507-byte UDP limit, or the addresses differ in version.
    bool udp_send(const endpoint& source, const endpoint& destination, std::span<const std::byte> payload,
                  time_point now);
    /// End a UDP session early (the application's outbound socket failed, say). No event is reported.
    void udp_close(connection_id id);

    /// Report to the device that `remote` cannot be reached from `device_side` over `protocol` (UDP or TCP):
    /// an ICMP or ICMPv6 destination-unreachable error quoting the headers of that flow, so the sending socket
    /// gets the error (ECONNREFUSED for `port` on a connected UDP socket, for example). Returns false for
    /// mismatched address versions.
    bool icmp_unreachable(std::uint8_t protocol, const endpoint& device_side, const endpoint& remote,
                          unreachable_reason reason);

    [[nodiscard]] const stack_statistics& statistics() const noexcept;

private:
    struct implementation;
    std::unique_ptr<implementation> impl_;
};
} // namespace tau::tun
