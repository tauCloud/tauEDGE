#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <vector>

namespace tau::edge::route
{
/// Where a sniffer stands after the bytes it was given.
enum class sniff_status
{
    matched,   ///< The protocol was recognized; sniff_result is filled.
    need_more, ///< A prefix of the protocol: more bytes (or datagrams) may tell.
    no_match,  ///< Not this protocol.
};

/// What sniffing found.
struct sniff_result
{
    /// "tls", "http", "dns" or "quic" (sing-box's names).
    std::string protocol;
    /// TLS/QUIC SNI, HTTP Host (without port), or the DNS question's name; empty when the protocol carries none (or
    /// only an IP literal).
    std::string domain;
};

/// A TLS ClientHello, possibly over several records: the SNI. `bytes` are the first bytes of the client's stream.
[[nodiscard]] sniff_status sniff_tls(std::span<const std::byte> bytes, sniff_result& result);
/// An HTTP/1.x request head: the Host header.
[[nodiscard]] sniff_status sniff_http(std::span<const std::byte> bytes, sniff_result& result);
/// A DNS query over TCP (two-byte length prefix): the question's name.
[[nodiscard]] sniff_status sniff_dns_stream(std::span<const std::byte> bytes, sniff_result& result);
/// A DNS query datagram: the question's name.
[[nodiscard]] sniff_status sniff_dns_datagram(std::span<const std::byte> datagram, sniff_result& result);

/// Every stream sniffer: TLS, HTTP, and DNS when `destination_port` is 53. need_more while any sniffer needs more.
[[nodiscard]] sniff_status sniff_stream(
    std::span<const std::byte> bytes,
    std::uint16_t destination_port,
    sniff_result& result
);

/// QUIC Initial packets (versions 1 and 2): removes header protection, decrypts them with the keys derived from the
/// Destination Connection ID (RFC 9001 §5.2), reassembles the CRYPTO frames and reads the ClientHello's SNI. A
/// ClientHello may span several datagrams (post-quantum key shares), so the sniffer keeps state between them.
/// Without PACE's crypto module every datagram is no_match.
class quic_sniffer
{
public:
    /// Feeds the next client datagram.
    [[nodiscard]] sniff_status add(std::span<const std::byte> datagram, sniff_result& result);

private:
    sniff_status take_packet(std::span<const std::byte> datagram, std::size_t& offset, bool& any);
    sniff_status finish(sniff_result& result);

    std::uint32_t version_ = 0;
    std::vector<std::byte> dcid_;
    std::vector<std::byte> key_;
    std::vector<std::byte> iv_;
    std::vector<std::byte> hp_;
    /// CRYPTO frame data by stream offset.
    std::map<std::uint64_t, std::vector<std::byte>> crypto_;
    std::size_t crypto_bytes_ = 0;
};

/// Every datagram sniffer for the first datagram(s) of a UDP session: DNS when `destination_port` is 53, QUIC.
class datagram_sniffer
{
public:
    [[nodiscard]] sniff_status add(
        std::span<const std::byte> datagram,
        std::uint16_t destination_port,
        sniff_result& result
    );

private:
    quic_sniffer quic_;
    bool quic_done_ = false;
};
} // namespace tau::edge::route
