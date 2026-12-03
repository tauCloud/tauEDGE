#pragma once

// Internal: bounded IPv4/IPv6 fragment reassembly (RFC 791, RFC 8200 4.5, RFC 5722).

#include <tau/tun/packet.hpp>
#include <tau/tun/stack.hpp>

#include <list>
#include <optional>
#include <vector>

namespace tau::tun::detail
{
class reassembler
{
public:
    reassembler(std::size_t max_bytes, std::size_t max_datagrams, std::chrono::milliseconds timeout)
        : max_bytes_(max_bytes)
        , max_datagrams_(max_datagrams)
        , timeout_(timeout)
    {
    }

    /// Add one fragment. Returns the reassembled IP packet (no longer a fragment) once complete.
    /// Overlapping or inconsistent fragments discard the whole datagram.
    std::optional<std::vector<std::byte>> add(const ip_packet& fragment, time_point now);
    /// Drop incomplete datagrams whose time ran out.
    void expire(time_point now);
    [[nodiscard]] std::optional<time_point> next_deadline() const;

    std::uint64_t dropped = 0;    ///< Fragments discarded (limits, overlap, timeout).
    std::uint64_t completed = 0;  ///< Datagrams reassembled.

private:
    struct piece
    {
        std::uint32_t offset;
        std::vector<std::byte> data;
    };
    struct datagram
    {
        ip_version version;
        ip_address source;
        ip_address destination;
        std::uint8_t protocol;
        std::uint8_t hop_limit;
        std::uint32_t id;
        std::optional<std::uint32_t> total; // known once the last fragment arrived
        std::vector<piece> pieces;          // sorted by offset, non-overlapping
        std::size_t bytes = 0;
        time_point deadline;
    };

    void discard(std::list<datagram>::iterator it);

    std::size_t max_bytes_;
    std::size_t max_datagrams_;
    std::chrono::milliseconds timeout_;
    std::size_t bytes_ = 0;
    std::list<datagram> datagrams_; // oldest first
};
} // namespace tau::tun::detail
