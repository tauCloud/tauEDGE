#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tau::edge::dns_wire
{
/// Record types this code names; any other 16-bit value passes through as is.
namespace type
{
inline constexpr std::uint16_t a = 1;
inline constexpr std::uint16_t ns = 2;
inline constexpr std::uint16_t cname = 5;
inline constexpr std::uint16_t soa = 6;
inline constexpr std::uint16_t ptr = 12;
inline constexpr std::uint16_t mx = 15;
inline constexpr std::uint16_t txt = 16;
inline constexpr std::uint16_t aaaa = 28;
inline constexpr std::uint16_t srv = 33;
inline constexpr std::uint16_t opt = 41;
inline constexpr std::uint16_t svcb = 64;
inline constexpr std::uint16_t https = 65;
} // namespace type

/// Response codes (RFC 1035 §4.1.1).
enum class rcode : std::uint8_t
{
    no_error = 0,
    format_error = 1,
    server_failure = 2,
    name_error = 3, ///< NXDOMAIN
    not_implemented = 4,
    refused = 5,
};

/// The single question of a standard query (QR = 0, OPCODE = 0, QDCOUNT = 1).
struct query_question
{
    std::uint16_t id = 0;
    /// As the client wrote it (case kept), without the root's trailing dot; empty for the root.
    std::string name;
    std::uint16_t type = 0;
    std::uint16_t klass = 1;
    bool recursion_desired = false;
};

/// The question of `message`, or nothing when it is not a well-formed standard query with one question.
[[nodiscard]] std::optional<query_question> parse_query(std::span<const std::byte> message);

/// A recursive query (RD set) for `name` with an EDNS(0) OPT record advertising a 1232-byte UDP payload. Throws
/// std::invalid_argument for a name that does not fit DNS (a label over 63 bytes, a name over 255).
[[nodiscard]] std::vector<std::byte> make_query(std::uint16_t id, std::string_view name, std::uint16_t type);

/// `name` in wire form (uncompressed labels and the root's zero byte). Throws std::invalid_argument as make_query.
[[nodiscard]] std::vector<std::byte> encode_name(std::string_view name);

/// One answer record for make_response().
struct answer_record
{
    /// The owner name; empty for the question's name.
    std::string owner{};
    std::uint16_t type = 0;
    std::uint32_t ttl = 0;
    /// RDATA in wire form (see address_rdata()).
    std::vector<std::byte> data;
};

/// The 4 (IPv4) or 16 (IPv6) bytes of a numeric address, or nothing when `text` is not one.
[[nodiscard]] std::optional<std::vector<std::byte>> address_rdata(std::string_view text);

/// A response to `query` (same ID, question and RD; QR and RA set) with `code` and `answers`. Nothing when `query`
/// does not parse as a standard query.
[[nodiscard]] std::optional<std::vector<std::byte>> make_response(
    std::span<const std::byte> query,
    rcode code,
    std::span<const answer_record> answers = {}
);

/// What a client needs from a response to an address query.
struct address_response
{
    std::uint16_t id = 0;
    rcode code = rcode::no_error;
    bool truncated = false;
    /// The question's name and type, to check the response belongs to the query.
    std::string question_name;
    std::uint16_t question_type = 0;
    /// Numeric A/AAAA addresses in answer order (those of the question's type and owner chain only).
    std::vector<std::string> addresses;
    /// The smallest TTL of the CNAME chain and the addresses; nothing without addresses.
    std::optional<std::uint32_t> ttl;
    /// For a negative answer: the SOA's negative-caching TTL (RFC 2308: min of its TTL and MINIMUM), if present.
    std::optional<std::uint32_t> negative_ttl;
};

/// Parses a response message (QR = 1), following the CNAME chain from the question's name. Nothing when malformed.
[[nodiscard]] std::optional<address_response> parse_address_response(std::span<const std::byte> message);

/// Lowercases ASCII and drops one trailing dot: the form names are compared and cached in.
[[nodiscard]] std::string normalize_name(std::string_view name);
} // namespace tau::edge::dns_wire
