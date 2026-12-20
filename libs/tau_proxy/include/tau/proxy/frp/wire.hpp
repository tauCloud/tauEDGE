#pragma once

#include <pace/crypto/primitives.hpp>
#include <pace/net/any_stream.hpp>
#include <pace/tls/stream.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <variant>
#include <vector>

namespace tau::proxy::frp
{
// FRP wire protocol v1. The frame boundary is part of the protocol: raw TCP starts
// immediately after StartWorkConn, including bytes coalesced into the same TLS record.
enum class type : unsigned char
{
    login = 'o',
    login_response = '1',
    publish = 'p',
    published = '2',
    unpublish = 'c',
    work = 'w',
    request = 'r',
    start = 's',
    ping = 'h',
    pong = '4',
    datagram = 'u',
    visitor = 'v',
    visitor_response = '3',
    hole_visitor = 'i',
    hole_client = 'n',
    hole_response = 'm',
    hole_sid = '5',
    hole_report = '6'
};

struct message
{
    type code;
    std::string body;
};

inline constexpr std::size_t max_body = 10240;
using header = std::array<std::byte, 9>;
[[nodiscard]] std::size_t body_length(const header& bytes);
[[nodiscard]] std::vector<std::byte> encode(const message& frame);
[[nodiscard]] std::string privilege_key(std::span<const std::byte> token, std::int64_t timestamp);
[[nodiscard]] bool authenticate(
    std::span<const std::byte> token,
    std::int64_t now,
    std::int64_t timestamp,
    std::string_view proof
);

/// Legacy frp v1 framing and continuous control encryption inside authenticated TLS.
/// One reader and one writer may run concurrently. Never reuse a channel after an I/O error.
class channel
{
public:
    explicit channel(pace::tls::stream& stream)
        : stream_(&stream)
    {
    }

    explicit channel(pace::any_stream& stream)
        : stream_(&stream)
    {
    }

    /// Enable once, after LoginResp only. Work connections never make this transition.
    void enable_control(std::span<const std::byte> token);
    pace::task<message> read();
    pace::task<void> write(message frame);

private:
    pace::task<void> read_exact(std::span<std::byte> bytes);
    pace::task<void> write_all(std::span<const std::byte> bytes);
    std::variant<pace::tls::stream*, pace::any_stream*> stream_;
    pace::crypto::secret_buffer key_;
    std::optional<pace::crypto::legacy::aes_cfb128> reader_;
    std::optional<pace::crypto::legacy::aes_cfb128> writer_;
};
} // namespace tau::proxy::frp
