#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <vector>

#include <tau/proxy/address.hpp>
#include <tau/proxy/vless/protocol.hpp>

/// Mux.Cool frames (Xray-core proxy/vless/multiplex, formerly common/mux) and their XUDP use (common/xudp): what a
/// VLESS `mux` command carries. Xray clients send VLESS UDP this way by default, as one session (id 0) with per-packet
/// addresses and an optional 8-byte GlobalID; sing-box does too with packet_encoding "xudp".
///
/// Frame: 2-byte metadata length, metadata (2-byte session id, status, option, then for New and for UDP Keep frames
/// the network byte and a port-first address with VLESS address codes, then for a New UDP frame with data an optional
/// 8-byte GlobalID), and with option `data` a 2-byte payload length and the payload.
namespace tau::proxy::vless::mux
{
/// The address Xray reports for a mux request (it is never on the wire).
inline constexpr std::string_view mux_cool_host = "v1.mux.cool";

enum class session_status : std::uint8_t
{
    new_session = 1,
    keep = 2,
    end = 3,
    keep_alive = 4,
};

/// Option bits.
inline constexpr std::uint8_t option_data = 0x01;
inline constexpr std::uint8_t option_error = 0x02;

enum class network : std::uint8_t
{
    tcp = 1,
    udp = 2,
};

/// The largest metadata Xray accepts.
inline constexpr std::size_t max_metadata_size = 512;

using global_id = std::array<std::byte, 8>;

struct frame_metadata
{
    std::uint16_t session_id = 0;
    session_status status = session_status::keep;
    std::uint8_t options = 0;
    /// Set for New frames, and for Keep frames that carry a per-packet UDP address.
    std::optional<mux::network> network;
    /// Meaningful when `network` is set.
    destination target;
    /// The XUDP GlobalID of a New UDP frame with data, when present (Xray omits it or sends zeros when the client
    /// cannot identify the UDP source).
    std::optional<mux::global_id> global;

    [[nodiscard]] bool has_data() const noexcept
    {
        return (options & option_data) != 0;
    }
};

/// A decoded frame; `payload` views the input and is empty without option_data.
struct decoded_frame
{
    frame_metadata metadata;
    std::span<const std::byte> payload;
    std::size_t consumed = 0;
};

/// Decodes one complete frame (metadata and payload) from the start of `in`; need_more until all of it is present.
/// Errors: invalid_length for metadata shorter than 4 bytes or longer than max_metadata_size, invalid_address for a
/// bad network byte or address, unknown_command for an unknown status.
[[nodiscard]] std::expected<decoded_frame, parse_error> decode_frame(std::span<const std::byte> in);

/// Appends one frame. The network and target are written when `metadata.network` is set; the GlobalID when also set
/// and the frame is New. A payload is written (with option_data forced on) when `payload` is non-empty or
/// option_data is set. Throws std::length_error for a payload over 65535 bytes.
void encode_frame(std::vector<std::byte>& out, const frame_metadata& metadata, std::span<const std::byte> payload = {});
} // namespace tau::proxy::vless::mux
