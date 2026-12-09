#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

/// XTLS Vision (flow xtls-rprx-vision; Xray-core proxy/proxy.go): VLESS pads the first packets of an inner TLS
/// connection inside the outer TLS so their sizes do not show "TLS in TLS", and once the inner TLS 1.3 handshake is
/// done each direction drops the outer TLS and copies the inner records raw.
///
/// A padded block: on the first block of a direction the 16-byte user id, then command (1), content length (2, big
/// endian), padding length (2), content, padding. Commands: 0 more blocks follow, 1 padding ends (plain bytes inside
/// the outer TLS follow), 2 padding ends and the sender leaves the outer TLS after this record (raw bytes follow).
namespace tau::proxy::vless::vision
{
enum class command : std::uint8_t
{
    padding_continue = 0,
    padding_end = 1,
    padding_direct = 2,
};

/// Xray's padding parameters ("testseed"): content shorter than long_threshold with long padding gets
/// random(long_random) + long_base - content bytes; anything else random(short_random).
struct padding_seed
{
    std::uint32_t long_threshold = 900;
    std::uint32_t long_random = 500;
    std::uint32_t long_base = 900;
    std::uint32_t short_random = 256;
};

/// Xray's buffer size: blocks never exceed it, content is reshaped below buffer_size - 21.
inline constexpr std::size_t buffer_size = 8192;

/// Appends one block. `id` is written first when given (the first block of a direction). Throws
/// std::length_error when content and padding exceed what the 2-byte fields carry.
void encode_block(
    std::vector<std::byte>& out,
    const std::array<std::byte, 16>* id,
    command cmd,
    std::span<const std::byte> content,
    std::size_t padding
);

/// The padding length Xray picks for `content` bytes (random), capped so the block fits buffer_size.
[[nodiscard]] std::size_t padding_length(std::size_t content, bool long_padding, const padding_seed& seed = {});

/// The receiving side (XtlsUnpadding): strips blocks from a byte stream that may split them anywhere. Before the first
/// block it expects the user id; input that does not start with it (at least 21 bytes) is passed through unchanged.
class unpadder
{
public:
    explicit unpadder(const std::array<std::byte, 16>& id)
        : id_(id)
    {
    }

    /// Appends the content carried by `in` to `out`.
    void feed(std::span<const std::byte> in, std::vector<std::byte>& out);

    /// The command of the current (or last) block.
    [[nodiscard]] int current_command() const noexcept
    {
        return command_;
    }

    /// Inside a block: content or padding bytes are still expected.
    [[nodiscard]] bool inside_block() const noexcept
    {
        return content_ > 0 || padding_ > 0;
    }

private:
    std::array<std::byte, 16> id_;
    int header_ = -1; // header bytes still expected; -1 before the id
    int content_ = -1;
    int padding_ = -1;
    int command_ = 0;
};

/// Whether `bytes` is a sequence of complete TLS application-data records (IsCompleteRecord).
[[nodiscard]] bool is_complete_record(std::span<const std::byte> bytes) noexcept;

/// What Vision learns from the first packets of the inner connection (TrafficState / XtlsFilterTls).
struct traffic_state
{
    int packets_to_filter = 8;
    bool enable_xtls = false;
    bool tls12_or_above = false;
    bool is_tls = false;
    std::uint16_t cipher = 0;
    std::int32_t remaining_server_hello = -1;

    /// Inspects one buffer (a ClientHello, a ServerHello and its supported_versions, as Xray does).
    void filter(std::span<const std::byte> buffer) noexcept;
};
} // namespace tau::proxy::vless::vision
