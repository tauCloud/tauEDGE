#pragma once

// Pure parsers of the REALITY server, over byte spans (fuzzed by fuzz/vless_fuzzer.cpp).

#include <pace/crypto/key_exchange.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace tau::proxy::reality::detail
{
/// The reference's bound on bytes buffered from the site while mirroring (`size`).
inline constexpr std::size_t mirror_limit = 17 * 1024;

/// The result of reading the ClientHello records seen so far.
enum class hello_status
{
    need_more,
    complete,
    invalid
};

/// Reassembles the first handshake message from TLS records at the start of `in` (as Go's readClientHello): fills
/// `message` and, when complete, `records_end` (the bytes the records occupy).
hello_status reassemble_hello(std::span<const std::byte> in, std::vector<std::byte>& message, std::size_t& records_end);

/// What the site's first flight tells us (REALITY's hs.hello and c.out.handshakeLen).
struct mirror
{
    std::vector<std::byte> server_hello; // the handshake message, header included
    std::uint16_t cipher_suite = 0; // TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256
    pace::crypto::named_group group = pace::crypto::named_group::x25519;
    std::size_t key_share_offset = 0; // within server_hello
    std::size_t key_share_size = 0;
    std::array<std::size_t, 7> lengths{}; // ServerHello, CCS, EE, Certificate, CertificateVerify, Finished, NST
    bool coalesced = false;               // the site sent its encrypted handshake in one record (> 512 bytes)
};

enum class mirror_status
{
    need_more,
    complete,
    invalid
};

/// Parses a ServerHello message; fills the suite, group and key share location. False when it is not a TLS 1.3
/// ServerHello with an X25519 or X25519MLKEM768 share (a HelloRetryRequest has no share and fails here too).
bool parse_server_hello(std::span<const std::byte> message, mirror& m);

/// Follows the reference's record walk over what the site sent so far.
mirror_status parse_site_flight(std::span<const std::byte> saved, mirror& m);
} // namespace tau::proxy::reality::detail
