#pragma once

#include <pace/net/tcp.hpp>
#include <pace/runtime/task.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <tau/proxy/address.hpp>
#include <tau/proxy/vless/xtls.hpp>

/// REALITY (github.com/XTLS/REALITY, Xray-core transport/internet/reality): TLS 1.3 that authenticates its clients
/// inside the ClientHello and otherwise behaves exactly like the site it borrows (`dest`).
///
/// A REALITY client puts, in the 32-byte legacy_session_id, AES-256-GCM(auth_key, nonce = client_random[20:32],
/// aad = the ClientHello message with the session id zeroed) of 16 bytes: client version (3), reserved (1), Unix time
/// (4, big endian) and short id (8). auth_key = HKDF-SHA256(ikm = X25519(server private key, client X25519 share),
/// salt = client_random[0:20], info = "REALITY", 32 bytes). The server proves itself with a throw-away Ed25519
/// certificate whose signature field holds HMAC-SHA512(auth_key, Ed25519 public key).
namespace tau::proxy::reality
{
using x25519_key = std::array<std::byte, 32>;
using short_id = std::array<std::byte, 8>;

/// Rate limit for the splice to `dest` (Xray's limitFallbackUpload/Download): after `after_bytes`, at most
/// `bytes_per_sec` with bursts up to `burst_bytes_per_sec`. Zero bytes_per_sec disables it.
struct limit_fallback
{
    std::uint64_t after_bytes = 0;
    std::uint64_t bytes_per_sec = 0;
    std::uint64_t burst_bytes_per_sec = 0;
};

/// What the server knows about an authenticated client.
struct client_info
{
    std::string server_name;
    std::array<std::uint8_t, 3> version{};
    std::chrono::system_clock::time_point time{};
    reality::short_id short_id{};
};

/// Options of a REALITY server, with Xray's names in parentheses.
struct server_options
{
    /// The borrowed site (dest/target), "host:port" or "[v6]:port". Every connection dials it.
    destination dest;
    /// Dials `dest`; the default connects over plain TCP. Set it to route the dial (tauEDGE's outbounds).
    std::function<pace::task<std::unique_ptr<tau::proxy::stream>>(const destination&)> dial;
    /// PROXY protocol header sent to dest before the client's bytes: 0 none, 1 or 2 (xver).
    int proxy_protocol = 0;
    /// Accepted SNI values (serverNames); exact match, "" matches a ClientHello without SNI.
    std::vector<std::string> server_names;
    /// The X25519 private key (privateKey); see parse_key().
    x25519_key private_key{};
    /// Accepted short ids (shortIds); shorter ids are zero padded, see parse_short_id().
    std::vector<reality::short_id> short_ids;
    /// Largest accepted difference between the client's clock and ours (maxTimeDiff); zero disables the check.
    std::chrono::milliseconds max_time_diff{0};
    /// Accepted client versions (minClientVer, maxClientVer), as x.y.z; unset disables the bound.
    std::optional<std::array<std::uint8_t, 3>> min_client_version;
    std::optional<std::array<std::uint8_t, 3>> max_client_version;
    /// Rate limits of the fallback splice (limitFallbackUpload, limitFallbackDownload).
    limit_fallback limit_fallback_upload;
    limit_fallback limit_fallback_download;
    // Not supported yet: mldsa65Seed (ML-DSA-65 certificate extension; needs TabNahida/PACE#57) and the reference's
    // background probe of dest's post-handshake record sizes (DetectPostHandshakeRecordsLens) and change_cipher_spec
    // tolerance; show and master_key_log are debugging aids.
};

/// An authenticated REALITY connection: TLS 1.3 records over the accepted TCP stream. One read and one write may be
/// outstanding at a time. read_some() decrypts one record at a time, so XTLS Vision can leave TLS at any record.
class connection final : public vless::xtls_connection
{
public:
    ~connection() override;

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override;
    pace::task<void> write_all(std::span<const std::byte> bytes) override;
    /// Sends close_notify (or, after write_raw(), shuts the TCP write side).
    pace::task<void> shutdown_write() override;
    void close() noexcept override;
    [[nodiscard]] pace::io_context& context() const noexcept override;

    [[nodiscard]] bool is_tls13() const noexcept override
    {
        return true;
    }

    pace::task<std::size_t> read_raw(std::span<std::byte> buffer) override;
    pace::task<void> write_raw(std::span<const std::byte> bytes) override;

    /// The authenticated client.
    [[nodiscard]] const client_info& client() const noexcept;

    /// A TLS 1.3 connection whose handshake ran elsewhere: for example a PACE TLS client detached after its
    /// handshake (tls::stream::detach()), with the application traffic secrets from config::key_log. That gives a
    /// client the same record layer, which XTLS Vision can leave per direction (PACE's own stream cannot leave TLS
    /// for reading while still writing: TabNahida/PACE#56). It assumes PACE protected no application record before
    /// detaching (sequence numbers start at 0). `cipher_suite` is the TLS 1.3 suite id (0x1301-0x1303); `unread`
    /// holds the transport bytes TLS read but did not process. Throws std::invalid_argument for an unknown suite or a
    /// secret of the wrong size.
    [[nodiscard]] static std::unique_ptr<connection> resume(
        pace::tcp::stream transport,
        std::span<const std::byte> unread,
        std::uint16_t cipher_suite,
        std::span<const std::byte> read_secret,
        std::span<const std::byte> write_secret
    );

    struct state;
    explicit connection(std::unique_ptr<state> impl);

private:
    std::unique_ptr<state> impl_;
};

/// A REALITY server. It does not own a listener: accept() takes TCP streams the caller accepted. Thread-safe: one
/// server may accept on several io_contexts.
class server
{
public:
    /// Throws std::invalid_argument for an empty server_names, an all-zero private key or a proxy_protocol other than
    /// 0, 1 or 2.
    explicit server(server_options options);
    ~server();
    server(const server&) = delete;
    server& operator=(const server&) = delete;

    /// Reads the ClientHello (forwarding it to `dest` as it arrives, like the reference) and authenticates it. On
    /// success, completes TLS 1.3 with the mirrored ServerHello and record sizes of `dest` and returns the
    /// connection. Otherwise splices the client to `dest` until both directions end, so that a prober talks to the
    /// real site, and returns nullptr. Throws for transport errors on the authenticated path and when `dest` cannot
    /// be dialed (the client is then closed, as the reference does).
    pace::task<std::unique_ptr<connection>> accept(pace::tcp::stream client);

    /// The public key clients configure (publicKey / password).
    [[nodiscard]] x25519_key public_key() const;

    struct state;

private:
    std::shared_ptr<state> state_;
};

/// Decodes a key as Xray prints it: 32 bytes in base64url, with or without padding (standard base64 is accepted
/// too). std::nullopt for anything else.
[[nodiscard]] std::optional<x25519_key> parse_key(std::string_view text);
/// Encodes a key as base64url without padding.
[[nodiscard]] std::string format_key(const x25519_key& key);
/// The X25519 public key of a private key.
[[nodiscard]] x25519_key public_key_of(const x25519_key& private_key);
/// Decodes a short id: 0 to 16 hex digits, an even number of them, zero padded on the right.
[[nodiscard]] std::optional<short_id> parse_short_id(std::string_view hex);

/// The authentication key: HKDF-SHA256(X25519(private_key, peer_public), salt = client_random[0:20], "REALITY").
/// Either side computes it (server: its private key and the client's share; client: its ephemeral key and the
/// server's public key). Throws std::system_error(protocol_error) for an invalid or low-order public key.
[[nodiscard]] std::array<std::byte, 32> auth_key(
    std::span<const std::byte, 32> private_key,
    std::span<const std::byte, 32> peer_public,
    std::span<const std::byte, 32> client_random
);

/// The 16 bytes sealed into the session id.
struct session_payload
{
    std::array<std::uint8_t, 3> version{};
    std::uint32_t unix_time = 0;
    reality::short_id short_id{};
};

/// Opens the session id of `client_hello` (a ClientHello handshake message with its 4-byte header). std::nullopt when
/// the session id is not 32 bytes or does not authenticate.
[[nodiscard]] std::optional<session_payload> open_session_id(
    std::span<const std::byte, 32> key,
    std::span<const std::byte> client_hello
);

/// Seals `payload` into the session id of `client_hello` in place (what a REALITY client does before sending): the
/// session id must be 32 bytes; the AAD is the message with it zeroed. Throws std::invalid_argument otherwise.
void seal_session_id(
    std::span<const std::byte, 32> key,
    const session_payload& payload,
    std::span<std::byte> client_hello
);

/// The certificate the server presents: a self-signed Ed25519 certificate shaped as Go's x509.CreateCertificate makes
/// it from a template with only a zero serial number, whose 64-byte signature is replaced by
/// HMAC-SHA512(key, ed25519_public).
[[nodiscard]] std::vector<std::byte> make_certificate(
    std::span<const std::byte, 32> ed25519_public,
    std::span<const std::byte, 32> key
);

/// What a REALITY client checks: the leaf's Ed25519 public key, HMAC'd with `key`, equals its signature.
[[nodiscard]] bool verify_certificate(std::span<const std::byte> certificate, std::span<const std::byte, 32> key);
} // namespace tau::proxy::reality
