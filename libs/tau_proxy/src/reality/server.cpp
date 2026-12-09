// The REALITY server (after github.com/XTLS/REALITY tls.go and handshake_server_tls13.go): every connection dials
// the borrowed site and forwards the ClientHello to it as it arrives. An authenticated client gets a TLS 1.3
// handshake whose ServerHello is the site's own (with our key share), whose encrypted handshake records are padded to
// the site's record sizes, and whose certificate is the REALITY one. Anything else is spliced to the site.

#include <pace/crypto/ed25519.hpp>
#include <pace/crypto/key_exchange.hpp>
#include <pace/net/proxy_protocol.hpp>
#include <pace/runtime/task_group.hpp>
#include <pace/runtime/this_context.hpp>
#include <pace/tls/client_hello.hpp>
#include "internal.hpp"

#include <algorithm>
#include <cstring>
#include <set>
#include <stdexcept>

namespace tau::proxy::reality
{
namespace
{
namespace crypto = pace::crypto;
using vless::detail::event;
using vless::detail::throw_protocol_error;

/// The reference's bound on bytes buffered from the site while mirroring (`size`).
constexpr std::size_t mirror_limit = 17 * 1024;

std::size_t u16_at(std::span<const std::byte> in, std::size_t at)
{
    return static_cast<std::size_t>(std::to_integer<std::uint8_t>(in[at])) << 8
           | std::to_integer<std::uint8_t>(in[at + 1]);
}

std::size_t u24_at(std::span<const std::byte> in, std::size_t at)
{
    return static_cast<std::size_t>(std::to_integer<std::uint8_t>(in[at])) << 16 | u16_at(in, at + 1);
}

void put_u16(std::vector<std::byte>& out, std::size_t value)
{
    out.push_back(static_cast<std::byte>((value >> 8) & 0xff));
    out.push_back(static_cast<std::byte>(value & 0xff));
}

void put_u24(std::vector<std::byte>& out, std::size_t value)
{
    out.push_back(static_cast<std::byte>((value >> 16) & 0xff));
    put_u16(out, value & 0xffff);
}

void append(std::vector<std::byte>& out, std::span<const std::byte> bytes)
{
    out.insert(out.end(), bytes.begin(), bytes.end());
}

/// Token bucket for the fallback splice.
class limiter
{
public:
    explicit limiter(const limit_fallback& limit)
        : after_(limit.after_bytes)
        , rate_(static_cast<double>(limit.bytes_per_sec))
        , burst_(static_cast<double>((std::max)(limit.burst_bytes_per_sec, limit.bytes_per_sec)))
        , tokens_(burst_)
        , last_(std::chrono::steady_clock::now())
    {
    }

    pace::task<void> consume(std::size_t bytes)
    {
        if (rate_ <= 0)
        {
            co_return;
        }
        if (after_ > 0)
        {
            after_ -= (std::min<std::uint64_t>)(after_, bytes);
            co_return;
        }
        tokens_ -= static_cast<double>(bytes);
        refill();
        if (tokens_ < 0)
        {
            const auto wait = std::chrono::duration<double>(-tokens_ / rate_);
            co_await pace::this_context().sleep_for(std::chrono::duration_cast<std::chrono::milliseconds>(wait));
            refill();
        }
    }

private:
    void refill()
    {
        const auto now = std::chrono::steady_clock::now();
        tokens_ = (std::min)(burst_, tokens_ + std::chrono::duration<double>(now - last_).count() * rate_);
        last_ = now;
    }

    std::uint64_t after_;
    double rate_;
    double burst_;
    double tokens_;
    std::chrono::steady_clock::time_point last_;
};

/// The result of reading the ClientHello records seen so far.
enum class hello_status
{
    need_more,
    complete,
    invalid
};

/// Reassembles the first handshake message from TLS records at the start of `in` (as Go's readClientHello).
hello_status reassemble_hello(std::span<const std::byte> in, std::vector<std::byte>& message, std::size_t& records_end)
{
    message.clear();
    std::size_t pos = 0;
    for (;;)
    {
        if (in.size() - pos < tls13::record_header_size)
        {
            return hello_status::need_more;
        }
        const auto type = std::to_integer<std::uint8_t>(in[pos]);
        const auto length = u16_at(in, pos + 3);
        if (type != tls13::record_handshake || in[pos + 1] != std::byte{3} || length == 0
            || length > tls13::max_plaintext + 2048)
        {
            return hello_status::invalid;
        }
        if (in.size() - pos - tls13::record_header_size < length)
        {
            return hello_status::need_more;
        }
        append(message, in.subspan(pos + tls13::record_header_size, length));
        pos += tls13::record_header_size + length;
        if (message.size() >= 4)
        {
            if (message[0] != std::byte{1})
            {
                return hello_status::invalid;
            }
            const auto total = 4 + u24_at(message, 1);
            if (total > 65536 + 4)
            {
                return hello_status::invalid;
            }
            if (message.size() == total)
            {
                records_end = pos;
                return hello_status::complete;
            }
            if (message.size() > total)
            {
                return hello_status::invalid;
            }
        }
    }
}

/// What the site's first flight tells us (REALITY's hs.hello and c.out.handshakeLen).
struct mirror
{
    std::vector<std::byte> server_hello; // the handshake message, header included
    tls13::suite suite;
    crypto::named_group group = crypto::named_group::x25519;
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
/// ServerHello with an X25519 or X25519MLKEM768 share (an HelloRetryRequest has no share and fails here too).
bool parse_server_hello(std::span<const std::byte> message, mirror& m)
{
    try
    {
        if (message.size() < 4 + 2 + 32 + 1 || message[0] != std::byte{2} || 4 + u24_at(message, 1) != message.size())
        {
            return false;
        }
        std::size_t pos = 4;
        if (u16_at(message, pos) != 0x0303)
        {
            return false;
        }
        pos += 2 + 32;
        const auto sid = std::to_integer<std::size_t>(message[pos]);
        pos += 1 + sid;
        if (pos + 2 + 1 + 2 > message.size())
        {
            return false;
        }
        const auto suite = tls13::find_suite(static_cast<std::uint16_t>(u16_at(message, pos)));
        if (!suite)
        {
            return false;
        }
        m.suite = *suite;
        pos += 2;
        if (message[pos] != std::byte{0})
        {
            return false;
        }
        pos += 1;
        const auto extensions_end = pos + 2 + u16_at(message, pos);
        if (extensions_end != message.size())
        {
            return false;
        }
        pos += 2;
        bool tls13 = false;
        bool share = false;
        while (pos + 4 <= extensions_end)
        {
            const auto type = u16_at(message, pos);
            const auto length = u16_at(message, pos + 2);
            pos += 4;
            if (pos + length > extensions_end)
            {
                return false;
            }
            if (type == 43)
            {
                tls13 = length == 2 && u16_at(message, pos) == 0x0304;
            }
            else if (type == 51 && length >= 4)
            {
                const auto group = u16_at(message, pos);
                const auto size = u16_at(message, pos + 2);
                if (size + 4 != length)
                {
                    return false;
                }
                if ((group == 29 && size == 32) || (group == 0x11ec && size == 1088 + 32))
                {
                    m.group = static_cast<crypto::named_group>(group);
                    m.key_share_offset = pos + 4;
                    m.key_share_size = size;
                    share = true;
                }
            }
            pos += length;
        }
        return tls13 && share && pos == extensions_end;
    }
    catch (...)
    {
        return false;
    }
}

/// Follows the reference's record walk over what the site sent so far.
mirror_status parse_site_flight(std::span<const std::byte> saved, mirror& m)
{
    if (saved.size() > mirror_limit)
    {
        return mirror_status::invalid;
    }
    std::size_t pos = 0;
    for (std::size_t i = 0; i < 7; ++i)
    {
        const auto remaining = saved.size() - pos;
        if (i == 6 && remaining <= tls13::record_header_size)
        {
            break; // no NewSessionTicket in sight: do not wait for one
        }
        if (remaining <= tls13::record_header_size)
        {
            return mirror_status::need_more;
        }
        const auto type = std::to_integer<std::uint8_t>(saved[pos]);
        if (u16_at(saved, pos + 1) != 0x0303
            || (i == 0 && (type != tls13::record_handshake || saved[pos + 5] != std::byte{2}))
            || (i == 1 && (type != tls13::record_change_cipher_spec || saved[pos + 5] != std::byte{1}))
            || (i > 1 && type != tls13::record_application_data))
        {
            return mirror_status::invalid;
        }
        const auto length = tls13::record_header_size + u16_at(saved, pos + 3);
        if (length > mirror_limit || (i == 1 && length != 6))
        {
            return mirror_status::invalid;
        }
        if (i == 2 && length > 512)
        {
            m.lengths[2] = length;
            m.coalesced = true;
            return mirror_status::complete;
        }
        if (i == 6)
        {
            m.lengths[6] = length;
            break;
        }
        if (remaining < length)
        {
            return mirror_status::need_more;
        }
        if (i == 0)
        {
            m.server_hello.assign(
                saved.begin() + static_cast<std::ptrdiff_t>(pos + tls13::record_header_size),
                saved.begin() + static_cast<std::ptrdiff_t>(pos + length)
            );
            if (!parse_server_hello(m.server_hello, m))
            {
                return mirror_status::invalid;
            }
        }
        m.lengths[i] = length;
        pos += length;
    }
    return mirror_status::complete;
}
} // namespace

struct server::state
{
    explicit state(server_options opts)
        : options(std::move(opts))
    {
        if (options.server_names.empty())
        {
            throw std::invalid_argument("REALITY: server_names is empty");
        }
        if (options.private_key == x25519_key{})
        {
            throw std::invalid_argument("REALITY: private_key is not set");
        }
        if (options.proxy_protocol < 0 || options.proxy_protocol > 2)
        {
            throw std::invalid_argument("REALITY: proxy_protocol must be 0, 1 or 2");
        }
        names.insert(options.server_names.begin(), options.server_names.end());
        ids.insert(options.short_ids.begin(), options.short_ids.end());
        crypto::random_bytes(ed25519_seed);
        ed25519_public = crypto::ed25519_public(ed25519_seed);
    }

    server_options options;
    std::set<std::string, std::less<>> names;
    std::set<short_id> ids;
    std::array<std::byte, 32> ed25519_seed{};
    std::array<std::byte, 32> ed25519_public{};
};

namespace
{
/// One connection's way through the ClientHello and the site's first flight.
struct session
{
    enum class phase
    {
        reading_hello,
        authenticated,
        copying,
    };

    session(server::state& s, pace::tcp::stream& c, tau::proxy::stream& d)
        : st(s)
        , client(c)
        , dest(d)
        , site_done(c.context())
        , upload(s.options.limit_fallback_upload)
        , download(s.options.limit_fallback_download)
    {
    }

    server::state& st;
    pace::tcp::stream& client;
    tau::proxy::stream& dest;
    phase current = phase::reading_hello;
    read_buffer hello{4096};
    std::vector<std::byte> hello_message;
    std::size_t hello_end = 0;
    std::array<std::byte, 32> key{};
    client_info info;
    std::vector<std::byte> site;
    reality::mirror m;
    bool mirrored = false;
    event site_done;
    limiter upload;
    limiter download;

    /// Decides once the ClientHello is complete: authenticated or copying.
    void authenticate()
    {
        current = phase::copying;
        pace::tls::client_hello hello_view;
        try
        {
            hello_view = pace::tls::parse_client_hello(hello_message);
        }
        catch (...)
        {
            return;
        }
        if (std::ranges::find(hello_view.supported_versions, std::uint16_t{0x0304})
                == hello_view.supported_versions.end()
            || !st.names.contains(hello_view.server_name))
        {
            return;
        }
        // The X25519 share, else the X25519 half of X25519MLKEM768 (the reference requires the latter to be
        // present; older clients that send only X25519 are accepted here).
        std::span<const std::byte> peer;
        for (const auto& share : hello_view.key_shares)
        {
            if (share.group == 29 && share.key_exchange.size() == 32)
            {
                peer = share.key_exchange;
                break;
            }
            if (share.group == 0x11ec && share.key_exchange.size() == 1184 + 32 && peer.empty())
            {
                peer = share.key_exchange.last(32);
            }
        }
        if (peer.size() != 32 || hello_message.size() < 6 + 32)
        {
            return;
        }
        std::array<std::byte, 32> random{};
        std::copy_n(hello_message.begin() + 6, 32, random.begin());
        try
        {
            key = auth_key(st.options.private_key, peer.first<32>(), random);
        }
        catch (...)
        {
            return;
        }
        const auto payload = open_session_id(key, hello_message);
        if (!payload)
        {
            return;
        }
        auto value = [](const std::array<std::uint8_t, 3>& v) { return v[0] << 16 | v[1] << 8 | v[2]; };
        if (st.options.min_client_version && value(payload->version) < value(*st.options.min_client_version))
        {
            return;
        }
        if (st.options.max_client_version && value(payload->version) > value(*st.options.max_client_version))
        {
            return;
        }
        const auto sent = std::chrono::system_clock::time_point(std::chrono::seconds(payload->unix_time));
        if (st.options.max_time_diff.count() > 0)
        {
            const auto difference = std::chrono::system_clock::now() - sent;
            if (std::chrono::abs(difference) > st.options.max_time_diff)
            {
                return;
            }
        }
        if (!st.ids.contains(payload->short_id))
        {
            return;
        }
        info.server_name = std::string(hello_view.server_name);
        info.version = payload->version;
        info.time = sent;
        info.short_id = payload->short_id;
        current = phase::authenticated;
    }

    /// Client to site: the ClientHello (forwarded as it arrives, decided before each forward), then, unless
    /// authenticated, everything else.
    pace::task<void> client_to_site()
    {
        std::array<std::byte, 16384> buffer{};
        while (current == phase::reading_hello)
        {
            const auto count = co_await client.read_some(buffer);
            if (count == 0)
            {
                current = phase::copying;
                co_await dest.shutdown_write();
                co_return;
            }
            const auto chunk = std::span(buffer).first(count);
            hello.append(chunk);
            switch (reassemble_hello(hello.data(), hello_message, hello_end))
            {
                case hello_status::need_more:
                    break;
                case hello_status::complete:
                    authenticate();
                    break;
                case hello_status::invalid:
                    current = phase::copying;
                    break;
            }
            co_await dest.write_all(chunk);
        }
        if (current == phase::authenticated)
        {
            co_await site_done.wait();
            if (mirrored)
            {
                co_return;
            }
        }
        // Splice the rest of the client's bytes to the site.
        for (;;)
        {
            const auto count = co_await client.read_some(buffer);
            if (count == 0)
            {
                co_await dest.shutdown_write();
                co_return;
            }
            co_await upload.consume(count);
            co_await dest.write_all(std::span(buffer).first(count));
        }
    }

    /// Site to client: while authenticated, collects the site's first flight to mirror; otherwise splices.
    pace::task<void> site_to_client()
    {
        std::array<std::byte, 16384> buffer{};
        for (;;)
        {
            const auto count = co_await dest.read_some(buffer);
            if (count == 0)
            {
                if (current == phase::authenticated)
                {
                    // The site closed before its ServerHello: the reference closes the client.
                    current = phase::copying;
                    client.close();
                    site_done.notify();
                    co_return;
                }
                co_await client.shutdown_write();
                co_return;
            }
            const auto chunk = std::span(buffer).first(count);
            if (current == phase::authenticated)
            {
                append(site, chunk);
                const auto status = parse_site_flight(site, m);
                if (status == mirror_status::complete)
                {
                    mirrored = true;
                    site_done.notify();
                    co_return;
                }
                if (status == mirror_status::need_more)
                {
                    continue;
                }
                // Not a TLS 1.3 site we can mirror: splice, the authenticated client included.
                current = phase::copying;
                site_done.notify();
                co_await download.consume(site.size());
                co_await client.write_all(site);
                site.clear();
                continue;
            }
            // The site spoke before (or without) a successful authentication: forward everything.
            current = phase::copying;
            co_await download.consume(count);
            co_await client.write_all(chunk);
        }
    }
};

/// The encrypted part of the server's first flight, as the reference writes it.
struct handshake_messages
{
    std::vector<std::byte> encrypted_extensions;
    std::vector<std::byte> certificate;
    std::vector<std::byte> certificate_verify;
    std::vector<std::byte> finished;
};

std::vector<std::byte> make_encrypted_extensions(bool server_name_ack)
{
    // Go's encryptedExtensionsMsg with only the empty server_name acknowledgement (REALITY negotiates no ALPN).
    std::vector<std::byte> out{std::byte{8}};
    if (server_name_ack)
    {
        put_u24(out, 6);
        put_u16(out, 4);
        put_u16(out, 0);
        put_u16(out, 0);
    }
    else
    {
        put_u24(out, 2);
        put_u16(out, 0);
    }
    return out;
}

std::vector<std::byte> make_certificate_message(std::span<const std::byte> der)
{
    std::vector<std::byte> out{std::byte{11}};
    put_u24(out, 1 + 3 + 3 + der.size() + 2);
    out.push_back(std::byte{0}); // certificate_request_context
    put_u24(out, 3 + der.size() + 2);
    put_u24(out, der.size());
    append(out, der);
    put_u16(out, 0); // no extensions
    return out;
}

void write_padded(
    tls13::traffic_keys& keys,
    std::vector<std::byte>& out,
    std::span<const std::byte> message,
    std::size_t target
)
{
    const auto plain = tls13::record_header_size + message.size() + 1 + crypto::aead::tag_size;
    if (target < plain)
    {
        throw_protocol_error("REALITY: the site's handshake record is smaller than ours");
    }
    keys.seal(out, tls13::record_handshake, message, target - plain);
}

pace::task<std::unique_ptr<tau::proxy::stream>> dial_site(server::state& st)
{
    if (st.options.dial)
    {
        co_return co_await st.options.dial(st.options.dest);
    }
    const auto& dest = st.options.dest;
    if (dest.is_domain())
    {
        auto stream = co_await pace::tcp::connect(std::get<std::string>(dest.host), dest.port);
        co_return make_stream(std::move(stream));
    }
    auto stream = co_await pace::tcp::connect(pace::tcp::endpoint{format_host(dest.host), dest.port});
    co_return make_stream(std::move(stream));
}
} // namespace

server::server(server_options options)
    : state_(std::make_shared<state>(std::move(options)))
{
}

server::~server() = default;

x25519_key server::public_key() const
{
    return public_key_of(state_->options.private_key);
}

pace::task<std::unique_ptr<connection>> server::accept(pace::tcp::stream client)
{
    auto st = state_;
    client.set_no_delay();
    std::unique_ptr<tau::proxy::stream> dest;
    try
    {
        dest = co_await dial_site(*st);
        if (st->options.proxy_protocol != 0)
        {
            const auto header = pace::proxy_protocol::encode(
                pace::proxy_protocol::forward(
                    st->options.proxy_protocol == 1 ? pace::proxy_protocol::version::v1
                                                    : pace::proxy_protocol::version::v2,
                    client.remote_endpoint(),
                    client.local_endpoint()
                )
            );
            co_await dest->write_all(header);
        }
    }
    catch (...)
    {
        client.close();
        throw;
    }

    session s(*st, client, *dest);
    try
    {
        co_await pace::with_task_group(
            [&s](pace::task_group& group) -> pace::task<void>
            {
                auto site = group.spawn(s.site_to_client());
                co_await s.client_to_site();
                co_await std::move(site);
            }
        );
    }
    catch (...)
    {
        if (s.mirrored)
        {
            dest->close();
            client.close();
            throw;
        }
    }
    if (!s.mirrored)
    {
        // Spliced to the site (or refused by it): done.
        dest->close();
        client.close();
        co_return nullptr;
    }
    dest->close();
    dest.reset();

    // The handshake, as REALITY's serverHandshakeStateTLS13.handshake().
    auto& m = s.m;
    const pace::tls::client_hello hello = pace::tls::parse_client_hello(s.hello_message);
    std::span<const std::byte> client_share;
    for (const auto& share : hello.key_shares)
    {
        if (share.group == static_cast<std::uint16_t>(m.group))
        {
            client_share = share.key_exchange;
            break;
        }
    }
    if (client_share.empty())
    {
        client.close();
        throw_protocol_error("REALITY: the site chose a group the client sent no share for");
    }
    auto exchange = crypto::key_exchange::accept(m.group, client_share);
    if (exchange.share.size() != m.key_share_size)
    {
        client.close();
        throw_protocol_error("REALITY: unexpected key share size");
    }
    auto server_hello = m.server_hello;
    std::copy(
        exchange.share.begin(),
        exchange.share.end(),
        server_hello.begin() + static_cast<std::ptrdiff_t>(m.key_share_offset)
    );

    std::vector<std::byte> transcript = s.hello_message;
    append(transcript, server_hello);
    tls13::key_schedule schedule(m.suite, exchange.secret);
    schedule.derive_handshake(crypto::digest(m.suite.hash, transcript));

    std::vector<std::byte> out;
    out.push_back(std::byte{tls13::record_handshake});
    out.push_back(std::byte{3});
    out.push_back(std::byte{3});
    put_u16(out, server_hello.size());
    append(out, server_hello);
    static constexpr std::byte change_cipher_spec[] =
        {std::byte{20}, std::byte{3}, std::byte{3}, std::byte{0}, std::byte{1}, std::byte{1}};
    append(out, change_cipher_spec);

    tls13::traffic_keys handshake_writer(m.suite, schedule.server_handshake, crypto::direction::encrypt);
    handshake_messages messages;
    messages.encrypted_extensions = make_encrypted_extensions(!hello.server_name.empty());
    append(transcript, messages.encrypted_extensions);
    const auto der = make_certificate(st->ed25519_public, s.key);
    messages.certificate = make_certificate_message(der);
    append(transcript, messages.certificate);
    {
        static constexpr std::string_view context = "TLS 1.3, server CertificateVerify";
        std::vector<std::byte> signed_content(64, std::byte{0x20});
        append(signed_content, std::as_bytes(std::span(context.data(), context.size())));
        signed_content.push_back(std::byte{0});
        append(signed_content, crypto::digest(m.suite.hash, transcript));
        const auto signature = crypto::ed25519_sign(st->ed25519_seed, signed_content);
        messages.certificate_verify = {std::byte{15}};
        put_u24(messages.certificate_verify, 4 + signature.size());
        put_u16(messages.certificate_verify, 0x0807);
        put_u16(messages.certificate_verify, signature.size());
        append(messages.certificate_verify, signature);
    }
    append(transcript, messages.certificate_verify);
    {
        const auto verify = schedule.finished(schedule.server_handshake, crypto::digest(m.suite.hash, transcript));
        messages.finished = {std::byte{20}};
        put_u24(messages.finished, verify.size());
        append(messages.finished, verify);
    }
    append(transcript, messages.finished);

    if (m.coalesced)
    {
        std::vector<std::byte> all;
        append(all, messages.encrypted_extensions);
        append(all, messages.certificate);
        append(all, messages.certificate_verify);
        append(all, messages.finished);
        write_padded(handshake_writer, out, all, m.lengths[2]);
    }
    else
    {
        write_padded(handshake_writer, out, messages.encrypted_extensions, m.lengths[2]);
        write_padded(handshake_writer, out, messages.certificate, m.lengths[3]);
        write_padded(handshake_writer, out, messages.certificate_verify, m.lengths[4]);
        write_padded(handshake_writer, out, messages.finished, m.lengths[5]);
    }

    const auto server_finished_hash = crypto::digest(m.suite.hash, transcript);
    schedule.derive_application(server_finished_hash);
    tls13::traffic_keys application_writer(m.suite, schedule.server_application, crypto::direction::encrypt);
    if (m.lengths[6] != 0)
    {
        // The site sent a NewSessionTicket right away: send an empty application-data record of its size.
        constexpr auto overhead = tls13::record_header_size + 1 + crypto::aead::tag_size;
        if (m.lengths[6] < overhead)
        {
            client.close();
            throw_protocol_error("REALITY: the site's ticket record is too small");
        }
        application_writer.seal(out, tls13::record_application_data, {}, m.lengths[6] - overhead);
    }
    const std::uint64_t sent = out.size();
    try
    {
        co_await client.write_all(out);
    }
    catch (...)
    {
        client.close();
        throw;
    }

    // The client's second flight: change_cipher_spec records, then Finished under its handshake key.
    read_buffer rx(8192);
    rx.append(s.hello.data().subspan(s.hello_end));
    tls13::traffic_keys handshake_reader(m.suite, schedule.client_handshake, crypto::direction::decrypt);
    const auto expected = schedule.finished(schedule.client_handshake, server_finished_hash);
    try
    {
        int useless = 0;
        for (;;)
        {
            const auto data = rx.data();
            if (data.size() >= tls13::record_header_size)
            {
                const auto length = u16_at(data, 3);
                if (length > tls13::max_ciphertext)
                {
                    throw_protocol_error("REALITY: oversized record");
                }
                if (data.size() >= tls13::record_header_size + length)
                {
                    const auto size = tls13::record_header_size + length;
                    const auto type = std::to_integer<std::uint8_t>(data[0]);
                    if (type == tls13::record_change_cipher_spec && length == 1 && data[5] == std::byte{1})
                    {
                        if (++useless > 16)
                        {
                            throw_protocol_error("REALITY: too many change_cipher_spec records");
                        }
                        rx.consume(size);
                        continue;
                    }
                    if (type != tls13::record_application_data)
                    {
                        throw_protocol_error("REALITY: unexpected record before the client Finished");
                    }
                    const auto opened = handshake_reader.open(rx.mutable_data().first(size));
                    if (!opened || opened->first != tls13::record_handshake)
                    {
                        throw_protocol_error("REALITY: bad client Finished record");
                    }
                    const auto content = opened->second;
                    if (content.size() != 4 + expected.size() || content[0] != std::byte{20}
                        || u24_at(content, 1) != expected.size()
                        || !crypto::constant_time_equal(content.subspan(4), expected))
                    {
                        throw_protocol_error("REALITY: bad client Finished");
                    }
                    rx.consume(size);
                    break;
                }
            }
            if (co_await rx.fill(client, tls13::max_ciphertext + tls13::record_header_size) == 0)
            {
                throw_protocol_error("REALITY: connection closed during the handshake");
            }
        }
    }
    catch (...)
    {
        client.close();
        throw;
    }

    tls13::traffic_keys application_reader(m.suite, schedule.client_application, crypto::direction::decrypt);
    auto impl = std::make_unique<connection::state>(
        std::move(client),
        std::move(rx),
        std::move(application_reader),
        std::move(application_writer),
        std::move(s.info),
        sent
    );
    co_return std::make_unique<connection>(std::move(impl));
}
} // namespace tau::proxy::reality
