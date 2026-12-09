#include "internal.hpp"

#include <cstring>
#include <stdexcept>

namespace tau::proxy::reality
{
namespace
{
using vless::detail::throw_protocol_error;

/// Go's crypto/tls constants for dynamic record sizing.
constexpr std::uint64_t record_size_boost_threshold = 128 * 1024;
constexpr std::size_t tcp_mss_estimate = 1208;

std::size_t max_payload_for_write(connection::state& s)
{
    if (s.bytes_sent >= record_size_boost_threshold)
    {
        return tls13::max_plaintext;
    }
    constexpr std::size_t payload = tcp_mss_estimate - tls13::record_header_size - 16 - 1;
    const auto packet = s.packets_sent++;
    if (packet > 1000)
    {
        return tls13::max_plaintext;
    }
    return (std::min)(payload * (packet + 1), tls13::max_plaintext);
}

/// Reads until `rx` holds one complete record; returns its size, or 0 at a clean end of stream between records.
pace::task<std::size_t> next_record(connection::state& s)
{
    for (;;)
    {
        const auto data = s.rx.data();
        if (data.size() >= tls13::record_header_size)
        {
            const auto length = static_cast<std::size_t>(std::to_integer<std::uint8_t>(data[3])) << 8
                                | std::to_integer<std::uint8_t>(data[4]);
            if (length > tls13::max_ciphertext)
            {
                throw_protocol_error("REALITY: oversized TLS record");
            }
            if (data.size() >= tls13::record_header_size + length)
            {
                co_return tls13::record_header_size + length;
            }
        }
        if (co_await s.rx.fill(s.transport, tls13::max_ciphertext + tls13::record_header_size) == 0)
        {
            if (s.rx.empty())
            {
                co_return 0;
            }
            throw_protocol_error("REALITY: truncated TLS record");
        }
    }
}
} // namespace

connection::connection(std::unique_ptr<state> impl)
    : impl_(std::move(impl))
{
}

connection::~connection() = default;

std::unique_ptr<connection> connection::resume(
    pace::tcp::stream transport,
    std::span<const std::byte> unread,
    std::uint16_t cipher_suite,
    std::span<const std::byte> read_secret,
    std::span<const std::byte> write_secret
)
{
    const auto suite = tls13::find_suite(cipher_suite);
    if (!suite || read_secret.size() != suite->hash_size() || write_secret.size() != suite->hash_size())
    {
        throw std::invalid_argument("REALITY: unknown TLS 1.3 suite or wrong secret size");
    }
    read_buffer rx(8192);
    rx.append(unread);
    auto impl = std::make_unique<state>(
        std::move(transport),
        std::move(rx),
        tls13::traffic_keys(*suite, read_secret, pace::crypto::direction::decrypt),
        tls13::traffic_keys(*suite, write_secret, pace::crypto::direction::encrypt),
        client_info{},
        0
    );
    return std::make_unique<connection>(std::move(impl));
}

const client_info& connection::client() const noexcept
{
    return impl_->info;
}

pace::io_context& connection::context() const noexcept
{
    return impl_->transport.context();
}

void connection::close() noexcept
{
    impl_->transport.close();
}

pace::task<std::size_t> connection::read_some(std::span<std::byte> buffer)
{
    auto& s = *impl_;
    for (;;)
    {
        if (!s.plaintext.empty())
        {
            const auto count = (std::min)(buffer.size(), s.plaintext.size());
            std::memcpy(buffer.data(), s.plaintext.data(), count);
            s.plaintext = s.plaintext.subspan(count);
            if (s.plaintext.empty())
            {
                s.rx.consume(s.record_size);
                s.record_size = 0;
            }
            co_return count;
        }
        if (s.read_closed)
        {
            co_return 0;
        }
        const auto size = co_await next_record(s);
        if (size == 0)
        {
            // TCP end without close_notify: Go reports io.ErrUnexpectedEOF; Xray treats it as the end.
            s.read_closed = true;
            co_return 0;
        }
        auto record = s.rx.mutable_data().first(size);
        const auto type = std::to_integer<std::uint8_t>(record[0]);
        if (type != tls13::record_application_data)
        {
            throw_protocol_error("REALITY: unexpected plaintext TLS record after the handshake");
        }
        const auto opened = s.reader.open(record);
        if (!opened)
        {
            throw_protocol_error("REALITY: bad record MAC");
        }
        const auto [inner, content] = *opened;
        if (inner == tls13::record_application_data)
        {
            if (content.empty())
            {
                s.rx.consume(size);
                continue;
            }
            s.plaintext = content;
            s.record_size = size;
            continue;
        }
        if (inner == tls13::record_alert)
        {
            if (content.size() == 2 && content[1] == std::byte{0})
            {
                s.rx.consume(size);
                s.read_closed = true;
                co_return 0;
            }
            throw_protocol_error("REALITY: TLS alert from the client");
        }
        if (inner == tls13::record_handshake)
        {
            // Post-handshake messages: KeyUpdate, and NewSessionTicket on a resumed client connection (ignored: no
            // resumption here).
            if (!content.empty() && content[0] == std::byte{4})
            {
                s.rx.consume(size);
                continue;
            }
            if (content.size() == 5 && content[0] == std::byte{24} && content[1] == std::byte{0}
                && content[2] == std::byte{0} && content[3] == std::byte{1})
            {
                s.reader.update();
                if (content[4] == std::byte{1})
                {
                    s.key_update_pending = true;
                }
                s.rx.consume(size);
                continue;
            }
            throw_protocol_error("REALITY: unexpected post-handshake message");
        }
        throw_protocol_error("REALITY: unexpected TLS content type");
    }
}

pace::task<void> connection::write_all(std::span<const std::byte> bytes)
{
    auto& s = *impl_;
    if (s.raw_write)
    {
        co_await s.transport.write_all(bytes);
        co_return;
    }
    s.tx.clear();
    if (s.key_update_pending)
    {
        s.key_update_pending = false;
        static constexpr std::byte key_update[] =
            {std::byte{24}, std::byte{0}, std::byte{0}, std::byte{1}, std::byte{0}};
        s.writer.seal(s.tx, tls13::record_handshake, key_update);
        s.writer.update();
    }
    constexpr std::size_t flush_at = 64 * 1024;
    while (!bytes.empty())
    {
        const auto size = (std::min)(bytes.size(), max_payload_for_write(s));
        const auto before = s.tx.size();
        s.writer.seal(s.tx, tls13::record_application_data, bytes.first(size));
        s.bytes_sent += s.tx.size() - before;
        bytes = bytes.subspan(size);
        if (s.tx.size() >= flush_at && !bytes.empty())
        {
            co_await s.transport.write_all(s.tx);
            s.tx.clear();
        }
    }
    if (!s.tx.empty())
    {
        co_await s.transport.write_all(s.tx);
    }
    if (s.tx.capacity() > 256 * 1024)
    {
        s.tx = {};
    }
}

pace::task<void> connection::shutdown_write()
{
    auto& s = *impl_;
    if (s.raw_write)
    {
        co_await s.transport.shutdown_write();
        co_return;
    }
    static constexpr std::byte close_notify[] = {std::byte{1}, std::byte{0}};
    s.tx.clear();
    s.writer.seal(s.tx, tls13::record_alert, close_notify);
    co_await s.transport.write_all(s.tx);
}

pace::task<std::size_t> connection::read_raw(std::span<std::byte> buffer)
{
    auto& s = *impl_;
    s.raw_read = true;
    if (!s.plaintext.empty())
    {
        const auto count = (std::min)(buffer.size(), s.plaintext.size());
        std::memcpy(buffer.data(), s.plaintext.data(), count);
        s.plaintext = s.plaintext.subspan(count);
        if (s.plaintext.empty())
        {
            s.rx.consume(s.record_size);
            s.record_size = 0;
        }
        co_return count;
    }
    if (!s.rx.empty())
    {
        co_return s.rx.take(buffer);
    }
    co_return co_await s.transport.read_some(buffer);
}

pace::task<void> connection::write_raw(std::span<const std::byte> bytes)
{
    auto& s = *impl_;
    s.raw_write = true;
    co_await s.transport.write_all(bytes);
}
} // namespace tau::proxy::reality
