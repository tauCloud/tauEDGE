#include <pace/net/stream_io.hpp>

#include <algorithm>
#include <system_error>

#include <tau/proxy/frp/wire.hpp>

namespace tau::proxy::frp
{
namespace
{
namespace crypto = pace::crypto;

void check_length(std::uint64_t length)
{
    if (!length || length > max_body)
    {
        throw std::system_error(std::make_error_code(std::errc::message_size), "invalid frp message length");
    }
}
} // namespace

std::size_t body_length(const header& bytes)
{
    std::uint64_t length = 0;
    for (std::size_t i = 1; i < bytes.size(); ++i)
    {
        length = (length << 8) | std::to_integer<unsigned>(bytes[i]);
    }
    check_length(length);
    return static_cast<std::size_t>(length);
}

std::vector<std::byte> encode(const message& frame)
{
    check_length(frame.body.size());
    std::vector<std::byte> result(header{}.size() + frame.body.size());
    result.front() = static_cast<std::byte>(frame.code);
    result[7] = static_cast<std::byte>(frame.body.size() >> 8);
    result[8] = static_cast<std::byte>(frame.body.size() & 255);
    std::ranges::copy(pace::as_bytes(frame.body), result.begin() + header{}.size());
    return result;
}

std::string privilege_key(std::span<const std::byte> token, std::int64_t timestamp)
{
    auto hash = crypto::legacy::md5_context();
    hash.update(token);
    const auto seconds = std::to_string(timestamp);
    hash.update(pace::as_bytes(seconds));
    constexpr std::string_view hex = "0123456789abcdef";
    std::string result;
    for (const auto byte : hash.finish())
    {
        const auto value = std::to_integer<unsigned>(byte);
        result.push_back(hex[value >> 4]);
        result.push_back(hex[value & 15]);
    }
    return result;
}

bool authenticate(std::span<const std::byte> token, std::int64_t now, std::int64_t timestamp, std::string_view proof)
{
    if (token.empty() || now <= 0 || timestamp <= 0 || std::max(now, timestamp) - std::min(now, timestamp) > 30
        || proof.size() != 32)
    {
        return false;
    }
    const auto expected = privilege_key(token, timestamp);
    return crypto::constant_time_equal(pace::as_bytes(expected), pace::as_bytes(proof));
}

void channel::enable_control(std::span<const std::byte> token)
{
    if (token.empty() || !key_.empty())
    {
        throw std::invalid_argument("frp: invalid control cipher transition");
    }
    // These legacy parameters are fixed by frp v1. TLS supplies integrity and server authentication.
    key_ = crypto::legacy::pbkdf2_hmac_sha1(token, pace::as_bytes("frp"), 64, 16);
}

pace::task<void> channel::read_exact(std::span<std::byte> bytes)
{
    return std::visit([&](auto* stream) { return pace::read_exact(*stream, bytes); }, stream_);
}

pace::task<void> channel::write_all(std::span<const std::byte> bytes)
{
    return std::visit([&](auto* stream) { return stream->write_all(bytes); }, stream_);
}

pace::task<message> channel::read()
{
    if (!key_.empty() && !reader_)
    {
        std::array<std::byte, 16> iv;
        co_await read_exact(iv);
        reader_.emplace(crypto::direction::decrypt, key_, iv);
    }
    header bytes;
    co_await read_exact(bytes);
    if (reader_)
    {
        reader_->update(bytes);
    }
    message frame{static_cast<type>(bytes.front()), std::string(body_length(bytes), '\0')};
    auto body = std::as_writable_bytes(std::span(frame.body));
    co_await read_exact(body);
    if (reader_)
    {
        reader_->update(body);
    }
    co_return frame;
}

pace::task<void> channel::write(message frame)
{
    auto bytes = encode(frame);
    if (!key_.empty() && !writer_)
    {
        std::array<std::byte, 16> iv;
        crypto::random_bytes(iv);
        writer_.emplace(crypto::direction::encrypt, key_, iv);
        co_await write_all(iv);
    }
    if (writer_)
    {
        writer_->update(bytes);
    }
    co_await write_all(bytes);
}
} // namespace tau::proxy::frp
