#include <pace/crypto/primitives.hpp>
#include <pace/runtime/operation.hpp>

#include <algorithm>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

#include <tau/proxy/hysteria2/realm.hpp>

namespace tau::proxy::hysteria2::realm
{
namespace
{
using namespace std::chrono_literals;
constexpr std::size_t salt_size = 8, header_size = 25, max_padding = 1024;
constexpr std::string_view magic{"HYRLMv1\0", 8};

void transform(std::span<std::byte> body, std::span<const std::byte> salt, const metadata& attempt)
{
    pace::crypto::hash_context hash(pace::crypto::hash::sha256);
    hash.update(attempt.obfs);
    hash.update(salt);
    std::array<std::byte, 32> mask{};
    hash.finish(mask);
    for (std::size_t i = 0; i < body.size(); ++i)
    {
        body[i] ^= mask[i % mask.size()];
    }
}

std::size_t padding()
{
    for (;;)
    {
        std::array<std::byte, 2> random{};
        pace::crypto::random_bytes(random);
        const auto n = (std::to_integer<unsigned>(random[0]) << 8) | std::to_integer<unsigned>(random[1]);
        constexpr auto choices = max_padding + 1;
        if (n < (65536 / choices) * choices)
        {
            return n % choices;
        }
    }
}

bool matches(const pace::udp::endpoint& a, const pace::udp::endpoint& b)
{
    return a.address == b.address && a.port == b.port && a.scope_id == b.scope_id;
}

class mapped_session final : public datagram_session
{
public:
    mapped_session(pace::udp::socket socket, pace::udp::endpoint peer, metadata attempt, destination server)
        : socket_(std::move(socket))
        , peer_(std::move(peer))
        , attempt_(attempt)
        , server_(std::move(server))
    {
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        for (;;)
        {
            const auto packet = co_await socket_.receive_from(buffer);
            if (packet.truncated || !matches(peer_, packet.sender))
            {
                continue;
            }
            if (!settled_.expired() && decode(buffer.first(packet.size), attempt_))
            {
                continue;
            }
            co_return received{packet.size, server_};
        }
    }

    pace::task<void> send(const destination& peer, std::span<const std::byte> payload) override
    {
        if (peer != server_)
        {
            throw std::system_error(std::make_error_code(std::errc::permission_denied));
        }
        (void)co_await socket_.send_to(payload, peer_);
    }

    void close() noexcept override
    {
        socket_.close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return socket_.context();
    }

private:
    pace::udp::socket socket_;
    pace::udp::endpoint peer_;
    metadata attempt_;
    destination server_;
    pace::deadline settled_ = pace::deadline::after(10s);
};

pace::task<pace::udp::endpoint> exchange(
    pace::udp::socket& socket,
    const std::vector<pace::udp::endpoint>& candidates,
    const metadata& attempt
)
{
    const auto parent = co_await pace::this_task::cancellation();
    std::array<std::byte, salt_size + header_size + max_padding> buffer{};
    for (;;)
    {
        parent.throw_if_cancelled();
        for (const auto& candidate : candidates)
        {
            const auto hello = encode(message::hello, attempt);
            // One unreachable candidate must not prevent trying the others.
            (void)co_await socket.send_to(pace::as_result, hello, candidate);
        }
        const auto retry = pace::deadline::after(100ms);
        while (!retry.expired())
        {
            pace::udp::datagram packet;
            try
            {
                packet = co_await pace::with_deadline(retry, socket.receive_from(buffer));
            }
            catch (const std::system_error& error)
            {
                parent.throw_if_cancelled();
                if (error.code() == std::errc::timed_out && retry.expired())
                {
                    break;
                }
                throw;
            }
            if (packet.truncated
                || !std::ranges::any_of(candidates, [&](const auto& peer) { return matches(peer, packet.sender); }))
            {
                continue;
            }
            const auto type = decode(std::span(buffer).first(packet.size), attempt);
            if (!type)
            {
                continue;
            }
            if (*type == message::hello)
            {
                const auto ack = encode(message::ack, attempt);
                (void)co_await socket.send_to(ack, packet.sender);
            }
            co_return packet.sender;
        }
    }
}
} // namespace

metadata generate()
{
    metadata result;
    pace::crypto::random_bytes(result.nonce);
    pace::crypto::random_bytes(result.obfs);
    return result;
}

std::vector<std::byte> encode(message type, const metadata& attempt)
{
    if (type != message::hello && type != message::ack)
    {
        throw std::invalid_argument("invalid Realms packet type");
    }
    std::vector<std::byte> wire(salt_size + header_size + padding());
    pace::crypto::random_bytes(wire);
    auto body = std::span(wire).subspan(salt_size);
    std::ranges::copy(pace::as_bytes(magic), body.begin());
    body[magic.size()] = static_cast<std::byte>(type);
    std::ranges::copy(attempt.nonce, body.begin() + magic.size() + 1);
    transform(body, std::span(wire).first(salt_size), attempt);
    return wire;
}

std::optional<message> decode(std::span<const std::byte> packet, const metadata& attempt)
{
    if (packet.size() < salt_size + header_size || packet.size() > salt_size + header_size + max_padding)
    {
        return {};
    }
    std::array<std::byte, header_size> header{};
    std::ranges::copy(packet.subspan(salt_size, header_size), header.begin());
    transform(header, packet.first(salt_size), attempt);
    const auto type = static_cast<message>(header[magic.size()]);
    if (!std::ranges::equal(std::span(header).first(magic.size()), pace::as_bytes(magic))
        || (type != message::hello && type != message::ack)
        || !pace::crypto::constant_time_equal(std::span(header).last(attempt.nonce.size()), attempt.nonce))
    {
        return {};
    }
    return type;
}

pace::task<pace::udp::endpoint> punch(
    pace::udp::socket& socket,
    std::vector<pace::udp::endpoint> candidates,
    metadata attempt,
    std::chrono::milliseconds timeout
)
{
    if (candidates.empty() || candidates.size() > 16 || timeout <= 0ms || timeout > 60s
        || std::ranges::any_of(
            candidates,
            [](const auto& peer)
            { return !peer.port || peer.address.empty() || peer.address == "0.0.0.0" || peer.address == "::"; }
        ))
    {
        throw std::invalid_argument("invalid Realms attempt");
    }
    co_return co_await pace::with_deadline(pace::deadline::after(timeout), exchange(socket, candidates, attempt));
}

pace::task<std::unique_ptr<datagram_session>> open(
    pace::udp::socket socket,
    std::vector<pace::udp::endpoint> candidates,
    metadata attempt,
    destination server,
    std::chrono::milliseconds timeout
)
{
    auto remote = co_await punch(socket, std::move(candidates), attempt, timeout);
    co_return std::make_unique<mapped_session>(std::move(socket), std::move(remote), attempt, std::move(server));
}
} // namespace tau::proxy::hysteria2::realm
