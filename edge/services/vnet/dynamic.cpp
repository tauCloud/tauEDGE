#include <pace/net/buffer.hpp>
#include <pace/net/stream_io.hpp>
#include <pace/runtime.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <optional>
#include <set>
#include <stdexcept>

#include <edge/core/log.hpp>
#include <edge/core/tun/packet_io.hpp>
#include <edge/services/vnet/addressing.hpp>
#include <edge/services/vnet/dynamic.hpp>
#include <tau/transfer/packet.hpp>
#include <tau/tun/packet.hpp>

namespace tau::edge::services::vnet
{
namespace
{
namespace crypto = pace::crypto;
using namespace std::chrono_literals;
using tau::tun::ip_address;
using transfer::packet;
using transfer::packet_view;
using queue = pace::channel<packet>;
using wire = pace::tls::stream;
using challenge = std::array<std::byte, 32>;
constexpr std::size_t mtu = 1400;
constexpr unsigned first_host = 11;
constexpr auto protocol = "tau-vnet/1";

void check(bool valid)
{
    if (!valid)
    {
        throw std::system_error(std::make_error_code(std::errc::protocol_error), "vnet");
    }
}

pace::tls::config settings(const link_options& options)
{
    if (options.pool.address.size() != 4 || options.pool.length != 24 || !detail::private_network(options.pool))
    {
        throw std::invalid_argument("expected a private IPv4 /24 pool");
    }
    auto tls = options.tls;
    tls.version = pace::tls::protocol_version::tls13;
    tls.alpn = {protocol};
    return tls;
}

crypto::secret_buffer proof(const crypto::secret_buffer& token, const challenge& nonce, const link_options& options)
{
    const auto label = std::string(protocol) + "/" + options.pool.to_string() + "/";
    auto bytes = pace::as_bytes(label);
    packet data(bytes.begin(), bytes.end());
    data.insert(data.end(), nonce.begin(), nonce.end());
    return crypto::hmac(crypto::hash::sha256, token, data);
}

pace::task<packet> receive(wire& stream)
{
    std::array<std::byte, 2> header{};
    co_await pace::read_exact(stream, header);
    const auto size = (std::to_integer<unsigned>(header[0]) << 8) | std::to_integer<unsigned>(header[1]);
    check(size <= mtu);
    packet data(size);
    if (size)
    {
        co_await pace::read_exact(stream, data);
    }
    co_return data;
}

pace::task<void> write_loop(wire& stream, queue& outgoing)
{
    std::array<std::byte, mtu + 2> frame{};
    while (auto data = co_await outgoing.receive())
    {
        frame[0] = static_cast<std::byte>(data->size() >> 8);
        frame[1] = static_cast<std::byte>(data->size() & 255);
        std::copy(data->begin(), data->end(), frame.begin() + 2);
        co_await pace::with_deadline(
            pace::deadline::after(15s),
            stream.write_all(std::span(frame).first(2 + data->size()))
        );
    }
}

std::vector<device> slots(const std::vector<membership>& accounts, ip_address base)
{
    std::set<std::string> names;
    std::vector<device> result;
    for (const auto& entry : accounts)
    {
        if (entry.account.empty() || !names.insert(entry.account).second || entry.token.size() < 32 || !entry.capacity
            || entry.capacity > 255 - first_host || result.size() + entry.capacity > 256)
        {
            throw std::invalid_argument("invalid vnet account, token or capacity");
        }
        for (const auto& other : accounts)
        {
            if (&other == &entry)
            {
                break;
            }
            if (crypto::constant_time_equal(entry.token, other.token))
            {
                throw std::invalid_argument("vnet accounts require distinct tokens");
            }
        }
        for (unsigned i = 0; i < entry.capacity; ++i)
        {
            base.bytes[3] = static_cast<std::uint8_t>(first_host + i);
            result.push_back({entry.account, std::to_string(i), {base}, std::nullopt});
        }
    }
    if (result.empty())
    {
        throw std::invalid_argument("expected vnet accounts");
    }
    return result;
}

struct hub
{
    const link_options& options;
    const std::vector<membership>& accounts;
    pace::tls::config tls = settings(options);
    std::vector<device> devices = slots(accounts, options.pool.address);
    switch_table routes{devices};
    std::vector<queue*> active = std::vector<queue*>(devices.size());
    std::size_t connections = 0;

    pace::task<std::string_view> authenticate(wire& stream)
    {
        co_await stream.handshake();
        check(stream.selected_protocol() == protocol);
        challenge nonce{}, answer{};
        crypto::random_bytes(nonce);
        co_await stream.write_all(nonce);
        co_await pace::read_exact(stream, answer);
        std::string_view account;
        for (const auto& entry : accounts)
        {
            if (crypto::constant_time_equal(answer, proof(entry.token, nonce, options)))
            {
                account = entry.account;
            }
        }
        check(!account.empty());
        co_return account;
    }

    std::size_t allocate(std::string_view account, queue& outgoing)
    {
        for (std::size_t i = 0; i < devices.size(); ++i)
        {
            if (devices[i].account == account && !active[i])
            {
                active[i] = &outgoing;
                return i;
            }
        }
        throw std::system_error(std::make_error_code(std::errc::permission_denied));
    }

    pace::task<void> peer(pace::tcp::stream accepted)
    {
        struct decrement
        {
            std::size_t& count;

            ~decrement()
            {
                --count;
            }
        } done{connections};

        try
        {
            wire stream(std::move(accepted), tls, pace::tls::role::server);
            queue outgoing(pace::this_context(), 64);
            const auto account = co_await pace::with_deadline(pace::deadline::after(8s), authenticate(stream));
            // Claim on the owning event loop, with no suspension between the check and installation.
            const auto index = allocate(account, outgoing);

            struct lease
            {
                queue*& slot;

                ~lease()
                {
                    slot = nullptr;
                }
            } release{active[index]};

            const auto address = devices[index].addresses.front().view();
            co_await pace::with_deadline(pace::deadline::after(5s), stream.write_all(std::as_bytes(address)));
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(write_loop(stream, outgoing));
                    for (;;)
                    {
                        auto data = co_await pace::with_deadline(pace::deadline::after(45s), receive(stream));
                        if (data.empty())
                        {
                            (void)outgoing.try_send(packet{});
                        }
                        else if (auto dst = routes.forward(index, data); dst && active[*dst])
                        {
                            // Never defer lookup or let one slow peer stall unrelated accounts.
                            (void)active[*dst]->try_send(std::move(data));
                        }
                    }
                }
            );
        }
        catch (const std::system_error&)
        {
            // A failed handshake, idle deadline or disconnect affects only this connection.
        }
    }

    pace::task<void> accept_loop(pace::tcp::listener& listener, pace::task_group& group)
    {
        for (;;)
        {
            auto socket = co_await listener.accept();
            if (connections < devices.size() + 64)
            {
                ++connections;
                (void)group.spawn(peer(std::move(socket)));
            }
        }
    }
};

pace::task<ip_address> login(
    wire& stream,
    const link_options& options,
    const std::string& name,
    const crypto::secret_buffer& token
)
{
    co_await stream.connect(options.endpoint, name);
    check(stream.selected_protocol() == protocol);
    challenge nonce{};
    co_await pace::read_exact(stream, nonce);
    auto answer = proof(token, nonce, options);
    co_await stream.write_all(answer);
    ip_address address;
    co_await pace::read_exact(stream, std::as_writable_bytes(std::span(address.bytes).first(4)));
    check(options.pool.contains(address) && address.bytes[3] >= first_host && address.bytes[3] < 255);
    co_return address;
}

pace::task<void> keepalive(queue& outgoing)
{
    for (;;)
    {
        co_await pace::sleep_for(10s);
        (void)outgoing.try_send(packet{});
    }
}

struct sender final : tun::packet_sink
{
    queue outgoing{pace::this_context(), 64};

    void on_packet(packet_view bytes) override
    {
        if (!bytes.empty() && bytes.size() <= mtu)
        {
            (void)outgoing.try_send(packet(bytes.begin(), bytes.end()));
        }
    }

    pace::task<void> run(tun::device_packet_io& io)
    {
        for (;;)
        {
            co_await io.wait_readable();
            if (auto read = io.read_batch(*this, 64); !read)
            {
                throw std::system_error(read.error(), "vnet TUN read");
            }
        }
    }
};
} // namespace

pace::task<void> serve(const link_options& options, const std::vector<membership>& accounts)
{
    hub server{options, accounts};
    pace::tcp::listener listener(pace::this_context(), options.endpoint);
    co_await pace::with_task_group(
        [&](pace::task_group& group) -> pace::task<void> { co_await server.accept_loop(listener, group); }
    );
}

pace::task<void> join(const link_options& options, const std::string& server_name, const crypto::secret_buffer& token)
{
    auto& io = pace::this_context();
    const auto tls = settings(options);
    wire stream(io, tls);
    const auto address =
        co_await pace::with_deadline(pace::deadline::after(8s), login(stream, options, server_name, token));
    tau::tun::device_config config;
    config.mtu = mtu;
    config.addresses.push_back({address, 32});
    config.routes.push_back(options.pool);
    auto device = tau::tun::device::create(config);
    if (!device)
    {
        throw std::system_error(device.error(), "vnet TUN create");
    }
    log::info("vnet: joined {} with address {} on {}", options.pool.to_string(), address.to_string(), device->name());
    tun::device_packet_io link(io, *device);
    sender local;
    co_await pace::with_task_group(
        [&](pace::task_group& group) -> pace::task<void>
        {
            (void)group.spawn(keepalive(local.outgoing));
            (void)group.spawn(local.run(link));
            (void)group.spawn(write_loop(stream, local.outgoing));
            for (;;)
            {
                const auto data = co_await pace::with_deadline(pace::deadline::after(45s), receive(stream));
                if (data.empty())
                {
                    continue;
                }
                const auto ip = tau::tun::parse_ip(data);
                check(
                    ip && ip->destination == address && options.pool.contains(ip->source) && ip->source != address
                    && !ip->fragment && ip->hop_limit && ip->source.bytes[3] >= first_host && ip->source.bytes[3] < 255
                    && tau::tun::ip_header_size(ip->version) + ip->payload.size() == data.size()
                );
                if (auto written = device->write(data); !written && written.error() != std::errc::operation_would_block)
                {
                    throw std::system_error(written.error(), "vnet TUN write");
                }
            }
        }
    );
}
} // namespace tau::edge::services::vnet
