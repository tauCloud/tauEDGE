#include <pace/net/buffer.hpp>
#include <pace/net/stream_io.hpp>
#include <pace/runtime.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <limits>
#include <map>
#include <optional>
#include <ranges>
#include <set>
#include <stdexcept>
#include <string_view>

#include <edge/core/log.hpp>
#include <edge/core/tun/packet_io.hpp>
#include <edge/services/vnet/addressing.hpp>
#include <edge/services/vnet/direct.hpp>
#include <edge/services/vnet/dynamic.hpp>
#include <edge/services/vnet/federation.hpp>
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
using wire = pace::tls::stream;
using challenge = std::array<std::byte, 32>;
constexpr std::size_t mtu = 1400;
constexpr unsigned first_host = 11;
constexpr auto protocol2 = "tau-vnet/2";
constexpr auto protocol = "tau-vnet/1";
constexpr std::string_view link_protocol = "tau-vnet-link/1";
constexpr std::string_view directory_protocol = "tau-vnet-link/2";
constexpr std::byte advertisement{1}; // Outside the IP version space.

std::string_view alpn(const federation_link& link)
{
    return link.directory ? directory_protocol : link_protocol;
}

bool revoked(const federation_link& link)
{
    return link.revoked && link.revoked();
}

void check(bool valid)
{
    if (!valid)
    {
        throw std::system_error(std::make_error_code(std::errc::protocol_error), "vnet");
    }
}

pace::tls::config settings(const link_options& options, bool server = false)
{
    if (options.pool.address.size() != 4 || options.pool.length != 24 || !detail::private_network(options.pool))
    {
        throw std::invalid_argument("expected a private IPv4 /24 pool");
    }
    auto tls = options.tls;
    tls.version = pace::tls::protocol_version::tls13;
    tls.alpn = {options.direct ? protocol2 : protocol};
    if (server)
    {
        tls.alpn.push_back(protocol2);
        for (const auto version : {link_protocol, directory_protocol})
        {
            if (std::ranges::any_of(
                    options.links,
                    [&](const auto& link) { return !link.dial && alpn(link) == version; }
                ))
            {
                tls.alpn.emplace_back(version);
            }
        }
    }
    return tls;
}

crypto::secret_buffer proof(const crypto::secret_buffer& token, const challenge& nonce, std::string_view label)
{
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

/// Frames for one TLS writer. IP packets are dropped when the queue is full, as on any congested link.
/// Control frames bypass that queue: only the latest one per slot matters, so they are bounded and never dropped.
class outbox
{
public:
    bool send(packet data)
    {
        return frames_.try_send(std::move(data)) == pace::send_status::sent;
    }

    void control(unsigned slot, packet data)
    {
        const bool idle = urgent_.empty();
        urgent_.insert_or_assign(slot, std::move(data));
        if (idle)
        {
            // Wake a waiting writer. If the queue is full it is already busy and checks before its next frame.
            (void)frames_.try_send(std::nullopt);
        }
    }

    pace::task<void> run(wire& stream, direct_paths* paths = nullptr)
    {
        while (auto next = co_await frames_.receive())
        {
            while (!urgent_.empty())
            {
                const auto entry = urgent_.extract(urgent_.begin());
                co_await write(stream, entry.mapped());
            }
            const auto& data = *next;
            if (!data || (paths && !data->empty() && data->front() >= std::byte{0x40} && co_await paths->send(*data)))
            {
                continue;
            }
            co_await write(stream, *data);
        }
    }

private:
    pace::task<void> write(wire& stream, const packet& data)
    {
        frame_[0] = static_cast<std::byte>(data.size() >> 8);
        frame_[1] = static_cast<std::byte>(data.size() & 255);
        std::copy(data.begin(), data.end(), frame_.begin() + 2);
        co_await pace::with_deadline(
            pace::deadline::after(15s),
            stream.write_all(std::span(frame_).first(2 + data.size()))
        );
    }

    pace::channel<std::optional<packet>> frames_{pace::this_context(), 64};
    std::map<unsigned, packet> urgent_;
    std::array<std::byte, mtu + 2> frame_{};
};

struct slot
{
    const membership* account;
    const credential* identity = nullptr;

    bool revoked() const
    {
        return identity && identity->revoked && identity->revoked();
    }

    bool direct() const
    {
        return identity && account->direct && !account->gateway_metered;
    }

    const crypto::secret_buffer& token() const
    {
        return identity ? identity->token : account->token;
    }
};

std::vector<slot> slots(const std::vector<membership>& accounts, std::vector<device>& devices, ip_address base)
{
    std::set<std::string> names;
    std::vector<slot> result;
    for (auto& entry : accounts)
    {
        if (entry.account.empty() || !names.insert(entry.account).second || entry.capacity > 255 - first_host
            || (entry.capacity == 0 && entry.devices.empty()) || (entry.capacity == 0) != entry.token.empty())
        {
            throw std::invalid_argument("invalid vnet account, token or capacity");
        }
        auto add = [&](unsigned host, const credential* identity)
        {
            slot item{&entry, identity};
            if (host < first_host || host >= 255 || result.size() >= 256 || item.token().size() < 32
                || (identity && identity->id.empty()))
            {
                throw std::invalid_argument("invalid vnet device, token or host");
            }
            for (auto& other : result)
            {
                if ((other.account != &entry || other.identity || identity)
                    && crypto::constant_time_equal(item.token(), other.token()))
                {
                    throw std::invalid_argument("vnet identities require distinct tokens");
                }
            }
            base.bytes[3] = static_cast<std::uint8_t>(host);
            devices.push_back(
                {entry.account, identity ? "device/" + identity->id : std::to_string(host), {base}, std::nullopt}
            );
            result.push_back(item);
        };
        for (unsigned i = 0; i < entry.capacity; ++i)
        {
            add(first_host + i, nullptr);
        }
        for (auto& identity : entry.devices)
        {
            add(identity.host, &identity);
        }
    }
    if (result.empty())
    {
        throw std::invalid_argument("expected vnet accounts");
    }
    return result;
}

struct session
{
    outbox& outgoing;
    pace::cancellation_source stop;
    std::string remote;
    std::optional<peer_key> key;
    std::optional<challenge> probe;
    std::optional<pace::udp::endpoint> candidate;
    std::chrono::steady_clock::time_point observed{};
    std::uint64_t measured = 0, reported = 0;

    // Slot 0 holds the current probe. A newer grant or withdrawal of one host replaces the older one.
    void control_frame(packet data)
    {
        const auto slot = data.front() == std::byte(control::probe) ? 0U : std::to_integer<unsigned>(data[1]);
        outgoing.control(slot, std::move(data));
    }
};

pace::task<void> keepalive(outbox& outgoing, direct_paths* paths);

// Version numbers are big-endian on the wire. Leases start at the receiver's monotonic clock.
using version_bytes = std::array<std::byte, 8>;

version_bytes encode_version(std::uint64_t version)
{
    version_bytes bytes{};
    for (auto& b : bytes | std::views::reverse)
    {
        b = std::byte(version & 255);
        version >>= 8;
    }
    return bytes;
}

std::uint64_t decode_version(std::span<const std::byte> bytes)
{
    std::uint64_t version = 0;
    for (auto b : bytes)
    {
        version = (version << 8) | std::to_integer<unsigned>(b);
    }
    return version;
}

struct link_session
{
    outbox outgoing;
    pace::cancellation_source stop;
    std::uint64_t sent = 0;
    std::set<unsigned> observed;
    bool received = false;
};

struct hub
{
    const link_options& options;
    const std::vector<membership>& accounts;
    pace::tls::config tls = settings(options, true);
    std::vector<device> devices{};
    std::vector<slot> entries = slots(accounts, devices, options.pool.address);
    federation routes{options, accounts, devices};
    std::vector<session*> active = std::vector<session*>(devices.size());
    std::vector<link_session*> links = std::vector<link_session*>(options.links.size());
    std::optional<pace::udp::socket> socket{};
    std::size_t connections = 0;

    unsigned host(std::size_t i) const
    {
        return devices[i].addresses.front().bytes[3];
    }

    bool visible(std::size_t i, std::size_t j) const
    {
        return i != j && entries[i].account == entries[j].account && active[j] && active[j]->key
               && !active[j]->stop.token().cancelled();
    }

    void withdraw(std::size_t i)
    {
        if (!active[i]->candidate)
        {
            return;
        }
        active[i]->candidate.reset();
        for (std::size_t j = 0; j < active.size(); ++j)
        {
            if (visible(i, j))
            {
                active[j]->control_frame({std::byte(control::withdraw), std::byte(host(i))});
            }
        }
    }

    pace::task<void> observe()
    {
        std::array<std::byte, 32> data;
        for (;;)
        {
            auto result = co_await socket->receive_from(data);
            if (result.truncated || result.size != data.size() || !result.sender.port)
            {
                continue;
            }
            for (std::size_t i = 0; i < active.size(); ++i)
            {
                auto* peer = active[i];
                if (!peer || !peer->probe || peer->remote != result.sender.address
                    || !crypto::constant_time_equal(*peer->probe, data))
                {
                    continue;
                }
                peer->probe.reset();
                if (peer->stop.token().cancelled() || entries[i].revoked())
                {
                    break;
                }
                const bool initial = !peer->candidate;
                peer->candidate = result.sender;
                peer->observed = std::chrono::steady_clock::now();
                for (std::size_t j = 0; j < active.size(); ++j)
                {
                    if (visible(i, j) && active[j]->candidate)
                    {
                        active[j]->control_frame(grant(host(i), result.sender, *peer->key));
                        if (initial)
                        {
                            peer->control_frame(grant(host(j), *active[j]->candidate, *active[j]->key));
                        }
                    }
                }
                break;
            }
        }
    }

    // Publish only locally authenticated fixed devices. Remote routes never enter this list.
    void announce(std::size_t i)
    {
        auto& link = *links[i];
        if (link.stop.token().cancelled())
        {
            return;
        }
        if (link.sent == std::numeric_limits<std::uint64_t>::max())
        {
            link.stop.request_cancellation();
            return;
        }
        const auto serial = encode_version(++link.sent);
        packet frame{advertisement};
        frame.insert(frame.end(), serial.begin(), serial.end());
        for (std::size_t slot = 0; slot < active.size(); ++slot)
        {
            if (routes.exports(i, slot) && local_queue(slot))
            {
                frame.push_back(std::byte(host(slot)));
            }
        }
        // An up-to-date snapshot supersedes any unsent snapshot, even on a congested link.
        link.outgoing.control(0, std::move(frame));
    }

    void changed(std::size_t slot)
    {
        for (std::size_t i = 0; i < links.size(); ++i)
        {
            if (links[i] && options.links[i].directory && routes.exports(i, slot))
            {
                announce(i);
            }
        }
    }

    void report_hosts(std::size_t i, bool first = false)
    {
        auto& observed = links[i]->observed;
        auto& view = routes.directory(i);
        const auto& current = view.active();
        if (first || current != observed)
        {
            const auto& link = options.links[i];
            for (const auto id : link.remote_hosts)
            {
                if (first || current.contains(id) != observed.contains(id))
                {
                    log::info(
                        "vnet: peer={} account={} host={} revision={} active={}",
                        link.peer,
                        link.account,
                        id,
                        view.revision(),
                        current.contains(id)
                    );
                }
            }
            observed = current;
        }
    }

    void update(std::size_t i, packet_view data)
    {
        check(data.size() >= 9 && data.size() <= 9 + 244);
        auto& directory = routes.directory(i);
        auto& connection = *links[i];
        const auto revision = decode_version(data.subspan(1, 8));
        // A new authenticated session must start after the last snapshot of its predecessor.
        check(connection.received || revision > directory.revision());
        std::set<unsigned> claims;
        for (auto host : data.subspan(9))
        {
            check(claims.insert(std::to_integer<unsigned>(host)).second);
        }
        check(directory.announce(revision, std::move(claims), federation::lease));
        report_hosts(i, !connection.received);
        connection.received = true;
    }

    pace::task<void> refresh()
    {
        unsigned tick = 0;
        for (;;)
        {
            co_await pace::sleep_for(1s);
            ++tick;
            for (std::size_t i = 0; i < links.size(); ++i)
            {
                if (!links[i])
                {
                    continue;
                }
                if (revoked(options.links[i]))
                {
                    links[i]->stop.request_cancellation();
                    continue;
                }
                if (options.links[i].directory)
                {
                    report_hosts(i);
                    if (tick % 2 == 0)
                    {
                        announce(i);
                    }
                }
            }
            for (std::size_t i = 0; i < active.size(); ++i)
            {
                auto* peer = active[i];
                if (!peer)
                {
                    continue;
                }
                if (entries[i].revoked())
                {
                    withdraw(i);
                    peer->stop.request_cancellation();
                    continue;
                }
                if (!peer->key)
                {
                    continue;
                }
                if (std::chrono::steady_clock::now() - peer->observed >= 5s)
                {
                    withdraw(i);
                }
                if (tick % 2 == 0 || !peer->candidate)
                {
                    crypto::random_bytes(peer->probe.emplace());
                    packet frame{std::byte(control::probe)};
                    frame.insert(frame.end(), peer->probe->begin(), peer->probe->end());
                    peer->control_frame(std::move(frame));
                }
            }
        }
    }

    crypto::secret_buffer link_proof(std::size_t i, const challenge& nonce, bool server) const
    {
        const auto label = std::string(alpn(options.links[i])) + (server ? "/server/" : "/client/") + routes.binding(i);
        return proof(options.links[i].token, nonce, label);
    }

    pace::task<std::size_t> authenticate(wire& stream)
    {
        co_await stream.handshake();
        auto selected = stream.selected_protocol();
        check(
            selected == protocol || selected == protocol2 || selected == link_protocol || selected == directory_protocol
        );
        challenge nonce{}, answer{};
        crypto::random_bytes(nonce);
        co_await stream.write_all(nonce);
        co_await pace::read_exact(stream, answer);
        if (selected == link_protocol || selected == directory_protocol)
        {
            challenge client_nonce{};
            co_await pace::read_exact(stream, client_nonce);
            std::size_t index = links.size();
            for (std::size_t i = 0; i < links.size(); ++i)
            {
                if (!options.links[i].dial && selected == alpn(options.links[i])
                    && crypto::constant_time_equal(answer, link_proof(i, nonce, false)))
                {
                    index = i;
                }
            }
            check(index < links.size() && !links[index] && !revoked(options.links[index]));
            const auto response = link_proof(index, client_nonce, true);
            co_await stream.write_all(response);
            co_return index;
        }
        const auto label = std::string(selected) + "/" + options.pool.to_string() + "/";
        std::size_t index = entries.size();
        for (std::size_t i = 0; i < entries.size(); ++i)
        {
            const auto& entry = entries[i];
            if (!entry.identity && i && entries[i - 1].account == entry.account)
            {
                continue;
            }
            if (crypto::constant_time_equal(answer, proof(entry.token(), nonce, label)))
            {
                index = i;
            }
        }
        check(index < entries.size() && !entries[index].revoked());
        co_return index;
    }

    pace::task<void> connect_link(wire& stream, std::size_t index)
    {
        const auto& dial = *options.links[index].dial;
        co_await stream.connect(dial.endpoint, dial.server_name);
        check(stream.selected_protocol() == alpn(options.links[index]));
        challenge nonce{}, client_nonce{}, answer{};
        co_await pace::read_exact(stream, nonce);
        const auto response = link_proof(index, nonce, false);
        crypto::random_bytes(client_nonce);
        co_await stream.write_all(response);
        co_await stream.write_all(client_nonce);
        co_await pace::read_exact(stream, answer);
        check(crypto::constant_time_equal(answer, link_proof(index, client_nonce, true)));
    }

    outbox* local_queue(std::size_t index)
    {
        auto* destination = active[index];
        return destination && !destination->stop.token().cancelled() ? &destination->outgoing : nullptr;
    }

    pace::task<void> bridge(wire& stream, std::size_t index)
    {
        const auto& grant = options.links[index];
        link_session link;
        if (grant.directory)
        {
            // A restarted publisher resumes after the receiver's high water mark. Only the authenticated
            // endpoints exchange these counters. They cannot change either party's grant.
            const auto local = encode_version(routes.directory(index).revision());
            version_bytes floor{};
            co_await pace::with_deadline(pace::deadline::after(8s), stream.write_all(local));
            co_await pace::with_deadline(pace::deadline::after(8s), pace::read_exact(stream, floor));
            link.sent = decode_version(floor);
            check(link.sent < std::numeric_limits<std::uint64_t>::max());
        }
        check(!links[index] && !revoked(grant));
        links[index] = &link;

        struct detach
        {
            hub& owner;
            std::size_t index;

            ~detach()
            {
                const auto& settings = owner.options.links[index];
                if (settings.directory)
                {
                    owner.routes.directory(index).disconnect();
                    owner.report_hosts(index);
                }
                owner.links[index] = nullptr;
                log::info("vnet: peer={} account={} connected=false", settings.peer, settings.account);
            }
        } cleanup{*this, index};

        log::info("vnet: peer={} account={} connected=true directory={}", grant.peer, grant.account, grant.directory);
        if (grant.directory)
        {
            announce(index);
        }
        co_await pace::with_task_group(
            {.cancellation = link.stop.token()},
            [&](pace::task_group& group) -> pace::task<void>
            {
                (void)group.spawn(link.outgoing.run(stream));
                if (!grant.directory)
                {
                    (void)group.spawn(keepalive(link.outgoing, nullptr));
                }
                for (unsigned burst = 1;; ++burst)
                {
                    if (burst % 32 == 0)
                    {
                        co_await pace::yield();
                    }
                    auto data = co_await pace::with_deadline(pace::deadline::after(45s), receive(stream));
                    link.stop.token().throw_if_cancelled();
                    if (grant.directory && !data.empty() && data.front() == advertisement)
                    {
                        update(index, data);
                    }
                    else if (auto dst = routes.from_peer(index, data))
                    {
                        if (auto* queue = local_queue(*dst))
                        {
                            (void)queue->send(std::move(data));
                        }
                    }
                }
            }
        );
    }

    pace::task<void> maintain_link(std::size_t index)
    {
        const auto cancelled = co_await pace::this_task::cancellation();
        pace::tls::config client;
        client.alpn.emplace_back(alpn(options.links[index]));
        client.version = pace::tls::protocol_version::tls13;
        client.trust = options.links[index].dial->trust;
        auto retry = 1s;
        for (;;)
        {
            cancelled.throw_if_cancelled();
            try
            {
                if (revoked(options.links[index]))
                {
                    co_await pace::sleep_for(1s);
                    continue;
                }
                wire stream(pace::this_context(), client);
                co_await pace::with_deadline(pace::deadline::after(8s), connect_link(stream, index));
                retry = 1s;
                co_await bridge(stream, index);
            }
            catch (const std::system_error& error)
            {
                cancelled.throw_if_cancelled();
                log::warn(
                    "vnet: link {} unavailable ({}), retrying in {}s",
                    index,
                    error.code().message(),
                    retry.count()
                );
            }
            co_await pace::sleep_for(retry);
            retry = std::min(8s, retry * 2);
        }
    }

    std::size_t allocate(std::size_t index, session& peer)
    {
        for (std::size_t i = index; i < entries.size(); ++i)
        {
            if (entries[i].account != entries[index].account || entries[i].identity != entries[index].identity)
            {
                break;
            }
            if (!active[i])
            {
                active[i] = &peer;
                return i;
            }
        }
        throw std::system_error(std::make_error_code(std::errc::permission_denied));
    }

    void command(std::size_t index, session& current, const packet& data)
    {
        if (data.front() == std::byte(control::key))
        {
            check(data.size() == 33 && !current.key);
            if (entries[index].direct())
            {
                auto& key = current.key.emplace();
                std::copy(data.begin() + 1, data.end(), key.begin());
                check(key != peer_key{});
            }
        }
        else
        {
            check(data.front() == std::byte(control::report) && data.size() == 9);
            std::uint64_t count = 0;
            for (auto b : std::span(data).subspan(1))
            {
                count = (count << 8) | std::to_integer<unsigned>(b);
            }
            check(count >= current.reported && (!count || current.key));
            current.reported = count;
        }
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
            const auto account = co_await pace::with_deadline(pace::deadline::after(8s), authenticate(stream));
            if (stream.selected_protocol() == link_protocol || stream.selected_protocol() == directory_protocol)
            {
                co_await bridge(stream, account);
                co_return;
            }
            outbox outgoing;
            session current{
                .outgoing = outgoing,
                .stop = {},
                .remote = stream.remote_endpoint().address,
                .key = {},
                .probe = {},
                .candidate = {}
            };
            const auto index = allocate(account, current);

            struct lease
            {
                hub& owner;
                std::size_t index;

                ~lease()
                {
                    auto* peer = owner.active[index];
                    owner.withdraw(index);
                    owner.active[index] = nullptr;
                    owner.changed(index);
                    log::info(
                        "vnet: slot {} gateway_forwarded_bytes={} peer_reported_bytes={}",
                        index,
                        peer->measured,
                        peer->reported
                    );
                }
            } release{*this, index};

            changed(index);
            const auto address = devices[index].addresses.front().view();
            co_await pace::with_deadline(pace::deadline::after(5s), stream.write_all(std::as_bytes(address)));
            co_await pace::with_task_group(
                {.cancellation = current.stop.token()},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(outgoing.run(stream));
                    for (unsigned burst = 1;; ++burst)
                    {
                        if (burst % 32 == 0)
                        {
                            // Buffered frames complete without suspending. Let the writers, timers and other
                            // devices run before one fast sender fills every queue.
                            co_await pace::yield();
                        }
                        auto data = co_await pace::with_deadline(pace::deadline::after(45s), receive(stream));
                        if (data.empty())
                        {
                            (void)outgoing.send(packet{});
                        }
                        else if (
                            stream.selected_protocol() == protocol2 && std::to_integer<unsigned>(data.front()) < 16
                        )
                        {
                            command(index, current, data);
                        }
                        else if (auto dst = routes.from_device(index, data))
                        {
                            outbox* queue = nullptr;
                            if (dst->link)
                            {
                                if (auto* link = links[dst->index]; link && !link->stop.token().cancelled())
                                {
                                    queue = &link->outgoing;
                                }
                            }
                            else
                            {
                                queue = local_queue(dst->index);
                            }
                            auto size = data.size();
                            if (queue && queue->send(std::move(data)))
                            {
                                current.measured += size;
                            }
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
            if (connections < devices.size() + links.size() + 64)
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
    check(stream.selected_protocol() == (options.direct ? protocol2 : protocol));
    challenge nonce{};
    co_await pace::read_exact(stream, nonce);
    auto answer = proof(token, nonce, std::string(stream.selected_protocol()) + "/" + options.pool.to_string() + "/");
    co_await stream.write_all(answer);
    ip_address address;
    co_await pace::read_exact(stream, std::as_writable_bytes(std::span(address.bytes).first(4)));
    check(options.pool.contains(address) && address.bytes[3] >= first_host && address.bytes[3] < 255);
    co_return address;
}

pace::task<void> keepalive(outbox& outgoing, direct_paths* paths)
{
    for (;;)
    {
        co_await pace::sleep_for(paths ? 2s : 10s);
        if (paths)
        {
            outgoing.control(0, paths->report());
        }
        (void)outgoing.send(packet{});
    }
}

struct sender final : tun::packet_sink
{
    outbox outgoing;

    void on_packet(packet_view bytes) override
    {
        if (!bytes.empty() && bytes.size() <= mtu)
        {
            (void)outgoing.send(packet(bytes.begin(), bytes.end()));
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
    if (std::ranges::any_of(server.entries, [](auto& entry) { return entry.direct(); }))
    {
        server.socket.emplace(
            pace::this_context(),
            pace::udp::endpoint{options.endpoint.address, options.endpoint.port}
        );
    }
    pace::tcp::listener listener(pace::this_context(), options.endpoint);
    co_await pace::with_task_group(
        [&](pace::task_group& group) -> pace::task<void>
        {
            if (server.socket)
            {
                (void)group.spawn(server.observe());
            }
            (void)group.spawn(server.refresh());
            for (std::size_t i = 0; i < options.links.size(); ++i)
            {
                if (options.links[i].dial)
                {
                    (void)group.spawn(server.maintain_link(i));
                }
            }
            co_await server.accept_loop(listener, group);
        }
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
    for (const auto& peer : options.peer_routes)
    {
        config.routes.push_back({peer, 32});
    }
    auto device = tau::tun::device::create(config);
    if (!device)
    {
        throw std::system_error(device.error(), "vnet TUN create");
    }
    log::info("vnet: joined {} with address {} on {}", options.pool.to_string(), address.to_string(), device->name());
    tun::device_packet_io link(io, *device);
    sender local;
    std::unique_ptr<direct_paths> paths;
    if (options.direct)
    {
        paths = std::make_unique<direct_paths>(
            address,
            pace::udp::endpoint{options.endpoint.address, options.endpoint.port},
            stream.local_endpoint().address
        );
        (void)local.outgoing.send(paths->registration());
    }
    auto deliver = [&](packet_view data)
    {
        if (auto written = device->write(data); !written && written.error() != std::errc::operation_would_block)
        {
            throw std::system_error(written.error(), "vnet TUN write");
        }
    };
    co_await pace::with_task_group(
        [&](pace::task_group& group) -> pace::task<void>
        {
            if (paths)
            {
                (void)group.spawn(paths->receive(deliver));
                (void)group.spawn(paths->maintain());
            }
            (void)group.spawn(keepalive(local.outgoing, paths.get()));
            (void)group.spawn(local.run(link));
            (void)group.spawn(local.outgoing.run(stream, paths.get()));
            for (;;)
            {
                const auto data = co_await pace::with_deadline(pace::deadline::after(45s), receive(stream));
                if (data.empty())
                {
                    continue;
                }
                if (paths && data.front() < std::byte{16})
                {
                    co_await paths->update(data);
                    continue;
                }
                const auto ip = tau::tun::parse_ip(data);
                check(
                    ip && ip->destination == address && ip->source != address && !ip->fragment && ip->hop_limit
                    && ip->source.bytes[3] >= first_host && ip->source.bytes[3] < 255
                    && tau::tun::ip_header_size(ip->version) + ip->payload.size() == data.size()
                );
                if (options.pool.contains(ip->source) || options.peer_routes.contains(ip->source))
                {
                    deliver(data);
                }
            }
        }
    );
}
} // namespace tau::edge::services::vnet
