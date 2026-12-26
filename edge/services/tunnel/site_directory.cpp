#include <pace/net/stream_io.hpp>
#include <pace/runtime/operation.hpp>

#include <algorithm>
#include <array>
#include <stdexcept>

#include <edge/core/detail/publishing.hpp>
#include <edge/services/tunnel/site_directory.hpp>
#include <glaze/json.hpp>

namespace tau::edge::services::tunnel
{
namespace
{
using namespace std::chrono;
using wire = pace::tls::stream;

bool label(std::string_view text)
{
    return !text.empty() && text.size() <= 128
           && std::ranges::none_of(text, [](unsigned char c) { return c < 32 || c == 127; });
}

void check(bool valid)
{
    if (!valid)
    {
        throw std::system_error(std::make_error_code(std::errc::protocol_error), "invalid site announcement");
    }
}

bool normalize(publication& value)
{
    if (!value.revision || !value.site_version || value.load_percent > 100 || value.objects.size() > 128
        || value.lease_seconds < 3 || value.lease_seconds > 300)
    {
        return false;
    }
    std::ranges::sort(value.objects, {}, &object_revision::path);
    std::string_view previous;
    std::size_t total = 0;
    for (const auto& item : value.objects)
    {
        const auto path = detail::canonical_route_path(item.path);
        total += item.path.size();
        if (!item.version || !path || *path != item.path || previous == item.path || item.path.size() > 1024
            || total > 16384)
        {
            return false;
        }
        previous = item.path;
    }
    return true;
}

std::uint64_t watermark(const publication& snapshot, std::string_view path)
{
    auto it = std::ranges::lower_bound(snapshot.objects, path, {}, &object_revision::path);
    return it != snapshot.objects.end() && it->path == path ? it->version : 0;
}

pace::task<void> tick(wire& stream, bool send)
{
    std::array marker{std::byte{1}};
    if (send)
    {
        co_await stream.write_all(marker);
    }
    else
    {
        co_await pace::read_exact(stream, marker);
        check(marker.front() == std::byte{1});
    }
}

pace::task<publication> read_snapshot(wire& stream)
{
    std::array<std::byte, 2> bytes{};
    co_await pace::read_exact(stream, bytes);
    const auto size = std::to_integer<unsigned>(bytes[0]) * 256 + std::to_integer<unsigned>(bytes[1]);
    check(size > 0);
    std::string data(size, '\0');
    co_await pace::read_exact(stream, std::as_writable_bytes(std::span(data)));
    publication value;
    check(!glz::read<glz::opts{.error_on_missing_keys = true}>(value, data));
    co_return value;
}
} // namespace

site_directory::site_directory(const site_grant& options, const std::string& local, bool receiving)
    : grant(options)
    , node(local)
    , server(receiving)
    , entry_({grant.site}, seconds(grant.lease_seconds))
{
    if (!label(node) || !label(grant.peer) || node == grant.peer || !label(grant.account) || !label(grant.site)
        || (!grant.region.empty() && !label(grant.region)) || grant.lease_seconds < 3 || grant.lease_seconds > 300
        || grant.priority > 65535 || !grant.max_inflight || grant.max_inflight > 4096 || !grant.bandwidth_mbps
        || grant.bandwidth_mbps > 1000000)
    {
        throw std::invalid_argument("invalid directory identity, lease, priority or capacity");
    }
    if (server)
    {
        if (grant.revision != 1 || grant.site_version != 1 || grant.objects || grant.withdrawn || grant.load_percent)
        {
            throw std::invalid_argument("only the publishing client sets directory versions, load and withdrawal");
        }
    }
    else
    {
        latest_ = {
            grant.revision,
            grant.site_version,
            grant.load_percent,
            grant.lease_seconds,
            grant.withdrawn,
            grant.objects.value_or(std::vector<object_revision>{})
        };
        if (!normalize(latest_) || grant.priority != 100 || !grant.region.empty() || grant.bandwidth_mbps != 1000
            || grant.max_inflight != 64)
        {
            throw std::invalid_argument("invalid publication or server-only scheduling options");
        }
    }
}

std::string site_directory::binding() const
{
    // The allowed node pair, account and service are all configured independently at both ends.
    return (server ? node : grant.peer) + "\n" + (server ? grant.peer : node) + "\n" + grant.account + "\n"
           + grant.site;
}

void site_directory::inherit_versions(const site_directory& previous)
{
    if (server && previous.server && binding() == previous.binding())
    {
        latest_ = previous.latest_;
    }
}

bool site_directory::accept(publication value)
{
    if (!normalize(value) || value.revision < latest_.revision || value.site_version < latest_.site_version
        || (value.revision == latest_.revision && latest_ != value))
    {
        return false;
    }
    // A site bump lets the publisher compact its set of object versions. An omission at
    // the same site version must never make an older cache entry reachable again.
    if (value.site_version == latest_.site_version)
    {
        for (const auto& prior : latest_.objects)
        {
            if (watermark(value, prior.path) < prior.version)
            {
                return false;
            }
        }
    }
    std::set<std::string> claims;
    if (!value.withdrawn)
    {
        claims.insert(grant.site);
    }
    if (!entry_.announce(value.revision, std::move(claims), seconds(value.lease_seconds)))
    {
        return false;
    }
    latest_ = std::move(value);
    return true;
}

bool site_directory::live() const
{
    return entry_.contains(grant.site);
}

std::uint64_t site_directory::version(std::string_view path) const
{
    return watermark(latest_, path);
}

origin_status site_directory::status() const
{
    return {
        grant.peer,
        grant.account,
        grant.site,
        grant.region,
        live(),
        latest_.revision,
        latest_.site_version,
        latency_,
        grant.priority,
        grant.bandwidth_mbps,
        latest_.load_percent,
        pending_,
        grant.max_inflight,
        steady_clock::now() < cooldown_ ? failures_ : 0
    };
}

bool site_directory::start_request() noexcept
{
    if (!live() || pending_ >= grant.max_inflight || latest_.load_percent >= 100 || steady_clock::now() < cooldown_)
    {
        return false;
    }
    ++pending_;
    return true;
}

void site_directory::finish_request(std::uint64_t us, bool success) noexcept
{
    if (!pending_)
    {
        return;
    }
    --pending_;
    latency_ = latency_ ? (7 * latency_ + us) / 8 : us;
    failures_ = success ? 0 : std::min(failures_ + 1, 5u);
    cooldown_ = failures_ >= 3 ? steady_clock::now() + seconds(failures_ - 2) : steady_clock::time_point{};
}

std::shared_ptr<pace::cancellation_source> site_directory::attach(std::uint64_t revision) const
{
    return live() && entry_.revision() == revision ? work_ : nullptr;
}

void site_directory::revoke() noexcept
{
    entry_.disconnect();
    if (auto active = std::exchange(work_, {}))
    {
        active->request_cancellation();
    }
}

pace::task<void> site_directory::publish(wire& stream)
{
    struct guard
    {
        bool& active;

        ~guard()
        {
            active = false;
        }
    } cleanup{advertising_};

    const auto data = glz::write_json(latest_);
    check(data && data->size() <= 65535);
    std::array length{std::byte(data->size() >> 8), std::byte(data->size() & 255)};
    auto expires = pace::deadline::after(seconds(grant.lease_seconds));
    co_await pace::with_deadline(expires, stream.write_all(length));
    co_await pace::with_deadline(expires, stream.write_all(pace::as_bytes(*data)));
    for (;;)
    {
        co_await pace::with_deadline(expires, tick(stream, false));
        advertising_ = true;
        co_await pace::sleep_for(seconds(grant.lease_seconds / 3));
        expires = pace::deadline::after(seconds(grant.lease_seconds));
        co_await pace::with_deadline(expires, tick(stream, true));
    }
}

pace::task<void> site_directory::receive(wire& stream)
{
    auto snapshot = co_await pace::with_deadline(pace::deadline::after(5s), read_snapshot(stream));
    // One control owner. Superseded transports cannot renew or detach a newer publication.
    check(!work_ && accept(std::move(snapshot)));
    work_ = std::make_shared<pace::cancellation_source>();

    struct guard
    {
        site_directory& owner;

        ~guard()
        {
            owner.revoke();
        }
    } cleanup{*this};

    for (;;)
    {
        const auto expires = pace::deadline::after(seconds(latest_.lease_seconds));
        co_await pace::with_deadline(expires, tick(stream, true));
        co_await pace::with_deadline(expires, tick(stream, false));
        check(accept(latest_));
    }
}
} // namespace tau::edge::services::tunnel
