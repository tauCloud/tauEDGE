#include <pace/crypto/primitives.hpp>
#include <pace/net/buffer.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <set>
#include <stdexcept>
#include <tuple>

#include <edge/core/detail/local_file.hpp>
#include <edge/core/detail/publishing.hpp>
#include <edge/services/gateway/directory.hpp>
#include <glaze/json.hpp>

namespace tau::edge::services::gateway
{
namespace directory_wire
{
using namespace std::chrono;
using detail::files::local_file;

// tauport/site-directory/v1. Keep the wire schema local so the gateway does
// not need PORT's headers, tunnel token or native registration protocol.
struct status
{
    std::string peer, account, site, region;
    bool live = false;
    std::uint64_t revision = 0, site_version = 0, latency_us = 0;
    unsigned priority = 0, bandwidth_mbps = 0, load_percent = 0;
    unsigned pending = 0, max_inflight = 0, failures = 0;
};

struct object
{
    std::string path;
    std::uint64_t version = 0;
};

struct snapshot
{
    std::string node, tag, target;
    std::int64_t issued_ms = 0;
    std::string epoch;
    bool available = false;
    status origin;
    std::vector<object> objects;

    std::uint64_t version(std::string_view path) const
    {
        auto it = std::ranges::find(objects, path, &object::path);
        return it == objects.end() ? 0 : it->version;
    }

    bool valid(const origin_grant& grant, const snapshot& prior) const
    {
        if (node != grant.node || tag != grant.tag || target != grant.target_text || origin.peer != grant.peer
            || origin.account != grant.account || origin.site != grant.site || epoch.size() != 32
            || epoch.find_first_not_of("0123456789abcdef") != std::string::npos || objects.size() > 128
            || !origin.max_inflight || !origin.bandwidth_mbps || origin.load_percent > 100
            || (origin.live && (!origin.revision || !origin.site_version)) || (available && !origin.live))
        {
            return false;
        }
        std::set<std::string_view> paths;
        std::size_t total = 0;
        for (const auto& item : objects)
        {
            total += item.path.size();
            if (!item.version || item.path.size() > 1024 || total > 16384
                || detail::canonical_route_path(item.path) != item.path || !paths.insert(item.path).second)
            {
                return false;
            }
        }
        if (epoch != prior.epoch)
        {
            return true;
        }
        if (origin.revision < prior.origin.revision || origin.site_version < prior.origin.site_version)
        {
            return false;
        }
        return origin.site_version != prior.origin.site_version
               || std::ranges::all_of(
                   prior.objects,
                   [&](const object& item) { return version(item.path) >= item.version; }
               );
    }
};

bool authenticated(std::string_view frame, std::span<const std::byte> key)
{
    if (frame.size() <= 65 || frame[64] != '\n')
    {
        return false;
    }
    std::string message = "tauport/site-directory/v1\n";
    message.append(frame.substr(65));
    const auto digest = pace::crypto::hmac(pace::crypto::hash::sha256, key, pace::as_bytes(message));
    constexpr std::string_view digits = "0123456789abcdef";
    std::string hex;
    hex.reserve(64);
    for (auto byte : digest)
    {
        auto value = std::to_integer<unsigned>(byte);
        hex.push_back(digits[value >> 4]);
        hex.push_back(digits[value & 15]);
    }
    return pace::crypto::constant_time_equal(pace::as_bytes(hex), pace::as_bytes(frame).first(64));
}

// Cache and connection scopes are local. Never reuse a previous publisher's
// scope even if a restarted origin announces the same content version.
std::atomic<std::uint64_t> next_scope{1};
} // namespace directory_wire

using namespace directory_wire;

struct directory_entry::state
{
    origin_grant grant;
    pace::crypto::secret_buffer key;
    snapshot last;
    std::string frame;
    steady_clock::time_point poll{}, expiry{}, cooldown{};
    bool valid = false;
    std::uint64_t scope = 0, latency = 0;
    unsigned pending = 0, failures = 0;
    std::shared_ptr<const void> registration;

    explicit state(origin_grant value)
        : grant(std::move(value))
    {
        auto text = local_file(grant.key_file, local_file::mode::reader, "origin key").read(8192);
        while (!text.empty() && (text.back() == '\r' || text.back() == '\n'))
        {
            text.pop_back();
        }
        if (text.size() < 32 || text.size() > 128 || text.find_first_of("\r\n\0", 0, 3) != std::string::npos)
        {
            throw std::invalid_argument("expected a 32 to 128 byte origin key");
        }
        key = pace::crypto::secret_buffer(text.size());
        std::ranges::copy(pace::as_bytes(text), key.begin());
    }

    bool update(steady_clock::time_point now)
    {
        auto bytes = local_file(grant.file, local_file::mode::reader, "origin snapshot").read(65536);
        if (bytes == frame)
        {
            return now < expiry;
        }
        if (!authenticated(bytes, key))
        {
            return false;
        }
        snapshot next;
        constexpr auto lifetime = 2500ms;
        const auto wall = duration_cast<milliseconds>(system_clock::now().time_since_epoch());
        if (glz::read<glz::opts{.error_on_missing_keys = true}>(next, std::string_view(bytes).substr(65))
            || next.issued_ms <= last.issued_ms || milliseconds(next.issued_ms) > wall + 250ms
            || milliseconds(next.issued_ms) <= wall - lifetime || !next.valid(grant, last))
        {
            return false;
        }
        if (next.epoch != last.epoch || next.origin.live != last.origin.live || now >= expiry)
        {
            registration = std::make_shared<int>(0);
            pending = failures = 0;
            latency = 0;
            cooldown = {};
            scope = next_scope.fetch_add(1, std::memory_order_relaxed);
        }
        else if (next.origin.site_version != last.origin.site_version)
        {
            scope = next_scope.fetch_add(1, std::memory_order_relaxed);
        }
        expiry = now + std::min(lifetime, milliseconds(next.issued_ms) - wall + lifetime);
        frame = std::move(bytes);
        last = std::move(next);
        return true;
    }

    bool refresh()
    {
        const auto now = steady_clock::now();
        if (now >= poll)
        {
            poll = now + 25ms;
            try
            {
                valid = update(now);
            }
            catch (const std::exception&)
            {
                valid = false;
            }
        }
        return valid && now < expiry && last.origin.live;
    }

    bool ready()
    {
        const auto& health = last.origin;
        return refresh() && last.available && !health.failures && health.load_percent < 100
               && health.pending < health.max_inflight && pending < health.max_inflight - health.pending
               && steady_clock::now() >= cooldown;
    }
};

directory_entry::directory_entry(origin_grant grant)
    : state_(std::make_shared<state>(std::move(grant)))
{
}

const origin_grant& directory_entry::grant() const
{
    return state_->grant;
}

void directory_entry::inherit(const directory_entry& previous) noexcept
{
    if (grant() == previous.grant() && pace::crypto::constant_time_equal(state_->key, previous.state_->key))
    {
        state_ = previous.state_;
        state_->poll = {};
    }
}

void directory_entry::retire() noexcept
{
    active_ = false;
}

std::optional<http_origin> directory_entry::select(
    std::span<const pointer> candidates,
    std::string_view path,
    std::string_view region
)
{
    std::optional<http_origin> selected;
    std::tuple<unsigned, bool, std::uint64_t> best{};
    for (auto& entry : candidates)
    {
        auto& item = *entry->state_;
        if (!entry->active_ || !item.ready())
        {
            continue;
        }
        const auto& health = item.last.origin;
        const auto cost = health.load_percent * 10000ULL
                          + (health.pending + item.pending) * 500000ULL / health.max_inflight
                          + std::min<std::uint64_t>(item.latency ? item.latency : health.latency_us, 250000)
                          + 1000000ULL / health.bandwidth_mbps;
        const auto score = std::tuple{health.priority, !region.empty() && region != health.region, cost};
        if (!selected || score < best)
        {
            best = score;
            selected =
                http_origin{item.grant.address, item.grant.tag, item.scope, item.last.version(path), item.registration};
        }
    }
    return selected;
}

bool directory_entry::current(const http_origin& origin, std::string_view path)
{
    return active_ && state_->refresh() && state_->registration == origin.registration
           && state_->scope == origin.site_version && state_->last.version(path) == origin.object_version;
}

bool directory_entry::start(const http_origin& origin)
{
    if (!active_ || !state_->ready() || state_->registration != origin.registration
        || state_->scope != origin.site_version)
    {
        return false;
    }
    ++state_->pending;
    return true;
}

void directory_entry::finish(const http_origin& origin, std::uint64_t us, bool success) noexcept
{
    auto& item = *state_;
    if (origin.registration != item.registration || !item.pending)
    {
        return;
    }
    --item.pending;
    item.latency = item.latency ? (7 * item.latency + us) / 8 : us;
    item.failures = success ? 0 : std::min(item.failures + 1, 5u);
    item.cooldown = item.failures >= 3 ? steady_clock::now() + seconds(item.failures - 2) : steady_clock::time_point{};
}
} // namespace tau::edge::services::gateway
