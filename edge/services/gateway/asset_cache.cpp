#include <pace/runtime/ascii.hpp>

#include <algorithm>
#include <charconv>
#include <ctime>
#include <format>
#include <iomanip>
#include <locale>
#include <ranges>
#include <sstream>

#include <edge/services/gateway/asset_cache.hpp>
#include <edge/services/gateway/reverse_proxy.hpp>

namespace tau::edge::services::gateway
{
namespace
{
using namespace std::chrono;
using pace::ascii::iequals;

// A deliberately small subset for static origins. Reject ambiguous freshness, private content,
// variants, upstream caches and partial responses instead of trying to revalidate them.
seconds public_lifetime(const pace::http::response& response, seconds& age)
{
    if (response.status != 200 || response.close || !response.trailers.empty())
    {
        return {};
    }
    bool control = false, date = false, shared = false;
    seconds lifetime{};
    for (const auto& field : response.headers)
    {
        const auto name = pace::ascii::to_lower(field.name);
        if (name == "set-cookie" || name == "vary" || name == "content-range" || name == "pragma"
            || name == "content-encoding" || name == "age" || name == "trailer" || name == "www-authenticate")
        {
            return {};
        }
        if (name == "date")
        {
            if (date)
            {
                return {};
            }
            date = true;
            std::istringstream input(field.value);
            input.imbue(std::locale::classic());
            std::tm tm{};
            input >> std::get_time(&tm, "%a, %d %b %Y %H:%M:%S GMT");
            if (input.fail() || input.peek() != std::char_traits<char>::eof())
            {
                return {};
            }
#ifdef _WIN32
            const auto timestamp = _mkgmtime(&tm);
#else
            const auto timestamp = timegm(&tm);
#endif
            if (timestamp < 0)
            {
                return {};
            }
            age = seconds(std::max<std::time_t>(0, std::time(nullptr) - timestamp));
        }
        if (name != "cache-control")
        {
            continue;
        }
        if (control)
        {
            return {};
        }
        control = true;
        const auto value = pace::ascii::to_lower(field.value);
        for (auto part : std::views::split(value, ','))
        {
            std::string_view token(part.begin(), part.end());
            const auto begin = token.find_first_not_of(" \t");
            if (begin == token.npos)
            {
                return {};
            }
            token = token.substr(begin, token.find_last_not_of(" \t") - begin + 1);
            if (token == "public" && !shared)
            {
                shared = true;
                continue;
            }
            if (lifetime.count() || !token.starts_with("max-age="))
            {
                return {};
            }
            token.remove_prefix(8);
            unsigned n{};
            const auto [end, ec] = std::from_chars(token.data(), token.data() + token.size(), n);
            if (ec != std::errc{} || end != token.data() + token.size() || !n || n > 31536000)
            {
                return {};
            }
            lifetime = seconds(n);
        }
    }
    return shared ? lifetime : seconds{};
}
} // namespace

asset_cache::asset_cache(std::size_t budget, std::size_t object_limit, seconds ttl)
    : entries_({.max_bytes = budget, .max_object_bytes = object_limit, .ttl = ttl, .shards = 1})
    , object_limit_(object_limit)
    , fill_budget_(budget)
    , ttl_(ttl)
{
}

pace::gateway::cache_statistics asset_cache::storage() const
{
    return entries_.statistics();
}

asset_exchange::asset_exchange(asset_cache& cache, site_statistics& counters)
    : cache_(cache)
    , counters_(counters)
{
}

asset_exchange::~asset_exchange()
{
    if (reserved_)
    {
        cache_.filling_.erase(key_);
        cache_.fill_budget_ += reserved_;
    }
}

bool asset_exchange::eligible(const pace::http::request& request)
{
    if (request.method != "GET" || request.target.contains('?') || request.target.size() > 4096 || request.chunked
        || !request.body.empty() || !request.trailers.empty() || request.early_data)
    {
        return false;
    }
    return std::ranges::all_of(
        request.headers,
        [](const auto& field)
        {
            const auto& n = field.name;
            return iequals(n, "host") || iequals(n, "user-agent") || iequals(n, "accept")
                   || iequals(n, "accept-encoding") || iequals(n, "accept-language")
                   || (iequals(n, "content-length") && field.value == "0")
                   || (iequals(n, "connection")
                       && (iequals(field.value, "keep-alive") || iequals(field.value, "close")));
        }
    );
}

std::optional<pace::http::response> asset_exchange::lookup(
    const http_scope& scope,
    const session_meta& session,
    const std::optional<http_origin>& origin,
    const pace::http::request& request
)
{
    key_ = std::format(
        "{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
        scope.generation,
        scope.outbound_tag.size(),
        scope.outbound_tag,
        session.registered_origin.size(),
        session.registered_origin,
        session.destination.port,
        origin ? origin->site_version : 0,
        origin ? origin->object_version : 0,
        request.header("host"),
        request.target
    );
    // Avoid context-local cache copies retaining old route budgets across reloads.
    if (auto hit = cache_.entries_.get(key_))
    {
        // Entries are local snapshots with an Age written only by commit().
        auto response = *hit->response;
        const auto stored = response.header("age");
        unsigned age{};
        std::from_chars(stored.data(), stored.data() + stored.size(), age);
        response.headers.erase_if([](const auto& field) { return iequals(field.name, "age"); });
        response.headers.push_back({"Age", std::to_string(age + hit->age.count())});
        ++counters_.cache_hits;
        key_.clear();
        return response;
    }
    ++counters_.cache_misses;
    // Reserve at the miss, before dialing. A slower first response must not race another writer
    // to the same key, and abandoned requests release reservations via the exchange destructor.
    if (cache_.fill_budget_ < cache_.object_limit_ || !cache_.filling_.insert(key_).second)
    {
        ++counters_.fill_skips;
        key_.clear();
        return {};
    }
    reserved_ = cache_.object_limit_;
    cache_.fill_budget_ -= reserved_;
    started_ = steady_clock::now();
    return {};
}

pace::http::body_writer asset_exchange::observe(pace::http::body_writer& output)
{
    using namespace pace::http;
    return pace::http::detail::body_access::writer(
        [this, &output](response head, std::optional<std::size_t> length)
        {
            if (!key_.empty() && length.value_or(0) <= cache_.object_limit_)
            {
                lifetime_ = std::min(cache_.ttl_, public_lifetime(head, age_));
                if (lifetime_ > age_)
                {
                    snapshot_ = head;
                    // PACE charges string capacity. Geometric growth across streaming chunks
                    // can otherwise evict (or reject) an object that fits the configured budget.
                    if (length)
                    {
                        snapshot_->body.reserve(*length);
                    }
                }
            }
            return output.start(std::move(head), length);
        },
        [this, &output](std::string_view bytes)
        {
            if (snapshot_)
            {
                if (bytes.size() > cache_.object_limit_ - snapshot_->body.size())
                {
                    snapshot_.reset();
                }
                else
                {
                    snapshot_->body.append(bytes);
                }
            }
            return output.write(bytes);
        },
        nullptr,
        [this, &output](header_map trailers)
        {
            complete_ = trailers.empty();
            return output.finish(std::move(trailers));
        },
        [&output](const response& head) { return output.inform(head); }
    );
}

void asset_exchange::commit(bool current)
{
    if (!snapshot_ || !complete_)
    {
        return;
    }
    age_ += duration_cast<seconds>(steady_clock::now() - started_);
    if (!current || age_ >= lifetime_)
    {
        ++counters_.stale_fills;
        return;
    }
    snapshot_->headers.push_back({"Age", std::to_string(age_.count())});
    if (snapshot_->body.capacity() > cache_.object_limit_)
    {
        snapshot_->body.shrink_to_fit();
    }
    cache_.entries_.put(key_, std::move(*snapshot_), lifetime_ - age_);
}
} // namespace tau::edge::services::gateway
