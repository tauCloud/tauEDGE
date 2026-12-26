#include <pace/http1/protocol.hpp>
#include <pace/runtime/ascii.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <deque>
#include <expected>
#include <fstream>
#include <map>
#include <ranges>
#include <span>
#include <stdexcept>

#include <edge/backend/json.hpp>
#include <edge/backend/signature.hpp>
#include <edge/core/detail/session_text.hpp>
#include <edge/core/inbound/tcp_inbound.hpp>
#include <edge/core/log.hpp>
#include <edge/node/management.hpp>
#include <edge/node/node.hpp>

namespace tau::edge::node
{
namespace admin
{
struct summary
{
    std::uint64_t generation;
    std::uint64_t published_revision;
    std::uint64_t applied_revision;
    std::uint64_t backend_revision;
    std::uint64_t last_report_seq;
    std::uint64_t billing_period;
    bool sync_ok;
    bool reporting_ok;
    session_counters totals;
};

struct connection
{
    std::uint64_t id;
    std::uint64_t connection_id;
    std::string inbound_tag;
    std::string user;
    std::string account_id;
    std::string device_id;
    std::uint64_t uplink_bytes;
    std::uint64_t downlink_bytes;
    bool cancel_requested;
};

struct listener
{
    std::string tag;
    std::string type;
    std::string network;
    std::string address;
    std::string state;
    std::uint64_t failures;
    std::int64_t last_failure_at;
};

} // namespace admin

namespace
{
std::string fresh_operation_id()
{
    std::array<std::byte, 32> random{};
    pace::crypto::random_bytes(random);
    return backend::hex(random);
}

struct receipt
{
    std::string id;
    std::string fingerprint;
    pace::http::response response;
};
} // namespace

struct management_keys
{
    pace::crypto::secret_buffer admin;
    pace::crypto::secret_buffer read_only;
    // A new listener or key generation starts with a fresh, unpredictable capability.
    // Only the current ID can execute. Eviction and restarts can never re-enable an old ID.
    std::string next = fresh_operation_id();
    std::deque<receipt> receipts{};
};

namespace
{
namespace http = pace::http;
using namespace std::chrono_literals;

enum class role
{
    admin,
    read_only
};

bool same_signing_key(const pace::crypto::secret_buffer& first, const pace::crypto::secret_buffer& second)
{
    // Long HMAC keys are hashed before use, so compare their signing capability.
    const auto probe = pace::as_bytes("tauEDGE management key separation");
    using pace::crypto::hash;
    return !first.empty() && !second.empty()
           && pace::crypto::constant_time_equal(
               pace::crypto::hmac(hash::sha256, first, probe),
               pace::crypto::hmac(hash::sha256, second, probe)
           );
}

pace::crypto::secret_buffer load_key(const std::string& path)
{
    std::ifstream file(path, std::ios::binary);
    pace::crypto::secret_buffer key(4097);
    file.read(reinterpret_cast<char*>(key.data()), key.size());
    auto token = pace::as_string_view(key).substr(0, static_cast<std::size_t>(file.gcount()));
    while (token.ends_with('\r') || token.ends_with('\n'))
    {
        token.remove_suffix(1);
    }
    if (!file.eof() || file.bad() || token.size() < 32 || token.find_first_of("\r\n\0", 0, 3) != std::string_view::npos)
    {
        throw std::invalid_argument(
            "management requires a readable single-line token of at least 32 bytes in a file up to 4096 bytes"
        );
    }
    key.resize(token.size());
    return key;
}

std::expected<management_keys, config::problem> load_keys(const config::management_config& settings)
{
    const char* field = "management.token_file";
    try
    {
        management_keys keys{load_key(settings.token_file), {}};
        if (settings.read_only_token_file)
        {
            field = "management.read_only_token_file";
            keys.read_only = load_key(*settings.read_only_token_file);
            if (same_signing_key(keys.admin, keys.read_only))
            {
                throw std::invalid_argument("management requires independent admin and read-only keys");
            }
        }
        return keys;
    }
    catch (const std::exception& error)
    {
        return std::unexpected(config::problem{field, error.what()});
    }
}

std::optional<std::uint64_t> number(std::string_view text)
{
    std::uint64_t value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size())
    {
        return {};
    }
    return value;
}

http::response json(const auto& value)
{
    auto body = glz::write<backend::json_options{}>(value);
    if (!body)
    {
        return http::text("encoding failed", 500);
    }
    return http::json(std::move(*body));
}

class management final : public tcp_inbound
{
public:
    management(
        pace::tcp::endpoint bind,
        std::shared_ptr<management_keys> keys,
        edge_node& node,
        config::config_source* source,
        session_handler& handler,
        bool require_id
    )
        : tcp_inbound(pace::this_context(), "management", std::move(bind), handler, 16)
        , keys_(std::move(keys))
        , node_(node)
        , source_(source)
        , require_id_(require_id)
    {
    }

private:
    std::optional<role> authenticate(const http::request& request)
    {
        using namespace std::chrono;
        if (request.form != http::target_form::origin || !request.trailers.empty())
        {
            return {};
        }
        for (const auto* required : {"X-Tau-Timestamp", "X-Tau-Nonce", "X-Tau-Signature"})
        {
            if (std::ranges::count_if(
                    request.headers,
                    [&](const auto& item) { return pace::ascii::iequals(item.name, required); }
                )
                != 1)
            {
                return {};
            }
        }
        const auto stamp = request.header("X-Tau-Timestamp");
        const auto nonce = request.header("X-Tau-Nonce");
        const auto signature = request.header("X-Tau-Signature");
        const auto parsed = number(stamp);
        const auto now =
            static_cast<std::uint64_t>(duration_cast<seconds>(system_clock::now().time_since_epoch()).count());
        if (!parsed || *parsed < now - 30 || *parsed > now + 30 || nonce.size() != 32
            || nonce.find_first_not_of("0123456789abcdef") != std::string_view::npos || signature.size() != 64)
        {
            return {};
        }
        const auto matches = [&](const auto& key)
        {
            const auto expected = backend::signature(key, request.method, request.target, stamp, nonce, request.body);
            return pace::crypto::constant_time_equal(pace::as_bytes(expected), pace::as_bytes(signature));
        };
        const bool admin = matches(keys_->admin);
        const bool reader = !keys_->read_only.empty() && matches(keys_->read_only);
        if (admin == reader)
        {
            return {};
        }
        // All handlers run on context zero. Reject replays across keys but reserve capacity for each role.
        auto& cache = admin ? admin_nonces_ : read_only_nonces_;
        const auto& other = admin ? read_only_nonces_ : admin_nonces_;
        if (const auto it = other.find(nonce); it != other.end() && it->second >= now)
        {
            return {};
        }
        std::erase_if(cache, [now](const auto& item) { return item.second < now; });
        if (cache.size() >= 4096 || !cache.emplace(std::string(nonce), *parsed + 30).second)
        {
            return {};
        }
        return admin ? role::admin : role::read_only;
    }

    http::response dispatch(const http::request& request)
    {
        const auto caller = authenticate(request);
        if (!caller)
        {
            return http::text("unauthorized", 401);
        }
        if (request.method == "GET")
        {
            if (request.target == "/api/v1/operations/next")
            {
                if (*caller != role::admin)
                {
                    return http::text("forbidden", 403);
                }
                return http::json(std::format("{{\"operation_id\":\"{}\"}}", keys_->next));
            }
            return read(request);
        }
        const std::string_view target = request.target;
        const auto query = target.find('?');
        const auto path = target.substr(0, query);
        std::string_view operation = "unknown";
        if (request.method == "POST" && path == "/api/v1/users/kick")
        {
            operation = "users.kick";
        }
        else if (request.method == "POST" && path == "/api/v1/config/reload")
        {
            operation = "config.reload";
        }
        else if (request.method == "DELETE" && path.starts_with("/api/v1/connections/"))
        {
            operation = "connections.delete";
        }
        const bool admin = *caller == role::admin;
        auto result =
            admin ? dispatch_write(request, operation, path, target.substr(path.size())) : http::text("forbidden", 403);
        // Always emit authenticated writes, even with a raised diagnostic logging threshold.
        log::write(
            log::level::info,
            std::format(
                "management audit operation={} role={} status={}",
                operation,
                admin ? "admin" : "read_only",
                result.status
            )
        );
        return result;
    }

    http::response dispatch_write(
        const http::request& request,
        std::string_view operation,
        std::string_view path,
        std::string_view query
    )
    {
        if (operation == "unknown")
        {
            return http::text("not found", 404);
        }
        if (query.empty() && !require_id_)
        {
            return write(request, operation, path);
        }
        constexpr std::string_view prefix = "?operation_id=";
        if (!query.starts_with(prefix))
        {
            return http::text("expected operation_id", 400);
        }
        const auto id = query.substr(prefix.size());
        if (id.size() != 64 || id.find_first_not_of("0123456789abcdef") != std::string_view::npos)
        {
            return http::text("invalid operation_id", 400);
        }

        // authenticate() already verified the full target including the ID, current
        // role and nonce. Exclude the nonce and timestamp from the retry identity.
        const auto fingerprint = backend::signature(keys_->admin, request.method, path, "", "", request.body);
        if (id != keys_->next)
        {
            const auto it = std::ranges::find(keys_->receipts, id, &receipt::id);
            if (it != keys_->receipts.end() && it->fingerprint == fingerprint)
            {
                return it->response;
            }
            return http::text("stale or conflicting operation_id", 409);
        }
        // Serialized on context zero. Consume before side effects, even on
        // rejection or exception. Losing the result can only produce a conflict.
        keys_->next = fresh_operation_id();
        auto response = write(request, operation, path);
        keys_->receipts.push_back({std::string(id), fingerprint, response});
        if (keys_->receipts.size() > 64)
        {
            keys_->receipts.pop_front();
        }
        return response;
    }

    http::response write(const http::request& request, std::string_view operation, std::string_view path)
    {
        auto& sessions = node_.sessions();
        if (operation == "users.kick")
        {
            std::map<std::string, std::string> fields;
            if (glz::read<backend::json_options{}>(fields, request.body) || !fields.contains("account_id")
                || fields.at("account_id").empty() || fields.size() != 1 + std::size_t(fields.contains("device_id"))
                || (fields.contains("device_id") && fields.at("device_id").empty()))
            {
                return http::text("invalid account or device", 400);
            }
            const auto count = sessions.cancel_account(fields.at("account_id"), fields["device_id"]);
            return http::json(std::format("{{\"cancelled\":{}}}", count));
        }
        if (!request.body.empty())
        {
            return http::text("unexpected body", 400);
        }
        if (operation == "config.reload")
        {
            if (!source_)
            {
                return http::text("no configuration source", 409);
            }
            const auto event = source_->reload();
            if (event.status == config::reload_status::rejected)
            {
                return http::text("configuration rejected", 422);
            }
            return http::json(std::format("{{\"published_revision\":{}}}", event.revision), 202);
        }
        if (operation == "connections.delete")
        {
            const auto id = number(path.substr(std::string_view("/api/v1/connections/").size()));
            if (!id || !*id)
            {
                return http::text("invalid session", 400);
            }
            return http::text("", sessions.cancel_session(*id) ? 204 : 404);
        }
        return http::text("not found", 404);
    }

    http::response read(const http::request& request)
    {
        constexpr std::string_view prefix = "/api/v1/";
        std::string_view target = request.target;
        if (!target.starts_with(prefix))
        {
            return http::text("not found", 404);
        }
        target.remove_prefix(prefix.size());
        if (!request.body.empty())
        {
            return http::text("unexpected body", 400);
        }
        auto& sessions = node_.sessions();
        if (target == "status")
        {
            const auto s = node_.status();
            return json(
                admin::summary{
                    s.generation,
                    s.published_revision,
                    s.applied_revision,
                    s.backend_revision,
                    s.last_report_seq,
                    sessions.billing_period(),
                    s.last_sync_error.empty(),
                    s.last_report_error.empty(),
                    sessions.totals()
                }
            );
        }
        if (target == "metrics")
        {
            const auto s = sessions.totals();
            const auto listeners = node_.listeners();
            auto reply = http::text(
                std::format(
                    "tauedge_active_sessions {}\ntauedge_sessions_total {}\ntauedge_uplink_bytes_total "
                    "{}\ntauedge_downlink_bytes_total {}\ntauedge_listeners {}\ntauedge_listeners_down "
                    "{}\ntauedge_listener_failures_total {}\n",
                    s.active,
                    s.sessions,
                    s.uplink_bytes,
                    s.downlink_bytes,
                    listeners.size(),
                    std::ranges::count(listeners, false, &listener_status::serving),
                    node_.listener_failures()
                )
                + node_.distribution_metrics()
            );
            reply.content_type = "text/plain; version=0.0.4; charset=utf-8";
            return reply;
        }
        std::optional<std::size_t> offset;
        std::optional<std::uint64_t> period;
        if (const auto pos = target.find('?'); pos != std::string_view::npos)
        {
            auto query = target.substr(pos + 1);
            target = target.substr(0, pos);
            for (;;)
            {
                const auto end = query.find('&');
                const auto field = query.substr(0, end);
                if (!offset && field.starts_with("offset="))
                {
                    const auto value = number(field.substr(7));
                    if (!value || !std::in_range<std::size_t>(*value))
                    {
                        return http::text("invalid offset", 400);
                    }
                    offset = static_cast<std::size_t>(*value);
                }
                else if (target == "stats/users" && !period && field.starts_with("period="))
                {
                    period = number(field.substr(7));
                    if (!period)
                    {
                        return http::text("invalid period", 400);
                    }
                }
                else
                {
                    return http::text("unexpected query parameter", 400);
                }
                if (end == std::string_view::npos)
                {
                    break;
                }
                query.remove_prefix(end + 1);
            }
        }
        constexpr std::size_t limit = 128;
        if (target == "connections")
        {
            const auto rows = sessions.active_page(offset.value_or(0), limit);
            session_page<admin::connection> page{rows.total, {}};
            for (const auto& row : rows.items)
            {
                const auto& m = row.meta;
                page.items.push_back(
                    {m.id,
                     m.connection_id,
                     m.inbound_tag,
                     m.user,
                     m.account_id,
                     m.device_id,
                     row.uplink_bytes,
                     row.downlink_bytes,
                     row.cancel_requested}
                );
            }
            return json(page);
        }
        if (target == "listeners")
        {
            const auto rows = node_.listeners();
            session_page<admin::listener> page{rows.size(), {}};
            for (const auto& row :
                 rows | std::views::drop(std::min(offset.value_or(0), rows.size())) | std::views::take(limit))
            {
                page.items.push_back(
                    {row.tag,
                     row.type,
                     row.udp ? "udp" : "tcp",
                     detail::format_target(row.address),
                     row.serving ? "serving" : "restarting",
                     row.failures,
                     row.failed_at.time_since_epoch().count()}
                );
            }
            return json(page);
        }
        if (target == "stats/users")
        {
            return json(sessions.traffic_page(offset.value_or(0), limit, period));
        }
        return http::text("not found", 404);
    }

    pace::task<void> handle_connection(pace::tcp::stream client) override
    {
        pace::http1::server_options options;
        options.bounds.max_header_bytes = 8192;
        options.bounds.max_body_bytes = 4096;
        options.bounds.max_requests_per_connection = 1;
        options.header_timeout = 5s;
        options.request_timeout = 5s;
        options.send_timeout = 5s;
        co_await pace::http1::serve_connection(
            std::move(client),
            [this](const http::request& request)
            {
                auto response = dispatch(request);
                response.headers.push_back({"Cache-Control", "no-store"});
                response.close = true;
                return response;
            },
            options
        );
    }

    std::shared_ptr<management_keys> keys_;
    edge_node& node_;
    config::config_source* source_;
    bool require_id_;
    std::map<std::string, std::uint64_t, std::less<>> admin_nonces_, read_only_nonces_;
};

pace::task<void> serve(std::unique_ptr<management> listener)
{
    co_await listener->run();
}
} // namespace

std::optional<config::problem> check_management(const config::management_config& settings)
{
    if (auto keys = load_keys(settings); !keys)
    {
        return std::move(keys.error());
    }
    return {};
}

std::function<void()> prepare_management_rotation(
    const config::management_config& settings,
    const std::shared_ptr<management_keys>& active
)
{
    auto fresh = load_keys(settings);
    if (!fresh)
    {
        throw std::invalid_argument(fresh.error().path + ": " + fresh.error().message);
    }
    if (pace::crypto::constant_time_equal(fresh->admin, active->admin)
        && pace::crypto::constant_time_equal(fresh->read_only, active->read_only))
    {
        return {};
    }
    if (same_signing_key(fresh->admin, active->read_only) || same_signing_key(fresh->read_only, active->admin))
    {
        throw std::invalid_argument("management: a live signing key cannot change roles during rotation");
    }
    return [active, next = std::move(*fresh)]() mutable noexcept
    {
        // Keep both nonce caches on the listener through all rotations, including a rollback.
        *active = std::move(next);
    };
}

std::shared_ptr<management_keys> start_management(
    const config::management_config& settings,
    edge_node& node,
    config::config_source* source,
    session_handler& handler,
    pace::task_group& tasks
)
{
    const auto bind = config::parse_listen(settings.listen).value();
    auto keys = load_keys(settings);
    if (!keys)
    {
        throw std::invalid_argument(keys.error().path + ": " + keys.error().message);
    }
    auto active = std::make_shared<management_keys>(std::move(*keys));
    auto listener = std::make_unique<management>(
        pace::tcp::endpoint{bind.host, bind.port},
        active,
        node,
        source,
        handler,
        settings.require_operation_id
    );
    log::info("management listening on {} port {}", bind.host, listener->local_endpoint().port);
    (void)tasks.spawn(serve(std::move(listener)));
    return active;
}
} // namespace tau::edge::node
