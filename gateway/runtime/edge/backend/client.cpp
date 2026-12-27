#include <pace/crypto/primitives.hpp>
#include <pace/net/buffer.hpp>
#include <pace/runtime/on.hpp>

#include <algorithm>
#include <array>
#include <format>
#include <fstream>
#include <span>
#include <stdexcept>
#include <thread>
#include <utility>

#include <edge/backend/client.hpp>
#include <edge/backend/json.hpp>
#include <edge/backend/ledger.hpp>
#include <edge/backend/transport.hpp>
#include <edge/core/version.hpp>

namespace tau::edge::backend
{
namespace wire
{
struct listener
{
    std::string tag;
    std::string type;
    std::string listen;
};

struct registration
{
    std::string node;
    std::string version;
    std::uint64_t revision;
    std::vector<std::string> services;
    std::vector<listener> listeners;
};

struct receipt
{
    std::uint64_t seq = 0;
};
} // namespace wire

namespace
{
namespace crypto = pace::crypto;

std::string read_value(const std::string& path, std::size_t maximum, std::string_view field)
{
    std::ifstream file(path, std::ios::binary);
    std::string data(maximum + 1, '\0');
    file.read(data.data(), static_cast<std::streamsize>(data.size()));
    const auto size = static_cast<std::size_t>(file.gcount());
    if (!file.eof() || file.bad() || size == 0 || size > maximum)
    {
        throw std::invalid_argument(std::format("backend.{} is unreadable, empty or too large", field));
    }
    data.resize(size);
    return data;
}

std::string read_token(const config::backend_config& settings)
{
    auto token = read_value(settings.token_file, 4096, "token_file");
    while (!token.empty() && (token.back() == '\n' || token.back() == '\r'))
    {
        token.pop_back();
    }
    if (token.empty() || token.find_first_of("\r\n\0", 0, 3) != std::string::npos)
    {
        throw std::invalid_argument("backend.token_file must contain a single nonempty token");
    }
    return token;
}

std::string read_ca(const config::backend_config& settings)
{
    return settings.ca_file ? read_value(*settings.ca_file, 1024 * 1024, "ca_file") : std::string{};
}

template <typename T>
std::string encode(const T& value)
{
    auto json = glz::write<json_options{}>(value);
    if (!json)
    {
        throw std::runtime_error("cannot encode backend message");
    }
    return std::move(*json);
}

void check_success(int status)
{
    if (status < 200 || status >= 300)
    {
        throw std::runtime_error(std::format("backend returned HTTP {}", status));
    }
}

std::string etag(std::uint64_t revision)
{
    return std::format("\"{}\"", revision);
}

struct policy_cipher
{
    policy_cipher(const config::edge_config& local, std::string_view token)
        : key(crypto::hmac(crypto::hash::sha256, pace::as_bytes(token), pace::as_bytes("tauedge/policy-cache/v1")))
        , aad(local.node.id + "\n" + local.backend->url)
    {
    }

    // A different node, backend URL or token cannot load this cache. Only ciphertext reaches disk.
    std::string seal(const policy& document) const
    {
        auto json = encode(document);
        using crypto::aead;
        std::string bytes(aead::nonce_size, '\0');
        bytes += json;
        bytes.resize(bytes.size() + aead::tag_size);
        auto packet = std::as_writable_bytes(std::span(bytes));
        auto nonce = packet.first<aead::nonce_size>();
        crypto::random_bytes(nonce);
        aead cipher(crypto::cipher::aes_256_gcm, crypto::direction::encrypt, key);
        cipher.seal(nonce, pace::as_bytes(aad), packet.subspan(nonce.size()));
        return bytes;
    }

    policy open(std::string bytes, const std::vector<std::string>& managed) const
    {
        using crypto::aead;
        auto packet = std::as_writable_bytes(std::span(bytes));
        aead cipher(crypto::cipher::aes_256_gcm, crypto::direction::decrypt, key);
        if (packet.size() <= aead::nonce_size + aead::tag_size
            || !cipher.open(packet.first<aead::nonce_size>(), pace::as_bytes(aad), packet.subspan(aead::nonce_size)))
        {
            throw std::runtime_error("cannot authenticate the cached backend policy");
        }
        return parse_policy(
            std::string_view(bytes).substr(aead::nonce_size, bytes.size() - aead::nonce_size - aead::tag_size),
            managed
        );
    }

    crypto::secret_buffer key;
    std::string aad;
};
} // namespace

migration_result migrate_backend(
    const config::edge_config& current,
    const config::edge_config& next,
    std::optional<std::uint64_t> expected_seq,
    bool preview
)
{
    if (!current.accounting || !current.backend || !current.backend->enabled || !next.backend || !next.backend->enabled)
    {
        throw std::invalid_argument("migration requires accounting and enabled backends");
    }
    auto allowed = current;
    allowed.backend->url = next.backend->url;
    allowed.backend->token_file = next.backend->token_file;
    allowed.backend->ca_file = next.backend->ca_file;
    if (allowed != next)
    {
        throw std::invalid_argument("migration may only change backend.url, token_file and ca_file");
    }
    const auto old_token = read_token(*current.backend);
    const auto new_token = read_token(*next.backend);
    if (current.backend->url == next.backend->url && old_token == new_token)
    {
        throw std::invalid_argument("migration requires a new token or URL");
    }
    validate_base_url(next.backend->url);
    (void)transport(next.backend->url, new_token, read_ca(*next.backend));
    return ledger::rebind(
        current.accounting->state_file,
        current.node.id,
        current.backend->url,
        next.backend->url,
        expected_seq,
        preview,
        [&](std::string bytes)
        {
            const auto document = policy_cipher(current, old_token).open(std::move(bytes), current.backend->managed);
            (void)overlay(next, document);
            return policy_cipher(next, new_token).seal(document);
        }
    );
}

void check_settings(const config::backend_config& settings)
{
    validate_base_url(settings.url);
    (void)transport(settings.url, read_token(settings), read_ca(settings));
}

struct client::impl
{
    explicit impl(const config::edge_config& local)
        : journal(
              local.accounting.value().state_file,
              local.node.id,
              local.backend && local.backend->enabled ? std::string_view(local.backend->url) : std::string_view{}
          )
        , period(local.accounting->billing_period)
        , prefix("/edge/" + local.node.id)
    {
        if (local.backend && local.backend->enabled)
        {
            const auto& settings = *local.backend;
            managed = settings.managed;
            auto token = read_token(settings);
            cipher.emplace(local, token);
            http.emplace(settings.url, std::move(token), read_ca(settings));
        }
        // Android NDK r28's libc++ lacks jthread. Start last, after all fallible
        // setup, so a constructor failure never destroys a joinable thread.
        worker = std::thread([this] { storage.run(); });
    }

    ~impl()
    {
        storage.stop();
        worker.join();
    }

    ledger journal;
    std::uint64_t period;
    bool active = false;
    std::string prefix;
    std::vector<std::string> managed;
    std::optional<transport> http;
    std::optional<policy_cipher> cipher;
    pace::io_context storage;
    std::thread worker;
};

client::client(const config::edge_config& local)
    : state_(std::make_unique<impl>(local))
{
}

client::~client() = default;

void client::restore(session_registry& sessions)
{
    if (state_->period < state_->journal.billing_period())
    {
        throw std::invalid_argument("ledger: billing period cannot decrease");
    }
    sessions.set_billing_period(state_->period);
    sessions.restore_traffic(state_->journal.totals());
}

void client::activate()
{
    state_->journal.set_billing_period(state_->period);
    state_->active = true;
}

std::optional<policy> client::cached_policy() const
{
    if (state_->managed.empty())
    {
        return {};
    }
    auto bytes = state_->journal.policy();
    if (bytes.empty())
    {
        return {};
    }
    return state_->cipher->open(std::move(bytes), state_->managed);
}

pace::task<void> client::checkpoint(const session_registry& sessions)
{
    co_await pace::on(
        state_->storage,
        [owner = state_.get(), &sessions]() -> pace::task<void>
        {
            owner->journal.checkpoint(sessions.traffic());
            co_return;
        }
    );
}

void client::flush(const session_registry& sessions)
{
    if (state_->active)
    {
        state_->journal.checkpoint(sessions.traffic());
    }
}

pace::task<void> client::announce(const config::edge_config& effective, std::uint64_t revision)
{
    wire::registration message{
        .node = effective.node.id,
        .version = std::string(tau::edge::version),
        .revision = revision,
        .services = config::effective_services(effective),
        .listeners = {},
    };
    for (const auto& inbound : effective.inbound)
    {
        message.listeners.push_back({inbound.tag, inbound.type, inbound.listen});
    }
    auto reply = co_await state_->http.value().request("POST", "/edge/register", encode(message));
    check_success(reply.status);
}

pace::task<void> client::status(heartbeat value)
{
    auto reply = co_await state_->http.value().request("POST", state_->prefix + "/status", encode(value));
    check_success(reply.status);
}

pace::task<std::optional<policy>> client::fetch(const std::optional<policy>& applied)
{
    auto reply = co_await state_->http.value()
                     .request("GET", state_->prefix + "/config", "", applied ? etag(applied->revision) : "");
    if (reply.status == 304 && applied)
    {
        if (!reply.etag.empty() && reply.etag != etag(applied->revision))
        {
            throw std::runtime_error("backend changed ETag on an unchanged configuration");
        }
        co_return std::nullopt;
    }
    if (reply.status != 200)
    {
        throw std::runtime_error(std::format("backend configuration returned HTTP {}", reply.status));
    }
    std::optional<policy> update;
    if (applied)
    {
        update = parse_update(reply.body, state_->managed, *applied);
        if (!update)
        {
            // A different base cannot be patched safely. Retry exactly once, demanding a full snapshot.
            reply = co_await state_->http.value().request("GET", state_->prefix + "/config");
            if (reply.status != 200)
            {
                throw std::runtime_error("backend did not supply a full policy after a revision mismatch");
            }
        }
    }
    auto next = update ? std::move(*update) : parse_policy(reply.body, state_->managed);
    if (!reply.etag.empty() && reply.etag != etag(next.revision))
    {
        throw std::runtime_error("backend ETag disagrees with configuration revision");
    }
    if (applied && next == *applied)
    {
        co_return std::nullopt;
    }
    if (applied && next.revision <= applied->revision)
    {
        throw std::runtime_error("stale or conflicting backend revision");
    }
    // Normalization may add default fields. Accept only snapshots that can also be reloaded from disk.
    const auto normalized = encode(next);
    if (normalized.size() > 1024 * 1024 || parse_policy(normalized, state_->managed) != next)
    {
        throw std::runtime_error("backend configuration cannot be cached");
    }
    co_return next;
}

pace::task<void> client::persist(const policy& applied)
{
    co_await pace::on(
        state_->storage,
        [owner = state_.get(), document = applied]() -> pace::task<void>
        {
            owner->journal.set_policy(owner->cipher.value().seal(document));
            co_return;
        }
    );
}

pace::task<void> client::clear_policy()
{
    co_await pace::on(
        state_->storage,
        [owner = state_.get()]() -> pace::task<void>
        {
            owner->journal.set_policy({});
            co_return;
        }
    );
}

pace::task<std::uint64_t> client::report(const session_registry& sessions)
{
    auto pending = co_await pace::on(
        state_->storage,
        [owner = state_.get(), &sessions]() -> pace::task<std::optional<traffic_batch>>
        {
            owner->journal.checkpoint(sessions.traffic());
            co_return owner->journal.pending();
        }
    );
    if (!pending)
    {
        co_return 0;
    }
    auto reply = co_await state_->http.value().request("POST", state_->prefix + "/traffic", encode(*pending));
    check_success(reply.status);
    wire::receipt confirmed;
    if (glz::read<json_options{}>(confirmed, reply.body) || confirmed.seq != pending->seq)
    {
        throw std::runtime_error("backend did not confirm the outstanding traffic sequence");
    }
    co_await pace::on(
        state_->storage,
        [owner = state_.get(), seq = confirmed.seq]() -> pace::task<void>
        {
            if (!owner->journal.acknowledge(seq))
            {
                throw std::runtime_error("traffic acknowledgement no longer matches the ledger");
            }
            co_return;
        }
    );
    co_return confirmed.seq;
}
} // namespace tau::edge::backend
