#include "cluster.hpp"

#include <pace/runtime.hpp>
#include <pace/tls.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <map>
#include <print>
#include <stdexcept>
#include <string_view>

#include <edge/backend/signature.hpp>
#include <edge/core/detail/owned_stream.hpp>
#include <edge/core/outbound/vpn.hpp>
#include <glaze/json.hpp>
#ifdef TAU_GATEWAY_TIDE
#include <edge/core/outbound/anytls.hpp>
#include <edge/core/outbound/hysteria2.hpp>
#include <edge/core/outbound/vless.hpp>
#endif

namespace tau::cluster
{
using namespace std::chrono_literals;
using clock = std::chrono::steady_clock;
using instant = clock::time_point;
using key = std::array<std::byte, 32>;
constexpr auto vote_duration = 6s;
constexpr auto leadership = 4s;
constexpr auto pull_window = 2s;
constexpr auto protocol = "tau-config/1";

// One request per authenticated connection. The peer's role and subject are
// derived from its public key, never from a field supplied in the request.
struct message
{
    std::string membership, owner, hash;
    bool active = false;
    std::uint32_t size = 0;
};

struct reply
{
    message meta;
    std::string text;
};

static pace::task<void> send(pace::tls::stream& channel, message meta, std::string_view text = {})
{
    meta.size = static_cast<std::uint32_t>(text.size());
    auto json = glz::write_json(meta).value();
    require(json.size() <= 1024, "oversized header");
    std::array prefix{std::byte(json.size() >> 8), std::byte(json.size() & 255)};
    co_await channel.write_all(prefix);
    co_await channel.write_all(pace::as_bytes(json));
    if (!text.empty())
    {
        co_await channel.write_all(pace::as_bytes(text));
    }
}

static pace::task<message> receive(pace::tls::stream& channel, const std::string& membership)
{
    std::array<std::byte, 2> prefix{};
    co_await pace::read_exact(channel, std::span<std::byte>(prefix));
    auto length = std::to_integer<unsigned>(prefix[0]) * 256 + std::to_integer<unsigned>(prefix[1]);
    require(length && length <= 1024, "invalid header size");
    auto data = co_await pace::read_exact(channel, length);
    message meta;
    require(
        !glz::read_json(meta, pace::as_string_view(data)) && meta.membership == membership && meta.size <= max_config,
        "invalid cluster message"
    );
    co_return meta;
}

class service
{
    settings s;
    pace::tls::config tls;
    std::map<key, std::string> identities;
    std::string membership, instance;
    std::size_t self = 0;
    std::vector<instant> seen;
    std::string vote;
    instant expires{}, until{};
    unsigned connections = 0;
    std::unique_ptr<edge::outbound> relay;

    key add(const std::string& id, const std::string& path)
    {
        auto chain = pace::crypto::certificates_from_pem(read_file(path));
        require(!chain.empty(), "missing certificate");
        auto pin = pace::crypto::spki_sha256(chain.front());
        require(identities.emplace(pin, id).second, "duplicate peer key");
        if (id == s.node)
        {
            require(pin == pace::crypto::spki_sha256(tls.identity->chain().front()), "wrong center key");
        }
        return pin;
    }

    std::string peer(const pace::tls::stream& channel) const
    {
        require(
            channel.selected_protocol() == protocol && channel.peer_verified() && !channel.peer_certificates().empty(),
            "unverified cluster peer"
        );
        auto pin = pace::crypto::spki_sha256(channel.peer_certificates().front());
        auto found = identities.find(pin);
        require(found != identities.end(), "unknown peer");
        return found->second;
    }

    pace::task<std::unique_ptr<edge::stream>> dial(const center& c)
    {
        if (relay)
        {
            edge::session_meta session{};
            session.destination = {c.host, c.port};
            co_return co_await relay->connect(session);
        }
        co_return edge::make_stream(co_await pace::tcp::connect(c.host, c.port));
    }

    pace::task<reply> exchange(const center& c, message request)
    {
        auto transport = co_await dial(c);
        pace::tls::stream channel(edge::detail::owned_stream(std::move(transport)), tls, {}, pace::tls::role::client);
        co_await channel.handshake(c.server_name);
        require(peer(channel) == c.id, "unexpected center key");
        co_await send(channel, request);
        auto response = co_await receive(channel, membership);
        require(!response.size || (s.bind.empty() && response.active), "unexpected payload");
        std::string body(response.size, '\0');
        if (response.size)
        {
            co_await pace::read_exact(channel, std::as_writable_bytes(std::span(body)));
        }
        co_return reply{std::move(response), std::move(body)};
    }

    // Ordered preference breaks ties between fresh candidates. A healthy
    // incumbent may renew without preemption. No preference can revoke a vote.
    message heartbeat(std::size_t index, const message& request)
    {
        const auto now = clock::now();
        auto prefix = s.centers[index].id + "/";
        require(request.owner.starts_with(prefix) && request.owner.size() == prefix.size() + 32, "invalid candidate");
        seen[index] = now + 3s;
        bool preferred = std::none_of(seen.begin(), seen.begin() + index, [now](instant t) { return t > now; });
        if ((preferred || request.active) && (now >= expires || vote == request.owner))
        {
            vote = request.owner;
            expires = now + vote_duration;
            return {membership, vote, {}, false, 0};
        }
        return {membership, {}, {}, false, 0};
    }

    reply offer(const publication& p, const message& request)
    {
        auto text = read_file(p.source);
        auto snapshot = inspect(s, p.node, text);
        const auto now = clock::now();
        if (s.centers.size() != 1 && (vote.empty() || now + pull_window >= expires))
        {
            return {{membership, {}, {}, false, 0}, {}};
        }
        bool active = s.centers.size() == 1 || (now < until && vote == instance);
        if (!active || request.hash == snapshot.digest)
        {
            text.clear();
        }
        return {{membership, vote, snapshot.digest, active, 0}, std::move(text)};
    }

    pace::task<void> serve(pace::tcp::stream client)
    {
        auto server = tls;
        server.client_auth = pace::tls::client_authentication::require;
        auto channel = co_await pace::tls::accept(std::move(client), std::move(server));
        auto id = peer(channel);
        auto request = co_await receive(channel, membership);
        require(!request.size, "unexpected request body");
        auto found = std::ranges::find(s.centers, id, &center::id);
        if (found != s.centers.end())
        {
            require(id != s.node, "duplicate voter");
            co_await send(channel, heartbeat(found - s.centers.begin(), request));
        }
        else
        {
            auto p = std::ranges::find(s.publish, id, &publication::node);
            require(p != s.publish.end(), "unknown branch");
            auto result = offer(*p, request);
            co_await send(channel, result.meta, result.text);
        }
    }

    pace::task<void> handle(pace::tcp::stream client)
    {
        try
        {
            co_await pace::with_deadline(pace::deadline::after(3s), serve(std::move(client)));
        }
        catch (const std::exception&)
        {
            // An invalid or stalled peer cannot terminate the accept loop.
        }
        --connections;
    }

    pace::task<void> query(const center& c, const message& request, reply& result)
    {
        try
        {
            result = co_await pace::with_deadline(pace::deadline::after(1400ms), exchange(c, request));
        }
        catch (const std::exception&)
        {
            // A missing or unauthenticated response counts as no vote.
        }
    }

    pace::task<std::vector<reply>> round(message request)
    {
        std::vector<reply> responses(s.centers.size());
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> pace::task<void>
            {
                for (std::size_t i = 0; i < s.centers.size(); ++i)
                {
                    if (i == self)
                    {
                        responses[i].meta = heartbeat(i, request);
                    }
                    else
                    {
                        (void)group.spawn(query(s.centers[i], request, responses[i]));
                    }
                }
                co_return;
            }
        );
        co_return responses;
    }

    pace::task<void> election()
    {
        for (;;)
        {
            // Count from before sending, not from the last ACK. Restarted
            // voters sit out an entire vote duration before they can regrant.
            auto start = clock::now();
            message request{membership, instance, {}, start < until, 0};
            auto responses = co_await round(std::move(request));
            auto count = std::ranges::count_if(responses, [&](const reply& r) { return r.meta.owner == instance; });
            if (count > static_cast<int>(s.centers.size() / 2) && responses[self].meta.owner == instance)
            {
                if (clock::now() >= until && clock::now() < start + leadership)
                {
                    std::println("active {}", s.node);
                    std::fflush(stdout);
                }
                until = start + leadership;
            }
            co_await pace::sleep_for(500ms);
        }
    }

    pace::task<void> listen(pace::task_group& group)
    {
        auto listener = pace::tcp::listen({s.bind, s.centers[self].port});
        if (s.centers.size() > 1)
        {
            expires = clock::now() + vote_duration;
            (void)group.spawn(election());
        }
        else
        {
            vote = instance;
        }
        std::println("ready {}", s.node);
        std::fflush(stdout);
        for (;;)
        {
            auto client = co_await listener.accept();
            if (connections < 64)
            {
                ++connections;
                (void)group.spawn(handle(std::move(client)));
            }
        }
    }

public:
    explicit service(settings config)
        : s(std::move(config))
        , membership(s.cluster)
        , self(s.centers.size())
        , seen(self)
    {
        tls.identity = pace::crypto::credentials::from_pem_files(s.certificate, s.key);
        tls.alpn = {protocol};
        pace::tls::load_verify_pem(tls, read_file(s.ca));
        std::array<std::byte, 16> nonce{};
        pace::crypto::random_bytes(nonce);
        instance = s.node + "/" + edge::backend::hex(nonce);
        for (std::size_t i = 0; i < s.centers.size(); ++i)
        {
            const auto& c = s.centers[i];
            membership += "\n" + c.id + " " + edge::backend::hex(add(c.id, c.certificate));
            if (c.id == s.node)
            {
                self = i;
            }
        }
        membership = digest(membership);
        for (auto& p : s.publish)
        {
            add(p.node, p.certificate);
        }
        if (s.bind.empty())
        {
            require(
                !identities.contains(pace::crypto::spki_sha256(tls.identity->chain().front())),
                "branch uses center key"
            );
        }
        if (s.via)
        {
            auto& v = *s.via;
            if (v.type == "wireguard" || v.type == "ipsec")
            {
                relay = std::make_unique<edge::direct_outbound>(
                    "cluster",
                    edge::vpn_options(v.type, v.bind_interface, false)
                );
                return;
            }
#ifdef TAU_GATEWAY_TIDE
            auto secret = read_file(v.secret_file);
            while (!secret.empty() && (secret.back() == '\n' || secret.back() == '\r'))
            {
                secret.pop_back();
            }
            require(!secret.empty() && secret.size() <= 1024, "invalid relay secret");
            edge::outbound_tls_options outer;
            outer.enabled = true;
            outer.server_name = v.server_name;
            if (!v.ca.empty())
            {
                outer.certificate_pem = read_file(v.ca);
            }
            if (v.type == "anytls")
            {
                edge::anytls_options options;
                options.server = {v.host, v.port};
                options.tls = outer;
                options.password = std::move(secret);
                relay = std::make_unique<edge::anytls_outbound>("cluster", std::move(options));
            }
            else if (v.type == "hysteria2")
            {
                edge::hysteria2_options options;
                options.server = {v.host, v.port};
                options.tls = outer;
                options.password = std::move(secret);
                relay = std::make_unique<edge::hysteria2_outbound>("cluster", std::move(options));
            }
            else
            {
                auto id = tau::proxy::uuid::parse(secret);
                require(id.has_value(), "invalid VLESS UUID");
                edge::vless_options options;
                options.server = {v.host, v.port};
                options.tls = outer;
                options.id = *id;
                options.flow = v.flow;
                if (!v.public_key.empty())
                {
                    auto key = tau::proxy::reality::parse_key(v.public_key);
                    auto short_id = tau::proxy::reality::parse_short_id(v.short_id);
                    require(
                        key && *key != tau::proxy::reality::x25519_key{} && short_id,
                        "invalid REALITY credentials"
                    );
                    options.reality = tau::proxy::reality::client_options{*key, *short_id};
                }
                relay = std::make_unique<edge::vless_outbound>("cluster", std::move(options));
            }
#else
            throw std::invalid_argument("TIDE disabled, rebuild with --tide=y");
#endif
        }
    }

    void check() const
    {
        for (const auto& p : s.publish)
        {
            (void)inspect(s, p.node, read_file(p.source));
        }
        if (s.bind.empty() && fs::exists(fs::symlink_status(s.output)))
        {
            (void)inspect(s, s.node, read_file(s.output));
        }
    }

    pace::task<void> run()
    {
        require(!s.bind.empty(), "serve requires a center");
        co_await pace::with_task_group([this](pace::task_group& group) { return listen(group); });
    }

    pace::task<void> sync(bool report_current = true)
    {
        require(s.bind.empty(), "sync requires a branch");
        std::string current;
        if (fs::exists(fs::symlink_status(s.output)))
        {
            current = read_file(s.output);
            (void)inspect(s, s.node, current);
        }
        auto start = clock::now();
        message request{membership, {}, digest(current), false, 0};
        auto responses = co_await round(std::move(request));
        for (std::size_t i = 0; i < responses.size(); ++i)
        {
            auto& [meta, text] = responses[i];
            if (!meta.active || !meta.owner.starts_with(s.centers[i].id + "/"))
            {
                continue;
            }
            auto votes = std::ranges::count_if(
                responses,
                [&](const reply& r) { return r.meta.owner == meta.owner && r.meta.hash == meta.hash; }
            );
            if (votes <= static_cast<int>(s.centers.size() / 2))
            {
                continue;
            }
            if (text.empty())
            {
                text = current;
            }
            auto next = inspect(s, s.node, text);
            require(meta.hash == next.digest && clock::now() < start + pull_window, "expired or invalid offer");
            bool updated = install(s, text);
            if (updated || report_current)
            {
                std::println("{} {} {}", updated ? "installed" : "current", next.revision, s.centers[i].id);
                std::fflush(stdout);
            }
            co_return;
        }
        throw std::runtime_error("no active center with matching majority");
    }

    pace::task<void> watch()
    {
        require(s.bind.empty(), "watch requires a branch");
        for (;;)
        {
            try
            {
                co_await sync(false);
            }
            catch (const std::exception& e)
            {
                std::println(stderr, "sync failed: {}", e.what());
            }
            co_await pace::sleep_for(3s);
        }
    }
};
} // namespace tau::cluster

int tau_cluster_main(int argc, char** argv)
{
    try
    {
        if (argc == 5 && std::string_view(argv[3]) == "-c")
        {
            auto action = std::string_view(argv[2]);
            tau::cluster::service instance(tau::cluster::load(argv[4]));
            if (action == "serve")
            {
                pace::run(instance.run());
            }
            else if (action == "sync")
            {
                pace::run(instance.sync());
            }
            else if (action == "watch")
            {
                pace::run(instance.watch());
            }
            else if (action == "check")
            {
                instance.check();
            }
            else
            {
                throw std::invalid_argument("unknown cluster command");
            }
            return 0;
        }
        std::println(stderr, "usage: tauedge cluster check|serve|sync|watch -c cluster.toml");
        return 2;
    }
    catch (const std::exception& error)
    {
        std::println(stderr, "cluster: {}", error.what());
        return 1;
    }
}
