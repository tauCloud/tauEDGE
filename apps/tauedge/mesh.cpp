#include "mesh.hpp"

#include <pace/net/address.hpp>
#include <pace/net/local.hpp>
#include <pace/runtime.hpp>

#include <array>
#include <charconv>
#include <csignal>
#include <cstdio>
#include <list>
#include <print>

#include <glaze/json.hpp>

namespace tau::mesh
{
using namespace std::chrono_literals;
using tcp = pace::tcp::stream;
using tls = pace::tls::stream;
using pace::task;
static volatile std::sig_atomic_t stopped = 0;

static void stop(int)
{
    stopped = 1;
}

struct request
{
    std::string action, route, since, tag;
    number version = 0, until = 0;
    std::optional<permission> descriptor;
};

struct route_info
{
    std::string route;
    number until;
    std::string stamp;
};

struct response
{
    bool ok = true;
    number until = 0, version = 0, object_version = 0;
    std::string stamp, tag, hash, receipt;
    std::size_t size = 0;
    bool active = false, unchanged = false;
    std::optional<std::vector<route_info>> routes;
};

struct result
{
    response info;
    std::string body;
    std::optional<tls> remote;
    std::optional<tcp> local;
};

struct audit_event
{
    number epoch, at;
    std::string node, actor, action, route, decision, tenant, resource;
};

static auto deadline(auto work, std::chrono::seconds timeout = 8s)
{
    return pace::with_deadline(pace::deadline::after(timeout), std::move(work));
}

template <class Channel>
task<std::string> header(Channel& channel, std::string_view terminator = "\n")
{
    std::string text;
    std::array<std::byte, 1024> bytes;
    while (text.size() < 8192)
    {
        // Stop exactly at the JSON delimiter. A body or an immediate server greeting may follow.
        auto n = co_await channel.read_some(std::span(bytes).first(terminator.size() == 1 ? 1 : bytes.size()));
        check(n && text.size() + n <= 8192);
        text.append(reinterpret_cast<const char*>(bytes.data()), n);
        if (text.contains(terminator))
        {
            check(text.find(terminator) + terminator.size() == text.size());
            co_return text;
        }
    }
    throw std::runtime_error("header too long");
}

template <class T, class Channel>
task<T> receive(Channel& channel)
{
    auto line = co_await deadline(header(channel));
    T obj{};
    if constexpr (std::is_same_v<T, response>)
    {
        obj.ok = false;
    }
    check(!glz::read_json(obj, line));
    co_return obj;
}

template <class Channel, class T>
task<void> send(Channel& channel, const T& obj, std::string_view data = {})
{
    auto text = glz::write_json(obj).value() + "\n";
    check(text.size() <= 8192);
    co_await deadline(channel.write_all(pace::as_bytes(text)));
    if (!data.empty())
    {
        co_await deadline(channel.write_all(pace::as_bytes(data)));
    }
}

static std::string identity(const tls& channel)
{
    check(channel.peer_verified() && channel.selected_protocol() == protocol && !channel.peer_certificates().empty());
    return digest(pace::as_string_view(channel.peer_certificates().front()));
}

static task<result> rpc(const pace::tls::config& config, const endpoint& peer, const request& req)
{
    auto connection = co_await pace::tcp::connect(peer.host, peer.port);
    tls channel(std::move(connection), config, {}, pace::tls::role::client);
    co_await channel.handshake(peer.server_name);
    check(has(peer.pins, identity(channel)));
    co_await send(channel, req);
    result out;
    out.info = co_await receive<response>(channel);
    auto& r = out.info;
    check(r.ok && r.size <= limit);
    if (req.action == "connect")
    {
        out.remote.emplace(std::move(channel));
    }
    else if (r.size)
    {
        check(req.action == "read");
        out.body.resize(r.size);
        co_await pace::read_exact(channel, std::as_writable_bytes(std::span(out.body)));
        check(digest(out.body) == r.hash);
    }
    co_return out;
}

// TLS close_notify is not a TCP half-close. A zero-length frame propagates FIN independently.
static task<void> encode(tcp& source, tls& target)
{
    std::vector<std::byte> frame(65536 + 4);
    for (;;)
    {
        auto n = co_await source.read_some(std::span(frame).subspan(4));
        for (unsigned i = 0; i < 4; ++i)
        {
            frame[3 - i] = std::byte((n >> (8 * i)) & 255);
        }
        co_await deadline(target.write_all(std::span(frame).first(n + 4)), 30s);
        if (!n)
        {
            co_return;
        }
    }
}

static task<void> decode(tls& source, tcp& target)
{
    std::vector<std::byte> data(65536);
    for (;;)
    {
        std::array<std::byte, 4> prefix;
        co_await pace::read_exact(source, std::span(prefix));
        std::uint32_t n = 0;
        for (auto byte : prefix)
        {
            n = n * 256 + std::to_integer<unsigned>(byte);
        }
        check(n <= data.size());
        if (!n)
        {
            co_await target.shutdown_write();
            co_return;
        }
        auto chunk = std::span(data).first(n);
        co_await pace::read_exact(source, chunk);
        co_await deadline(target.write_all(chunk), 30s);
    }
}

class broker
{
    topology t;
    std::optional<store> db;
    std::map<std::string, number> generation;
    unsigned active = 0;

    struct asset
    {
        std::string route, tag, body;
    };

    std::list<std::shared_ptr<const asset>> cache;

    void audit(std::string decision, std::string actor = "-", std::string action = "-", std::string route = "-") const
    {
        audit_event event{t.p.revision, now(), t.p.node, actor, action, "-", decision, {}, {}};
        if (auto it = t.grants.find(route); it != t.grants.end())
        {
            event.route = route;
            event.tenant = it->second.tenant;
            event.resource = it->second.resource;
        }
        std::println("{}", glz::write_json(event).value());
        std::fflush(stdout);
    }

    record lease(const std::string& name) const
    {
        auto entry = db->get("lease/" + name);
        check(entry.epoch == t.p.revision && entry.until > now(), "inactive lease");
        return entry;
    }

    void live(const std::string& name, const grant& g, number gen)
    {
        check(generation[name] == gen && g.expires > now());
        lease(name);
    }

    task<void> relay(tcp& plain, tls& peer, const std::string& name, const grant& g, number gen)
    {
        live(name, g, gen);
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> task<void>
            {
                (void)group.spawn(
                    [&]() -> task<void>
                    {
                        for (;;)
                        {
                            live(name, g, gen);
                            co_await pace::sleep_for(250ms);
                        }
                    }
                );
                auto a = group.spawn(encode(plain, peer));
                auto b = group.spawn(decode(peer, plain));
                co_await std::move(a);
                co_await std::move(b);
                group.cancel();
            }
        );
    }

    task<response> change(const principal& service, const request& req, const grant* permission = nullptr)
    {
        response out;
        auto gen = generation[service.id];
        if (req.action == "write")
        {
            check(service.delivery.has_value());
            co_await deadline(
                stage(
                    t.root,
                    *service.delivery,
                    req.version,
                    [&]
                    {
                        check(gen == generation[service.id] && (!permission || permission->expires > now()));
                        lease(service.id);
                    }
                ),
                6s
            );
            check(gen == generation[service.id]);
            lease(service.id);
            out.receipt = "validated-and-staged";
        }
        else
        {
            check(req.action == "invalidate" && service.kind == "site");
            db->update("object/" + service.id, req.version, 0);
        }
        out.version = req.version;
        co_return out;
    }

    task<result> origin(const grant& g, const request& req)
    {
        auto& id = t.origins.at(resource(g));
        auto& service = t.services.at(id);
        auto current = lease(id);
        auto gen = generation[id];
        result out;
        auto& info = out.info;
        info.version = current.version;
        info.until = std::min(current.until, g.expires);
        info.object_version = db->get("object/" + id).version;
        info.stamp = digest(glz::write_json(std::array{t.p.revision, info.version, info.object_version}).value());
        if (req.action == "monitor")
        {
            if (service.file)
            {
                (void)read(t.root / *service.file);
            }
        }
        else if (req.action == "connect")
        {
            out.local.emplace(co_await deadline(pace::tcp::connect("127.0.0.1", service.target.value()), 3s));
        }
        else if (req.action == "read")
        {
            out.body = read(t.root / service.file.value());
            info.hash = digest(out.body);
            info.tag = digest(info.stamp + info.hash);
            if (req.tag == info.tag)
            {
                out.body.clear();
            }
            info.size = out.body.size();
        }
        else
        {
            info = co_await change(service, req, &g);
        }
        live(id, g, gen);
        co_return out;
    }

    task<result> dispatch(const std::string& caller, request req)
    {
        auto& g = t.grants.at(req.route);
        auto pos = std::ranges::find(g.path, t.p.node);
        check(
            (pos == g.path.begin() ? t.p.node : pos[-1]) == caller && has(g.actions, req.action) && g.expires > now()
            && req.descriptor == g.descriptor()
        );
        audit("allow", caller, req.action, g.id);
        if (pos + 1 == g.path.end())
        {
            co_return co_await origin(g, req);
        }
        std::shared_ptr<const asset> cached;
        auto previous = std::exchange(req.tag, {});
        if (req.action == "read")
        {
            for (auto& entry : cache)
            {
                if (entry->route == g.id)
                {
                    cached = entry;
                    req.tag = entry->tag;
                    break;
                }
            }
        }
        auto out = co_await deadline(rpc(t.tls, t.peers.at(pos[1]), req));
        auto& r = out.info;
        check(g.expires > now());
        if (req.action == "monitor" || req.action == "read" || req.action == "connect")
        {
            r.until = std::min(r.until, g.expires);
            check(r.until > now());
        }
        if (req.action == "read")
        {
            check(!r.tag.empty());
            if (out.body.empty())
            {
                check(cached && r.tag == cached->tag && digest(cached->body) == r.hash);
                out.body = cached->body;
                audit("hit", caller, req.action, g.id);
            }
            cache.remove_if([&](auto& item) { return item->route == g.id; });
            cache.push_front(std::make_shared<asset>(g.id, r.tag, out.body));
            if (cache.size() > 32)
            {
                cache.pop_back();
            }
            if (previous == r.tag)
            {
                out.body.clear();
            }
            r.size = out.body.size();
        }
        co_return out;
    }

    task<result> route(const std::string& id, const std::string& action, number version = 0)
    {
        request req;
        req.action = action;
        req.route = id;
        req.version = version;
        req.descriptor = t.grants.at(id).descriptor();
        return dispatch(t.p.node, std::move(req));
    }

    task<void> probe(const std::string& id, route_info& item)
    {
        try
        {
            auto status = co_await deadline(route(id, "monitor"), 5s);
            item = {id, status.info.until, status.info.stamp};
        }
        catch (const std::exception&)
        {
        }
    }

    task<response> control(const std::string& name, const request& req)
    {
        auto& service = t.services.at(name);
        auto& action = req.action;
        check(!req.descriptor && req.tag.empty());
        response out;
        auto key = "lease/" + name;
        auto old = db->get(key);
        if (action == "status")
        {
            out.version = old.version;
            out.until = old.epoch == t.p.revision ? old.until : 0;
            out.active = out.until > now();
        }
        else if (action == "publish" || action == "withdraw")
        {
            check(action == "publish" ? (req.until > now() && req.until <= now() + 300) : !req.until);
            if (db->update(key, req.version, req.until) && (!req.until || old.until <= now()))
            {
                ++generation[name];
            }
            out.version = req.version;
            out.until = req.until;
        }
        else
        {
            lease(name);
            auto gen = generation[name];
            if (!service.bind)
            {
                co_return co_await change(service, req);
            }
            if (action == "discover")
            {
                std::vector<route_info> probes(service.routes.size());
                co_await pace::with_task_group(
                    [&](pace::task_group& group) -> task<void>
                    {
                        for (std::size_t i = 0; i < probes.size(); ++i)
                        {
                            (void)group.spawn(probe(service.routes[i], probes[i]));
                        }
                        co_return;
                    }
                );
                out.until = lease(name).until;
                out.routes.emplace();
                for (auto& item : probes)
                {
                    if (item.until > now())
                    {
                        out.routes->push_back(item);
                        out.until = std::min(item.until, out.until);
                    }
                }
                out.stamp =
                    digest(std::to_string(t.p.revision) + "/" + name + "/" + glz::write_json(*out.routes).value());
                if (req.since == out.stamp)
                {
                    out.unchanged = true;
                    out.routes.reset();
                }
            }
            else
            {
                check(
                    (action == "monitor" || action == "write" || action == "invalidate")
                    && has(service.routes, req.route)
                );
                auto r = co_await route(req.route, action, req.version);
                out = r.info;
                if (action == "monitor" && out.stamp == req.since)
                {
                    out.unchanged = true;
                }
            }
            check(gen == generation[name]);
            lease(name);
        }
        audit("local", name, action, req.route);
        co_return out;
    }

    task<void> peer(tcp client)
    {
        auto ip = pace::net::ip_address::parse(client.remote_endpoint().address).value().unmapped();
        auto server = t.tls;
        server.client_auth = pace::tls::client_authentication::require;
        auto channel = co_await deadline(pace::tls::accept(std::move(client), std::move(server)), 4s);
        auto& actor = t.actors.at(identity(channel));
        auto req = co_await receive<request>(channel);
        if (t.services.contains(actor))
        {
            check(ip.to_string() == "::1" || (ip.bytes().size() == 4 && ip.bytes()[0] == 127));
            auto out = co_await control(actor, req);
            co_await send(channel, out);
            co_return;
        }
        auto out = co_await dispatch(actor, req);
        if (out.local)
        {
            auto& g = t.grants.at(req.route);
            auto& name = t.origins.at(resource(g));
            auto gen = generation[name];
            co_await send(channel, out.info);
            co_await relay(*out.local, channel, name, g, gen);
        }
        else
        {
            co_await send(channel, out.info, out.body);
        }
    }

    task<void> ingress(tcp client, const principal& s)
    {
        bool site = s.kind == "site";
        if (site)
        {
            auto text = co_await deadline(header(client, "\r\n\r\n"), 4s);
            if (!text.starts_with("GET / HTTP/1.1\r\n") && !text.starts_with("GET / HTTP/1.0\r\n"))
            {
                co_await deadline(client.write_all(
                    pace::as_bytes("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                ));
                co_return;
            }
        }
        for (auto& id : s.routes)
        {
            auto& g = t.grants.at(id);
            auto gen = generation[s.id];
            std::optional<result> out;
            auto action = site ? "read" : "connect";
            try
            {
                live(s.id, g, gen);
                out.emplace(co_await route(id, action));
                live(s.id, g, gen);
            }
            catch (const std::exception&)
            {
                audit("unavailable", s.id, action, id);
                continue;
            }
            // Once data may have crossed this path, fail closed rather than replay it.
            if (site)
            {
                auto text = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nCache-Control: "
                            "no-store\r\nConnection: close\r\nContent-Length: "
                            + std::to_string(out->body.size()) + "\r\n\r\n";
                co_await deadline(client.write_all(pace::as_bytes(text)));
                co_await deadline(client.write_all(pace::as_bytes(out->body)));
            }
            else
            {
                co_await relay(client, out->remote.value(), s.id, g, gen);
            }
            co_return;
        }
        if (site)
        {
            co_await deadline(client.write_all(
                pace::as_bytes("HTTP/1.1 503 Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            ));
        }
    }

    task<void> local(pace::local::stream channel)
    {
        auto& name = t.users.at(channel.peer_credentials().uid);
        auto req = co_await receive<request>(channel);
        auto out = co_await control(name, req);
        co_await send(channel, out);
    }

    task<void> handle(task<void> work)
    {
        try
        {
            co_await std::move(work);
        }
        catch (const std::exception&)
        {
            audit("deny");
        }
        --active;
    }

    template <class Listener>
    task<void> listen(pace::task_group& group, Listener listener, const principal* service = nullptr)
    {
        for (;;)
        {
            auto client = co_await listener.accept();
            if (active >= 256)
            {
                continue;
            }
            ++active;
            if constexpr (std::is_same_v<Listener, pace::local::listener>)
            {
                (void)group.spawn(handle(local(std::move(client))));
            }
            else
            {
                (void)group.spawn(handle(service ? ingress(std::move(client), *service) : peer(std::move(client))));
            }
        }
    }

public:
    explicit broker(const fs::path& path)
        : t(path)
    {
    }

    task<void> run()
    {
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> task<void>
            {
                (void)group.spawn(listen(group, pace::tcp::listen({t.p.listen, t.p.port})));
                for (auto& [name, s] : t.services)
                {
                    if (s.bind)
                    {
                        (void)group.spawn(listen(group, pace::tcp::listen({"127.0.0.1", *s.bind}), &s));
                    }
                }
                if (t.p.local)
                {
                    (void)group.spawn(listen(group, pace::local::listen(t.p.local->socket)));
                }
                db.emplace(t);
                audit("ready");
                while (!stopped)
                {
                    co_await pace::sleep_for(100ms);
                }
                group.cancel();
            }
        );
    }
};

static task<response> exchange(const adapter& a, const pace::tls::config& cfg, request req)
{
    if (a.server_uid)
    {
        auto channel = co_await pace::local::connect(a.socket);
        check(channel.peer_credentials().uid == *a.server_uid);
        co_await send(channel, req);
        auto out = co_await receive<response>(channel);
        check(out.ok);
        co_return out;
    }
    endpoint server{"", "127.0.0.1", a.port, a.pins, a.server_name};
    auto out = co_await rpc(cfg, server, req);
    co_return out.info;
}

static task<void> client(const fs::path& file, request req, number pid)
{
    pace::tls::config cfg;
    auto a = load_adapter(file, cfg);
    auto call = [&] { return deadline(exchange(a, cfg, req), 11s); };
    if (req.action != "maintain")
    {
        check(!pid);
        auto out = co_await call();
        std::println("{}", glz::write_json(out).value());
        co_return;
    }
#ifndef _WIN32
    check(pid > 0 && pid <= INT32_MAX);
    req.action = "status";
    auto status = co_await call();
    check(!status.active, "another lease is active");
    req.version = status.version;
    bool owned = false;
    while (!stopped && ::kill(static_cast<pid_t>(pid), 0) == 0)
    {
        check(req.version < INT64_MAX - 1);
        req.action = "publish";
        ++req.version;
        req.until = now() + 30;
        (void)co_await call();
        owned = true;
        for (int i = 0; i < 100 && !stopped; ++i)
        {
            co_await pace::sleep_for(100ms);
            if (::kill(static_cast<pid_t>(pid), 0) != 0)
            {
                break;
            }
        }
    }
    if (owned)
    {
        req.action = "withdraw";
        ++req.version;
        req.until = 0;
        (void)co_await call();
    }
#else
    throw std::runtime_error("maintain requires POSIX");
#endif
}

static number parse(std::string_view text)
{
    number n = 0;
    auto [end, err] = std::from_chars(text.data(), text.data() + text.size(), n);
    check(err == std::errc{} && end == text.data() + text.size() && n > 0);
    return n;
}
} // namespace tau::mesh

int tau_mesh_main(int argc, char** argv)
{
    using namespace tau::mesh;
    try
    {
        check(argc >= 5 && argc % 2 == 1, "usage: tauedge mesh <command> -c <config> [options]");
        request req;
        req.action = argv[2];
        number pid = 0;
        fs::path file;
        for (int i = 3; i < argc; i += 2)
        {
            std::string_view option = argv[i];
            auto value = argv[i + 1];
            if (option == "-c" || option == "--config")
            {
                file = fs::canonical(value);
            }
            else if (option == "--route")
            {
                req.route = value;
            }
            else if (option == "--since")
            {
                req.since = value;
            }
            else if (option == "--version")
            {
                req.version = parse(value);
            }
            else if (option == "--until")
            {
                req.until = parse(value);
            }
            else if (option == "--pid")
            {
                pid = parse(value);
            }
            else
            {
                throw std::runtime_error("unknown mesh option");
            }
        }
        check(!file.empty());
#ifndef _WIN32
        ::umask(0077);
        std::signal(SIGPIPE, SIG_IGN);
#endif
        std::signal(SIGTERM, stop);
        std::signal(SIGINT, stop);
        if (req.action == "check" || req.action == "serve")
        {
            broker node(file);
            if (req.action == "serve")
            {
                pace::run(node.run());
            }
        }
        else
        {
            pace::run(client(file, req, pid));
        }
        return 0;
    }
    catch (const std::exception& e)
    {
        std::println(stderr, "mesh: {}", e.what());
        return 1;
    }
}
