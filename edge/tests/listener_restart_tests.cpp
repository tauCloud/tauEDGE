// A failed listener is bound again by the running node: on the same port, behind a growing delay, and in step with
// reloads. The listeners are real; a wrapper makes one fail on request.
#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include "outbound_test_support.hpp"

#include <algorithm>
#include <chrono>
#include <format>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/node/node.hpp>
#include <edge/services/gateway/forwarder.hpp>

using namespace std::chrono_literals;
using namespace tau::edge::testing;
namespace config = tau::edge::config;
namespace node = tau::edge::node;
namespace gateway = tau::edge::services::gateway;

namespace
{
class fragile;

struct faults
{
    std::map<std::string, fragile*> live;
    std::map<std::string, int> attempts;
    std::set<std::string> refuse;
    std::set<std::string> refuse_once;
    bool hold = false; ///< Listeners told to stop do not finish yet.
    int held = 0;
};

/// A gateway listener that serves until told to fail.
class fragile final
    : public tau::edge::inbound
    , public gateway::forwarder
{
public:
    fragile(pace::io_context& io, std::unique_ptr<tau::edge::inbound> inner, faults& table)
        : inner_(std::move(inner))
        , fault_(io)
        , table_(table)
    {
        table_.live[inner_->tag()] = this;
    }

    ~fragile() override
    {
        if (const auto found = table_.live.find(inner_->tag()); found != table_.live.end() && found->second == this)
        {
            table_.live.erase(found);
        }
    }

    pace::task<void> run() override
    {
        std::exception_ptr failure;
        try
        {
            co_await pace::with_task_group(
                [this](pace::task_group& group) -> pace::task<void>
                {
                    auto serving = group.spawn(inner_->run());
                    (void)group.spawn(
                        [this]() -> pace::task<void>
                        {
                            co_await fault_.wait();
                            throw std::runtime_error("injected failure");
                        }
                    );
                    co_await std::move(serving);
                    group.cancel();
                }
            );
        }
        catch (...)
        {
            failure = std::current_exception();
        }
        if (!failure && table_.hold)
        {
            ++table_.held;
            while (table_.hold)
            {
                co_await pace::sleep_for(1ms);
            }
        }
        if (failure)
        {
            std::rethrow_exception(failure);
        }
    }

    void fail()
    {
        fault_.set();
    }

    void stop() noexcept override
    {
        inner_->stop();
    }

    tau::edge::target bound_address() const override
    {
        return inner_->bound_address();
    }

    const std::string& tag() const noexcept override
    {
        return inner_->tag();
    }

    void set_upstream(gateway::pool_ptr pool) override
    {
        dynamic_cast<gateway::forwarder&>(*inner_).set_upstream(std::move(pool));
    }

private:
    std::unique_ptr<tau::edge::inbound> inner_;
    pace::async_event fault_;
    faults& table_;
};

struct forward
{
    std::string tag;
    std::uint16_t target;
    std::uint16_t port = 0;
};

std::shared_ptr<const config::edge_config> forwarding(const std::vector<forward>& entries)
{
    std::string text = "[node]\nid = \"restart\"\nservices = [\"gateway\"]\n";
    for (const auto& entry : entries)
    {
        text += std::format(
            "[[inbound]]\ntag = \"{}\"\ntype = \"tcp\"\nlisten = \"127.0.0.1:{}\"\ntarget = \"127.0.0.1:{}\"\n",
            entry.tag,
            entry.port,
            entry.target
        );
    }
    auto parsed = config::parse(text);
    REQUIRE(parsed);
    REQUIRE(config::validate(*parsed).empty());
    return std::make_shared<const config::edge_config>(std::move(*parsed));
}

// The tests build their configurations through these: GCC 14 fails with an internal error on a nested initializer list
// inside a co_await expression.
std::shared_ptr<const config::edge_config> only(std::string tag, std::uint16_t target)
{
    return forwarding({{std::move(tag), target}});
}

std::shared_ptr<const config::edge_config> both(std::uint16_t first, std::uint16_t second, std::uint16_t port = 0)
{
    return forwarding({{"a", first, port}, {"b", second}});
}

/// Answers every connection with one line, to tell the targets apart.
std::uint16_t start_banner(pace::io_context& io, std::string text)
{
    auto listener = std::make_shared<pace::tcp::listener>(io, pace::tcp::endpoint{"127.0.0.1", 0});
    const auto port = listener->local_endpoint().port;
    io.spawn(
        [](std::shared_ptr<pace::tcp::listener> socket, std::string line) -> pace::task<void>
        {
            for (;;)
            {
                auto client = co_await socket->accept();
                co_await client.write_all(pace::as_bytes(line));
            }
        }(std::move(listener), std::move(text))
    );
    return port;
}

pace::task<std::string> banner(std::uint16_t port)
{
    auto client = co_await pace::tcp::connect({"127.0.0.1", port});
    std::array<std::byte, 64> buffer{};
    const auto size = co_await client.read_some(buffer);
    co_return std::string(pace::as_string_view(std::span(buffer).first(size)));
}

pace::task<void> until(auto condition)
{
    while (!condition())
    {
        co_await pace::sleep_for(1ms);
    }
}

node::listener_status status_of(const node::edge_node& running, std::string_view tag)
{
    const auto rows = running.listeners();
    const auto found = std::ranges::find(rows, tag, &node::listener_status::tag);
    REQUIRE(found != rows.end());
    return *found;
}

using configuration = std::shared_ptr<const config::edge_config>;

/// A TCP listener "a" next to one of each kind that binds a UDP port.
configuration datagram_listeners(std::uint16_t first, std::uint16_t second)
{
    auto settings = std::make_shared<config::edge_config>(*only("a", first));
    auto& udp = settings->inbound.emplace_back();
    udp.tag = "udp";
    udp.type = "udp";
    udp.listen = "127.0.0.1:0/udp";
    udp.target = std::format("127.0.0.1:{}", second);
    auto& tls = settings->inbound.emplace_back();
    tls.tag = "http3";
    tls.type = "reverse_proxy";
    tls.listen = "127.0.0.1:0/udp";
    tls.target = std::format("127.0.0.1:{}", second);
    tls.tls.emplace();
    tls.tls->certificate_path = TAUEDGE_TEST_DATA "/tls/localhost.pem";
    tls.tls->key_path = TAUEDGE_TEST_DATA "/tls/localhost.key";
#ifndef TAUEDGE_GATEWAY_ONLY
    const auto credentials = tls.tls;
    settings->node.services->push_back("proxy");
    auto& hysteria = settings->inbound.emplace_back();
    hysteria.tag = "hysteria2";
    hysteria.type = "hysteria2";
    hysteria.listen = "127.0.0.1:0/udp";
    hysteria.tls = credentials;
    auto& user = hysteria.users.emplace().emplace_back();
    user.name = "user";
    user.password = "test";
#endif
    for (const auto& problem : config::validate(*settings))
    {
        FAIL(problem.path << ": " << problem.message);
    }
    return settings;
}

bool udp_taken(pace::io_context& io, std::uint16_t port)
{
    try
    {
        pace::udp::socket probe(io, {"127.0.0.1", port});
        return false;
    }
    catch (const std::system_error&)
    {
        return true;
    }
}

template <class Body>
void with_faults(
    Body body,
    std::chrono::milliseconds retry = 5ms,
    configuration (*settings)(std::uint16_t, std::uint16_t) = [](std::uint16_t first, std::uint16_t second)
    { return both(first, second); }
)
{
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            faults table;
            const auto first = start_banner(io, "first");
            const auto second = start_banner(io, "second");
            node::node_options options{.tun = false, .listener_retry = retry};
            options.make = [&table](
                               pace::io_context& context,
                               const config::inbound_config& settings,
                               tau::edge::session_handler& handler,
                               const node::upstream_table& upstreams
                           ) -> std::unique_ptr<tau::edge::inbound>
            {
                ++table.attempts[settings.tag];
                if (table.refuse.contains(settings.tag) || table.refuse_once.erase(settings.tag))
                {
                    throw std::runtime_error("injected refusal");
                }
                return std::make_unique<fragile>(
                    context,
                    node::make_listener(context, settings, handler, upstreams),
                    table
                );
            };
            auto created = node::edge_node::create(settings(first, second), std::move(options));
            REQUIRE_MESSAGE(created, (created ? "" : created.error()));
            auto& running = **created;
            pace::runtime workers(1);
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(10s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto served = group.spawn(running.run(workers));
                    co_await until(
                        [&]
                        {
                            const auto rows = running.listeners();
                            return !rows.empty() && rows.size() == running.current()->configuration().inbound.size();
                        }
                    );
                    co_await body(io, running, table, first, second);
                    running.stop();
                    co_await std::move(served);
                }
            );
            CHECK(running.listeners().empty());
            CHECK(table.live.empty());
            io.stop();
        }
    );
}
} // namespace

TEST_CASE("listener restart: a failed listener returns on the same port while the others keep serving")
{
    with_faults(
        [](pace::io_context&, node::edge_node& running, faults& table, std::uint16_t, std::uint16_t) -> pace::task<void>
        {
            const auto port = running.listening("a")->port;
            const auto other = running.listening("b")->port;
            CHECK(status_of(running, "a").failures == 0);
            CHECK(status_of(running, "a").failed_at == std::chrono::sys_seconds{});
            for (std::uint64_t round = 1; round <= 3; ++round)
            {
                table.live.at("a")->fail();
                co_await until([&] { return !running.listening("a"); });
                const auto down = status_of(running, "a");
                CHECK_FALSE(down.serving);
                CHECK(down.failures == round);
                CHECK(down.failed_at > std::chrono::sys_seconds{});
                CHECK(down.address.port == port);
                CHECK(co_await banner(other) == "second");
                co_await until([&] { return running.listening("a").has_value(); });
                CHECK(running.listening("a")->port == port);
                CHECK(co_await banner(port) == "first");
            }
            CHECK(status_of(running, "a").serving);
            CHECK(status_of(running, "b").failures == 0);
            CHECK(running.listener_failures() == 3);
            CHECK(table.attempts["b"] == 1);
            CHECK(running.generation() == 1);
        }
    );
}

TEST_CASE("listener restart: UDP, HTTP/3 and Hysteria 2 listeners return on their UDP port")
{
    with_faults(
        [](pace::io_context& io, node::edge_node& running, faults& table, std::uint16_t first, std::uint16_t second)
            -> pace::task<void>
        {
            for (const auto& before : running.listeners())
            {
                if (!before.udp)
                {
                    continue;
                }
                CAPTURE(before.tag);
                CHECK(udp_taken(io, before.address.port));
                table.refuse.insert(before.tag);
                table.live.at(before.tag)->fail();
                co_await until([&] { return table.attempts[before.tag] == 2; });
                CHECK_FALSE(udp_taken(io, before.address.port));
                table.refuse.clear();
                co_await until([&] { return running.listening(before.tag).has_value(); });
                CHECK(running.listening(before.tag)->port == before.address.port);
                CHECK(udp_taken(io, before.address.port));
            }

            // Restoring a system-assigned port after a failed reload must keep the transport of the old listener.
            const auto port = running.listening("http3")->port;
            auto next = std::make_shared<config::edge_config>(*datagram_listeners(first, second));
            auto& changed = *std::ranges::find(next->inbound, "http3", &config::inbound_config::tag);
            changed.listen = std::format("127.0.0.1:{}/udp", port);
            table.refuse_once.insert("http3");
            const auto result = co_await running.apply(next);
            CHECK_FALSE(result.applied);
            CHECK_FALSE(result.error.contains("cannot restore"));
            REQUIRE(running.listening("http3"));
            CHECK(running.listening("http3")->port == port);
            CHECK(udp_taken(io, port));
        },
        5ms,
        datagram_listeners
    );
}

TEST_CASE("listener restart: a taken port is retried with a growing delay until it is free")
{
    with_faults(
        [](pace::io_context& io, node::edge_node& running, faults& table, std::uint16_t, std::uint16_t)
            -> pace::task<void>
        {
            const auto port = running.listening("a")->port;
            table.live.at("a")->fail();
            co_await until([&] { return !running.listening("a"); });
            pace::tcp::listener squatter(io, {"127.0.0.1", port});
            // Delays of 5, 10, 20, 40 and 80 ms fit in 200 ms. A fixed delay would allow up to 40 attempts.
            co_await pace::sleep_for(200ms);
            const auto attempts = table.attempts["a"];
            CHECK(attempts >= 2);
            CHECK(attempts <= 10);
            const auto down = status_of(running, "a");
            CHECK_FALSE(down.serving);
            CHECK(down.failures == 1);
            squatter.close();
            co_await until([&] { return running.listening("a").has_value(); });
            CHECK(running.listening("a")->port == port);
            CHECK(co_await banner(port) == "first");
        }
    );
}

TEST_CASE("listener restart: reloads update, move and remove a listener that is waiting for its port")
{
    with_faults(
        [](pace::io_context&, node::edge_node& running, faults& table, std::uint16_t first, std::uint16_t second)
            -> pace::task<void>
        {
            const auto port = running.listening("a")->port;
            table.refuse.insert("a");
            table.live.at("a")->fail();
            co_await until([&] { return table.attempts["a"] >= 2; });
            auto result = co_await running.apply(both(second, second));
            REQUIRE_MESSAGE(result.applied, result.error);
            CHECK(result.updated == std::vector<std::string>{"a"});
            CHECK_FALSE(running.listening("a"));
            table.refuse.clear();
            co_await until([&] { return running.listening("a").has_value(); });
            CHECK(running.listening("a")->port == port);
            CHECK(co_await banner(port) == "second");

            // A new port does not have to wait for the old one.
            table.refuse.insert("a");
            const auto before = table.attempts["a"];
            table.live.at("a")->fail();
            co_await until([&] { return table.attempts["a"] > before; });
            table.refuse.clear();
            pace::tcp::listener probe(pace::this_context(), {"127.0.0.1", 0});
            const auto moved = probe.local_endpoint().port;
            probe.close();
            result = co_await running.apply(both(first, second, moved));
            REQUIRE_MESSAGE(result.applied, result.error);
            CHECK(result.restarted == std::vector<std::string>{"a"});
            REQUIRE(running.listening("a"));
            CHECK(running.listening("a")->port == moved);
            CHECK(status_of(running, "a").failures == 0);
            CHECK(co_await banner(moved) == "first");

            table.refuse.insert("a");
            table.live.at("a")->fail();
            co_await until([&] { return !running.listening("a"); });
            result = co_await running.apply(only("b", second));
            REQUIRE_MESSAGE(result.applied, result.error);
            CHECK(result.stopped == std::vector<std::string>{"a"});
            CHECK(running.listeners().size() == 1);
            const auto final = table.attempts["a"];
            co_await pace::sleep_for(50ms);
            CHECK(table.attempts["a"] == final);
            CHECK(running.listener_failures() == 3);
        }
    );
}

TEST_CASE("listener restart: a listener that a failed reload cannot restore keeps retrying")
{
    with_faults(
        [](pace::io_context&, node::edge_node& running, faults& table, std::uint16_t first, std::uint16_t second)
            -> pace::task<void>
        {
            const auto port = running.listening("a")->port;
            // The replacement reuses the port, so the old listener stops first. Then neither can be bound.
            auto next = std::make_shared<config::edge_config>(*both(first, second, port));
            table.refuse.insert("a");
            const auto result = co_await running.apply(next);
            CHECK_FALSE(result.applied);
            CHECK(result.error.contains("cannot restore a yet"));
            CHECK(running.generation() == 1);
            CHECK_FALSE(running.listening("a"));
            CHECK(status_of(running, "a").address.port == port);
            CHECK(running.listener_failures() == 1);
            table.refuse.clear();
            co_await until([&] { return running.listening("a").has_value(); });
            CHECK(running.listening("a")->port == port);
            CHECK(co_await banner(port) == "first");
        }
    );
}

TEST_CASE("listener restart: a listener that fails during a reload is replaced only after it, with the new settings")
{
    with_faults(
        [](pace::io_context&, node::edge_node& running, faults& table, std::uint16_t, std::uint16_t second)
            -> pace::task<void>
        {
            const auto port = running.listening("a")->port;
            table.hold = true; // stopping "b" suspends the reload after it prepared the update of "a"
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto reload = group.spawn(running.apply(only("a", second)));
                    co_await until([&] { return table.held == 1; });
                    table.live.at("a")->fail();
                    co_await pace::sleep_for(50ms); // ten times the first delay
                    CHECK(table.attempts["a"] == 1);
                    CHECK(running.generation() == 1);
                    table.hold = false;
                    const auto result = co_await std::move(reload);
                    REQUIRE_MESSAGE(result.applied, result.error);
                }
            );
            co_await until([&] { return running.listening("a").has_value(); });
            CHECK(running.listening("a")->port == port);
            CHECK(co_await banner(port) == "second");
        }
    );
}

TEST_CASE("listener restart: stopping the node does not wait for a pending restart")
{
    const auto started = std::chrono::steady_clock::now();
    with_faults(
        [](pace::io_context&, node::edge_node& running, faults& table, std::uint16_t, std::uint16_t) -> pace::task<void>
        {
            table.live.at("a")->fail();
            co_await until([&] { return !running.listening("a"); });
        },
        1h
    );
    CHECK(std::chrono::steady_clock::now() - started < 5s);
}
