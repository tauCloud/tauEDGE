#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#include <doctest/doctest.h>
#include <edge/core/outbound/registry.hpp>

using tau::edge::outbound;
using tau::edge::outbound_dependencies;
using tau::edge::outbound_registry;

namespace
{
/// Records when it is destroyed.
class tracked_outbound final : public outbound
{
public:
    tracked_outbound(std::string tag, std::vector<std::string>& destroyed)
        : tag_(std::move(tag))
        , destroyed_(destroyed)
    {
    }

    ~tracked_outbound() override
    {
        destroyed_.push_back(tag_);
    }

    [[nodiscard]] std::string_view tag() const noexcept override
    {
        return tag_;
    }

    pace::task<std::unique_ptr<tau::edge::stream>> connect(const tau::edge::session_meta&) override
    {
        throw std::system_error(std::make_error_code(std::errc::not_supported));
        co_return nullptr;
    }

    pace::task<std::unique_ptr<tau::edge::datagram_session>> open_datagram(const tau::edge::session_meta&) override
    {
        throw std::system_error(std::make_error_code(std::errc::not_supported));
        co_return nullptr;
    }

private:
    std::string tag_;
    std::vector<std::string>& destroyed_;
};
} // namespace

TEST_CASE("outbound registry: lookup, duplicates and destruction order")
{
    std::vector<std::string> destroyed;
    {
        outbound_registry registry;
        auto& direct = registry.emplace<tracked_outbound>("direct", destroyed);
        registry.emplace<tracked_outbound>("proxy", destroyed);
        CHECK(registry.size() == 2);
        CHECK(registry.find("direct") == &direct);
        CHECK(registry.find("missing") == nullptr);
        CHECK(&registry.at("proxy") == registry.all()[1]);
        CHECK_THROWS_AS((void)registry.at("missing"), std::out_of_range);
        CHECK_THROWS_AS(registry.emplace<tracked_outbound>("direct", destroyed), std::invalid_argument);
        CHECK_THROWS_AS(registry.add(nullptr), std::invalid_argument);
        destroyed.clear(); // the rejected duplicate
    }
    // Later outbounds may use earlier ones, so they go first.
    CHECK(destroyed == std::vector<std::string>{"proxy", "direct"});
}

TEST_CASE("outbound registry: build order")
{
    using deps = std::vector<outbound_dependencies>;
    const auto names = [](const deps& list, const std::vector<std::size_t>& order)
    {
        std::vector<std::string> result;
        for (const auto index : order)
        {
            result.push_back(list[index].tag);
        }
        return result;
    };

    const deps chain{
        {"group", {"outer", "direct"}},
        {"outer", {"inner"}},
        {"inner", {"direct"}},
        {"direct", {}},
        {"block", {}},
    };
    CHECK(
        names(chain, tau::edge::build_order(chain))
        == std::vector<std::string>{"direct", "inner", "outer", "group", "block"}
    );

    // References to outbounds built already are allowed.
    const std::vector<std::string> available{"direct"};
    const deps uses_implicit{{"proxy", {"direct"}}};
    CHECK(tau::edge::build_order(uses_implicit, available) == std::vector<std::size_t>{0});

    const deps cycle{{"a", {"b"}}, {"b", {"c"}}, {"c", {"a"}}};
    CHECK_THROWS_WITH_AS(
        (void)tau::edge::build_order(cycle),
        "outbound reference cycle: \"a\" -> \"b\" -> \"c\" -> \"a\"",
        std::invalid_argument
    );
    const deps self{{"a", {"a"}}};
    CHECK_THROWS_AS((void)tau::edge::build_order(self), std::invalid_argument);
    const deps unknown{{"a", {"nope"}}};
    CHECK_THROWS_AS((void)tau::edge::build_order(unknown), std::invalid_argument);
    const deps duplicate{{"a", {}}, {"a", {}}};
    CHECK_THROWS_AS((void)tau::edge::build_order(duplicate), std::invalid_argument);
    CHECK_THROWS_AS(
        (void)tau::edge::build_order(uses_implicit, std::vector<std::string>{"proxy"}),
        std::invalid_argument
    );
}
