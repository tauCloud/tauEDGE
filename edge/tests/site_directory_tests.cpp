#include <doctest/doctest.h>
#include <edge/services/tunnel/site_directory.hpp>

namespace
{
using namespace tau::edge;
using namespace tau::edge::services::tunnel;

TEST_CASE("site directory: a grant retains versions across withdrawal and credential changes")
{
    site_grant grant;
    grant.peer = "origin";
    grant.account = "account";
    grant.site = "assets";
    site_directory receiver(grant, "edge", true);
    publication snapshot{3, 2, 10, 10, false, {{"/asset", 3}, {"/hero", 1}}};
    REQUIRE(receiver.accept(snapshot));
    REQUIRE(receiver.accept(snapshot));
    CHECK(receiver.version("/asset") == 3);
    CHECK(receiver.version("/unknown") == 0);
    CHECK(receiver.live());
    receiver.revoke();
    CHECK_FALSE(receiver.live());
    grant.priority = 10;
    site_directory rotated(grant, "edge", true);
    rotated.inherit_versions(receiver);
    CHECK_FALSE(rotated.live());
    CHECK_FALSE(rotated.accept({2, 3, 10, 10, false, {}}));
    CHECK_FALSE(rotated.accept({3, 2, 50, 10, false, snapshot.objects}));
    CHECK_FALSE(rotated.accept({4, 2, 10, 10, false, {{"/asset", 4}}}));
    CHECK_FALSE(rotated.accept({4, 2, 10, 10, false, {{"/asset", 2}, {"/hero", 1}}}));
    CHECK_FALSE(rotated.accept({4, 1, 10, 10, false, {}}));
    CHECK_FALSE(rotated.accept({4, 3, 10, 16, false, {}}));
    CHECK_FALSE(rotated.accept({4, 3, 10, 10, false, {{"/a", 1}, {"/a", 2}}}));
    CHECK_FALSE(rotated.accept({4, 3, 10, 10, false, {{"/a/../b", 1}}}));
    CHECK_FALSE(rotated.live());
    REQUIRE(rotated.accept(snapshot));
    REQUIRE(rotated.accept({4, 3, 10, 10, true, {}}));
    CHECK_FALSE(rotated.live());
    CHECK_FALSE(rotated.accept(snapshot));
    CHECK(rotated.version("/hero") == 0);
    grant.account = "other";
    site_directory other(grant, "edge", true);
    other.inherit_versions(rotated);
    CHECK(other.accept({1, 1, 10, 10, false, {}}));
}

TEST_CASE("site directory: load shedding and outstanding requests are per registration")
{
    site_grant grant;
    grant.peer = "origin";
    grant.account = "account";
    grant.site = "assets";
    grant.max_inflight = 1;
    site_directory receiver(grant, "edge", true);
    CHECK_FALSE(receiver.start_request());
    REQUIRE(receiver.accept({1, 1, 100, 10, false, {}}));
    CHECK_FALSE(receiver.start_request());
    REQUIRE(receiver.accept({2, 1, 0, 10, false, {}}));
    REQUIRE(receiver.start_request());
    CHECK_FALSE(receiver.start_request());
    receiver.finish_request(1200, true);
    CHECK(receiver.status().latency_us == 1200);
    CHECK(receiver.status().pending == 0);
    for (unsigned i = 0; i < 3; ++i)
    {
        REQUIRE(receiver.start_request());
        receiver.finish_request(400, false);
    }
    CHECK_FALSE(receiver.start_request());
    CHECK(receiver.status().failures == 3);
}
} // namespace
