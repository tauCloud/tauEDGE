#include <type_traits>

#include <doctest/doctest.h>
#include <tau/proxy/session.hpp>

TEST_CASE("session contract types are abstract")
{
    CHECK(std::is_abstract_v<tau::proxy::stream>);
    CHECK(std::is_abstract_v<tau::proxy::datagram_session>);
    CHECK(std::is_abstract_v<tau::proxy::server_handler>);
}
