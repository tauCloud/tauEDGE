#include <edge/core/outbound.hpp>

#include <pace/net/tcp.hpp>

#include <doctest/doctest.h>

#include <type_traits>

// The contract headers are what parallel work builds on: keep them compiling and keep tcp::stream adaptable.
TEST_CASE("edge/core contract: stream adapts pace::tcp::stream")
{
    static_assert(pace::byte_stream<tau::edge::stream>);
    static_assert(std::is_base_of_v<tau::edge::stream, tau::edge::stream_adapter<pace::tcp::stream>>);
    tau::edge::session_meta meta{.destination = {.host = "example.com", .port = 443}};
    CHECK(meta.destination == tau::edge::target{"example.com", 443});
}
