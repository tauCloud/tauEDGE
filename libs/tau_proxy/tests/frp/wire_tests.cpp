#include <pace/net/buffer.hpp>

#include <algorithm>
#include <limits>
#include <system_error>

#include <doctest/doctest.h>
#include <tau/proxy/frp/wire.hpp>

namespace frp = tau::proxy::frp;

TEST_CASE("frp v1: bound frame lengths before allocating JSON or reading a body")
{
    const auto request = frp::encode({frp::type::request, "{}"});
    REQUIRE(request.size() == 11);
    CHECK(request.front() == std::byte{'r'});
    CHECK(std::all_of(request.begin() + 1, request.begin() + 8, [](auto v) { return v == std::byte{}; }));
    CHECK(request[8] == std::byte{2});
    CHECK(request[9] == std::byte{'{'});
    CHECK(request[10] == std::byte{'}'});
    frp::header header{};
    CHECK_THROWS_AS((void)frp::body_length(header), std::system_error);
    header.fill(std::byte{0xff});
    CHECK_THROWS_AS((void)frp::body_length(header), std::system_error);
    auto encoded = frp::encode({frp::type::datagram, std::string(frp::max_body, 'a')});
    std::copy_n(encoded.begin(), header.size(), header.begin());
    CHECK(frp::body_length(header) == frp::max_body);
    header[8] = std::byte{1};
    CHECK_THROWS_AS((void)frp::body_length(header), std::system_error);
    CHECK_THROWS_AS((void)frp::encode({frp::type::publish, std::string(frp::max_body + 1, 'a')}), std::system_error);
}

TEST_CASE("frp v1: official token digest, time bounds and wrong credentials")
{
    const auto token = pace::as_bytes("unit-test-token");
    constexpr std::int64_t stamp = 1700000000;
    const auto proof = frp::privilege_key(token, stamp);
    CHECK(proof == "6f115c2abcb61bcc4425e4d89036ce7a");
    CHECK(frp::authenticate(token, stamp + 30, stamp, proof));
    CHECK(frp::authenticate(token, stamp - 30, stamp, proof));
    CHECK_FALSE(frp::authenticate(token, stamp + 31, stamp, proof));
    CHECK_FALSE(frp::authenticate(token, stamp - 31, stamp, proof));
    CHECK_FALSE(frp::authenticate(token, stamp, std::numeric_limits<std::int64_t>::min(), proof));
    CHECK_FALSE(frp::authenticate(token, stamp, std::numeric_limits<std::int64_t>::max(), proof));
    CHECK_FALSE(frp::authenticate(pace::as_bytes("other"), stamp, stamp, proof));
    CHECK_FALSE(frp::authenticate(token, stamp, stamp + 1, proof));
    CHECK_FALSE(frp::authenticate(token, stamp, stamp, proof.substr(1)));
}
