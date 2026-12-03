#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>

#include <tau/vpn/wireguard_message.hpp>

#include <vector>

using namespace tau::vpn::wireguard;

namespace
{
std::vector<std::byte> message(std::uint8_t type, std::size_t size)
{
    std::vector<std::byte> out(size, std::byte{0});
    out[0] = static_cast<std::byte>(type);
    return out;
}
} // namespace

TEST_CASE("classify WireGuard framing")
{
    CHECK(classify(message(1, 148)) == message_type::handshake_initiation);
    CHECK(classify(message(2, 92)) == message_type::handshake_response);
    CHECK(classify(message(3, 64)) == message_type::cookie_reply);
    CHECK(classify(message(4, 32)) == message_type::transport_data);
    CHECK(classify(message(4, 1440)) == message_type::transport_data);

    CHECK_FALSE(classify(message(1, 147)));
    CHECK_FALSE(classify(message(4, 33)));
    CHECK_FALSE(classify(message(5, 148)));
    auto reserved = message(1, 148);
    reserved[2] = std::byte{1};
    CHECK_FALSE(classify(reserved));
    CHECK_FALSE(classify({}));
}

TEST_CASE("receiver index location depends on the message type")
{
    auto data = message(4, 32);
    data[4] = std::byte{0x78};
    data[5] = std::byte{0x56};
    data[6] = std::byte{0x34};
    data[7] = std::byte{0x12};
    CHECK(receiver_index(data) == 0x12345678u);

    auto response = message(2, 92);
    response[4] = std::byte{0xff}; // sender index, ignored
    response[8] = std::byte{0x01};
    CHECK(receiver_index(response) == 1u);

    CHECK_FALSE(receiver_index(message(1, 148)));
}
