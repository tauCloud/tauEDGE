#include "support.hpp"

#include <doctest/doctest.h>
#include <tau/proxy/vless/mux.hpp>
#include <tau/proxy/vless/protocol.hpp>

using namespace tau::proxy;
using namespace tau::proxy::testing;

namespace
{
const auto alice_id = *uuid::parse("66ad4540-b58c-4ad2-9926-ea63445a9b57");

destination dest(std::string_view text)
{
    return *parse_destination(text);
}
} // namespace

TEST_CASE("uuid: Xray/sing-box string ids map to UUIDv5 under the nil namespace")
{
    // The example from the Xray documentation of VLESS ids.
    CHECK(uuid::parse_id("我爱🍉老师1314")->to_string() == "5783a3e7-e373-51cd-8642-c83782b807c5");
    CHECK(uuid::parse_id("a")->to_string() == "35b65f33-a679-5e76-af3c-273ea349ede4");
    CHECK(uuid::parse_id("66ad4540-b58c-4ad2-9926-ea63445a9b57") == alice_id);
    CHECK(uuid::parse_id("66ad4540b58c4ad29926ea63445a9b57") == alice_id);
    CHECK_FALSE(uuid::parse_id(""));
    CHECK_FALSE(uuid::parse_id(std::string(31, 'x')));
    CHECK(uuid::parse_id(std::string(30, 'x')));
    CHECK_FALSE(uuid::parse_id("66ad4540-b58c-4ad2-9926-ea63445a9bzz"));
}

TEST_CASE("vless: request header byte vectors")
{
    vless::request_header header;
    header.id = alice_id;
    header.command = vless::command::tcp;
    header.target = dest("example.com:443");
    std::vector<std::byte> out;
    vless::encode_request(out, header);
    CHECK(out == from_hex("00 66ad4540b58c4ad29926ea63445a9b57 00 01 01bb 02 0b 6578616d706c652e636f6d"));

    header.flow = std::string(vless::flow_vision);
    out.clear();
    vless::encode_request(out, header);
    CHECK(
        out
        == from_hex(
            "00 66ad4540b58c4ad29926ea63445a9b57 12 0a10 78746c732d727072782d766973696f6e 01 01bb 02 0b "
            "6578616d706c652e636f6d"
        )
    );

    header.flow.clear();
    header.command = vless::command::udp;
    header.target = dest("1.2.3.4:53");
    out.clear();
    vless::encode_request(out, header);
    CHECK(out == from_hex("00 66ad4540b58c4ad29926ea63445a9b57 00 02 0035 01 01020304"));

    header.command = vless::command::tcp;
    header.target = dest("[2001:db8::1]:80");
    out.clear();
    vless::encode_request(out, header);
    CHECK(out == from_hex("00 66ad4540b58c4ad29926ea63445a9b57 00 01 0050 03 20010db8000000000000000000000001"));

    header.command = vless::command::mux;
    out.clear();
    vless::encode_request(out, header);
    CHECK(out == from_hex("00 66ad4540b58c4ad29926ea63445a9b57 00 03"));

    std::vector<std::byte> response;
    vless::encode_response(response);
    CHECK(response == bytes({0, 0}));
}

TEST_CASE("vless: request header decoding, truncation and malformed input")
{
    const auto wire = from_hex(
        "00 66ad4540b58c4ad29926ea63445a9b57 12 0a10 78746c732d727072782d766973696f6e 01 01bb 02 "
        "0b 6578616d706c652e636f6d 68656c6c6f"
    );
    const auto decoded = vless::decode_request(wire);
    REQUIRE(decoded);
    CHECK(decoded->header.id == alice_id);
    CHECK(decoded->header.flow == vless::flow_vision);
    CHECK(decoded->header.command == vless::command::tcp);
    CHECK(decoded->header.target == dest("example.com:443"));
    CHECK(decoded->consumed == wire.size() - 5);
    for (std::size_t size = 0; size < wire.size() - 5; ++size)
    {
        const auto partial = vless::decode_request(std::span(wire).first(size));
        REQUIRE_FALSE(partial);
        CHECK(partial.error() == vless::parse_error::need_more);
    }

    auto bad = wire;
    bad[0] = std::byte{1};
    CHECK(vless::decode_request(bad).error() == vless::parse_error::unsupported_version);
    bad = wire;
    bad[18 + 18] = std::byte{9}; // command
    CHECK(vless::decode_request(bad).error() == vless::parse_error::unknown_command);
    bad = wire;
    bad[18 + 18 + 3] = std::byte{7}; // address type
    CHECK(vless::decode_request(bad).error() == vless::parse_error::invalid_address);
    bad = wire;
    bad[18] = std::byte{0xff}; // addons: bad wire type 7
    CHECK(vless::decode_request(bad).error() == vless::parse_error::invalid_addons);

    // The obsolete Seed field (2) is skipped.
    const auto addons = from_hex("0a 01 78 12 03 010203");
    CHECK(*vless::decode_addons(addons) == "x");
    CHECK_FALSE(vless::decode_addons(from_hex("0a 05 78")));
    CHECK_FALSE(vless::decode_addons(from_hex("0a")));

    CHECK(*vless::decode_response(bytes({0, 0, 1, 2})) == 2);
    CHECK(*vless::decode_response(from_hex("00 03 0a0178")) == 5);
    CHECK(vless::decode_response(bytes({0})).error() == vless::parse_error::need_more);
    CHECK(vless::decode_response(bytes({1, 0})).error() == vless::parse_error::unsupported_version);

    std::vector<std::byte> packet;
    vless::encode_packet(packet, bytes("abc"));
    CHECK(packet == from_hex("0003 616263"));
    CHECK(text(vless::decode_packet(packet)->payload) == "abc");
    CHECK(vless::decode_packet(std::span(packet).first(4)).error() == vless::parse_error::need_more);
}

TEST_CASE("vless: Mux.Cool and XUDP frame byte vectors")
{
    // An XUDP New frame as Xray's xudp.PacketWriter writes it: session 0, New, Data, UDP, 8.8.8.8:53, GlobalID.
    const auto xray_new = from_hex("0014 0000 01 01 02 0035 01 08080808 0102030405060708 0003 616263");
    auto frame = vless::mux::decode_frame(xray_new);
    REQUIRE(frame);
    CHECK(frame->metadata.session_id == 0);
    CHECK(frame->metadata.status == vless::mux::session_status::new_session);
    CHECK(frame->metadata.network == vless::mux::network::udp);
    CHECK(frame->metadata.target == dest("8.8.8.8:53"));
    REQUIRE(frame->metadata.global);
    CHECK((*frame->metadata.global)[7] == std::byte{8});
    CHECK(text(frame->payload) == "abc");
    CHECK(frame->consumed == xray_new.size());
    std::vector<std::byte> out;
    vless::mux::encode_frame(out, frame->metadata, frame->payload);
    CHECK(out == xray_new);

    // sing-box's XUDPConn: the first frame without a GlobalID, later Keep frames with an address.
    const auto sing_new = from_hex("000c 0000 01 01 02 0035 01 08080808 0001 78");
    frame = vless::mux::decode_frame(sing_new);
    REQUIRE(frame);
    CHECK_FALSE(frame->metadata.global);
    const auto keep_domain = from_hex("0014 0000 02 01 02 01bb 02 0b 6578616d706c652e636f6d 0000");
    frame = vless::mux::decode_frame(keep_domain);
    REQUIRE(frame);
    CHECK(frame->metadata.status == vless::mux::session_status::keep);
    CHECK(frame->metadata.target == dest("example.com:443"));
    CHECK(frame->payload.empty());

    // A server reply: Keep, Data, UDP and the source address.
    vless::mux::frame_metadata reply;
    reply.session_id = 0;
    reply.status = vless::mux::session_status::keep;
    reply.options = vless::mux::option_data;
    reply.network = vless::mux::network::udp;
    reply.target = dest("[2001:db8::2]:443");
    out.clear();
    vless::mux::encode_frame(out, reply, bytes("z"));
    CHECK(out == from_hex("0018 0000 02 01 02 01bb 03 20010db8000000000000000000000002 0001 7a"));

    // End with error; KeepAlive with padding; a TCP New frame.
    CHECK(vless::mux::decode_frame(from_hex("0004 0005 03 02"))->metadata.options == vless::mux::option_error);
    CHECK(vless::mux::decode_frame(from_hex("0004 0000 04 01 0002 0000"))->consumed == 10);
    frame = vless::mux::decode_frame(from_hex("000c 0001 01 00 01 0050 01 7f000001"));
    REQUIRE(frame);
    CHECK(frame->metadata.network == vless::mux::network::tcp);
    CHECK(frame->metadata.target == dest("127.0.0.1:80"));

    // Truncation and malformed metadata.
    for (std::size_t size = 0; size < xray_new.size(); ++size)
    {
        CHECK(vless::mux::decode_frame(std::span(xray_new).first(size)).error() == vless::parse_error::need_more);
    }
    CHECK(vless::mux::decode_frame(from_hex("0003 000001")).error() == vless::parse_error::invalid_length);
    CHECK(vless::mux::decode_frame(from_hex("0201")).error() == vless::parse_error::invalid_length);
    CHECK(vless::mux::decode_frame(from_hex("0004 0000 09 00")).error() == vless::parse_error::unknown_command);
    CHECK(
        vless::mux::decode_frame(from_hex("0008 0000 01 00 03 0050 01")).error() == vless::parse_error::invalid_address
    );
    CHECK(
        vless::mux::decode_frame(from_hex("0008 0000 01 00 01 0050 01 7f")).error()
        == vless::parse_error::invalid_address
    );
}

