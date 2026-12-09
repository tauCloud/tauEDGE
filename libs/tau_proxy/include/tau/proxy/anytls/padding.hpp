#pragma once

#include <cstdint>
#include <expected>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace tau::proxy::anytls
{
/// The default padding scheme of anytls-go and sing-anytls, byte for byte (its MD5 is what clients announce first).
inline constexpr std::string_view default_padding_scheme = "stop=8\n"
                                                           "0=30-30\n"
                                                           "1=100-400\n"
                                                           "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n"
                                                           "3=9-9,500-1000\n"
                                                           "4=500-1000\n"
                                                           "5=500-1000\n"
                                                           "6=500-1000\n"
                                                           "7=500-1000";

/// A parsed padding scheme. Packet 0 is the authentication request (its padding length); packets 1..stop-1 are the
/// client's first session writes, each split into records of the listed sizes and topped up with cmdWaste frames.
class padding_scheme
{
public:
    /// One entry of a packet's list: a size range, or the check mark "c".
    struct record
    {
        bool check = false; ///< "c": stop here if the payload is already used up.
        int min_size = 0;   ///< Inclusive.
        int max_size = 0;   ///< A random size in [min_size, max_size) is drawn when max_size > min_size.

        friend bool operator==(const record&, const record&) = default;
    };

    /// What GenerateRecordPayloadSizes returns for a check mark.
    static constexpr int check_mark = -1;
    /// Ranges whose maximum exceeds this are ignored (sing-anytls).
    static constexpr int max_record_size = 1 << 20;

    /// Parses `raw` as sing-anytls does: it needs a "stop" that is a Go integer (a negative one wraps to a huge
    /// unsigned value, i.e. padding never stops); keys other than canonical decimal packet numbers are ignored;
    /// unparsable, non-positive or oversized ranges are skipped. Fails only on an empty scheme or a missing or
    /// unparsable stop.
    [[nodiscard]] static std::expected<padding_scheme, std::string> parse(std::string_view raw);
    /// The default scheme.
    [[nodiscard]] static const padding_scheme& standard();

    /// The text exactly as given; the server pushes it verbatim.
    [[nodiscard]] const std::string& raw() const noexcept
    {
        return raw_;
    }

    /// Lowercase hex MD5 of raw(): the client's "padding-md5" setting.
    [[nodiscard]] const std::string& md5() const noexcept
    {
        return md5_;
    }

    /// Padding applies to packets below this number.
    [[nodiscard]] std::uint32_t stop() const noexcept
    {
        return stop_;
    }

    /// The parsed entries of one packet; empty when the scheme lists none.
    [[nodiscard]] const std::vector<record>& records(std::uint32_t packet) const noexcept;
    /// Draws the record sizes of one packet (check_mark for "c"), using a cryptographic random source.
    [[nodiscard]] std::vector<int> record_sizes(std::uint32_t packet) const;
    /// The padding length of the authentication request: the first size of packet 0, 0 if none (or a check mark),
    /// clamped to 65535 (the length field is 16 bits).
    [[nodiscard]] std::uint16_t handshake_padding() const;

private:
    std::string raw_;
    std::string md5_;
    std::uint32_t stop_ = 0;
    std::map<std::uint32_t, std::vector<record>> packets_;
};
} // namespace tau::proxy::anytls
