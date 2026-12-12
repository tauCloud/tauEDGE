#include "reassembly.hpp"

#include <algorithm>

namespace tau::tun::detail
{
void reassembler::discard(std::list<datagram>::iterator it)
{
    for (const auto& p : it->pieces)
    {
        bytes_ -= p.data.size();
        ++dropped;
    }
    datagrams_.erase(it);
}

std::optional<std::vector<std::byte>> reassembler::add(const ip_packet& fragment, time_point now)
{
    expire(now);
    const std::uint32_t begin = fragment.fragment_offset;
    const std::uint32_t end = begin + static_cast<std::uint32_t>(fragment.payload.size());
    // The rebuilt IPv4 total length includes its 20-byte header. IPv6 counts only the payload.
    const auto max_payload = fragment.version == ip_version::v4 ? 65535u - 20u : 65535u;
    if (max_datagrams_ == 0 || fragment.payload.empty() || fragment.payload.size() > max_bytes_ ||
        (fragment.more_fragments && fragment.payload.size() % 8 != 0) || end > max_payload)
    {
        ++dropped;
        return std::nullopt;
    }
    auto it = std::ranges::find_if(datagrams_, [&](const datagram& d) {
        return d.version == fragment.version && d.id == fragment.fragment_id && d.source == fragment.source &&
               d.destination == fragment.destination &&
               (fragment.version == ip_version::v6 || d.protocol == fragment.protocol);
    });
    if (it == datagrams_.end())
    {
        if (datagrams_.size() >= max_datagrams_)
        {
            discard(datagrams_.begin()); // evict the oldest
        }
        datagrams_.push_back(datagram{fragment.version, fragment.source, fragment.destination, fragment.protocol,
                                      fragment.hop_limit, fragment.fragment_id, std::nullopt, {}, 0,
                                      now + timeout_});
        it = std::prev(datagrams_.end());
    }
    auto& d = *it;
    if (!fragment.more_fragments)
    {
        if ((d.total && *d.total != end) ||
            (!d.pieces.empty() && d.pieces.back().offset + d.pieces.back().data.size() > end))
        {
            discard(it);
            ++dropped;
            return std::nullopt;
        }
    }
    else if (d.total && end >= *d.total)
    {
        discard(it);
        ++dropped;
        return std::nullopt;
    }
    // RFC 5722: any overlap invalidates the datagram (exact duplicates are ignored).
    auto position = std::ranges::find_if(d.pieces, [&](const piece& p) { return p.offset >= begin; });
    if (position != d.pieces.end() && position->offset == begin &&
        fragment.more_fragments == (d.total != end) && std::ranges::equal(position->data, fragment.payload))
    {
        return std::nullopt; // same bytes and final-fragment flag
    }
    const bool overlaps_next = position != d.pieces.end() && position->offset < end;
    const bool overlaps_previous =
        position != d.pieces.begin() && std::prev(position)->offset + std::prev(position)->data.size() > begin;
    if (overlaps_next || overlaps_previous)
    {
        discard(it);
        ++dropped;
        return std::nullopt;
    }
    if (fragment.payload.size() > max_bytes_ - bytes_)
    {
        if (d.pieces.empty())
        {
            discard(it);
        }
        ++dropped;
        return std::nullopt;
    }
    if (!fragment.more_fragments)
    {
        d.total = end;
    }
    d.pieces.insert(position, piece{begin, {fragment.payload.begin(), fragment.payload.end()}});
    d.bytes += fragment.payload.size();
    bytes_ += fragment.payload.size();
    if (fragment.fragment_offset == 0)
    {
        d.protocol = fragment.protocol; // IPv6: the first fragment names the upper layer
    }
    if (!d.total || d.bytes != *d.total)
    {
        return std::nullopt;
    }
    // Complete and contiguous (pieces are sorted and non-overlapping, and their sizes add up).
    std::vector<std::byte> payload;
    payload.reserve(*d.total);
    for (const auto& p : d.pieces)
    {
        payload.insert(payload.end(), p.data.begin(), p.data.end());
    }
    std::vector<std::byte> packet;
    build_ip(packet, d.source, d.destination, d.protocol, payload, d.hop_limit);
    bytes_ -= d.bytes;
    datagrams_.erase(it);
    ++completed;
    return packet;
}

void reassembler::expire(time_point now)
{
    while (!datagrams_.empty() && datagrams_.front().deadline <= now)
    {
        discard(datagrams_.begin());
    }
}

std::optional<time_point> reassembler::next_deadline() const
{
    if (datagrams_.empty())
    {
        return std::nullopt;
    }
    return datagrams_.front().deadline; // deadlines grow with insertion order
}
} // namespace tau::tun::detail
