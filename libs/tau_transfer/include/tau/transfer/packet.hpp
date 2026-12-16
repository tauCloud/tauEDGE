#pragma once

#include <cstddef>
#include <functional>
#include <optional>
#include <span>
#include <vector>

namespace tau::transfer
{
using packet = std::vector<std::byte>;
using packet_view = std::span<const std::byte>;

/// Borrow one decrypted IP packet for the duration of the call. The ingress
/// index comes from the authenticated transport. A missing destination means
/// the caller must not deliver this packet to another peer.
using packet_route = std::function<std::optional<std::size_t>(std::size_t, packet_view)>;
} // namespace tau::transfer
