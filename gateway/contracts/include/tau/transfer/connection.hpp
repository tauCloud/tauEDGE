#pragma once

#include <atomic>
#include <cstdint>

namespace tau::transfer
{
/// Allocated once per accepted carrier, shared by its streams and UDP flows.
/// Local to this process. Zero denotes a transport with no reported identity.
[[nodiscard]] inline std::uint64_t next_connection_id() noexcept
{
    static std::atomic<std::uint64_t> next{1};
    return next.fetch_add(1, std::memory_order_relaxed);
}
} // namespace tau::transfer
