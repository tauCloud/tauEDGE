#pragma once

#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <edge/core/outbound.hpp>

namespace tau::edge::services::gateway
{
/// A local authorization. No endpoint or policy is learned from the publisher.
struct origin_grant
{
    std::string tag, node, peer, account, site, target_text, file, key_file;
    target address;
    friend bool operator==(const origin_grant&, const origin_grant&) = default;
};

/// Accessed by the listening context only. Routes referencing the same grant share
/// one admission counter, heartbeat, version history and circuit breaker.
class directory_entry
{
public:
    using pointer = std::shared_ptr<directory_entry>;
    explicit directory_entry(origin_grant grant);
    [[nodiscard]] const origin_grant& grant() const;
    static std::optional<http_origin> select(std::span<const pointer>, std::string_view path, std::string_view region);
    [[nodiscard]] bool current(const http_origin& origin, std::string_view path);
    [[nodiscard]] bool start(const http_origin& origin);
    void finish(const http_origin& origin, std::uint64_t us, bool success) noexcept;
    void inherit(const directory_entry& previous) noexcept;
    void retire() noexcept;

private:
    struct state;
    std::shared_ptr<state> state_;
    bool active_ = true;
};
} // namespace tau::edge::services::gateway
