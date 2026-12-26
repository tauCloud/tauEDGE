#pragma once

#include <pace/runtime/cancellation.hpp>
#include <pace/tls.hpp>

#include <edge/core/directory.hpp>
#include <edge/services/tunnel/tunnel.hpp>

namespace tau::edge::services::tunnel
{
/// The identity is already bound to the node pair, account, service and label by tunnel authentication.
/// A snapshot carries only this origin's versions and status. It cannot name another service or target.
struct publication
{
    std::uint64_t revision = 0, site_version = 0;
    unsigned load_percent = 0, lease_seconds = 0;
    bool withdrawn = false;
    std::vector<object_revision> objects;
    friend bool operator==(const publication&, const publication&) = default;
};

/// One instance per native registration. All state transitions are serialized on the listener context.
class site_directory
{
public:
    site_directory(const site_grant& grant, const std::string& local, bool server);
    [[nodiscard]] std::string binding() const;
    [[nodiscard]] origin_status status() const;
    [[nodiscard]] std::uint64_t version(std::string_view path) const;
    [[nodiscard]] bool live() const;
    bool start_request() noexcept;
    void finish_request(std::uint64_t us, bool success) noexcept;
    void revoke() noexcept;
    /// A work channel can attach only to the exact live publication that authorized it.
    [[nodiscard]] std::shared_ptr<pace::cancellation_source> attach(std::uint64_t revision) const;
    [[nodiscard]] bool accept(publication snapshot);
    /// A credential or policy rotation closes active channels but retains rollback protection.
    void inherit_versions(const site_directory& previous);
    pace::task<void> publish(pace::tls::stream& stream);

    [[nodiscard]] bool advertising() const noexcept
    {
        return advertising_;
    }

    pace::task<void> receive(pace::tls::stream& stream);
    const site_grant grant;
    const std::string node;
    const bool server;

private:
    directory_entry<std::string> entry_;
    publication latest_;
    std::shared_ptr<pace::cancellation_source> work_;
    bool advertising_ = false;
    unsigned pending_ = 0, failures_ = 0;
    std::uint64_t latency_ = 0;
    std::chrono::steady_clock::time_point cooldown_{};
};
} // namespace tau::edge::services::tunnel
