#pragma once

// Helpers shared by the outbounds in edge/core/outbound (socks, http, selector, urltest). Internal to them.

#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <cstddef>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <edge/core/detail/address.hpp>
#include <edge/core/detail/owned_stream.hpp>
#include <edge/core/outbound.hpp>
#include <edge/core/session.hpp>
#include <edge/core/stream.hpp>

namespace tau::edge::detail
{
/// Returns bytes already read past a protocol header (an HTTP response head) before reading from the inner stream.
class replay_stream final : public stream
{
public:
    replay_stream(std::unique_ptr<stream> inner, std::vector<std::byte> pending) noexcept
        : inner_(std::move(inner))
        , pending_(std::move(pending))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override;

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        return inner_->write_all(bytes);
    }

    pace::task<void> shutdown_write() override
    {
        return inner_->shutdown_write();
    }

    void close() noexcept override
    {
        inner_->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return inner_->context();
    }

private:
    std::unique_ptr<stream> inner_;
    std::vector<std::byte> pending_;
    std::size_t offset_ = 0;
};

/// `connection`, or a replay_stream that first returns `extra` when it is not empty.
std::unique_ptr<stream> with_replay(std::unique_ptr<stream> connection, std::vector<std::byte> extra);

/// An HTTP/1 response head (status line and header fields, without the final empty line) and what was read after it.
struct http_head
{
    std::string text;
    std::vector<std::byte> extra;
};

/// Reads from `connection` up to the empty line ending an HTTP/1 head. Throws std::system_error: connection_reset
/// for end of stream before it, message_size when the head exceeds `maximum` bytes.
pace::task<http_head> read_http_head(stream& connection, std::size_t maximum = 16384);

/// The status code of an HTTP/1 status line ("HTTP/1.1 200 Connection established"). Throws
/// std::system_error(protocol_error) when the line is not one.
[[nodiscard]] int parse_http_status(std::string_view head);

/// RFC 4648 base64 with padding.
[[nodiscard]] std::string base64(std::string_view data);

/// `session` with a new destination and transport: what an outbound asks its detour for to reach its server, keeping
/// the session's id, inbound and user for logs.
[[nodiscard]] session_meta hop_session(const session_meta& session, target destination, network transport);

/// Checks a group's member list (selector, urltest): at least one member, none null, distinct tags, none with the
/// group's own tag. Throws std::invalid_argument naming the group `kind` and `tag`.
void check_group_members(std::string_view kind, std::string_view tag, const std::vector<outbound*>& members);
} // namespace tau::edge::detail
