#pragma once

// Internal to edge/core: tau_proxy's vocabulary types (tau::proxy::stream, datagram_session, destination) next to
// edge's (tau::edge::stream, datagram_session, target), and wrappers that make one look like the other. The inbound
// adapters hand tau_proxy's sessions to edge handlers with them; the outbound adapters hand edge streams (from a
// detour) to tau_proxy clients and return tau_proxy's streams as edge streams.

#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <cstddef>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <utility>

#include <edge/core/datagram.hpp>
#include <edge/core/session.hpp>
#include <edge/core/stream.hpp>
#include <tau/proxy/address.hpp>
#include <tau/proxy/session.hpp>

namespace tau::edge::detail
{
/// A tau_proxy destination as an edge target: the host formatted (IPv6 unbracketed), the port kept.
[[nodiscard]] inline target to_target(const tau::proxy::destination& value)
{
    return target{.host = tau::proxy::format_host(value.host), .port = value.port};
}

/// An edge target as a tau_proxy destination (numeric hosts become addresses, anything else a domain). Throws
/// std::system_error(invalid_argument) for an empty or malformed host.
[[nodiscard]] inline tau::proxy::destination to_destination(const target& value)
{
    auto parsed = tau::proxy::parse_destination(value.host);
    if (!parsed || value.host.find_first_of("[]") != std::string::npos
        || (value.host.find(':') != std::string::npos && parsed->is_domain()))
    {
        throw std::system_error(
            std::make_error_code(std::errc::invalid_argument),
            "invalid destination host \"" + value.host + "\""
        );
    }
    parsed->port = value.port;
    return std::move(*parsed);
}

/// A tau_proxy stream as an edge stream.
class from_proxy_stream final : public stream
{
public:
    explicit from_proxy_stream(std::unique_ptr<tau::proxy::stream> inner) noexcept
        : inner_(std::move(inner))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        return inner_->read_some(buffer);
    }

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
    std::unique_ptr<tau::proxy::stream> inner_;
};

/// An edge stream (a detour's connection) as a tau_proxy stream.
class to_proxy_stream final : public tau::proxy::stream
{
public:
    explicit to_proxy_stream(std::unique_ptr<edge::stream> inner) noexcept
        : inner_(std::move(inner))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        return inner_->read_some(buffer);
    }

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
    std::unique_ptr<edge::stream> inner_;
};

/// A tau_proxy datagram session as an edge one. Datagrams to a target that is not a valid destination are dropped.
class from_proxy_datagram final : public datagram_session
{
public:
    explicit from_proxy_datagram(std::unique_ptr<tau::proxy::datagram_session> inner) noexcept
        : inner_(std::move(inner))
    {
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        auto got = co_await inner_->receive(buffer);
        co_return received{.size = got.size, .peer = to_target(got.peer)};
    }

    pace::task<void> send(const target& peer, std::span<const std::byte> payload) override
    {
        tau::proxy::destination to;
        try
        {
            to = to_destination(peer);
        }
        catch (const std::system_error&)
        {
            co_return; // best effort, as UDP
        }
        co_await inner_->send(to, payload);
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
    std::unique_ptr<tau::proxy::datagram_session> inner_;
};

/// An edge datagram session (a detour's) as a tau_proxy one.
class to_proxy_datagram final : public tau::proxy::datagram_session
{
public:
    explicit to_proxy_datagram(std::unique_ptr<edge::datagram_session> inner, std::shared_ptr<void> lease = {}) noexcept
        : lease_(std::move(lease))
        , inner_(std::move(inner))
    {
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        for (;;)
        {
            auto got = co_await inner_->receive(buffer);
            try
            {
                co_return received{.size = got.size, .peer = to_destination(got.peer)};
            }
            catch (const std::system_error&) // NOLINT(bugprone-empty-catch): a peer we cannot name is dropped
            {
            }
        }
    }

    pace::task<void> send(const tau::proxy::destination& peer, std::span<const std::byte> payload) override
    {
        const auto to = to_target(peer); // outlives the inner send, which takes it by reference
        co_await inner_->send(to, payload);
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
    std::shared_ptr<void> lease_; // Released after the inner session, including any borrowed resolver.
    std::unique_ptr<edge::datagram_session> inner_;
};
} // namespace tau::edge::detail
