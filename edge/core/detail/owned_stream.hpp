#pragma once

#include <memory>
#include <utility>

#include <edge/core/stream.hpp>

namespace tau::edge::detail
{
/// A movable pace::byte_stream that owns a type-erased stream, for PACE templates that take their transport by value
/// (pace::tls::stream).
class owned_stream
{
public:
    explicit owned_stream(std::unique_ptr<stream> inner, std::shared_ptr<void> owner = {}) noexcept
        : owner_(std::move(owner))
        , inner_(std::move(inner))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer)
    {
        return inner_->read_some(buffer);
    }

    pace::task<void> write_all(std::span<const std::byte> bytes)
    {
        return inner_->write_all(bytes);
    }

    pace::task<void> shutdown_write()
    {
        return inner_->shutdown_write();
    }

    void close() noexcept
    {
        inner_->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept
    {
        return inner_->context();
    }

private:
    // Destroy the connection before releasing the generation that owns its outbound.
    std::shared_ptr<void> owner_;
    std::unique_ptr<stream> inner_;
};
} // namespace tau::edge::detail
