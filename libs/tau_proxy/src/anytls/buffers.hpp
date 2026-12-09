#pragma once

// Byte buffers and transport helpers for the AnyTLS session. Protocol-agnostic (candidates for a shared detail
// header).

#include <pace/net/stream_io.hpp>
#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <tau/proxy/session.hpp>

namespace tau::proxy::anytls::detail
{
/// A growable FIFO of bytes with uninitialized growth: prepare() space, fill it, commit() it; read data(), consume().
class byte_queue
{
public:
    [[nodiscard]] std::size_t size() const noexcept
    {
        return end_ - begin_;
    }

    [[nodiscard]] bool empty() const noexcept
    {
        return end_ == begin_;
    }

    [[nodiscard]] std::span<std::byte> data() noexcept
    {
        return {storage_.get() + begin_, end_ - begin_};
    }

    [[nodiscard]] std::span<const std::byte> data() const noexcept
    {
        return {storage_.get() + begin_, end_ - begin_};
    }

    /// At least `size` writable bytes after the data (moving or growing the storage when needed). Until commit() or
    /// cancel(), consume() keeps the storage where it is, so the span stays valid while it is filled.
    std::span<std::byte> prepare(std::size_t size)
    {
        reserved_ = true;
        if (capacity_ - end_ < size)
        {
            const auto used = end_ - begin_;
            if (capacity_ - used >= size && begin_ > 0)
            {
                std::memmove(storage_.get(), storage_.get() + begin_, used);
            }
            else
            {
                const auto grown = std::max(capacity_ * 2, used + size);
                auto bigger = std::make_unique_for_overwrite<std::byte[]>(grown);
                if (used)
                {
                    std::memcpy(bigger.get(), storage_.get() + begin_, used);
                }
                storage_ = std::move(bigger);
                capacity_ = grown;
            }
            begin_ = 0;
            end_ = used;
        }
        return {storage_.get() + end_, size};
    }

    void commit(std::size_t size) noexcept
    {
        end_ += size;
        reserved_ = false;
    }

    /// Abandons a prepare().
    void cancel() noexcept
    {
        reserved_ = false;
    }

    void append(std::span<const std::byte> bytes)
    {
        if (!bytes.empty())
        {
            std::memcpy(prepare(bytes.size()).data(), bytes.data(), bytes.size());
            commit(bytes.size());
        }
    }

    void consume(std::size_t size) noexcept
    {
        begin_ += size;
        if (begin_ == end_ && !reserved_)
        {
            begin_ = end_ = 0;
        }
    }

private:
    std::unique_ptr<std::byte[]> storage_;
    std::size_t capacity_ = 0;
    std::size_t begin_ = 0;
    std::size_t end_ = 0;
    bool reserved_ = false;
};

/// A movable pace::byte_stream that owns a type-erased stream, for PACE templates that take their transport by value
/// (pace::tls::stream).
class owned_stream
{
public:
    explicit owned_stream(std::unique_ptr<stream> inner) noexcept
        : inner_(std::move(inner))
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
    std::unique_ptr<stream> inner_;
};

/// Returns bytes that were already read from the inner stream before reading from it again.
class replay_stream final : public stream
{
public:
    replay_stream(std::unique_ptr<stream> inner, std::vector<std::byte> pending) noexcept
        : inner_(std::move(inner))
        , pending_(std::move(pending))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        if (offset_ < pending_.size() && !buffer.empty())
        {
            const auto size = std::min(buffer.size(), pending_.size() - offset_);
            std::memcpy(buffer.data(), pending_.data() + offset_, size);
            offset_ += size;
            if (offset_ == pending_.size())
            {
                pending_ = {};
                offset_ = 0;
            }
            co_return size;
        }
        co_return co_await inner_->read_some(buffer);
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
    std::unique_ptr<stream> inner_;
    std::vector<std::byte> pending_;
    std::size_t offset_ = 0;
};

/// Buffered reads of exact sizes from a stream: small frames come out of one transport read, large payloads are read
/// straight into their destination. End of stream before a request is complete throws connection_reset.
class frame_reader
{
public:
    static constexpr std::size_t buffer_size = 16 * 1024 + 64;

    explicit frame_reader(stream& source)
        : source_(&source)
        , buffer_(std::make_unique_for_overwrite<std::byte[]>(buffer_size))
    {
    }

    /// Bytes buffered but not consumed.
    [[nodiscard]] std::span<const std::byte> buffered() const noexcept
    {
        return {buffer_.get() + begin_, end_ - begin_};
    }

    void consume(std::size_t size) noexcept
    {
        begin_ += size;
    }

    /// Reads once from the transport into the buffer (after compacting it). Returns the byte count, 0 at end of stream.
    pace::task<std::size_t> fill()
    {
        if (begin_ == end_)
        {
            begin_ = end_ = 0;
        }
        else if (begin_ > 0)
        {
            std::memmove(buffer_.get(), buffer_.get() + begin_, end_ - begin_);
            end_ -= begin_;
            begin_ = 0;
        }
        if (end_ == buffer_size)
        {
            co_return 0;
        }
        const auto size = co_await source_->read_some(std::span(buffer_.get() + end_, buffer_size - end_));
        end_ += size;
        co_return size;
    }

    pace::task<void> read_exact(std::span<std::byte> out)
    {
        while (!out.empty())
        {
            if (begin_ < end_)
            {
                const auto size = std::min(out.size(), end_ - begin_);
                std::memcpy(out.data(), buffer_.get() + begin_, size);
                begin_ += size;
                out = out.subspan(size);
                continue;
            }
            if (out.size() >= buffer_size / 2)
            {
                const auto size = co_await source_->read_some(out);
                if (size == 0)
                {
                    throw std::system_error(std::make_error_code(std::errc::connection_reset), "anytls: end of stream");
                }
                out = out.subspan(size);
                continue;
            }
            if (co_await fill() == 0)
            {
                throw std::system_error(std::make_error_code(std::errc::connection_reset), "anytls: end of stream");
            }
        }
    }

    pace::task<void> discard(std::size_t size)
    {
        while (size > 0)
        {
            if (begin_ == end_ && co_await fill() == 0)
            {
                throw std::system_error(std::make_error_code(std::errc::connection_reset), "anytls: end of stream");
            }
            const auto taken = std::min(size, end_ - begin_);
            begin_ += taken;
            size -= taken;
        }
    }

private:
    stream* source_;
    std::unique_ptr<std::byte[]> buffer_;
    std::size_t begin_ = 0;
    std::size_t end_ = 0;
};
} // namespace tau::proxy::anytls::detail
