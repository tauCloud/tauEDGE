#pragma once

// Implementation helpers of the VLESS, Mux.Cool/XUDP, Vision and REALITY code (namespace detail: not part of the API).
// Protocol-agnostic: candidates for a shared tau_proxy detail layer once the other protocols land.

#include <pace/runtime/channel.hpp>
#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <span>
#include <system_error>
#include <vector>

namespace tau::proxy::vless::detail
{
/// An edge-triggered wake-up for one waiter on one io_context: notify() before wait() is remembered once.
/// Built on pace::channel so that a waiting task stays cancellable. Replace with the auto-reset event proposed in
/// TabNahida/PACE#53 once a release has it.
class event
{
public:
    /// An event whose waiter runs on `io`.
    explicit event(pace::io_context& io)
        : channel_(io, 1, pace::overflow_policy::drop_oldest)
    {
    }

    /// Wakes the waiter, or the next wait().
    void notify() noexcept
    {
        try
        {
            (void)channel_.try_send(char{});
        }
        catch (...)
        {
        }
    }

    /// Completes after a notify(); false once closed.
    pace::task<bool> wait()
    {
        auto value = co_await channel_.receive();
        co_return value.has_value();
    }

    /// Wakes the waiter with false now and every later wait().
    void close() noexcept
    {
        channel_.close();
    }

private:
    pace::channel<char> channel_;
};

/// A growable receive buffer: bytes [begin, end) are unread.
class read_buffer
{
public:
    /// An empty buffer with `capacity` bytes of storage.
    explicit read_buffer(std::size_t capacity = 4096)
        : storage_(capacity)
    {
    }

    /// The unread bytes.
    [[nodiscard]] std::span<const std::byte> data() const noexcept
    {
        return std::span(storage_).subspan(begin_, end_ - begin_);
    }

    /// The unread bytes, writable (for in-place decryption).
    [[nodiscard]] std::span<std::byte> mutable_data() noexcept
    {
        return std::span(storage_).subspan(begin_, end_ - begin_);
    }

    /// The number of unread bytes.
    [[nodiscard]] std::size_t size() const noexcept
    {
        return end_ - begin_;
    }

    /// Whether no unread bytes remain.
    [[nodiscard]] bool empty() const noexcept
    {
        return begin_ == end_;
    }

    /// Marks `count` unread bytes as read.
    void consume(std::size_t count) noexcept
    {
        begin_ += count;
        if (begin_ == end_)
        {
            begin_ = end_ = 0;
        }
    }

    /// Appends bytes (used to seed the buffer with bytes read by someone else).
    void append(std::span<const std::byte> bytes)
    {
        reserve(bytes.size());
        std::memcpy(storage_.data() + end_, bytes.data(), bytes.size());
        end_ += bytes.size();
    }

    /// Copies up to `out.size()` unread bytes into `out` and consumes them.
    std::size_t take(std::span<std::byte> out) noexcept
    {
        const auto count = (std::min)(out.size(), size());
        std::memcpy(out.data(), storage_.data() + begin_, count);
        consume(count);
        return count;
    }

    /// Makes room for at least `extra` more bytes after the unread ones.
    void reserve(std::size_t extra)
    {
        if (storage_.size() - end_ >= extra)
        {
            return;
        }
        if (begin_ > 0)
        {
            std::memmove(storage_.data(), storage_.data() + begin_, end_ - begin_);
            end_ -= begin_;
            begin_ = 0;
        }
        if (storage_.size() - end_ < extra)
        {
            storage_.resize((std::max)(storage_.size() * 2, end_ + extra));
        }
    }

    /// One read from `source` appended to the buffer; returns the count (0 at end of stream).
    template <class Source>
    pace::task<std::size_t> fill(Source& source, std::size_t at_least_room = 2048)
    {
        reserve(at_least_room);
        const auto count = co_await source.read_some(std::span(storage_).subspan(end_));
        end_ += count;
        co_return count;
    }

    /// Discards the storage beyond `keep` bytes of capacity when the buffer is empty (after a large frame).
    void shrink(std::size_t keep) noexcept
    {
        if (empty() && storage_.size() > keep)
        {
            try
            {
                storage_.resize(keep);
                storage_.shrink_to_fit();
            }
            catch (...)
            {
            }
        }
    }

private:
    std::vector<std::byte> storage_;
    std::size_t begin_ = 0;
    std::size_t end_ = 0;
};

/// Throws std::system_error(protocol_error).
[[noreturn]] inline void throw_protocol_error(const char* what)
{
    throw std::system_error(std::make_error_code(std::errc::protocol_error), what);
}

/// Throws std::system_error(operation_canceled): the contract's "session ended" error.
[[noreturn]] inline void throw_canceled(const char* what)
{
    throw std::system_error(std::make_error_code(std::errc::operation_canceled), what);
}
} // namespace tau::proxy::vless::detail
