#pragma once

// Internal: a growable ring buffer of bytes with memcpy-based bulk operations, replacing std::deque<std::byte>
// on the TCP send and receive paths.

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstring>
#include <memory>
#include <span>

namespace tau::tun::detail
{
class byte_ring
{
public:
    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0; }

    void append(std::span<const std::byte> data)
    {
        reserve(size_ + data.size());
        const std::size_t tail = (head_ + size_) & mask();
        const std::size_t first = std::min(data.size(), capacity_ - tail);
        std::memcpy(storage_.get() + tail, data.data(), first);
        std::memcpy(storage_.get(), data.data() + first, data.size() - first);
        size_ += data.size();
    }

    /// Copy `out.size()` bytes starting `offset` bytes from the front.
    void copy(std::size_t offset, std::span<std::byte> out) const noexcept
    {
        assert(offset + out.size() <= size_);
        if (out.empty())
        {
            return;
        }
        const std::size_t start = (head_ + offset) & mask();
        const std::size_t first = std::min(out.size(), capacity_ - start);
        std::memcpy(out.data(), storage_.get() + start, first);
        std::memcpy(out.data() + first, storage_.get(), out.size() - first);
    }

    void consume(std::size_t count) noexcept
    {
        assert(count <= size_);
        size_ -= count;
        head_ = size_ == 0 ? 0 : (head_ + count) & mask();
    }

    /// Release the storage (TIME-WAIT keeps entries small).
    void release() noexcept
    {
        storage_.reset();
        capacity_ = head_ = size_ = 0;
    }

private:
    [[nodiscard]] std::size_t mask() const noexcept { return capacity_ - 1; }

    void reserve(std::size_t wanted)
    {
        if (wanted <= capacity_)
        {
            return;
        }
        std::size_t capacity = std::max<std::size_t>(capacity_, 4096);
        while (capacity < wanted)
        {
            capacity *= 2;
        }
        auto storage = std::make_unique_for_overwrite<std::byte[]>(capacity);
        if (size_ > 0)
        {
            copy(0, {storage.get(), size_});
        }
        storage_ = std::move(storage);
        capacity_ = capacity;
        head_ = 0;
    }

    std::unique_ptr<std::byte[]> storage_;
    std::size_t capacity_ = 0; // power of two
    std::size_t head_ = 0;
    std::size_t size_ = 0;
};
} // namespace tau::tun::detail
