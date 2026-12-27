#pragma once

#include <pace/runtime/task.hpp>

#include <algorithm>
#include <cstddef>
#include <deque>
#include <memory>
#include <span>
#include <utility>
#include <vector>

#include <edge/core/datagram.hpp>
#include <edge/core/stream.hpp>

namespace tau::edge
{
/// A stream that first replays bytes already read from `inner` (by a protocol sniffer), then reads from `inner`.
/// Writes, shutdown and close go straight to `inner`.
class prefixed_stream final : public stream
{
public:
    prefixed_stream(std::vector<std::byte> prefix, std::unique_ptr<stream> inner)
        : prefix_(std::move(prefix))
        , inner_(std::move(inner))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        if (offset_ < prefix_.size() && !buffer.empty())
        {
            const auto count = std::min(buffer.size(), prefix_.size() - offset_);
            std::copy_n(prefix_.begin() + static_cast<std::ptrdiff_t>(offset_), count, buffer.begin());
            offset_ += count;
            if (offset_ == prefix_.size())
            {
                prefix_ = {};
                offset_ = 0;
            }
            co_return count;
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
        prefix_ = {};
        offset_ = 0;
        inner_->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return inner_->context();
    }

    /// The bytes not replayed yet.
    [[nodiscard]] std::span<const std::byte> pending() const noexcept
    {
        return std::span<const std::byte>(prefix_).subspan(offset_);
    }

private:
    std::vector<std::byte> prefix_;
    std::size_t offset_ = 0;
    std::unique_ptr<stream> inner_;
};

/// A datagram session whose first receives replay datagrams already taken from `inner` (by a protocol sniffer), in
/// order; then it receives from `inner`. send and close go straight to `inner`.
class prefixed_datagram_session final : public datagram_session
{
public:
    /// One datagram already received: its payload and the peer it is for.
    struct datagram
    {
        target peer;
        std::vector<std::byte> payload;
    };

    prefixed_datagram_session(std::deque<datagram> prefix, std::unique_ptr<datagram_session> inner)
        : prefix_(std::move(prefix))
        , inner_(std::move(inner))
    {
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        if (!prefix_.empty())
        {
            auto item = std::move(prefix_.front());
            prefix_.pop_front();
            const auto count = std::min(buffer.size(), item.payload.size());
            std::copy_n(item.payload.begin(), count, buffer.begin());
            co_return received{.size = count, .peer = std::move(item.peer)};
        }
        co_return co_await inner_->receive(buffer);
    }

    pace::task<void> send(const target& peer, std::span<const std::byte> payload) override
    {
        return inner_->send(peer, payload);
    }

    void close() noexcept override
    {
        prefix_.clear();
        inner_->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return inner_->context();
    }

private:
    std::deque<datagram> prefix_;
    std::unique_ptr<datagram_session> inner_;
};
} // namespace tau::edge
