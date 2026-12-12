// XTLS Vision over an xtls_connection (Xray-core proxy/proxy.go: VisionReader, VisionWriter, XtlsPadding,
// XtlsUnpadding, XtlsFilterTls). One engine serves both ends: the server unpads what it reads (uplink) and pads what
// it writes (downlink); the client does the opposite. Reader and writer share the traffic state, as in Xray.

#include "vision_stream.hpp"

#include <algorithm>
#include <cstring>

#include <tau/proxy/vless/protocol.hpp>
#include <tau/proxy/vless/vision.hpp>

namespace tau::proxy::vless::detail
{
namespace
{
using vision::command;

constexpr std::byte application_data_start[] = {std::byte{0x17}, std::byte{3}, std::byte{3}};

/// Splits `bytes` into Xray-sized buffers and reshapes those too large for a block header (ReshapeMultiBuffer).
std::vector<std::span<const std::byte>> buffers_of(std::span<const std::byte> bytes)
{
    std::vector<std::span<const std::byte>> out;
    while (!bytes.empty())
    {
        auto piece = bytes.first((std::min)(bytes.size(), vision::buffer_size));
        bytes = bytes.subspan(piece.size());
        if (piece.size() >= vision::buffer_size - 21)
        {
            // Split at the last application-data record start, else in the middle.
            std::size_t index = vision::buffer_size / 2;
            const auto found = std::find_end(
                piece.begin(),
                piece.end(),
                std::begin(application_data_start),
                std::end(application_data_start)
            );
            if (found != piece.end())
            {
                const auto at = static_cast<std::size_t>(found - piece.begin());
                if (at >= 21 && at <= vision::buffer_size - 21)
                {
                    index = at;
                }
            }
            out.push_back(piece.first(index));
            out.push_back(piece.subspan(index));
            continue;
        }
        out.push_back(piece);
    }
    return out;
}

class vision_stream final : public tau::proxy::stream
{
public:
    /// `prefix` goes out with the first write (the response header on the server, the request on the client);
    /// `expect_response` makes the first read consume a VLESS response header first (the client).
    vision_stream(
        std::unique_ptr<xtls_connection> outer,
        read_buffer leftover,
        const tau::proxy::uuid& id,
        std::vector<std::byte> prefix,
        bool expect_response
    )
        : outer_(std::move(outer))
        , leftover_(std::move(leftover))
        , unpadder_(to_array(id))
        , write_id_(to_array(id))
        , prefix_(std::move(prefix))
        , response_pending_(expect_response)
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        for (;;)
        {
            if (pending_offset_ < pending_.size())
            {
                const auto count = (std::min)(buffer.size(), pending_.size() - pending_offset_);
                std::memcpy(buffer.data(), pending_.data() + pending_offset_, count);
                pending_offset_ += count;
                if (pending_offset_ == pending_.size())
                {
                    pending_.clear();
                    pending_offset_ = 0;
                }
                co_return count;
            }
            if (read_direct_ && leftover_.empty())
            {
                co_return co_await outer_->read_raw(buffer);
            }
            if (response_pending_)
            {
                if (!co_await read_response())
                {
                    co_return 0;
                }
                continue;
            }
            std::span<const std::byte> chunk;
            if (!leftover_.empty())
            {
                chunk_.assign(leftover_.data().begin(), leftover_.data().end());
                leftover_.consume(leftover_.size());
                leftover_.shrink(0);
                chunk = chunk_;
            }
            else
            {
                chunk_.resize(vision::buffer_size);
                const auto count = co_await outer_->read_some(chunk_);
                if (count == 0)
                {
                    co_return 0;
                }
                chunk = std::span(chunk_).first(count);
            }
            process(chunk);
        }
    }

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        if (switch_write_)
        {
            switch_write_ = false;
            write_direct_ = true;
        }
        if (write_direct_)
        {
            co_await outer_->write_raw(bytes);
            co_return;
        }
        auto buffers = buffers_of(bytes);
        if (state_.packets_to_filter > 0)
        {
            for (const auto b : buffers)
            {
                state_.filter(b);
                if (state_.packets_to_filter <= 0)
                {
                    break;
                }
            }
        }
        if (!padding_)
        {
            co_await write_outer(bytes);
            co_return;
        }
        const bool complete = vision::is_complete_record(bytes);
        bool long_padding = state_.is_tls;
        for (std::size_t i = 0; i < buffers.size(); ++i)
        {
            const auto b = buffers[i];
            const bool last = i + 1 == buffers.size();
            const auto finish = state_.enable_xtls ? command::padding_direct : command::padding_end;
            if (state_.is_tls && b.size() >= 6
                && std::equal(std::begin(application_data_start), std::end(application_data_start), b.begin())
                && complete)
            {
                if (state_.enable_xtls)
                {
                    switch_write_ = true;
                }
                co_await write_block(b, last ? finish : command::padding_continue, true);
                padding_ = false;
                long_padding = false;
                continue;
            }
            if (!state_.tls12_or_above && state_.packets_to_filter <= 1)
            {
                // Xray ends padding one packet early for older receivers; the rest goes unpadded.
                padding_ = false;
                co_await write_block(b, command::padding_end, long_padding);
                for (std::size_t j = i + 1; j < buffers.size(); ++j)
                {
                    co_await write_outer(buffers[j]);
                }
                co_return;
            }
            co_await write_block(b, last && !padding_ ? finish : command::padding_continue, long_padding);
        }
    }

    pace::task<void> shutdown_write() override
    {
        if (switch_write_)
        {
            // The peer already expects raw bytes. Leave TLS even when there is no next payload, so an
            // outer close_notify cannot be mistaken for a record of the inner connection.
            co_await write_all({});
        }
        if (!prefix_.empty())
        {
            co_await write_outer({});
        }
        co_await outer_->shutdown_write();
    }

    void close() noexcept override
    {
        outer_->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return outer_->context();
    }

private:
    static std::array<std::byte, 16> to_array(const tau::proxy::uuid& id)
    {
        std::array<std::byte, 16> out{};
        for (std::size_t i = 0; i < 16; ++i)
        {
            out[i] = static_cast<std::byte>(id.bytes[i]);
        }
        return out;
    }

    /// The client reads the VLESS response header from the outer TLS before Vision starts. False at end of stream
    /// before any byte of it (the server refused: the stream just ends, as with the plain client).
    pace::task<bool> read_response()
    {
        for (;;)
        {
            const auto parsed = decode_response(leftover_.data());
            if (parsed)
            {
                leftover_.consume(*parsed);
                response_pending_ = false;
                co_return true;
            }
            if (parsed.error() != parse_error::need_more)
            {
                throw_protocol_error("VLESS: invalid response header");
            }
            if (co_await leftover_.fill(*outer_, 512) == 0)
            {
                if (leftover_.empty())
                {
                    co_return false;
                }
                throw_protocol_error("VLESS: truncated response header");
            }
        }
    }

    /// VisionReader.ReadMultiBuffer for one chunk.
    void process(std::span<const std::byte> chunk)
    {
        if (within_padding_ || state_.packets_to_filter > 0)
        {
            const auto before = pending_.size();
            unpadder_.feed(chunk, pending_);
            if (unpadder_.inside_block() || unpadder_.current_command() == 0)
            {
                within_padding_ = true;
            }
            else if (unpadder_.current_command() == 1)
            {
                within_padding_ = false;
            }
            else if (unpadder_.current_command() == 2)
            {
                within_padding_ = false;
                read_direct_ = true;
            }
            if (state_.packets_to_filter > 0 && pending_.size() > before)
            {
                state_.filter(std::span(pending_).subspan(before));
            }
            return;
        }
        pending_.insert(pending_.end(), chunk.begin(), chunk.end());
        if (state_.packets_to_filter > 0)
        {
            state_.filter(chunk);
        }
    }

    pace::task<void> write_block(std::span<const std::byte> content, command cmd, bool long_padding)
    {
        block_.clear();
        vision::encode_block(
            block_,
            first_block_ ? &write_id_ : nullptr,
            cmd,
            content,
            vision::padding_length(content.size(), long_padding)
        );
        first_block_ = false;
        co_await write_outer(block_);
    }

    /// One write through the outer TLS, carrying the VLESS header prefix the first time.
    pace::task<void> write_outer(std::span<const std::byte> bytes)
    {
        if (!prefix_.empty())
        {
            auto first = std::move(prefix_);
            prefix_.clear();
            first.insert(first.end(), bytes.begin(), bytes.end());
            co_await outer_->write_all(first);
            co_return;
        }
        if (!bytes.empty())
        {
            co_await outer_->write_all(bytes);
        }
    }

    std::unique_ptr<xtls_connection> outer_;
    read_buffer leftover_;
    vision::unpadder unpadder_;
    std::array<std::byte, 16> write_id_;
    std::vector<std::byte> prefix_;
    bool response_pending_;
    vision::traffic_state state_;
    std::vector<std::byte> pending_;
    std::size_t pending_offset_ = 0;
    std::vector<std::byte> chunk_;
    std::vector<std::byte> block_;
    bool within_padding_ = true;
    bool read_direct_ = false;
    bool padding_ = true;
    bool switch_write_ = false;
    bool write_direct_ = false;
    bool first_block_ = true;
};
} // namespace

std::unique_ptr<tau::proxy::stream> make_vision_server_stream(
    std::unique_ptr<xtls_connection> connection,
    read_buffer leftover,
    const tau::proxy::uuid& sent_id
)
{
    std::vector<std::byte> response;
    encode_response(response);
    return std::make_unique<vision_stream>(
        std::move(connection),
        std::move(leftover),
        sent_id,
        std::move(response),
        false
    );
}

std::unique_ptr<tau::proxy::stream> make_vision_client_stream(
    std::unique_ptr<xtls_connection> connection,
    std::vector<std::byte> request,
    const tau::proxy::uuid& id
)
{
    return std::make_unique<vision_stream>(std::move(connection), read_buffer(512), id, std::move(request), true);
}
} // namespace tau::proxy::vless::detail
