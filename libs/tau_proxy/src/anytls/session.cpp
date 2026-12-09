#include "session.hpp"

#include <pace/runtime/operation.hpp>

#include <algorithm>
#include <array>
#include <climits>
#include <cstring>

namespace tau::proxy::anytls::detail
{
namespace
{
using namespace std::chrono_literals;

// sing-anytls: controlFrameWriteTimeout and streamOpenTimeout.
constexpr auto control_write_timeout = 5s;
constexpr auto stream_open_timeout = 3s;
// Payload bytes one data write puts into a packet once padding is over; bounds the time other streams wait.
constexpr std::size_t write_batch = 4 * max_frame_data;

std::span<const std::byte> bytes_of(std::string_view text) noexcept
{
    return std::as_bytes(std::span(text));
}

std::string text_of(std::span<const std::byte> bytes)
{
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

std::system_error canceled()
{
    return std::system_error(std::make_error_code(std::errc::operation_canceled), "anytls: stream closed");
}
} // namespace

pace::task<void> guarded(pace::task<void> work)
{
    try
    {
        co_await std::move(work);
    }
    catch (...)
    {
    }
}

void spawn_guarded(pace::io_context& io, pace::task<void> work) noexcept
{
    try
    {
        io.spawn(guarded(std::move(work)));
    }
    catch (...)
    {
    }
}

session::session(config options, std::unique_ptr<stream> transport, frame_reader reader)
    : config_(std::move(options))
    , io_(&transport->context())
    , transport_(std::move(transport))
    , reader_(std::move(reader))
    , write_mutex_(*io_)
    , last_receive_(std::chrono::steady_clock::now())
{
    if (config_.side == role::client)
    {
        send_padding_ = true;
        const auto scheme = config_.padding->load();
        const auto text = encode_settings({
            {"client", config_.client_name},
            {"padding-md5", scheme->md5()},
            {"v", std::to_string(protocol_version)},
        });
        append_frame(pending_, command::settings, 0, bytes_of(text));
    }
}

session::~session()
{
    if (!closed_)
    {
        closed_ = true;
        transport_->close();
    }
}

pace::task<void> session::run()
{
    co_await read_loop();
}

void session::start()
{
    spawn_guarded(
        *io_,
        [](std::shared_ptr<session> self) -> pace::task<void> { co_await self->read_loop(); }(shared_from_this())
    );
    if (config_.heartbeat > std::chrono::milliseconds::zero())
    {
        spawn_guarded(*io_, heartbeat(weak_from_this(), config_.heartbeat));
    }
}

pace::task<void> session::heartbeat(std::weak_ptr<session> weak, std::chrono::milliseconds interval)
{
    pace::io_context* io = nullptr;
    if (auto self = weak.lock())
    {
        io = self->io_;
    }
    if (!io)
    {
        co_return;
    }
    while (true)
    {
        co_await io->sleep_for(interval);
        auto self = weak.lock();
        if (!self || self->closed_)
        {
            co_return;
        }
        if (self->peer_version_ < protocol_version)
        {
            continue;
        }
        if (self->heart_outstanding_)
        {
            self->close(std::make_error_code(std::errc::timed_out));
            co_return;
        }
        if (std::chrono::steady_clock::now() - self->last_receive_ >= interval)
        {
            self->heart_outstanding_ = true;
            co_await self->write_control(command::heart_request, 0, {});
        }
    }
}

std::shared_ptr<stream_state> session::open_stream()
{
    if (closed_)
    {
        throw_closed();
    }
    auto state = std::make_shared<stream_state>(++next_stream_id_, *io_);
    streams_.emplace(state->id, state);
    return state;
}

void session::throw_closed() const
{
    throw std::system_error(
        error_ ? error_ : std::make_error_code(std::errc::connection_reset),
        "anytls: session closed"
    );
}

void session::close(std::error_code reason) noexcept
{
    if (closed_)
    {
        return;
    }
    closed_ = true;
    error_ = reason ? reason : std::make_error_code(std::errc::connection_reset);
    open_timer_.cancel();
    transport_->close();
    auto streams = std::move(streams_);
    streams_.clear();
    for (auto& [id, state] : streams)
    {
        state->finished = true;
        if (!state->error)
        {
            state->error = error_;
        }
        state->readable.notify();
        state->space.notify();
    }
    if (auto owner = config_.owner.lock())
    {
        owner->session_closed(*this);
    }
}

void session::arm_open_timer()
{
    try
    {
        open_timer_ = io_->call_after(
            stream_open_timeout,
            [weak = weak_from_this()]
            {
                if (auto self = weak.lock())
                {
                    self->close(std::make_error_code(std::errc::timed_out));
                }
            }
        );
    }
    catch (...)
    {
    }
}

void session::begin_write()
{
    tx_.clear();
    if (!pending_.empty())
    {
        tx_.swap(pending_);
        pending_.clear();
    }
}

pace::task<void> session::write_packet(std::span<const std::byte> data)
{
    if (!send_padding_)
    {
        co_await transport_->write_all(data);
        co_return;
    }
    ++packet_count_;
    const auto scheme = config_.padding->load();
    if (packet_count_ >= scheme->stop())
    {
        send_padding_ = false;
        co_await transport_->write_all(data);
        co_return;
    }
    const auto sizes = scheme->record_sizes(packet_count_);
    for (const int size : sizes)
    {
        if (size == padding_scheme::check_mark)
        {
            if (data.empty())
            {
                co_return;
            }
            continue;
        }
        const auto wanted = static_cast<std::size_t>(size);
        if (data.size() > wanted)
        {
            const auto part = data.first(wanted);
            co_await transport_->write_all(part);
            data = data.subspan(wanted);
            continue;
        }
        // The rest of the payload plus cmdWaste frames up to `wanted` bytes, or (no payload left) a record of
        // `wanted` bytes of waste data.
        record_.clear();
        if (!data.empty())
        {
            record_.assign(data.begin(), data.end());
            data = {};
            auto remaining = wanted - record_.size();
            while (remaining > frame_header_size)
            {
                const auto waste = std::min(remaining - frame_header_size, max_frame_data);
                const auto offset = record_.size();
                record_.resize(offset + frame_header_size + waste, std::byte{0});
                encode_frame_header(
                    std::span(record_).subspan(offset),
                    command::waste,
                    0,
                    static_cast<std::uint16_t>(waste)
                );
                remaining -= frame_header_size + waste;
            }
        }
        else
        {
            auto remaining = wanted;
            while (remaining > 0)
            {
                const auto waste = std::min(remaining, max_frame_data);
                const auto offset = record_.size();
                record_.resize(offset + frame_header_size + waste, std::byte{0});
                encode_frame_header(
                    std::span(record_).subspan(offset),
                    command::waste,
                    0,
                    static_cast<std::uint16_t>(waste)
                );
                remaining -= waste;
            }
        }
        co_await transport_->write_all(record_);
    }
    if (!data.empty())
    {
        co_await transport_->write_all(data);
    }
}

pace::task<void> session::write_control(command cmd, std::uint32_t id, std::span<const std::byte> data)
{
    if (closed_)
    {
        co_return;
    }
    co_await write_mutex_.lock();
    async_mutex::guard guard(write_mutex_);
    if (closed_)
    {
        co_return;
    }
    begin_write();
    append_frame(tx_, cmd, id, data);
    // sing-anytls bounds the transport write of a control frame (not the wait for the write lock) by 5 s.
    try
    {
        co_await pace::with_deadline(
            pace::deadline::after(control_write_timeout),
            [this]() { return write_packet(tx_); }
        );
    }
    catch (const std::system_error& error)
    {
        close(error.code());
        throw;
    }
}

pace::task<void> session::write_request(stream_state& target, const destination& where)
{
    std::vector<std::byte> address;
    encode_destination(address, where, socks_address_codes);
    co_await write_mutex_.lock();
    async_mutex::guard guard(write_mutex_);
    if (closed_)
    {
        throw_closed();
    }
    // sing-anytls arms the stream-open watchdog from the second stream of a version 2 session on.
    if (config_.side == role::client && target.id >= 2 && peer_version_ >= protocol_version)
    {
        arm_open_timer();
    }
    try
    {
        if (!pending_.empty())
        {
            // A new session: settings, SYN and the destination leave as packet 1.
            begin_write();
            append_frame(tx_, command::syn, target.id, {});
            append_frame(tx_, command::psh, target.id, address);
            co_await write_packet(tx_);
        }
        else
        {
            // A reused session: SYN and the destination are two packets, as in the references.
            tx_.clear();
            append_frame(tx_, command::syn, target.id, {});
            append_frame(tx_, command::psh, target.id, address);
            const auto syn = std::span<const std::byte>(tx_).first(frame_header_size);
            const auto request = std::span<const std::byte>(tx_).subspan(frame_header_size);
            co_await write_packet(syn);
            co_await write_packet(request);
        }
    }
    catch (const std::system_error& error)
    {
        close(error.code());
        throw;
    }
}

pace::task<destination> session::read_destination(stream_state& target)
{
    while (true)
    {
        auto decoded = decode_destination(target.rx.data(), socks_address_codes);
        if (decoded)
        {
            target.rx.consume(decoded->consumed);
            target.space.notify();
            co_return std::move(decoded->destination);
        }
        if (decoded.error() != decode_error::need_more)
        {
            throw std::system_error(std::make_error_code(std::errc::protocol_error), "anytls: invalid destination");
        }
        if (target.closed || target.finished)
        {
            throw std::system_error(
                std::make_error_code(std::errc::connection_reset),
                "anytls: stream ended before its destination"
            );
        }
        co_await target.readable.wait();
    }
}

pace::task<void> session::report(stream_state& target, std::string error)
{
    if (target.reported)
    {
        co_return;
    }
    target.reported = true;
    if (peer_version_ < protocol_version || closed_)
    {
        co_return;
    }
    try
    {
        co_await write_control(command::synack, target.id, bytes_of(error));
    }
    catch (...)
    {
    }
}

pace::task<std::size_t> session::read(stream_state& target, std::span<std::byte> buffer)
{
    if (target.closed)
    {
        throw canceled();
    }
    if (config_.side == role::server && !target.reported)
    {
        co_await report(target, {});
    }
    if (buffer.empty())
    {
        co_return 0;
    }
    while (true)
    {
        if (target.closed)
        {
            throw canceled();
        }
        if (!target.rx.empty())
        {
            const auto available = target.rx.data();
            const auto size = std::min(buffer.size(), available.size());
            std::memcpy(buffer.data(), available.data(), size);
            target.rx.consume(size);
            target.space.notify();
            co_return size;
        }
        if (target.error)
        {
            throw std::system_error(
                target.error,
                target.error_text.empty() ? "anytls: stream failed" : target.error_text.c_str()
            );
        }
        if (target.finished)
        {
            co_return 0;
        }
        co_await target.readable.wait();
    }
}

pace::task<void> session::write(stream_state& target, std::span<const std::byte> bytes)
{
    if (target.closed)
    {
        throw canceled();
    }
    if (config_.side == role::server && !target.reported)
    {
        co_await report(target, {});
    }
    while (!bytes.empty())
    {
        co_await write_mutex_.lock();
        async_mutex::guard guard(write_mutex_);
        if (target.closed)
        {
            throw canceled();
        }
        if (closed_)
        {
            throw_closed();
        }
        if (target.finished)
        {
            throw std::system_error(
                target.error ? target.error : std::make_error_code(std::errc::broken_pipe),
                "anytls: stream finished"
            );
        }
        begin_write();
        // While padding is active one write is one packet, as in the references; afterwards big writes are split
        // so other streams get a turn.
        const auto batch = padding_active() ? bytes.size() : std::min(bytes.size(), write_batch);
        tx_.reserve(tx_.size() + batch + (batch / max_frame_data + 1) * frame_header_size);
        for (std::size_t offset = 0; offset < batch; offset += max_frame_data)
        {
            append_frame(tx_, command::psh, target.id, bytes.subspan(offset, std::min(max_frame_data, batch - offset)));
        }
        bytes = bytes.subspan(batch);
        try
        {
            co_await write_packet(tx_);
        }
        catch (const std::system_error& error)
        {
            close(error.code());
            throw;
        }
    }
}

pace::task<void> session::shutdown(stream_state& target)
{
    if (target.closed)
    {
        throw canceled();
    }
    if (target.finished)
    {
        co_return;
    }
    if (config_.side == role::server && !target.reported)
    {
        co_await report(target, {});
    }
    const auto id = target.id;
    finish(target, false, false, {});
    co_await write_control(command::fin, id, {});
}

void session::close_stream(stream_state& target) noexcept
{
    if (target.closed)
    {
        return;
    }
    target.closed = true;
    target.rx.consume(target.rx.size());
    const bool report_failure = config_.side == role::server && !target.reported;
    target.reported = true;
    if (!target.finished)
    {
        finish(target, true, report_failure, "anytls: stream closed by the server before it was used");
    }
    else
    {
        target.readable.notify();
        target.space.notify();
    }
}

void session::finish(stream_state& target, bool fin, bool report_failure, std::string report_error) noexcept
{
    if (target.finished)
    {
        return;
    }
    target.finished = true;
    streams_.erase(target.id);
    target.readable.notify();
    target.space.notify();
    if (fin && !closed_)
    {
        const bool report = report_failure && peer_version_ >= protocol_version;
        try
        {
            spawn_guarded(
                *io_,
                [](std::shared_ptr<session> self, std::uint32_t id, std::string error, bool report) -> pace::task<void>
                {
                    if (report)
                    {
                        co_await self->write_control(command::synack, id, bytes_of(error));
                    }
                    co_await self->write_control(command::fin, id, {});
                }(shared_from_this(), target.id, std::move(report_error), report)
            );
        }
        catch (...)
        {
        }
    }
    if (!closed_)
    {
        if (auto owner = config_.owner.lock())
        {
            owner->stream_finished(*this);
        }
    }
}

pace::task<std::vector<std::byte>> session::read_data(std::size_t length)
{
    std::vector<std::byte> data(length);
    co_await reader_.read_exact(data);
    co_return data;
}

pace::task<void> session::read_loop()
{
    std::error_code reason = std::make_error_code(std::errc::connection_reset);
    try
    {
        std::array<std::byte, frame_header_size> raw{};
        bool done = false;
        while (!closed_ && !done)
        {
            co_await reader_.read_exact(raw);
            const auto header = *decode_frame_header(raw);
            last_receive_ = std::chrono::steady_clock::now();
            heart_outstanding_ = false;
            // sing-box servers up to 1.14 never send cmdSYNACK for some streams, so sing-anytls disarms the
            // stream-open watchdog on any frame.
            open_timer_.cancel();
            const std::size_t length = header.length;
            switch (static_cast<command>(header.command))
            {
                case command::psh:
                    co_await handle_push(header.stream_id, length);
                    break;
                case command::syn:
                    co_await handle_syn(header.stream_id, length);
                    break;
                case command::synack:
                    co_await handle_synack(header.stream_id, length);
                    break;
                case command::fin:
                    co_await handle_fin(header.stream_id, length);
                    break;
                case command::settings:
                    co_await handle_settings(length);
                    break;
                case command::server_settings:
                    co_await handle_server_settings(length);
                    break;
                case command::update_padding_scheme:
                    co_await handle_update_padding(length);
                    break;
                case command::alert:
                    if (co_await handle_alert(length))
                    {
                        reason = std::make_error_code(std::errc::connection_aborted);
                        done = true;
                    }
                    break;
                case command::heart_request:
                    co_await reader_.discard(length);
                    co_await write_control(command::heart_response, header.stream_id, {});
                    break;
                default:
                    // cmdWaste, cmdHeartResponse and unknown commands: skip the data.
                    co_await reader_.discard(length);
                    break;
            }
        }
    }
    catch (const std::system_error& error)
    {
        reason = error.code();
    }
    catch (const std::exception&)
    {
        reason = std::make_error_code(std::errc::protocol_error);
    }
    close(reason);
}

pace::task<void> session::handle_push(std::uint32_t id, std::size_t length)
{
    if (length == 0)
    {
        co_return;
    }
    const auto found = streams_.find(id);
    if (found == streams_.end())
    {
        co_await reader_.discard(length);
        co_return;
    }
    const auto target = found->second;
    const auto space = target->rx.prepare(length);
    try
    {
        co_await reader_.read_exact(space);
    }
    catch (...)
    {
        target->rx.cancel();
        throw;
    }
    if (target->closed)
    {
        target->rx.cancel();
        co_return;
    }
    target->rx.commit(length);
    target->readable.notify();
    // Backpressure: stop reading the connection until the stream's reader makes room (see server.hpp).
    while (!target->finished && !target->closed && target->rx.size() >= config_.receive_limit)
    {
        co_await target->space.wait();
    }
}

pace::task<void> session::handle_syn(std::uint32_t id, std::size_t length)
{
    if (config_.side == role::client)
    {
        co_await reader_.discard(length);
        co_return;
    }
    if (!settings_received_)
    {
        constexpr std::string_view message = "client did not send its settings";
        try
        {
            co_await write_control(command::alert, 0, bytes_of(message));
        }
        catch (...)
        {
        }
        throw std::system_error(std::make_error_code(std::errc::protocol_error), "anytls: " + std::string(message));
    }
    co_await reader_.discard(length);
    if (streams_.contains(id))
    {
        co_return;
    }
    auto state = std::make_shared<stream_state>(id, *io_);
    streams_.emplace(id, state);
    if (auto owner = config_.owner.lock())
    {
        owner->stream_opened(shared_from_this(), std::move(state));
    }
    else
    {
        state->reported = true;
        finish(*state, true, false, {});
    }
}

pace::task<void> session::handle_synack(std::uint32_t id, std::size_t length)
{
    if (config_.side == role::server || length == 0)
    {
        co_await reader_.discard(length);
        co_return;
    }
    const auto message_data = co_await read_data(length);
    const auto message = text_of(message_data);
    const auto found = streams_.find(id);
    if (found != streams_.end())
    {
        const auto target = found->second;
        target->error = std::make_error_code(std::errc::connection_refused);
        target->error_text = "anytls: remote: " + message;
        finish(*target, true, false, {});
    }
}

pace::task<void> session::handle_fin(std::uint32_t id, std::size_t length)
{
    co_await reader_.discard(length);
    const auto found = streams_.find(id);
    if (found != streams_.end())
    {
        const auto target = found->second;
        target->reported = true;
        finish(*target, false, false, {});
    }
}

pace::task<void> session::handle_settings(std::size_t length)
{
    if (config_.side == role::client || length == 0)
    {
        co_await reader_.discard(length);
        co_return;
    }
    const auto values_data = co_await read_data(length);
    const auto values = parse_settings(values_data);
    settings_received_ = true;
    const auto scheme = config_.padding->load();
    const auto md5 = values.find("padding-md5");
    if ((md5 == values.end() || md5->second != scheme->md5()) && scheme->raw().size() <= max_frame_data)
    {
        co_await write_control(command::update_padding_scheme, 0, bytes_of(scheme->raw()));
    }
    const auto version_entry = values.find("v");
    const auto version = version_entry == values.end() ? std::nullopt : parse_go_int(version_entry->second);
    if (!version || *version < protocol_version)
    {
        co_return;
    }
    peer_version_ = static_cast<int>(std::min<std::int64_t>(*version, INT_MAX));
    const auto reply = encode_settings({{"v", std::to_string(protocol_version)}});
    co_await write_control(command::server_settings, 0, bytes_of(reply));
}

pace::task<void> session::handle_server_settings(std::size_t length)
{
    if (config_.side == role::server || length == 0)
    {
        co_await reader_.discard(length);
        co_return;
    }
    const auto values_data = co_await read_data(length);
    const auto values = parse_settings(values_data);
    const auto version_entry = values.find("v");
    const auto version = version_entry == values.end() ? std::nullopt : parse_go_int(version_entry->second);
    if (version && *version > 0)
    {
        peer_version_ = static_cast<int>(std::min<std::int64_t>(*version, INT_MAX));
    }
}

pace::task<void> session::handle_update_padding(std::size_t length)
{
    if (config_.side == role::server || length == 0)
    {
        co_await reader_.discard(length);
        co_return;
    }
    const auto raw_data = co_await read_data(length);
    const auto raw = text_of(raw_data);
    if (auto scheme = padding_scheme::parse(raw))
    {
        config_.padding->store(std::make_shared<const padding_scheme>(std::move(*scheme)));
    }
}

pace::task<bool> session::handle_alert(std::size_t length)
{
    if (length == 0)
    {
        co_return false;
    }
    const auto message_data = co_await read_data(length);
    const auto message = text_of(message_data);
    // Both references end the session on an alert; the client surfaces its text.
    for (auto& [id, state] : streams_)
    {
        state->error = std::make_error_code(std::errc::connection_aborted);
        state->error_text = "anytls: alert from server: " + message;
    }
    co_return true;
}
} // namespace tau::proxy::anytls::detail
