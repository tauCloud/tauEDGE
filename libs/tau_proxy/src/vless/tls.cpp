#include <algorithm>
#include <cstddef>
#include <span>
#include <stdexcept>
#include <vector>

#include <tau/proxy/vless/tls.hpp>

namespace tau::proxy::vless::detail
{
namespace
{
class tls13_connection final : public xtls_connection
{
public:
    explicit tls13_connection(pace::tls::stream secured)
        : secured_(std::move(secured))
    {
    }

    [[nodiscard]] bool is_tls13() const noexcept override
    {
        return true;
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return secured_.context();
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        if (raw_read_)
        {
            throw std::logic_error("VLESS: TLS read after switching to raw transport");
        }
        if (buffer.empty())
        {
            co_return 0;
        }
        // A single read from TCP may contain both the last encrypted block and the first raw bytes.
        // read_record() leaves anything beyond the block's record untouched.
        while (pending_.empty())
        {
            auto record = co_await secured_.read_record();
            if (!record)
            {
                co_return 0;
            }
            pending_ = std::move(*record);
        }
        co_return take(buffer);
    }

    pace::task<std::size_t> read_raw(std::span<std::byte> buffer) override
    {
        if (!raw_read_)
        {
            auto unread = co_await secured_.leave_read();
            raw_read_ = true;
            if (pending_.empty())
            {
                pending_ = std::move(unread);
            }
            else
            {
                // A small read may still have plaintext from the final record ahead of TLS's wire prefix.
                pending_.insert(pending_.end(), unread.begin(), unread.end());
            }
        }
        if (!pending_.empty())
        {
            co_return take(buffer);
        }
        co_return co_await secured_.read_raw(buffer);
    }

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        return secured_.write_all(bytes);
    }

    pace::task<void> write_raw(std::span<const std::byte> bytes) override
    {
        if (!raw_write_)
        {
            co_await secured_.leave_write();
            raw_write_ = true;
        }
        co_await secured_.write_raw(bytes);
    }

    pace::task<void> shutdown_write() override
    {
        return secured_.shutdown_write();
    }

    void close() noexcept override
    {
        secured_.close();
    }

private:
    std::size_t take(std::span<std::byte> buffer)
    {
        const auto count = (std::min)(buffer.size(), pending_.size() - offset_);
        std::copy_n(pending_.data() + offset_, count, buffer.data());
        offset_ += count;
        if (offset_ == pending_.size())
        {
            pending_.clear();
            offset_ = 0;
        }
        return count;
    }

    pace::tls::stream secured_;
    std::vector<std::byte> pending_;
    std::size_t offset_ = 0;
    bool raw_read_ = false;
    bool raw_write_ = false;
};
} // namespace

void require_tls13(pace::tls::config& config)
{
    using version = pace::tls::protocol_version;
    if (config.version == version::tls12)
    {
        throw std::invalid_argument("VLESS: xtls-rprx-vision needs TLS 1.3");
    }
    config.version = version::tls13;
    // PACE selects a virtual host's protocol version independently from the listener's.
    for (auto& [name, host] : config.server_names)
    {
        if (!host || host->version == version::tls12)
        {
            throw std::invalid_argument("VLESS: xtls-rprx-vision needs TLS 1.3 on " + name);
        }
        if (host->version == version::automatic)
        {
            auto selected = std::make_shared<pace::tls::config>(*host);
            selected->version = version::tls13;
            host = std::move(selected);
        }
    }
}

pace::task<std::unique_ptr<xtls_connection>> handshake_tls13(pace::tls::stream secured, std::string peer_name)
{
    co_await secured.handshake(std::move(peer_name));
    co_return std::make_unique<tls13_connection>(std::move(secured));
}
} // namespace tau::proxy::vless::detail
