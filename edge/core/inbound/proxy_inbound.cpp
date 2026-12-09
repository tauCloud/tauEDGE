#include <pace/runtime/operation.hpp>

#include <array>
#include <charconv>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/detail/session_text.hpp>
#include <edge/core/inbound/detail/protocols.hpp>
#include <edge/core/inbound/proxy_inbound.hpp>
#include <edge/core/log.hpp>

namespace tau::edge
{
namespace
{
void validate(const proxy_inbound_options& options)
{
    if (options.max_connections == 0)
    {
        throw std::invalid_argument("proxy inbound: max_connections must be at least 1");
    }
    if (options.handshake_timeout <= std::chrono::milliseconds::zero())
    {
        throw std::invalid_argument("proxy inbound: handshake_timeout must be positive");
    }
    for (const auto& user : options.users)
    {
        if (user.username.empty() || user.username.size() > 255 || user.username.find(':') != std::string::npos)
        {
            throw std::invalid_argument("proxy inbound: a username needs 1 to 255 bytes and no ':'");
        }
        if (user.password.empty() || user.password.size() > 255)
        {
            throw std::invalid_argument("proxy inbound: a password needs 1 to 255 bytes");
        }
    }
}

/// Decrements the connection count however the connection ends.
struct connection_count
{
    std::size_t& active;

    ~connection_count()
    {
        --active;
    }
};
} // namespace

proxy_inbound::proxy_inbound(
    pace::io_context& io,
    proxy_inbound_options options,
    session_handler& handler,
    std::string_view type
)
    : io_(io)
    , options_((validate(options), std::move(options)))
    , type_(type)
    , handler_(handler)
    , listener_(io, options_.listen)
{
}

proxy_inbound::~proxy_inbound() = default;

pace::task<void> proxy_inbound::run()
{
    if (std::exchange(ran_, true))
    {
        throw std::logic_error("tau::edge::proxy_inbound::run() runs once");
    }
    if (stop_requested_.load(std::memory_order_relaxed))
    {
        listener_.close();
        co_return;
    }
    running_ = true;
    std::exception_ptr failure;
    try
    {
        co_await pace::with_cancellation(
            stop_source_.token(),
            [this]() { return pace::with_task_group([this](pace::task_group& group) { return accept_loop(group); }); }
        );
    }
    catch (const std::system_error& error)
    {
        if (error.code() != std::errc::operation_canceled || !stop_requested_.load(std::memory_order_relaxed))
        {
            failure = std::current_exception();
        }
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    running_ = false;
    listener_.close();
    if (failure)
    {
        std::rethrow_exception(failure);
    }
}

void proxy_inbound::stop() noexcept
{
    stop_requested_.store(true, std::memory_order_relaxed);
    stop_source_.request_cancellation();
}

pace::task<void> proxy_inbound::accept_loop(pace::task_group& group)
{
    struct publish
    {
        pace::task_group*& slot;

        ~publish()
        {
            slot = nullptr;
        }
    } published{group_};

    group_ = &group;
    log::debug(
        "{}: listening on {}",
        options_.tag,
        detail::format_target({listener_.local_endpoint().address, listener_.local_endpoint().port})
    );
    while (true)
    {
        auto client = co_await listener_.accept();
        if (active_ >= options_.max_connections)
        {
            log::debug(
                "{}: connection limit ({}) reached, closing a new connection",
                options_.tag,
                options_.max_connections
            );
            client.close();
            continue;
        }
        ++active_;
        try
        {
            (void)group.spawn(connection(std::move(client)));
        }
        catch (...)
        {
            --active_;
            throw;
        }
    }
}

pace::task<void> proxy_inbound::connection(pace::tcp::stream client)
{
    connection_count count{active_};
    try
    {
        co_await serve(std::move(client), pace::deadline::after(options_.handshake_timeout));
    }
    catch (const std::system_error& error)
    {
        if (!detail::is_cancellation(error.code()) || error.code() == std::errc::timed_out)
        {
            log::debug("{}: connection ended: {}", options_.tag, error.what());
        }
    }
    catch (const std::exception& error)
    {
        log::debug("{}: connection ended: {}", options_.tag, error.what());
    }
}

bool proxy_inbound::spawn_session(pace::task<void> session)
{
    if (!group_)
    {
        return false;
    }
    ++sessions_;
    try
    {
        (void)group_->spawn(spawned(std::move(session)));
    }
    catch (...)
    {
        --sessions_;
        return false;
    }
    return true;
}

pace::task<void> proxy_inbound::spawned(pace::task<void> session)
{
    struct count
    {
        std::size_t& sessions;

        ~count()
        {
            --sessions;
        }
    } counted{sessions_};

    try
    {
        co_await std::move(session);
    }
    catch (const std::system_error& error)
    {
        if (!detail::is_cancellation(error.code()))
        {
            log::debug("{}: session ended: {}", options_.tag, error.what());
        }
    }
    catch (const std::exception& error)
    {
        log::debug("{}: session ended: {}", options_.tag, error.what());
    }
}

pace::tcp::endpoint proxy_inbound::local_endpoint() const
{
    return listener_.local_endpoint();
}

target proxy_inbound::bound_address() const
{
    auto endpoint = listener_.local_endpoint();
    return target{.host = detail::unmap_ipv4(std::move(endpoint.address)), .port = endpoint.port};
}

std::size_t proxy_inbound::spawned_sessions() const noexcept
{
    return sessions_;
}

bool proxy_inbound::running() const noexcept
{
    return running_;
}

std::size_t proxy_inbound::connections() const noexcept
{
    return active_;
}

const std::string& proxy_inbound::tag() const noexcept
{
    return options_.tag;
}

std::string_view proxy_inbound::type() const noexcept
{
    return type_;
}

const proxy_inbound_options& proxy_inbound::options() const noexcept
{
    return options_;
}

pace::io_context& proxy_inbound::context() const noexcept
{
    return io_;
}

namespace detail
{
std::chrono::milliseconds remaining(pace::deadline until) noexcept
{
    const auto left = std::chrono::ceil<std::chrono::milliseconds>(until.time() - pace::deadline::clock::now());
    return std::max(left, std::chrono::milliseconds(1));
}

std::string unmap_ipv4(std::string address)
{
    constexpr std::string_view prefix = "::ffff:";
    if (address.size() > prefix.size() && address.starts_with(prefix)
        && address.find('.', prefix.size()) != std::string::npos)
    {
        address.erase(0, prefix.size());
    }
    return address;
}

namespace
{
bool equal_constant_time(std::string_view a, std::string_view b) noexcept
{
    unsigned char difference = a.size() == b.size() ? 0 : 1;
    for (std::size_t i = 0; i < a.size(); ++i)
    {
        difference |= static_cast<unsigned char>(a[i] ^ (i < b.size() ? b[i] : 0));
    }
    return difference == 0;
}
} // namespace

bool check_user(const std::vector<proxy_user>& users, std::string_view username, std::string_view password) noexcept
{
    bool found = false;
    for (const auto& user : users)
    {
        // Both comparisons always run, so the time does not tell which one failed.
        const bool name = equal_constant_time(user.username, username);
        const bool secret = equal_constant_time(user.password, password);
        found = found || (name && secret);
    }
    return found;
}

std::optional<target> parse_authority(std::string_view text, std::uint16_t default_port)
{
    std::string_view host;
    std::string_view port;
    if (text.starts_with('['))
    {
        const auto close = text.find(']');
        if (close == std::string_view::npos)
        {
            return std::nullopt;
        }
        host = text.substr(1, close - 1);
        const auto rest = text.substr(close + 1);
        if (!rest.empty())
        {
            if (!rest.starts_with(':'))
            {
                return std::nullopt;
            }
            port = rest.substr(1);
            if (port.empty())
            {
                return std::nullopt;
            }
        }
        if (host.find(':') == std::string_view::npos)
        {
            return std::nullopt; // brackets are for IPv6 literals only
        }
    }
    else
    {
        const auto colon = text.rfind(':');
        if (colon != std::string_view::npos)
        {
            if (text.find(':') != colon)
            {
                return std::nullopt; // an unbracketed IPv6 literal is ambiguous
            }
            host = text.substr(0, colon);
            port = text.substr(colon + 1);
            if (port.empty())
            {
                return std::nullopt;
            }
        }
        else
        {
            host = text;
        }
    }
    if (host.empty())
    {
        return std::nullopt;
    }
    std::uint16_t number = default_port;
    if (!port.empty())
    {
        const auto [end, error] = std::from_chars(port.data(), port.data() + port.size(), number);
        if (error != std::errc{} || end != port.data() + port.size())
        {
            return std::nullopt;
        }
    }
    if (number == 0)
    {
        return std::nullopt;
    }
    return target{.host = std::string(host), .port = number};
}

std::optional<std::string> decode_base64(std::string_view text)
{
    constexpr auto table = []
    {
        std::array<int, 256> values{};
        values.fill(-1);
        constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (std::size_t i = 0; i < alphabet.size(); ++i)
        {
            values[static_cast<unsigned char>(alphabet[i])] = static_cast<int>(i);
        }
        return values;
    }();
    if (text.size() % 4 != 0)
    {
        return std::nullopt;
    }
    std::string out;
    out.reserve(text.size() / 4 * 3);
    for (std::size_t i = 0; i < text.size(); i += 4)
    {
        const bool last = i + 4 == text.size();
        unsigned value = 0;
        int padding = 0;
        for (std::size_t j = 0; j < 4; ++j)
        {
            const auto c = static_cast<unsigned char>(text[i + j]);
            if (c == '=' && last && j >= 2)
            {
                ++padding;
                value <<= 6;
                continue;
            }
            if (padding > 0 || table[c] < 0)
            {
                return std::nullopt;
            }
            value = (value << 6) | static_cast<unsigned>(table[c]);
        }
        out.push_back(static_cast<char>((value >> 16) & 0xff));
        if (padding < 2)
        {
            out.push_back(static_cast<char>((value >> 8) & 0xff));
        }
        if (padding < 1)
        {
            out.push_back(static_cast<char>(value & 0xff));
        }
    }
    return out;
}
} // namespace detail
} // namespace tau::edge
