#include <pace/net/tcp.hpp>
#include <pace/runtime/operation.hpp>

#include <chrono>
#include <cstdint>
#include <format>
#include <system_error>

#include <edge/core/detail/proxy_types.hpp>
#include <edge/core/log.hpp>
#include <edge/core/outbound/proxy_io.hpp>
#include <edge/core/outbound/vless.hpp>
#include <tau/proxy/vless/tls.hpp>

namespace tau::edge
{
// Only numeric transport metadata crosses the diagnostic boundary. A failed
// stage includes its elapsed time. Stages not reached use -1, unknown ports 0.
struct vless_outbound::dial_trace
{
    using clock = std::chrono::steady_clock;
    clock::time_point start = clock::now();
    std::int64_t tcp_us = -1;
    std::int64_t tls_us = -1;
    std::uint16_t local_port = 0;

    std::int64_t elapsed() const
    {
        return std::chrono::duration_cast<std::chrono::microseconds>(clock::now() - start).count();
    }

    void connected(stream& transport)
    {
        tcp_us = elapsed();
        if (auto* native = dynamic_cast<stream_adapter<pace::tcp::stream>*>(&transport))
        {
            try
            {
                local_port = native->get().local_endpoint().port;
            }
            catch (const std::system_error&)
            {
                // A failed diagnostic lookup must not fail the connection.
            }
        }
    }

    void record(
        const session_meta& session,
        std::chrono::milliseconds timeout,
        std::string_view result,
        std::error_code code = {}
    ) const
    {
        const auto level = (result == "ok" || result == "pending") ? log::level::debug : log::level::info;
        if (log::current_level() > level)
        {
            return;
        }
        const auto category = !code                                        ? "none"
                              : code.category() == std::system_category()  ? "system"
                              : code.category() == std::generic_category() ? "generic"
                                                                           : "other";
        const auto total = elapsed();
        const auto phase = tcp_us < 0 ? "tcp" : tls_us < 0 ? "tls" : result == "ok" ? "ready" : "request";
        log::write(
            level,
            std::format(
                "reality_dial session={} client_port={} local_port={} phase={} result={} category={} code={} "
                "timeout_ms={} tcp_us={} tls_us={} request_us={} elapsed_us={}",
                session.id,
                session.source.port,
                local_port,
                phase,
                result,
                category,
                code.value(),
                timeout.count(),
                tcp_us < 0 ? total : tcp_us,
                tcp_us < 0   ? -1
                : tls_us < 0 ? total - tcp_us
                             : tls_us,
                tls_us < 0 ? -1 : total - tcp_us - tls_us,
                total
            )
        );
    }
};

vless_outbound::vless_outbound(std::string tag, vless_options options, outbound* detour)
    : tag_(std::move(tag))
    , options_(std::move(options))
    , client_({.id = options_.id, .flow = options_.flow})
    , detour_(detour)
{
    if (tag_.empty() || !options_.server.port || options_.tls.insecure || !options_.tls.enabled
        || options_.connect_timeout.count() <= 0)
    {
        throw std::invalid_argument("invalid VLESS gateway or TLS settings");
    }
    (void)detail::to_destination(options_.server);
    if (options_.reality
        && (options_.tls.server_name.empty() || !options_.tls.certificate_path.empty()
            || !options_.tls.certificate_pem.empty() || !options_.tls.alpn.empty()))
    {
        throw std::invalid_argument("REALITY requires a server name and public key only");
    }
    tls_ = detail::make_client_tls_config(options_.tls);
    if ((!options_.tls.certificate_path.empty() || !options_.tls.certificate_pem.empty()) && !tls_.trust)
    {
        throw std::invalid_argument("empty VLESS CA file");
    }
    if (options_.tls.server_name.empty())
    {
        options_.tls.server_name = options_.server.host;
    }
    if (!detour_)
    {
        direct_ = std::make_unique<direct_outbound>(tag_ + "/direct");
        detour_ = direct_.get();
    }
}

pace::task<std::unique_ptr<stream>> vless_outbound::transport(session_meta hop)
{
    auto channel = co_await detour_->connect(hop);
    co_return co_await detail::start_tls(std::move(channel), tls_, options_.tls.server_name);
}

pace::task<std::unique_ptr<tau::proxy::vless::xtls_connection>> vless_outbound::outer(
    session_meta hop,
    dial_trace* trace
)
{
    if (trace)
    {
        trace->record(hop, options_.connect_timeout, "pending");
    }
    auto channel = co_await detour_->connect(hop);
    if (trace)
    {
        trace->connected(*channel);
        trace->record(hop, options_.connect_timeout, "pending");
    }
    auto name = options_.tls.server_name;
    // The REALITY proof belongs to one handshake. Never cache its TLS config.
    auto config = options_.reality ? tau::proxy::reality::client_tls(*options_.reality) : tls_;
    if (options_.reality)
    {
        config.server_name = name;
        name.clear();
    }
    auto secured = co_await tau::proxy::vless::start_tls13(
        detail::owned_stream(std::move(channel)),
        std::move(config),
        pace::tls::role::client,
        std::move(name)
    );
    if (trace)
    {
        trace->tls_us = trace->elapsed() - trace->tcp_us;
        trace->record(hop, options_.connect_timeout, "pending");
    }
    co_return secured;
}

pace::task<std::unique_ptr<stream>> vless_outbound::connect(const session_meta& session)
{
    if (options_.reality || !options_.flow.empty())
    {
        dial_trace trace;
        auto* diagnostic = options_.reality ? &trace : nullptr;
        try
        {
            auto channel = co_await pace::with_deadline(
                pace::deadline::after(options_.connect_timeout),
                outer(detail::hop_session(session, options_.server, network::tcp), diagnostic)
            );
            auto stream = co_await client_.connect(std::move(channel), detail::to_destination(session.destination));
            if (diagnostic)
            {
                trace.record(session, options_.connect_timeout, "ok");
            }
            co_return stream;
        }
        catch (const std::system_error& error)
        {
            if (diagnostic)
            {
                const auto code = error.code();
                const auto cause = code == std::errc::timed_out            ? "timeout"
                                   : code == std::errc::operation_canceled ? "cancelled"
                                   : code == std::errc::connection_refused ? "refused"
                                   : code == std::errc::connection_reset   ? "reset"
                                                                           : "error";
                trace.record(session, options_.connect_timeout, cause, code);
            }
            throw;
        }
        catch (...)
        {
            if (diagnostic)
            {
                trace.record(session, options_.connect_timeout, "exception");
            }
            throw;
        }
    }
    auto channel = co_await pace::with_deadline(
        pace::deadline::after(options_.connect_timeout),
        transport(detail::hop_session(session, options_.server, network::tcp))
    );
    co_return co_await client_.connect(std::move(channel), detail::to_destination(session.destination));
}

pace::task<std::unique_ptr<datagram_session>> vless_outbound::open_datagram(const session_meta& session)
{
    if (options_.reality || !options_.flow.empty())
    {
        auto channel = co_await pace::with_deadline(
            pace::deadline::after(options_.connect_timeout),
            outer(detail::hop_session(session, options_.server, network::tcp))
        );
        auto result = co_await client_.open_datagram(std::move(channel), detail::to_destination(session.destination));
        co_return std::make_unique<detail::from_proxy_datagram>(std::move(result));
    }
    auto channel = co_await pace::with_deadline(
        pace::deadline::after(options_.connect_timeout),
        transport(detail::hop_session(session, options_.server, network::tcp))
    );
    auto result = co_await client_.open_datagram(std::move(channel), detail::to_destination(session.destination));
    co_return std::make_unique<detail::from_proxy_datagram>(std::move(result));
}
} // namespace tau::edge
