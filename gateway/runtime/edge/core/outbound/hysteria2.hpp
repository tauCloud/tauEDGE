#pragma once

#include <array>

#include <edge/core/detail/context_pool.hpp>
#include <edge/core/outbound.hpp>
#include <edge/core/outbound/tls.hpp>
#include <edge/core/resolver.hpp>
#include <tau/proxy/hysteria2/client.hpp>

namespace tau::edge
{
struct hysteria2_options
{
    target server;
    std::string password;
    outbound_tls_options tls;
    std::chrono::milliseconds connect_timeout{10000};
    std::uint64_t up = 0, down = 0;
    std::size_t connections = 4;
    bool use_cubic = true;
};

class hysteria2_outbound final : public outbound
{
public:
    hysteria2_outbound(std::string tag, hysteria2_options options, outbound* detour = nullptr);

    std::string_view tag() const noexcept override
    {
        return tag_;
    }

    pace::task<std::unique_ptr<stream>> connect(const session_meta& session) override;
    pace::task<std::unique_ptr<datagram_session>> open_datagram(const session_meta& session) override;

    void set_name_resolver(resolver* names) noexcept
    {
        names_ = names;
    }

    bool try_retire() noexcept
    {
        return loads_.try_retire() && clients_.try_retire() && lifetime_.use_count() == 1;
    }

private:
    using client = tau::proxy::hysteria2::client;
    pace::task<client*> pool(std::size_t index = 0);

    std::string tag_;
    hysteria2_options options_;
    std::shared_ptr<const pace::crypto::trust_store> trust_;
    outbound* detour_;
    resolver* names_ = nullptr;
    std::shared_ptr<void> lifetime_ = std::make_shared<int>(0);

    struct load
    {
        static constexpr std::size_t capacity = 4;
        std::array<std::shared_ptr<void>, capacity> tcp;
        std::shared_ptr<void> udp = std::make_shared<int>(0);
    };

    load* path_load();
    detail::context_pool<load> loads_;
    detail::context_pool<client> clients_;
};
} // namespace tau::edge
