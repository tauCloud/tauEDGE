#include <pace/crypto/key_exchange.hpp>
#include <pace/crypto/primitives.hpp>

#include <algorithm>
#include <chrono>
#include <stdexcept>

#include <tau/proxy/reality/client.hpp>

namespace tau::proxy::reality
{
namespace
{
struct proof
{
    x25519_key key{};
    bool ready = false;

    ~proof()
    {
        pace::crypto::erase(key);
    }
};
} // namespace

pace::tls::config client_tls(const client_options& options)
{
    if (options.public_key == x25519_key{})
    {
        throw std::invalid_argument("REALITY: missing server public key");
    }
    auto state = std::make_shared<proof>();
    pace::tls::config cfg;
    cfg.version = pace::tls::protocol_version::tls13;
    cfg.fingerprint = pace::tls::fingerprints::chrome();
    cfg.alpn = {"h2", "http/1.1"};
    cfg.finalize_client_hello = [state, options](pace::tls::client_hello_builder& hello)
    {
        if (state->ready || hello.hello_retried())
        {
            throw std::invalid_argument("REALITY requires a fresh ClientHello");
        }
        using group = pace::crypto::named_group;
        const auto groups = hello.key_share_groups();
        const auto scalar = hello.ephemeral_private_key(
            std::ranges::find(groups, group::x25519) != groups.end() ? group::x25519 : group::x25519_mlkem768
        );
        if (scalar.size() != 32)
        {
            throw std::invalid_argument("REALITY requires an X25519 share");
        }
        state->key = auth_key(std::span(scalar).first<32>(), options.public_key, hello.random());
        hello.resize_session_id(32);
        auto message = hello.serialized_without_session_id();
        const auto seconds =
            std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
                .count();
        seal_session_id(state->key, {{0, 1, 0}, static_cast<std::uint32_t>(seconds), options.short_id}, message);
        std::copy_n(message.begin() + 39, 32, hello.mutable_session_id().begin());
        state->ready = true;
    };
    // REALITY uses a zero-time ephemeral certificate. No Web PKI or insecure fallback.
    cfg.allow_empty_peer_name = true;
    cfg.unoffered_signature_schemes = {pace::crypto::signature_scheme::ed25519};
    cfg.verify_validity_period = false;
    cfg.verify_peer = [state](const pace::crypto::certificate_chain& chain)
    { return state->ready && !chain.empty() && verify_certificate(chain.front(), state->key); };
    return cfg;
}
} // namespace tau::proxy::reality
