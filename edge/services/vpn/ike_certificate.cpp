#include <algorithm>
#include <stdexcept>
#include <string_view>
#include <utility>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <edge/services/vpn/ike_certificate.hpp>
#include <edge/services/vpn/ike_password.hpp>
#include <tau/vpn/ike_wire.hpp>

namespace tau::edge::services::vpn
{
namespace
{
namespace ike = tau::vpn::ikev2;
using bytes = std::span<const std::byte>;
using packet = std::vector<std::byte>;
using context = std::shared_ptr<SSL_CTX>;
using cert = std::shared_ptr<X509>;

cert parse(bytes der)
{
    if (der.empty() || der.size() > 4096)
    {
        throw std::invalid_argument("IKEv2 leaf must fit in 4096 bytes");
    }
    const auto* p = reinterpret_cast<const unsigned char*>(der.data());
    cert result(d2i_X509(nullptr, &p, static_cast<long>(der.size())), X509_free);
    if (!result || p != reinterpret_cast<const unsigned char*>(der.data() + der.size())
        || X509_check_ca(result.get()) != 0 || !X509_get0_pubkey(result.get())
        || EVP_PKEY_get_security_bits(X509_get0_pubkey(result.get())) < 128
        || !(X509_get_key_usage(result.get()) & KU_DIGITAL_SIGNATURE))
    {
        throw std::invalid_argument("IKEv2 requires a signing end-entity certificate with at least 128 security bits");
    }
    return result;
}

bool current(X509* x)
{
    return X509_cmp_current_time(X509_get0_notBefore(x)) < 0 && X509_cmp_current_time(X509_get0_notAfter(x)) > 0;
}

// PACE 1.2.0 does not expose a TLS exporter. Keep the provider adapter here,
// outside tau_vpn and the gateway-only build. The only application data is
// the protected success byte defined in RFC 9190.
class exchange
{
public:
    exchange(const context& config, cert peer)
        : peer_(std::move(peer))
        , tls_(SSL_new(config.get()), SSL_free)
    {
        if (!tls_)
        {
            throw std::runtime_error("cannot allocate EAP-TLS");
        }
        SSL_set0_rbio(tls_.get(), BIO_new(BIO_s_mem()));
        SSL_set0_wbio(tls_.get(), BIO_new(BIO_s_mem()));
        if (!SSL_get_rbio(tls_.get()) || !SSL_get_wbio(tls_.get()))
        {
            throw std::bad_alloc();
        }
        SSL_set_accept_state(tls_.get());
    }

    std::optional<ike::eap_step> step(bytes input)
    {
        if (!id_)
        {
            if (!input.empty())
            {
                return {};
            }
            return request(0x20, {});
        }
        if (input.size() < 6 || input[0] != std::byte{2} || input[1] != std::byte{id_}
            || tau::vpn::detail::load_be<std::uint16_t>(input, 2) != input.size() || input[4] != std::byte{13})
        {
            return {};
        }
        const auto flags = std::to_integer<unsigned>(input[5]);
        input = input.subspan(6);
        if (flags & 0x3f)
        {
            return {};
        }
        if (!output_.empty() || complete_)
        {
            if (flags || !input.empty())
            {
                return {};
            }
            if (!output_.empty())
            {
                return fragment();
            }
            constexpr std::string_view label = "EXPORTER_EAP_TLS_Key_Material";
            constexpr unsigned char type = 13;
            pace::crypto::secret_buffer material(128);
            if (SSL_export_keying_material(
                    tls_.get(),
                    reinterpret_cast<unsigned char*>(material.data()),
                    material.size(),
                    label.data(),
                    label.size(),
                    &type,
                    1,
                    1
                )
                != 1)
            {
                return {};
            }
            material.resize(64);
            return ike::eap_step{{std::byte{3}, std::byte{id_}, std::byte{}, std::byte{4}}, std::move(material)};
        }
        if (flags & 0x80)
        {
            if (expected_ || input.size() < 4)
            {
                return {};
            }
            expected_ = tau::vpn::detail::load_be<std::uint32_t>(input, 0);
            if (!expected_ || expected_ > 65536)
            {
                return {};
            }
            input = input.subspan(4);
        }
        if (input.empty() || (!(flags & 0x80) && !expected_ && (flags & 0x40)))
        {
            return {};
        }
        if (!expected_)
        {
            expected_ = input.size();
        }
        if (data_.size() + input.size() > expected_)
        {
            return {};
        }
        data_.insert(data_.end(), input.begin(), input.end());
        if (flags & 0x40)
        {
            if (data_.size() >= expected_)
            {
                return {};
            }
            return request(0, {});
        }
        if (data_.size() != expected_)
        {
            return {};
        }
        auto* tls = tls_.get();
        if (BIO_write(SSL_get_rbio(tls), data_.data(), static_cast<int>(expected_)) != static_cast<int>(expected_))
        {
            return {};
        }
        data_.clear();
        expected_ = 0;
        ERR_clear_error();
        const int rc = SSL_do_handshake(tls);
        if (rc == 1)
        {
            if (!SSL_get0_peer_certificate(tls) || SSL_get_verify_result(tls) != X509_V_OK
                || X509_cmp(SSL_get0_peer_certificate(tls), peer_.get()) != 0 || SSL_session_reused(tls)
                || BIO_ctrl_pending(SSL_get_rbio(tls)))
            {
                return {};
            }
            const unsigned char success = 0;
            if (SSL_write(tls, &success, 1) != 1)
            {
                return {};
            }
            complete_ = true;
        }
        else if (SSL_get_error(tls, rc) != SSL_ERROR_WANT_READ)
        {
            return {};
        }
        auto* out = SSL_get_wbio(tls);
        const auto n = BIO_ctrl_pending(out);
        if (!n || n > 65536)
        {
            return {};
        }
        output_.resize(n);
        if (BIO_read(out, output_.data(), static_cast<int>(n)) != static_cast<int>(n))
        {
            return {};
        }
        return fragment();
    }

private:
    ike::eap_step request(unsigned flags, bytes content)
    {
        ++id_;
        packet
            out{std::byte{1}, std::byte{id_}, std::byte{}, std::byte{}, std::byte{13}, static_cast<std::byte>(flags)};
        if (flags & 0x80)
        {
            out.resize(10);
            tau::vpn::detail::store_be(out, 6, static_cast<std::uint32_t>(output_.size()));
        }
        out.insert(out.end(), content.begin(), content.end());
        tau::vpn::detail::store_be(out, 2, static_cast<std::uint16_t>(out.size()));
        return {std::move(out), {}};
    }

    ike::eap_step fragment()
    {
        constexpr std::size_t limit = 1024;
        const auto n = std::min(limit, output_.size() - offset_);
        const bool more = offset_ + n < output_.size();
        auto result = request(more ? (offset_ ? 0x40 : 0xc0) : 0, bytes(output_).subspan(offset_, n));
        offset_ += n;
        if (!more)
        {
            offset_ = 0;
            output_.clear();
        }
        return result;
    }

    cert peer_;
    std::unique_ptr<SSL, decltype(&SSL_free)> tls_;
    std::uint8_t id_ = 0;
    packet data_, output_;
    std::size_t expected_ = 0, offset_ = 0;
    bool complete_ = false;
};
} // namespace

std::shared_ptr<const ike::certificate_auth> ike_password_certificate(
    std::shared_ptr<const pace::crypto::credentials> server,
    const std::string& local_name,
    const std::string& peer_name,
    bytes password
)
{
    if (server->chain().size() != 1 || local_name.empty())
    {
        throw std::invalid_argument("EAP-MSCHAPv2 requires one server leaf and a DNS identity");
    }
    const auto local = parse(server->chain().front());
    constexpr unsigned flags = X509_CHECK_FLAG_NO_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT;
    if (X509_check_host(local.get(), local_name.data(), local_name.size(), flags, nullptr) != 1)
    {
        throw std::invalid_argument("EAP-MSCHAPv2 gateway DNS identity does not match the certificate");
    }
    auto auth = std::make_shared<ike::certificate_auth>();
    auth->identity = std::move(server);
    auth->valid = [local] { return current(local.get()); };
    auth->start_eap = password_method(peer_name, local_name, password);
    return auth;
}

std::shared_ptr<const ike::certificate_auth> ike_certificate(
    std::shared_ptr<const pace::crypto::credentials> server,
    const std::string& key_path,
    const std::string& peer_pem,
    bool eap,
    const std::string& local_name,
    const std::string& peer_name
)
{
    auto auth = std::make_shared<ike::certificate_auth>();
    auto chain = pace::crypto::certificates_from_pem(peer_pem);
    if (chain.size() != 1 || server->chain().size() != 1)
    {
        throw std::invalid_argument("IKEv2 requires single pinned leaf certificates");
    }
    auto local = parse(server->chain().front()), peer = parse(chain.front());
    const auto matches = [](const cert& leaf, const std::string& name)
    {
        constexpr unsigned flags = X509_CHECK_FLAG_NO_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT;
        return name.empty() || X509_check_host(leaf.get(), name.data(), name.size(), flags, nullptr) == 1;
    };
    if (!matches(local, local_name) || !matches(peer, peer_name))
    {
        throw std::invalid_argument("IKEv2 FQDN identity must match a DNS subjectAltName on its pinned certificate");
    }
    char group[80]{};
    if (!eap
        && (!EVP_PKEY_is_a(X509_get0_pubkey(peer.get()), "EC")
            || EVP_PKEY_get_group_name(X509_get0_pubkey(peer.get()), group, sizeof(group), nullptr) != 1
            || std::string_view(group) != "prime256v1"))
    {
        throw std::invalid_argument("IKEv2 signature authentication requires P-256");
    }
    auth->identity = std::move(server);
    auth->pinned = std::move(chain.front());
    auth->valid = [local, peer] { return current(local.get()) && current(peer.get()); };
    if (eap)
    {
        context ctx(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
        if (ctx)
        {
            SSL_CTX_set_default_passwd_cb(ctx.get(), [](char*, int, int, void*) -> int { return 0; });
        }
        if (!ctx || !SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION)
            || !SSL_CTX_set_max_proto_version(ctx.get(), TLS1_3_VERSION)
            || !SSL_CTX_use_certificate(ctx.get(), local.get())
            || !SSL_CTX_use_PrivateKey_file(ctx.get(), key_path.c_str(), SSL_FILETYPE_PEM)
            || !SSL_CTX_check_private_key(ctx.get()) || !SSL_CTX_set_num_tickets(ctx.get(), 0))
        {
            throw std::invalid_argument("invalid EAP-TLS credentials");
        }
        SSL_CTX_set_session_cache_mode(ctx.get(), SSL_SESS_CACHE_OFF);
        SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        // The configured unique leaf is the trust anchor. No system CA fallback.
        auto* store = SSL_CTX_get_cert_store(ctx.get());
        if (!X509_STORE_add_cert(store, peer.get()) || !X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN))
        {
            throw std::invalid_argument("cannot pin EAP-TLS certificate");
        }
        auth->start_eap = [ctx, peer]
        {
            auto state = std::make_shared<exchange>(ctx, peer);
            return [state](bytes input) { return state->step(input); };
        };
    }
    return auth;
}
} // namespace tau::edge::services::vpn
