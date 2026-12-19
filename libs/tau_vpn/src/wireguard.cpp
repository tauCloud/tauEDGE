#include <pace/crypto/key_exchange.hpp>
#include <pace/crypto/primitives.hpp>
#include <pace/runtime/base64.hpp>

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

#include <tau/vpn/wireguard.hpp>

// https://www.wireguard.com/protocol/ (Noise_IKpsk2, WireGuard v1).
namespace tau::vpn::wireguard
{
namespace
{
using namespace std::chrono_literals;
namespace crypto = pace::crypto;
using secret = crypto::secret_buffer;
using bytes = std::span<const std::byte>;
using writable = std::span<std::byte>;
using time_point = peer::clock::time_point;
using timestamp = std::array<std::byte, 12>;
using tag = std::array<std::byte, 16>;
constexpr auto blake = crypto::hash::blake2s_256;
constexpr auto cipher = crypto::cipher::chacha20_poly1305;
constexpr auto reject_after = 180s;
constexpr auto reject_messages = std::numeric_limits<std::uint64_t>::max() - 8192;
constexpr auto rekey_messages = std::uint64_t{1} << 60;
constexpr std::size_t max_datagram = 65507;

bytes text(std::string_view value)
{
    return std::as_bytes(std::span(value));
}

template <typename T>
T little(bytes input)
{
    T result = 0;
    for (std::size_t i = 0; i < sizeof(T); ++i)
    {
        result |= std::to_integer<T>(input[i]) << (i * 8);
    }
    return result;
}

template <typename T>
void put_little(writable output, T value)
{
    for (std::size_t i = 0; i < sizeof(T); ++i)
    {
        output[i] = static_cast<std::byte>(value >> (i * 8));
    }
}

std::array<std::byte, crypto::aead::nonce_size> nonce(std::uint64_t counter)
{
    std::array<std::byte, crypto::aead::nonce_size> result{};
    put_little(writable(result).subspan(4), counter);
    return result;
}

timestamp tai64n()
{
    using namespace std::chrono;
    const auto now = system_clock::now().time_since_epoch();
    const auto secs = floor<seconds>(now);
    timestamp result{};
    put_little(result, std::uint64_t{0x400000000000000a} + static_cast<std::uint64_t>(secs.count()));
    // Drop low-resolution timing information, as in WireGuard's TAI64N implementation.
    const auto nanos = static_cast<std::uint32_t>(duration_cast<nanoseconds>(now - secs).count()) & 0xff000000u;
    put_little(writable(result).subspan(8), nanos);
    std::ranges::reverse(writable(result).first(8));
    std::ranges::reverse(writable(result).last(4));
    return result;
}

key hash(bytes first, bytes second = {})
{
    crypto::hash_context digest(blake);
    digest.update(first);
    digest.update(second);
    key result{};
    digest.finish(result);
    return result;
}

secret derive(bytes chaining_key, bytes input, std::size_t blocks)
{
    const auto extracted = crypto::hkdf_extract(blake, chaining_key, input);
    return crypto::hkdf_expand(blake, extracted, {}, blocks * 32);
}

struct transcript
{
    explicit transcript(const key& responder)
    {
        const auto initial = hash(text("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"));
        chain.assign(initial);
        digest = hash(hash(initial, text("WireGuard v1 zx2c4 Jason@zx2c4.com")), responder);
    }

    void mix(bytes value)
    {
        digest = hash(digest, value);
    }

    void mix_key(bytes value)
    {
        chain = derive(chain, value, 1);
    }

    void ephemeral(bytes share)
    {
        mix(share);
        mix_key(share);
    }

    // IK takes the second HKDF block as the encryption key. The psk2 token also mixes a block into the hash.
    crypto::aead box(bytes input, crypto::direction direction, bool psk)
    {
        const auto blocks = derive(chain, input, psk ? 3 : 2);
        chain.assign(bytes(blocks).first(32));
        if (psk)
        {
            mix(bytes(blocks).subspan(32, 32));
        }
        return crypto::aead(cipher, direction, bytes(blocks).last(32));
    }

    void seal(bytes input, bytes plaintext, writable output, bool psk = false)
    {
        std::ranges::copy(plaintext, output.begin());
        auto encrypt = box(input, crypto::direction::encrypt, psk);
        encrypt.seal(nonce(0), digest, output);
        mix(output);
    }

    bool open(bytes input, bytes encrypted, writable plaintext, bool psk = false)
    {
        secret buffer;
        buffer.assign(encrypted);
        auto decrypt = box(input, crypto::direction::decrypt, psk);
        if (!decrypt.open(nonce(0), digest, buffer))
        {
            return false;
        }
        std::copy_n(buffer.begin(), plaintext.size(), plaintext.begin());
        mix(encrypted);
        return true;
    }

    secret chain;
    key digest;
};

key mac_key(const key& recipient)
{
    return hash(text("mac1----"), recipient);
}

bool verify_mac(bytes message, const key& recipient)
{
    return crypto::verify_blake2s_mac_128(
        mac_key(recipient),
        message.first(message.size() - 32),
        message.last(32).first(16)
    );
}

struct incoming
{
    transcript noise;
    key initiator{};
};

// Check MAC1 before any DH operation on a received initiation. The first decryption provides a lookup key only.
std::optional<incoming> identify(std::span<const std::byte, 32> local, const key& own_public, bytes message)
{
    if (classify(message) != message_type::handshake_initiation || !verify_mac(message, own_public))
    {
        return {};
    }
    incoming value{transcript(own_public)};
    const auto ephemeral = message.subspan(8, 32);
    value.noise.ephemeral(ephemeral);
    try
    {
        const auto shared = crypto::x25519_shared(local, ephemeral);
        if (!value.noise.open(shared, message.subspan(40, 48), value.initiator))
        {
            return {};
        }
    }
    catch (const std::system_error& error)
    {
        if (error.code() != std::errc::protocol_error)
        {
            throw;
        }
        return {};
    }
    return value;
}

// RFC 6479. Reserve one word of slack so recycling a word never drops an in-window counter.
struct replay_window
{
    bool accept(std::uint64_t counter)
    {
        constexpr std::uint64_t words = 128;
        if (counter < highest && highest - counter > (words - 1) * 64)
        {
            return false;
        }
        const auto block = counter / 64;
        if (counter > highest)
        {
            const auto distance = std::min(words, block - highest / 64);
            for (std::uint64_t i = 0; i < distance; ++i)
            {
                seen[(block - i) % words] = 0;
            }
            highest = counter;
        }
        auto& word = seen[block % words];
        const auto bit = std::uint64_t{1} << (counter % 64);
        if (word & bit)
        {
            return false;
        }
        word |= bit;
        return true;
    }

    std::array<std::uint64_t, 128> seen{};
    std::uint64_t highest = 0;
};

struct transport
{
    transport(bytes keys, bool initiator, std::uint32_t local, std::uint32_t remote, time_point now)
        : send(cipher, crypto::direction::encrypt, initiator ? keys.first(32) : keys.last(32))
        , receive(cipher, crypto::direction::decrypt, initiator ? keys.last(32) : keys.first(32))
        , local(local)
        , remote(remote)
        , birth(now)
        , initiator(initiator)
    {
    }

    crypto::aead send;
    crypto::aead receive;
    std::uint32_t local;
    std::uint32_t remote;
    time_point birth;
    bool initiator;
    bool rekey_on_receive = false;
    std::uint64_t counter = 0;
    replay_window replay;
};

struct attempt
{
    transcript noise;
    std::uint32_t index;
    time_point birth;
    crypto::key_exchange ephemeral{crypto::named_group::x25519};
};

std::optional<std::size_t> ip_length(bytes data)
{
    if (data.empty())
    {
        return 0;
    }
    if (data.size() < 20)
    {
        return {};
    }
    const auto version = std::to_integer<unsigned>(data[0]) >> 4;
    const auto read16 = [&](std::size_t i)
    { return (std::to_integer<std::size_t>(data[i]) << 8) | std::to_integer<std::size_t>(data[i + 1]); };
    if (version == 4)
    {
        const auto length = read16(2);
        const auto header = (std::to_integer<unsigned>(data[0]) & 15) * 4;
        if (header >= 20 && length >= header && length <= data.size())
        {
            return length;
        }
    }
    if (version == 6 && 40 + read16(4) <= data.size())
    {
        return 40 + read16(4);
    }
    return {};
}
} // namespace

void decode_key(std::string_view text, key& output)
{
    if (text.size() != 44 || text.back() != '=')
    {
        throw std::invalid_argument("WireGuard keys require 32 bytes in standard Base64");
    }
    auto bytes = pace::base64::decode(text);
    if (!bytes)
    {
        throw std::invalid_argument("invalid WireGuard key encoding");
    }
    const bool valid = bytes->size() == output.size() && !crypto::constant_time_equal(*bytes, key{});
    if (valid)
    {
        std::ranges::copy(*bytes, output.begin());
    }
    crypto::erase(*bytes);
    if (!valid)
    {
        throw std::invalid_argument("invalid or all-zero WireGuard key");
    }
}

key public_key(const key& private_key)
{
    if (crypto::constant_time_equal(private_key, key{}))
    {
        throw std::invalid_argument("WireGuard requires a nonzero private key");
    }
    return crypto::x25519_public(private_key);
}

std::optional<key> initiator_public_key(const key& private_key, bytes initiation)
{
    const auto decoded = identify(private_key, public_key(private_key), initiation);
    if (!decoded)
    {
        return {};
    }
    return decoded->initiator;
}

struct peer::implementation
{
    implementation(const key& local, const key& remote, const key& preshared, time_source now)
        : own_public(public_key(local))
        , remote(remote)
        , now(now)
    {
        if (!now || own_public == remote)
        {
            throw std::invalid_argument("WireGuard requires a distinct peer and a clock");
        }
        try
        {
            static_shared = crypto::x25519_shared(local, remote);
        }
        catch (const std::system_error& error)
        {
            if (error.code() != std::errc::protocol_error)
            {
                throw;
            }
            throw std::invalid_argument("invalid WireGuard peer public key");
        }
        private_key.assign(local);
        psk.assign(preshared);
    }

    time_point expire() noexcept
    {
        const auto at = now();
        if (pending && at - pending->birth >= 90s)
        {
            pending.reset();
        }
        for (auto* slot : {&current, &previous, &next})
        {
            if (*slot && at - (*slot)->birth >= reject_after)
            {
                slot->reset();
            }
        }
        if (!cookie.empty() && at - cookie_birth >= 120s)
        {
            cookie.clear();
        }
        return at;
    }

    transport* find(std::uint32_t index) const noexcept
    {
        for (auto* session : {current.get(), previous.get(), next.get()})
        {
            if (session && session->local == index)
            {
                return session;
            }
        }
        return nullptr;
    }

    std::uint32_t new_index() const
    {
        for (;;)
        {
            std::array<std::byte, 4> random{};
            crypto::random_bytes(random);
            const auto index = little<std::uint32_t>(random);
            if (index && !find(index) && (!pending || pending->index != index))
            {
                return index;
            }
        }
    }

    void sign(writable message, std::uint32_t index)
    {
        const auto mac = crypto::blake2s_mac_128(mac_key(remote), message.first(message.size() - 32));
        std::ranges::copy(mac, message.last(32).begin());
        if (!cookie.empty())
        {
            const auto mac2 = crypto::blake2s_mac_128(cookie, message.first(message.size() - 16));
            std::ranges::copy(mac2, message.last(16).begin());
        }
        last_index = index;
        last_mac = mac;
    }

    key own_public;
    key remote;
    time_source now;
    secret private_key, static_shared, psk;
    timestamp last_sent{}, last_seen{};
    std::unique_ptr<attempt> pending;
    std::unique_ptr<transport> current, previous, next;
    tag last_mac{};
    std::uint32_t last_index = 0;
    secret cookie;
    time_point cookie_birth{};
};

peer::peer(const key& private_key, const key& remote_public, const key& preshared, time_source now)
    : state_(std::make_unique<implementation>(private_key, remote_public, preshared, now))
{
}

peer::~peer() = default;
peer::peer(peer&&) noexcept = default;
peer& peer::operator=(peer&&) noexcept = default;

bool peer::same_keys(const peer& other) const noexcept
{
    return state_ && other.state_ && state_->remote == other.state_->remote
           && crypto::constant_time_equal(state_->private_key, other.state_->private_key)
           && crypto::constant_time_equal(state_->psk, other.state_->psk);
}

packet peer::initiate()
{
    auto& self = *state_;
    const auto at = self.expire();
    auto offer = std::make_unique<attempt>(transcript(self.remote), self.new_index(), at);
    packet message(handshake_initiation_size);
    writable out(message);
    out[0] = std::byte{1};
    put_little(out.subspan(4), offer->index);
    const auto ephemeral = offer->ephemeral.offer();
    std::ranges::copy(ephemeral, out.begin() + 8);
    offer->noise.ephemeral(ephemeral);
    offer->noise.seal(offer->ephemeral.finish(self.remote), self.own_public, out.subspan(40, 48));
    auto stamp = tai64n();
    if (stamp <= self.last_sent)
    {
        // WireGuard timestamps must increase even across a clock adjustment or two attempts in the same tick.
        stamp = self.last_sent;
        for (auto it = stamp.rbegin(); it != stamp.rend(); ++it)
        {
            *it = static_cast<std::byte>(std::to_integer<unsigned>(*it) + 1);
            if (*it != std::byte{})
            {
                break;
            }
        }
    }
    offer->noise.seal(self.static_shared, stamp, out.subspan(88, 28));
    self.sign(out, offer->index);
    self.pending = std::move(offer);
    self.last_sent = stamp;
    return message;
}

std::optional<packet> peer::respond(bytes message)
{
    auto& self = *state_;
    const auto at = self.expire();
    auto incoming = identify(bytes(self.private_key).first<32>(), self.own_public, message);
    if (!incoming || !crypto::constant_time_equal(incoming->initiator, self.remote))
    {
        return {};
    }
    auto& noise = incoming->noise;
    timestamp stamp{};
    if (!noise.open(self.static_shared, message.subspan(88, 28), stamp) || stamp <= self.last_seen)
    {
        return {};
    }
    const auto local = self.new_index();
    const auto remote = little<std::uint32_t>(message.subspan(4));
    packet reply(handshake_response_size);
    writable out(reply);
    out[0] = std::byte{2};
    put_little(out.subspan(4), local);
    put_little(out.subspan(8), remote);
    crypto::key_exchange ephemeral(crypto::named_group::x25519);
    const auto share = ephemeral.offer();
    std::ranges::copy(share, out.begin() + 12);
    noise.ephemeral(share);
    noise.mix_key(ephemeral.finish(message.subspan(8, 32)));
    noise.mix_key(ephemeral.finish(self.remote));
    noise.seal(self.psk, {}, out.subspan(44, 16), true);
    auto next = std::make_unique<transport>(derive(noise.chain, {}, 2), false, local, remote, at);
    self.sign(out, local);
    self.last_seen = stamp;
    // Keep sending on the existing key until the initiator proves receipt with a valid transport message.
    self.next = std::move(next);
    self.previous.reset();
    return reply;
}

bool peer::finish(bytes message)
{
    auto& self = *state_;
    const auto at = self.expire();
    if (!self.pending || classify(message) != message_type::handshake_response
        || receiver_index(message) != self.pending->index || !verify_mac(message, self.own_public))
    {
        return false;
    }
    // An invalid response must not consume the outstanding initiation.
    auto noise = self.pending->noise;
    const auto share = message.subspan(12, 32);
    noise.ephemeral(share);
    try
    {
        noise.mix_key(self.pending->ephemeral.finish(share));
        noise.mix_key(crypto::x25519_shared(bytes(self.private_key).first<32>(), share));
    }
    catch (const std::system_error& error)
    {
        if (error.code() != std::errc::protocol_error)
        {
            throw;
        }
        return false;
    }
    if (!noise.open(self.psk, message.subspan(44, 16), {}, true))
    {
        return false;
    }
    auto active = std::make_unique<transport>(
        derive(noise.chain, {}, 2),
        true,
        self.pending->index,
        little<std::uint32_t>(message.subspan(4)),
        at
    );
    self.previous = self.next ? std::move(self.next) : std::move(self.current);
    self.current = std::move(active);
    self.pending.reset();
    return true;
}

bool peer::consume_cookie(bytes message)
{
    auto& self = *state_;
    const auto at = self.expire();
    if (!self.last_index || classify(message) != message_type::cookie_reply
        || receiver_index(message) != self.last_index || !owns(self.last_index))
    {
        return false;
    }
    const auto cookie_key = hash(text("cookie--"), self.remote);
    crypto::xchacha20_poly1305 open(crypto::direction::decrypt, cookie_key);
    secret value;
    value.assign(message.subspan(32));
    if (!open.open(message.subspan<8, 24>(), self.last_mac, value))
    {
        return false;
    }
    value.resize(16);
    self.cookie = std::move(value);
    self.cookie_birth = at;
    self.last_index = 0;
    return true;
}

std::optional<packet> peer::encrypt(bytes ip, std::size_t mtu)
{
    if (!ready() || ip.size() > max_datagram - transport_data_min_size || (mtu && ip.size() > mtu)
        || ip_length(ip) != ip.size())
    {
        return {};
    }
    auto& active = *state_->current;
    const auto aligned = (ip.size() + 15) & ~std::size_t{15};
    const auto padded = mtu ? std::min(mtu, aligned) : aligned;
    if (padded + transport_data_min_size > max_datagram)
    {
        return {};
    }
    packet result(padded + transport_data_min_size);
    writable out(result);
    const auto counter = active.counter++;
    out[0] = std::byte{4};
    put_little(out.subspan(4), active.remote);
    put_little(out.subspan(8), counter);
    std::ranges::copy(ip, out.begin() + 16);
    active.send.seal(nonce(counter), {}, out.subspan(16));
    return result;
}

std::optional<packet> peer::decrypt(bytes message)
{
    auto& self = *state_;
    const auto at = self.expire();
    if (message.size() > max_datagram || classify(message) != message_type::transport_data)
    {
        return {};
    }
    const auto counter = little<std::uint64_t>(message.subspan(8));
    auto* session = self.find(little<std::uint32_t>(message.subspan(4)));
    if (!session || counter >= reject_messages)
    {
        return {};
    }
    packet clear(message.begin() + 16, message.end());
    if (!session->receive.open(nonce(counter), {}, clear) || !session->replay.accept(counter))
    {
        return {};
    }
    clear.resize(clear.size() - crypto::aead::tag_size);
    const auto size = ip_length(clear);
    if (!size || clear.size() - *size > 15)
    {
        return {};
    }
    clear.resize(*size);
    if (session == self.next.get())
    {
        self.previous = std::move(self.current);
        self.current = std::move(self.next);
    }
    if (session->initiator && at - session->birth >= 105s)
    {
        session->rekey_on_receive = true;
    }
    return clear;
}

bool peer::owns(std::uint32_t index) const noexcept
{
    state_->expire();
    return (state_->pending && state_->pending->index == index) || state_->find(index);
}

bool peer::ready() const noexcept
{
    state_->expire();
    return state_->current && state_->current->counter < reject_messages;
}

bool peer::needs_rekey() const noexcept
{
    const auto at = state_->expire();
    const auto* active = state_->current.get();
    return !active || active->counter >= rekey_messages || active->rekey_on_receive
           || (active->initiator && at - active->birth >= 120s);
}
} // namespace tau::vpn::wireguard
