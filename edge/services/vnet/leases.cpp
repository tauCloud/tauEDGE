#include <pace/crypto/primitives.hpp>

#include <algorithm>
#include <optional>
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>

#include <edge/core/detail/local_file.hpp>
#include <edge/services/vnet/leases.hpp>
#include <glaze/base64/base64.hpp>
#include <glaze/json.hpp>

namespace tau::edge::services::vnet
{
namespace lease_format
{
struct pool
{
    std::string network;
    unsigned account_prefix;
    friend bool operator==(const pool&, const pool&) = default;
};

struct row
{
    std::string account_id;
    std::string device_id;
    std::vector<std::string> address;
    friend bool operator==(const row&, const row&) = default;
};

struct snapshot
{
    unsigned version = 1;
    std::string node_id;
    std::vector<pool> pools;
    std::vector<row> leases;
};

struct envelope
{
    std::string sha256;
    glz::raw_json_view data;
};
} // namespace lease_format

namespace
{
namespace fs = std::filesystem;
namespace files = tau::edge::detail::files;
using namespace lease_format;
constexpr std::size_t max_bytes = 1024 * 1024;
constexpr std::string_view label = "vnet lease file";

struct json_options : glz::opts
{
    bool escape_control_characters = true;
};

std::string encode(const auto& value)
{
    auto text = glz::write<json_options{}>(value);
    if (!text || text->size() > max_bytes)
    {
        throw std::invalid_argument("vnet: lease file must fit in 1 MiB");
    }
    return std::move(*text);
}

std::string serialize(const snapshot& state)
{
    const auto text = encode(state);
    const auto digest = pace::crypto::digest(pace::crypto::hash::sha256, std::as_bytes(std::span(text)));
    return encode(envelope{glz::write_base64({reinterpret_cast<const char*>(digest.data()), digest.size()}), text});
}

auto identity(const row& value)
{
    return std::tie(value.account_id, value.device_id);
}

std::vector<device> decode(const std::string& text, const snapshot& expected)
{
    constexpr glz::opts strict{.error_on_missing_keys = true};
    envelope wire;
    snapshot state;
    if (glz::read<strict>(wire, text) || glz::read<strict>(state, wire.data.str) || state.version != 1
        || state.leases.empty() || state.leases.size() > 256 || !std::ranges::is_sorted(state.leases, {}, identity)
        || serialize(state) != text)
    {
        throw std::invalid_argument("vnet: invalid or corrupted lease file");
    }
    if (state.node_id != expected.node_id || state.pools != expected.pools)
    {
        throw std::invalid_argument("vnet: lease file belongs to a different node or address pool");
    }
    std::vector<device> leases;
    for (auto& value : state.leases)
    {
        auto& lease =
            leases.emplace_back(device{std::move(value.account_id), std::move(value.device_id), {}, std::nullopt});
        for (const auto& address : value.address)
        {
            const auto ip = tau::tun::ip_address::parse(address);
            if (!ip || ip->to_string() != address)
            {
                throw std::invalid_argument("vnet: invalid leased IP address");
            }
            lease.addresses.push_back(*ip);
        }
    }
    return leases;
}
} // namespace

struct lease_file::storage
{
    fs::path file;
    mode access;
    // A stable sibling serializes publishers across replacement of the JSON.
    // The snapshot lock also coordinates with older nodes without a sibling.
    fs::path marker;
    std::optional<files::local_file> guard;
    std::optional<files::local_file> lock;
    std::string pending;
    std::size_t count = 0;
    bool prepared = false;

    void lock_marker(files::local_file::mode how)
    {
        guard.emplace(marker, how, label);
        if (guard->size() != 0)
        {
            throw std::invalid_argument("vnet: expected an empty lease lock file");
        }
    }
};

lease_file::lease_file(fs::path file, mode access)
    : state_(std::make_unique<storage>())
{
    if (file.filename().empty() || file.filename() == "." || file.filename() == ".."
        || file.native().find(fs::path::value_type{}) != fs::path::string_type::npos)
    {
        throw std::invalid_argument("vnet: invalid lease file path");
    }
    state_->file = fs::absolute(file);
    state_->marker = state_->file;
    state_->marker += ".lock";
    state_->access = access;
    const auto status = fs::symlink_status(state_->file);
    if (access == mode::initialize)
    {
        if (fs::exists(status))
        {
            throw std::invalid_argument("vnet: refusing to initialize over an existing lease file");
        }
        return;
    }
    if (!fs::is_regular_file(status))
    {
        throw std::invalid_argument("vnet: expected an existing regular lease file (initialize with leases --init)");
    }
    using open_mode = files::local_file::mode;
    if (access == mode::read)
    {
        // On Windows opening the JSON during publication can prevent its
        // replacement, even if the reader immediately fails to lock the marker.
        if (fs::exists(fs::symlink_status(state_->marker)))
        {
            state_->lock_marker(open_mode::reader);
        }
        state_->lock.emplace(state_->file, open_mode::reader, label);
        // Older backups have no marker. Check again under the snapshot lock
        // in case an offline editor has started the first refresh.
        if (!state_->guard && fs::exists(fs::symlink_status(state_->marker)))
        {
            state_->lock_marker(open_mode::reader);
        }
    }
    else
    {
        state_->lock_marker(open_mode::lock);
        state_->lock.emplace(state_->file, open_mode::editor, label);
    }
}

lease_file::~lease_file() = default;

void lease_file::assign(std::string_view node, std::vector<device>& devices, std::span<const address_pool> pools)
{
    auto& state = *state_;
    if (state.prepared)
    {
        throw std::logic_error("vnet: lease update already prepared");
    }
    state.count = 0;
    snapshot proposed;
    proposed.node_id = node;
    for (const auto& pool : pools)
    {
        proposed.pools.push_back({pool.network.to_string(), pool.account_prefix});
    }
    std::vector<const device*> automatic;
    for (const auto& peer : devices)
    {
        if (peer.addresses.empty())
        {
            automatic.push_back(&peer);
        }
    }
    if (node.empty() || automatic.empty() || automatic.size() > 256)
    {
        throw std::invalid_argument("vnet: expected a node ID and 1 to 256 automatic devices");
    }
    const auto text = state.lock ? state.lock->read(max_bytes) : std::string{};
    const auto previous = state.lock ? decode(text, proposed) : std::vector<device>{};
    assign_addresses(devices, pools, previous);
    for (const auto* peer : automatic)
    {
        auto& value = proposed.leases.emplace_back(row{peer->account, peer->id, {}});
        for (const auto& ip : peer->addresses)
        {
            value.address.push_back(ip.to_string());
        }
    }
    std::ranges::sort(proposed.leases, {}, identity);
    auto next = serialize(proposed);
    if (next != text)
    {
        if (state.access == mode::read)
        {
            throw std::invalid_argument("vnet: lease set differs from configured devices, refresh offline with leases");
        }
        state.pending = std::move(next);
    }
    state.count = automatic.size();
    state.prepared = state.access != mode::read;
}

std::size_t lease_file::commit()
{
    auto& state = *state_;
    if (state.access == mode::read || !state.count)
    {
        throw std::logic_error("vnet: no lease update prepared");
    }
    const auto count = std::exchange(state.count, 0);
    if (!state.pending.empty())
    {
        const bool create = state.access == mode::initialize;
        if (create)
        {
            fs::create_directories(state.file.parent_path());
            state.lock_marker(files::local_file::mode::lock);
        }
        // MoveFileExW may refuse to replace an open target, even when its
        // handle shares deletion. Keep the exclusive marker through publication.
        state.lock.reset();
        files::publish(
            state.file,
            state.pending,
            label,
            create ? files::publish_mode::create : files::publish_mode::replace
        );
    }
    return count;
}
} // namespace tau::edge::services::vnet
