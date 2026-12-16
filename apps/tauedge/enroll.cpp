#ifndef TAUEDGE_GATEWAY_ONLY
#include "enroll.hpp"

#include <pace/crypto/primitives.hpp>
#include <pace/http1/protocol.hpp>
#include <pace/runtime.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <format>
#include <map>
#include <print>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include <edge/backend/json.hpp>
#include <edge/backend/signature.hpp>
#include <edge/core/detail/local_file.hpp>
#include <glaze/base64/base64.hpp>
#include <tau/tun/device.hpp>
#include <tau/vpn/wireguard.hpp>

namespace tau::edge::cli
{
namespace enrollment
{
namespace fs = std::filesystem;
namespace files = tau::edge::detail::files;
namespace wg = tau::vpn::wireguard;
namespace http = pace::http;
namespace crypto = pace::crypto;
using namespace std::chrono_literals;
using files::local_file;
using object = std::map<std::string, glz::raw_json>;
constexpr auto label = "enrollment";
constexpr std::size_t max_size = 1024 * 1024;

struct network
{
    std::string tag;
    std::string subnet;
    std::string server;
    std::uint16_t server_port = 0;
    std::string public_key;
    std::vector<std::string> upstream_routes;
};

struct account
{
    std::string id;
    unsigned capacity = 0;
    std::string profile;
    std::vector<std::uint16_t> share_tcp_ports;
};

struct settings
{
    std::string public_url;
    std::uint16_t port = 0;
    std::string state_file;
    std::vector<network> networks;
    std::vector<account> accounts;
};

// Slots reserve peer identities before distribution to the VPN nodes.
// Assigning a slot requires no topology change or VPN node restart.
struct device
{
    std::vector<std::string> private_keys;
    std::string claim;
    std::string subscription;
};

struct owner
{
    std::string invitation;
    std::vector<device> devices;
};

struct registry
{
    unsigned version = 1;
    std::vector<std::string> networks;
    std::map<std::string, owner> accounts;
};

void require(bool valid, const char* message)
{
    if (!valid)
    {
        throw std::invalid_argument(message);
    }
}

template <class T>
T decode(std::string_view text)
{
    T result{};
    require(!glz::read<backend::json_options{}>(result, text), "invalid enrollment JSON");
    return result;
}

std::string encode(const auto& value)
{
    auto result = glz::write<backend::json_options{}>(value);
    require(result && result->size() <= max_size, "invalid or oversized enrollment document");
    return std::move(*result);
}

std::string load(const fs::path& file)
{
    return local_file(file, local_file::mode::reader, label).read(max_size);
}

bool identifier(std::string_view text)
{
    return !text.empty() && text.size() <= 64
           && text.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == text.npos;
}

std::string token()
{
    std::array<std::byte, 32> value;
    crypto::random_bytes(value);
    return backend::hex(value);
}

bool secret(std::string_view text)
{
    return text.size() == 64 && text.find_first_not_of("0123456789abcdef") == text.npos;
}

bool equal(std::string_view a, std::string_view b)
{
    return crypto::constant_time_equal(pace::as_bytes(a), pace::as_bytes(b));
}

std::string base64(const wg::key& value)
{
    return glz::write_base64({reinterpret_cast<const char*>(value.data()), value.size()});
}

wg::key key_bytes(std::string_view value)
{
    require(
        value.size() == 44 && value.back() == '='
            && value.substr(0, 43).find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/")
                   == value.npos,
        "expected a WireGuard key"
    );
    auto decoded = glz::read_base64(value);
    wg::key result{};
    require(decoded.size() == result.size(), "invalid WireGuard key size");
    std::ranges::copy(std::as_bytes(std::span(decoded)), result.begin());
    crypto::erase(std::as_writable_bytes(std::span(decoded)));
    require(result != wg::key{} && base64(result) == value, "invalid WireGuard key encoding");
    return result;
}

std::string public_key(std::string_view key)
{
    auto bytes = key_bytes(key);
    auto result = base64(wg::public_key(bytes));
    crypto::erase(bytes);
    return result;
}

device fresh_device(std::size_t count)
{
    device result;
    for (std::size_t i = 0; i < count; ++i)
    {
        wg::key key;
        crypto::random_bytes(key);
        key[0] &= std::byte{248};
        key[31] &= std::byte{127};
        key[31] |= std::byte{64};
        result.private_keys.push_back(base64(key));
        crypto::erase(key);
    }
    return result;
}

std::string address(const network& net, std::size_t index)
{
    auto ip = tau::tun::ip_prefix::parse(net.subnet).value().address;
    ip.bytes[3] = static_cast<std::uint8_t>(11 + index);
    return ip.to_string();
}

std::string device_id(std::size_t index)
{
    return "device-" + std::to_string(index + 11);
}

settings read_settings(const fs::path& file)
{
    auto cfg = decode<settings>(load(file));
    std::string_view url = cfg.public_url;
    require(
        url.starts_with("https://") && url.size() > 8 && url.size() <= 512
            && url.substr(8).find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:-")
                   == url.npos
            && cfg.port && !cfg.state_file.empty() && !cfg.state_file.contains('\0'),
        "expected an HTTPS origin, local port and state_file"
    );
    cfg.state_file = (file.parent_path() / cfg.state_file).string();
    require(
        !cfg.accounts.empty() && !cfg.networks.empty() && cfg.networks.size() <= 8,
        "expected accounts and 1-8 networks"
    );
    std::set<std::string> tags, pools, users;
    for (const auto& net : cfg.networks)
    {
        const auto pool = tau::tun::ip_prefix::parse(net.subnet);
        require(
            identifier(net.tag) && tags.insert(net.tag).second && pool && pool->length == 24
                && pool->address.size() == 4 && pool->network().to_string() == net.subnet
                && pools.insert(net.subnet).second
                && (net.subnet.starts_with("10.") || net.subnet.starts_with("192.168.")
                    || (pool->address.bytes[0] == 172 && pool->address.bytes[1] >= 16 && pool->address.bytes[1] <= 31)),
            "expected distinct private IPv4 /24 networks and unique tags"
        );
        require(
            net.server_port && !net.server.empty() && net.server.size() <= 253
                && net.server.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:-")
                       == std::string::npos,
            "invalid VPN server"
        );
        (void)key_bytes(net.public_key);
        require(net.upstream_routes.size() <= 32, "too many upstream routes");
        for (const auto& route : net.upstream_routes)
        {
            const auto prefix = tau::tun::ip_prefix::parse(route);
            require(
                prefix && prefix->length == 24 && prefix->address.size() == 4 && prefix->network().to_string() == route
                    && pools.insert(route).second
                    && (route.starts_with("10.") || route.starts_with("192.168.")
                        || (prefix->address.bytes[0] == 172 && prefix->address.bytes[1] >= 16
                            && prefix->address.bytes[1] <= 31)),
                "expected distinct private upstream /24 networks"
            );
        }
    }
    unsigned total = 0;
    for (auto& user : cfg.accounts)
    {
        require(
            identifier(user.id) && users.insert(user.id).second && user.capacity && user.capacity <= 244
                && !user.profile.empty() && !user.profile.contains('\0'),
            "invalid account, capacity or profile"
        );
        user.profile = (file.parent_path() / user.profile).string();
        require(
            user.share_tcp_ports.size() <= 64 && !std::ranges::contains(user.share_tcp_ports, 0),
            "invalid shared TCP ports"
        );
        total += user.capacity;
        require(total <= 256, "a WireGuard node supports at most 256 devices");
    }
    return cfg;
}

struct envelope
{
    std::string sha256;
    glz::raw_json data;
};

void save(const settings& cfg, const registry& state, files::publish_mode mode = files::publish_mode::replace)
{
    auto text = encode(state);
    const auto sum = backend::hex(crypto::digest(crypto::hash::sha256, pace::as_bytes(text)));
    files::publish(cfg.state_file, encode(envelope{sum, {text}}), label, mode);
}

registry read_registry(const settings& cfg, bool initialize = false)
{
    registry state;
    std::vector<std::string> networks;
    for (const auto& net : cfg.networks)
    {
        networks.push_back(net.tag + "=" + net.subnet);
    }
    if (initialize)
    {
        state.networks = networks;
        for (const auto& user : cfg.accounts)
        {
            auto& entry = state.accounts[user.id];
            entry.invitation = token();
            for (unsigned i = 0; i < user.capacity; ++i)
            {
                entry.devices.push_back(fresh_device(networks.size()));
            }
        }
    }
    else
    {
#ifndef _WIN32
        constexpr auto public_bits = fs::perms::group_all | fs::perms::others_all;
        require(
            (fs::symlink_status(cfg.state_file).permissions() & public_bits) == fs::perms::none,
            "restrict enrollment state permissions to the owner"
        );
#endif
        const auto doc = decode<envelope>(load(cfg.state_file));
        require(
            backend::hex(crypto::digest(crypto::hash::sha256, pace::as_bytes(doc.data.str))) == doc.sha256,
            "corrupt enrollment state"
        );
        state = decode<registry>(doc.data.str);
        require(
            state.version == 1 && state.networks == networks && state.accounts.size() == cfg.accounts.size(),
            "enrollment topology changed"
        );
    }
    std::set<std::string> keys, secrets;
    for (const auto& user : cfg.accounts)
    {
        const auto& entry = state.accounts.at(user.id);
        require(
            secret(entry.invitation) && secrets.insert(entry.invitation).second
                && entry.devices.size() == user.capacity,
            "invalid enrollment account"
        );
        for (const auto& slot : entry.devices)
        {
            require(
                slot.private_keys.size() == networks.size()
                    && ((slot.claim.empty() && slot.subscription.empty())
                        || (secret(slot.claim) && secret(slot.subscription)
                            && secrets.insert(slot.subscription).second)),
                "invalid device slot"
            );
            for (const auto& key : slot.private_keys)
            {
                require(keys.insert(key).second, "duplicate device key");
            }
        }
    }
    return state;
}

struct peer_config
{
    std::string address;
    std::uint16_t port;
    std::string public_key;
    std::vector<std::string> allowed_ips;
    unsigned persistent_keepalive_interval = 25;
};

struct endpoint_config
{
    std::string type = "wireguard";
    std::string tag;
    bool system = false;
    std::vector<std::string> address;
    std::string private_key;
    std::vector<peer_config> peers;
    unsigned mtu = 1400;
};

struct rule
{
    std::vector<std::string> ip_cidr;
    std::string outbound;
};

// The existing per-account profile owns proxy credentials, DNS and the default
// route. Only add private routes and userspace endpoints to the delivered copy.
std::string profile(const settings& cfg, const account& user, const device& slot, std::size_t index)
{
    auto root = decode<object>(load(user.profile));
    const auto entries = [&](const object& fields, const std::string& name)
    {
        return fields.contains(name) ? decode<std::vector<glz::raw_json>>(fields.at(name).str)
                                     : std::vector<glz::raw_json>{};
    };
    auto endpoints = entries(root, "endpoints");
    auto outbounds = entries(root, "outbounds");
    require(!outbounds.empty(), "account profile requires outbounds");
    std::set<std::string> tags;
    auto inbounds = entries(root, "inbounds");
    for (const auto* items : {&outbounds, &endpoints, &inbounds})
    {
        for (const auto& item : *items)
        {
            const auto fields = decode<object>(item.str);
            if (fields.contains("tag"))
            {
                tags.insert(decode<std::string>(fields.at("tag").str));
            }
        }
    }
    auto route = root.contains("route") ? decode<object>(root.at("route").str) : object{};
    auto rules = entries(route, "rules");
    std::vector<std::string> inbound;
    constexpr auto service_tag = "tau-local-services";
    if (!user.share_tcp_ports.empty())
    {
        require(!tags.contains(service_tag), "profile already uses local service tag");
        outbounds.emplace_back(R"({"type":"direct","tag":"tau-local-services"})");
        root["outbounds"] = encode(outbounds);
    }
    for (std::size_t i = 0; i < cfg.networks.size(); ++i)
    {
        const auto& net = cfg.networks[i];
        const auto tag = "tau-vnet-" + net.tag;
        require(!tags.contains(tag), "profile already uses virtual network tag");
        endpoint_config endpoint;
        endpoint.tag = tag;
        endpoint.address.push_back(address(net, index) + "/32");
        inbound.push_back(tag);
        endpoint.private_key = slot.private_keys[i];
        auto destinations = net.upstream_routes;
        destinations.insert(destinations.begin(), net.subnet);
        endpoint.peers.push_back({net.server, net.server_port, net.public_key, destinations});
        endpoints.emplace_back(encode(endpoint));
        rules.insert(rules.begin() + static_cast<std::ptrdiff_t>(i), glz::raw_json{encode(rule{destinations, tag})});
    }
    // An incoming connection must never fall through to the proxy, or loop
    // back into the same endpoint. Publishing a local service is opt-in.
    rules.insert(
        rules.begin(),
        glz::raw_json{encode(object{{"inbound", {encode(inbound)}}, {"action", {R"("reject")"}}})}
    );
    if (!user.share_tcp_ports.empty())
    {
        rules.insert(
            rules.begin(),
            glz::raw_json{encode(
                object{
                    {"inbound", {encode(inbound)}},
                    {"network", {R"("tcp")"}},
                    {"port", {encode(user.share_tcp_ports)}},
                    {"outbound", {encode(std::string(service_tag))}},
                    {"override_address", {R"("127.0.0.1")"}}
                }
            )}
        );
    }
    route.try_emplace("auto_detect_interface", "true");
    route["rules"] = encode(rules);
    root["route"] = encode(route);
    root["endpoints"] = encode(endpoints);
    if (!root.contains("inbounds"))
    {
        root["inbounds"] =
            R"([{"type":"tun","tag":"tau-tun","address":["172.31.255.1/30"],"auto_route":true,"mtu":1400}])";
    }
    return encode(root);
}

void peers(const settings& cfg, const registry& state, std::string_view tag)
{
    const auto it = std::ranges::find(cfg.networks, tag, &network::tag);
    require(it != cfg.networks.end(), "unknown virtual network");
    const auto n = static_cast<std::size_t>(it - cfg.networks.begin());
    for (const auto& [id, user] : state.accounts)
    {
        for (std::size_t i = 0; i < user.devices.size(); ++i)
        {
            std::println(
                "[[wireguard.peers]]\naccount_id = \"{}\"\ndevice_id = \"{}\"\naddress = [\"{}\"]\npublic_key = "
                "\"{}\"\n",
                id,
                device_id(i),
                address(*it, i),
                public_key(user.devices[i].private_keys[n])
            );
            if (!it->upstream_routes.empty())
            {
                std::println(
                    "egress_tag = \"wg-{}-{}\"\nnode_routes = {}\n",
                    id,
                    device_id(i),
                    encode(it->upstream_routes)
                );
            }
        }
    }
}

http::response page(std::string body)
{
    auto result = http::text(
        "<!doctype html><html lang=zh-CN><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'><title>tauEDGE</title>"
        "<style>body{margin:0;color:#163547;background:#eff4f6;font:16px/1.65 system-ui,sans-serif}"
        "main{max-width:28rem;margin:10vh auto;padding:2rem;background:white;border-radius:1rem}"
        "h1{font-size:1.1rem;color:#067568}h2{font-size:1.5rem;line-height:1.3}"
        "button,textarea{width:100%;padding:.8rem;box-sizing:border-box;border-radius:.5rem}"
        "button{background:#067568;color:white;border:0;font:inherit;cursor:pointer}"
        "a{color:#067568}textarea{border:1px solid #bfd3d5;overflow-wrap:anywhere}</style>"
        "<main><h1>tauEDGE</h1>"
        + body + "</main></html>"
    );
    result.content_type = "text/html; charset=utf-8";
    return result;
}

http::response dispatch(const settings& cfg, const http::request& request)
{
    const std::string_view path = request.target;
    const bool joining = path.starts_with("/join/");
    if (!joining && !path.starts_with("/sub/"))
    {
        return http::text("not found", 404);
    }
    const auto credential = path.substr(joining ? 6 : 5);
    if (request.form != http::target_form::origin || !request.trailers.empty() || !secret(credential))
    {
        return http::text("not found", 404);
    }

    // Serialize read-modify-publish across requests and local administration.
    local_file lock(fs::path(cfg.state_file) += ".lock", local_file::mode::lock, label);
    auto state = read_registry(cfg);
    for (const auto& user : cfg.accounts)
    {
        auto& entry = state.accounts.at(user.id);
        if (!joining)
        {
            if (request.method != "GET")
            {
                return http::text("method not allowed", 405);
            }
            for (std::size_t i = 0; i < entry.devices.size(); ++i)
            {
                const auto& slot = entry.devices[i];
                if (!slot.subscription.empty() && equal(slot.subscription, credential))
                {
                    return http::json(profile(cfg, user, slot, i));
                }
            }
            continue;
        }
        if (!equal(entry.invitation, credential))
        {
            continue;
        }
        if (request.method == "GET")
        {
            // Link previews must never allocate a device.
            return page(
                "<h2>将这台设备加入虚拟网络</h2><p>每台设备只需注册一次。请勿分享注册链接。</p>"
                "<form method=post><input type=hidden name=claim value='"
                + token() + "'><button>注册这台设备</button></form>"
            );
        }
        if (request.method != "POST")
        {
            return http::text("method not allowed", 405);
        }
        const std::string_view body = request.body;
        if (!body.starts_with("claim=") || !secret(body.substr(6)))
        {
            return http::text("invalid registration", 400);
        }
        const auto claim = body.substr(6);
        auto slot = std::ranges::find(entry.devices, claim, &device::claim);
        if (slot == entry.devices.end())
        {
            slot = std::ranges::find(entry.devices, std::string{}, &device::claim);
            if (slot == entry.devices.end())
            {
                return http::text("device limit reached", 409);
            }
            const auto index = static_cast<std::size_t>(slot - entry.devices.begin());
            (void)profile(cfg, user, *slot, index);
            slot->claim = claim;
            slot->subscription = token();
            save(cfg, state);
        }
        const auto id = device_id(static_cast<std::size_t>(slot - entry.devices.begin()));
        const auto url = cfg.public_url + "/sub/" + slot->subscription;
        if (request.header("Accept") == "application/json")
        {
            return http::json(encode(std::map<std::string, std::string>{{"device_id", id}, {"subscription", url}}));
        }
        return page(
            "<h2>注册成功</h2><p>设备编号 " + id
            + "</p><p>在 sing-box "
              "中新增远程配置，复制下方专属订阅地址并启用自动更新。该地址包含设备凭据，请勿分享。</p>"
              "<textarea rows=5 readonly>"
            + url + "</textarea><p><a href='" + url + "' download='tauedge.json'>下载配置</a></p>"
        );
    }
    return http::text("not found", 404);
}

void serve(const settings& cfg)
{
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            pace::http1::server_options options;
            options.bounds.max_header_bytes = 8192;
            options.bounds.max_body_bytes = 256;
            options.bounds.max_requests_per_connection = 1;
            options.header_timeout = 5s;
            options.request_timeout = 10s;
            options.send_timeout = 10s;
            pace::tcp::listener listener(io, {"127.0.0.1", cfg.port});
            pace::signal_set signals(io, {pace::process_signal::interrupt, pace::process_signal::terminate});
            const auto handle = [&](const http::request& request)
            {
                http::response result;
                try
                {
                    result = dispatch(cfg, request);
                }
                catch (const std::exception&)
                {
                    result = http::text("enrollment unavailable", 503);
                }
                result.headers.push_back({"Cache-Control", "no-store"});
                result.headers.push_back({"Referrer-Policy", "no-referrer"});
                result.headers.push_back(
                    {"Content-Security-Policy",
                     "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; "
                     "base-uri 'none'"}
                );
                result.headers.push_back({"X-Content-Type-Options", "nosniff"});
                result.close = true;
                return result;
            };
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(pace::http1::serve(listener, handle, options));
                    (void)co_await signals.wait();
                    listener.close();
                }
            );
        }
    );
}
} // namespace enrollment

int enroll(std::span<char*> args)
{
    using namespace enrollment;
    if (args.size() < 2)
    {
        std::println(
            stderr,
            "tauedge enroll <init|links|list|serve|peers|rotate|revoke> <settings.json> [network|account] [device]"
        );
        return 2;
    }
    const std::string_view action = args[0];
    const auto cfg = read_settings(fs::absolute(args[1]));
    {
        local_file lock(fs::path(cfg.state_file) += ".lock", local_file::mode::lock, label);
        require(lock.size() == 0, "invalid enrollment lock");
        auto state = read_registry(cfg, action == "init");
        if ((action == "init" || action == "serve") && args.size() == 2)
        {
            for (const auto& user : cfg.accounts)
            {
                (void)profile(cfg, user, state.accounts.at(user.id).devices.front(), 0);
            }
            if (action == "init")
            {
                save(cfg, state, files::publish_mode::create);
                return 0;
            }
        }
        if (action == "peers" && args.size() == 3)
        {
            peers(cfg, state, args[2]);
            return 0;
        }
        if ((action == "links" || action == "list") && args.size() == 2)
        {
            for (const auto& [id, user] : state.accounts)
            {
                if (action == "links")
                {
                    std::println("{} {}/join/{}", id, cfg.public_url, user.invitation);
                    continue;
                }
                for (std::size_t i = 0; i < user.devices.size(); ++i)
                {
                    if (user.devices[i].claim.empty())
                    {
                        continue;
                    }
                    std::string line = id + " " + device_id(i);
                    for (const auto& net : cfg.networks)
                    {
                        line += " " + address(net, i);
                    }
                    std::println("{}", line);
                }
            }
            return 0;
        }
        if ((action == "rotate" && args.size() == 3) || (action == "revoke" && args.size() == 4))
        {
            auto& user = state.accounts.at(args[2]);
            if (action == "revoke")
            {
                std::size_t i = 0;
                while (i < user.devices.size() && device_id(i) != args[3])
                {
                    ++i;
                }
                require(i < user.devices.size() && !user.devices[i].claim.empty(), "unknown device");
                user.devices[i] = fresh_device(cfg.networks.size());
            }
            user.invitation = token();
            save(cfg, state);
            if (action == "revoke")
            {
                std::println(stderr, "Re-export peers and reload every VPN node to remove the old public keys.");
            }
            return 0;
        }
        require(action == "serve" && args.size() == 2, "invalid enrollment command or arguments");
    }
    serve(cfg);
    return 0;
}
} // namespace tau::edge::cli
#endif
