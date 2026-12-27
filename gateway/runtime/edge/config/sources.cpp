// load(): the main file plus conf.d/*.toml, parsed one by one, merged by the rules documented at parse_sources(),
// validated, and the problems located in the file each entry came from.

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <format>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <edge/config/config.hpp>
#include <glaze/toml.hpp>

namespace tau::edge::config
{
namespace detail
{
/// One source as written: every top-level key optional, so that the merge knows which keys a file sets. It must
/// have the keys of edge_config, in the same order (checked below). In a named namespace: glaze reflects names through
/// external linkage.
struct config_fragment
{
    std::optional<node_config> node;
    std::optional<log_config> log;
    std::optional<backend_config> backend;
    std::optional<accounting_config> accounting;
    std::optional<std::vector<account_config>> account;
    std::optional<std::vector<inbound_config>> inbound;
    std::optional<std::vector<upstream_config>> upstream;
    std::optional<std::vector<outbound_config>> outbound;
    std::optional<route_config> route;
    std::optional<dns_config> dns;
    std::optional<vnet_config> vnet;
    std::optional<management_config> management;
    std::optional<wireguard_config> wireguard;
    std::optional<ikev2_config> ikev2;
    std::optional<std::vector<delivery_config>> delivery;
};

} // namespace detail

namespace
{
using detail::config_fragment;

template <class A, class B>
consteval bool same_keys()
{
    constexpr auto a = glz::reflect<A>::keys;
    constexpr auto b = glz::reflect<B>::keys;
    if (a.size() != b.size())
    {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

static_assert(same_keys<config_fragment, edge_config>(), "fragment must mirror edge_config's keys");

template <class T>
struct is_optional : std::false_type
{
};

template <class T>
struct is_optional<std::optional<T>> : std::true_type
{
};

/// std::optional<std::vector<S>> with a struct S: a TOML array of tables, appended across sources.
template <class T>
struct is_table_array : std::false_type
{
};

template <class T>
struct is_table_array<std::optional<std::vector<T>>>
    : std::bool_constant<std::is_class_v<T> && !std::is_same_v<T, std::string>>
{
};

/// Where the merged values came from: each appended entry's source and index there, and the source that set each
/// other key.
struct origin_map
{
    /// "inbound", "route.rules", ...: (source, index in that source) per merged entry.
    std::map<std::string, std::vector<std::pair<std::size_t, std::size_t>>, std::less<>> arrays;
    /// "node", "route.final", ...: the source that set it.
    std::map<std::string, std::size_t, std::less<>> owners;
};

class merger
{
public:
    explicit merger(std::span<const source> sources)
        : sources_(sources)
    {
    }

    void add(std::size_t index, config_fragment&& part)
    {
        current_ = index;
        own("node", result_.node, std::move(part.node));
        own("log", result_.log, std::move(part.log));
        own("backend", result_.backend, std::move(part.backend));
        own("accounting", result_.accounting, std::move(part.accounting));
        append("account", result_.account, std::move(part.account));
        append("inbound", result_.inbound, std::move(part.inbound));
        append("upstream", result_.upstream, std::move(part.upstream));
        append("outbound", result_.outbound, std::move(part.outbound));
        fields("route", result_.route, std::move(part.route));
        fields("dns", result_.dns, std::move(part.dns));
        own("vnet", result_.vnet, std::move(part.vnet));
        own("management", result_.management, std::move(part.management));
        own("wireguard", result_.wireguard, std::move(part.wireguard));
        own("ikev2", result_.ikev2, std::move(part.ikev2));
        append("delivery", result_.delivery, std::move(part.delivery));
    }

    [[nodiscard]] edge_config& result() noexcept
    {
        return result_;
    }

    [[nodiscard]] std::vector<problem>& problems() noexcept
    {
        return problems_;
    }

    /// Moves a problem of the merged configuration to the source of what it is about, with that source's indices.
    [[nodiscard]] problem locate(problem item) const
    {
        if (!item.file.empty())
        {
            return item;
        }
        for (const auto& [key, entries] : origins_.arrays)
        {
            if (!item.path.starts_with(key) || item.path.size() <= key.size() || item.path[key.size()] != '[')
            {
                continue;
            }
            const auto digits = std::string_view(item.path).substr(key.size() + 1);
            std::size_t index = 0;
            const auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), index);
            if (error != std::errc{} || end == digits.data() + digits.size() || *end != ']' || index >= entries.size())
            {
                break;
            }
            const auto [from, local] = entries[index];
            item.file = sources_[from].name;
            item.path = std::format("{}[{}]{}", key, local, std::string_view(end + 1, digits.data() + digits.size()));
            return item;
        }
        std::size_t best = 0;
        std::optional<std::size_t> owner;
        for (const auto& [key, from] : origins_.owners)
        {
            const bool covers = item.path == key
                                || (item.path.starts_with(key) && item.path.size() > key.size()
                                    && (item.path[key.size()] == '.' || item.path[key.size()] == '['));
            if (covers && key.size() >= best)
            {
                best = key.size();
                owner = from;
            }
        }
        item.file = sources_[owner.value_or(0)].name;
        return item;
    }

private:
    bool claim(const std::string& key)
    {
        const auto [it, inserted] = origins_.owners.emplace(key, current_);
        if (!inserted)
        {
            problems_.push_back(
                {key,
                 std::format(
                     "already set in {} (with conf.d, a key other than an array of tables belongs to one file)",
                     sources_[it->second].name
                 ),
                 sources_[current_].name}
            );
        }
        return inserted;
    }

    /// A key that belongs to one source as a whole.
    template <class Target, class Value>
    void own(const std::string& key, Target& target, std::optional<Value>&& value)
    {
        if (value && claim(key))
        {
            target = std::move(*value);
        }
    }

    template <class T>
    void append(const std::string& key, std::optional<std::vector<T>>& target, std::optional<std::vector<T>>&& value)
    {
        if (value)
        {
            if (!target)
            {
                target.emplace();
            }
            append(key, *target, std::move(value));
        }
    }

    template <class T>
    void append(const std::string& key, std::vector<T>& target, std::optional<std::vector<T>>&& value)
    {
        if (!value)
        {
            return;
        }
        auto& entries = origins_.arrays[key];
        for (std::size_t i = 0; i < value->size(); ++i)
        {
            entries.emplace_back(current_, i);
            target.push_back(std::move((*value)[i]));
        }
    }

    /// A table merged key by key ([route], [dns]): arrays of tables append, every other key belongs to one source.
    template <class T>
    void fields(const std::string& prefix, std::optional<T>& target, std::optional<T>&& value)
    {
        if (!value)
        {
            return;
        }
        if (!target)
        {
            target.emplace();
        }
        constexpr auto size = glz::reflect<T>::size;
        glz::for_each<size>(
            [&]<std::size_t I>()
            {
                auto& into = glz::get<I>(glz::to_tie(*target));
                auto& from = glz::get<I>(glz::to_tie(*value));
                using field = std::remove_cvref_t<decltype(from)>;
                static_assert(is_optional<field>::value, "every key of a key-by-key merged table is optional");
                const auto key = std::format("{}.{}", prefix, glz::reflect<T>::keys[I]);
                if constexpr (is_table_array<field>::value)
                {
                    append(key, into, std::move(from));
                }
                else
                {
                    own(key, into, std::move(from));
                }
            }
        );
    }

    std::span<const source> sources_;
    std::size_t current_ = 0;
    edge_config result_;
    origin_map origins_;
    std::vector<problem> problems_;
};

/// Makes a relative file path of a configuration value absolute against `base` (the directory of its file).
void resolve(std::optional<std::string>& path, const std::filesystem::path& base)
{
    if (path && !path->empty() && std::filesystem::path(*path).is_relative())
    {
        *path = (base / *path).lexically_normal().string();
    }
}

/// The file paths a source names (certificates, keys), relative to the source's file: made absolute, so that they
/// keep meaning the same file once merged with sources from other directories.
void resolve_paths(config_fragment& part, const std::filesystem::path& base)
{
    if (base.empty())
    {
        return;
    }
    const auto relative_path = [&](std::string& path)
    {
        if (!path.empty() && std::filesystem::path(path).is_relative())
        {
            path = (base / path).lexically_normal().string();
        }
    };
    if (part.backend)
    {
        relative_path(part.backend->token_file);
        resolve(part.backend->ca_file, base);
    }
    if (part.accounting)
    {
        relative_path(part.accounting->state_file);
    }
    if (part.management)
    {
        relative_path(part.management->token_file);
        resolve(part.management->read_only_token_file, base);
    }
    if (part.vnet)
    {
        resolve(part.vnet->lease_file, base);
    }
    if (part.wireguard)
    {
        relative_path(part.wireguard->private_key_file);
        for (auto& peer : part.wireguard->peers)
        {
            resolve(peer.preshared_key_file, base);
        }
    }
    if (part.ikev2)
    {
        relative_path(part.ikev2->certificate_path);
        relative_path(part.ikev2->key_path);
        for (auto& peer : part.ikev2->peers)
        {
            relative_path(peer.psk_file);
            relative_path(peer.password_file);
            relative_path(peer.certificate_path);
        }
    }
    if (part.inbound)
    {
        for (auto& inbound : *part.inbound)
        {
            if (inbound.realm)
            {
                relative_path(inbound.realm->token_file);
                relative_path(inbound.realm->ca_file);
            }
            resolve(inbound.upstream_ca_file, base);
            resolve(inbound.client_ca_file, base);
            resolve(inbound.upstream_certificate_path, base);
            resolve(inbound.upstream_key_path, base);
            if (inbound.files)
            {
                relative_path(inbound.files->root);
            }
            if (inbound.routes)
            {
                for (auto& route : *inbound.routes)
                {
                    if (route.files)
                    {
                        relative_path(route.files->root);
                    }
                    if (route.readers)
                    {
                        for (auto& reader : *route.readers)
                        {
                            relative_path(reader.certificate_path);
                        }
                    }
                    if (route.origins)
                    {
                        for (auto& origin : *route.origins)
                        {
                            relative_path(origin.file);
                            relative_path(origin.key_file);
                        }
                    }
                }
            }
            if (inbound.tls)
            {
                resolve(inbound.tls->certificate_path, base);
                resolve(inbound.tls->key_path, base);
            }
            if (inbound.reality)
            {
                resolve(inbound.reality->private_key_file, base);
            }
        }
    }
    if (part.outbound)
    {
        for (auto& outbound : *part.outbound)
        {
            if (outbound.realm)
            {
                relative_path(outbound.realm->token_file);
                relative_path(outbound.realm->ca_file);
            }
            if (outbound.tls)
            {
                resolve(outbound.tls->certificate_path, base);
            }
        }
    }
}

std::optional<std::string> read_file(const std::filesystem::path& file)
{
    std::ifstream stream(file, std::ios::binary);
    if (!stream)
    {
        return std::nullopt;
    }
    return std::string{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}
} // namespace

std::expected<edge_config, std::vector<problem>> parse_sources(std::span<const source> sources, const checker& extra)
{
    if (sources.empty())
    {
        return std::unexpected(std::vector<problem>{{"", "no configuration"}});
    }
    std::vector<problem> problems;
    std::vector<config_fragment> parts(sources.size());
    for (std::size_t i = 0; i < sources.size(); ++i)
    {
        if (const auto error = glz::read_toml(parts[i], sources[i].text))
        {
            problems.push_back({"", glz::format_error(error, sources[i].text), sources[i].name});
        }
    }
    if (!problems.empty())
    {
        return std::unexpected(std::move(problems));
    }
    merger merged(sources);
    for (std::size_t i = 0; i < parts.size(); ++i)
    {
        resolve_paths(parts[i], std::filesystem::path(sources[i].name).parent_path());
        merged.add(i, std::move(parts[i]));
    }
    if (!merged.problems().empty())
    {
        return std::unexpected(std::move(merged.problems()));
    }
    auto found = validate(merged.result());
    if (found.empty() && extra)
    {
        found = extra(merged.result());
    }
    if (!found.empty())
    {
        for (auto& item : found)
        {
            item = merged.locate(std::move(item));
        }
        return std::unexpected(std::move(found));
    }
    return std::move(merged.result());
}

std::filesystem::path drop_in_directory(const std::filesystem::path& file)
{
    return file.parent_path() / "conf.d";
}

namespace
{
/// Missing conf.d is normal. Any other listing error must not silently publish a partial configuration.
std::vector<std::filesystem::path> list_files(const std::filesystem::path& file, std::error_code& error)
{
    std::vector<std::filesystem::path> files{file};
    const auto directory = drop_in_directory(file);
    const auto status = std::filesystem::symlink_status(directory, error);
    if (status.type() == std::filesystem::file_type::not_found)
    {
        error.clear();
        return files;
    }
    if (error)
    {
        return files;
    }
    if (!std::filesystem::is_directory(status) && !std::filesystem::is_symlink(status))
    {
        error = std::make_error_code(std::errc::not_a_directory);
        return files;
    }
    std::vector<std::filesystem::path> drop_ins;
    for (std::filesystem::directory_iterator it(directory, error), end; !error && it != end; it.increment(error))
    {
        const auto name = it->path().filename();
        if (name.extension() != ".toml" || name.native().starts_with('.'))
        {
            continue;
        }
        if (it->is_regular_file(error))
        {
            drop_ins.push_back(it->path());
        }
        if (error)
        {
            break;
        }
    }
    std::ranges::sort(
        drop_ins,
        [](const auto& a, const auto& b) { return a.filename().native() < b.filename().native(); }
    );
    files.insert(files.end(), drop_ins.begin(), drop_ins.end());
    return files;
}
} // namespace

std::vector<std::filesystem::path> config_files(const std::filesystem::path& file)
{
    std::error_code ignored;
    return list_files(file, ignored);
}

std::expected<edge_config, std::vector<problem>> load(
    const std::filesystem::path& file,
    const checker& extra,
    std::vector<std::filesystem::path>* loaded_files
)
{
    std::error_code error;
    auto files = list_files(file, error);
    if (error)
    {
        return std::unexpected(
            std::vector<problem>{
                {"", "cannot list configuration directory: " + error.message(), drop_in_directory(file).string()}
            }
        );
    }
    std::vector<source> sources;
    for (const auto& path : files)
    {
        auto text = read_file(path);
        if (!text)
        {
            return std::unexpected(std::vector<problem>{{"", "cannot open the file", path.string()}});
        }
        sources.push_back({path.string(), std::move(*text)});
    }
    auto result = parse_sources(sources, extra);
    if (result && loaded_files)
    {
        *loaded_files = std::move(files);
    }
    return result;
}
} // namespace tau::edge::config
