#pragma once
#include <pace/tls.hpp>
#include "cluster.hpp"

#include <algorithm>
#include <ctime>
#include <functional>
#include <map>
#include <set>
#include <stdexcept>
#include <tuple>

#include <edge/core/detail/local_file.hpp>

namespace tau::mesh
{
namespace fs = std::filesystem;
namespace files = edge::detail::files;
using files::local_file;
using strings = std::vector<std::string>;
using number = std::int64_t;
using cluster::digest;
constexpr auto protocol = "tau-edge/1";
constexpr std::size_t limit = 1024 * 1024;

inline number now()
{
    return std::time(nullptr);
}

inline void check(bool ok, const char* error = "mesh operation denied")
{
    if (!ok)
    {
        throw std::runtime_error(error);
    }
}

inline std::string read(const fs::path& path, std::size_t cap = limit)
{
    return local_file(path, local_file::mode::reader, "mesh").read(cap);
}

template <class T>
bool has(const T& list, const auto& value)
{
    return std::ranges::find(list, value) != list.end();
}

struct endpoint
{
    std::string id, host;
    std::uint16_t port = 0;
    strings pins;
    std::string server_name = "localhost";
};

struct deployment
{
    std::string config, bin_dir, directory, program, instance;
};

struct principal
{
    std::string id, tenant, kind, resource;
    strings pins;
    std::optional<std::uint32_t> uid;
    std::optional<std::string> file;
    std::optional<std::uint16_t> target, bind;
    strings routes;
    std::optional<deployment> delivery;
};

struct permission
{
    std::string id, tenant, kind, resource;
    strings path;
    std::optional<std::string> parent, source_net, destination_net;
    bool operator==(const permission&) const = default;
};

struct grant
{
    std::string id, tenant, kind, resource;
    strings path;
    std::optional<std::string> parent, source_net, destination_net;
    strings actions;
    number expires = 0;

    permission descriptor() const
    {
        return {id, tenant, kind, resource, path, parent, source_net, destination_net};
    }
};

struct channel
{
    std::string socket, program;
};

struct policy
{
    std::string node, listen, cert, key, ca;
    std::uint16_t port = 0;
    number revision = 0;
    std::optional<channel> local;
    std::vector<endpoint> peer;
    std::vector<principal> service;
    std::vector<mesh::grant> grant;
};

struct adapter
{
    std::string cert, key, ca, socket, program;
    std::optional<std::uint32_t> server_uid;
    strings pins;
    std::uint16_t port = 0;
    std::string server_name = "localhost";
};

using scope = std::tuple<std::string, std::string, std::string>;

inline scope resource(const auto& e)
{
    return {e.tenant, e.kind, e.resource};
}

struct topology
{
    fs::path root;
    policy p;
    pace::tls::config tls;
    std::string fingerprint;
    std::map<std::string, std::string> actors;
    std::map<std::uint64_t, std::string> users;
    std::map<std::string, endpoint> peers;
    std::map<std::string, principal> services;
    std::map<std::string, grant> grants;
    std::map<scope, std::string> origins;
    explicit topology(const fs::path& file);
};

adapter load_adapter(const fs::path& file, pace::tls::config& tls);

struct record
{
    number version = 0, epoch = 0, until = 0;
    bool operator==(const record&) const = default;
};

struct ledger
{
    std::string node, fingerprint;
    number revision = 0;
    std::map<std::string, record> entries;
};

class store
{
    fs::path path;
    local_file lock;
    ledger state;
    void save(const ledger&);

public:
    explicit store(const topology&);
    record get(const std::string& key) const;
    bool update(const std::string& key, number version, number until);
};

pace::task<void> stage(const fs::path& root, const deployment& d, number version, std::function<void()> recheck);
} // namespace tau::mesh
