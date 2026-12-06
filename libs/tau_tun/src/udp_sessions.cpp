#include "udp_sessions.hpp"

#include <algorithm>

namespace tau::tun::detail
{
void udp_sessions::touch(connection_id id, session& s, time_point now)
{
    s.last = now;
    auto& list = queue(s);
    list.splice(list.end(), list, s.position);
    (void)id;
}

udp_sessions::closed udp_sessions::erase(connection_id id)
{
    auto it = sessions_.find(id);
    closed out{id, it->second.device, it->second.first_remote};
    queue(it->second).erase(it->second.position);
    by_device_.erase(it->second.device);
    sessions_.erase(it);
    return out;
}

std::optional<connection_id> udp_sessions::oldest() const
{
    std::optional<connection_id> best;
    std::optional<time_point> best_deadline;
    for (const auto* list : {&queue_, &dns_queue_})
    {
        if (list->empty())
        {
            continue;
        }
        const auto& s = sessions_.at(list->front());
        const auto deadline = s.last + timeout(s);
        if (!best_deadline || deadline < *best_deadline)
        {
            best = list->front();
            best_deadline = deadline;
        }
    }
    return best;
}

connection_id udp_sessions::on_outbound(const endpoint& device, const endpoint& remote, time_point now,
                                        connection_id new_id, std::vector<closed>& evicted)
{
    if (auto found = by_device_.find(device); found != by_device_.end())
    {
        auto& s = sessions_.at(found->second);
        if (config_.filtering != udp_filtering::endpoint_independent &&
            std::ranges::find(s.remotes, remote) == s.remotes.end())
        {
            if (s.remotes.size() >= std::max<std::size_t>(config_.max_remotes, 1))
            {
                s.remotes.erase(s.remotes.begin());
            }
            s.remotes.push_back(remote);
        }
        touch(found->second, s, now);
        return found->second;
    }
    while (!sessions_.empty() && sessions_.size() >= std::max<std::size_t>(config_.max_sessions, 1))
    {
        evicted.push_back(erase(*oldest()));
    }
    session s;
    s.device = device;
    s.first_remote = remote;
    s.remotes.push_back(remote);
    s.last = now;
    s.dns = remote.port == 53;
    auto& list = queue(s);
    s.position = list.insert(list.end(), new_id);
    sessions_.emplace(new_id, std::move(s));
    by_device_.emplace(device, new_id);
    return new_id;
}

udp_sessions::verdict udp_sessions::on_inbound(const endpoint& remote, const endpoint& device, time_point now)
{
    auto found = by_device_.find(device);
    if (found == by_device_.end())
    {
        return verdict::no_session;
    }
    auto& s = sessions_.at(found->second);
    bool allowed = true;
    switch (config_.filtering)
    {
    case udp_filtering::endpoint_independent:
        break;
    case udp_filtering::address_dependent:
        allowed = std::ranges::any_of(s.remotes, [&](const endpoint& e) { return e.address == remote.address; });
        break;
    case udp_filtering::address_and_port_dependent:
        allowed = std::ranges::find(s.remotes, remote) != s.remotes.end();
        break;
    }
    if (!allowed)
    {
        return verdict::filtered;
    }
    touch(found->second, s, now);
    return verdict::allowed;
}

bool udp_sessions::close(connection_id id)
{
    if (!sessions_.contains(id))
    {
        return false;
    }
    (void)erase(id);
    return true;
}

void udp_sessions::expire(time_point now, std::vector<closed>& expired)
{
    for (auto* list : {&queue_, &dns_queue_})
    {
        while (!list->empty())
        {
            const auto& s = sessions_.at(list->front());
            if (s.last + timeout(s) > now)
            {
                break;
            }
            expired.push_back(erase(list->front()));
        }
    }
}

std::optional<time_point> udp_sessions::next_deadline() const
{
    if (auto id = oldest())
    {
        const auto& s = sessions_.at(*id);
        return s.last + timeout(s);
    }
    return std::nullopt;
}
} // namespace tau::tun::detail
