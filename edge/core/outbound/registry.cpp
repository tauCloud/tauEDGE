#include <algorithm>
#include <format>
#include <functional>
#include <stdexcept>
#include <unordered_map>
#include <utility>

#include <edge/core/outbound/registry.hpp>

namespace tau::edge
{
outbound_registry::~outbound_registry()
{
    while (!entries_.empty())
    {
        entries_.pop_back();
    }
}

outbound& outbound_registry::add(std::unique_ptr<outbound> entry)
{
    if (!entry)
    {
        throw std::invalid_argument("outbound registry: null outbound");
    }
    if (entry->tag().empty())
    {
        throw std::invalid_argument("outbound registry: an outbound needs a tag");
    }
    if (find(entry->tag()))
    {
        throw std::invalid_argument(std::format("outbound registry: duplicate tag \"{}\"", entry->tag()));
    }
    entries_.push_back(std::move(entry));
    return *entries_.back();
}

outbound* outbound_registry::find(std::string_view tag) const noexcept
{
    const auto found =
        std::ranges::find_if(entries_, [tag](const std::unique_ptr<outbound>& entry) { return entry->tag() == tag; });
    return found == entries_.end() ? nullptr : found->get();
}

outbound& outbound_registry::at(std::string_view tag) const
{
    if (auto* entry = find(tag))
    {
        return *entry;
    }
    throw std::out_of_range(std::format("no outbound with tag \"{}\"", tag));
}

std::vector<outbound*> outbound_registry::all() const
{
    std::vector<outbound*> result;
    result.reserve(entries_.size());
    for (const auto& entry : entries_)
    {
        result.push_back(entry.get());
    }
    return result;
}

std::vector<std::size_t> build_order(
    std::span<const outbound_dependencies> outbounds,
    std::span<const std::string> available
)
{
    std::unordered_map<std::string_view, std::size_t> index;
    for (std::size_t i = 0; i < outbounds.size(); ++i)
    {
        const auto& tag = outbounds[i].tag;
        if (tag.empty())
        {
            throw std::invalid_argument(std::format("outbound #{} has no tag", i));
        }
        if (!index.emplace(tag, i).second || std::ranges::find(available, tag) != available.end())
        {
            throw std::invalid_argument(std::format("duplicate outbound tag \"{}\"", tag));
        }
    }
    for (const auto& entry : outbounds)
    {
        for (const auto& used : entry.uses)
        {
            if (!index.contains(used) && std::ranges::find(available, used) == available.end())
            {
                throw std::invalid_argument(
                    std::format("outbound \"{}\" references unknown outbound \"{}\"", entry.tag, used)
                );
            }
        }
    }

    // Depth-first, visiting outbounds in the given order: each one is emitted after what it uses, so the result keeps
    // the configuration's order wherever the references allow it.
    enum class mark
    {
        none,
        visiting,
        done
    };
    std::vector<mark> marks(outbounds.size(), mark::none);
    std::vector<std::size_t> order;
    order.reserve(outbounds.size());
    std::vector<std::size_t> path;

    std::function<void(std::size_t)> visit = [&](std::size_t i)
    {
        if (marks[i] == mark::done)
        {
            return;
        }
        if (marks[i] == mark::visiting)
        {
            std::string cycle;
            const auto start = std::ranges::find(path, i);
            for (auto at = start; at != path.end(); ++at)
            {
                cycle += std::format("\"{}\" -> ", outbounds[*at].tag);
            }
            cycle += std::format("\"{}\"", outbounds[i].tag);
            throw std::invalid_argument(std::format("outbound reference cycle: {}", cycle));
        }
        marks[i] = mark::visiting;
        path.push_back(i);
        for (const auto& used : outbounds[i].uses)
        {
            if (const auto found = index.find(used); found != index.end())
            {
                visit(found->second);
            }
        }
        path.pop_back();
        marks[i] = mark::done;
        order.push_back(i);
    };
    for (std::size_t i = 0; i < outbounds.size(); ++i)
    {
        visit(i);
    }
    return order;
}
} // namespace tau::edge
