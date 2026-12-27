#pragma once

#include <cstddef>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace tau::edge::detail
{
/// Compile once per configuration. The root table and terminal rules use zero.
/// Both configuration validation and direct router construction use this graph.
struct route_tables
{
    struct entry
    {
        std::size_t rule;
        std::size_t next;
    };

    std::vector<std::vector<entry>> rows{1};

    explicit route_tables(const auto& rules)
    {
        std::map<std::string_view, std::size_t> ids;
        for (const auto& rule : rules)
        {
            if (rule.table)
            {
                if (rule.table->empty())
                {
                    throw std::invalid_argument("empty route table name");
                }
                ids.try_emplace(*rule.table, ids.size() + 1);
            }
        }
        rows.resize(ids.size() + 1);
        std::vector<std::size_t> incoming(rows.size());
        for (std::size_t i = 0; i < rules.size(); ++i)
        {
            const auto& rule = rules[i];
            const auto table = rule.table ? ids.at(*rule.table) : 0;
            std::size_t next = 0;
            if (rule.lookup)
            {
                const auto target = ids.find(*rule.lookup);
                if (target == ids.end())
                {
                    throw std::invalid_argument(
                        "rule " + std::to_string(i) + " refers to unknown route table '" + *rule.lookup + "'"
                    );
                }
                next = target->second;
                ++incoming[next];
            }
            rows[table].push_back({i, next});
        }

        // Kahn's algorithm starting at the root also rejects orphaned tables.
        std::vector<std::size_t> pending{0};
        for (std::size_t i = 0; i < pending.size(); ++i)
        {
            for (auto row : rows[pending[i]])
            {
                if (row.next && --incoming[row.next] == 0)
                {
                    pending.push_back(row.next);
                }
            }
        }
        if (pending.size() != rows.size())
        {
            throw std::invalid_argument("cycle or unreachable route table");
        }
    }
};
} // namespace tau::edge::detail
