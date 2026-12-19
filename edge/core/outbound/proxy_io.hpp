#pragma once

// Helpers shared by the outbounds in edge/core/outbound (socks, http, selector, urltest). Internal to them.

#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <edge/core/detail/address.hpp>
#include <edge/core/detail/owned_stream.hpp>
#include <edge/core/outbound.hpp>
#include <edge/core/session.hpp>
#include <edge/core/stream.hpp>

namespace tau::edge::detail
{
/// `session` with a new destination and transport: what an outbound asks its detour for to reach its server, keeping
/// the session's id, inbound and user for logs.
[[nodiscard]] session_meta hop_session(const session_meta& session, target destination, network transport);

/// Checks a group's member list (selector, urltest): at least one member, none null, distinct tags, none with the
/// group's own tag. Throws std::invalid_argument naming the group `kind` and `tag`.
void check_group_members(std::string_view kind, std::string_view tag, const std::vector<outbound*>& members);
} // namespace tau::edge::detail
