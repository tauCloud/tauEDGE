#pragma once

#include <edge/core/session.hpp>
#include <tau/transfer/datagram.hpp>

namespace tau::edge
{
using datagram_session = transfer::datagram_session<target>;
} // namespace tau::edge
