#pragma once

#include <glaze/json.hpp>

namespace tau::edge::backend
{
// Preserve control bytes from escaped TOML/JSON strings in both the signed wire format and the ledger.
struct json_options : glz::opts
{
    bool escape_control_characters = true;
    bool validate_trailing_whitespace = true;
};
} // namespace tau::edge::backend
