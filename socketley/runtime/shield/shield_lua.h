#pragma once
// A shield's script: on_report(address, reason, runtime, ja4) hears every report before it bans, and self.ban,
// self.unban and self.rate write bans and the packet rate. A script writes bans only; no BPF code comes from it.
#include <cstdint>
#include <string_view>

#include "../../shared/net/ip_block.h"
#include "../../shared/net/shield_link.h"

class shield_instance;

#ifndef SOCKETLEY_NO_LUA
#include <sol/sol.hpp>
class runtime_instance;
#endif

namespace socketley::shield
{

// What on_report said, in milliseconds: -1 for what the address's history says (nil, true, no hook, a hook still
// waiting or one that failed), else the ban's length; `spare` is set for false, which bans nothing.
// `ja4` is the fingerprint of the TLS hello behind the report, nil to the script where there was none.
int64_t hook_report(shield_instance& owner, const ip_block& who, reason why, std::string_view runtime,
                    std::string_view ja4, bool& spare);

#ifndef SOCKETLEY_NO_LUA
void register_lua_table(runtime_instance* owner, sol::state& lua, sol::table& self);
#endif

}   // namespace socketley::shield
