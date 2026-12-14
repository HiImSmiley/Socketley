#pragma once
// The libraries Redis's script engine carries beside `bit`: cjson, cmsgpack and struct, written here from their
// documented behaviour (lua-cjson's manual, the MessagePack specification and the struct library's manual).
#ifndef SOCKETLEY_NO_LUA

#include <cstddef>

struct lua_State;

namespace socketley::lua_redis
{

// Sets the globals cjson, cmsgpack and struct in `L` before the sandbox seals them; an encoder refuses past `out_max` bytes.
void open(lua_State* L, size_t out_max);

}   // namespace socketley::lua_redis

#endif
