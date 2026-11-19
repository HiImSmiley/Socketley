#pragma once
// What a deciding hook returned as its first value, the one reading of it every runtime makes: nil keeps the
// runtime's own default, a boolean says yes or no, a raise is a hook that failed, and anything else (a string, a
// table) is the runtime's to read as it documents.
#include <cstdint>

#include <sol/sol.hpp>

namespace socketley::lua_verdict
{

enum class word : uint8_t { keep, yes, no, failed, other };

inline word read(lua_State* th, int n, const char* error)
{
    if (error)
        return word::failed;
    if (n < 1 || lua_isnil(th, 1))
        return word::keep;
    if (lua_type(th, 1) == LUA_TBOOLEAN)
        return lua_toboolean(th, 1) ? word::yes : word::no;
    return word::other;
}

}   // namespace socketley::lua_verdict
