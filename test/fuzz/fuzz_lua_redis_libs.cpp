// Fuzz target: cjson.decode, cmsgpack.unpack and struct.unpack, the three parsers a Redis script points at data.
//
// A script hands them whatever a key held, which a client wrote, so their input is chosen by a client.  The first
// byte picks the parser and the rest is its input; for struct the format is the bytes up to the first NUL.
//
// Beyond not crashing, each answer is checked against its own encoder: what cjson.decode accepted and cjson.encode
// writes decodes again to a document of the same length (key order may differ, the bytes may not), and what
// cmsgpack.unpack read and cmsgpack.pack writes unpacks again, and scalars pack again to the same bytes (a nil in an
// array is a hole and a table past the 16 levels pack keeps is nil, so a table may come back another shape).

#include "fuzz_common.h"
#include "../../socketley/shared/lua/lua_redis_libs.h"

extern "C" {
#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>
}

#include <string>

namespace {

lua_State* interpreter()
{
    static lua_State* L = [] {
        lua_State* s = luaL_newstate();
        lua_pushcfunction(s, luaopen_base);
        lua_call(s, 0, 0);
        socketley::lua_redis::open(s, size_t{64} << 20);
        return s;
    }();
    return L;
}

// `lib.fn` called on the values above `base` under pcall; the results replace them, false on a Lua error.
bool call(lua_State* L, const char* lib, const char* fn, int base)
{
    lua_getglobal(L, lib);
    lua_getfield(L, -1, fn);
    lua_remove(L, -2);
    lua_insert(L, base + 1);
    return lua_pcall(L, lua_gettop(L) - base - 1, LUA_MULTRET, 0) == 0;
}

std::string top_string(lua_State* L)
{
    size_t n = 0;
    const char* s = lua_tolstring(L, -1, &n);
    return s ? std::string(s, n) : std::string();
}

void json(lua_State* L, const char* p, size_t n)
{
    lua_pushlstring(L, p, n);
    if (!call(L, "cjson", "decode", 0))
        return;
    if (!call(L, "cjson", "encode", 0))
        return;   // a NaN, an infinity or a sparse array is refused, which is an answer
    const std::string once = top_string(L);
    FUZZ_CHECK(call(L, "cjson", "decode", 0), "cjson.decode rejected what cjson.encode wrote");
    FUZZ_CHECK(call(L, "cjson", "encode", 0), "cjson.encode refused what it had written once");
    FUZZ_CHECK(top_string(L).size() == once.size(), "cjson's encode and decode disagree on a document");
}

void msgpack(lua_State* L, const char* p, size_t n)
{
    lua_pushlstring(L, p, n);
    if (!call(L, "cmsgpack", "unpack", 0) || lua_gettop(L) == 0)
        return;
    bool tables = false;
    for (int i = 1; i <= lua_gettop(L); ++i)
        tables = tables || lua_type(L, i) == LUA_TTABLE;
    // More values than the Lua stack can hold twice over is the one reason pack may give for refusing them.
    if (!call(L, "cmsgpack", "pack", 0))
    {
        FUZZ_CHECK(top_string(L).find("Too many arguments") != std::string::npos,
                   "cmsgpack.pack refused what cmsgpack.unpack read");
        return;
    }
    const std::string once = top_string(L);
    // A table used as a map key past the 16 levels packs as nil, and a nil key is the one thing unpack may refuse.
    if (!call(L, "cmsgpack", "unpack", 0))
    {
        FUZZ_CHECK(top_string(L).find("table index is nil") != std::string::npos,
                   "cmsgpack.unpack rejected what cmsgpack.pack wrote");
        return;
    }
    if (tables || lua_gettop(L) == 0)
        return;   // a nil in an array is a hole, so a table may come back another shape; scalars may not
    FUZZ_CHECK(call(L, "cmsgpack", "pack", 0), "cmsgpack.pack refused its own round trip");
    FUZZ_CHECK(top_string(L) == once, "cmsgpack's pack and unpack disagree on a scalar");
}

void structs(lua_State* L, const char* p, size_t n)
{
    size_t f = 0;
    while (f < n && p[f] != '\0')
        ++f;
    lua_pushlstring(L, p, f);
    lua_pushlstring(L, f < n ? p + f + 1 : p + n, f < n ? n - f - 1 : 0);
    call(L, "struct", "unpack", 0);
    lua_settop(L, 0);
    lua_pushlstring(L, p, f);
    call(L, "struct", "size", 0);
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size == 0)
        return 0;
    lua_State* L = interpreter();
    lua_settop(L, 0);
    const char* p = reinterpret_cast<const char*>(data) + 1;
    const size_t n = size - 1;
    switch (data[0] % 3)
    {
    case 0: json(L, p, n); break;
    case 1: msgpack(L, p, n); break;
    default: structs(L, p, n); break;
    }
    lua_settop(L, 0);
    lua_gc(L, LUA_GCSTEP, 0);
    return 0;
}
