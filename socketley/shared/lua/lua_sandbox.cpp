#include "lua_sandbox.h"

#ifndef SOCKETLEY_NO_LUA

#include "lua_pattern.h"

namespace
{

// string.rep with its result's length known before it is built, so a count of billions is refused without a byte.
int bounded_rep(lua_State* L)
{
    size_t len = 0, seplen = 0;
    luaL_checklstring(L, 1, &len);
    const lua_Integer n = luaL_checkinteger(L, 2);
    if (!lua_isnoneornil(L, 3))
        luaL_checklstring(L, 3, &seplen);
    const size_t unit = len + seplen;
    if (n <= 0 || unit == 0)
    {
        lua_pushliteral(L, "");
        return 1;
    }
    const auto max = static_cast<size_t>(lua_tonumber(L, lua_upvalueindex(2)));
    if (static_cast<uint64_t>(n) > max / unit + 1 ||
        len * static_cast<size_t>(n) + seplen * static_cast<size_t>(n - 1) > max)
        return luaL_error(L, "string.rep would make more than the %d MiB a script may hold", static_cast<int>(max >> 20));
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, lua_gettop(L) - 1, 1);
    return 1;
}

// The seal, run once with the plain tables' names as its arguments.  rawset goes past __newindex and table.insert
// reaches a table by number, so the globals table loses its name first; the names that exist are locked too, the
// libraries behind read-only proxies and the string metatable behind __metatable.
constexpr const char* seal_script =
    "local plain_names = { ... }\n"
    "local g = _G\n"
    "local rawset, pairs, ipairs, setmetatable, getmetatable, type =\n"
    "      rawset, pairs, ipairs, setmetatable, getmetatable, type\n"
    "local plain = {}\n"
    "for _, n in ipairs(plain_names) do\n"
    "  local t = g[n]\n"
    "  if type(t) == 'table' then plain[t] = true; setmetatable(t, { __metatable = false }) end\n"
    "end\n"
    "local ros, proxy_of = {}, {}\n"
    "local function ro(t)\n"
    "  if proxy_of[t] then return proxy_of[t] end\n"
    "  local p = setmetatable({}, { __index = t, __metatable = false,\n"
    "    __newindex = function() error('Attempt to modify a readonly table', 2) end })\n"
    "  ros[p] = true\n"
    "  proxy_of[t] = p\n"
    "  return p\n"
    "end\n"
    "local tbl = g.table\n"
    "if type(tbl) == 'table' then\n"
    "  for _, n in ipairs({ 'insert', 'remove', 'sort' }) do\n"
    "    local f = tbl[n]\n"
    "    if type(f) == 'function' then\n"
    "      tbl[n] = function(t, ...)\n"
    "        if ros[t] then error('Attempt to modify a readonly table', 2) end\n"
    "        return f(t, ...)\n"
    "      end\n"
    "    end\n"
    "  end\n"
    "end\n"
    "getmetatable('').__metatable = false\n"
    "local backing = {}\n"
    "for k, v in pairs(g) do backing[k] = v end\n"
    "for n, v in pairs(backing) do\n"
    "  if type(v) == 'table' and v ~= g and not plain[v] then backing[n] = ro(v) end\n"
    "end\n"
    "backing.rawset = nil\n"
    // _G names the sealed table again as Redis's scripts see it, and its metatable shows only an empty read-only one.
    "backing._G = g\n"
    "ros[g] = true\n"
    "backing.setmetatable = function(t, m)\n"
    "  if ros[t] then error('Attempt to modify a readonly table', 2) end\n"
    "  return setmetatable(t, m)\n"
    "end\n"
    "local names = {}\n"
    "for k in pairs(g) do names[#names + 1] = k end\n"
    "for _, k in ipairs(names) do rawset(g, k, nil) end\n"
    "setmetatable(g, { __index = backing, __metatable = ro({}),\n"
    "  __newindex = function(_, n)\n"
    "    if backing[n] ~= nil then\n"
    "      error(\"Attempt to modify a readonly table: '\" .. tostring(n) .. \"'\", 2)\n"
    "    end\n"
    "    error(\"Script attempted to create global variable '\" ..\n"
    "          tostring(n) .. \"'\", 2)\n"
    "  end })\n";

}   // namespace

lua_sandbox::~lua_sandbox()
{
    // LuaJIT tears down its own allocator only when it is the one installed.
    if (m_alloc.inner)
        lua_setallocf(m_lua.lua_state(), m_alloc.inner, m_alloc.inner_ud);
}

void* lua_sandbox::budgeted_alloc(void* ud, void* ptr, size_t osize, size_t nsize)
{
    auto* b = static_cast<alloc_budget*>(ud);
    const int64_t grow = static_cast<int64_t>(nsize) - static_cast<int64_t>(osize);
    // A NULL for growth is LuaJIT's "not enough memory", raised inside the call's pcall.
    if (grow > 0 && b->limit >= 0 && b->used + grow > b->limit)
        return nullptr;
    void* p = b->inner(b->inner_ud, ptr, osize, nsize);
    if (p != nullptr || nsize == 0)
        b->used += grow;
    return p;
}

namespace
{

// lua_pattern's string functions and the bounded string.rep on the state's `string`.
void install_string(lua_State* L, int64_t heap_max)
{
    lua_getglobal(L, "string");
    lua_pattern::install(L, -1);
    lua_getfield(L, -1, "rep");
    lua_pushnumber(L, static_cast<lua_Number>(heap_max));
    lua_pushcclosure(L, &bounded_rep, 2);
    lua_setfield(L, -2, "rep");
    lua_pop(L, 1);
}

}   // namespace

void lua_sandbox::open_untrusted(int64_t heap_max, bool compiler, bool ffi)
{
    lua_State* L = m_lua.lua_state();
    m_alloc.max = heap_max;
    m_alloc.inner = lua_getallocf(L, &m_alloc.inner_ud);
    lua_setallocf(L, &lua_sandbox::budgeted_alloc, &m_alloc);
    m_lua.open_libraries(sol::lib::base, sol::lib::package, sol::lib::string, sol::lib::table, sol::lib::math,
                         sol::lib::io, sol::lib::os, sol::lib::bit32);
    install_string(L, heap_max);
    // require finds Lua files on package.path; loadlib and the C searchers would load any shared object.
    const int top = lua_gettop(L);
    lua_getglobal(L, "package");
    lua_pushnil(L);
    lua_setfield(L, -2, "loadlib");
    lua_pushliteral(L, "");
    lua_setfield(L, -2, "cpath");
    lua_getfield(L, -1, "loaders");
    if (lua_istable(L, -1))
        for (int i = static_cast<int>(lua_objlen(L, -1)); i >= 3; --i)
        {
            lua_pushnil(L);
            lua_rawseti(L, -2, i);
        }
    lua_settop(L, top);
    if (ffi)
    {
        // The opener's module is its last value; package.loaded.ffi is what require gives.
        luaopen_ffi(L);
        lua_getglobal(L, "package");
        lua_getfield(L, -1, "loaded");
        lua_pushvalue(L, -3);
        lua_setfield(L, -2, "ffi");
        lua_settop(L, top);
    }
    // The compiler only where the daemon ends a call a compiled trace keeps from the deadline's hook.
    if (compiler)
    {
        luaopen_jit(L);
        lua_settop(L, top);
    }
}

void lua_sandbox::open(int64_t heap_max)
{
    lua_State* L = m_lua.lua_state();
    m_alloc.max = heap_max;
    m_alloc.inner = lua_getallocf(L, &m_alloc.inner_ud);
    lua_setallocf(L, &lua_sandbox::budgeted_alloc, &m_alloc);

    // Opened by name, and the list is the whole of the sandbox: `io` is the filesystem, `os.execute` the machine, and
    // `require("ffi")` under LuaJIT arbitrary memory.
    m_lua.open_libraries(sol::lib::base, sol::lib::string, sol::lib::table, sol::lib::math);
    // What `base` brings that a sandbox may not keep: every way to turn a string into a function, or reach a file.
    for (const char* gone : {"dofile", "loadfile", "load", "loadstring", "require", "module", "print", "collectgarbage",
                             "newproxy", "getfenv", "setfenv"})
        m_lua[gone] = sol::nil;

    // A pattern is matched by one that answers to the deadline, as LuaJIT's backtracks in C where no hook fires.
    install_string(L, heap_max);
    // No `jit`: code here is always interpreted and stopped by the deadline's hook, where a compiled trace could only
    // be ended by replacing the worker.
}

void lua_sandbox::seal(std::initializer_list<const char*> plain)
{
    lua_State* L = m_lua.lua_state();
    if (luaL_loadstring(L, seal_script) != 0)
    {
        lua_pop(L, 1);
        return;
    }
    for (const char* n : plain)
        lua_pushstring(L, n);
    if (lua_pcall(L, static_cast<int>(plain.size()), 0, 0) != 0)
        lua_pop(L, 1);
}

std::string lua_sandbox::one_line(const char* what)
{
    std::string err(what ? what : "script failed");
    if (const size_t tb = err.find("stack traceback:"); tb != std::string::npos)
        err.resize(tb);
    for (const std::string_view lead : {"lua: ", "error: "})
        while (err.compare(0, lead.size(), lead) == 0)
            err.erase(0, lead.size());
    for (char& c : err)
        if (c == '\r' || c == '\n')
            c = ' ';
    while (!err.empty() && err.back() == ' ')
        err.pop_back();
    if (err.size() > 512)
    {
        err.resize(509);
        err += "...";
    }
    return err;
}

#endif
