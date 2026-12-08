#pragma once
// A Lua state for code that is not the operator's -- a client's EVAL in cache, a LANGUAGE lua function in sql --
// built the other way round from lua_context: base, string, table and math alone, no way to load code, reach a file
// or the machine, no `jit`, the globals sealed against writes, and what a call allocates counted against a bound.
// The deadline is lua_deadline's, armed by the caller per call.
#ifndef SOCKETLEY_NO_LUA

#include <cstdint>
#include <initializer_list>
#include <string>

#include <sol/sol.hpp>

class lua_sandbox
{
public:
    lua_sandbox() = default;
    ~lua_sandbox();
    lua_sandbox(const lua_sandbox&) = delete;
    lua_sandbox& operator=(const lua_sandbox&) = delete;

    sol::state& lua() { return m_lua; }
    lua_State* state() { return m_lua.lua_state(); }

    // The libraries, the allocator and the bounded string.rep; `heap_max` is what one call may allocate.
    void open(int64_t heap_max);
    // A state for a superuser's code (sql's LANGUAGE luau) with the same allocator, deadline-aware patterns and
    // string.rep: io, os, package and load besides, the compiler where `compiler`, and require("ffi") where `ffi`.
    // No debug library, whose sethook would take the deadline's hook away, and no C modules beside ffi.
    void open_untrusted(int64_t heap_max, bool compiler, bool ffi);
    // Seals the globals: each table behind one read-only proxy (two names of a table share it), the tables named in
    // `plain` only with a locked metatable, which their owner refills per call; a write to a global raises.
    void seal(std::initializer_list<const char*> plain = {});

    int64_t heap_max() const { return m_alloc.max; }
    int64_t used() const { return m_alloc.used; }

    // The allocation bound for one call, armed only by the outermost (a nested call shares its budget).
    class heap_scope
    {
    public:
        explicit heap_scope(lua_sandbox& s) : m_s(s), m_armed(s.m_alloc.limit < 0)
        {
            if (m_armed)
                s.m_alloc.limit = s.m_alloc.used + s.m_alloc.max;
        }
        void close()
        {
            if (m_armed)
                m_s.m_alloc.limit = -1, m_armed = false;
        }
        ~heap_scope() { close(); }
        heap_scope(const heap_scope&) = delete;
        heap_scope& operator=(const heap_scope&) = delete;

    private:
        lua_sandbox& m_s;
        bool m_armed;
    };

    // A Lua error as one line: no traceback, no doubled "lua: " prefix, no line breaks, at most 512 bytes.
    static std::string one_line(const char* what);

private:
    // Counts what the state allocates and refuses growth past `limit` while a call runs, -1 being unarmed.
    struct alloc_budget
    {
        lua_Alloc inner{nullptr};
        void* inner_ud{nullptr};
        int64_t used{0};
        int64_t limit{-1};
        int64_t max{0};
    };
    static void* budgeted_alloc(void* ud, void* ptr, size_t osize, size_t nsize);

    // Declared before the state, so it outlives every allocation the state frees.
    alloc_budget m_alloc;
    sol::state m_lua;
};

#endif
