#include "sql_lua_fn.h"

#ifndef SOCKETLEY_NO_LUA

#include <charconv>
#include <cmath>
#include <cstring>

#include "../../shared/lua/lua_context.h"

namespace socketley::sql
{

namespace
{

using namespace db;

bool lua_name(std::string_view s)
{
    static constexpr std::string_view words[] = {"and",  "break", "do",     "else", "elseif", "end",   "false", "for",
                                                 "function", "goto", "if", "in",   "local",  "nil",   "not",   "or",
                                                 "repeat", "return", "then", "true", "until", "while"};
    if (s.empty() || std::isdigit(static_cast<unsigned char>(s[0])))
        return false;
    for (const char c : s)
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_')
            return false;
    for (const std::string_view w : words)
        if (s == w)
            return false;
    return true;
}

// A number's text as SQL reads it back: integers whole, the rest in the shortest digits that read back the same.
void number_text(double d, std::string& out)
{
    if (std::isnan(d))
        out = "NaN";
    else if (std::isinf(d))
        out = d > 0 ? "Infinity" : "-Infinity";
    else
    {
        char b[64];
        const auto r = std::abs(d) < 9.0e15 && d == std::trunc(d)
                           ? std::to_chars(b, b + sizeof b, static_cast<int64_t>(d))
                           : std::to_chars(b, b + sizeof b, d);
        out.assign(b, r.ptr);
    }
}

void push_value(lua_State* L, type_oid t, const datum& d, const zone* tz, int depth);

// An array's elements from `at` of dimension `dim` as nested sequences, a NULL element a hole.
void push_dims(lua_State* L, const array_value& av, size_t dim, size_t& at, const zone* tz, int depth)
{
    const int n = av.dims[dim];
    lua_createtable(L, n, 0);
    for (int i = 1; i <= n; ++i)
    {
        if (dim + 1 < av.dims.size())
            push_dims(L, av, dim + 1, at, tz, depth);
        else
        {
            const size_t k = at++;
            if (av.nulls[k])
                continue;
            push_value(L, av.elem, av.items[k], tz, depth + 1);
        }
        lua_rawseti(L, -2, i);
    }
}

// A SQL value as a Lua one: booleans and the integer and float types as Lua's, int8 past 2^53 and numeric as their
// text (which Lua's arithmetic reads as a number), an array as a sequence, the rest in its text form.
void push_value(lua_State* L, type_oid t, const datum& d, const zone* tz, int depth)
{
    switch (t)
    {
    case types::bool_: lua_pushboolean(L, d.b); return;
    case types::int2: lua_pushnumber(L, d.i16); return;
    case types::int4:
    case types::oid: lua_pushnumber(L, t == types::oid ? static_cast<uint32_t>(d.i32) : d.i32); return;
    case types::int8:
        if (d.i64 >= -(int64_t{1} << 53) && d.i64 <= (int64_t{1} << 53))
        {
            lua_pushnumber(L, static_cast<lua_Number>(d.i64));
            return;
        }
        break;
    case types::float4: lua_pushnumber(L, d.f32); return;
    case types::float8: lua_pushnumber(L, d.f64); return;
    case types::text:
    case types::varchar:
    case types::bpchar:
    case types::name:
    case types::json: lua_pushlstring(L, d.s.p, d.s.n); return;
    default: break;
    }
    const type_info* ti = type_of(t);
    if (ti && ti->cat == category::array && depth < 32)
    {
        arena a;
        array_value av;
        if (array_read(d.s, a, av))
        {
            if (av.dims.empty())
            {
                lua_createtable(L, 0, 0);
                return;
            }
            if (!av.elem)
                av.elem = ti->element;
            size_t at = 0;
            push_dims(L, av, 0, at, tz, depth);
            return;
        }
    }
    std::string s;
    to_text({t, -1}, d, s, tz);
    lua_pushlstring(L, s.data(), s.size());
}

// A Lua value's text as an array element: quoted, NULL for nil, nested braces for a table.
bool element_text(lua_State* L, int idx, std::string& out, int depth, std::string& why);

bool array_text(lua_State* L, int idx, std::string& out, int depth, std::string& why)
{
    if (depth > 32)
        return why = "a Lua table nested more than 32 deep", false;
    const size_t n = lua_objlen(L, idx);
    out += '{';
    for (size_t i = 1; i <= n; ++i)
    {
        if (i > 1)
            out += ',';
        lua_rawgeti(L, idx, static_cast<int>(i));
        const bool ok = element_text(L, lua_gettop(L), out, depth + 1, why);
        lua_pop(L, 1);
        if (!ok)
            return false;
    }
    out += '}';
    return true;
}

bool element_text(lua_State* L, int idx, std::string& out, int depth, std::string& why)
{
    switch (lua_type(L, idx))
    {
    case LUA_TNIL: out += "NULL"; return true;
    case LUA_TBOOLEAN: out += lua_toboolean(L, idx) ? "t" : "f"; return true;
    case LUA_TNUMBER:
    {
        std::string s;
        number_text(lua_tonumber(L, idx), s);
        out += s;
        return true;
    }
    case LUA_TSTRING:
    {
        size_t len = 0;
        const char* p = lua_tolstring(L, idx, &len);
        out += '"';
        for (size_t i = 0; i < len; ++i)
        {
            if (p[i] == '"' || p[i] == '\\')
                out += '\\';
            out += p[i];
        }
        out += '"';
        return true;
    }
    case LUA_TTABLE: return array_text(L, idx, out, depth, why);
    default: return why = std::string("a Lua ") + lua_typename(L, lua_type(L, idx)) + " is not a SQL value", false;
    }
}

// A table as JSON text: a sequence 1..n as an array, else an object of its string keys, nil as null.
bool json_text(lua_State* L, int idx, std::string& out, int depth, std::string& why)
{
    switch (lua_type(L, idx))
    {
    case LUA_TNIL: out += "null"; return true;
    case LUA_TBOOLEAN: out += lua_toboolean(L, idx) ? "true" : "false"; return true;
    case LUA_TNUMBER:
    {
        const double d = lua_tonumber(L, idx);
        if (!std::isfinite(d))
            return why = "a Lua number that is not finite is no JSON value", false;
        std::string s;
        number_text(d, s);
        out += s;
        return true;
    }
    case LUA_TSTRING:
    {
        size_t len = 0;
        const char* p = lua_tolstring(L, idx, &len);
        out += '"';
        for (size_t i = 0; i < len; ++i)
        {
            const auto c = static_cast<unsigned char>(p[i]);
            if (c == '"' || c == '\\')
                out += '\\', out += static_cast<char>(c);
            else if (c < 0x20)
            {
                char b[8];
                std::snprintf(b, sizeof b, "\\u%04x", c);
                out += b;
            }
            else
                out += static_cast<char>(c);
        }
        out += '"';
        return true;
    }
    case LUA_TTABLE:
    {
        if (depth > 64)
            return why = "a Lua table nested more than 64 deep", false;
        const size_t n = lua_objlen(L, idx);
        size_t keys = 0;
        lua_pushnil(L);
        while (lua_next(L, idx) != 0)
            ++keys, lua_pop(L, 1);
        // An empty table is an object, as most Lua JSON encoders write it.
        if (n == keys && n > 0)
        {
            out += '[';
            for (size_t i = 1; i <= n; ++i)
            {
                if (i > 1)
                    out += ',';
                lua_rawgeti(L, idx, static_cast<int>(i));
                const bool ok = json_text(L, lua_gettop(L), out, depth + 1, why);
                lua_pop(L, 1);
                if (!ok)
                    return false;
            }
            out += ']';
            return true;
        }
        out += '{';
        bool first = true;
        lua_pushnil(L);
        while (lua_next(L, idx) != 0)
        {
            if (lua_type(L, -2) != LUA_TSTRING)
            {
                lua_pop(L, 2);
                return why = "a Lua table with keys other than strings or 1..n is no JSON value", false;
            }
            if (!first)
                out += ',';
            first = false;
            lua_pushvalue(L, -2);
            const bool ok = json_text(L, lua_gettop(L), out, depth + 1, why) && (out += ':', true) &&
                            json_text(L, lua_gettop(L) - 1, out, depth + 1, why);
            lua_pop(L, 2);
            if (!ok)
            {
                lua_pop(L, 1);
                return false;
            }
        }
        out += '}';
        return true;
    }
    default: return why = std::string("a Lua ") + lua_typename(L, lua_type(L, idx)) + " is no JSON value", false;
    }
}

}   // namespace

void sql_lua_fn::open()
{
    if (m_open)
        return;
    m_open = true;
    m_box.open(heap_max);
    m_box.seal();
}

bool sql_lua_fn::compile(const function_desc& f, sol::protected_function& out, db_error& err)
{
    open();
    // The body is the function's: its arguments by their names where Lua can spell them, all of them in `...`.
    std::string text = "return function(...) local ";
    std::string names;
    size_t n = 0;
    for (const function_desc::arg& a : f.args)
        if (a.mode == 'i' || a.mode == 'b' || a.mode == 'v')
        {
            names += n++ ? ", " : "";
            names += lua_name(a.name) ? a.name : "_";
        }
    text += n ? names + " = ... " : "_ = nil ";
    text += f.body;
    text += "\nend";
    lua_State* L = m_box.state();
    const std::string chunk = "=" + f.name;
    if (luaL_loadbuffer(L, text.data(), text.size(), chunk.c_str()) != 0 || lua_pcall(L, 0, 1, 0) != 0)
    {
        err = db_error{"42P13", lua_sandbox::one_line(lua_tostring(L, -1))};
        lua_pop(L, 1);
        return false;
    }
    out = sol::protected_function(sol::stack_object(L, -1));
    lua_pop(L, 1);
    return true;
}

bool sql_lua_fn::check(const function_desc& f, db_error& err)
{
    sol::protected_function fn;
    return compile(f, fn, err);
}

bool sql_lua_fn::call(const function_desc& f, eval_context& cx, std::span<const datum> args, std::span<const bool> nulls,
                      datum& out, bool& out_null, db_error& err)
{
    auto it = m_fns.find(&f);
    if (it == m_fns.end())
    {
        sol::protected_function fn;
        if (!compile(f, fn, err))
            return false;
        it = m_fns.emplace(&f, std::move(fn)).first;
    }
    lua_State* L = m_box.state();
    const int top = lua_gettop(L);
    it->second.push(L);
    for (size_t i = 0; i < args.size(); ++i)
    {
        if (nulls[i])
            lua_pushnil(L);
        else
            push_value(L, i < cx.types.size() ? cx.types[i] : types::text, args[i], cx.tz, 0);
    }
    // The statement's deadline where it has one, else the runtime's for a script's callback.
    uint32_t limit = lua_deadline::default_ms();
    if (cx.deadline_us && cx.now_us && *cx.now_us)
    {
        const uint64_t now = (*cx.now_us)();
        const uint64_t left = cx.deadline_us > now ? (cx.deadline_us - now) / 1000 + 1 : 1;
        limit = static_cast<uint32_t>(std::min<uint64_t>(left, limit ? limit : left));
    }
    int rc;
    {
        lua_deadline::scope deadline(L, "a LANGUAGE lua function", limit, "sql");
        lua_sandbox::heap_scope heap(m_box);
        rc = lua_pcall(L, static_cast<int>(args.size()), 1, 0);
    }
    if (rc != 0)
    {
        std::string msg = lua_sandbox::one_line(lua_tostring(L, -1));
        lua_settop(L, top);
        if (msg.find("not enough memory") != std::string::npos)
            err = db_error{"53200", "out of memory", "a LANGUAGE lua function may allocate " +
                                                         std::to_string(heap_max >> 20) + " MiB in one call"};
        else if (msg.find("deadline") != std::string::npos && msg.find("exceeded the") != std::string::npos)
            err = db_error{"57014", cx.deadline_us ? "canceling statement due to statement timeout" : msg};
        else
            err = db_error{"38000", msg};
        return false;
    }
    const type_ref r = f.result;
    out_null = false;
    out = datum{};
    const int at = lua_gettop(L);
    const int kind = lua_type(L, at);
    std::string text, why;
    bool ok = true;
    if (r.oid == types::void_)
        ;
    else if (kind == LUA_TNIL)
        out_null = true;
    else if (r.oid == types::bool_ && kind == LUA_TBOOLEAN)
        out.b = lua_toboolean(L, at) != 0;
    else if (r.oid == types::float8 && kind == LUA_TNUMBER)
        out.f64 = lua_tonumber(L, at);
    else if (kind == LUA_TTABLE)
    {
        const type_info* ti = type_of(r.oid);
        if (r.oid == types::json || r.oid == types::jsonb)
            ok = json_text(L, at, text, 0, why);
        else if (ti && ti->cat == category::array)
            ok = array_text(L, at, text, 0, why);
        else
            ok = false, why = "a Lua table cannot be a value of type " + std::string(ti ? ti->name : "record");
        ok = ok && from_text(r, text, *cx.out, out, err, cx.tz);
        if (!ok && !why.empty())
            err = db_error{"42804", why};
    }
    else if (kind == LUA_TSTRING || kind == LUA_TNUMBER || kind == LUA_TBOOLEAN)
    {
        if (kind == LUA_TNUMBER)
            number_text(lua_tonumber(L, at), text);
        else if (kind == LUA_TBOOLEAN)
            text = lua_toboolean(L, at) ? "true" : "false";
        else
        {
            size_t len = 0;
            const char* p = lua_tolstring(L, at, &len);
            text.assign(p, len);
        }
        ok = from_text(r, text, *cx.out, out, err, cx.tz);
    }
    else
    {
        ok = false;
        err = db_error{"42804", std::string("a Lua ") + lua_typename(L, kind) + " is not a SQL value"};
    }
    lua_settop(L, top);
    return ok;
}

}   // namespace socketley::sql

#endif
