#include "sql_lua_fn.h"

#ifndef SOCKETLEY_NO_LUA

#include <charconv>
#include <cmath>
#include <cstring>

#include "../../shared/lua/lua_context.h"
#include "../../shared/sql/pg_types.h"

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
    case types::int4: lua_pushnumber(L, d.i32); return;
    case types::oid: lua_pushnumber(L, static_cast<uint32_t>(d.i32)); return;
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
    case types::cstring:
    case types::json: lua_pushlstring(L, d.s.p, d.s.n); return;
    default: break;
    }
    // A base type CREATE TYPE made is its stored bytes: its output function is what reads them.
    if (is_base_type(t))
    {
        lua_pushlstring(L, d.s.p, d.s.n);
        return;
    }
    // A record, named or not, is a table of its fields by name.
    if ((t == types::record || composite_of(t)) && depth < 32)
    {
        arena a;
        record_value rv;
        if (record_read(d.s, a, rv))
        {
            lua_createtable(L, 0, static_cast<int>(rv.values.size()));
            for (size_t k = 0; k < rv.values.size() && k < rv.names.size(); ++k)
                if (!rv.nulls[k])
                {
                    push_value(L, rv.types[k].oid, rv.values[k], tz, depth + 1);
                    lua_setfield(L, -2, rv.names[k].c_str());
                }
            return;
        }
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

// A Lua value as a SQL value of type `r`, its bytes in cx.out: nil NULL, a table json or an array, a string, number
// or boolean through the type's input.
bool to_datum(lua_State* L, int at, type_ref r, eval_context& cx, datum& out, bool& out_null, db_error& err)
{
    out_null = false;
    out = datum{};
    const int kind = lua_type(L, at);
    std::string text, why;
    if (r.oid == types::void_)
        return true;
    if (kind == LUA_TNIL)
        return out_null = true, true;
    if (r.oid == types::bool_ && kind == LUA_TBOOLEAN)
        return out.b = lua_toboolean(L, at) != 0, true;
    if (r.oid == types::float8 && kind == LUA_TNUMBER)
        return out.f64 = lua_tonumber(L, at), true;
    // A base type's value is the bytes its input function returns, a cstring its text.
    if ((r.oid == types::cstring || is_base_type(r.oid)) && (kind == LUA_TSTRING || kind == LUA_TNUMBER))
    {
        size_t len = 0;
        const char* p = lua_tolstring(L, at, &len);
        if (r.oid == types::cstring && std::memchr(p, 0, len))
            return err = db_error{"22021", "invalid byte sequence for encoding \"UTF8\": 0x00"}, false;
        out.s = cx.out->copy(std::string_view(p, len));
        return true;
    }
    if (kind == LUA_TTABLE)
    {
        const type_info* ti = type_of(r.oid);
        bool ok;
        if (const auto shape = composite_of(r.oid))
        {
            // A named composite's fields by name, or in their order from a sequence.
            const bool by_place = lua_objlen(L, at) > 0;
            record_value v;
            v.names = shape->names;
            v.types = shape->types;
            for (size_t c = 0; c < shape->names.size(); ++c)
            {
                if (by_place)
                    lua_rawgeti(L, at, static_cast<int>(c + 1));
                else
                    lua_getfield(L, at, shape->names[c].c_str());
                v.values.emplace_back();
                bool null = false;
                const bool fine = to_datum(L, lua_gettop(L), shape->types[c], cx, v.values.back(), null, err);
                lua_pop(L, 1);
                v.nulls.push_back(null);
                if (!fine)
                    return false;
            }
            out.s = record_write(v, *cx.out);
            return true;
        }
        if (r.oid == types::json || r.oid == types::jsonb)
            ok = json_text(L, at, text, 0, why);
        else if (ti && ti->cat == category::array)
            ok = array_text(L, at, text, 0, why);
        else
            ok = false, why = "a Lua table cannot be a value of type " + std::string(ti ? ti->name : "record");
        ok = ok && from_text(r, text, *cx.out, out, err, cx.tz);
        if (!ok && !why.empty())
            err = db_error{"42804", why};
        return ok;
    }
    if (kind == LUA_TSTRING || kind == LUA_TNUMBER || kind == LUA_TBOOLEAN)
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
        return from_text(r, text, *cx.out, out, err, cx.tz);
    }
    err = db_error{"42804", std::string("a Lua ") + lua_typename(L, kind) + " is not a SQL value"};
    return false;
}

// One row of `cols` values appended: one column's the value itself, more a table's fields in order (a sequence) or
// by `names`, nil a row of NULLs.
bool row_values(lua_State* L, int at, std::span<const std::string> names, std::span<const type_ref> cols,
                eval_context& cx, std::vector<datum>& values, std::vector<bool>& nulls, db_error& err)
{
    bool null = false;
    if (cols.size() == 1)
    {
        values.emplace_back();
        const bool ok = to_datum(L, at, cols[0], cx, values.back(), null, err);
        nulls.push_back(null);
        return ok;
    }
    if (lua_isnil(L, at))
    {
        values.resize(values.size() + cols.size());
        nulls.resize(nulls.size() + cols.size(), true);
        return true;
    }
    if (!lua_istable(L, at))
    {
        err = db_error{"42804", std::string("a row of a LANGUAGE lua function is a table, not a ") +
                                    lua_typename(L, lua_type(L, at))};
        return false;
    }
    const bool by_place = lua_objlen(L, at) > 0 || names.size() != cols.size();
    for (size_t c = 0; c < cols.size(); ++c)
    {
        if (by_place)
            lua_rawgeti(L, at, static_cast<int>(c + 1));
        else
            lua_getfield(L, at, names[c].c_str());
        values.emplace_back();
        const bool ok = to_datum(L, lua_gettop(L), cols[c], cx, values.back(), null, err);
        lua_pop(L, 1);
        nulls.push_back(null);
        if (!ok)
            return false;
    }
    return true;
}

}   // namespace

lua_sandbox& sql_lua_fn::box(std::string_view language)
{
    const size_t i = language == "luau";
    lua_sandbox& b = m_box[i];
    if (m_open[i])
        return b;
    m_open[i] = true;
    if (i)
        b.open_untrusted(heap_max, lua_deadline::watched(), m_ffi);
    else
        b.open(heap_max);
    // sql.query and sql.exec, which a run that may ask yields with.
    lua_State* L = b.state();
    lua_createtable(L, 0, 2);
    for (const bool rows : {true, false})
    {
        lua_pushlightuserdata(L, this);
        lua_pushboolean(L, rows);
        lua_pushcclosure(L, &sql_lua_fn::lua_ask, 2);
        lua_setfield(L, -2, rows ? "query" : "exec");
    }
    lua_setglobal(L, "sql");
    // luau's globals stay writable, as a superuser's own state.
    if (!i)
        b.seal();
    return b;
}

bool sql_lua_fn::compile(const function_desc& f, sol::protected_function& out, db_error& err)
{
    lua_sandbox& b = box(f.language);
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
    // A trigger's function sees the trigger and its rows, as pllua names them.
    if (f.result.oid == trigger_type_oid)
        text += "trigger, old, new = ... ";
    else
        text += n ? names + " = ... " : "_ = nil ";
    text += f.body;
    text += "\nend";
    lua_State* L = b.state();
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

bool sql_lua_fn::push_call(const function_desc& f, eval_context& cx, std::span<const datum> args,
                           std::span<const bool> nulls, int& top, db_error& err)
{
    auto it = m_fns.find(&f);
    if (it == m_fns.end())
    {
        sol::protected_function fn;
        if (!compile(f, fn, err))
            return false;
        it = m_fns.emplace(&f, std::move(fn)).first;
    }
    lua_State* L = box(f.language).state();
    top = lua_gettop(L);
    it->second.push(L);
    for (size_t i = 0; i < args.size(); ++i)
    {
        if (nulls[i])
            lua_pushnil(L);
        else
            push_value(L, i < cx.types.size() ? cx.types[i] : types::text, args[i], cx.tz, 0);
    }
    return true;
}

uint32_t sql_lua_fn::limit_ms(const eval_context& cx)
{
    // The statement's deadline where it has one, else the runtime's for a script's callback.
    uint32_t limit = lua_deadline::default_ms();
    if (cx.deadline_us && cx.now_us && *cx.now_us)
    {
        const uint64_t now = (*cx.now_us)();
        const uint64_t left = cx.deadline_us > now ? (cx.deadline_us - now) / 1000 + 1 : 1;
        limit = static_cast<uint32_t>(std::min<uint64_t>(left, limit ? limit : left));
    }
    return limit;
}

db_error sql_lua_fn::lua_failure(eval_context& cx, std::string msg)
{
    if (msg.find("not enough memory") != std::string::npos)
        return db_error{"53200", "out of memory", "a LANGUAGE lua function may allocate " +
                                                      std::to_string(heap_max >> 20) + " MiB in one call"};
    if (msg.find("deadline") != std::string::npos && msg.find("exceeded the") != std::string::npos)
        return db_error{"57014", cx.deadline_us ? "canceling statement due to statement timeout" : msg};
    if (msg.find(" runs only in DO, a procedure") != std::string::npos)
        return db_error{"0A000", std::move(msg)};
    return db_error{"38000", std::move(msg)};
}

bool sql_lua_fn::run(lua_sandbox& b, eval_context& cx, int nargs, int top, db_error& err)
{
    lua_State* L = b.state();
    int rc;
    {
        lua_deadline::scope deadline(L, "a LANGUAGE lua function", limit_ms(cx), "sql");
        lua_sandbox::heap_scope heap(b);
        rc = lua_pcall(L, nargs, 1, 0);
    }
    if (rc == 0)
        return true;
    std::string msg = lua_sandbox::one_line(lua_tostring(L, -1));
    lua_settop(L, top);
    err = lua_failure(cx, std::move(msg));
    return false;
}

bool sql_lua_fn::call(const function_desc& f, eval_context& cx, std::span<const datum> args, std::span<const bool> nulls,
                      datum& out, bool& out_null, db_error& err)
{
    int top = 0;
    lua_sandbox& b = box(f.language);
    if (!push_call(f, cx, args, nulls, top, err) || !run(b, cx, static_cast<int>(args.size()), top, err))
        return false;
    lua_State* L = b.state();
    const int at = lua_gettop(L);
    bool ok;
    if (f.result.oid == types::record)
    {
        // Several OUT arguments: a record of them, from a table by their names or in their order.
        std::vector<std::string> names;
        std::vector<type_ref> cols;
        for (const function_desc::arg& a : f.args)
            if (a.mode == 'o' || a.mode == 'b' || a.mode == 't')
                names.push_back(a.name), cols.push_back(a.type);
        record_value v;
        std::vector<datum> vals;
        std::vector<bool> vnull;
        out_null = lua_isnil(L, at);
        ok = names.size() > 1 || (err = db_error{"0A000", "function " + f.name + " returns a record whose columns only a "
                                                                                  "column definition list in FROM names"},
                                  false);
        ok = ok && (out_null || row_values(L, at, names, cols, cx, vals, vnull, err));
        if (ok && !out_null)
        {
            v.names = std::move(names);
            v.types = std::move(cols);
            v.values = std::move(vals);
            v.nulls = std::move(vnull);
            out = datum{};
            out.s = record_write(v, *cx.out);
        }
    }
    else
    {
        // A polymorphic result is of the type this call's arguments bound it to; the signature is built for it alone.
        type_ref rt = f.result;
        if (polymorphic_any(rt.oid) || polymorphic_compatible(rt.oid))
            rt.oid = polymorphic_type(rt.oid, f.signature(), cx.types);
        ok = to_datum(L, at, rt, cx, out, out_null, err);
    }
    lua_settop(L, top);
    return ok;
}

bool sql_lua_fn::call_batch(const function_desc& f, eval_context& cx, std::span<const datum* const> args,
                            std::span<const uint64_t* const> nulls, std::span<const uint16_t> at, datum* out,
                            uint64_t* out_nulls, size_t& done, db_error& err, bool& had)
{
    done = 0;
    had = f.result.oid != types::record;
    if (!had)
        return true;
    auto it = m_fns.find(&f);
    if (it == m_fns.end())
    {
        sol::protected_function fn;
        if (!compile(f, fn, err))
            return false;
        it = m_fns.emplace(&f, std::move(fn)).first;
    }
    lua_sandbox& b = box(f.language);
    lua_State* L = b.state();
    const int top = lua_gettop(L);
    type_ref rt = f.result;
    if (polymorphic_any(rt.oid) || polymorphic_compatible(rt.oid))
        rt.oid = polymorphic_type(rt.oid, f.signature(), cx.types);
    // One deadline for the batch: it counts from the loop turn's stamp, as each call's own would; the heap stays per call.
    lua_deadline::scope deadline(L, "a LANGUAGE lua function", limit_ms(cx), "sql");
    const int nargs = static_cast<int>(args.size());
    for (; done < at.size(); ++done)
    {
        const uint16_t r = at[done];
        it->second.push(L);
        for (size_t k = 0; k < args.size(); ++k)
        {
            if ((nulls[k][r >> 6] >> (r & 63)) & 1)
                lua_pushnil(L);
            else
                push_value(L, k < cx.types.size() ? cx.types[k] : types::text, args[k][r], cx.tz, 0);
        }
        int rc;
        {
            lua_sandbox::heap_scope heap(b);
            rc = lua_pcall(L, nargs, 1, 0);
        }
        if (rc != 0)
        {
            std::string msg = lua_sandbox::one_line(lua_tostring(L, -1));
            lua_settop(L, top);
            err = lua_failure(cx, std::move(msg));
            return false;
        }
        datum o{};
        bool on = false;
        const bool ok = to_datum(L, lua_gettop(L), rt, cx, o, on, err);
        lua_settop(L, top);
        if (!ok)
            return false;
        out[r] = o;
        if (on)
            out_nulls[r >> 6] |= uint64_t{1} << (r & 63);
    }
    return true;
}

bool sql_lua_fn::call_rows(const function_desc& f, eval_context& cx, std::span<const datum> args,
                           std::span<const bool> nulls, std::span<const std::string> names, std::span<const type_ref> cols,
                           std::vector<datum>& values, std::vector<bool>& out_nulls, db_error& err)
{
    int top = 0;
    lua_sandbox& b = box(f.language);
    if (!push_call(f, cx, args, nulls, top, err) || !run(b, cx, static_cast<int>(args.size()), top, err))
        return false;
    lua_State* L = b.state();
    const int at = lua_gettop(L);
    bool ok = true;
    if (!f.returns_set)
        ok = row_values(L, at, names, cols, cx, values, out_nulls, err);
    else if (lua_istable(L, at))
    {
        // A set is a sequence of its rows.
        const size_t n = lua_objlen(L, at);
        for (size_t i = 1; ok && i <= n; ++i)
        {
            lua_rawgeti(L, at, static_cast<int>(i));
            ok = row_values(L, lua_gettop(L), names, cols, cx, values, out_nulls, err);
            lua_pop(L, 1);
        }
    }
    else if (!lua_isnil(L, at))
        ok = false, err = db_error{"42804", std::string("a LANGUAGE lua function returning a set returns a table of its "
                                                        "rows, not a ") + lua_typename(L, lua_type(L, at))};
    lua_settop(L, top);
    return ok;
}

void sql_lua_fn::push_trigger(lua_State* L, eval_context& cx, const trigger_args& t)
{
    // A row as a table of its columns by name, a NULL absent.
    const auto push_row = [&](bool has, const std::vector<datum>& v, const std::vector<bool>& n) {
        if (!has)
            return lua_pushnil(L);
        lua_createtable(L, 0, static_cast<int>(t.columns.size()));
        for (size_t c = 0; c < t.columns.size() && c < v.size(); ++c)
            if (!n[c])
            {
                push_value(L, t.types[c].oid, v[c], cx.tz, 0);
                lua_setfield(L, -2, t.columns[c].c_str());
            }
    };
    lua_createtable(L, 0, 9);
    const auto field = [&](const char* k, std::string_view v) {
        lua_pushlstring(L, v.data(), v.size());
        lua_setfield(L, -2, k);
    };
    field("name", t.name);
    field("when", t.when);
    field("level", t.level);
    field("op", t.op);
    field("table", t.table);
    field("schema", t.schema);
    lua_createtable(L, static_cast<int>(t.args.size()), 0);
    for (size_t i = 0; i < t.args.size(); ++i)
    {
        lua_pushlstring(L, t.args[i].data(), t.args[i].size());
        lua_rawseti(L, -2, static_cast<int>(i + 1));
    }
    lua_setfield(L, -2, "args");
    push_row(t.has_old, t.old_values, t.old_nulls);
    lua_pushvalue(L, -1);
    lua_setfield(L, -3, "old");
    push_row(t.has_new, t.new_values, t.new_nulls);
    lua_pushvalue(L, -1);
    lua_setfield(L, -4, "new");
}

bool sql_lua_fn::call_trigger(const function_desc& f, eval_context& cx, const trigger_args& t, std::vector<datum>& row,
                              std::vector<bool>& nulls, bool& skip, db_error& err)
{
    skip = false;
    int top = 0;
    if (!push_call(f, cx, {}, {}, top, err))
        return false;
    lua_sandbox& b = box(f.language);
    lua_State* L = b.state();
    push_trigger(L, cx, t);
    // The new row stays below the call, so what the function changed in it in place is read after.
    lua_pushvalue(L, -1);
    const int kept = top + 1;
    lua_insert(L, kept);
    if (!run(b, cx, 3, top + 1, err))
    {
        lua_settop(L, top);
        return false;
    }
    const int at = lua_gettop(L);
    bool ok = true;
    // false drops the row, a table is the row kept, nil keeps `new` as the function left it.
    if (lua_isboolean(L, at) && !lua_toboolean(L, at))
        skip = true;
    else if (t.has_new && (lua_istable(L, at) || lua_isnil(L, at)))
    {
        const int from = lua_istable(L, at) ? at : kept;
        row.clear();
        nulls.clear();
        if (lua_istable(L, from))
            for (size_t c = 0; ok && c < t.columns.size(); ++c)
            {
                lua_getfield(L, from, t.columns[c].c_str());
                row.emplace_back();
                bool null = false;
                ok = to_datum(L, lua_gettop(L), t.types[c], cx, row.back(), null, err);
                nulls.push_back(null);
                lua_pop(L, 1);
            }
        else
            skip = true;
    }
    else if (!lua_isnil(L, at) && !lua_istable(L, at) && !lua_isboolean(L, at))
        ok = false, err = db_error{"42804", std::string("a trigger's LANGUAGE lua function returns a table, nil or false, "
                                                        "not a ") + lua_typename(L, lua_type(L, at))};
    lua_settop(L, top);
    return ok;
}

struct sql_lua_fn::task final : routine_task
{
    sql_lua_fn* owner{nullptr};
    lua_sandbox* box{nullptr};
    lua_State* th{nullptr};
    int ref{LUA_NOREF};
    int nargs{0};
    bool started{false};
    bool rows{true};   // what the ask it waits on wants: sql.query's rows or sql.exec's count
    ~task() override { luaL_unref(box->state(), LUA_REGISTRYINDEX, ref); }
};

std::unique_ptr<routine_task> sql_lua_fn::make_task(lua_sandbox& b, int top, int nargs)
{
    lua_State* L = b.state();
    auto k = std::make_unique<task>();
    k->owner = this;
    k->box = &b;
    k->th = lua_newthread(L);
    k->ref = luaL_ref(L, LUA_REGISTRYINDEX);
    k->nargs = nargs;
    lua_xmove(L, k->th, nargs + 1);
    lua_settop(L, top);
    return k;
}

std::unique_ptr<routine_task> sql_lua_fn::start_block(std::string_view language, std::string_view code, db_error& err)
{
    lua_sandbox& b = box(language);
    lua_State* L = b.state();
    const int top = lua_gettop(L);
    const std::string text = "return function(...) " + std::string(code) + "\nend";
    if (luaL_loadbuffer(L, text.data(), text.size(), "=DO") != 0 || lua_pcall(L, 0, 1, 0) != 0)
    {
        err = db_error{"42601", lua_sandbox::one_line(lua_tostring(L, -1))};
        lua_settop(L, top);
        return nullptr;
    }
    return make_task(b, top, 0);
}

std::unique_ptr<routine_task> sql_lua_fn::start_trigger(const function_desc& f, eval_context& cx,
                                                        const trigger_args& t, db_error& err)
{
    int top = 0;
    if (!push_call(f, cx, {}, {}, top, err))
        return nullptr;
    lua_sandbox& b = box(f.language);
    push_trigger(b.state(), cx, t);
    return make_task(b, top, 3);
}

std::unique_ptr<routine_task> sql_lua_fn::start_call(const function_desc& f, eval_context& cx,
                                                     std::span<const datum> args, std::span<const bool> nulls,
                                                     db_error& err)
{
    int top = 0;
    if (!push_call(f, cx, args, nulls, top, err))
        return nullptr;
    return make_task(box(f.language), top, static_cast<int>(args.size()));
}

namespace
{

// A statement's answer as sql.query or sql.exec gives it, as socketley.sql's: count, command, and with rows its
// columns and its rows by column name.
void push_answer(lua_State* L, const routine_answer& a, bool rows, const zone* tz)
{
    lua_createtable(L, 0, 4);
    lua_pushnumber(L, static_cast<lua_Number>(rows ? a.rows.size() : a.count));
    lua_setfield(L, -2, "count");
    const std::string_view command = std::string_view(a.tag).substr(0, a.tag.find(' '));
    lua_pushlstring(L, command.data(), command.size());
    lua_setfield(L, -2, "command");
    if (!rows)
        return;
    lua_createtable(L, static_cast<int>(a.columns.size()), 0);
    for (size_t c = 0; c < a.columns.size(); ++c)
    {
        lua_createtable(L, 0, 2);
        lua_pushlstring(L, a.columns[c].first.data(), a.columns[c].first.size());
        lua_setfield(L, -2, "name");
        const std::string type = pg::type_name(a.columns[c].second);
        lua_pushlstring(L, type.data(), type.size());
        lua_setfield(L, -2, "type");
        lua_rawseti(L, -2, static_cast<int>(c + 1));
    }
    lua_setfield(L, -2, "columns");
    lua_createtable(L, static_cast<int>(a.rows.size()), 0);
    arena ar;
    for (size_t r = 0; r < a.rows.size(); ++r)
    {
        lua_createtable(L, 0, static_cast<int>(a.columns.size()));
        for (size_t c = 0; c < a.columns.size() && c < a.rows[r].size(); ++c)
        {
            const std::optional<std::string>& v = a.rows[r][c];
            if (!v)
                continue;
            // The types Lua holds as its own values read back from their text; the rest stay text.
            const type_oid t = a.columns[c].second;
            const type_info* ti = type_of(t);
            datum d{};
            db_error e;
            const bool own = t == types::bool_ || t == types::int2 || t == types::int4 || t == types::int8 ||
                             t == types::oid || t == types::float4 || t == types::float8 ||
                             (ti && ti->cat == category::array);
            if (own && from_text({t, -1}, *v, ar, d, e, tz))
                push_value(L, t, d, tz, 0);
            else
                lua_pushlstring(L, v->data(), v->size());
            lua_setfield(L, -2, a.columns[c].first.c_str());
        }
        lua_rawseti(L, -2, static_cast<int>(r + 1));
        ar.clear();
    }
    lua_setfield(L, -2, "rows");
}

}   // namespace

int sql_lua_fn::lua_ask(lua_State* L)
{
    auto* self = static_cast<sql_lua_fn*>(lua_touserdata(L, lua_upvalueindex(1)));
    const bool rows = lua_toboolean(L, lua_upvalueindex(2));
    const char* what = rows ? "query" : "exec";
    if (!self->m_running || self->m_running->th != L || !self->m_ask)
        return luaL_error(L, "sql.%s runs only in DO, a procedure and an AFTER or statement-level trigger, not in a "
                             "function a query calls or a BEFORE ROW trigger", what);
    size_t n = 0;
    const char* q = luaL_checklstring(L, 1, &n);
    routine_ask& ask = *self->m_ask;
    ask.sql.assign(q, n);
    ask.params.clear();
    ask.rows = rows;
    if (!lua_isnoneornil(L, 2))
    {
        luaL_checktype(L, 2, LUA_TTABLE);
        // Parameter n is the table's [n]; a hole is a NULL, so the highest index counts, not the border.
        size_t most = 0;
        lua_pushnil(L);
        while (lua_next(L, 2) != 0)
        {
            lua_pop(L, 1);
            if (lua_type(L, -1) == LUA_TNUMBER)
            {
                const lua_Number k = lua_tonumber(L, -1);
                if (k >= 1 && k <= 65535 && k == std::floor(k))
                    most = std::max(most, static_cast<size_t>(k));
            }
        }
        for (size_t i = 1; i <= most; ++i)
        {
            lua_rawgeti(L, 2, static_cast<int>(i));
            std::string text, why;
            switch (lua_type(L, -1))
            {
            case LUA_TNIL: ask.params.emplace_back(); lua_pop(L, 1); continue;
            case LUA_TBOOLEAN: text = lua_toboolean(L, -1) ? "true" : "false"; break;
            case LUA_TNUMBER: number_text(lua_tonumber(L, -1), text); break;
            case LUA_TSTRING:
            {
                size_t len = 0;
                const char* p = lua_tolstring(L, -1, &len);
                text.assign(p, len);
                break;
            }
            case LUA_TTABLE:
                if (!array_text(L, lua_gettop(L), text, 0, why))
                    return luaL_error(L, "sql.%s's parameter %d: %s", what, static_cast<int>(i), why.c_str());
                break;
            default:
                return luaL_error(L, "sql.%s's parameter %d is a %s, not a value", what, static_cast<int>(i),
                                  luaL_typename(L, -1));
            }
            ask.params.emplace_back(std::move(text));
            lua_pop(L, 1);
        }
    }
    self->m_running->rows = rows;
    return lua_yield(L, 0);
}

routine_step sql_lua_fn::resume(routine_task& t, eval_context& cx, const routine_answer* answer, routine_ask& ask,
                                db_error& err)
{
    auto& k = static_cast<task&>(t);
    lua_State* th = k.th;
    int nargs = 0;
    if (!k.started)
        k.started = true, nargs = k.nargs;
    else if (answer)
    {
        push_answer(th, *answer, k.rows, cx.tz);
        nargs = 1;
    }
    task* const outer = std::exchange(m_running, &k);
    routine_ask* const outer_ask = std::exchange(m_ask, &ask);
    int rc;
    {
        lua_deadline::scope deadline(th, "a LANGUAGE lua function", limit_ms(cx), "sql");
        lua_sandbox::heap_scope heap(*k.box);
        // Three arguments: sol's 5.1 compatibility layer defines lua_resume with 5.4's signature.
        rc = lua_resume(th, nullptr, nargs);
    }
    m_running = outer;
    m_ask = outer_ask;
    if (rc == LUA_YIELD)
        return routine_step::asks;
    if (rc == 0)
        return routine_step::done;
    err = lua_failure(cx, lua_sandbox::one_line(lua_tostring(th, -1)));
    return routine_step::failed;
}

bool sql_lua_fn::results(routine_task& t, eval_context& cx, std::span<const std::string> names,
                         std::span<const type_ref> cols, std::vector<datum>& values, std::vector<bool>& nulls,
                         db_error& err)
{
    auto& k = static_cast<task&>(t);
    lua_State* th = k.th;
    // What the body returned is on the thread; nothing returned is nil.
    if (lua_gettop(th) == 0)
        lua_pushnil(th);
    return row_values(th, lua_gettop(th), names, cols, cx, values, nulls, err);
}

}   // namespace socketley::sql

#endif
