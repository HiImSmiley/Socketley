#ifndef SOCKETLEY_NO_LUA

#include "lua_redis_libs.h"

extern "C" {
#include <lauxlib.h>
#include <lua.h>
}

#include <algorithm>
#include <cctype>
#include <climits>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <strings.h>

namespace socketley::lua_redis
{
namespace
{

// The message a Lua allocation failure carries, raised when an encoder's output passes what a call may allocate.
constexpr const char* out_of_memory = "not enough memory";

// ─── cjson ──────────────────────────────────────────────────────────────────

// One instance's settings, shared by its functions as their first upvalue; cjson.new makes another.
struct json_config
{
    int sparse_convert = 0;
    int sparse_ratio = 2;
    int sparse_safe = 10;
    int encode_max_depth = 1000;
    int decode_max_depth = 1000;
    int encode_invalid_numbers = 0;   // 0 refuses NaN and Inf, 1 writes them, 2 writes null
    int decode_invalid_numbers = 1;
    int keep_buffer = 1;
    int precision = 14;
    int array_mt = 0;
    size_t out_max = 0;
};

json_config& json_cfg(lua_State* L)
{
    return *static_cast<json_config*>(lua_touserdata(L, lua_upvalueindex(1)));
}

json_config& json_args(lua_State* L, int most)
{
    luaL_argcheck(L, lua_gettop(L) <= most, most + 1, "found too many arguments");
    // Padded with nil, so each option's result lands above every argument.
    while (lua_gettop(L) < most)
        lua_pushnil(L);
    return json_cfg(L);
}

// A setting that is a boolean or one of `options`, pushed back as it stands after the call.
int json_enum(lua_State* L, int idx, int& setting, const char* const* options)
{
    static const char* const bools[] = {"off", "on", nullptr};
    if (!options)
        options = bools;
    if (!lua_isnoneornil(L, idx))
    {
        if (lua_isboolean(L, idx))
            setting = lua_toboolean(L, idx);
        else
            setting = luaL_checkoption(L, idx, nullptr, options);
    }
    if (setting == 0 || setting == 1)
        lua_pushboolean(L, setting);
    else
        lua_pushstring(L, options[setting]);
    return 1;
}

int json_int(lua_State* L, int idx, int& setting, int lo, int hi)
{
    if (!lua_isnoneornil(L, idx))
    {
        const lua_Integer v = luaL_checkinteger(L, idx);
        char msg[64];
        std::snprintf(msg, sizeof msg, "expected integer between %d and %d", lo, hi);
        luaL_argcheck(L, lo <= v && v <= hi, 1, msg);
        setting = static_cast<int>(v);
    }
    lua_pushinteger(L, setting);
    return 1;
}

int json_cfg_sparse(lua_State* L)
{
    json_config& c = json_args(L, 3);
    json_enum(L, 1, c.sparse_convert, nullptr);
    json_int(L, 2, c.sparse_ratio, 0, INT_MAX);
    json_int(L, 3, c.sparse_safe, 0, INT_MAX);
    return 3;
}

int json_cfg_encode_depth(lua_State* L)
{
    json_config& c = json_args(L, 1);
    return json_int(L, 1, c.encode_max_depth, 1, INT_MAX);
}

int json_cfg_decode_depth(lua_State* L)
{
    json_config& c = json_args(L, 1);
    return json_int(L, 1, c.decode_max_depth, 1, INT_MAX);
}

int json_cfg_precision(lua_State* L)
{
    json_config& c = json_args(L, 1);
    return json_int(L, 1, c.precision, 1, 14);
}

int json_cfg_keep_buffer(lua_State* L)
{
    json_config& c = json_args(L, 1);
    return json_enum(L, 1, c.keep_buffer, nullptr);
}

int json_cfg_encode_invalid(lua_State* L)
{
    static const char* const options[] = {"off", "on", "null", nullptr};
    json_config& c = json_args(L, 1);
    return json_enum(L, 1, c.encode_invalid_numbers, options);
}

int json_cfg_decode_invalid(lua_State* L)
{
    json_config& c = json_args(L, 1);
    return json_enum(L, 1, c.decode_invalid_numbers, nullptr);
}

int json_cfg_array_mt(lua_State* L)
{
    json_config& c = json_args(L, 1);
    return json_enum(L, 1, c.array_mt, nullptr);
}

void json_put_string(std::string& out, const char* s, size_t n)
{
    static const char hex[] = "0123456789abcdef";
    out.push_back('"');
    for (size_t i = 0; i < n; ++i)
    {
        const unsigned char ch = static_cast<unsigned char>(s[i]);
        switch (ch)
        {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '/': out += "\\/"; break;
        case '\b': out += "\\b"; break;
        case '\t': out += "\\t"; break;
        case '\n': out += "\\n"; break;
        case '\f': out += "\\f"; break;
        case '\r': out += "\\r"; break;
        default:
            if (ch < 0x20 || ch == 0x7f)
            {
                out += "\\u00";
                out.push_back(hex[ch >> 4]);
                out.push_back(hex[ch & 15]);
            }
            else
                out.push_back(static_cast<char>(ch));
        }
    }
    out.push_back('"');
}

// Walks the value on top of the stack into `out`, leaving `err` set when it refuses.
struct json_encoder
{
    lua_State* L;
    const json_config& cfg;
    std::string& out;
    std::string err;

    bool fail(int idx, const char* reason)
    {
        err = "Cannot serialise ";
        err += lua_typename(L, lua_type(L, idx));
        err += ": ";
        err += reason;
        return false;
    }

    bool number(double v)
    {
        if (cfg.encode_invalid_numbers == 0)
        {
            if (std::isinf(v) || std::isnan(v))
                return false;
        }
        else if (cfg.encode_invalid_numbers == 1)
        {
            if (std::isnan(v))
            {
                out += "nan";
                return true;
            }
        }
        else if (std::isinf(v) || std::isnan(v))
        {
            out += "null";
            return true;
        }
        char buf[64];
        const int n = std::snprintf(buf, sizeof buf, "%.*g", cfg.precision, v);
        out.append(buf, static_cast<size_t>(n));
        return true;
    }

    // The array length the table on top has, -1 when it is an object.
    bool array_length(int& len)
    {
        double max = 0;
        double items = 0;
        lua_pushnil(L);
        while (lua_next(L, -2) != 0)
        {
            if (lua_type(L, -2) == LUA_TNUMBER)
            {
                const double k = lua_tonumber(L, -2);
                if (k != 0 && std::floor(k) == k && k >= 1)
                {
                    if (k > max)
                        max = k;
                    ++items;
                    lua_pop(L, 1);
                    continue;
                }
            }
            lua_pop(L, 2);
            len = -1;
            return true;
        }
        if ((cfg.sparse_ratio > 0 && max > items * cfg.sparse_ratio && max > cfg.sparse_safe) || max > INT_MAX)
        {
            if (!cfg.sparse_convert || max > INT_MAX)
                return fail(-1, "excessively sparse array");
            len = -1;
            return true;
        }
        len = static_cast<int>(max);
        return true;
    }

    bool array(int depth, int len)
    {
        out.push_back('[');
        for (int i = 1; i <= len; ++i)
        {
            if (i > 1)
                out.push_back(',');
            lua_rawgeti(L, -1, i);
            if (!value(depth))
                return false;
            lua_pop(L, 1);
        }
        out.push_back(']');
        return true;
    }

    bool object(int depth)
    {
        out.push_back('{');
        bool comma = false;
        lua_pushnil(L);
        while (lua_next(L, -2) != 0)
        {
            if (comma)
                out.push_back(',');
            comma = true;
            const int kt = lua_type(L, -2);
            if (kt == LUA_TNUMBER)
            {
                out.push_back('"');
                if (!number(lua_tonumber(L, -2)))
                    return fail(-2, "must not be NaN or Inf");
                out += "\":";
            }
            else if (kt == LUA_TSTRING)
            {
                size_t n = 0;
                const char* s = lua_tolstring(L, -2, &n);
                json_put_string(out, s, n);
                out.push_back(':');
            }
            else
                return fail(-2, "table key must be a number or string");
            if (!value(depth))
                return false;
            lua_pop(L, 1);
        }
        out.push_back('}');
        return true;
    }

    bool value(int depth)
    {
        if (out.size() > cfg.out_max)
        {
            err = out_of_memory;
            return false;
        }
        switch (lua_type(L, -1))
        {
        case LUA_TSTRING:
        {
            size_t n = 0;
            const char* s = lua_tolstring(L, -1, &n);
            json_put_string(out, s, n);
            return true;
        }
        case LUA_TNUMBER:
            return number(lua_tonumber(L, -1)) || fail(-1, "must not be NaN or Inf");
        case LUA_TBOOLEAN:
            out += lua_toboolean(L, -1) ? "true" : "false";
            return true;
        case LUA_TTABLE:
        {
            ++depth;
            if (depth > cfg.encode_max_depth || !lua_checkstack(L, 3))
            {
                err = "Cannot serialise, excessive nesting (";
                err += std::to_string(depth);
                err += ")";
                return false;
            }
            bool as_array = false;
            if (lua_getmetatable(L, -1))
            {
                lua_getfield(L, -1, "__is_cjson_array");
                as_array = lua_toboolean(L, -1);
                lua_pop(L, 2);
            }
            if (as_array)
                return array(depth, static_cast<int>(lua_objlen(L, -1)));
            int len = 0;
            if (!array_length(len))
                return false;
            return len > 0 ? array(depth, len) : object(depth);
        }
        case LUA_TNIL:
            out += "null";
            return true;
        case LUA_TLIGHTUSERDATA:
            if (lua_touserdata(L, -1) == nullptr)
            {
                out += "null";
                return true;
            }
            [[fallthrough]];
        default:
            return fail(-1, "type not supported");
        }
    }
};

int json_encode(lua_State* L)
{
    const json_config& c = json_cfg(L);
    luaL_argcheck(L, lua_gettop(L) == 1, 1, "expected 1 argument");
    bool ok = false;
    {
        std::string out;
        json_encoder e{L, c, out, {}};
        ok = e.value(0);
        if (ok && out.size() > c.out_max)
            ok = false, e.err = out_of_memory;
        lua_settop(L, 1);
        if (ok)
            lua_pushlstring(L, out.data(), out.size());
        else
            lua_pushlstring(L, e.err.data(), e.err.size());
    }
    if (!ok)
    {
        // luaL_error, for the caller's position in front of the message.
        luaL_where(L, 1);
        lua_insert(L, -2);
        lua_concat(L, 2);
        return lua_error(L);
    }
    return 1;
}

enum json_token
{
    t_obj_begin,
    t_obj_end,
    t_arr_begin,
    t_arr_end,
    t_string,
    t_number,
    t_boolean,
    t_null,
    t_colon,
    t_comma,
    t_end,
    t_whitespace,
    t_error,
    t_unknown,
};

constexpr const char* json_token_name[] = {"T_OBJ_BEGIN", "T_OBJ_END", "T_ARR_BEGIN", "T_ARR_END", "T_STRING",
                                           "T_NUMBER", "T_BOOLEAN", "T_NULL", "T_COLON", "T_COMMA", "T_END",
                                           "T_WHITESPACE", "T_ERROR", "T_UNKNOWN"};

json_token json_class(unsigned char ch)
{
    switch (ch)
    {
    case '{': return t_obj_begin;
    case '}': return t_obj_end;
    case '[': return t_arr_begin;
    case ']': return t_arr_end;
    case ',': return t_comma;
    case ':': return t_colon;
    case '\0': return t_end;
    case ' ': case '\t': case '\n': case '\r': return t_whitespace;
    case 'f': case 'i': case 'I': case 'n': case 'N': case 't': case '"': case '+': case '-':
        return t_unknown;
    default:
        return ch >= '0' && ch <= '9' ? t_unknown : t_error;
    }
}

// Strict JSON refuses these, and strtod takes them: a leading '+', hex, leading zeros, Inf and NaN.
bool json_invalid_number(const char* p)
{
    if (*p == '+')
        return true;
    if (*p == '-')
        ++p;
    if (*p == '0')
    {
        const int ch2 = p[1];
        return (ch2 | 0x20) == 'x' || (ch2 >= '0' && ch2 <= '9');
    }
    if (*p <= '9')
        return false;
    return strncasecmp(p, "inf", 3) == 0 || strncasecmp(p, "nan", 3) == 0;
}

int json_hex4(const char* p)
{
    int v = 0;
    for (int i = 0; i < 4; ++i)
    {
        const char ch = p[i];
        int d;
        if (ch >= '0' && ch <= '9')
            d = ch - '0';
        else if ((ch | 0x20) >= 'a' && (ch | 0x20) <= 'f')
            d = (ch | 0x20) - 'a' + 10;
        else
            return -1;
        v = v << 4 | d;
    }
    return v;
}

void json_put_utf8(std::string& out, int cp)
{
    if (cp < 0x80)
        out.push_back(static_cast<char>(cp));
    else if (cp < 0x800)
    {
        out.push_back(static_cast<char>(0xc0 | cp >> 6));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    }
    else if (cp < 0x10000)
    {
        out.push_back(static_cast<char>(0xe0 | cp >> 12));
        out.push_back(static_cast<char>(0x80 | (cp >> 6 & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    }
    else
    {
        out.push_back(static_cast<char>(0xf0 | cp >> 18));
        out.push_back(static_cast<char>(0x80 | (cp >> 12 & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (cp >> 6 & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    }
}

// Reads a NUL-terminated document (every Lua string is one) the way lua-cjson does, pushing what it finds.
struct json_decoder
{
    lua_State* L;
    const json_config& cfg;
    const char* data;
    const char* p;
    int depth = 0;
    std::string err;
    std::string tmp;

    struct token
    {
        json_token type;
        size_t index;
        const char* why;   // the reason when type is t_error
        double number;
        bool boolean;
    };

    void error_at(token& t, const char* why)
    {
        t.type = t_error;
        t.index = static_cast<size_t>(p - data);
        t.why = why;
    }

    void string_token(token& t)
    {
        ++p;
        tmp.clear();
        for (;;)
        {
            char ch = *p;
            if (ch == '"')
                break;
            if (ch == '\0')
                return error_at(t, "unexpected end of string");
            if (ch == '\\')
            {
                switch (p[1])
                {
                case '"': ch = '"'; break;
                case '\\': ch = '\\'; break;
                case '/': ch = '/'; break;
                case 'b': ch = '\b'; break;
                case 't': ch = '\t'; break;
                case 'n': ch = '\n'; break;
                case 'f': ch = '\f'; break;
                case 'r': ch = '\r'; break;
                case 'u':
                {
                    int cp = json_hex4(p + 2);
                    int len = 6;
                    if (cp >= 0 && (cp & 0xf800) == 0xd800)
                    {
                        int low = -1;
                        if (!(cp & 0x400) && p[6] == '\\' && p[7] == 'u')
                            low = json_hex4(p + 8);
                        if (low < 0 || (low & 0xfc00) != 0xdc00)
                            cp = -1;
                        else
                            cp = (((cp & 0x3ff) << 10) | (low & 0x3ff)) + 0x10000, len = 12;
                    }
                    if (cp < 0)
                        return error_at(t, "invalid unicode escape code");
                    json_put_utf8(tmp, cp);
                    p += len;
                    continue;
                }
                default:
                    return error_at(t, "invalid escape code");
                }
                ++p;
            }
            tmp.push_back(ch);
            ++p;
        }
        ++p;
        t.type = t_string;
    }

    void number_token(token& t)
    {
        char* end = nullptr;
        t.type = t_number;
        t.number = std::strtod(p, &end);
        if (end == p)
            error_at(t, "invalid number");
        else
            p = end;
    }

    void next(token& t)
    {
        unsigned char ch;
        for (;;)
        {
            ch = static_cast<unsigned char>(*p);
            t.type = json_class(ch);
            if (t.type != t_whitespace)
                break;
            ++p;
        }
        t.index = static_cast<size_t>(p - data);
        if (t.type == t_error)
            return error_at(t, "invalid token");
        if (t.type == t_end)
            return;
        if (t.type != t_unknown)
        {
            ++p;
            return;
        }
        if (ch == '"')
            return string_token(t);
        if (ch == '-' || (ch >= '0' && ch <= '9'))
        {
            if (!cfg.decode_invalid_numbers && json_invalid_number(p))
                return error_at(t, "invalid number");
            return number_token(t);
        }
        if (std::strncmp(p, "true", 4) == 0)
        {
            t.type = t_boolean, t.boolean = true, p += 4;
            return;
        }
        if (std::strncmp(p, "false", 5) == 0)
        {
            t.type = t_boolean, t.boolean = false, p += 5;
            return;
        }
        if (std::strncmp(p, "null", 4) == 0)
        {
            t.type = t_null, p += 4;
            return;
        }
        if (cfg.decode_invalid_numbers && json_invalid_number(p))
            return number_token(t);
        error_at(t, "invalid token");
    }

    bool expected(const char* what, const token& t)
    {
        err = "Expected ";
        err += what;
        err += " but found ";
        err += t.type == t_error ? t.why : json_token_name[t.type];
        err += " at character ";
        err += std::to_string(t.index + 1);
        return false;
    }

    bool descend(int slots)
    {
        ++depth;
        if (depth <= cfg.decode_max_depth && lua_checkstack(L, slots))
            return true;
        err = "Found too many nested data structures (";
        err += std::to_string(depth);
        err += ") at character ";
        err += std::to_string(p - data);
        return false;
    }

    bool object()
    {
        if (!descend(3))
            return false;
        lua_newtable(L);
        token t;
        next(t);
        if (t.type == t_obj_end)
        {
            --depth;
            return true;
        }
        for (;;)
        {
            if (t.type != t_string)
                return expected("object key string", t);
            lua_pushlstring(L, tmp.data(), tmp.size());
            next(t);
            if (t.type != t_colon)
                return expected("colon", t);
            next(t);
            if (!value(t))
                return false;
            lua_rawset(L, -3);
            next(t);
            if (t.type == t_obj_end)
            {
                --depth;
                return true;
            }
            if (t.type != t_comma)
                return expected("comma or object end", t);
            next(t);
        }
    }

    bool array()
    {
        if (!descend(2))
            return false;
        lua_newtable(L);
        if (cfg.array_mt)
        {
            lua_pushvalue(L, lua_upvalueindex(2));
            lua_setmetatable(L, -2);
        }
        token t;
        next(t);
        if (t.type == t_arr_end)
        {
            --depth;
            return true;
        }
        for (int i = 1;; ++i)
        {
            if (!value(t))
                return false;
            lua_rawseti(L, -2, i);
            next(t);
            if (t.type == t_arr_end)
            {
                --depth;
                return true;
            }
            if (t.type != t_comma)
                return expected("comma or array end", t);
            next(t);
        }
    }

    bool value(token& t)
    {
        switch (t.type)
        {
        case t_string: lua_pushlstring(L, tmp.data(), tmp.size()); return true;
        case t_number: lua_pushnumber(L, t.number); return true;
        case t_boolean: lua_pushboolean(L, t.boolean); return true;
        case t_obj_begin: return object();
        case t_arr_begin: return array();
        case t_null: lua_pushlightuserdata(L, nullptr); return true;
        default: return expected("value", t);
        }
    }
};

int json_decode(lua_State* L)
{
    const json_config& c = json_cfg(L);
    luaL_argcheck(L, lua_gettop(L) == 1, 1, "expected 1 argument");
    size_t len = 0;
    const char* s = luaL_checklstring(L, 1, &len);
    if (len >= 2 && (!s[0] || !s[1]))
        return luaL_error(L, "JSON parser does not support UTF-16 or UTF-32");
    bool ok = false;
    {
        json_decoder d{L, c, s, s, 0, {}, {}};
        json_decoder::token t;
        d.next(t);
        ok = d.value(t);
        if (ok)
        {
            d.next(t);
            if (t.type != t_end)
                ok = d.expected("the end", t);
        }
        if (!ok)
        {
            lua_settop(L, 1);
            lua_pushlstring(L, d.err.data(), d.err.size());
        }
    }
    if (!ok)
    {
        luaL_where(L, 1);
        lua_insert(L, -2);
        lua_concat(L, 2);
        return lua_error(L);
    }
    return 1;
}

int readonly_refuse(lua_State* L)
{
    return luaL_error(L, "Attempt to modify a readonly table");
}

int json_new(lua_State* L);

// A cjson module table on top of the stack, with its own settings.
void json_module(lua_State* L, size_t out_max)
{
    lua_newtable(L);
    auto* cfg = new (lua_newuserdata(L, sizeof(json_config))) json_config{};
    cfg->out_max = out_max;
    // The metatable decode gives arrays when asked, itself behind a proxy a script cannot write.
    lua_newtable(L);
    lua_newtable(L);
    lua_newtable(L);
    lua_pushboolean(L, 1);
    lua_setfield(L, -2, "__is_cjson_array");
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, readonly_refuse);
    lua_setfield(L, -2, "__newindex");
    lua_pushboolean(L, 0);
    lua_setfield(L, -2, "__metatable");
    lua_setmetatable(L, -2);
    static const luaL_Reg fns[] = {
        {"encode", json_encode},
        {"decode", json_decode},
        {"decode_array_with_array_mt", json_cfg_array_mt},
        {"encode_sparse_array", json_cfg_sparse},
        {"encode_max_depth", json_cfg_encode_depth},
        {"decode_max_depth", json_cfg_decode_depth},
        {"encode_number_precision", json_cfg_precision},
        {"encode_keep_buffer", json_cfg_keep_buffer},
        {"encode_invalid_numbers", json_cfg_encode_invalid},
        {"decode_invalid_numbers", json_cfg_decode_invalid},
        {"new", json_new},
    };
    for (const luaL_Reg& f : fns)
    {
        lua_pushvalue(L, -2);
        lua_pushvalue(L, -2);
        lua_pushcclosure(L, f.func, 2);
        lua_setfield(L, -4, f.name);
    }
    lua_pop(L, 2);
    lua_pushlightuserdata(L, nullptr);
    lua_setfield(L, -2, "null");
    lua_pushliteral(L, "cjson");
    lua_setfield(L, -2, "_NAME");
    lua_pushliteral(L, "2.1.0");
    lua_setfield(L, -2, "_VERSION");
}

int json_new(lua_State* L)
{
    json_module(L, json_cfg(L).out_max);
    return 1;
}

// ─── cmsgpack ───────────────────────────────────────────────────────────────

// Tables nested deeper than this pack as nil, so a table that holds itself still packs.
constexpr int mp_max_nesting = 16;

void mp_be(std::string& out, uint64_t v, int bytes)
{
    for (int i = bytes - 1; i >= 0; --i)
        out.push_back(static_cast<char>(v >> (8 * i) & 0xff));
}

void mp_head(std::string& out, unsigned char tag, uint64_t v, int bytes)
{
    out.push_back(static_cast<char>(tag));
    mp_be(out, v, bytes);
}

void mp_int(std::string& out, int64_t n)
{
    if (n >= 0)
    {
        if (n <= 127)
            out.push_back(static_cast<char>(n));
        else if (n <= 0xff)
            mp_head(out, 0xcc, static_cast<uint64_t>(n), 1);
        else if (n <= 0xffff)
            mp_head(out, 0xcd, static_cast<uint64_t>(n), 2);
        else if (n <= 0xffffffffLL)
            mp_head(out, 0xce, static_cast<uint64_t>(n), 4);
        else
            mp_head(out, 0xcf, static_cast<uint64_t>(n), 8);
    }
    else if (n >= -32)
        out.push_back(static_cast<char>(n));
    else if (n >= -128)
        mp_head(out, 0xd0, static_cast<uint64_t>(n), 1);
    else if (n >= -32768)
        mp_head(out, 0xd1, static_cast<uint64_t>(n), 2);
    else if (n >= -2147483648LL)
        mp_head(out, 0xd2, static_cast<uint64_t>(n), 4);
    else
        mp_head(out, 0xd3, static_cast<uint64_t>(n), 8);
}

void mp_double(std::string& out, double d)
{
    const float f = static_cast<float>(d);
    if (d == static_cast<double>(f))
    {
        uint32_t bits;
        std::memcpy(&bits, &f, 4);
        mp_head(out, 0xca, bits, 4);
    }
    else
    {
        uint64_t bits;
        std::memcpy(&bits, &d, 8);
        mp_head(out, 0xcb, bits, 8);
    }
}

void mp_sized(std::string& out, size_t n, unsigned char fix, int fix_max, unsigned char t16, unsigned char t32)
{
    if (n <= static_cast<size_t>(fix_max))
        out.push_back(static_cast<char>(fix | n));
    else if (n <= 0xffff)
        mp_head(out, t16, n, 2);
    else
        mp_head(out, t32, n, 4);
}

void mp_bytes(std::string& out, const char* s, size_t n)
{
    if (n < 32)
        out.push_back(static_cast<char>(0xa0 | n));
    else if (n <= 0xff)
        mp_head(out, 0xd9, n, 1);
    else if (n <= 0xffff)
        mp_head(out, 0xda, n, 2);
    else
        mp_head(out, 0xdb, n, 4);
    out.append(s, n);
}

// True when the table on top has exactly the keys 1..N.
bool mp_is_array(lua_State* L)
{
    const int top = lua_gettop(L);
    double count = 0, max = 0;
    luaL_checkstack(L, 2, "in function table_is_an_array");
    lua_pushnil(L);
    while (lua_next(L, -2) != 0)
    {
        lua_pop(L, 1);
        const double n = lua_type(L, -1) == LUA_TNUMBER ? lua_tonumber(L, -1) : 0;
        if (n <= 0 || n > INT_MAX || std::floor(n) != n)
        {
            lua_settop(L, top);
            return false;
        }
        if (n > max)
            max = n;
        ++count;
    }
    lua_settop(L, top);
    return max == count;
}

// Packs and pops the value on top; false once the output passes what a call may allocate.
bool mp_value(lua_State* L, std::string& out, int level, size_t out_max)
{
    if (out.size() > out_max)
        return false;
    int t = lua_type(L, -1);
    if (t == LUA_TTABLE && level == mp_max_nesting)
        t = LUA_TNIL;
    switch (t)
    {
    case LUA_TSTRING:
    {
        size_t n = 0;
        const char* s = lua_tolstring(L, -1, &n);
        mp_bytes(out, s, n);
        break;
    }
    case LUA_TBOOLEAN:
        out.push_back(static_cast<char>(lua_toboolean(L, -1) ? 0xc3 : 0xc2));
        break;
    case LUA_TNUMBER:
    {
        const double n = lua_tonumber(L, -1);
        if (n >= -9223372036854775808.0 && n < 9223372036854775808.0 && std::trunc(n) == n)
            mp_int(out, static_cast<int64_t>(n));
        else
            mp_double(out, n);
        break;
    }
    case LUA_TTABLE:
        if (mp_is_array(L))
        {
            const size_t len = lua_objlen(L, -1);
            mp_sized(out, len, 0x90, 15, 0xdc, 0xdd);
            luaL_checkstack(L, 1, "in function mp_encode_lua_table_as_array");
            for (size_t j = 1; j <= len; ++j)
            {
                lua_pushnumber(L, static_cast<lua_Number>(j));
                lua_gettable(L, -2);
                if (!mp_value(L, out, level + 1, out_max))
                    return false;
            }
        }
        else
        {
            size_t len = 0;
            luaL_checkstack(L, 3, "in function mp_encode_lua_table_as_map");
            lua_pushnil(L);
            while (lua_next(L, -2) != 0)
            {
                lua_pop(L, 1);
                ++len;
            }
            mp_sized(out, len, 0x80, 15, 0xde, 0xdf);
            lua_pushnil(L);
            while (lua_next(L, -2) != 0)
            {
                lua_pushvalue(L, -2);
                if (!mp_value(L, out, level + 1, out_max) || !mp_value(L, out, level + 1, out_max))
                    return false;
            }
        }
        break;
    default:
        out.push_back(static_cast<char>(0xc0));
        break;
    }
    lua_pop(L, 1);
    return true;
}

int mp_pack(lua_State* L)
{
    const int nargs = lua_gettop(L);
    if (nargs == 0)
        return luaL_argerror(L, 0, "MessagePack pack needs input.");
    if (!lua_checkstack(L, nargs))
        return luaL_argerror(L, 0, "Too many arguments for MessagePack pack.");
    const auto out_max = static_cast<size_t>(lua_tonumber(L, lua_upvalueindex(1)));
    bool ok = true;
    {
        std::string out;
        for (int i = 1; i <= nargs && ok; ++i)
        {
            lua_pushvalue(L, i);
            ok = mp_value(L, out, 0, out_max) && out.size() <= out_max;
        }
        if (ok)
            lua_pushlstring(L, out.data(), out.size());
    }
    if (!ok)
        return luaL_error(L, out_of_memory);
    return 1;
}

enum mp_status
{
    mp_ok,
    mp_eof,
    mp_badfmt,
};

struct mp_cursor
{
    const unsigned char* p;
    size_t left;
    mp_status err;

    bool need(size_t n)
    {
        if (left < n)
        {
            err = mp_eof;
            return false;
        }
        return true;
    }
    void take(size_t n)
    {
        p += n;
        left -= n;
    }
    uint64_t be(size_t at, int bytes) const
    {
        uint64_t v = 0;
        for (int i = 0; i < bytes; ++i)
            v = v << 8 | p[at + static_cast<size_t>(i)];
        return v;
    }
};

void mp_decode(lua_State* L, mp_cursor& c);

void mp_decode_array(lua_State* L, mp_cursor& c, size_t len)
{
    lua_newtable(L);
    luaL_checkstack(L, 1, "in function mp_decode_to_lua_array");
    for (size_t i = 1; i <= len; ++i)
    {
        lua_pushnumber(L, static_cast<lua_Number>(i));
        mp_decode(L, c);
        if (c.err)
            return;
        lua_settable(L, -3);
    }
}

void mp_decode_map(lua_State* L, mp_cursor& c, size_t len)
{
    lua_newtable(L);
    while (len--)
    {
        mp_decode(L, c);
        if (c.err)
            return;
        mp_decode(L, c);
        if (c.err)
            return;
        lua_settable(L, -3);
    }
}

void mp_string(lua_State* L, mp_cursor& c, size_t head, int bytes)
{
    if (!c.need(head))
        return;
    const size_t l = static_cast<size_t>(c.be(1, bytes));
    if (!c.need(head + l))
        return;
    lua_pushlstring(L, reinterpret_cast<const char*>(c.p + head), l);
    c.take(head + l);
}

void mp_decode(lua_State* L, mp_cursor& c)
{
    if (!c.need(1))
        return;
    luaL_checkstack(L, 1, "too many return values at once; use unpack_one or unpack_limit instead.");
    const unsigned char tag = c.p[0];
    switch (tag)
    {
    case 0xcc:
    case 0xcd:
    case 0xce:
    case 0xcf:
    {
        const int bytes = 1 << (tag - 0xcc);
        if (!c.need(1 + static_cast<size_t>(bytes)))
            return;
        lua_pushnumber(L, static_cast<lua_Number>(c.be(1, bytes)));
        c.take(1 + static_cast<size_t>(bytes));
        return;
    }
    case 0xd0:
    case 0xd1:
    case 0xd2:
    case 0xd3:
    {
        const int bytes = 1 << (tag - 0xd0);
        if (!c.need(1 + static_cast<size_t>(bytes)))
            return;
        uint64_t v = c.be(1, bytes);
        if (bytes < 8 && (v >> (8 * bytes - 1)) & 1)
            v |= ~uint64_t{0} << (8 * bytes);
        lua_pushnumber(L, static_cast<lua_Number>(static_cast<int64_t>(v)));
        c.take(1 + static_cast<size_t>(bytes));
        return;
    }
    case 0xc0: lua_pushnil(L); c.take(1); return;
    case 0xc3: lua_pushboolean(L, 1); c.take(1); return;
    case 0xc2: lua_pushboolean(L, 0); c.take(1); return;
    case 0xca:
    {
        if (!c.need(5))
            return;
        const auto bits = static_cast<uint32_t>(c.be(1, 4));
        float f;
        std::memcpy(&f, &bits, 4);
        lua_pushnumber(L, f);
        c.take(5);
        return;
    }
    case 0xcb:
    {
        if (!c.need(9))
            return;
        const uint64_t bits = c.be(1, 8);
        double d;
        std::memcpy(&d, &bits, 8);
        lua_pushnumber(L, d);
        c.take(9);
        return;
    }
    case 0xd9: return mp_string(L, c, 2, 1);
    case 0xda: return mp_string(L, c, 3, 2);
    case 0xdb: return mp_string(L, c, 5, 4);
    case 0xdc:
    case 0xdd:
    case 0xde:
    case 0xdf:
    {
        const int bytes = (tag == 0xdc || tag == 0xde) ? 2 : 4;
        if (!c.need(1 + static_cast<size_t>(bytes)))
            return;
        const auto l = static_cast<size_t>(c.be(1, bytes));
        c.take(1 + static_cast<size_t>(bytes));
        if (tag <= 0xdd)
            mp_decode_array(L, c, l);
        else
            mp_decode_map(L, c, l);
        return;
    }
    default:
        break;
    }
    if ((tag & 0x80) == 0)
    {
        lua_pushnumber(L, tag);
        c.take(1);
    }
    else if ((tag & 0xe0) == 0xe0)
    {
        lua_pushnumber(L, static_cast<signed char>(tag));
        c.take(1);
    }
    else if ((tag & 0xe0) == 0xa0)
    {
        const size_t l = tag & 0x1f;
        if (!c.need(1 + l))
            return;
        lua_pushlstring(L, reinterpret_cast<const char*>(c.p + 1), l);
        c.take(1 + l);
    }
    else if ((tag & 0xf0) == 0x90)
    {
        c.take(1);
        mp_decode_array(L, c, tag & 0xf);
    }
    else if ((tag & 0xf0) == 0x80)
    {
        c.take(1);
        mp_decode_map(L, c, tag & 0xf);
    }
    else
        c.err = mp_badfmt;
}

int mp_unpack_full(lua_State* L, lua_Integer limit, lua_Integer offset)
{
    size_t len = 0;
    const char* s = luaL_checklstring(L, 1, &len);
    if (offset < 0 || limit < 0)
        return luaL_error(L, "Invalid request to unpack with offset of %d and limit of %d.", static_cast<int>(offset),
                          static_cast<int>(len));
    if (static_cast<size_t>(offset) > len)
        return luaL_error(L, "Start offset %d greater than input length %d.", static_cast<int>(offset),
                          static_cast<int>(len));
    const bool all = !limit && !offset;
    if (all)
        limit = INT_MAX;
    mp_cursor c{reinterpret_cast<const unsigned char*>(s) + offset, len - static_cast<size_t>(offset), mp_ok};
    int cnt = 0;
    for (; c.left > 0 && cnt < limit; ++cnt)
    {
        mp_decode(L, c);
        if (c.err == mp_eof)
            return luaL_error(L, "Missing bytes in input.");
        if (c.err == mp_badfmt)
            return luaL_error(L, "Bad data format in input.");
    }
    if (!all)
    {
        luaL_checkstack(L, 1, "in function mp_unpack_full");
        lua_pushinteger(L, c.left == 0 ? -1 : static_cast<lua_Integer>(len - c.left));
        lua_insert(L, 2);
        ++cnt;
    }
    return cnt;
}

int mp_unpack(lua_State* L)
{
    return mp_unpack_full(L, 0, 0);
}

int mp_unpack_one(lua_State* L)
{
    const lua_Integer offset = luaL_optinteger(L, 2, 0);
    lua_settop(L, 1);
    return mp_unpack_full(L, 1, offset);
}

int mp_unpack_limit(lua_State* L)
{
    const lua_Integer limit = luaL_checkinteger(L, 2);
    const lua_Integer offset = luaL_optinteger(L, 3, 0);
    lua_settop(L, 1);
    return mp_unpack_full(L, limit, offset);
}

// ─── struct ─────────────────────────────────────────────────────────────────

constexpr int st_max_int = 32;
constexpr int st_max_align = 8;

struct st_header
{
    bool little = true;
    int align = 1;
};

int st_num(lua_State* L, const char*& fmt, int df)
{
    if (*fmt < '0' || *fmt > '9')
        return df;
    int a = 0;
    do
    {
        if (a > INT_MAX / 10 || a * 10 > INT_MAX - (*fmt - '0'))
            luaL_error(L, "integral size overflow");
        a = a * 10 + (*fmt++ - '0');
    } while (*fmt >= '0' && *fmt <= '9');
    return a;
}

size_t st_size(lua_State* L, char opt, const char*& fmt)
{
    switch (opt)
    {
    case 'B': case 'b': return 1;
    case 'H': case 'h': return 2;
    case 'L': case 'l': case 'T': case 'd': return 8;
    case 'f': return 4;
    case 'x': return 1;
    case 'c': return static_cast<size_t>(st_num(L, fmt, 1));
    case 'i':
    case 'I':
    {
        const int sz = st_num(L, fmt, 4);
        if (sz > st_max_int)
            luaL_error(L, "integral size %d is larger than limit of %d", sz, st_max_int);
        return static_cast<size_t>(sz);
    }
    default: return 0;
    }
}

size_t st_toalign(size_t len, const st_header& h, char opt, size_t size)
{
    if (size == 0 || opt == 'c')
        return 0;
    if (size > static_cast<size_t>(h.align))
        size = static_cast<size_t>(h.align);
    return (size - (len & (size - 1))) & (size - 1);
}

void st_control(lua_State* L, char opt, const char*& fmt, st_header& h)
{
    switch (opt)
    {
    case ' ': return;
    case '>': h.little = false; return;
    case '<': h.little = true; return;
    case '!':
    {
        const int a = st_num(L, fmt, st_max_align);
        if (a <= 0 || (a & (a - 1)) != 0)
            luaL_error(L, "alignment %d is not a power of 2", a);
        h.align = a;
        return;
    }
    default:
        luaL_argerror(L, 1, lua_pushfstring(L, "invalid format option '%c'", opt));
    }
}

// The byte pattern of `n` as an integer of `size` bytes, as a C long converts it.
void st_put_int(luaL_Buffer& b, double n, bool little, size_t size)
{
    uint64_t v;
    if (std::isnan(n) || n >= 18446744073709551616.0 || n < -9223372036854775808.0)
        v = uint64_t{1} << 63;
    else if (n < 0)
        v = static_cast<uint64_t>(static_cast<int64_t>(n));
    else
        v = static_cast<uint64_t>(n);
    char buff[st_max_int];
    for (size_t i = 0; i < size; ++i)
    {
        buff[little ? i : size - 1 - i] = static_cast<char>(v & 0xff);
        v >>= 8;
    }
    luaL_addlstring(&b, buff, size);
}

template <typename T>
void st_put_raw(luaL_Buffer& b, const T& v, bool little)
{
    char tmp[sizeof(T)];
    std::memcpy(tmp, &v, sizeof(T));
    if (!little)
        std::reverse(tmp, tmp + sizeof(T));
    luaL_addlstring(&b, tmp, sizeof(T));
}

template <typename T>
void st_get_raw(T* v, const char* at, bool little)
{
    char tmp[sizeof(T)];
    std::memcpy(tmp, at, sizeof(T));
    if (!little)
        std::reverse(tmp, tmp + sizeof(T));
    std::memcpy(v, tmp, sizeof(T));
}

int st_pack(lua_State* L)
{
    const char* fmt = luaL_checkstring(L, 1);
    st_header h;
    int arg = 2;
    size_t total = 0;
    lua_pushnil(L);
    luaL_Buffer b;
    luaL_buffinit(L, &b);
    while (*fmt != '\0')
    {
        const char opt = *fmt++;
        size_t size = st_size(L, opt, fmt);
        size_t toalign = st_toalign(total, h, opt, size);
        total += toalign;
        while (toalign-- > 0)
            luaL_addchar(&b, '\0');
        switch (opt)
        {
        case 'b': case 'B': case 'h': case 'H': case 'l': case 'L': case 'T': case 'i': case 'I':
            st_put_int(b, luaL_checknumber(L, arg++), h.little, size);
            break;
        case 'x':
            luaL_addchar(&b, '\0');
            break;
        case 'f':
        {
            const auto f = static_cast<float>(luaL_checknumber(L, arg++));
            st_put_raw(b, f, h.little);
            break;
        }
        case 'd':
        {
            const double d = luaL_checknumber(L, arg++);
            st_put_raw(b, d, h.little);
            break;
        }
        case 'c':
        case 's':
        {
            size_t l = 0;
            const char* s = luaL_checklstring(L, arg++, &l);
            if (size == 0)
                size = l;
            luaL_argcheck(L, l >= size, arg, "string too short");
            luaL_addlstring(&b, s, size);
            if (opt == 's')
            {
                luaL_addchar(&b, '\0');
                ++size;
            }
            break;
        }
        default:
            st_control(L, opt, fmt, h);
        }
        total += size;
    }
    luaL_pushresult(&b);
    return 1;
}

double st_get_int(const char* buff, bool little, bool is_signed, size_t size)
{
    uint64_t l = 0;
    for (size_t i = 0; i < size; ++i)
        l = l << 8 | static_cast<unsigned char>(buff[little ? size - 1 - i : i]);
    if (!is_signed)
        return static_cast<double>(l);
    const uint64_t mask = ~uint64_t{0} << ((size * 8 - 1) & 63);
    if (l & mask)
        l |= mask;
    return static_cast<double>(static_cast<int64_t>(l));
}

int st_unpack(lua_State* L)
{
    const char* fmt = luaL_checkstring(L, 1);
    size_t ld = 0;
    const char* data = luaL_checklstring(L, 2, &ld);
    size_t pos = static_cast<size_t>(luaL_optinteger(L, 3, 1));
    luaL_argcheck(L, pos > 0, 3, "offset must be 1 or greater");
    --pos;
    int n = 0;
    st_header h;
    while (*fmt)
    {
        const char opt = *fmt++;
        size_t size = st_size(L, opt, fmt);
        pos += st_toalign(pos, h, opt, size);
        luaL_argcheck(L, size <= ld && pos <= ld - size, 2, "data string too short");
        luaL_checkstack(L, 2, "too many results");
        switch (opt)
        {
        case 'b': case 'B': case 'h': case 'H': case 'l': case 'L': case 'T': case 'i': case 'I':
            lua_pushnumber(L, st_get_int(data + pos, h.little, opt >= 'a', size));
            ++n;
            break;
        case 'x':
            break;
        case 'f':
        {
            float f;
            st_get_raw(&f, data + pos, h.little);
            lua_pushnumber(L, f);
            ++n;
            break;
        }
        case 'd':
        {
            double d;
            st_get_raw(&d, data + pos, h.little);
            lua_pushnumber(L, d);
            ++n;
            break;
        }
        case 'c':
            if (size == 0)
            {
                if (n == 0 || !lua_isnumber(L, -1))
                    luaL_error(L, "format 'c0' needs a previous size");
                // A negative, NaN or oversized length is a string longer than the data, refused just below.
                const double want = lua_tonumber(L, -1);
                size = want >= 0 && want <= static_cast<double>(ld) ? static_cast<size_t>(want) : ld + 1;
                lua_pop(L, 1);
                --n;
                luaL_argcheck(L, size <= ld && pos <= ld - size, 2, "data string too short");
            }
            lua_pushlstring(L, data + pos, size);
            ++n;
            break;
        case 's':
        {
            const void* e = std::memchr(data + pos, '\0', ld - pos);
            if (e == nullptr)
                luaL_error(L, "unfinished string in data");
            size = static_cast<size_t>(static_cast<const char*>(e) - (data + pos)) + 1;
            lua_pushlstring(L, data + pos, size - 1);
            ++n;
            break;
        }
        default:
            st_control(L, opt, fmt, h);
        }
        pos += size;
    }
    lua_pushinteger(L, static_cast<lua_Integer>(pos + 1));
    return n + 1;
}

int st_sizeof(lua_State* L)
{
    const char* fmt = luaL_checkstring(L, 1);
    size_t pos = 0;
    st_header h;
    while (*fmt)
    {
        const char opt = *fmt++;
        const size_t size = st_size(L, opt, fmt);
        pos += st_toalign(pos, h, opt, size);
        if (opt == 's')
            luaL_argerror(L, 1, "option 's' has no fixed size");
        else if (opt == 'c' && size == 0)
            luaL_argerror(L, 1, "option 'c0' has no fixed size");
        if (!std::isalnum(static_cast<unsigned char>(opt)))
            st_control(L, opt, fmt, h);
        pos += size;
    }
    lua_pushinteger(L, static_cast<lua_Integer>(pos));
    return 1;
}

}   // namespace

void open(lua_State* L, size_t out_max)
{
    json_module(L, out_max);
    lua_setglobal(L, "cjson");

    lua_newtable(L);
    lua_pushnumber(L, static_cast<lua_Number>(out_max));
    lua_pushcclosure(L, mp_pack, 1);
    lua_setfield(L, -2, "pack");
    lua_pushcfunction(L, mp_unpack);
    lua_setfield(L, -2, "unpack");
    lua_pushcfunction(L, mp_unpack_one);
    lua_setfield(L, -2, "unpack_one");
    lua_pushcfunction(L, mp_unpack_limit);
    lua_setfield(L, -2, "unpack_limit");
    lua_pushliteral(L, "cmsgpack");
    lua_setfield(L, -2, "_NAME");
    lua_pushliteral(L, "lua-cmsgpack 0.4.0");
    lua_setfield(L, -2, "_VERSION");
    lua_pushliteral(L, "Copyright (C) 2012, Salvatore Sanfilippo");
    lua_setfield(L, -2, "_COPYRIGHT");
    lua_pushliteral(L, "MessagePack C implementation for Lua");
    lua_setfield(L, -2, "_DESCRIPTION");
    lua_setglobal(L, "cmsgpack");

    lua_newtable(L);
    lua_pushcfunction(L, st_pack);
    lua_setfield(L, -2, "pack");
    lua_pushcfunction(L, st_unpack);
    lua_setfield(L, -2, "unpack");
    lua_pushcfunction(L, st_sizeof);
    lua_setfield(L, -2, "size");
    lua_setglobal(L, "struct");
}

}   // namespace socketley::lua_redis

#endif
