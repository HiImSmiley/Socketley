#ifndef SOCKETLEY_NO_LUA

#include "lua_sql_api.h"

#include "lua_context.h"
#include "lua_json.h"
#include "../ipc/call_markers.h"
#include "../json/json_escape.h"

#include <cmath>

namespace
{

using verb = lua_sql_client::verb;

const char* usage(verb v)
{
    switch (v)
    {
        case verb::query:  return "socketley.sql.query(runtime, sql [, params] [, options] [, callback])";
        case verb::exec:   return "socketley.sql.exec(runtime, sql [, params] [, options] [, callback])";
        case verb::batch:  return "socketley.sql.batch(runtime, { {sql, params}, ... } [, options] [, callback])";
        case verb::notify: return "socketley.sql.notify(runtime, channel, payload [, options] [, callback])";
    }
    return "";
}

bool string_at(lua_State* L, int idx, std::string& out)
{
    if (lua_type(L, idx) != LUA_TSTRING)
        return false;
    size_t n = 0;
    const char* p = lua_tolstring(L, idx, &n);
    out.assign(p, n);
    return true;
}

// A parameter as the text its statement takes, or null; a table or a function is no parameter.
bool param_json(lua_State* L, int idx, std::string& out)
{
    switch (lua_type(L, idx))
    {
        case LUA_TNIL:
            out += "null";
            return true;
        case LUA_TBOOLEAN:
            out += lua_toboolean(L, idx) ? "\"true\"" : "\"false\"";
            return true;
        case LUA_TNUMBER:
        {
            const double d = lua_tonumber(L, idx);
            if (!std::isfinite(d))
                return false;
            char buf[32];
            // A whole number below 2^53 as an integer, so an int8 column takes it.
            if (d == std::floor(d) && std::fabs(d) < 9007199254740992.0)
                std::snprintf(buf, sizeof buf, "%lld", static_cast<long long>(d));
            else
                std::snprintf(buf, sizeof buf, "%.17g", d);
            socketley::json::quote_into(out, std::string(buf));
            return true;
        }
        case LUA_TSTRING:
        {
            size_t n = 0;
            const char* p = lua_tolstring(L, idx, &n);
            socketley::json::quote_into(out, std::string_view(p, n));
            return true;
        }
        default:
            return false;
    }
}

bool params_json(lua_State* L, int idx, std::string& out)
{
    out += '[';
    if (lua_type(L, idx) == LUA_TTABLE)
    {
        const size_t n = lua_objlen(L, idx);
        for (size_t i = 1; i <= n; ++i)
        {
            if (i > 1)
                out += ',';
            lua_rawgeti(L, idx, static_cast<int>(i));
            const bool ok = param_json(L, -1, out);
            lua_pop(L, 1);
            if (!ok)
                return false;
        }
    }
    out += ']';
    return true;
}

// The options table: db, user, route, timeout_ms, max_rows.
bool options_json(lua_State* L, int idx, std::string& out)
{
    // nil holds the place of no options before a callback, as it does for the parameters.
    if (lua_type(L, idx) == LUA_TNIL)
        return true;
    if (lua_type(L, idx) != LUA_TTABLE)
        return false;
    for (const char* k : {"db", "user", "route"})
    {
        lua_getfield(L, idx, k);
        if (lua_type(L, -1) == LUA_TSTRING)
        {
            out += ",\"";
            out += k;
            out += "\":";
            size_t n = 0;
            const char* p = lua_tolstring(L, -1, &n);
            socketley::json::quote_into(out, std::string(p, n));
        }
        lua_pop(L, 1);
    }
    for (const char* k : {"timeout_ms", "max_rows"})
    {
        lua_getfield(L, idx, k);
        if (lua_type(L, -1) == LUA_TNUMBER)
        {
            const double d = lua_tonumber(L, -1);
            if (!(d >= 0) || d > 4294967295.0)
            {
                lua_pop(L, 1);
                return false;
            }
            out += ",\"";
            out += k;
            out += "\":" + std::to_string(static_cast<uint64_t>(d));
        }
        lua_pop(L, 1);
    }
    return true;
}

}   // namespace

lua_sql_client::lua_sql_client(lua_context& ctx, runtime_instance& owner)
    : lua_request_client(ctx, owner, "socketley.sql", "sql")
{
}

void lua_sql_client::install(sol::state& lua, sol::table& sk)
{
    static constexpr function fns[] = {
        {"query", int(verb::query)}, {"exec", int(verb::exec)}, {"batch", int(verb::batch)},
        {"notify", int(verb::notify)},
    };
    install_table(lua, sk, "sql", fns);
}

lua_sql_client::mode lua_sql_client::begin(lua_State* L, int tag)
{
    const verb v = static_cast<verb>(tag);
    const int nargs = lua_gettop(L);
    const bool has_cb = nargs >= 1 && lua_type(L, nargs) == LUA_TFUNCTION;
    const int logical = has_cb ? nargs - 1 : nargs;
    const auto shape = [&] { return refuse(std::string("usage: ") + usage(v)); };
    std::string target;
    if (logical < 2 || !string_at(L, 1, target) || target.empty())
        return shape();
    std::string payload(socketley::sql::call_marker);
    payload += "{\"op\":";
    switch (v)
    {
        case verb::query:
        case verb::exec:
        {
            std::string sql;
            if (logical > 4 || !string_at(L, 2, sql))
                return shape();
            payload += v == verb::query ? "\"query\"" : "\"exec\"";
            payload += ",\"sql\":";
            socketley::json::quote_into(payload, sql);
            payload += ",\"params\":";
            if (logical >= 3 && lua_type(L, 3) != LUA_TTABLE && lua_type(L, 3) != LUA_TNIL)
                return shape();
            if (!params_json(L, logical >= 3 ? 3 : 0, payload))
                return refuse("a parameter is nil, a boolean, a number or a string");
            if (logical == 4 && !options_json(L, 4, payload))
                return shape();
            break;
        }
        case verb::batch:
        {
            if (logical > 3 || lua_type(L, 2) != LUA_TTABLE)
                return shape();
            payload += "\"batch\",\"stmts\":[";
            const size_t n = lua_objlen(L, 2);
            if (n == 0 || n > 1000)
                return refuse("a batch holds 1 to 1000 statements");
            for (size_t i = 1; i <= n; ++i)
            {
                lua_rawgeti(L, 2, static_cast<int>(i));
                const int item = lua_gettop(L);
                std::string sql;
                lua_rawgeti(L, item, 1);
                const bool has_sql = string_at(L, -1, sql);
                lua_pop(L, 1);
                if (!has_sql)
                {
                    lua_pop(L, 1);
                    return refuse("each statement of a batch is { sql, params }");
                }
                payload += i > 1 ? ",{\"sql\":" : "{\"sql\":";
                socketley::json::quote_into(payload, sql);
                payload += ",\"params\":";
                lua_rawgeti(L, item, 2);
                const bool ok = params_json(L, lua_gettop(L), payload);
                lua_pop(L, 2);
                if (!ok)
                    return refuse("a parameter is nil, a boolean, a number or a string");
                payload += '}';
            }
            payload += ']';
            if (logical == 3 && !options_json(L, 3, payload))
                return shape();
            break;
        }
        case verb::notify:
        {
            std::string channel, body;
            if (logical < 3 || logical > 4 || !string_at(L, 2, channel) || !string_at(L, 3, body))
                return shape();
            payload += "\"notify\",\"channel\":";
            socketley::json::quote_into(payload, channel);
            payload += ",\"payload\":";
            socketley::json::quote_into(payload, body);
            if (logical == 4 && !options_json(L, 4, payload))
                return shape();
            break;
        }
    }
    payload += '}';
    return send(L, tag, target, std::move(payload));
}

int lua_sql_client::push_values(lua_State* L, int, request_status st, std::string_view reply)
{
    if (st != request_status::ok)
    {
        lua_pushnil(L);
        lua_pushstring(L, st == request_status::no_target ? "08006" : "57014");
        lua_pushstring(L, st == request_status::no_target ? "no runtime of that name answers socketley.sql"
                                                         : request_status_text(st));
        return 3;
    }
    const char* p = reply.data();
    auto js = socketley::lua_json::json_status::ok;
    sol::object doc = socketley::lua_json::json_decode_value(m_ctx.state(), p, reply.data() + reply.size(), 0, js);
    if (js != socketley::lua_json::json_status::ok || doc.get_type() != sol::type::table)
    {
        lua_pushnil(L);
        lua_pushstring(L, "08P01");
        lua_pushstring(L, "the sql runtime's answer could not be read");
        return 3;
    }
    sol::table t = doc.as<sol::table>();
    if (!t.get_or("ok", false))
    {
        const std::string code = t.get_or<std::string>("code", "XX000");
        const std::string message = t.get_or<std::string>("message", "");
        lua_pushnil(L);
        lua_pushlstring(L, code.data(), code.size());
        lua_pushlstring(L, message.data(), message.size());
        return 3;
    }
    sol::object result = t["result"];
    result.push(L);
    return 1;
}

#endif // SOCKETLEY_NO_LUA
