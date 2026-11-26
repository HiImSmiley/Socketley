#ifndef SOCKETLEY_NO_LUA

#include "lua_idp_api.h"

#include "lua_context.h"
#include "lua_json.h"
#include "../ipc/call_markers.h"

#include <cmath>

lua_idp_client::lua_idp_client(lua_context& ctx, runtime_instance& owner)
    : lua_request_client(ctx, owner, "socketley.idp", "idp")
{
}

void lua_idp_client::install(sol::state& lua, sol::table& sk)
{
    static constexpr function fns[] = {{"find_users", int(verb::find_users)}, {"find_groups", int(verb::find_groups)}};
    install_table(lua, sk, "idp", fns);
}

lua_idp_client::mode lua_idp_client::begin(lua_State* L, int tag)
{
    const bool groups = tag == int(verb::find_groups);
    const std::string fn = groups ? "socketley.idp.find_groups" : "socketley.idp.find_users";
    const int nargs = lua_gettop(L);
    const bool has_cb = nargs >= 1 && lua_type(L, nargs) == LUA_TFUNCTION;
    const int logical = has_cb ? nargs - 1 : nargs;
    if (logical < 2 || lua_type(L, 1) != LUA_TSTRING || lua_type(L, 2) != LUA_TSTRING)
        return refuse("usage: " + fn + "(idp, text [, {limit = n}] [, callback])");
    size_t n = 0;
    const char* p = lua_tolstring(L, 1, &n);
    const std::string target(p, n);
    p = lua_tolstring(L, 2, &n);
    std::string text(p, n);
    // One line of text: the command's arguments are a line each.
    for (char& c : text)
        if (c == '\n' || c == '\r')
            c = ' ';
    int limit = 10;
    if (logical >= 3 && lua_type(L, 3) == LUA_TTABLE)
    {
        lua_getfield(L, 3, "limit");
        if (lua_type(L, -1) == LUA_TNUMBER)
        {
            const double d = lua_tonumber(L, -1);
            if (d >= 1 && d <= 50 && d == std::floor(d))
                limit = static_cast<int>(d);
            else
            {
                lua_pop(L, 1);
                return refuse(fn + ": limit is a whole number from 1 to 50");
            }
        }
        lua_pop(L, 1);
    }
    std::string payload(socketley::idp::command_marker);
    payload += (groups ? "find-groups\n" : "find-users\n") + text + "\n" + std::to_string(limit);
    return send(L, tag, target, std::move(payload));
}

int lua_idp_client::push_values(lua_State* L, int tag, request_status st, std::string_view reply)
{
    if (st != request_status::ok)
    {
        lua_pushnil(L);
        lua_pushstring(L, st == request_status::no_target ? "no idp runtime of that name answers socketley.idp"
                                                         : request_status_text(st));
        return 2;
    }
    if (reply.starts_with("error"))
    {
        lua_pushnil(L);
        lua_pushlstring(L, reply.data(), reply.size());
        return 2;
    }
    const char* p = reply.data();
    auto js = socketley::lua_json::json_status::ok;
    sol::object doc = socketley::lua_json::json_decode_value(m_ctx.state(), p, reply.data() + reply.size(), 0, js);
    if (js != socketley::lua_json::json_status::ok || doc.get_type() != sol::type::table)
    {
        lua_pushnil(L);
        lua_pushstring(L, "the answer could not be read; is the runtime an idp?");
        return 2;
    }
    sol::object list = doc.as<sol::table>()[tag == int(verb::find_groups) ? "groups" : "users"];
    list.push(L);
    return 1;
}

#endif // SOCKETLEY_NO_LUA
