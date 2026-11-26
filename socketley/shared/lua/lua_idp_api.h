#pragma once
// socketley.idp: a script finds the accounts of an idp runtime it names, as people search does (GET /users), and goes
// on serving while it waits: socketley.idp.find_users(idp, text [, {limit = n}] [, callback]) answers a list of
// {sub, username, name, picture, email, hidden, disabled}, a script being the operator's own code and so seeing what
// an admin sees; socketley.idp.find_groups(idp, text [, {limit = n}] [, callback]) the same for the groups the
// accounts are in (GET /groups), as a list of {name, members}.
#ifndef SOCKETLEY_NO_LUA

#include <cstdint>
#include <string>

#include "lua_request_client.h"

class lua_idp_client : public lua_request_client
{
public:
    enum class verb : uint8_t { find_users, find_groups };

    lua_idp_client(lua_context& ctx, runtime_instance& owner);
    void install(sol::state& lua, sol::table& sk);

private:
    mode        begin(lua_State* L, int tag) override;
    int         push_values(lua_State* L, int tag, request_status st, std::string_view reply) override;
    std::string waits_name(int) const override { return "socketley.idp"; }
};

#endif // SOCKETLEY_NO_LUA
