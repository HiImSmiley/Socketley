#pragma once
// socketley.sql: a script of any runtime runs statements through a sql runtime it names, on that runtime's pool, and
// goes on serving while it waits.  Inside a callback that can stop it yields and returns the answer; anywhere else
// the last argument is a function called with it (as socketley.db).
#ifndef SOCKETLEY_NO_LUA

#include <cstdint>
#include <string>

#include "lua_request_client.h"

class lua_sql_client : public lua_request_client
{
public:
    enum class verb : uint8_t { query, exec, batch, notify };

    lua_sql_client(lua_context& ctx, runtime_instance& owner);

    // Adds `sql` to the `socketley` table being built.
    void install(sol::state& lua, sol::table& sk);

private:
    mode        begin(lua_State* L, int tag) override;
    int         push_values(lua_State* L, int tag, request_status st, std::string_view reply) override;
    std::string waits_name(int) const override { return "socketley.sql"; }
};

#endif // SOCKETLEY_NO_LUA
