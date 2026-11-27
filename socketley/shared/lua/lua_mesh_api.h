#pragma once
// socketley.mesh: a script asks a mesh runtime it names what `socketley <mesh> <verb>` asks, and goes on serving while
// it waits: a coordination's nodes, a node's peers and who an address is, and an admin's verbs (approve, expire, tag,
// a member added).
//
// Each call is that verb on the request channel, answered as the CLI is: a list as a table of rows keyed by the
// list's own column names in lower case, one row as a table, a change as true; or nil and the runtime's sentence.
// A script is the operator's own code and may what the operator may.
#ifndef SOCKETLEY_NO_LUA

#include "lua_request_client.h"

class lua_mesh_client : public lua_request_client
{
public:
    enum class verb : uint8_t { nodes, peers, whois, show, approve, expire, forget, rename, tag, member_add };

    lua_mesh_client(lua_context& ctx, runtime_instance& owner);

    // Adds `mesh` to the `socketley` table being built.
    void install(sol::state& lua, sol::table& sk);

private:
    mode        begin(lua_State* L, int tag) override;
    int         push_values(lua_State* L, int tag, request_status st, std::string_view reply) override;
    std::string waits_name(int) const override { return "socketley.mesh"; }
};

#endif // SOCKETLEY_NO_LUA
