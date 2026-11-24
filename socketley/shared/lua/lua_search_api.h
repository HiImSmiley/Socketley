#pragma once
// socketley.search: a script searches and fills the indexes of a search runtime it names, and goes on serving while
// it waits.
//
// Each call is a request of the Meilisearch API, made on the request channel as socketley.db's are and answered as the
// API answers: the result as a table, or nil, the error's code and its message.  A write answers its task as soon as
// it is enqueued, or, given {wait = true}, once the task is done.  A script is the operator's own code and reaches
// every index, as the master key does.  socketley.search.live sets live fields (x-socketley-live) at once, with no
// task: a server or game script says `online` as a client connects and goes.
#ifndef SOCKETLEY_NO_LUA

#include <cstdint>
#include <string>

#include "lua_request_client.h"

class lua_search_client : public lua_request_client
{
public:
    enum class verb : uint8_t { search, multi, facet_search, add, update, del, get, settings, task, live };

    lua_search_client(lua_context& ctx, runtime_instance& owner);

    // Adds `search` to the `socketley` table being built.
    void install(sol::state& lua, sol::table& sk);

private:
    mode        begin(lua_State* L, int tag) override;
    int         push_values(lua_State* L, int tag, request_status st, std::string_view reply) override;
    std::string waits_name(int) const override { return "socketley.search"; }
};

#endif // SOCKETLEY_NO_LUA
