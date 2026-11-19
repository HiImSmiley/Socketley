#pragma once
// socketley.stream: a stream runtime of this daemon written to and read from any runtime that has a script.
//   produce(runtime, topic, value [, {key=, headers={k=v}}] [, fn]) -> {partition=, offset=} | nil, why
//   read(runtime, topic, partition, offset [, {max=}] [, fn])       -> {records={{offset=, key=, value=, timestamp=}},
//                                                                       next=} | nil, why
//   topics(runtime [, fn])                                          -> {[topic]=partitions} | nil, why
#ifndef SOCKETLEY_NO_LUA

#include <cstdint>
#include <string>

#include "lua_request_client.h"

class lua_stream_client : public lua_request_client
{
public:
    lua_stream_client(lua_context& ctx, runtime_instance& owner);

    // Adds `stream` to the `socketley` table being built.
    void install(sol::state& lua, sol::table& sk);

private:
    mode        begin(lua_State* L, int tag) override;
    int         push_values(lua_State* L, int tag, request_status st, std::string_view reply) override;
    std::string waits_name(int) const override { return "socketley.stream"; }
};

#endif // SOCKETLEY_NO_LUA
