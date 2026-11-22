#pragma once
// socketley.stream: a stream runtime of this daemon written to and read from any runtime that has a script.
//   produce(runtime, topic, value [, {key=, headers={k=v}}] [, fn]) -> {partition=, offset=} | nil, why
//   read(runtime, topic, partition, offset [, {max=}] [, fn])       -> {records={{offset=, key=, value=, timestamp=}},
//                                                                       next=} | nil, why
//   topics(runtime [, fn])                                          -> {[topic]=partitions} | nil, why
//   commit(runtime, group, topic, partition, offset [, fn])         -> true | nil, why
//   lag(runtime [, group] [, fn])                                   -> {[group]={[topic]={[partition]=
//                                                                       {committed=, ["end"]=, lag=}}}} | nil, why
//   subscribe(runtime, topic, {group=, from=, batch=} | nil, fn)     -> id | nil, why; fn(records, partition, topic)
//                                                                       returns false to be given them again
//   unsubscribe(id)                                                 -> whether it was one
//   produce_batch(runtime, topic, {{value=, key=, headers=}, ...} [, fn]) -> {{partition=, offset=} | {error=}, ...}
//   topic(runtime, topic [, fn])                                    -> {id=, partitions=, config={k=v}} | nil, why
//   create_topic(runtime, topic [, {partitions=, config={k=v}}] [, fn]) -> true | nil, why
//   delete_topic(runtime, topic [, fn])                             -> true | nil, why
//   transform{from=, to=, group=, fn=function(rec) return rec | nil | {rec, ...} end} -> id   (the stream's own script)
// A call is made as `Runtime:<this runtime's name>`, which the channel stamps and an --acl of the stream judges.
#ifndef SOCKETLEY_NO_LUA

#include <cstdint>
#include <memory>
#include <string>

#include "lua_request_client.h"

class lua_stream_client : public lua_request_client
{
public:
    lua_stream_client(lua_context& ctx, runtime_instance& owner);
    ~lua_stream_client() override;

    // Adds `stream` to the `socketley` table being built.
    void install(sol::state& lua, sol::table& sk);

    // The calls waiting let go of, and every subscription ended: the runtime stops, or its script goes.
    void cancel();

    class feed;

private:
    static int subscribe_thunk(lua_State* L);
    static int unsubscribe_thunk(lua_State* L);
    static int transform_thunk(lua_State* L);

    std::unique_ptr<feed> m_feed;

    mode        begin(lua_State* L, int tag) override;
    int         push_values(lua_State* L, int tag, request_status st, std::string_view reply) override;
    std::string waits_name(int) const override { return "socketley.stream"; }
};

#endif // SOCKETLEY_NO_LUA
