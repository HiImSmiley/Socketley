#ifndef SOCKETLEY_NO_LUA

#include "lua_stream_api.h"

#include <charconv>
#include <cstdio>

#include "lua_context.h"
#include "../../runtime/stream/stream_command.h"

namespace
{

enum tag : int { tag_produce = 0, tag_read = 1, tag_topics = 2 };

constexpr const char* produce_usage =
    "usage: socketley.stream.produce(runtime, topic, value [, {key=, headers={name=value}}] [, callback])";
constexpr const char* read_usage =
    "usage: socketley.stream.read(runtime, topic, partition, offset [, {max=}] [, callback])";
constexpr const char* topics_usage = "usage: socketley.stream.topics(runtime [, callback])";

bool bytes_at(lua_State* L, int idx, std::string& out)
{
    if (lua_type(L, idx) != LUA_TSTRING && lua_type(L, idx) != LUA_TNUMBER)
        return false;
    size_t n = 0;
    const char* p = lua_tolstring(L, idx, &n);
    out.assign(p, n);
    return true;
}

}   // namespace

lua_stream_client::lua_stream_client(lua_context& ctx, runtime_instance& owner)
    : lua_request_client(ctx, owner, "socketley.stream", "stream")
{
}

void lua_stream_client::install(sol::state& lua, sol::table& sk)
{
    static constexpr function fns[] = {{"produce", tag_produce}, {"read", tag_read}, {"topics", tag_topics}};
    install_table(lua, sk, "stream", fns);
}

lua_stream_client::mode lua_stream_client::begin(lua_State* L, int t)
{
    namespace sm = socketley::stream;
    const int nargs = lua_gettop(L);
    const bool has_cb = nargs >= 1 && lua_type(L, nargs) == LUA_TFUNCTION;
    const int logical = has_cb ? nargs - 1 : nargs;
    std::string target;
    if (logical < 1 || lua_type(L, 1) != LUA_TSTRING || !bytes_at(L, 1, target) || target.empty())
        return refuse(t == tag_produce ? produce_usage : t == tag_read ? read_usage : topics_usage);
    if (t == tag_topics)
    {
        if (logical != 1)
            return refuse(topics_usage);
        return send(L, t, target, sm::command(sm::verb::topics));
    }
    if (t == tag_produce)
    {
        std::string topic, value, key, headers;
        bool keyed = false;
        if (logical < 3 || logical > 4 || !bytes_at(L, 2, topic) || !bytes_at(L, 3, value))
            return refuse(produce_usage);
        if (logical == 4)
        {
            if (lua_type(L, 4) != LUA_TTABLE)
                return refuse(produce_usage);
            lua_getfield(L, 4, "key");
            keyed = bytes_at(L, -1, key);
            lua_pop(L, 1);
            lua_getfield(L, 4, "headers");
            if (lua_type(L, -1) == LUA_TTABLE)
            {
                lua_pushnil(L);
                while (lua_next(L, -2) != 0)
                {
                    std::string k, v;
                    if (lua_type(L, -2) == LUA_TSTRING && bytes_at(L, -1, v))
                    {
                        size_t n = 0;
                        const char* p = lua_tolstring(L, -2, &n);
                        k.assign(p, n);
                        if (k.find_first_of("=\n") != std::string::npos || v.find('\n') != std::string::npos)
                        {
                            lua_pop(L, 3);
                            return refuse("socketley.stream.produce: a header's name holds no '=' and no line break, "
                                          "its value no line break");
                        }
                        headers += k + "=" + v + "\n";
                    }
                    lua_pop(L, 1);
                }
            }
            lua_pop(L, 1);
        }
        return send(L, t, target, sm::publish_request(topic, key, !keyed, value, headers));
    }
    std::string topic;
    if (logical < 4 || logical > 5 || !bytes_at(L, 2, topic) || lua_type(L, 3) != LUA_TNUMBER ||
        lua_type(L, 4) != LUA_TNUMBER)
        return refuse(read_usage);
    const lua_Number part = lua_tonumber(L, 3), off = lua_tonumber(L, 4);
    if (part < 0 || part != static_cast<lua_Number>(static_cast<uint32_t>(part)) || off < 0 ||
        off != static_cast<lua_Number>(static_cast<int64_t>(off)))
        return refuse("socketley.stream.read: the partition and the offset are whole numbers from 0");
    uint32_t max = 100;
    if (logical == 5)
    {
        if (lua_type(L, 5) != LUA_TTABLE)
            return refuse(read_usage);
        lua_getfield(L, 5, "max");
        if (lua_type(L, -1) == LUA_TNUMBER && lua_tonumber(L, -1) >= 1 && lua_tonumber(L, -1) <= 10000)
            max = static_cast<uint32_t>(lua_tonumber(L, -1));
        lua_pop(L, 1);
    }
    socketley::bytes::writer w(sm::command_prefix);
    w.u8(static_cast<uint8_t>(sm::verb::consume));
    w.bytes(topic);
    w.u32(static_cast<uint32_t>(part));
    w.bytes(std::to_string(static_cast<int64_t>(off)));
    w.u32(max);
    return send(L, t, target, w.take());
}

int lua_stream_client::push_values(lua_State* L, int t, request_status st, std::string_view reply)
{
    if (st != request_status::ok)
    {
        lua_pushnil(L);
        lua_pushstring(L, st == request_status::no_target ? "no runtime of that name answers socketley.stream"
                                                         : request_status_text(st));
        return 2;
    }
    if (reply.starts_with("error: "))
    {
        reply.remove_prefix(7);
        lua_pushnil(L);
        lua_pushlstring(L, reply.data(), reply.size());
        return 2;
    }
    if (t == tag_produce)
    {
        long long p = 0, off = 0;
        const std::string text(reply);
        if (std::sscanf(text.c_str(), "%lld %lld", &p, &off) != 2)
        {
            lua_pushnil(L);
            lua_pushstring(L, "the stream's answer does not read");
            return 2;
        }
        lua_createtable(L, 0, 2);
        lua_pushinteger(L, static_cast<lua_Integer>(p));
        lua_setfield(L, -2, "partition");
        lua_pushnumber(L, static_cast<lua_Number>(off));
        lua_setfield(L, -2, "offset");
        return 1;
    }
    if (t == tag_topics)
    {
        // A line a topic: "<name> partitions=<n> ...".
        lua_newtable(L);
        while (!reply.empty())
        {
            const size_t nl = reply.find('\n');
            const std::string_view line = reply.substr(0, nl);
            reply.remove_prefix(nl == std::string_view::npos ? reply.size() : nl + 1);
            const size_t sp = line.find(' ');
            const size_t at = line.find("partitions=");
            if (sp == std::string_view::npos || at == std::string_view::npos)
                continue;
            int n = 0;
            std::from_chars(line.data() + at + 11, line.data() + line.size(), n);
            lua_pushlstring(L, line.data(), sp);
            lua_pushinteger(L, n);
            lua_settable(L, -3);
        }
        return 1;
    }
    socketley::bytes::reader r(reply);
    uint32_t n = 0;
    uint64_t next = 0;
    if (!r.u32(n) || !r.u64(next))
    {
        lua_pushnil(L);
        lua_pushstring(L, "the stream's answer does not read");
        return 2;
    }
    lua_createtable(L, 0, 2);
    lua_createtable(L, static_cast<int>(n), 0);
    for (uint32_t i = 0; i < n; ++i)
    {
        uint64_t off = 0, ts = 0;
        std::string key, value;
        if (!r.u64(off) || !r.u64(ts) || !r.bytes(key, 1u << 30) || !r.bytes(value, 1u << 30))
            break;
        lua_createtable(L, 0, 4);
        lua_pushnumber(L, static_cast<lua_Number>(off));
        lua_setfield(L, -2, "offset");
        lua_pushnumber(L, static_cast<lua_Number>(static_cast<int64_t>(ts)));
        lua_setfield(L, -2, "timestamp");
        lua_pushlstring(L, key.data(), key.size());
        lua_setfield(L, -2, "key");
        lua_pushlstring(L, value.data(), value.size());
        lua_setfield(L, -2, "value");
        lua_rawseti(L, -2, static_cast<int>(i + 1));
    }
    lua_setfield(L, -2, "records");
    lua_pushnumber(L, static_cast<lua_Number>(next));
    lua_setfield(L, -2, "next");
    return 1;
}

#endif // SOCKETLEY_NO_LUA
