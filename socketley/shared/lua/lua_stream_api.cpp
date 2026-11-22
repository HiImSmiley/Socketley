#ifndef SOCKETLEY_NO_LUA

#include "lua_stream_api.h"

#include <charconv>
#include <cstdio>
#include <iostream>
#include <map>
#include <unordered_map>
#include <vector>

#include "lua_context.h"
#include "../runtime/runtime_instance.h"
#include "../runtime/runtime_manager.h"
#include "../ipc/stream_command.h"

namespace
{

enum tag : int
{
    tag_produce = 0, tag_read = 1, tag_topics = 2, tag_commit = 3, tag_lag = 4, tag_produce_batch = 5, tag_topic = 6,
    tag_create_topic = 7, tag_delete_topic = 8
};

constexpr const char* produce_usage =
    "usage: socketley.stream.produce(runtime, topic, value [, {key=, headers={name=value}}] [, callback])";
constexpr const char* read_usage =
    "usage: socketley.stream.read(runtime, topic, partition, offset [, {max=}] [, callback])";
constexpr const char* topics_usage = "usage: socketley.stream.topics(runtime [, callback])";
constexpr const char* commit_usage =
    "usage: socketley.stream.commit(runtime, group, topic, partition, offset [, callback])";
constexpr const char* lag_usage = "usage: socketley.stream.lag(runtime [, group] [, callback])";
constexpr const char* produce_batch_usage =
    "usage: socketley.stream.produce_batch(runtime, topic, {{value=, key=, headers={name=value}}, ...} [, callback])";
constexpr const char* topic_usage = "usage: socketley.stream.topic(runtime, topic [, callback])";
constexpr const char* create_topic_usage =
    "usage: socketley.stream.create_topic(runtime, topic [, {partitions=, config={key=value}}] [, callback])";
constexpr const char* delete_topic_usage = "usage: socketley.stream.delete_topic(runtime, topic [, callback])";
constexpr const char* subscribe_usage =
    "usage: socketley.stream.subscribe(runtime, topic, {group=, from=\"latest\"|\"earliest\"|<ms>, batch=} | nil, "
    "function(records, partition, topic))";

const char* usage_of(int t)
{
    switch (t)
    {
        case tag_produce: return produce_usage;
        case tag_read: return read_usage;
        case tag_topics: return topics_usage;
        case tag_commit: return commit_usage;
        case tag_produce_batch: return produce_batch_usage;
        case tag_topic: return topic_usage;
        case tag_create_topic: return create_topic_usage;
        case tag_delete_topic: return delete_topic_usage;
        default: return lag_usage;
    }
}

// A whole number from 0 at `idx`, below 2^53 where a Lua number holds it exactly.
bool whole_at(lua_State* L, int idx, int64_t& out)
{
    if (lua_type(L, idx) != LUA_TNUMBER)
        return false;
    const lua_Number v = lua_tonumber(L, idx);
    if (v < 0 || v > 9007199254740992.0 || v != static_cast<lua_Number>(static_cast<int64_t>(v)))
        return false;
    out = static_cast<int64_t>(v);
    return true;
}

// The consume verb's answer as a table of records, each {offset=, timestamp=, key=, value=}; false when it does not
// read, nothing pushed then.
bool push_records(lua_State* L, std::string_view reply, uint32_t& n, uint64_t& next)
{
    socketley::bytes::reader r(reply);
    if (!r.u32(n) || !r.u64(next))
        return false;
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
    return true;
}

std::string consume_payload(std::string_view topic, uint32_t part, std::string_view from, uint32_t count,
                            uint32_t wait_ms, uint32_t hold_ms)
{
    socketley::bytes::writer w(socketley::stream::command_prefix);
    w.u8(static_cast<uint8_t>(socketley::stream::verb::consume));
    w.bytes(topic);
    w.u32(part);
    w.bytes(from);
    w.u32(count);
    w.u32(wait_ms);
    w.u32(hold_ms);
    return w.take();
}

std::vector<std::string_view> fields(std::string_view line)
{
    std::vector<std::string_view> f;
    for (size_t i = 0; i <= line.size();)
    {
        const size_t tab = std::min(line.find('\t', i), line.size());
        f.push_back(line.substr(i, tab - i));
        i = tab + 1;
    }
    return f;
}

template <class F>
void each_line(std::string_view text, F&& fn)
{
    while (!text.empty())
    {
        const size_t nl = text.find('\n');
        fn(text.substr(0, nl));
        text.remove_prefix(nl == std::string_view::npos ? text.size() : nl + 1);
    }
}

bool bytes_at(lua_State* L, int idx, std::string& out)
{
    if (lua_type(L, idx) != LUA_TSTRING && lua_type(L, idx) != LUA_TNUMBER)
        return false;
    size_t n = 0;
    const char* p = lua_tolstring(L, idx, &n);
    out.assign(p, n);
    return true;
}

// The headers table at the top of the stack as "k=v" lines; false for a name with '=' or a line break.
bool header_lines(lua_State* L, std::string& headers)
{
    if (lua_type(L, -1) != LUA_TTABLE)
        return true;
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
                lua_pop(L, 2);
                return false;
            }
            headers += k + "=" + v + "\n";
        }
        lua_pop(L, 1);
    }
    return true;
}

}   // namespace

// ─── subscriptions ──────────────────────────────────────────────────────────
//
// A subscription is a read at each partition's position that waits at the end for what comes next, posted again when
// it is answered: the stream parks it (consume's wait) and answers when records arrive. Records the function takes
// move the position, and with a group are committed as that group's, from which a later subscription goes on;
// records it gives back with false are asked for again a second later (consume's hold). A group here is a name the
// positions are kept under, not a membership: each subscription of it reads every partition.
class lua_stream_client::feed : public request_origin
{
public:
    feed(lua_context& ctx, runtime_instance& owner) : m_ctx(ctx), m_owner(owner) {}
    ~feed() override { end_all(); }

    int start(std::string runtime, std::string topic, std::string group, std::string from, uint32_t batch, int fn,
              std::string& why)
    {
        if (m_subs.size() >= 256)
        {
            why = "this runtime already holds 256 stream subscriptions";
            return 0;
        }
        auto s = std::make_unique<sub>();
        s->id = m_next_id++;
        s->runtime = std::move(runtime);
        s->topic = std::move(topic);
        s->group = std::move(group);
        s->from = std::move(from);
        s->batch = batch;
        s->fn = fn;
        sub& ref = *s;
        m_subs.emplace(ref.id, std::move(s));
        if (!post(ref, kind::list, -1, socketley::stream::command(socketley::stream::verb::topics)))
        {
            why = "the request channel is full";
            forget(ref);
            return 0;
        }
        return ref.id;
    }

    bool stop(int id)
    {
        const auto it = m_subs.find(id);
        if (it == m_subs.end() || it->second->ended)
            return false;
        finish(*it->second);
        return true;
    }

    void end_all()
    {
        if (auto* mgr = m_owner.get_runtime_manager())
            mgr->requests().drop_origin(this);
        lua_State* L = m_ctx.state().lua_state();
        for (auto& [id, s] : m_subs)
            if (s->fn != LUA_NOREF)
                luaL_unref(L, LUA_REGISTRYINDEX, s->fn);
        m_subs.clear();
        m_asks.clear();
    }

    void on_request_reply(uint64_t cookie, request_status st, std::string_view reply) override
    {
        const auto it = m_asks.find(cookie);
        if (it == m_asks.end())
            return;
        const ask a = it->second;
        m_asks.erase(it);
        const auto si = m_subs.find(a.sub);
        if (si == m_subs.end())
            return;
        sub& s = *si->second;
        --s.outstanding;
        if (s.ended)
        {
            if (s.outstanding == 0)
                m_subs.erase(si);
            return;
        }
        if (st != request_status::ok || reply.starts_with("error: "))
        {
            const std::string why = st != request_status::ok ? std::string(request_status_text(st))
                                                             : std::string(reply.substr(7));
            if (a.k == kind::commit)
            {
                // The records were taken; their commit is said once and tried again with the next.
                say(s, "the commit of " + s.topic + "/" + std::to_string(a.part) + " failed: " + why);
                return;
            }
            // Without its topic or its group's positions it cannot begin; a read is tried again a second later.
            if (++s.failures > 10 || a.k != kind::read)
                return end(s, why);
            return read(s, a.part, 1000);
        }
        switch (a.k)
        {
            case kind::list: return listed(s, reply);
            case kind::committed: return begin_reading(s, reply);
            case kind::read: return deliver(s, a.part, reply);
            case kind::commit: return;
        }
    }

private:
    enum class kind : uint8_t { list, committed, read, commit };
    struct ask
    {
        int sub;
        kind k;
        int32_t part;
    };
    struct sub
    {
        int id{0};
        std::string runtime, topic, group, from;
        uint32_t batch{100};
        int fn{LUA_NOREF};
        // The next offset of each partition, -1 until the first read says it.
        std::vector<int64_t> pos;
        uint32_t failures{0};
        uint32_t outstanding{0};
        bool ended{false};
        bool warned{false};
    };

    bool post(sub& s, kind k, int32_t part, std::string payload)
    {
        auto* mgr = m_owner.get_runtime_manager();
        if (!mgr)
            return false;
        const uint64_t cookie = m_next++;
        m_asks.emplace(cookie, ask{s.id, k, part});
        if (!mgr->requests().post_owned(this, cookie, s.runtime, std::move(payload), request_class::background))
        {
            m_asks.erase(cookie);
            return false;
        }
        ++s.outstanding;
        return true;
    }

    void listed(sub& s, std::string_view reply)
    {
        int parts = -1;
        each_line(reply, [&](std::string_view line) {
            const size_t sp = line.find(' ');
            const size_t at = line.find("partitions=");
            if (sp != std::string_view::npos && line.substr(0, sp) == s.topic && at != std::string_view::npos)
                std::from_chars(line.data() + at + 11, line.data() + line.size(), parts);
        });
        if (parts <= 0)
            return end(s, "topic " + s.topic + " does not exist on " + s.runtime);
        s.pos.assign(static_cast<size_t>(parts), -1);
        if (s.group.empty())
            return begin_reading(s, {});
        socketley::bytes::writer w(socketley::stream::command_prefix);
        w.u8(static_cast<uint8_t>(socketley::stream::verb::lag_all));
        w.bytes(s.group);
        if (!post(s, kind::committed, -1, w.take()))
            end(s, "the request channel is full");
    }

    // Each partition from what the group committed, else from `from`; then a read posted at each.
    void begin_reading(sub& s, std::string_view committed)
    {
        each_line(committed, [&](std::string_view line) {
            const auto f = fields(line);
            int32_t part = -1;
            int64_t off = -1;
            if (f.size() == 5 && f[0] == s.group && f[1] == s.topic)
            {
                std::from_chars(f[2].data(), f[2].data() + f[2].size(), part);
                std::from_chars(f[3].data(), f[3].data() + f[3].size(), off);
                if (part >= 0 && static_cast<size_t>(part) < s.pos.size() && off >= 0)
                    s.pos[static_cast<size_t>(part)] = off;
            }
        });
        for (size_t p = 0; p < s.pos.size(); ++p)
            read(s, static_cast<int32_t>(p), 0);
    }

    void read(sub& s, int32_t part, uint32_t hold_ms)
    {
        const int64_t at = s.pos[static_cast<size_t>(part)];
        const std::string from = at >= 0 ? std::to_string(at) : s.from;
        if (!post(s, kind::read, part, consume_payload(s.topic, static_cast<uint32_t>(part), from, s.batch, 5000, hold_ms)))
            end(s, "the request channel is full");
    }

    void deliver(sub& s, int32_t part, std::string_view reply)
    {
        lua_State* L = m_ctx.state().lua_state();
        const int top = lua_gettop(L);
        uint32_t n = 0;
        uint64_t next = 0;
        lua_rawgeti(L, LUA_REGISTRYINDEX, s.fn);
        if (!push_records(L, reply, n, next))
        {
            lua_settop(L, top);
            return end(s, "the stream's answer does not read");
        }
        s.failures = 0;
        if (n == 0)
        {
            // The wait ran out with nothing new: the position the stream resolved is where to ask from.
            lua_settop(L, top);
            s.pos[static_cast<size_t>(part)] = static_cast<int64_t>(next);
            return read(s, part, 0);
        }
        lua_pushinteger(L, part);
        lua_pushlstring(L, s.topic.data(), s.topic.size());
        const int id = s.id;
        bool taken = true;
        {
            lua_deadline::scope guard(L, "a socketley.stream.subscribe callback", m_ctx.callback_timeout_ms(),
                                      m_ctx.owner_name().c_str());
            if (lua_pcall(L, 3, 1, 0) != 0)
            {
                const char* msg = lua_tostring(L, -1);
                std::cerr << lua_diag::tag(m_ctx.owner_name()) << " a socketley.stream.subscribe callback raised: "
                          << (msg ? msg : "(no message)") << "; the records are given again in a second" << std::endl;
                taken = false;
            }
            else
                taken = !(lua_type(L, -1) == LUA_TBOOLEAN && !lua_toboolean(L, -1));
        }
        lua_settop(L, top);
        // The function may have ended this subscription, or the runtime, so `s` is not touched again: looked up anew.
        const auto it = m_subs.find(id);
        if (it == m_subs.end() || it->second->ended || m_ctx.registrations_severed())
            return;
        sub& live = *it->second;
        if (!taken)
            return read(live, part, 1000);
        live.pos[static_cast<size_t>(part)] = static_cast<int64_t>(next);
        if (!live.group.empty())
        {
            socketley::bytes::writer w(socketley::stream::command_prefix);
            w.u8(static_cast<uint8_t>(socketley::stream::verb::commit));
            w.bytes(live.group);
            w.bytes(live.topic);
            w.u32(static_cast<uint32_t>(part));
            w.u64(next);
            w.bytes("");
            post(live, kind::commit, part, w.take());
        }
        read(live, part, 0);
    }

    void say(sub& s, const std::string& what)
    {
        if (s.warned)
            return;
        s.warned = true;
        std::cerr << lua_diag::tag(m_ctx.owner_name()) << " socketley.stream.subscribe(" << s.runtime << ", "
                  << s.topic << "): " << what << std::endl;
    }

    void end(sub& s, const std::string& why)
    {
        std::cerr << lua_diag::tag(m_ctx.owner_name()) << " socketley.stream.subscribe(" << s.runtime << ", "
                  << s.topic << ") ends: " << why << std::endl;
        finish(s);
    }

    void finish(sub& s)
    {
        s.ended = true;
        if (s.fn != LUA_NOREF)
            luaL_unref(m_ctx.state().lua_state(), LUA_REGISTRYINDEX, s.fn);
        s.fn = LUA_NOREF;
        if (s.outstanding == 0)
            forget(s);
    }

    void forget(sub& s)
    {
        const int id = s.id;
        if (s.fn != LUA_NOREF)
            luaL_unref(m_ctx.state().lua_state(), LUA_REGISTRYINDEX, s.fn);
        m_subs.erase(id);
    }

    lua_context& m_ctx;
    runtime_instance& m_owner;
    std::map<int, std::unique_ptr<sub>> m_subs;
    std::unordered_map<uint64_t, ask> m_asks;
    uint64_t m_next{1};
    int m_next_id{1};
};

lua_stream_client::lua_stream_client(lua_context& ctx, runtime_instance& owner)
    : lua_request_client(ctx, owner, "socketley.stream", "stream"), m_feed(std::make_unique<feed>(ctx, owner))
{
}

lua_stream_client::~lua_stream_client() = default;

void lua_stream_client::cancel()
{
    lua_request_client::cancel();
    m_feed->end_all();
}

void lua_stream_client::install(sol::state& lua, sol::table& sk)
{
    static constexpr function fns[] = {{"produce", tag_produce},
                                       {"read", tag_read},
                                       {"topics", tag_topics},
                                       {"commit", tag_commit},
                                       {"lag", tag_lag},
                                       {"produce_batch", tag_produce_batch},
                                       {"topic", tag_topic},
                                       {"create_topic", tag_create_topic},
                                       {"delete_topic", tag_delete_topic}};
    install_table(lua, sk, "stream", fns);
    lua_State* L = lua.lua_state();
    sol::table t = sk["stream"];
    t.push();
    lua_pushlightuserdata(L, this);
    lua_pushcclosure(L, &subscribe_thunk, 1);
    lua_setfield(L, -2, "subscribe");
    lua_pushlightuserdata(L, this);
    lua_pushcclosure(L, &unsubscribe_thunk, 1);
    lua_setfield(L, -2, "unsubscribe");
    lua_pushlightuserdata(L, this);
    lua_pushcclosure(L, &transform_thunk, 1);
    lua_setfield(L, -2, "transform");
    lua_pop(L, 1);
}

int lua_stream_client::subscribe_thunk(lua_State* L)
{
    auto* self = static_cast<lua_stream_client*>(lua_touserdata(L, lua_upvalueindex(1)));
    const auto refuse_with = [L](std::string why) {
        lua_pushnil(L);
        lua_pushlstring(L, why.data(), why.size());
        return 2;
    };
    if (!self)
        return 0;
    if (self->m_ctx.registrations_severed())
        return refuse_with("this runtime has been stopped, so it makes no more calls");
    std::string runtime, topic, group, from = "latest";
    uint32_t batch = 100;
    if (lua_gettop(L) != 4 || !bytes_at(L, 1, runtime) || runtime.empty() || !bytes_at(L, 2, topic) || topic.empty() ||
        (lua_type(L, 3) != LUA_TTABLE && lua_type(L, 3) != LUA_TNIL) || lua_type(L, 4) != LUA_TFUNCTION)
        return refuse_with(subscribe_usage);
    if (lua_type(L, 3) == LUA_TTABLE)
    {
        lua_getfield(L, 3, "group");
        if (lua_type(L, -1) != LUA_TNIL && (!bytes_at(L, -1, group) || group.empty() || group.size() > 255))
            return refuse_with("socketley.stream.subscribe: group= is a name of 1 to 255 bytes");
        lua_pop(L, 1);
        lua_getfield(L, 3, "from");
        int64_t ms = 0;
        if (lua_type(L, -1) == LUA_TSTRING)
        {
            bytes_at(L, -1, from);
            if (from != "latest" && from != "earliest")
                return refuse_with("socketley.stream.subscribe: from= is \"latest\", \"earliest\" or a time in ms");
        }
        else if (whole_at(L, -1, ms))
            from = "@" + std::to_string(ms);
        else if (lua_type(L, -1) != LUA_TNIL)
            return refuse_with("socketley.stream.subscribe: from= is \"latest\", \"earliest\" or a time in ms");
        lua_pop(L, 1);
        lua_getfield(L, 3, "batch");
        int64_t b = 0;
        if (whole_at(L, -1, b) && b >= 1 && b <= 10000)
            batch = static_cast<uint32_t>(b);
        else if (lua_type(L, -1) != LUA_TNIL)
            return refuse_with("socketley.stream.subscribe: batch= is a whole number from 1 to 10000");
        lua_pop(L, 1);
    }
    lua_pushvalue(L, 4);
    const int fn = luaL_ref(L, LUA_REGISTRYINDEX);
    std::string why;
    const int id = self->m_feed->start(std::move(runtime), std::move(topic), std::move(group), std::move(from), batch,
                                       fn, why);
    if (id == 0)
        return refuse_with(why);
    lua_pushinteger(L, id);
    return 1;
}

// A transform the stream's own script declares: kept in the registry under socketley_stream_transforms, a table of
// {from=, to=, group=, fn=}, which the stream's shards read each turn of their pump (stream_run::pump_transforms).
int lua_stream_client::transform_thunk(lua_State* L)
{
    auto* self = static_cast<lua_stream_client*>(lua_touserdata(L, lua_upvalueindex(1)));
    const auto refuse_with = [L](const char* why) {
        lua_pushnil(L);
        lua_pushstring(L, why);
        return 2;
    };
    if (!self || self->m_owner.get_type() != runtime_stream)
        return refuse_with("socketley.stream.transform runs in a stream's own script");
    if (lua_gettop(L) != 1 || lua_type(L, 1) != LUA_TTABLE)
        return refuse_with("usage: socketley.stream.transform{from=, to=, group=, fn=function(rec) ... end}");
    std::string from, to, group;
    lua_getfield(L, 1, "from");
    const bool has_from = bytes_at(L, -1, from) && !from.empty();
    lua_pop(L, 1);
    lua_getfield(L, 1, "to");
    if (lua_type(L, -1) != LUA_TNIL && !bytes_at(L, -1, to))
        to.clear();
    lua_pop(L, 1);
    lua_getfield(L, 1, "group");
    if (lua_type(L, -1) != LUA_TNIL)
        bytes_at(L, -1, group);
    lua_pop(L, 1);
    lua_getfield(L, 1, "fn");
    const bool has_fn = lua_type(L, -1) == LUA_TFUNCTION;
    lua_pop(L, 1);
    if (!has_from || !has_fn)
        return refuse_with("socketley.stream.transform: from= names the topic read and fn= the function");
    if (group.empty())
        group = from + "->" + (to.empty() ? std::string("*") : to);
    lua_getfield(L, LUA_REGISTRYINDEX, "socketley_stream_transforms");
    if (lua_type(L, -1) != LUA_TTABLE)
    {
        lua_pop(L, 1);
        lua_newtable(L);
        lua_pushvalue(L, -1);
        lua_setfield(L, LUA_REGISTRYINDEX, "socketley_stream_transforms");
    }
    const auto n = static_cast<int>(lua_objlen(L, -1)) + 1;
    lua_createtable(L, 0, 4);
    lua_pushlstring(L, from.data(), from.size());
    lua_setfield(L, -2, "from");
    lua_pushlstring(L, to.data(), to.size());
    lua_setfield(L, -2, "to");
    lua_pushlstring(L, group.data(), group.size());
    lua_setfield(L, -2, "group");
    lua_getfield(L, 1, "fn");
    lua_setfield(L, -2, "fn");
    lua_rawseti(L, -2, n);
    lua_pop(L, 1);
    lua_pushinteger(L, n);
    return 1;
}

int lua_stream_client::unsubscribe_thunk(lua_State* L)
{
    auto* self = static_cast<lua_stream_client*>(lua_touserdata(L, lua_upvalueindex(1)));
    int64_t id = 0;
    lua_pushboolean(L, self && whole_at(L, 1, id) && self->m_feed->stop(static_cast<int>(id)));
    return 1;
}

lua_stream_client::mode lua_stream_client::begin(lua_State* L, int t)
{
    namespace sm = socketley::stream;
    const int nargs = lua_gettop(L);
    const bool has_cb = nargs >= 1 && lua_type(L, nargs) == LUA_TFUNCTION;
    const int logical = has_cb ? nargs - 1 : nargs;
    std::string target;
    if (logical < 1 || lua_type(L, 1) != LUA_TSTRING || !bytes_at(L, 1, target) || target.empty())
        return refuse(usage_of(t));
    if (t == tag_commit)
    {
        std::string group, topic;
        int64_t part = 0, off = 0;
        if (logical != 5 || !bytes_at(L, 2, group) || group.empty() || group.size() > 255 || !bytes_at(L, 3, topic) ||
            !whole_at(L, 4, part) || part > UINT32_MAX || !whole_at(L, 5, off))
            return refuse(commit_usage);
        socketley::bytes::writer w(sm::command_prefix);
        w.u8(static_cast<uint8_t>(sm::verb::commit));
        w.bytes(group);
        w.bytes(topic);
        w.u32(static_cast<uint32_t>(part));
        w.u64(static_cast<uint64_t>(off));
        w.bytes("");
        return send(L, t, target, w.take());
    }
    if (t == tag_lag)
    {
        std::string group;
        if (logical > 2 || (logical == 2 && (!bytes_at(L, 2, group) || group.size() > 255)))
            return refuse(lag_usage);
        socketley::bytes::writer w(sm::command_prefix);
        w.u8(static_cast<uint8_t>(sm::verb::lag_all));
        w.bytes(group);
        return send(L, t, target, w.take());
    }
    if (t == tag_topics)
    {
        if (logical != 1)
            return refuse(topics_usage);
        return send(L, t, target, sm::command(sm::verb::topics));
    }
    if (t == tag_topic || t == tag_delete_topic)
    {
        std::string topic;
        if (logical != 2 || !bytes_at(L, 2, topic) || topic.empty())
            return refuse(usage_of(t));
        socketley::bytes::writer w(sm::command_prefix);
        w.u8(static_cast<uint8_t>(t == tag_topic ? sm::verb::topic_show : sm::verb::topic_delete));
        w.bytes(topic);
        return send(L, t, target, w.take());
    }
    if (t == tag_create_topic)
    {
        std::string topic, conf;
        int64_t parts = 0;
        if (logical < 2 || logical > 3 || !bytes_at(L, 2, topic) || topic.empty())
            return refuse(create_topic_usage);
        if (logical == 3)
        {
            if (lua_type(L, 3) != LUA_TTABLE)
                return refuse(create_topic_usage);
            lua_getfield(L, 3, "partitions");
            if (lua_type(L, -1) != LUA_TNIL && (!whole_at(L, -1, parts) || parts < 1 || parts > 10000))
                return refuse("socketley.stream.create_topic: partitions= is a whole number from 1 to 10000");
            lua_pop(L, 1);
            lua_getfield(L, 3, "config");
            if (lua_type(L, -1) == LUA_TTABLE)
            {
                lua_pushnil(L);
                while (lua_next(L, -2) != 0)
                {
                    std::string k, v;
                    if (lua_type(L, -2) == LUA_TSTRING && bytes_at(L, -1, v))
                    {
                        size_t n = 0;
                        const char* kp = lua_tolstring(L, -2, &n);
                        k.assign(kp, n);
                        if (k.find_first_of("=\n") == std::string::npos && v.find('\n') == std::string::npos)
                            conf += k + "=" + v + "\n";
                    }
                    lua_pop(L, 1);
                }
            }
            lua_pop(L, 1);
        }
        socketley::bytes::writer w(sm::command_prefix);
        w.u8(static_cast<uint8_t>(sm::verb::topic_create));
        w.bytes(topic);
        w.u32(static_cast<uint32_t>(parts));
        w.bytes(conf);
        return send(L, t, target, w.take());
    }
    if (t == tag_produce_batch)
    {
        std::string topic;
        if (logical != 3 || !bytes_at(L, 2, topic) || topic.empty() || lua_type(L, 3) != LUA_TTABLE)
            return refuse(produce_batch_usage);
        std::vector<sm::batch_record> records;
        const size_t n = lua_objlen(L, 3);
        if (n == 0 || n > 10000)
            return refuse("socketley.stream.produce_batch: from 1 to 10000 records at once");
        for (size_t i = 1; i <= n; ++i)
        {
            lua_rawgeti(L, 3, static_cast<int>(i));
            sm::batch_record rec;
            if (lua_type(L, -1) == LUA_TTABLE)
            {
                lua_getfield(L, -1, "value");
                rec.value_null = lua_type(L, -1) == LUA_TNIL;
                if (!rec.value_null && !bytes_at(L, -1, rec.value))
                {
                    lua_pop(L, 2);
                    return refuse(produce_batch_usage);
                }
                lua_pop(L, 1);
                lua_getfield(L, -1, "key");
                rec.key_null = !bytes_at(L, -1, rec.key);
                lua_pop(L, 1);
                lua_getfield(L, -1, "headers");
                const bool ok = header_lines(L, rec.headers);
                lua_pop(L, 1);
                if (!ok)
                {
                    lua_pop(L, 1);
                    return refuse("socketley.stream.produce_batch: a header's name holds no '=' and no line break, "
                                  "its value no line break");
                }
            }
            else if (!bytes_at(L, -1, rec.value))
            {
                lua_pop(L, 1);
                return refuse(produce_batch_usage);
            }
            lua_pop(L, 1);
            records.push_back(std::move(rec));
        }
        return send(L, t, target, sm::publish_batch_request(topic, records));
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
    if (t == tag_commit || t == tag_create_topic || t == tag_delete_topic)
    {
        lua_pushboolean(L, 1);
        return 1;
    }
    if (t == tag_produce_batch)
    {
        // A line a record, in order: "<partition> <offset>", or "error: ..." for one the stream did not take.
        lua_newtable(L);
        int i = 0;
        each_line(reply, [&](std::string_view line) {
            lua_createtable(L, 0, 2);
            long long p = 0, off = 0;
            if (line.starts_with("error: "))
            {
                lua_pushlstring(L, line.data() + 7, line.size() - 7);
                lua_setfield(L, -2, "error");
            }
            else if (std::sscanf(std::string(line).c_str(), "%lld %lld", &p, &off) == 2)
            {
                lua_pushinteger(L, static_cast<lua_Integer>(p));
                lua_setfield(L, -2, "partition");
                lua_pushnumber(L, static_cast<lua_Number>(off));
                lua_setfield(L, -2, "offset");
            }
            lua_rawseti(L, -2, ++i);
        });
        return 1;
    }
    if (t == tag_topic)
    {
        // "topic <name> id <id> partitions <n>", then "  k=v" settings and "  partition i leader s" lines.
        lua_newtable(L);
        lua_newtable(L);
        each_line(reply, [&](std::string_view line) {
            if (line.starts_with("topic "))
            {
                const size_t id = line.find(" id "), parts = line.find(" partitions ");
                if (id != std::string_view::npos && parts != std::string_view::npos)
                {
                    const std::string_view idv = line.substr(id + 4, parts - id - 4);
                    lua_pushlstring(L, idv.data(), idv.size());
                    lua_setfield(L, -3, "id");
                    int n = 0;
                    std::from_chars(line.data() + parts + 12, line.data() + line.size(), n);
                    lua_pushinteger(L, n);
                    lua_setfield(L, -3, "partitions");
                }
            }
            else if (line.starts_with("  ") && line.find('=') != std::string_view::npos &&
                     !line.starts_with("  partition ") && !line.starts_with("  source state"))
            {
                const size_t eq = line.find('=');
                lua_pushlstring(L, line.data() + 2, eq - 2);
                lua_pushlstring(L, line.data() + eq + 1, line.size() - eq - 1);
                lua_rawset(L, -3);
            }
        });
        lua_setfield(L, -2, "config");
        return 1;
    }
    if (t == tag_lag)
    {
        // "group\ttopic\tpartition\tcommitted\tend" a line, end -1 where no shard said it.
        lua_newtable(L);
        each_line(reply, [&](std::string_view line) {
            const auto f = fields(line);
            if (f.size() != 5)
                return;
            int64_t part = 0, committed = 0, end = -1;
            std::from_chars(f[2].data(), f[2].data() + f[2].size(), part);
            std::from_chars(f[3].data(), f[3].data() + f[3].size(), committed);
            std::from_chars(f[4].data(), f[4].data() + f[4].size(), end);
            for (const std::string_view k : {f[0], f[1]})
            {
                lua_pushlstring(L, k.data(), k.size());
                lua_rawget(L, -2);
                if (lua_type(L, -1) != LUA_TTABLE)
                {
                    lua_pop(L, 1);
                    lua_newtable(L);
                    lua_pushlstring(L, k.data(), k.size());
                    lua_pushvalue(L, -2);
                    lua_rawset(L, -4);
                }
            }
            lua_createtable(L, 0, 3);
            lua_pushnumber(L, static_cast<lua_Number>(committed));
            lua_setfield(L, -2, "committed");
            if (end >= 0)
            {
                lua_pushnumber(L, static_cast<lua_Number>(end));
                lua_setfield(L, -2, "end");
                lua_pushnumber(L, static_cast<lua_Number>(std::max<int64_t>(0, end - committed)));
                lua_setfield(L, -2, "lag");
            }
            lua_rawseti(L, -2, static_cast<int>(part));
            lua_pop(L, 2);
        });
        return 1;
    }
    uint32_t n = 0;
    uint64_t next = 0;
    lua_createtable(L, 0, 2);
    if (!push_records(L, reply, n, next))
    {
        lua_pop(L, 1);
        lua_pushnil(L);
        lua_pushstring(L, "the stream's answer does not read");
        return 2;
    }
    lua_setfield(L, -2, "records");
    lua_pushnumber(L, static_cast<lua_Number>(next));
    lua_setfield(L, -2, "next");
    return 1;
}

#endif // SOCKETLEY_NO_LUA
