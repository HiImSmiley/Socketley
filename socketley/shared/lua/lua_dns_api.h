#pragma once
// socketley.dns: names asked from any runtime's script, of the resolver every process of this daemon asks (the
// daemon.resolver's mailbox, else /etc/resolv.conf's servers).
//   resolve(name, type [, fn]) -> records, rcode, secure
//     records: {{name=, type=, ttl=, data=}, ...}; rcode: "NOERROR", "NXDOMAIN" or "SERVFAIL"; secure: whether DNSSEC
//     validated the answer (MX, TXT and TLSA, through a validating resolver of this machine)
// In a callback that may wait the callback waits and the loop does not; with fn the call returns at once and fn is
// called with the three when the answer comes; at a script's top level it is answered there and then.
//
// And a resolving dns runtime's verbs, from any runtime's script, as `socketley <dns> <verb>` runs them (on the shard
// of it the request reaches; the policy is every shard's within a second, a flush that shard's cache):
//   block(rt, name [, {for=, group=, remove=}]), allow(rt, name [, {...}]) -> true | nil, why
//   record(rt, name, type, value [, {ttl=, clients=}]) -> true | nil, why
//   flush(rt [, name]) -> true | nil, why
//   device(rt, name [, {group=}]) -> {id=, dot=, doh=} | nil, why
//   top(rt [, {blocked=, clients=, count=}]) -> {{name=, count=}, ...} | nil, why
// each with a callback last as socketley.db's are, or waiting where a callback may.
#ifndef SOCKETLEY_NO_LUA

#include <cstdint>
#include <string>
#include <vector>

#include "lua_request_client.h"

class lua_context;
class lua_lane;
class runtime_instance;
struct lua_State;


class lua_dns_client
{
public:
    lua_dns_client(lua_context& ctx, runtime_instance& owner);
    ~lua_dns_client();
    lua_dns_client(const lua_dns_client&) = delete;
    lua_dns_client& operator=(const lua_dns_client&) = delete;

    // Adds `dns` to the `socketley` table at the top of the stack's table `sk`.
    void install(lua_State* L, int sk_index);
    // Every question under way let go unanswered: the runtime is stopping.
    void cancel();

    struct record
    {
        std::string name, type, data;
        uint32_t ttl{0};
    };
    struct answer
    {
        std::vector<record> records;
        std::string rcode{"SERVFAIL"};
        bool secure{false};
    };
    // `name` of `type` asked of this process's resolver, waiting at most `deadline_ms`; on the calling thread.
    static answer ask(const std::string& name, uint16_t type, int64_t deadline_ms);

private:
    static int resolve_thunk(lua_State* L);
    int resolve(lua_State* L);

    lua_context&      m_ctx;
    runtime_instance& m_owner;
    lua_lane*         m_lane{nullptr};
};

class lua_dns_verbs : public lua_request_client
{
public:
    lua_dns_verbs(lua_context& ctx, runtime_instance& owner);

    // Adds the verbs to socketley.dns, which lua_dns_client made.
    void install(sol::state& lua, sol::table& sk);

private:
    mode        begin(lua_State* L, int tag) override;
    int         push_values(lua_State* L, int tag, request_status st, std::string_view reply) override;
    std::string waits_name(int) const override { return "socketley.dns"; }
};

#endif // SOCKETLEY_NO_LUA
