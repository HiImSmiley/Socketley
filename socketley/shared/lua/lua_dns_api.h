#pragma once
// socketley.dns: names asked from any runtime's script, of the resolver every process of this daemon asks (the
// daemon.resolver's mailbox, else /etc/resolv.conf's servers).
//   resolve(name, type [, fn]) -> records, rcode, secure
//     records: {{name=, type=, ttl=, data=}, ...}; rcode: "NOERROR", "NXDOMAIN" or "SERVFAIL"; secure: whether DNSSEC
//     validated the answer (MX, TXT and TLSA, through a validating resolver of this machine)
// In a callback that may wait the callback waits and the loop does not; with fn the call returns at once and fn is
// called with the three when the answer comes; at a script's top level it is answered there and then.
#ifndef SOCKETLEY_NO_LUA

#include <cstdint>
#include <string>
#include <vector>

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

#endif // SOCKETLEY_NO_LUA
