#ifndef SOCKETLEY_NO_LUA
#include "lua_dns_api.h"

#include <arpa/inet.h>
#include <chrono>
#include <iostream>
#include <memory>
#include <thread>

#include "lua_context.h"
#include "lua_lane.h"
#include "lua_suspend.h"
#include "../dns/wire.h"
#include "../net/dns_client.h"
#include "../runtime/runtime_instance.h"

namespace
{

// How long a question may take before it is answered SERVFAIL: a resolver's own budget, and a little.
constexpr int64_t deadline_ms = 11000;

struct type_name
{
    const char* name;
    uint16_t code;
};
constexpr type_name types[] = {{"A", 1}, {"AAAA", 28}, {"MX", 15}, {"TXT", 16}, {"PTR", 12}, {"TLSA", 52}};

int push_answer(lua_State* L, const lua_dns_client::answer& a)
{
    lua_createtable(L, static_cast<int>(a.records.size()), 0);
    int i = 1;
    for (const auto& r : a.records)
    {
        lua_createtable(L, 0, 4);
        lua_pushlstring(L, r.name.data(), r.name.size());
        lua_setfield(L, -2, "name");
        lua_pushlstring(L, r.type.data(), r.type.size());
        lua_setfield(L, -2, "type");
        lua_pushinteger(L, r.ttl);
        lua_setfield(L, -2, "ttl");
        lua_pushlstring(L, r.data.data(), r.data.size());
        lua_setfield(L, -2, "data");
        lua_rawseti(L, -2, i++);
    }
    lua_pushlstring(L, a.rcode.data(), a.rcode.size());
    lua_pushboolean(L, a.secure);
    return 3;
}

std::string hex(std::string_view b)
{
    static constexpr char d[] = "0123456789abcdef";
    std::string out;
    for (unsigned char c : b)
    {
        out += d[c >> 4];
        out += d[c & 15];
    }
    return out;
}

}   // namespace

lua_dns_client::lua_dns_client(lua_context& ctx, runtime_instance& owner) : m_ctx(ctx), m_owner(owner) {}

lua_dns_client::~lua_dns_client()
{
    if (m_lane)
        m_lane->retire();
}

void lua_dns_client::install(lua_State* L, int sk_index)
{
    sk_index = lua_absindex(L, sk_index);
    lua_createtable(L, 0, 1);
    lua_pushlightuserdata(L, this);
    lua_pushcclosure(L, &resolve_thunk, 1);
    lua_setfield(L, -2, "resolve");
    lua_setfield(L, sk_index, "dns");
}

void lua_dns_client::cancel()
{
    if (m_lane)
        m_lane->cancel();
}

int lua_dns_client::resolve_thunk(lua_State* L)
{
    auto* c = static_cast<lua_dns_client*>(lua_touserdata(L, lua_upvalueindex(1)));
    return c ? c->resolve(L) : 0;
}

lua_dns_client::answer lua_dns_client::ask(const std::string& name, uint16_t type, int64_t deadline)
{
    answer a;
    auto& dc = socketley::dns_client::here();
    const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(deadline);
    const std::string type_text = [&] {
        for (const auto& t : types)
            if (t.code == type)
                return std::string(t.name);
        return std::string("TYPE") + std::to_string(type);
    }();
    // The client answers when asked again, so it is asked until it has an answer or the time is up.
    while (std::chrono::steady_clock::now() < until)
    {
        if (type == 1 || type == 28)
        {
            std::vector<socketley::endpoint> eps;
            uint32_t ttl = 0;
            const auto st = dc.ask(name, type == 1 ? AF_INET : AF_INET6, eps, &ttl);
            if (st == socketley::dns_client::state::pending)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                continue;
            }
            // For an address, a name that is not there is "unsure" (an NSS module might know it): the record form
            // of the question tells NXDOMAIN from a server that did not answer.
            if (st == socketley::dns_client::state::unsure)
            {
                std::vector<socketley::dns_client::record> rr;
                bool nx = false;
                auto s2 = socketley::dns_client::state::pending;
                while (s2 == socketley::dns_client::state::pending && std::chrono::steady_clock::now() < until)
                {
                    s2 = dc.ask_records(name, type, rr, nx);
                    if (s2 == socketley::dns_client::state::pending)
                        std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
                if (s2 == socketley::dns_client::state::ready)
                    a.rcode = nx ? "NXDOMAIN" : "NOERROR";
                return a;
            }
            a.rcode = "NOERROR";
            for (const auto& e : eps)
            {
                char text[INET6_ADDRSTRLEN] = "";
                if (e.addr.ss_family == AF_INET)
                    ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(e.addr).sin_addr, text, sizeof text);
                else
                    ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6&>(e.addr).sin6_addr, text, sizeof text);
                a.records.push_back({name, type_text, text, ttl});
            }
            return a;
        }
        std::vector<socketley::dns_client::record> rr;
        bool nx = false, secure = false;
        const auto st = dc.ask_records(name, type, rr, nx, &secure);
        if (st == socketley::dns_client::state::pending)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
            continue;
        }
        if (st == socketley::dns_client::state::unsure)
            return a;
        a.rcode = nx ? "NXDOMAIN" : "NOERROR";
        a.secure = secure;
        for (auto& r : rr)
        {
            std::string data = type == 15 ? std::to_string(r.pref) + " " + r.text : type == 52 ? hex(r.text) : r.text;
            a.records.push_back({name, type_text, std::move(data), r.ttl});
        }
        return a;
    }
    return a;
}

int lua_dns_client::resolve(lua_State* L)
{
    size_t n = 0;
    const char* raw = luaL_checklstring(L, 1, &n);
    std::string name(raw, n);
    if (!name.empty() && name.back() != '.')
        name += '.';
    const char* type_arg = luaL_optstring(L, 2, "A");
    uint16_t type = 0;
    for (const auto& t : types)
        if (std::string_view(type_arg) == t.name)
            type = t.code;
    if (type == 0)
        return luaL_error(L, "socketley.dns.resolve: type '%s' is not one of A, AAAA, MX, TXT, PTR, TLSA", type_arg);
    const bool with_fn = lua_type(L, 3) == LUA_TFUNCTION;

    event_loop* loop = m_owner.get_event_loop();
    if (loop && !m_lane && !m_ctx.registrations_severed())
        m_lane = new lua_lane(*loop, "lua dns");
    if (with_fn && m_lane && m_lane->takes())
    {
        // Called back with the answer; the call returns at once.
        lua_pushvalue(L, 3);
        const int ref = luaL_ref(L, LUA_REGISTRYINDEX);
        auto out = std::make_shared<answer>();
        lua_context* ctx = &m_ctx;
        m_lane->submit([out, name, type] { *out = ask(name, type, deadline_ms); },
                       [ctx, ref, out] {
                           lua_State* S = ctx->state().lua_state();
                           lua_rawgeti(S, LUA_REGISTRYINDEX, ref);
                           luaL_unref(S, LUA_REGISTRYINDEX, ref);
                           const int args = push_answer(S, *out);
                           if (lua_pcall(S, args, 0, 0) != LUA_OK)
                           {
                               std::cerr << "socketley.dns.resolve: the callback raised: " << lua_tostring(S, -1) << "\n";
                               lua_pop(S, 1);
                           }
                       });
        return 0;
    }
    lua_suspender::id_t id = 0;
    if (m_lane && m_lane->takes())
        id = m_ctx.suspender().enrol_await(L);
    if (id == 0)
        // A script's top level, or no thread to wait on: answered here, holding the loop for as long as it takes.
        return push_answer(L, ask(name, type, deadline_ms));
    uint64_t held = 0;
    m_owner.hold_answering_connection(held);
    lua_suspender& sus = m_ctx.suspender();
    sus.note_await(id, static_cast<uint32_t>(deadline_ms + 1000), held);
    const uint32_t seq = sus.await_seq(id);
    auto out = std::make_shared<answer>();
    lua_suspender* sp = &sus;
    m_lane->submit([out, name, type] { *out = ask(name, type, deadline_ms); },
                   [sp, id, seq, out] { sp->settle_with(id, [&](lua_State* th) { return push_answer(th, *out); }, seq); });
    return lua_yield(L, 0);
}

#endif // SOCKETLEY_NO_LUA
