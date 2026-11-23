#ifndef SOCKETLEY_NO_LUA
#include "lua_dns_api.h"

#include <algorithm>
#include <charconv>
#include <map>

#include <arpa/inet.h>
#include <chrono>
#include <iostream>
#include <memory>
#include <thread>

#include "lua_context.h"
#include "lua_lane.h"
#include "lua_suspend.h"
#include "../dns/wire.h"
#include "../ipc/worker_protocol.h"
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

// An address question's answer: its addresses as text, each with the answer's TTL.
static lua_dns_client::answer addresses_answer(const std::string& name, const std::string& type_text,
                                               const std::vector<socketley::endpoint>& eps, uint32_t ttl)
{
    lua_dns_client::answer a;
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
    // The client answers when asked again, so it is asked until it has an answer or the time is up: soon at first,
    // as the mailbox answers a cached name in microseconds, and no more often than every 2 ms once it takes longer.
    auto pause = std::chrono::microseconds(50);
    const auto wait = [&pause] {
        std::this_thread::sleep_for(pause);
        pause = std::min<std::chrono::microseconds>(pause * 2, std::chrono::milliseconds(2));
    };
    while (std::chrono::steady_clock::now() < until)
    {
        if (type == 1 || type == 28)
        {
            std::vector<socketley::endpoint> eps;
            uint32_t ttl = 0;
            const auto st = dc.ask(name, type == 1 ? AF_INET : AF_INET6, eps, &ttl);
            if (st == socketley::dns_client::state::pending)
            {
                wait();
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
                        wait();
                }
                if (s2 == socketley::dns_client::state::ready)
                    a.rcode = nx ? "NXDOMAIN" : "NOERROR";
                return a;
            }
            return addresses_answer(name, type_text, eps, ttl);
        }
        std::vector<socketley::dns_client::record> rr;
        bool nx = false, secure = false;
        const auto st = dc.ask_records(name, type, rr, nx, &secure);
        if (st == socketley::dns_client::state::pending)
        {
            wait();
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
    // An address daemon.resolver has cached, read in place on this thread: answered here and now, without the lane's
    // thread and a resume (a lookup cost 2 ms of sleep and two thread hand-offs for an answer here all along).
    if (!with_fn && (type == 1 || type == 28))
    {
        std::vector<socketley::endpoint> eps;
        uint32_t ttl = 0;
        if (socketley::dns_client::here().known(name, type == 1 ? AF_INET : AF_INET6, eps, &ttl) ==
            socketley::dns_client::state::ready)
            return push_answer(L, addresses_answer(name, type == 1 ? "A" : "AAAA", eps, ttl));
    }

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

// ─── a resolver's verbs from another runtime ────────────────────────────────

namespace
{

enum verb_tag : int { v_block, v_allow, v_record, v_flush, v_device, v_top, v_stats };

constexpr const char* verb_usage[] = {
    "usage: socketley.dns.block(runtime, name [, {for=, group=, remove=}] [, callback])",
    "usage: socketley.dns.allow(runtime, name [, {for=, group=, remove=}] [, callback])",
    "usage: socketley.dns.record(runtime, name, type, value [, {ttl=, clients=}] [, callback])",
    "usage: socketley.dns.flush(runtime [, name] [, callback])",
    "usage: socketley.dns.device(runtime, name [, {group=}] [, callback])",
    "usage: socketley.dns.top(runtime [, {blocked=, clients=, count=}] [, callback])",
    "usage: socketley.dns.stats(runtime [, callback])"};

// The string or number of option `name` of the table at `t`, false for one of another type.
bool opt_text(lua_State* L, int t, const char* name, std::string& out)
{
    if (t == 0)
        return true;
    lua_getfield(L, t, name);
    const int type = lua_type(L, -1);
    const bool ok = type == LUA_TNIL || type == LUA_TSTRING || type == LUA_TNUMBER;
    if (type == LUA_TSTRING || type == LUA_TNUMBER)
    {
        size_t n = 0;
        const char* p = lua_tolstring(L, -1, &n);
        out.assign(p, n);
    }
    lua_pop(L, 1);
    return ok && out.find('\0') == std::string::npos;
}

bool opt_flag(lua_State* L, int t, const char* name)
{
    if (t == 0)
        return false;
    lua_getfield(L, t, name);
    const bool on = lua_toboolean(L, -1) != 0;
    lua_pop(L, 1);
    return on;
}

}   // namespace

lua_dns_verbs::lua_dns_verbs(lua_context& ctx, runtime_instance& owner)
    : lua_request_client(ctx, owner, "socketley.dns", "dns")
{
}

void lua_dns_verbs::install(sol::state& lua, sol::table& sk)
{
    static constexpr function fns[] = {{"block", v_block},   {"allow", v_allow},   {"record", v_record},
                                       {"flush", v_flush},   {"device", v_device}, {"top", v_top},
                                       {"stats", v_stats}};
    install_table(lua, sk, "dns", fns);
}

lua_dns_verbs::mode lua_dns_verbs::begin(lua_State* L, int tag)
{
    const int nargs = lua_gettop(L);
    const bool has_cb = nargs >= 1 && lua_type(L, nargs) == LUA_TFUNCTION;
    int logical = has_cb ? nargs - 1 : nargs;
    // A nil where the options go is no options, as `cond and {...} or nil` gives.
    while (logical > 1 && lua_isnil(L, logical))
        --logical;
    const char* usage = verb_usage[tag];
    if (logical < 1 || lua_type(L, 1) != LUA_TSTRING)
        return refuse(usage);
    const std::string target = lua_tostring(L, 1);
    // The words a string argument at `i` adds, false for an argument of another type.
    std::vector<std::string> words;
    const auto word = [&](int i) {
        if (i > logical || lua_type(L, i) != LUA_TSTRING)
            return false;
        size_t n = 0;
        const char* p = lua_tolstring(L, i, &n);
        words.emplace_back(p, n);
        return words.back().find('\0') == std::string::npos && !words.back().empty();
    };
    const auto options_at = [&](int i) { return i <= logical && lua_type(L, i) == LUA_TTABLE ? i : 0; };
    switch (tag)
    {
        case v_block:
        case v_allow:
        {
            const int o = options_at(3);
            if (logical > (o ? 3 : 2))
                return refuse(usage);
            std::string name, dur, group;
            words.emplace_back(tag == v_block ? "block" : "allow");
            if (!word(2) || !opt_text(L, o, "for", dur) || !opt_text(L, o, "group", group))
                return refuse(usage);
            name = words.back();
            words.pop_back();
            if (opt_flag(L, o, "remove"))
                words.emplace_back("--remove");
            words.push_back(name);
            if (!dur.empty())
                words.insert(words.end(), {"--for", dur});
            if (!group.empty())
                words.insert(words.end(), {"--group", group});
            break;
        }
        case v_record:
        {
            const int o = options_at(5);
            if (logical > (o ? 5 : 4))
                return refuse(usage);
            words = {"record", "add"};
            std::string ttl, clients;
            if (!word(2) || !word(3) || !word(4) || !opt_text(L, o, "ttl", ttl) || !opt_text(L, o, "clients", clients))
                return refuse(usage);
            if (!ttl.empty())
                words.insert(words.end(), {"--ttl", ttl});
            if (!clients.empty())
                words.insert(words.end(), {"--clients", clients});
            break;
        }
        case v_stats:
            words = {"stats"};
            if (logical > 1)
                return refuse(usage);
            break;
        case v_flush:
            words = {"flush"};
            if (logical > 2 || (logical == 2 && !word(2)))
                return refuse(usage);
            break;
        case v_device:
        {
            const int o = options_at(3);
            words = {"device", "add"};
            std::string group;
            if (logical > (o ? 3 : 2) || !word(2) || !opt_text(L, o, "group", group))
                return refuse(usage);
            if (!group.empty())
                words.insert(words.end(), {"--group", group});
            break;
        }
        default:
        {
            const int o = options_at(2);
            words = {"top"};
            std::string count;
            if (logical > (o ? 2 : 1) || !opt_text(L, o, "count", count))
                return refuse(usage);
            if (opt_flag(L, o, "blocked"))
                words.emplace_back("--blocked");
            if (opt_flag(L, o, "clients"))
                words.emplace_back("--clients");
            if (!count.empty())
                words.insert(words.end(), {"--count", count});
            break;
        }
    }
    worker_proto::verb_call call;
    call.words = std::move(words);
    return send(L, tag, target, worker_proto::encode_verb(call));
}

int lua_dns_verbs::push_values(lua_State* L, int tag, request_status st, std::string_view reply)
{
    if (st != request_status::ok)
    {
        lua_pushnil(L);
        lua_pushstring(L, st == request_status::no_target ? "no runtime of that name answers socketley.dns"
                                                         : request_status_text(st));
        return 2;
    }
    if (reply.starts_with("error"))
    {
        reply.remove_prefix(reply.starts_with("error: ") ? 7 : 5);
        // The usage line the CLI is given after a refusal is the CLI's.
        reply = reply.substr(0, reply.find('\n'));
        lua_pushnil(L);
        lua_pushlstring(L, reply.data(), reply.size());
        return 2;
    }
    // Lines of `key<TAB>value`, the key the first word.
    const auto lines = [&](auto&& each) {
        for (std::string_view rest = reply; !rest.empty();)
        {
            const size_t nl = rest.find('\n');
            const std::string_view l = rest.substr(0, nl);
            rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
            const size_t tab = l.find('\t');
            if (tab != std::string_view::npos)
                each(l.substr(0, tab), l.substr(tab + 1));
        }
    };
    // The runtime's figures, each shard's added up: { resolver_queries=, cache_hits=, blocked=, ... }.
    if (tag == v_stats)
    {
        std::map<std::string, double> sums;
        for (std::string_view rest = reply; !rest.empty();)
        {
            const size_t nl = rest.find('\n');
            const std::string_view l = rest.substr(0, nl);
            rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
            const size_t colon = l.find(':');
            if (colon == std::string_view::npos || l.substr(colon + 1).find(' ') != std::string_view::npos)
                continue;   // a histogram or a top line, not one figure
            double v = 0;
            const std::string_view num = l.substr(colon + 1);
            const auto r = std::from_chars(num.data(), num.data() + num.size(), v);
            if (r.ec == std::errc{} && r.ptr == num.data() + num.size())
                sums[std::string(l.substr(0, colon))] += v;
        }
        lua_createtable(L, 0, static_cast<int>(sums.size()));
        for (const auto& [k, v] : sums)
        {
            lua_pushnumber(L, v);
            lua_setfield(L, -2, k.c_str());
        }
        return 1;
    }
    if (tag == v_device)
    {
        lua_createtable(L, 0, 3);
        lines([&](std::string_view k, std::string_view v) {
            const char* key = k == "id" ? "id" : k == "DoT" ? "dot" : k == "DoH" ? "doh" : nullptr;
            if (!key)
                return;
            lua_pushlstring(L, v.data(), v.size());
            lua_setfield(L, -2, key);
        });
        return 1;
    }
    if (tag == v_top)
    {
        lua_newtable(L);
        int i = 0;
        lines([&](std::string_view count, std::string_view name) {
            lua_createtable(L, 0, 2);
            lua_pushlstring(L, name.data(), name.size());
            lua_setfield(L, -2, "name");
            lua_pushnumber(L, static_cast<lua_Number>(std::strtoull(std::string(count).c_str(), nullptr, 10)));
            lua_setfield(L, -2, "count");
            lua_rawseti(L, -2, ++i);
        });
        return 1;
    }
    lua_pushboolean(L, 1);
    return 1;
}

#endif // SOCKETLEY_NO_LUA
