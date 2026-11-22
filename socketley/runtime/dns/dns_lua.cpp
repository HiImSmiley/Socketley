// A dns runtime's script (--lua): on_query(q) before a client's question is answered, on_answer(q, a) after, each
// able to answer it, block it, refuse it or drop it in the runtime's place. Called only when the script defines them.
#include "dns_resolve.h"
#include "dns_instance.h"

#include "../../shared/dns/text.h"
#include "../../shared/dns/wire.h"

#ifndef SOCKETLEY_NO_LUA
#include "../../shared/lua/lua_context.h"
#include "../../shared/lua/lua_suspend.h"
#include "../../shared/util/logging.h"

#include <arpa/inet.h>
#endif

namespace socketley::dns
{

#ifndef SOCKETLEY_NO_LUA
namespace
{

sol::table question_table(sol::state& L, const query_view& q, const sockaddr_storage& peer, transport via)
{
    sol::table t = L.create_table(0, 7);
    t["name"] = name_text(q.name());
    t["type"] = type_text(q.qtype);
    t["class"] = q.qclass == 1 ? std::string("IN") : std::to_string(q.qclass);
    char client[INET6_ADDRSTRLEN] = "unix";
    if (peer.ss_family == AF_INET)
        ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(peer).sin_addr, client, sizeof client);
    else if (peer.ss_family == AF_INET6)
        ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6&>(peer).sin6_addr, client, sizeof client);
    t["client"] = std::string(client);
    t["proto"] = std::string(transport_name(via));
    t["do"] = q.do_bit;
    t["cd"] = q.cd;
    return t;
}

}   // namespace

// What a callback's table says, applied: an answer written, a block, a refusal, a drop; false for none of them.
struct lua_hooks
{
    static bool verdict(resolve_role& rr, const sol::table& t, const query_view& q, const uint8_t* query, uint8_t* out,
                        size_t cap, bool tcp, size_t& n, resolve_role::outcome& o, const char* hook);
};

bool lua_hooks::verdict(resolve_role& self, const sol::table& t, const query_view& q, const uint8_t* query,
                        uint8_t* out, size_t cap, bool tcp, size_t& n, resolve_role::outcome& o, const char* hook)
{
    using outcome = resolve_role::outcome;
    auto& m_how = self.m_how;
    auto& m_c = self.m_c;
    if (t.get_or("drop", false))
    {
        m_how = "dropped";
        o = outcome::dropped;
        n = 0;
        return true;
    }
    if (t.get_or("refuse", false))
    {
        m_how = "refused";
        n = self.local_answer(q, query, rcode::REFUSED, 0, nullptr, 0, 0, ede::prohibited, std::string("refused by ") + hook,
                         out, cap, tcp);
        o = outcome::answered;
        return true;
    }
    if (t.get_or("block", false))
    {
        ++m_c.blocked;
        m_how = "blocked";
        n = self.block_with(q, query, std::string("blocked by ") + hook, out, cap, tcp);
        o = outcome::answered;
        return true;
    }
    // on_query alone may send the question on: answered as an alias of another name, or asked of a forwarder.
    if (std::string_view(hook) == "on_query")
    {
        // Keyed by std::string: GCC 13 takes sol's char[8] getter for the char[5] ones below and warns of bounds.
        const auto to = t.get<sol::optional<std::string>>(std::string("rewrite"));
        const auto fwd = t.get<sol::optional<std::string>>(std::string("forward"));
        if (to || fwd)
        {
            resolve_role::script_route route;
            route.id = q.id;
            route.qname = std::string(q.name());
            if (to && !host_to_wire(*to, route.rewrite))
            {
                LOG_WARN(("dns " + std::string(self.m_owner.get_name()) + ": on_query's rewrite '" + *to +
                          "' is no name; the question is answered as without it").c_str());
                return false;
            }
            if (fwd)
            {
                std::vector<forward_rule> rules;
                std::string why;
                if (!parse_forward(*fwd, 53, rules, why) || rules.empty() || rules[0].to.empty())
                {
                    LOG_WARN(("dns " + std::string(self.m_owner.get_name()) + ": on_query's forward '" + *fwd +
                              "': " + why + "; the question is answered as without it").c_str());
                    return false;
                }
                route.forward = rules[0].to[0];
            }
            self.m_route = std::move(route);
            self.m_how = "script";
            o = outcome::miss;
            n = 0;
            return true;
        }
    }
    sol::optional<sol::table> answer = t["answer"];
    if (!answer)
        return false;
    std::memcpy(out, query, q.question_end);
    self.finish_header(q, out, rcode::NOERROR, false);
    size_t at = q.question_end;
    uint16_t count = 0;
    for (size_t i = 1;; ++i)
    {
        sol::optional<sol::table> r = (*answer)[i];
        if (!r)
            break;
        sol::optional<std::string> type_given = (*r)["type"];
        const uint16_t type = type_code(type_given ? *type_given : type_text(q.qtype));
        sol::optional<uint32_t> ttl_given = (*r)["ttl"];
        const uint32_t ttl = ttl_given ? *ttl_given : 60;
        sol::optional<std::string> data_given = (*r)["data"];
        const std::string data = data_given ? *data_given : std::string();
        std::string rd;
        if (type == type::A || type == type::AAAA)
        {
            uint8_t a[16];
            if (::inet_pton(type == type::A ? AF_INET : AF_INET6, data.c_str(), a) != 1)
                continue;
            rd.assign(reinterpret_cast<const char*>(a), type == type::A ? 4 : 16);
        }
        else if (type == type::TXT)
            for (size_t p = 0; p < data.size() || p == 0; p += 255)
            {
                const std::string_view part = std::string_view(data).substr(p, 255);
                rd += static_cast<char>(part.size());
                rd.append(part);
                if (data.empty())
                    break;
            }
        else if (type == type::CNAME || type == type::PTR || type == type::NS)
        {
            std::string w;
            const std::string text = data.empty() || data.back() == '.' ? data : data + ".";
            if (!name_from_text(text, {}, w))
                continue;
            rd = w;
        }
        else
            continue;   // a type a script cannot write here
        if (at + 12 + rd.size() > cap)
            break;
        wr16(out + at, 0xC00C);
        wr16(out + at + 2, type);
        wr16(out + at + 4, rclass::IN);
        wr32(out + at + 6, ttl);
        wr16(out + at + 10, static_cast<uint16_t>(rd.size()));
        std::memcpy(out + at + 12, rd.data(), rd.size());
        at += 12 + rd.size();
        ++count;
    }
    wr16(out + 6, count);
    wr16(out + 8, 0);
    m_how = "script";
    n = self.finish_answer(q, out, at, cap, tcp, ede::none, {});
    o = outcome::answered;
    return true;
}

bool resolve_role::lua_on_query(const query_view& q, const sockaddr_storage& peer, const uint8_t* query, uint8_t* out,
                                size_t cap, bool tcp, size_t& n, outcome& o)
{
    lua_context* lua = m_owner.lua();
    if (!lua)
        return false;
    sol::state& L = lua->state();
    sol::protected_function f = L["on_query"];
    if (!f.valid())
        return false;
    ++m_c.lua_calls;
    // On a coroutine, so an on_query that waits on socketley.dns.resolve or socketley.http lets the runtime go on
    // answering; what it returns comes to `w`, now or when it resumes. A raise or a timeout is the suspender's to say.
    auto w = std::make_shared<script_wait>();
    auto& sus = lua->suspender();
    sus.set_next_result([w](lua_State* th, int count, const char* error) {
        w->done = true;
        if (!error && th && count >= 1 && lua_type(th, 1) == LUA_TTABLE)
        {
            w->result = std::make_shared<sol::table>(th, 1);
            w->has = true;
        }
        if (w->then)
            w->then(w);
    });
    lua_suspender::id_t id = 0;
    const auto ran = sus.start(f, "on_query", lua->callback_timeout_ms(), id, question_table(L, q, peer, m_via));
    if (ran == lua_suspender::outcome::suspended)
    {
        m_script_wait = script_pending{q.id, std::string(q.name()), w};
        m_how = "script";
        o = outcome::miss;
        n = 0;
        return true;
    }
    if (!w->has)
        return false;
    return lua_hooks::verdict(*this, *std::static_pointer_cast<sol::table>(w->result), q, query, out, cap, tcp, n, o,
                              "on_query");
}

void resolve_role::script_resumed(script_wait& w, const std::string& whole, const sockaddr_storage& peer,
                                  transport via, later_fn later, const std::string& device)
{
    query_view q;
    const auto* msg = reinterpret_cast<const uint8_t*>(whole.data());
    if (read_query(msg, whole.size(), q) != query_verdict::ok)
        return later(nullptr, 0);
    set_client(peer, device);
    m_via = via;
    const bool tcp = is_stream(via);
    std::vector<uint8_t> buf(tcp ? max_message : 4096);
    size_t n = 0;
    outcome o = outcome::miss;
    if (w.has && lua_hooks::verdict(*this, *std::static_pointer_cast<sol::table>(w.result), q, msg, buf.data(),
                                    buf.size(), tcp, n, o, "on_query"))
    {
        if (o == outcome::answered)
        {
            if (m_log && n >= 4)
                log_line(q, peer, via, buf[3] & 0x0F, m_how, 0);
            return later(buf.data(), n);
        }
        if (o == outcome::dropped)
            return later(nullptr, 0);
    }
    // No verdict, or one that sends the question on (m_route): resolved as any other.
    resolve(msg, whole.size(), peer, via, std::move(later), device);
}

void resolve_role::lua_on_answer(const query_view& q, const sockaddr_storage& peer, const uint8_t* query, uint8_t* out,
                                 size_t cap, bool tcp, size_t& n, outcome& o, const char* how, int64_t ms)
{
    lua_context* lua = m_owner.lua();
    if (!lua || n < header_len)
        return;
    sol::state& L = lua->state();
    sol::protected_function f = L["on_answer"];
    if (!f.valid())
        return;
    ++m_c.lua_calls;
    static constexpr const char* rcodes[16] = {"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "6",
                                               "7", "8", "9", "10", "11", "12", "13", "14", "15"};
    sol::table a = L.create_table(0, 5);
    a["rcode"] = std::string(rcodes[out[3] & 15]);
    a["secure"] = (out[3] & 0x20) != 0;
    const std::string_view h = how;
    a["source"] = std::string(h == "hit" ? "cache" : h == "miss" ? "upstream" : h);
    a["ms"] = ms;
    sol::table recs = L.create_table();
    record_reader rr(out, n);
    record_view rv;
    int i = 1;
    while (rr.ok() && rr.next(rv) && rv.section == 0)
    {
        sol::table one = L.create_table(0, 4);
        one["name"] = name_text(rv.owner_name());
        one["type"] = type_text(rv.type);
        one["ttl"] = rv.ttl;
        const uint8_t* rd = rr.rdata(rv);
        if ((rv.type == type::A && rv.rdlen == 4) || (rv.type == type::AAAA && rv.rdlen == 16))
        {
            char text[INET6_ADDRSTRLEN] = "";
            ::inet_ntop(rv.type == type::A ? AF_INET : AF_INET6, rd, text, sizeof text);
            one["data"] = std::string(text);
        }
        else if (rv.type == type::CNAME || rv.type == type::PTR || rv.type == type::NS)
            one["data"] = rr.name_text(rv.rdata_at);
        else if (rv.type == type::TXT)
            one["data"] = character_strings(rd, rv.rdlen);
        recs[i++] = one;
    }
    a["records"] = recs;
    const sol::protected_function_result r = f(question_table(L, q, peer, m_via), a);
    if (lua_diag::raised(r, m_owner.get_name(), "on_answer", "; the answer goes as it was"))
        return;
    if (r.get_type() == sol::type::table)
        lua_hooks::verdict(*this, r.get<sol::table>(), q, query, out, cap, tcp, n, o, "on_answer");
}

#endif   // SOCKETLEY_NO_LUA

}   // namespace socketley::dns
