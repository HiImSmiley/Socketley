// SYNC and PSYNC: a link that follows this cache as a Redis replica gets the dataset as an RDB file and then every
// write's effect as Redis propagates it -- the relative deadlines made absolute, the blocking and random commands
// replaced by what they did, and the effects of one transaction or script inside MULTI and EXEC.
#include "cache_instance.h"
#include "cache_ext.h"
#include "cache_ext_impl.h"
#include "cache_ext_state.h"
#include "cache_store.h"

#include <algorithm>
#include <charconv>
#include <climits>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/util/logging.h"

namespace
{

// One value of a reply, as far as the effects need to read one back: its type byte, its text and its elements.
struct rnode
{
    char t{0};
    std::string s;
    std::vector<rnode> k;
};

bool read_line(std::string_view b, size_t& i, std::string_view& line)
{
    const size_t e = b.find("\r\n", i);
    if (e == std::string_view::npos) return false;
    line = b.substr(i, e - i);
    i = e + 2;
    return true;
}

bool read_reply(std::string_view b, size_t& i, rnode& n, int depth = 0)
{
    if (i >= b.size() || depth > 8) return false;
    n.t = b[i++];
    std::string_view line;
    if (!read_line(b, i, line)) return false;
    long long len = 0;
    switch (n.t)
    {
    case '$':
    case '=':
    case '!':
        if (std::from_chars(line.data(), line.data() + line.size(), len).ec != std::errc()) return false;
        // A null bulk reads as RESP3's null, so an empty string stays apart from it.
        if (len < 0)
        {
            n.t = '_';
            return true;
        }
        if (i + static_cast<size_t>(len) + 2 > b.size()) return false;
        n.s.assign(b.substr(i, static_cast<size_t>(len)));
        i += static_cast<size_t>(len) + 2;
        return true;
    case '*':
    case '~':
    case '>':
    case '%':
    {
        if (std::from_chars(line.data(), line.data() + line.size(), len).ec != std::errc()) return false;
        if (len < 0) return true;
        const size_t want = static_cast<size_t>(len) * (n.t == '%' ? 2 : 1);
        n.k.resize(want);
        for (auto& c : n.k)
            if (!read_reply(b, i, c, depth + 1)) return false;
        return true;
    }
    default:
        n.s.assign(line);
        return true;
    }
}

void encode(std::string& o, const std::vector<std::string>& a)
{
    o.push_back('*');
    o.append(std::to_string(a.size()));
    o.append("\r\n");
    for (const auto& s : a)
    {
        o.push_back('$');
        o.append(std::to_string(s.size()));
        o.append("\r\n");
        o.append(s);
        o.append("\r\n");
    }
}

bool has_opt(const std::vector<std::string>& a, size_t from, std::string_view lower_name)
{
    for (size_t i = from; i < a.size(); ++i)
        if (ieq(a[i], lower_name)) return true;
    return false;
}

// The index of the count after a FIELDS or MEMBERS token at or past `from`, 0 when there is none.
size_t names_at(const std::vector<std::string>& a, size_t from)
{
    for (size_t i = from; i + 1 < a.size(); ++i)
        if (ieq(a[i], "fields") || ieq(a[i], "members")) return i + 1;
    return 0;
}

bool time_opt(std::string_view o)
{
    return ieq(o, "ex") || ieq(o, "px") || ieq(o, "exat") || ieq(o, "pxat");
}

// Where an XADD or XTRIM keeps its trim's '~' (0 when the trim is exact or absent), its threshold and XADD's ID.
struct xtrim_at
{
    size_t approx = 0, arg = 0, id = 0;
    bool minid = false, idmp = false;
};

xtrim_at xtrim_args(const std::vector<std::string>& a, bool add)
{
    xtrim_at p;
    for (size_t i = 2; i < a.size(); ++i)
    {
        const std::string& o = a[i];
        if (ieq(o, "maxlen") || ieq(o, "minid"))
        {
            p.minid = ieq(o, "minid");
            if (i + 1 < a.size() && (a[i + 1] == "~" || a[i + 1] == "="))
            {
                if (a[i + 1] == "~") p.approx = i + 1;
                ++i;
            }
            p.arg = ++i;
        }
        else if (ieq(o, "limit")) ++i;
        else if (add && ieq(o, "idmpauto")) { p.idmp = true; ++i; }
        else if (add && ieq(o, "idmp")) { p.idmp = true; i += 2; }
        else if (ieq(o, "nomkstream") || ieq(o, "keepref") || ieq(o, "delref") || ieq(o, "acked")) continue;
        else if (add)
        {
            p.id = i;
            break;
        }
    }
    return p;
}

bool config_yes(const ext_state& x, const char* name)
{
    const auto it = x.config.find(name);
    return it != x.config.end() && ieq(it->second, "yes");
}

}   // namespace

void cache_instance::rrepl_effects(const std::vector<std::string>& a, std::string_view reply, int64_t ttl_before,
                                   std::vector<std::vector<std::string>>& out) const
{
    const ext_state& x = *m_xs;
    const uint32_t h = fnv1a_lower(a[0]);
    const std::string key = a.size() > 1 ? a[1] : std::string();
    const bool here = a.size() > 1 && m_store.exists(key);
    const auto at_ms = [&]() { return std::to_string(m_store.expire_time(key, true)); };
    // A deadline already past deletes the key, told as DEL or UNLINK by the lazyfree switch that governs the case.
    const auto gone = [&](const char* lazy) {
        out.push_back({config_yes(x, lazy) ? "UNLINK" : "DEL", key});
    };
    // An absolute deadline in seconds, in milliseconds as given rather than read back through the clock.
    const auto secs_ms = [&](const std::string& t) {
        long long v = 0;
        if (std::from_chars(t.data(), t.data() + t.size(), v).ec != std::errc() || v > INT64_MAX / 1000) return at_ms();
        return std::to_string(v * 1000);
    };
    rnode r;
    size_t ri = 0;
    const bool parsed = read_reply(reply, ri, r);

    if (h == fnv1a("set"))
    {
        const bool rel = has_opt(a, 3, "ex") || has_opt(a, 3, "px") || has_opt(a, 3, "exat");
        if (!here && (rel || has_opt(a, 3, "pxat"))) return gone("lazyfree-lazy-server-del");
        std::string ms = at_ms();
        for (size_t i = 3; i + 1 < a.size(); ++i)
            if (ieq(a[i], "exat")) ms = secs_ms(a[i + 1]);
        if (rel && a.size() == 5) return out.push_back({a[0], a[1], a[2], "PXAT", ms});
        if (rel) return out.push_back({"SET", a[1], a[2], "PXAT", ms});
        std::vector<std::string> v(a.begin(), a.begin() + 3);
        for (size_t i = 3; i < a.size(); ++i)
            if (!ieq(a[i], "get")) v.push_back(a[i]);
        return out.push_back(std::move(v));
    }
    if (h == fnv1a("setex") || h == fnv1a("psetex"))
    {
        if (!here) return gone("lazyfree-lazy-server-del");
        return out.push_back({"SET", a[1], a[3], "PXAT", at_ms()});
    }
    if (h == fnv1a("getset")) return out.push_back({"SET", a[1], a[2]});
    if (h == fnv1a("expire") || h == fnv1a("pexpire") || h == fnv1a("expireat") || h == fnv1a("pexpireat"))
    {
        if (!here) return gone("lazyfree-lazy-expire");
        std::vector<std::string> v(a);
        if (h != fnv1a("pexpireat"))
        {
            v[0] = "PEXPIREAT";
            v[2] = h == fnv1a("expireat") ? secs_ms(a[2]) : at_ms();
        }
        return out.push_back(std::move(v));
    }
    if (h == fnv1a("getex"))
    {
        if (!here) return gone("lazyfree-lazy-expire");
        if (has_opt(a, 2, "persist")) return out.push_back({"PERSIST", a[1]});
        for (size_t i = 2; i + 1 < a.size(); ++i)
            if (ieq(a[i], "exat")) return out.push_back({"PEXPIREAT", a[1], secs_ms(a[i + 1])});
            else if (ieq(a[i], "pxat")) return out.push_back({"PEXPIREAT", a[1], a[i + 1]});
        return out.push_back({"PEXPIREAT", a[1], at_ms()});
    }
    if (h == fnv1a("getdel") || h == fnv1a("delex")) return out.push_back({"DEL", a[1]});
    if (h == fnv1a("incrbyfloat"))
    {
        const std::string* v = m_store.get_ptr(key);
        return out.push_back({"SET", a[1], v ? *v : std::string(), "KEEPTTL"});
    }
    if (h == fnv1a("increx"))
    {
        if (!here) return gone("lazyfree-lazy-expire");
        const std::string* v = m_store.get_ptr(key);
        const std::string now = v ? *v : std::string();
        if (has_opt(a, 2, "persist")) return out.push_back({"SET", a[1], now});
        const bool sets = has_opt(a, 2, "ex") || has_opt(a, 2, "px") || has_opt(a, 2, "exat") || has_opt(a, 2, "pxat");
        if (sets && (!has_opt(a, 2, "enx") || ttl_before < 0)) return out.push_back({"SET", a[1], now, "PXAT", at_ms()});
        return out.push_back({"SET", a[1], now, "KEEPTTL"});
    }
    if (h == fnv1a("msetex"))
    {
        // MSETEX numkeys k v ... [NX|XX] [EX|PX|EXAT|PXAT t|KEEPTTL]: a relative deadline becomes PXAT.
        long long n = 0;
        std::from_chars(a[1].data(), a[1].data() + a[1].size(), n);
        const size_t opt = 2 + 2 * static_cast<size_t>(std::max(0LL, n));
        if (opt > a.size() || !(has_opt(a, opt, "ex") || has_opt(a, opt, "px"))) return out.push_back(a);
        std::vector<std::string> v(a.begin(), a.begin() + static_cast<long>(opt));
        if (has_opt(a, opt, "nx")) v.push_back("NX");
        else if (has_opt(a, opt, "xx")) v.push_back("XX");
        v.push_back("PXAT");
        const std::string k1 = a.size() > 2 ? a[2] : std::string();
        v.push_back(std::to_string(m_store.expire_time(k1, true)));
        return out.push_back(std::move(v));
    }
    if (h == fnv1a("restore") || h == fnv1a("restore-asking"))
    {
        if (!here) return gone("lazyfree-lazy-server-del");
        std::vector<std::string> v(a);
        if (a.size() > 2 && a[2] != "0" && !has_opt(a, 4, "absttl"))
        {
            v[2] = at_ms();
            v.push_back("ABSTTL");
        }
        return out.push_back(std::move(v));
    }
    if (h == fnv1a("hexpire") || h == fnv1a("hpexpire") || h == fnv1a("hexpireat") || h == fnv1a("hpexpireat") ||
        h == fnv1a("sexpire") || h == fnv1a("spexpire") || h == fnv1a("sexpireat") || h == fnv1a("spexpireat"))
    {
        // The fields a deadline already past took out go as one deletion each, and the command as HPEXPIREAT
        // (SPEXPIREAT) naming only the fields it set.
        const bool hash = a[0][0] == 'h' || a[0][0] == 'H';
        const size_t c = names_at(a, 3);
        if (!parsed || !c) return;
        std::vector<std::string> v(a.begin(), a.begin() + static_cast<long>(c) + 1);
        for (size_t i = 0; i < r.k.size() && c + 1 + i < a.size(); ++i)
        {
            const std::string& f = a[c + 1 + i];
            if (r.k[i].s == "2") out.push_back({hash ? "HDEL" : "SREM", key, f});
            else if (r.k[i].s == "1") v.push_back(f);
        }
        if (v.size() == c + 1) return;
        v[c] = std::to_string(v.size() - c - 1);
        if (h != fnv1a("hpexpireat") && h != fnv1a("spexpireat"))
        {
            v[0] = hash ? "HPEXPIREAT" : "SPEXPIREAT";
            v[2] = std::to_string(m_store.member_ttl(key, v[c + 1]));
        }
        return out.push_back(std::move(v));
    }
    if (h == fnv1a("hpersist") || h == fnv1a("spersist"))
    {
        const size_t c = names_at(a, 2);
        if (!parsed || !c) return;
        std::vector<std::string> v(a.begin(), a.begin() + static_cast<long>(c) + 1);
        for (size_t i = 0; i < r.k.size() && c + 1 + i < a.size(); ++i)
            if (r.k[i].s == "1") v.push_back(a[c + 1 + i]);
        if (v.size() == c + 1) return;
        v[c] = std::to_string(v.size() - c - 1);
        return out.push_back(std::move(v));
    }
    if (h == fnv1a("hsetex") || h == fnv1a("saddex"))
    {
        const bool hash = h == fnv1a("hsetex");
        const size_t c = names_at(a, 2);
        if (!c || c + 1 >= a.size()) return out.push_back(a);
        size_t t = 0;
        for (size_t i = 2; i + 1 < c; ++i)
            if (time_opt(a[i])) t = i;
        if (!t) return out.push_back(a);
        // A deadline already past took them out again, told as one deletion each.
        const std::string& f1 = a[c + 1];
        if (hash ? !m_store.hexists(key, f1) : !m_store.sismember(key, f1))
        {
            for (size_t i = c + 1; i < a.size(); i += hash ? 2 : 1) out.push_back({hash ? "HDEL" : "SREM", key, a[i]});
            return;
        }
        std::vector<std::string> v(a);
        v[t] = "PXAT";
        v[t + 1] = std::to_string(m_store.member_ttl(key, f1));
        return out.push_back(std::move(v));
    }
    if (h == fnv1a("hgetex"))
    {
        // HPEXPIREAT or HPERSIST naming the fields it changed, or one HDEL each for a deadline already past.
        const size_t c = names_at(a, 2);
        if (!parsed || !c) return;
        bool persist = false;
        size_t t = 0;
        for (size_t i = 2; i + 1 < c; ++i)
            if (ieq(a[i], "persist")) persist = true;
            else if (time_opt(a[i])) t = i;
        std::vector<std::string> names;
        for (size_t i = 0; i < r.k.size() && c + 1 + i < a.size(); ++i)
        {
            if (r.k[i].t == '_') continue;
            const std::string& f = a[c + 1 + i];
            const size_t was = c + 1 + i - 2;
            if (persist)
            {
                if (was < m_rrepl_pre.size() && m_rrepl_pre[was] >= 0) names.push_back(f);
            }
            else if (t)
            {
                if (m_store.hexists(key, f)) names.push_back(f);
                else out.push_back({"HDEL", key, f});
            }
        }
        if (names.empty()) return;
        std::vector<std::string> v{persist ? "HPERSIST" : "HPEXPIREAT", key};
        if (!persist) v.push_back(std::to_string(m_store.member_ttl(key, names[0])));
        v.push_back("FIELDS");
        v.push_back(std::to_string(names.size()));
        v.insert(v.end(), names.begin(), names.end());
        return out.push_back(std::move(v));
    }
    if (h == fnv1a("hgetdel"))
    {
        const size_t c = names_at(a, 2);
        if (!c) return;
        std::vector<std::string> v{"HDEL", key};
        v.insert(v.end(), a.begin() + static_cast<long>(c) + 1, a.end());
        return out.push_back(std::move(v));
    }
    if (h == fnv1a("hincrbyfloat"))
    {
        // The result, so a replica's float formatting cannot make it differ.
        if (parsed && r.t == '$' && a.size() > 2) return out.push_back({"HSETEX", key, "KEEPTTL", "FIELDS", "1", a[2], r.s});
        return out.push_back(a);
    }
    if (h == fnv1a("xadd") || h == fnv1a("xtrim"))
    {
        // The ID the cache chose, and an approximate trim as the exact one it came to.
        const bool add = h == fnv1a("xadd");
        if (add && (!parsed || r.t != '$')) return;
        const xtrim_at p = xtrim_args(a, add);
        const stream_log* s = m_store.stream_get(key);
        std::vector<std::string> v(a);
        // An IDMP repeat added nothing, and goes as it came.
        if (add && p.idmp && !m_rrepl_wrote) return out.push_back(std::move(v));
        if (p.approx && s)
        {
            v[p.approx] = "=";
            if (!p.minid) v[p.arg] = std::to_string(s->size());
            else
            {
                stream_id m = s->trimmed_top();
                if (m.is_zero()) m = s->first_id();
                else m.incr();
                v[p.arg] = m.str();
            }
        }
        if (add && p.id && (a[p.id] == "*" || a[p.id].ends_with("-*"))) v[p.id] = r.s;
        return out.push_back(std::move(v));
    }
    if (h == fnv1a("spop"))
    {
        if (!parsed) return;
        if (a.size() == 2)
        {
            if (r.t == '$' || r.t == '+') out.push_back({"SREM", a[1], r.s});
            return;
        }
        if (!here) return gone("lazyfree-lazy-server-del");
        // SREM in batches of 1024 members, as Redis sends a large pop.
        for (size_t i = 0; i < r.k.size(); i += 1024)
        {
            std::vector<std::string> v{"SREM", a[1]};
            for (size_t j = i; j < r.k.size() && j < i + 1024; ++j) v.push_back(r.k[j].s);
            out.push_back(std::move(v));
        }
        return;
    }
    if (h == fnv1a("blpop") || h == fnv1a("brpop"))
    {
        if (parsed && r.k.size() == 2) out.push_back({h == fnv1a("blpop") ? "LPOP" : "RPOP", r.k[0].s});
        return;
    }
    if (h == fnv1a("bzpopmin") || h == fnv1a("bzpopmax"))
    {
        if (parsed && !r.k.empty()) out.push_back({h == fnv1a("bzpopmin") ? "ZPOPMIN" : "ZPOPMAX", r.k[0].s});
        return;
    }
    if (h == fnv1a("blmove")) return out.push_back({"LMOVE", a[1], a[2], a[3], a[4]});
    if (h == fnv1a("brpoplpush")) return out.push_back({"RPOPLPUSH", a[1], a[2]});
    if (h == fnv1a("lmpop") || h == fnv1a("blmpop") || h == fnv1a("zmpop") || h == fnv1a("bzmpop"))
    {
        // The key popped and how many, as [LR]POP or ZPOP[MIN|MAX] with a count.
        if (!parsed || r.k.size() != 2) return;
        const size_t first = h == fnv1a("blmpop") || h == fnv1a("bzmpop") ? 3 : 2;
        long long n = 0;
        if (a.size() > 1) std::from_chars(a[first - 1].data(), a[first - 1].data() + a[first - 1].size(), n);
        const size_t dir = first + static_cast<size_t>(std::max(0LL, n));
        const bool list = h == fnv1a("lmpop") || h == fnv1a("blmpop");
        const bool head = dir < a.size() && (ieq(a[dir], list ? "left" : "min"));
        const char* cmd = list ? (head ? "LPOP" : "RPOP") : (head ? "ZPOPMIN" : "ZPOPMAX");
        out.push_back({cmd, r.k[0].s, std::to_string(r.k[1].k.size())});
        return;
    }
    out.push_back(a);
}

void cache_instance::rrepl_attach(client_connection* conn, bool psync, std::string& out)
{
    ext_state& x = xs();
    std::string rdb;
    const size_t left = m_store.rdb_snapshot(rdb);
    if (left)
    {
        out.append("-ERR this cache holds " + std::to_string(left) +
                   " keys of types its RDB snapshot cannot write yet (streams and module types)\r\n");
        return;
    }
    if (psync) out.append("+FULLRESYNC " + x.replid + " " + std::to_string(x.rrepl_offset) + "\r\n");
    out.push_back('$');
    out.append(std::to_string(rdb.size()));
    out.append("\r\n");
    out.append(rdb);
    x.rreplicas.insert(conn->fd);
    x.rrepl_selected.erase(conn->fd);
    ext_hooks_update();
}

void cache_instance::rrepl_drop(int fd)
{
    if (!m_xs || !m_xs->rreplicas.erase(fd)) return;
    m_xs->rrepl_selected.erase(fd);
    ext_hooks_update();
}

void cache_instance::rrepl_deliver(const std::string& body, bool wrap)
{
    static const std::string multi = "*1\r\n$5\r\nMULTI\r\n", exec = "*1\r\n$4\r\nEXEC\r\n",
                             select0 = "*2\r\n$6\r\nSELECT\r\n$1\r\n0\r\n";
    ext_state& x = *m_xs;
    x.rrepl_offset += static_cast<int64_t>(body.size() + (wrap ? multi.size() + exec.size() : 0));
    for (int fd : x.rreplicas)
    {
        if (fd < 0 || fd >= MAX_FDS || !m_conn_idx[fd] || m_conn_idx[fd]->closing) continue;
        client_connection* m = m_conn_idx[fd];
        std::string o;
        if (wrap) o += multi;
        // A link hears SELECT once, before its first command, inside the transaction when one opens it.
        if (x.rrepl_selected.insert(fd).second) o += select0;
        o += body;
        if (wrap) o += exec;
        m->write_queue.push_coalesced(o, 16384);
        if (!m->write_pending && !flush_write_queue(m)) m->closing = true;
    }
}

void cache_instance::rrepl_flush()
{
    ext_state& x = *m_xs;
    if (!x.rrepl_pending.empty())
    {
        std::string body;
        for (const auto& e : x.rrepl_pending) encode(body, e);
        const bool wrap = x.rrepl_pending.size() > 1;
        x.rrepl_pending.clear();
        rrepl_deliver(body, wrap);
    }
    std::vector<std::vector<std::string>> woken;
    woken.swap(x.rrepl_woken);
    for (auto& e : woken) rrepl_send_now(std::move(e));
}

void cache_instance::rrepl_woken(std::vector<std::string> args)
{
    if (!m_xs || m_xs->rreplicas.empty()) return;
    if (m_xs->rrepl_depth > 0) m_xs->rrepl_woken.push_back(std::move(args));
    else rrepl_send_now(std::move(args));
}

void cache_instance::rrepl_send_now(std::vector<std::string> args)
{
    if (!m_xs || m_xs->rreplicas.empty()) return;
    std::string body;
    encode(body, args);
    rrepl_deliver(body, false);
}

void cache_instance::rrepl_key_expired(void* ci, std::string_view key)
{
    auto& c = *static_cast<cache_instance*>(ci);
    ++c.m_stat_keys_expired;
    c.rrepl_expired(key);
}

void cache_instance::rrepl_expired(std::string_view key)
{
    if (m_xs && !m_xs->rreplicas.empty())
        rrepl_send_now({config_yes(*m_xs, "lazyfree-lazy-expire") ? "UNLINK" : "DEL", std::string(key)});
}
