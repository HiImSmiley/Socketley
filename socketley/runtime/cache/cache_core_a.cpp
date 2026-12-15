// The core's first share of Redis 8's gaps: the string writers' new options (GETEX, SET's EXAT/PXAT/IFEQ/IFNE/IFDEQ/
// IFDNE, MSETEX, MSETNX, INCREX), LCS, DELEX and DIGEST; the list commands the core lacked (LPOS, LPUSHX, RPUSHX,
// LMPOP, LMOVEM and the blocking BLMPOP, BLMOVE, BRPOPLPUSH, BLMOVEM); SORT and SORT_RO; COPY's DB; MIGRATE; BLESS;
// and the keyspace notifications of every command the core answers itself.
#include "cache_instance.h"
#include "cache_ext.h"
#include "cache_ext_impl.h"
#include "cache_ext_state.h"
#include "cache_store.h"
#include "resp_command_table.h"

#include <algorithm>
#include <cerrno>
#include <cfloat>
#include <chrono>
#include <climits>
#include <clocale>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <optional>

#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../../shared/ipc/cache_shard_map.h"
#include "../../shared/util/xxhash.h"

namespace
{

constexpr std::string_view oom_text = "OOM command not allowed when used memory > 'maxmemory'.";

// ─── small helpers ─────────────────────────────────────────────────────────

void err_expire(ext_ctx& c, std::string_view cmd)
{
    std::string m = "ERR invalid expire time in '";
    m += lower(cmd);
    m += "' command";
    c.out.err(m);
}

// An EX/PX/EXAT/PXAT argument as the absolute unix ms it names; false when answered.
bool expire_at_ms(ext_ctx& c, std::string_view arg, bool relative, bool seconds, std::string_view cmd, int64_t& ms)
{
    int64_t v = 0;
    if (!pi64(arg, v)) { c.out.not_int(); return false; }
    if (v <= 0 || (seconds && v > INT64_MAX / 1000)) { err_expire(c, cmd); return false; }
    if (seconds) v *= 1000;
    if (relative && __builtin_add_overflow(v, c.now_ms(), &v)) { err_expire(c, cmd); return false; }
    ms = v;
    return true;
}

// A long double as Redis's string2ld reads one: no spaces, no nan, no overflow.
bool pld(std::string_view s, long double& v)
{
    if (s.empty() || s.size() >= 5 * 1024) return false;
    std::string buf(s);
    if (std::isspace(static_cast<unsigned char>(buf[0]))) return false;
    char* end = nullptr;
    errno = 0;
    const long double d = std::strtold(buf.c_str(), &end);
    if (end != buf.c_str() + buf.size()) return false;
    if (errno == ERANGE && (d == HUGE_VALL || d == -HUGE_VALL || std::fpclassify(d) == FP_ZERO)) return false;
    if (errno == EINVAL || std::isnan(d)) return false;
    v = d;
    return true;
}

// A long double as Redis writes one for people: seventeen decimals, trailing zeros dropped.
std::string ld_human(long double v)
{
    if (std::isinf(v)) return v > 0 ? "inf" : "-inf";
    if (std::isnan(v)) return "nan";
    char buf[5200];
    int l = std::snprintf(buf, sizeof buf, "%.17Lf", v);
    if (l <= 0) return "0";
    if (std::memchr(buf, '.', static_cast<size_t>(l)))
    {
        while (buf[l - 1] == '0') --l;
        if (buf[l - 1] == '.') --l;
    }
    if (l == 2 && buf[0] == '-' && buf[1] == '0') return "0";
    return std::string(buf, static_cast<size_t>(l));
}

void reply_ld(ext_ctx& c, long double v)
{
    const std::string t = ld_human(v);
    if (c.out.r3) { c.out.b += ','; c.out.b += t; c.out.b.append("\r\n", 2); }
    else c.out.bulk(t);
}

std::string hex16(uint64_t h)
{
    char buf[17];
    std::snprintf(buf, sizeof buf, "%016llx", static_cast<unsigned long long>(h));
    return std::string(buf, 16);
}

std::string digest_of(std::string_view v) { return hex16(socketley::xxhash::xxh3_64(v.data(), v.size())); }

bool hex_digest_ok(ext_ctx& c, std::string_view d)
{
    if (d.size() == 16) return true;
    c.out.err("ERR must be exactly 16 hexadecimal characters");
    return false;
}

bool ieq_ci(std::string_view a, std::string_view b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) return false;
    return true;
}

std::string i64s(int64_t v) { return std::to_string(v); }

// A long in [lo, hi] as getRangeLongFromObjectOrReply reads it, `msg` answering both a non-number and one out of range.
bool range_long(ext_ctx& c, std::string_view s, int64_t lo, int64_t hi, int64_t& v, const char* msg)
{
    if (!pi64(s, v))
    {
        if (msg) c.out.err(std::string("ERR ") + msg);
        else c.out.not_int();
        return false;
    }
    if (v < lo || v > hi)
    {
        if (msg) c.out.err(std::string("ERR ") + msg);
        else c.out.err("ERR value is out of range, value must between " + i64s(lo) + " and " + i64s(hi));
        return false;
    }
    return true;
}

// A blocking timeout in seconds, as Redis reads one; false when answered.
bool block_timeout(ext_ctx& c, std::string_view s, double& secs)
{
    long double v = 0;
    if (!pld(s, v)) { c.out.err("ERR timeout is not a float or out of range"); return false; }
    v *= 1000.0L;
    if (v > static_cast<long double>(LLONG_MAX)) { c.out.err("ERR timeout is out of range"); return false; }
    const long long ms = static_cast<long long>(std::ceil(v));
    if (ms < 0) { c.out.err("ERR timeout is negative"); return false; }
    secs = static_cast<double>(ms) / 1000.0;
    return true;
}

// The key's deadline set from an absolute unix ms; a deadline already past deletes the key and answers false.
bool apply_deadline(ext_ctx& c, std::string_view key, int64_t at_ms)
{
    const int64_t rel = at_ms - c.now_ms();
    if (rel <= 0)
    {
        c.st.del(key);
        return false;
    }
    c.st.set_expiry_unix_ms(key, at_ms);
    c.ttl_marked();
    return true;
}

// The store's own type name of a key, after its deadline is checked.
std::string_view live_type(ext_ctx& c, std::string_view key)
{
    c.st.check_expiry(key);
    return c.st.type(key);
}

void note_write(ext_ctx& c, std::string_view key, std::string_view old_type, std::string_view new_type)
{
    if (old_type == "none") { c.notify('n', "new", key); return; }
    c.notify('o', "overwritten", key);
    if (old_type != new_type) c.notify('c', "type_changed", key);
}

}   // namespace

// ─── keyspace notifications of the core's own commands ─────────────────────
// Each watched command's keys are looked at before it runs (a lazily expired one says "expired", a missing one a
// read command names says "keymiss") and after it, and the events Redis fires for what it did follow from the two
// and its reply, in Redis's order.  Commands of the families notify for themselves.

struct ks_state
{
    cache_instance* ci;
    client_connection* conn;
    std::string_view* a;
    int n;
    uint32_t h;
    size_t mark;
    size_t qpre;
    std::vector<std::string_view> keys;
    std::vector<std::string_view> pre;      // each key's type before
    // Per-command extras taken before it ran: SMOVE's "destination had the member", ZADD's scores, XADD's length.
    std::vector<std::optional<double>> scores;
    bool had_member{false};
    size_t xlen{0};
    // Whether each key's stream had the consumer a command names (XREADGROUP, XCLAIM, XAUTOCLAIM, DELCONSUMER).
    std::vector<bool> had_consumer;
    // HDEL's fields that were there, for the subkey channels' list of what it removed.
    std::vector<std::string_view> had_fields;
};

namespace
{

std::string_view type_code(std::string_view t)
{
    return t;
}

// The table's entry for a command, its subcommand's where it is a container.
const resp_command_info* spec_of(const std::string_view* a, int n)
{
    const std::string verb = lower(a[0]);
    if (n >= 2)
        if (const resp_command_info* sub = cache_command_info(verb + "|" + lower(a[1]))) return sub;
    return cache_command_info(verb);
}

bool has_consumer(const cache_store& st, std::string_view key, std::string_view grp, std::string_view name)
{
    const stream_inner* x = st.stream_get(key);
    if (!x) return false;
    const auto* g = x->find_group(grp);
    return g && g->consumers.find(name) != g->consumers.end();
}

// The group and consumer a stream command names, where it names one.
bool consumer_of(const std::string_view* a, int n, uint32_t h, std::string_view& grp, std::string_view& name)
{
    if (h == fnv1a("xreadgroup") && n >= 4) { grp = a[2]; name = a[3]; return true; }
    if ((h == fnv1a("xclaim") || h == fnv1a("xautoclaim")) && n >= 4) { grp = a[2]; name = a[3]; return true; }
    if (h == fnv1a("xgroup") && n >= 5 && ieq(a[1], "delconsumer")) { grp = a[3]; name = a[4]; return true; }
    return false;
}

bool spec_arity_ok(const resp_command_info* info, int n)
{
    if (!info) return false;
    return info->arity >= 0 ? n == info->arity : n >= -info->arity;
}

bool spec_readonly(const resp_command_info* info)
{
    if (!info) return false;
    for (std::string_view f = info->flags; !f.empty();)
    {
        const size_t sp = f.find(' ');
        if (f.substr(0, sp) == "readonly") return true;
        f = sp == std::string_view::npos ? std::string_view{} : f.substr(sp + 1);
    }
    return false;
}

}   // namespace

void ks_scope::begin(cache_instance& ci, client_connection* conn, std::string_view* a, int n, uint32_t h)
{
    s = new ks_state{ &ci, conn, a, n, h, conn->response_buf.size(), 0, {}, {}, {}, false, 0, {}, {} };
    ++ci.m_ks_depth;
    cache_store& st = ci.m_store;
    cache_spec_keys(a, n, s->keys, false);
    // A key named twice is looked at once.
    std::vector<std::string_view> uniq;
    for (auto k : s->keys)
        if (std::find(uniq.begin(), uniq.end(), k) == uniq.end()) uniq.push_back(k);
    // A command its arity refuses looks nothing up.
    const resp_command_info* info = spec_of(a, n);
    if (!spec_arity_ok(info, n)) uniq.clear();
    for (auto k : uniq)
    {
        if (st.exists(k))
        {
            st.check_expiry(k);
            if (!st.exists(k)) ci.keyspace_notify(nk_expired, "expired", k);
        }
    }
    // Read lookups of missing keys: the read-only commands' keys, and the sources some writers read.
    if ((ci.m_xs->notify & nk_keymiss) && spec_arity_ok(info, n))
    {
        std::vector<std::string_view> read;
        const bool ro = spec_readonly(info);
        if (ro && h != fnv1a("object") && h != fnv1a("memory") && h != fnv1a("bless"))
            read = s->keys;
        else if (h == fnv1a("getex") || h == fnv1a("getdel") || h == fnv1a("copy") || h == fnv1a("sort") ||
                 h == fnv1a("getset"))
            read.assign(s->keys.begin(), s->keys.begin() + (s->keys.empty() ? 0 : 1));
        else if (h == fnv1a("sinterstore") || h == fnv1a("sunionstore") || h == fnv1a("sdiffstore"))
            read.assign(s->keys.begin() + (s->keys.empty() ? 0 : 1), s->keys.end());
        const int times = (h == fnv1a("xread") || h == fnv1a("xreadgroup")) ? 2 : 1;
        for (int t = 0; t < times; ++t)
            for (auto k : read)
                if (!st.exists(k)) ci.keyspace_notify(nk_keymiss, "keymiss", k);
    }
    for (auto k : s->keys) s->pre.push_back(type_code(st.type(k)));
    switch (h)
    {
        case fnv1a("smove"):
            if (n >= 4) s->had_member = st.sismember(a[2], a[3]);
            break;
        case fnv1a("hdel"):
            if (const hash_inner* hp = st.hash_ptr(a[1]))
                for (int i = 2; i < n; ++i)
                {
                    std::string_view v;
                    const bool twice = std::find(s->had_fields.begin(), s->had_fields.end(), a[i]) != s->had_fields.end();
                    if (!twice && hp->get(a[i], v)) s->had_fields.push_back(a[i]);
                }
            break;
        case fnv1a("zadd"):
        {
            int i = 2;
            while (i < n)
            {
                const uint32_t o = fnv1a_lower(a[i]);
                if (o == fnv1a("nx") || o == fnv1a("xx") || o == fnv1a("gt") || o == fnv1a("lt") ||
                    o == fnv1a("ch") || o == fnv1a("incr"))
                    ++i;
                else
                    break;
            }
            for (; i + 1 < n; i += 2)
            {
                double sc = 0;
                if (st.zscore(a[1], a[i + 1], sc)) s->scores.emplace_back(sc);
                else s->scores.emplace_back(std::nullopt);
            }
            break;
        }
        case fnv1a("xadd"):
            if (const stream_inner* x = st.stream_get(a[1])) s->xlen = x->size();
            break;
        case fnv1a("xreadgroup"): case fnv1a("xclaim"): case fnv1a("xautoclaim"): case fnv1a("xgroup"):
        {
            std::string_view grp, name;
            if (consumer_of(a, n, h, grp, name))
                for (auto k : s->keys) s->had_consumer.push_back(has_consumer(st, k, grp, name));
            break;
        }
        default:
            break;
    }
    s->qpre = ci.m_ks_queue.size();
}

void ks_scope::end()
{
    ks_state& x = *s;
    cache_instance& ci = *x.ci;
    cache_store& st = ci.m_store;
    std::vector<cache_instance::ks_event> ev;
    // Evictions happen before Redis runs a command, so they are told first.
    for (auto& k : ci.m_ks_evicted) ev.push_back({ nk_evicted, "evicted", std::move(k), {} });
    ci.m_ks_evicted.clear();

    const std::string& rb = x.conn->response_buf;
    const std::string_view reply = rb.size() >= x.mark ? std::string_view(rb).substr(x.mark) : std::string_view{};
    const bool failed = !reply.empty() && (reply[0] == '-' || reply[0] == '!');
    const auto num = [&]() -> int64_t {
        if (reply.size() < 2 || reply[0] != ':') return 0;
        int64_t v = 0;
        std::from_chars(reply.data() + 1, reply.data() + reply.size(), v);
        return v;
    };
    const auto is_null = [&]() {
        return reply.empty() || reply.compare(0, 4, "$-1\r") == 0 || reply.compare(0, 4, "*-1\r") == 0 ||
               reply.compare(0, 3, "_\r\n") == 0;
    };
    const auto pre = [&](std::string_view k) -> std::string_view {
        for (size_t i = 0; i < x.keys.size(); ++i)
            if (x.keys[i] == k) return x.pre[i];
        return "none";
    };
    const auto e = [&](uint32_t cls, std::string_view event, std::string_view key, std::vector<std::string> subs = {}) {
        ev.push_back({ cls, std::string(event), std::string(key), std::move(subs) });
    };
    // Every other argument from `from` on: HSET's fields.
    const auto every_other = [&](int from) {
        std::vector<std::string> out;
        for (int i = from; i < x.n; i += 2) out.emplace_back(x.a[i]);
        return out;
    };
    const auto gone = [&](std::string_view k) { return pre(k) != "none" && !st.exists(k); };
    const auto made = [&](std::string_view k) {
        if (pre(k) == "none") e(nk_new, "new", k);
    };
    // setKey's events: "new" for a key that was not there, "overwritten" and maybe "type_changed" for one that was.
    const auto set_key = [&](std::string_view k, std::string_view now) {
        const std::string_view was = pre(k);
        if (was == "none") { e(nk_new, "new", k); return; }
        e(nk_overwrite, "overwritten", k);
        if (was != now) e(nk_typechange, "type_changed", k);
    };
    const auto popped = [&](std::string_view k, std::string_view event, uint32_t cls, std::vector<std::string> subs = {}) {
        e(cls, event, k, std::move(subs));
        if (gone(k)) e(nk_generic, "del", k);
    };
    const std::string_view* a = x.a;
    const int n = x.n;
    if (!failed && n >= 2)
        switch (x.h)
        {
            case fnv1a("set"):
                // SET with options notifies for itself.
                if (n == 3) { set_key(a[1], "string"); e(nk_string, "set", a[1]); }
                break;
            case fnv1a("setnx"):
                if (num() == 1) { made(a[1]); e(nk_string, "set", a[1]); }
                break;
            case fnv1a("setex"): case fnv1a("psetex"):
                set_key(a[1], "string");
                e(nk_string, "set", a[1]);
                e(nk_generic, "expire", a[1]);
                break;
            case fnv1a("getset"):
                set_key(a[1], "string");
                e(nk_string, "set", a[1]);
                break;
            case fnv1a("mset"):
            {
                // A key named twice is new only the first time.
                std::vector<std::string_view> seen;
                for (int i = 1; i + 1 < n; i += 2)
                {
                    const bool again = std::find(seen.begin(), seen.end(), a[i]) != seen.end();
                    if (again) e(nk_overwrite, "overwritten", a[i]);
                    else set_key(a[i], "string");
                    seen.push_back(a[i]);
                    e(nk_string, "set", a[i]);
                }
                break;
            }
            case fnv1a("append"):
                made(a[1]);
                e(nk_string, "append", a[1]);
                break;
            case fnv1a("setrange"):
                if (n >= 4 && !a[3].empty()) { made(a[1]); e(nk_string, "setrange", a[1]); }
                break;
            case fnv1a("incr"): case fnv1a("decr"): case fnv1a("incrby"): case fnv1a("decrby"):
                made(a[1]);
                e(nk_string, "incrby", a[1]);
                break;
            case fnv1a("incrbyfloat"):
                made(a[1]);
                e(nk_string, "incrbyfloat", a[1]);
                break;
            case fnv1a("getdel"):
                if (gone(a[1])) e(nk_generic, "del", a[1]);
                break;
            case fnv1a("del"): case fnv1a("unlink"):
            {
                std::vector<std::string_view> told;
                for (int i = 1; i < n; ++i)
                    if (gone(a[i]) && std::find(told.begin(), told.end(), a[i]) == told.end())
                    {
                        e(nk_generic, "del", a[i]);
                        told.push_back(a[i]);
                    }
                break;
            }
            case fnv1a("expire"): case fnv1a("pexpire"): case fnv1a("expireat"): case fnv1a("pexpireat"):
                if (num() == 1) e(nk_generic, gone(a[1]) ? "del" : "expire", a[1]);
                break;
            case fnv1a("persist"):
                if (num() == 1) e(nk_generic, "persist", a[1]);
                break;
            case fnv1a("rename"): case fnv1a("renamenx"):
                if (n >= 3 && a[1] != a[2] && (x.h == fnv1a("rename") || num() == 1))
                {
                    e(nk_new, "new", a[2]);
                    e(nk_generic, "rename_from", a[1]);
                    e(nk_generic, "rename_to", a[2]);
                    if (pre(a[2]) != "none")
                    {
                        e(nk_overwrite, "overwritten", a[2]);
                        if (pre(a[2]) != pre(a[1])) e(nk_typechange, "type_changed", a[2]);
                    }
                }
                break;
            case fnv1a("lpush"): case fnv1a("rpush"):
                made(a[1]);
                e(nk_list, x.h == fnv1a("lpush") ? "lpush" : "rpush", a[1]);
                break;
            case fnv1a("lpop"): case fnv1a("rpop"):
                if (!is_null() && reply.compare(0, 4, "*0\r\n") != 0)
                    popped(a[1], x.h == fnv1a("lpop") ? "lpop" : "rpop", nk_list);
                break;
            case fnv1a("blpop"): case fnv1a("brpop"):
                if (!is_null() && reply[0] == '*')
                {
                    // The key it popped from is the reply's first element.
                    const size_t d = reply.find('$');
                    const size_t nl = reply.find("\r\n", d);
                    if (d != std::string_view::npos && nl != std::string_view::npos)
                    {
                        int64_t len = 0;
                        std::from_chars(reply.data() + d + 1, reply.data() + nl, len);
                        const std::string_view k = reply.substr(nl + 2, static_cast<size_t>(len));
                        popped(std::string(k), x.h == fnv1a("blpop") ? "lpop" : "rpop", nk_list);
                    }
                }
                break;
            case fnv1a("linsert"):
                if (num() > 0) e(nk_list, "linsert", a[1]);
                break;
            case fnv1a("lset"):
                e(nk_list, "lset", a[1]);
                break;
            case fnv1a("lrem"):
                if (num() > 0) popped(a[1], "lrem", nk_list);
                break;
            case fnv1a("ltrim"):
                if (pre(a[1]) == "list") popped(a[1], "ltrim", nk_list);
                break;
            case fnv1a("lmove"): case fnv1a("rpoplpush"):
                if (!is_null() && n >= 3)
                {
                    const bool rpl = x.h == fnv1a("rpoplpush");
                    const bool from_left = !rpl && n >= 5 && ieq(a[3], "left");
                    const bool to_left = rpl || (n >= 5 && ieq(a[4], "left"));
                    if (a[1] != a[2]) made(a[2]);
                    e(nk_list, to_left ? "lpush" : "rpush", a[2]);
                    popped(a[1], from_left ? "lpop" : "rpop", nk_list);
                }
                break;
            case fnv1a("sadd"):
                if (num() > 0) { made(a[1]); e(nk_set, "sadd", a[1]); }
                break;
            case fnv1a("srem"):
                if (num() > 0) popped(a[1], "srem", nk_set);
                break;
            case fnv1a("spop"):
                if (!is_null() && reply.compare(0, 4, "*0\r\n") != 0 && reply.compare(0, 4, "~0\r\n") != 0)
                    popped(a[1], "spop", nk_set);
                break;
            case fnv1a("smove"):
                if (n >= 4 && num() == 1 && a[1] != a[2])
                {
                    popped(a[1], "srem", nk_set);
                    if (!x.had_member) { made(a[2]); e(nk_set, "sadd", a[2]); }
                }
                break;
            case fnv1a("sinterstore"): case fnv1a("sunionstore"): case fnv1a("sdiffstore"):
                if (num() > 0)
                {
                    set_key(a[1], "set");
                    e(nk_set, x.h == fnv1a("sinterstore") ? "sinterstore"
                              : x.h == fnv1a("sunionstore") ? "sunionstore" : "sdiffstore", a[1]);
                }
                else if (gone(a[1]))
                    e(nk_generic, "del", a[1]);
                break;
            case fnv1a("hset"): case fnv1a("hmset"):
                made(a[1]);
                e(nk_hash, "hset", a[1], every_other(2));
                break;
            case fnv1a("hsetnx"):
                if (num() == 1) { made(a[1]); e(nk_hash, "hset", a[1], {std::string(a[2])}); }
                break;
            case fnv1a("hdel"):
                if (num() > 0) popped(a[1], "hdel", nk_hash, std::vector<std::string>(x.had_fields.begin(), x.had_fields.end()));
                break;
            case fnv1a("hincrby"):
                made(a[1]);
                e(nk_hash, "hincrby", a[1], {std::string(a[2])});
                break;
            case fnv1a("hincrbyfloat"):
                made(a[1]);
                e(nk_hash, "hincrbyfloat", a[1], {std::string(a[2])});
                break;
            case fnv1a("zadd"):
            {
                bool incr = false;
                int i = 2;
                while (i < n)
                {
                    const uint32_t o = fnv1a_lower(a[i]);
                    if (o == fnv1a("incr")) incr = true;
                    if (o == fnv1a("nx") || o == fnv1a("xx") || o == fnv1a("gt") || o == fnv1a("lt") ||
                        o == fnv1a("ch") || o == fnv1a("incr"))
                        ++i;
                    else
                        break;
                }
                bool changed = false;
                size_t m = 0;
                for (; i + 1 < n && m < x.scores.size(); i += 2, ++m)
                {
                    double now = 0;
                    const bool has = st.zscore(a[1], a[i + 1], now);
                    if (has && (!x.scores[m] || *x.scores[m] != now)) changed = true;
                }
                if (changed) { made(a[1]); e(nk_zset, incr ? "zincr" : "zadd", a[1]); }
                break;
            }
            case fnv1a("zincrby"):
                made(a[1]);
                e(nk_zset, "zincr", a[1]);
                break;
            case fnv1a("zrem"):
                if (num() > 0) popped(a[1], "zrem", nk_zset);
                break;
            case fnv1a("zremrangebyrank"):
                if (num() > 0) popped(a[1], "zremrangebyrank", nk_zset);
                break;
            case fnv1a("zremrangebyscore"):
                if (num() > 0) popped(a[1], "zremrangebyscore", nk_zset);
                break;
            case fnv1a("zpopmin"): case fnv1a("zpopmax"):
                if (!is_null() && reply.compare(0, 4, "*0\r\n") != 0)
                    popped(a[1], x.h == fnv1a("zpopmin") ? "zpopmin" : "zpopmax", nk_zset);
                break;
            case fnv1a("xadd"):
                if (!is_null())
                {
                    made(a[1]);
                    e(nk_stream, "xadd", a[1]);
                    const stream_inner* s2 = st.stream_get(a[1]);
                    if (s2 && s2->size() < x.xlen + 1) e(nk_stream, "xtrim", a[1]);
                }
                break;
            case fnv1a("xreadgroup"): case fnv1a("xclaim"): case fnv1a("xautoclaim"):
            {
                // A consumer the command named into being.
                std::string_view grp, name;
                if (consumer_of(a, n, x.h, grp, name))
                    for (size_t i = 0; i < x.keys.size() && i < x.had_consumer.size(); ++i)
                        if (!x.had_consumer[i] && has_consumer(st, x.keys[i], grp, name))
                            e(nk_stream, "xgroup-createconsumer", x.keys[i]);
                break;
            }
            case fnv1a("xdel"):
                if (num() > 0) e(nk_stream, "xdel", a[1]);
                break;
            case fnv1a("xtrim"):
                if (num() > 0) e(nk_stream, "xtrim", a[1]);
                break;
            case fnv1a("xsetid"):
                e(nk_stream, "xsetid", a[1]);
                break;
            case fnv1a("xgroup"):
                if (n >= 3)
                {
                    const uint32_t sub = fnv1a_lower(a[1]);
                    const std::string_view k = a[2];
                    if (sub == fnv1a("create")) { made(k); e(nk_stream, "xgroup-create", k); }
                    else if (sub == fnv1a("setid")) e(nk_stream, "xgroup-setid", k);
                    else if (sub == fnv1a("destroy") && num() == 1) e(nk_stream, "xgroup-destroy", k);
                    else if (sub == fnv1a("createconsumer") && num() == 1) e(nk_stream, "xgroup-createconsumer", k);
                    else if (sub == fnv1a("delconsumer") && !x.had_consumer.empty() && x.had_consumer[0])
                        e(nk_stream, "xgroup-delconsumer", k);
                }
                break;
            default:
                break;
        }
    // The command's own events go after what its lookups told before it ran, and before what woke because of it.
    auto& q = ci.m_ks_queue;
    q.insert(q.begin() + static_cast<std::ptrdiff_t>(std::min(x.qpre, q.size())),
             std::make_move_iterator(ev.begin()), std::make_move_iterator(ev.end()));
    delete s;
    s = nullptr;
    if (--ci.m_ks_depth == 0) ci.ks_flush();
}

void cache_instance::ks_flush()
{
    std::vector<ks_event> q;
    q.swap(m_ks_queue);
    for (const auto& e : q)
    {
        if (e.subs.empty()) { ks_publish(e.cls, e.event, e.key); continue; }
        const std::vector<std::string_view> subs(e.subs.begin(), e.subs.end());
        ks_publish(e.cls, e.event, e.key, &subs);
    }
}

// ─── SET with options, COPY ────────────────────────────────────────────────

bool cache_instance::set_any(std::string_view key, std::string_view value)
{
    if (m_store.set(key, value)) return true;
    m_store.check_expiry(key);
    if (m_store.set(key, value)) return true;
    const std::string_view t = m_store.type(key);
    if (t == "none" || t == "string") return false;
    // Another type is replaced whole; a blessing stays with the key, as Redis keeps it across an overwrite.
    const bool holy = m_store.blessed(key);
    m_store.del_replaced(key);
    if (!m_store.set(key, value)) return false;
    if (holy) m_store.bless(key, true);
    return true;
}

namespace
{
enum : uint32_t
{
    o_nx = 1, o_xx = 2, o_get = 4, o_keepttl = 8, o_persist = 16, o_ex = 32, o_px = 64, o_exat = 128, o_pxat = 256,
    o_ifeq = 512, o_ifne = 1024, o_ifdeq = 2048, o_ifdne = 4096
};
enum class xs_for { get, set, msetex };

struct xs_args
{
    uint32_t flags{0};
    std::string_view expire;
    std::string_view match;
    bool has_expire{false};
};

// The options SET, GETEX and MSETEX share, as Redis's parseExtendedStringArgumentsOrReply reads them; false answered.
bool parse_xs(ext_ctx& c, int from, xs_for kind, xs_args& o)
{
    constexpr uint32_t cond = o_nx | o_xx | o_ifeq | o_ifne | o_ifdeq | o_ifdne;
    constexpr uint32_t exp = o_ex | o_px | o_exat | o_pxat;
    const bool set = kind == xs_for::set, setlike = kind != xs_for::get;
    for (int j = from; j < c.n; ++j)
    {
        const std::string_view opt = c.a[j];
        const bool next = j + 1 < c.n;
        const auto take_cond = [&](uint32_t f) { return !(o.flags & (cond & ~f)); };
        if (ieq(opt, "nx") && take_cond(o_nx) && setlike) o.flags |= o_nx;
        else if (ieq(opt, "xx") && take_cond(o_xx) && setlike) o.flags |= o_xx;
        else if (ieq(opt, "get") && set) o.flags |= o_get;
        else if (ieq(opt, "keepttl") && !(o.flags & (o_persist | exp)) && setlike) o.flags |= o_keepttl;
        else if (ieq(opt, "persist") && kind == xs_for::get && !(o.flags & (exp | o_keepttl))) o.flags |= o_persist;
        else if ((ieq(opt, "ex") || ieq(opt, "px") || ieq(opt, "exat") || ieq(opt, "pxat")) && next)
        {
            const uint32_t f = ieq(opt, "ex") ? o_ex : ieq(opt, "px") ? o_px : ieq(opt, "exat") ? o_exat : o_pxat;
            if (o.flags & (o_keepttl | o_persist | (exp & ~f)))
            {
                c.out.syntax();
                return false;
            }
            o.flags |= f;
            o.expire = c.a[++j];
            o.has_expire = true;
        }
        else if ((ieq(opt, "ifeq") || ieq(opt, "ifne") || ieq(opt, "ifdeq") || ieq(opt, "ifdne")) && next && set)
        {
            const uint32_t f = ieq(opt, "ifeq") ? o_ifeq : ieq(opt, "ifne") ? o_ifne : ieq(opt, "ifdeq") ? o_ifdeq : o_ifdne;
            if (!take_cond(f)) { c.out.syntax(); return false; }
            o.flags |= f;
            o.match = c.a[++j];
        }
        else
        {
            c.out.syntax();
            return false;
        }
    }
    return true;
}

bool xs_deadline(ext_ctx& c, const xs_args& o, std::string_view cmd, int64_t& ms)
{
    if (!o.has_expire) return true;
    return expire_at_ms(c, o.expire, (o.flags & (o_ex | o_px)) != 0, (o.flags & (o_ex | o_exat)) != 0, cmd, ms);
}
}   // namespace

bool cache_instance::core_a_set(client_connection* conn, std::string_view* args, int argc, int64_t& ex_sec)
{
    ext_ctx c{ *this, conn, args, argc, fnv1a("set"), rw{ conn->response_buf, false }, m_store };
    xs_args o;
    if (!parse_xs(c, 3, xs_for::set, o)) return false;
    int64_t at = 0;
    if (!xs_deadline(c, o, "set", at)) return false;
    const std::string_view key = args[1], val = args[2];
    const std::string_view was = live_type(c, key);
    const bool get = o.flags & o_get;
    if (get)
    {
        if (was == "none") c.out.null();
        else if (was != "string") { c.out.wrongtype(); return false; }
        else
        {
            bool wrong = false;
            const std::string* cur = m_store.string_peek(key, wrong);
            c.out.bulk(cur ? std::string_view(*cur) : std::string_view{});
        }
    }
    const bool found = was != "none";
    if (((o.flags & o_nx) && found) || ((o.flags & (o_xx | o_ifeq | o_ifdeq)) && !found))
    {
        if (!get) c.out.null();
        return false;
    }
    if (found && (o.flags & (o_ifeq | o_ifne | o_ifdeq | o_ifdne)))
    {
        if (was != "string") { c.out.wrongtype(); return false; }
        bool wrong = false;
        const std::string* cur = m_store.string_peek(key, wrong);
        const std::string_view v = cur ? std::string_view(*cur) : std::string_view{};
        bool ok;
        if (o.flags & (o_ifeq | o_ifne))
            ok = (v == o.match) == bool(o.flags & o_ifeq);
        else
        {
            if (!hex_digest_ok(c, o.match)) return false;
            ok = ieq_ci(digest_of(v), o.match) == bool(o.flags & o_ifdeq);
        }
        if (!ok)
        {
            if (!get) c.out.null();
            return false;
        }
    }
    // A deadline already past: the key goes, and nothing is written, yet Redis counts the key as one that expired.
    if (o.has_expire && at <= c.now_ms())
    {
        ++c.ci.m_stat_keys_expired;
        if (found)
        {
            m_store.del(key);
            c.notify('g', "del", key);
            c.repl_as(key, { "del", key });
        }
        if (!get) c.out.ok();
        return false;
    }
    const int64_t kept = (o.flags & o_keepttl) ? m_store.get_pttl(key) : -1;
    if (!set_any(key, val))
    {
        c.out.err(oom_text);
        return false;
    }
    if (o.has_expire) apply_deadline(c, key, at);
    else if (kept > 0) { m_store.set_expiry_ms(key, kept); c.ttl_marked(); }
    note_write(c, key, was, "string");
    c.notify('$', "set", key);
    if (o.has_expire) c.notify('g', "expire", key);
    if (!get) c.out.ok();
    if (o.has_expire)
    {
        const std::string ms = i64s(at);
        c.repl_as(key, { "set", key, val, "PXAT", ms });
    }
    else if (o.flags & o_keepttl)
        c.repl_as(key, { "set", key, val, "KEEPTTL" });
    else
        c.repl_as(key, { "set", key, val });
    ex_sec = (o.flags & o_ex) ? (at - c.now_ms() + 999) / 1000 : 0;
    return true;
}

void cache_instance::core_a_copy(client_connection* conn, std::string_view* args, int argc)
{
    ext_ctx c{ *this, conn, args, argc, fnv1a("copy"), rw{ conn->response_buf, false }, m_store };
    bool replace = false;
    for (int j = 3; j < argc; ++j)
    {
        if (ieq(args[j], "replace")) replace = true;
        else if (ieq(args[j], "db") && j + 1 < argc)
        {
            int64_t db = 0;
            if (!pi64(args[j + 1], db)) return c.out.not_int();
            if (db < INT_MIN || db > INT_MAX) return c.out.err("ERR value is out of range");
            // One keyspace per runtime: database 0 alone, as Redis answers with `databases 1`.
            if (db != 0) return c.out.err("ERR DB index is out of range");
            ++j;
        }
        else
            return c.out.syntax();
    }
    const std::string_view src = args[1], dst = args[2];
    if (src == dst) return c.out.err("ERR source and destination objects are the same");
    const std::string_view st = live_type(c, src);
    if (st == "none") return c.out.integer(0);
    const std::string_view dt = live_type(c, dst);
    if (dt != "none" && !replace) return c.out.integer(0);
    // A vector set has no copy in Redis 8 (its module type leaves the copy callback out).
    if (st == "vectorset") return c.out.err("ERR not supported for this module key");
    const int r = m_store.copy_key(src, dst, replace);
    if (r == -3) return c.out.err("OOM command not allowed when used memory > 'maxmemory'.");
    if (r <= 0) return c.out.integer(0);
    c.notify('n', "new", dst);
    c.notify('g', "copy_to", dst);
    if (dt != "none")
    {
        c.notify('o', "overwritten", dst);
        if (dt != st) c.notify('c', "type_changed", dst);
    }
    if (replace) c.repl_as(src, { "copy", src, dst, "REPLACE" });
    else c.repl_as(src, { "copy", src, dst });
    c.out.integer(1);
}

// ─── strings ───────────────────────────────────────────────────────────────

namespace
{

// A string's bytes, null when missing; false (answered WRONGTYPE) when another type is there.
bool read_str(ext_ctx& c, std::string_view key, const std::string*& v)
{
    bool wrong = false;
    v = c.st.string_peek(key, wrong);
    if (wrong) { c.out.wrongtype(); return false; }
    return true;
}

void cmd_getex(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("getex");
    xs_args o;
    if (!parse_xs(c, 2, xs_for::get, o)) return;
    const std::string* v = nullptr;
    if (!read_str(c, c.a[1], v)) return;
    if (!v) return c.out.null();
    int64_t at = 0;
    if (!xs_deadline(c, o, "getex", at)) return;
    c.out.bulk(*v);
    const std::string_view key = c.a[1];
    if ((o.flags & (o_exat | o_pxat)) && at <= c.now_ms())
    {
        c.st.del(key);
        c.notify('g', "del", key);
        c.repl_as(key, { "del", key });
    }
    else if (o.has_expire)
    {
        apply_deadline(c, key, at);
        c.notify('g', "expire", key);
        const std::string ms = i64s(at);
        c.repl_as(key, { "pexpireat", key, ms });
    }
    else if ((o.flags & o_persist) && c.st.persist(key))
    {
        c.notify('g', "persist", key);
        c.repl_as(key, { "persist", key });
    }
}

void cmd_digest(ext_ctx& c)
{
    if (c.n != 2) return c.out.arity("digest");
    const std::string* v = nullptr;
    if (!read_str(c, c.a[1], v)) return;
    if (!v) return c.out.null();
    c.out.bulk(digest_of(*v));
}

void cmd_delex(ext_ctx& c)
{
    if (c.n == 2) return c.core({ "del", c.a[1] });
    if (c.n != 4) return c.out.arity("delex");
    const std::string_view key = c.a[1];
    const std::string_view t = live_type(c, key);
    if (t == "none")
    {
        c.notify('m', "keymiss", key);
        return c.out.integer(0);
    }
    if (t != "string") return c.out.err("ERR Key should be of string type if conditions are specified");
    bool wrong = false;
    const std::string* v = c.st.string_peek(key, wrong);
    const std::string_view cur = v ? std::string_view(*v) : std::string_view{};
    const std::string_view cond = c.a[2], m = c.a[3];
    bool doit;
    if (ieq(cond, "ifeq")) doit = cur == m;
    else if (ieq(cond, "ifne")) doit = cur != m;
    else if (ieq(cond, "ifdeq") || ieq(cond, "ifdne"))
    {
        if (!hex_digest_ok(c, m)) return;
        doit = ieq_ci(digest_of(cur), m) == ieq(cond, "ifdeq");
    }
    else
        return c.out.err("ERR Invalid condition. Use IFEQ, IFNE, IFDEQ, or IFDNE");
    if (doit && c.st.del(key))
    {
        c.notify('g', "del", key);
        c.repl_as(key, { "del", key });
        return c.out.integer(1);
    }
    c.out.integer(0);
}

void cmd_lcs(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("lcs");
    const std::string_view ta = live_type(c, c.a[1]), tb = live_type(c, c.a[2]);
    if ((ta != "none" && ta != "string") || (tb != "none" && tb != "string"))
        return c.out.err("ERR The specified keys must contain string values");
    bool getlen = false, getidx = false, withlen = false;
    int64_t minlen = 0;
    for (int j = 3; j < c.n; ++j)
    {
        const bool more = j + 1 < c.n;
        if (ieq(c.a[j], "idx")) getidx = true;
        else if (ieq(c.a[j], "len")) getlen = true;
        else if (ieq(c.a[j], "withmatchlen")) withlen = true;
        else if (ieq(c.a[j], "minmatchlen") && more)
        {
            if (!pi64(c.a[++j], minlen)) return c.out.not_int();
            if (minlen < 0) minlen = 0;
        }
        else
            return c.out.syntax();
    }
    if (getlen && getidx) return c.out.err("ERR If you want both the length and indexes, please just use IDX.");
    bool wrong = false;
    const std::string* pa = c.st.string_peek(c.a[1], wrong);
    const std::string* pb = c.st.string_peek(c.a[2], wrong);
    const std::string_view a = pa ? std::string_view(*pa) : std::string_view{};
    const std::string_view b = pb ? std::string_view(*pb) : std::string_view{};
    if (a.size() >= UINT32_MAX - 1 || b.size() >= UINT32_MAX - 1) return c.out.err("ERR String too long for LCS");
    const uint64_t alen = a.size(), blen = b.size();
    const unsigned long long cells = (alen + 1) * (blen + 1);
    if (cells * sizeof(uint32_t) > 512ull * 1024 * 1024)
        return c.out.err("ERR Insufficient memory, transient memory for LCS exceeds proto-max-bulk-len");
    std::vector<uint32_t> t(cells, 0);
    const auto at = [&](uint64_t i, uint64_t j) -> uint32_t& { return t[j + i * (blen + 1)]; };
    for (uint64_t i = 1; i <= alen; ++i)
        for (uint64_t j = 1; j <= blen; ++j)
            at(i, j) = a[i - 1] == b[j - 1] ? at(i - 1, j - 1) + 1 : std::max(at(i - 1, j), at(i, j - 1));
    uint32_t idx = at(alen, blen);
    const uint32_t total = idx;
    std::string lcs;
    const bool compute = getidx || !getlen;
    if (compute) lcs.assign(idx, '\0');
    struct range { uint32_t a0, a1, b0, b1, len; };
    std::vector<range> ranges;
    uint32_t as = static_cast<uint32_t>(alen), ae = 0, bs = 0, be = 0;
    uint64_t i = alen, j = blen;
    while (compute && i > 0 && j > 0)
    {
        bool emit = false;
        if (a[i - 1] == b[j - 1])
        {
            lcs[idx - 1] = a[i - 1];
            if (as == alen) { as = ae = static_cast<uint32_t>(i - 1); bs = be = static_cast<uint32_t>(j - 1); }
            else if (as == i && bs == j) { --as; --bs; }
            else emit = true;
            if (as == 0 || bs == 0) emit = true;
            --idx; --i; --j;
        }
        else
        {
            if (at(i - 1, j) > at(i, j - 1)) --i;
            else --j;
            if (as != alen) emit = true;
        }
        const uint32_t mlen = ae - as + 1;
        if (emit)
        {
            if (minlen == 0 || mlen >= minlen) ranges.push_back({ as, ae, bs, be, mlen });
            as = static_cast<uint32_t>(alen);
        }
    }
    if (getidx)
    {
        c.out.map(2);
        c.out.bulk("matches");
        c.out.arr(ranges.size());
        for (const range& r : ranges)
        {
            c.out.arr(withlen ? 3 : 2);
            c.out.arr(2);
            c.out.integer(r.a0);
            c.out.integer(r.a1);
            c.out.arr(2);
            c.out.integer(r.b0);
            c.out.integer(r.b1);
            if (withlen) c.out.integer(r.len);
        }
        c.out.bulk("len");
        c.out.integer(total);
    }
    else if (getlen)
        c.out.integer(total);
    else
        c.out.bulk(lcs);
}

void cmd_msetnx(ext_ctx& c)
{
    if (c.n < 3 || c.n % 2 == 0) return c.out.arity("msetnx");
    for (int i = 1; i < c.n; i += 2)
        if (live_type(c, c.a[i]) != "none") return c.out.integer(0);
    std::vector<std::string_view> mset(c.a, c.a + c.n);
    mset[0] = "mset";
    // MSET writes the keys, notifies and replicates them; its +OK becomes MSETNX's 1.
    const size_t mark = c.out.b.size();
    c.core(mset);
    if (c.out.b.size() > mark && c.out.b[mark] == '-') return;
    c.out.b.resize(mark);
    c.out.integer(1);
}

void cmd_msetex(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("msetex");
    int64_t kv = 0;
    if (!range_long(c, c.a[1], 1, INT_MAX, kv, "invalid numkeys value")) return;
    if (kv * 2 + 2 > c.n) return c.out.err("ERR wrong number of key-value pairs");
    xs_args o;
    if (!parse_xs(c, static_cast<int>(kv * 2 + 2), xs_for::msetex, o)) return;
    int64_t at = 0;
    if (!xs_deadline(c, o, "msetex", at)) return;
    if (o.flags & (o_nx | o_xx))
        for (int64_t j = 0; j < kv; ++j)
        {
            const bool found = live_type(c, c.a[2 + 2 * j]) != "none";
            if (((o.flags & o_nx) && found) || ((o.flags & o_xx) && !found)) return c.out.integer(0);
        }
    for (int64_t j = 0; j < kv; ++j)
    {
        const std::string_view key = c.a[2 + 2 * j], val = c.a[3 + 2 * j];
        const std::string_view was = live_type(c, key);
        const int64_t kept = (o.flags & o_keepttl) ? c.st.get_pttl(key) : -1;
        if (!c.ci.set_any(key, val)) return c.out.err(oom_text);
        if (kept > 0) { c.st.set_expiry_ms(key, kept); c.ttl_marked(); }
        note_write(c, key, was, "string");
        if (o.has_expire)
        {
            // A deadline already past leaves the key to expire at its next lookup, as Redis's does.
            c.st.set_expiry_unix_ms(key, at);
            c.ttl_marked();
            c.notify('g', "expire", key);
        }
        c.notify('$', "set", key);
        c.touched(key);
    }
    std::vector<std::string_view> r(c.a, c.a + kv * 2 + 2);
    const std::string ms = i64s(at);
    if (o.has_expire) { r.push_back("PXAT"); r.push_back(ms); }
    else if (o.flags & o_keepttl) r.push_back("KEEPTTL");
    c.repl_as(c.a[2], r);
    c.out.integer(1);
}

void cmd_increx(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("increx");
    enum : uint32_t { byint = 1, byfloat = 2, lb = 4, ub = 8, sat = 16, enx = 32, persist = 64, ex = 128, px = 256,
                      exat = 512, pxat = 1024 };
    constexpr uint32_t expf = ex | px | exat | pxat | persist;
    uint32_t f = 0;
    int64_t incr_ll = 1, lb_ll = INT64_MIN, ub_ll = INT64_MAX;
    long double incr_ld = 0, lb_ld = -LDBL_MAX, ub_ld = LDBL_MAX;
    std::string_view lo, hi, expire;
    for (int j = 2; j < c.n; ++j)
    {
        const std::string_view opt = c.a[j];
        const bool next = j + 1 < c.n;
        if (ieq(opt, "byint") && next && !(f & (byint | byfloat)))
        {
            if (!pi64(c.a[j + 1], incr_ll)) return c.out.err("ERR Increment is not an integer or out of range");
            f |= byint;
            ++j;
        }
        else if (ieq(opt, "byfloat") && next && !(f & (byint | byfloat)))
        {
            if (!pld(c.a[j + 1], incr_ld)) return c.out.err("ERR Increment is not a valid float");
            if (std::isinf(incr_ld)) return c.out.err("ERR BYFLOAT increment cannot be Infinity");
            f |= byfloat;
            ++j;
        }
        else if (ieq(opt, "lbound") && next && !(f & lb)) { f |= lb; lo = c.a[++j]; }
        else if (ieq(opt, "ubound") && next && !(f & ub)) { f |= ub; hi = c.a[++j]; }
        else if (ieq(opt, "saturate") && !(f & sat)) f |= sat;
        else if (ieq(opt, "enx") && !(f & (enx | persist))) f |= enx;
        else if (ieq(opt, "persist") && !(f & (expf | enx))) f |= persist;
        else if ((ieq(opt, "ex") || ieq(opt, "px") || ieq(opt, "exat") || ieq(opt, "pxat")) && !(f & expf) && next)
        {
            f |= ieq(opt, "ex") ? ex : ieq(opt, "px") ? px : ieq(opt, "exat") ? exat : pxat;
            expire = c.a[++j];
        }
        else
            return c.out.syntax();
    }
    if (f & byfloat)
    {
        if ((f & lb) && !pld(lo, lb_ld)) return c.out.err("ERR LBOUND is not a valid float");
        if ((f & ub) && !pld(hi, ub_ld)) return c.out.err("ERR UBOUND is not a valid float");
        if (lb_ld > ub_ld) return c.out.err("ERR LBOUND can't be greater than UBOUND");
    }
    else
    {
        if ((f & lb) && !pi64(lo, lb_ll)) return c.out.err("ERR LBOUND is not an integer or out of range");
        if ((f & ub) && !pi64(hi, ub_ll)) return c.out.err("ERR UBOUND is not an integer or out of range");
        if (lb_ll > ub_ll) return c.out.err("ERR LBOUND can't be greater than UBOUND");
    }
    if ((f & enx) && !(f & expf)) return c.out.err("ERR ENX flag requires an expiration");
    int64_t at = 0;
    if (f & (ex | px | exat | pxat))
        if (!expire_at_ms(c, expire, (f & (ex | px)) != 0, (f & (ex | exat)) != 0, "increx", at)) return;
    const std::string_view key = c.a[1];
    const std::string_view was = live_type(c, key);
    if (was != "none" && was != "string") return c.out.wrongtype();
    bool wrong = false;
    const std::string* cur = c.st.string_peek(key, wrong);
    std::string result;
    const bool fl = f & byfloat;
    if (fl)
    {
        long double v = 0;
        if (cur && !pld(*cur, v)) return c.out.not_float();
        if (std::isinf(v)) return c.out.err("ERR value cannot be Infinity");
        const long double old = v;
        v += incr_ld;
        const bool over = std::isinf(v);
        if (over || v > ub_ld || v < lb_ld)
        {
            if (!(f & sat))
            {
                c.out.arr(2);
                reply_ld(c, old);
                reply_ld(c, 0);
                return;
            }
            if (over) v = incr_ld >= 0 ? ub_ld : lb_ld;
            else v = v > ub_ld ? ub_ld : lb_ld;
        }
        const long double d = v - old;
        if (std::isinf(d)) return c.out.err("ERR applied increment would be Infinity");
        c.out.arr(2);
        reply_ld(c, v);
        reply_ld(c, d);
        result = ld_human(v);
    }
    else
    {
        int64_t v = 0;
        if (cur && !pi64(*cur, v)) return c.out.not_int();
        const int64_t old = v;
        const bool over = __builtin_add_overflow(old, incr_ll, &v);
        if (over || v > ub_ll || v < lb_ll)
        {
            if (!(f & sat))
            {
                c.out.arr(2);
                c.out.integer(old);
                c.out.integer(0);
                return;
            }
            if (over) v = incr_ll >= 0 ? ub_ll : lb_ll;
            else v = v > ub_ll ? ub_ll : lb_ll;
        }
        int64_t d = 0;
        if (__builtin_sub_overflow(v, old, &d)) return c.out.err("ERR applied increment would overflow");
        c.out.arr(2);
        c.out.integer(v);
        c.out.integer(d);
        result = i64s(v);
    }
    const bool had_ttl = cur && c.st.get_pttl(key) >= 0;
    const bool new_ttl = at != 0 && (!(f & enx) || !had_ttl);
    if (new_ttl && at <= c.now_ms())
    {
        ++c.ci.m_stat_keys_expired;
        if (cur)
        {
            c.st.del(key);
            c.notify('g', "del", key);
            c.repl_as(key, { "del", key });
        }
        return;
    }
    const int64_t kept = c.st.get_pttl(key);
    if (!c.st.set(key, result)) return;
    bool persisted = false;
    if (f & persist) persisted = kept >= 0;
    else if (new_ttl) apply_deadline(c, key, at);
    else if (kept > 0) { c.st.set_expiry_ms(key, kept); c.ttl_marked(); }
    if (was == "none") c.notify('n', "new", key);
    c.notify('$', fl ? "incrbyfloat" : "incrby", key);
    if (persisted) c.notify('g', "persist", key);
    if (new_ttl) c.notify('g', "expire", key);
    if (f & persist) c.repl_as(key, { "set", key, result });
    else if (new_ttl)
    {
        const std::string ms = i64s(at);
        c.repl_as(key, { "set", key, result, "PXAT", ms });
    }
    else
        c.repl_as(key, { "set", key, result, "KEEPTTL" });
}

// ─── lists ─────────────────────────────────────────────────────────────────

void cmd_lpos(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("lpos");
    const std::string_view ele = c.a[2];
    int64_t rank = 1, count = -1, maxlen = 0;
    for (int j = 3; j < c.n; ++j)
    {
        const bool more = j + 1 < c.n;
        if (ieq(c.a[j], "rank") && more)
        {
            if (!range_long(c, c.a[++j], -INT64_MAX, INT64_MAX, rank, nullptr)) return;
            if (rank == 0)
                return c.out.err("ERR RANK can't be zero: use 1 to start from the first match, 2 from the second ... "
                                 "or use negative to start from the end of the list");
        }
        else if (ieq(c.a[j], "count") && more)
        {
            if (!range_long(c, c.a[++j], 0, INT64_MAX, count, "COUNT can't be negative")) return;
        }
        else if (ieq(c.a[j], "maxlen") && more)
        {
            if (!range_long(c, c.a[++j], 0, INT64_MAX, maxlen, "MAXLEN can't be negative")) return;
        }
        else
            return c.out.syntax();
    }
    const bool from_tail = rank < 0;
    if (rank < 0) rank = -rank;
    const std::string_view t = live_type(c, c.a[1]);
    if (t == "none") return count != -1 ? c.out.arr(0) : c.out.null();
    if (t != "list") return c.out.wrongtype();
    const list_inner& l = *c.st.list_ptr(c.a[1]);
    const int64_t len = static_cast<int64_t>(l.size());
    std::vector<int64_t> found;
    int64_t matches = 0, index = 0;
    auto it = from_tail ? l.iterator_at(l.size() - 1) : l.begin();
    for (; index < len && (maxlen == 0 || index < maxlen); ++index)
    {
        if (*it == ele)
        {
            ++matches;
            if (matches >= rank)
            {
                found.push_back(from_tail ? len - index - 1 : index);
                if (count == -1 || (count && matches - rank + 1 >= count)) break;
            }
        }
        if (from_tail) { if (index + 1 < len) --it; }
        else ++it;
    }
    if (count != -1)
    {
        c.out.arr(found.size());
        for (int64_t v : found) c.out.integer(v);
    }
    else if (!found.empty())
        c.out.integer(found[0]);
    else
        c.out.null();
}

void push_x(ext_ctx& c, std::string_view verb)
{
    if (c.n < 3) return c.out.arity(verb == "lpush" ? "lpushx" : "rpushx");
    const std::string_view t = live_type(c, c.a[1]);
    if (t == "none") return c.out.integer(0);
    if (t != "list") return c.out.wrongtype();
    std::vector<std::string_view> v(c.a, c.a + c.n);
    v[0] = verb;
    c.core(v);
}
void cmd_lpushx(ext_ctx& c) { push_x(c, "lpush"); }
void cmd_rpushx(ext_ctx& c) { push_x(c, "rpush"); }

// Up to `count` elements popped from one end of the list at `key`, answered [key, [elements]].
void pop_range(ext_ctx& c, std::string_view key, bool left, int64_t count)
{
    const size_t len = c.st.list_ptr(key)->size();
    const size_t k = static_cast<size_t>(std::min<int64_t>(count, static_cast<int64_t>(len)));
    const std::string kk(key);
    c.out.arr(2);
    c.out.bulk(kk);
    c.out.arr(k);
    for (size_t i = 0; i < k; ++i) c.st.pop_with(kk, left, [&](std::string_view v) { c.out.bulk(v); });
    c.notify('l', left ? "lpop" : "rpop", kk);
    if (!c.st.exists(kk)) c.notify('g', "del", kk);
    const std::string ks = std::to_string(k);
    c.repl_as(kk, { left ? "lpop" : "rpop", kk, ks });
}

bool where_of(ext_ctx& c, std::string_view s, bool& left)
{
    if (ieq(s, "left")) left = true;
    else if (ieq(s, "right")) left = false;
    else { c.out.syntax(); return false; }
    return true;
}

void lmpop(ext_ctx& c, bool block)
{
    const int ni = block ? 2 : 1;
    if (c.n < ni + 3) return c.out.arity(block ? "blmpop" : "lmpop");
    int64_t numkeys = 0;
    if (!range_long(c, c.a[ni], 1, INT64_MAX, numkeys, "numkeys should be greater than 0")) return;
    // More keys than arguments is the syntax error the index below would find, said before the sum can overflow.
    if (numkeys >= c.n) return c.out.syntax();
    const int64_t wi = ni + numkeys + 1;
    if (wi >= c.n) return c.out.syntax();
    bool left = true;
    if (!where_of(c, c.a[wi], left)) return;
    int64_t count = -1;
    for (int64_t j = wi + 1; j < c.n; ++j)
    {
        if (count == -1 && ieq(c.a[j], "count") && j + 1 < c.n)
        {
            if (!range_long(c, c.a[++j], 1, INT64_MAX, count, "count should be greater than 0")) return;
        }
        else
            return c.out.syntax();
    }
    if (count == -1) count = 1;
    double secs = 0;
    if (block && !block_timeout(c, c.a[1], secs)) return;
    std::vector<std::string_view> keys(c.a + ni + 1, c.a + wi);
    for (auto k : keys)
    {
        const std::string_view t = live_type(c, k);
        // Woken for a key that is no list now (LPUSH, DEL, SET in one transaction), it waits on as Redis's does.
        if (t == "none" || (t != "list" && c.waking())) continue;
        if (t != "list") return c.out.wrongtype();
        return pop_range(c, k, left, count);
    }
    if (!block) return c.out.null_array();
    c.block(keys, secs);
}
void cmd_lmpop(ext_ctx& c) { lmpop(c, false); }
void cmd_blmpop(ext_ctx& c) { lmpop(c, true); }

void blmove(ext_ctx& c, bool rpl)
{
    if (c.n != (rpl ? 4 : 6)) return c.out.arity(rpl ? "brpoplpush" : "blmove");
    bool from_left = false, to_left = true;
    if (!rpl && (!where_of(c, c.a[3], from_left) || !where_of(c, c.a[4], to_left))) return;
    double secs = 0;
    if (!block_timeout(c, c.a[rpl ? 3 : 5], secs)) return;
    std::string_view t = live_type(c, c.a[1]);
    if (t != "none" && t != "list" && c.waking()) t = "none";
    if (t != "none" && t != "list") return c.out.wrongtype();
    if (t == "none")
    {
        if (c.in_multi() || c.in_script()) return c.out.null();
        c.block({ c.a[1] }, secs);
        return;
    }
    c.core({ "lmove", c.a[1], c.a[2], from_left ? "LEFT" : "RIGHT", to_left ? "LEFT" : "RIGHT" });
}
void cmd_blmove(ext_ctx& c) { blmove(c, false); }
void cmd_brpoplpush(ext_ctx& c) { blmove(c, true); }

void lmovem(ext_ctx& c, bool block)
{
    const int opt = block ? 6 : 5;
    if (c.n < opt) return c.out.arity(block ? "blmovem" : "lmovem");
    bool from_left = false, to_left = false;
    if (!where_of(c, c.a[3], from_left) || !where_of(c, c.a[4], to_left)) return;
    double secs = 0;
    if (block && !block_timeout(c, c.a[5], secs)) return;
    bool exactly = false, obo = false;
    int64_t count = 1;
    if (c.n != opt)
    {
        if (c.n - opt != 3) return c.out.syntax();
        if (ieq(c.a[opt], "count")) exactly = false;
        else if (ieq(c.a[opt], "exactly")) exactly = true;
        else return c.out.syntax();
        if (!range_long(c, c.a[opt + 1], 1, INT64_MAX, count, "count should be greater than 0")) return;
        if (ieq(c.a[opt + 2], "obo")) obo = true;
        else if (ieq(c.a[opt + 2], "bulk")) obo = false;
        else return c.out.syntax();
    }
    const std::string_view src = c.a[1], dst = c.a[2];
    std::string_view st = live_type(c, src);
    if (st != "none" && st != "list" && block && c.waking()) st = "none";
    if (st != "none" && st != "list") return c.out.wrongtype();
    const int64_t srclen = st == "none" ? 0 : static_cast<int64_t>(c.st.list_ptr(src)->size());
    if (block && srclen < (exactly ? count : 1))
    {
        if (c.in_multi() || c.in_script()) return c.out.null_array();
        c.block({ src }, secs);
        return;
    }
    int64_t k = 0;
    if (exactly)
    {
        if (srclen < count) return c.out.null_array();
        k = count;
    }
    else
        k = std::min(count, srclen);
    if (k == 0) return c.out.null_array();
    const std::string_view dt = live_type(c, dst);
    if (dt != "none" && dt != "list") return c.out.wrongtype();
    const bool same = src == dst;
    std::vector<std::string> vals;
    vals.reserve(static_cast<size_t>(k));
    for (int64_t i = 0; i < k; ++i)
        c.st.pop_with(src, from_left, [&](std::string_view v) { vals.emplace_back(v); });
    if (obo ? to_left : !from_left) std::reverse(vals.begin(), vals.end());
    if (!same && dt == "none") c.notify('n', "new", dst);
    c.out.arr(vals.size());
    for (const auto& v : vals) c.out.bulk(v);
    for (size_t i = 0; i < vals.size(); ++i) c.st.push_len(dst, to_left ? vals[vals.size() - 1 - i] : vals[i], to_left);
    c.notify('l', to_left ? "lpush" : "rpush", dst);
    c.notify('l', from_left ? "lpop" : "rpop", src);
    if (!same && !c.st.exists(src)) c.notify('g', "del", src);
    const std::string ks = std::to_string(k);
    c.repl_as(src, { "lmovem", src, dst, from_left ? "LEFT" : "RIGHT", to_left ? "LEFT" : "RIGHT", "EXACTLY", ks,
                     obo ? "OBO" : "BULK" });
    c.ready(dst);
}
void cmd_lmovem(ext_ctx& c) { lmovem(c, false); }
void cmd_blmovem(ext_ctx& c) { lmovem(c, true); }

// ─── SORT, SORT_RO ─────────────────────────────────────────────────────────

// Redis Cluster's patternHashSlot: the slot a pattern's {tag} names, -1 where the pattern may reach any slot.
int pattern_slot(std::string_view p)
{
    int s = -1;
    for (size_t i = 0; i < p.size(); ++i)
    {
        const char ch = p[i];
        if (ch == '*' || ch == '?' || ch == '[') return -1;
        if (ch == '\\') return -1;
        if (s == -1 && ch == '{') s = static_cast<int>(i);
        else if (s >= 0 && ch == '}' && i == static_cast<size_t>(s) + 1) return -1;
        else if (s >= 0 && ch == '}')
            return static_cast<int>(cache_slot_of(p.substr(static_cast<size_t>(s) + 1, i - static_cast<size_t>(s) - 1)));
    }
    return -1;
}

// The value a BY or GET pattern names for one element, as lookupKeyByPattern finds it: "#" is the element, the first
// '*' takes it, "->field" reads a hash's field; nothing for a missing key or one of the wrong type.
std::optional<std::string> by_pattern(ext_ctx& c, std::string_view pat, std::string_view sub)
{
    if (pat == "#") return std::string(sub);
    const size_t star = pat.find('*');
    if (star == std::string_view::npos) return std::nullopt;
    std::string_view field;
    size_t fl = 0;
    const size_t arrow = pat.find("->", star + 1);
    if (arrow != std::string_view::npos && arrow + 2 < pat.size())
    {
        field = pat.substr(arrow + 2);
        fl = field.size();
    }
    std::string key(pat.substr(0, star));
    key.append(sub);
    key.append(pat.substr(star + 1, pat.size() - star - 1 - (fl ? fl + 2 : 0)));
    const std::string_view t = live_type(c, key);
    if (t == "none")
    {
        c.notify('m', "keymiss", key);
        return std::nullopt;
    }
    if (fl)
    {
        if (t != "hash") return std::nullopt;
        const auto v = c.st.hget(key, field);
        if (!v) return std::nullopt;
        return std::string(*v);
    }
    if (t != "string") return std::nullopt;
    bool wrong = false;
    const std::string* v = c.st.string_peek(key, wrong);
    if (!v) return std::nullopt;
    return *v;
}

// A double as Redis's string2d reads a sort weight.
bool sort_weight(std::string_view s, double& d)
{
    if (s.empty() || std::isspace(static_cast<unsigned char>(s[0]))) return false;
    std::string b(s);
    char* end = nullptr;
    errno = 0;
    d = std::strtod(b.c_str(), &end);
    if (end != b.c_str() + b.size()) return false;
    if (errno == ERANGE && (d == HUGE_VAL || d == -HUGE_VAL || std::fpclassify(d) == FP_ZERO)) return false;
    return !std::isnan(d);
}

void sort_cmd(ext_ctx& c, bool ro)
{
    if (c.n < 2) return c.out.arity(ro ? "sort_ro" : "sort");
    bool desc = false, alpha = false, dontsort = false;
    int64_t lstart = 0, lcount = -1;
    std::string_view by, store;
    bool has_by = false, has_store = false;
    std::vector<std::string_view> gets;
    const bool sharded = c.server().shards > 1;
    const int key_slot = sharded ? static_cast<int>(cache_slot_of(c.a[1])) : 0;
    for (int j = 2; j < c.n; ++j)
    {
        const int left = c.n - j - 1;
        const std::string_view w = c.a[j];
        if (ieq(w, "asc")) desc = false;
        else if (ieq(w, "desc")) desc = true;
        else if (ieq(w, "alpha")) alpha = true;
        else if (ieq(w, "limit") && left >= 2)
        {
            if (!pi64(c.a[j + 1], lstart) || !pi64(c.a[j + 2], lcount)) return c.out.not_int();
            j += 2;
        }
        else if (!ro && ieq(w, "store") && left >= 1) { store = c.a[++j]; has_store = true; }
        else if (ieq(w, "by") && left >= 1)
        {
            by = c.a[++j];
            has_by = true;
            if (by.find('*') == std::string_view::npos) dontsort = true;
            else if (sharded && pattern_slot(by) != key_slot)
                return c.out.err("ERR BY option of SORT denied in Cluster mode when keys formed by the pattern may "
                                 "be in different slots.");
        }
        else if (ieq(w, "get") && left >= 1)
        {
            const std::string_view g = c.a[++j];
            if (sharded && g.find('*') != std::string_view::npos && pattern_slot(g) != key_slot)
                return c.out.err("ERR GET option of SORT denied in Cluster mode when keys formed by the pattern may "
                                 "be in different slots.");
            gets.push_back(g);
        }
        else
            return c.out.syntax();
    }
    if (has_store && c.readonly_refused()) return;
    std::string_view t = live_type(c, c.a[1]);
    if (t != "none" && t != "list" && t != "set" && t != "zset") return c.out.wrongtype();
    // A set read in no order is sorted when stored or scripted, so the result is the same everywhere.
    if (dontsort && t == "set" && (has_store || c.in_script()))
    {
        dontsort = false;
        alpha = true;
        has_by = false;
    }
    std::vector<std::string> elems;
    int64_t vlen = 0;
    if (t == "list") vlen = static_cast<int64_t>(c.st.list_ptr(c.a[1])->size());
    else if (t == "set") vlen = static_cast<int64_t>(c.st.set_ptr(c.a[1])->size());
    else if (t == "zset") vlen = static_cast<int64_t>(c.st.zcard(c.a[1]));
    int64_t start = std::min(std::max<int64_t>(lstart, 0), vlen);
    lcount = std::min(std::max<int64_t>(lcount, -1), vlen);
    int64_t end = lcount < 0 ? vlen - 1 : start + lcount - 1;
    if (start >= vlen) { start = vlen - 1; end = vlen - 2; }
    if (end >= vlen) end = vlen - 1;
    if (t == "list" || t == "zset")
    {
        if (dontsort)
        {
            // In their own order, the range read directly.
            if (end >= start)
            {
                if (t == "list")
                {
                    const list_inner& l = *c.st.list_ptr(c.a[1]);
                    auto it = l.iterator_at(static_cast<size_t>(desc ? vlen - 1 - end : start));
                    for (int64_t i = start; i <= end; ++i, ++it) elems.emplace_back(*it);
                    if (desc) std::reverse(elems.begin(), elems.end());
                }
                else
                {
                    std::vector<std::pair<std::string_view, double>> r;
                    c.st.zrange(c.a[1], start, end, r, desc);
                    for (auto& [m, sc] : r) elems.emplace_back(m);
                }
            }
            end -= start;
            start = 0;
        }
        else if (t == "list")
            for (std::string_view v : *c.st.list_ptr(c.a[1])) elems.emplace_back(v);
        else
        {
            std::vector<std::pair<std::string_view, double>> r;
            c.st.zrange(c.a[1], 0, -1, r, false);
            for (auto& [m, sc] : r) elems.emplace_back(m);
        }
    }
    else if (t == "set")
        for (const auto& m : *c.st.set_ptr(c.a[1])) elems.emplace_back(m);
    const size_t N = elems.size();
    std::vector<size_t> order(N);
    for (size_t i = 0; i < N; ++i) order[i] = i;
    if (!dontsort && N)
    {
        std::vector<double> score(N, 0.0);
        std::vector<std::optional<std::string>> cmp(alpha && has_by ? N : 0);
        for (size_t i = 0; i < N; ++i)
        {
            std::optional<std::string> byv;
            if (has_by)
            {
                byv = by_pattern(c, by, elems[i]);
                if (!byv) continue;
            }
            if (alpha)
            {
                if (has_by) cmp[i] = std::move(byv);
            }
            else if (!sort_weight(has_by ? std::string_view(*byv) : std::string_view(elems[i]), score[i]))
                return c.out.err("ERR One or more scores can't be converted into double");
        }
        const auto less = [&](size_t x, size_t y) {
            int r;
            if (!alpha)
                r = score[x] > score[y] ? 1 : score[x] < score[y] ? -1 : elems[x].compare(elems[y]);
            else if (has_by)
            {
                if (!cmp[x] || !cmp[y]) r = cmp[x] == cmp[y] ? 0 : !cmp[x] ? -1 : 1;
                else r = cmp[x]->compare(*cmp[y]);
            }
            else
                r = elems[x].compare(elems[y]);
            if (desc) r = -r;
            return r < 0;
        };
        std::stable_sort(order.begin(), order.end(), less);
    }
    const size_t out_n = end >= start ? static_cast<size_t>(end - start + 1) : 0;
    const size_t outlen = gets.empty() ? out_n : gets.size() * out_n;
    if (!has_store)
    {
        c.out.arr(outlen);
        for (int64_t j = start; j <= end; ++j)
        {
            const std::string& el = elems[order[static_cast<size_t>(j)]];
            if (gets.empty()) c.out.bulk(el);
            for (auto g : gets)
            {
                const auto v = by_pattern(c, g, el);
                if (v) c.out.bulk(*v);
                else c.out.null();
            }
        }
        return;
    }
    std::vector<std::string> res;
    res.reserve(outlen);
    for (int64_t j = start; j <= end; ++j)
    {
        const std::string& el = elems[order[static_cast<size_t>(j)]];
        if (gets.empty()) res.push_back(el);
        for (auto g : gets)
        {
            auto v = by_pattern(c, g, el);
            res.push_back(v ? std::move(*v) : std::string());
        }
    }
    const std::string_view was = live_type(c, store);
    if (!res.empty())
    {
        const bool holy = c.st.blessed(store);
        c.st.del_replaced(store);
        for (const auto& v : res)
            if (c.st.push_len(store, v, false) == 0) break;
        if (holy) c.st.bless(store, true);
        note_write(c, store, was, "list");
        c.notify('l', "sortstore", store);
        c.repl_as(store, { "del", store });
        std::vector<std::string_view> push{ "rpush", store };
        for (const auto& v : res) push.push_back(v);
        c.repl_as(store, push);
        c.ready(store);
    }
    else if (was != "none")
    {
        c.st.del_replaced(store);
        c.notify('g', "del", store);
        c.repl_as(store, { "del", store });
    }
    c.touched(store);
    c.out.integer(static_cast<int64_t>(outlen));
}
void cmd_sort(ext_ctx& c) { sort_cmd(c, false); }
void cmd_sort_ro(ext_ctx& c) { sort_cmd(c, true); }

// ─── MIGRATE ───────────────────────────────────────────────────────────────
// The keys sent as RESTOREs over a socket of its own, waited on as Redis waits (the shard stands still meanwhile),
// and dropped here once the target took them unless COPY is given; the payloads are DUMP's, so the target is a
// socketley.

struct migrate_link
{
    int fd{-1};
    int64_t timeout_ms{1000};
    bool timed_out{false};
    std::string in;

    ~migrate_link() { if (fd >= 0) ::close(fd); }

    bool wait(short ev)
    {
        pollfd p{ fd, ev, 0 };
        for (;;)
        {
            const int r = ::poll(&p, 1, static_cast<int>(std::min<int64_t>(timeout_ms, INT_MAX)));
            if (r > 0) return true;
            if (r == 0) { timed_out = true; return false; }
            if (errno != EINTR) return false;
        }
    }

    bool open(const std::string& host, const std::string& port)
    {
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        if (::getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res) return false;
        bool ok = false;
        for (addrinfo* ai = res; ai && !ok; ai = ai->ai_next)
        {
            fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, ai->ai_protocol);
            if (fd < 0) continue;
            if (::connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) ok = true;
            // Writable is connected, as Redis's blocking connect takes it: a refusal shows at the first write.
            else if (errno == EINPROGRESS && wait(POLLOUT)) ok = true;
            if (!ok) { ::close(fd); fd = -1; }
        }
        ::freeaddrinfo(res);
        if (ok)
        {
            const int one = 1;
            ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        }
        return ok;
    }

    bool send_all(std::string_view b)
    {
        size_t at = 0;
        while (at < b.size())
        {
            const ssize_t w = ::send(fd, b.data() + at, b.size() - at, MSG_NOSIGNAL);
            if (w > 0) { at += static_cast<size_t>(w); continue; }
            if (w < 0 && errno == EINTR) continue;
            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && wait(POLLOUT)) continue;
            return false;
        }
        return true;
    }

    // One reply line without its CRLF, as connSyncReadLine reads one.
    bool line(std::string& out)
    {
        for (;;)
        {
            const size_t nl = in.find("\r\n");
            if (nl != std::string::npos)
            {
                out.assign(in, 0, nl);
                in.erase(0, nl + 2);
                return true;
            }
            if (in.size() > 64 * 1024) return false;
            char buf[4096];
            const ssize_t r = ::recv(fd, buf, sizeof buf, 0);
            if (r > 0) { in.append(buf, static_cast<size_t>(r)); continue; }
            if (r < 0 && errno == EINTR) continue;
            if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && wait(POLLIN)) continue;
            return false;
        }
    }
};

void resp_arg(std::string& b, std::string_view s)
{
    b += '$';
    b += std::to_string(s.size());
    b += "\r\n";
    b.append(s);
    b += "\r\n";
}

void cmd_migrate(ext_ctx& c)
{
    if (c.n < 6) return c.out.arity("migrate");
    bool copy = false, replace = false;
    std::string_view user, pass;
    bool has_user = false, has_pass = false;
    int first_key = 3, num_keys = 1;
    for (int j = 6; j < c.n; ++j)
    {
        const int more = c.n - 1 - j;
        const std::string_view w = c.a[j];
        if (ieq(w, "copy")) copy = true;
        else if (ieq(w, "replace")) replace = true;
        else if (ieq(w, "auth"))
        {
            if (!more) return c.out.syntax();
            pass = c.a[++j];
            has_pass = true;
        }
        else if (ieq(w, "auth2"))
        {
            if (more < 2) return c.out.syntax();
            user = c.a[++j];
            pass = c.a[++j];
            has_user = has_pass = true;
        }
        else if (ieq(w, "keys"))
        {
            if (!c.a[3].empty())
                return c.out.err("ERR When using MIGRATE KEYS option, the key argument must be set to the empty string");
            first_key = j + 1;
            num_keys = c.n - j - 1;
            break;
        }
        else
            return c.out.syntax();
    }
    int64_t timeout = 0, dbid = 0;
    if (!pi64(c.a[5], timeout) || !pi64(c.a[4], dbid)) return c.out.not_int();
    if (timeout <= 0) timeout = 1000;
    std::vector<std::string_view> keys;
    for (int j = 0; j < num_keys; ++j)
    {
        if (live_type(c, c.a[first_key + j]) != "none") keys.push_back(c.a[first_key + j]);
        else c.notify('m', "keymiss", c.a[first_key + j]);
    }
    if (keys.empty()) return c.out.simple("NOKEY");

    migrate_link link;
    link.timeout_ms = timeout;
    if (!link.open(std::string(c.a[1]), std::string(c.a[2])))
        return c.out.err("IOERR error or timeout connecting to the client");
    std::string cmd;
    if (has_pass)
    {
        cmd += has_user ? "*3\r\n" : "*2\r\n";
        resp_arg(cmd, "AUTH");
        if (has_user) resp_arg(cmd, user);
        resp_arg(cmd, pass);
    }
    cmd += "*2\r\n";
    resp_arg(cmd, "SELECT");
    resp_arg(cmd, i64s(dbid));
    std::vector<std::string_view> sent;
    for (auto k : keys)
    {
        int64_t ttl = c.st.get_pttl(k);
        if (ttl == -2) continue;
        if (ttl < 0) ttl = 0;
        else if (ttl < 1) ttl = 1;
        std::string payload;
        if (!c.st.dump_key(k, payload)) continue;
        sent.push_back(k);
        cmd += replace ? "*5\r\n" : "*4\r\n";
        resp_arg(cmd, "RESTORE");
        resp_arg(cmd, k);
        resp_arg(cmd, i64s(ttl));
        resp_arg(cmd, payload);
        if (replace) resp_arg(cmd, "REPLACE");
    }
    if (!link.send_all(cmd)) return c.out.err("IOERR error or timeout writing to target instance");
    std::string auth_r, select_r, r;
    if (has_pass && !link.line(auth_r)) return c.out.err("IOERR error or timeout reading to target instance");
    if (!link.line(select_r)) return c.out.err("IOERR error or timeout reading to target instance");
    bool target_err = false, sock_err = false;
    std::vector<std::string_view> del{ "del" };
    for (auto k : sent)
    {
        if (!link.line(r)) { sock_err = true; break; }
        const bool bad = (has_pass && !auth_r.empty() && auth_r[0] == '-') || (!select_r.empty() && select_r[0] == '-') ||
                         (!r.empty() && r[0] == '-');
        if (bad)
        {
            if (!target_err)
            {
                target_err = true;
                const std::string& e = has_pass && !auth_r.empty() && auth_r[0] == '-' ? auth_r
                                       : !select_r.empty() && select_r[0] == '-' ? select_r : r;
                c.out.err("ERR Target instance replied with error: " + e.substr(1));
            }
        }
        else if (!copy)
        {
            c.st.del(k);
            c.touched(k);
            c.notify('g', "del", k);
            del.push_back(k);
        }
    }
    if (del.size() > 1) c.repl_as(del[1], del);
    if (target_err) return;
    if (sock_err) return c.out.err("IOERR error or timeout reading to target instance");
    c.out.ok();
}

// ─── BLESS ─────────────────────────────────────────────────────────────────

bool scan_cursor(std::string_view s, uint64_t& v)
{
    if (s.empty() || s.size() > 20) return false;
    unsigned __int128 acc = 0;
    for (char ch : s)
    {
        if (ch < '0' || ch > '9') return false;
        acc = acc * 10 + static_cast<unsigned>(ch - '0');
    }
    if (acc > UINT64_MAX) return false;
    v = static_cast<uint64_t>(acc);
    return true;
}

// A blessed key's place in BLESS SCAN's walk: its hash, never 0, so a cursor names where the walk goes on.
uint64_t bless_pos(std::string_view k)
{
    return (socketley::xxhash::xxh3_64(k.data(), k.size()) >> 1) + 1;
}

void cmd_bless(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("bless");
    const std::string_view sub = c.a[1];
    const auto sub_arity = [&](std::string_view name) {
        c.out.err("ERR wrong number of arguments for 'bless|" + std::string(name) + "' command");
    };
    if (ieq(sub, "set") || ieq(sub, "clear"))
    {
        const bool add = ieq(sub, "set");
        if (c.n != 4) return sub_arity(add ? "set" : "clear");
        if (c.readonly_refused()) return;
        if (!ieq(c.a[3], "no-evict")) return c.out.syntax();
        if (live_type(c, c.a[2]) == "none") return c.out.err("ERR no such key");
        if (c.st.blessed(c.a[2]) == add) return c.out.integer(0);
        c.st.bless(c.a[2], add);
        c.touched(c.a[2]);
        c.notify('g', add ? "bless" : "unbless", c.a[2]);
        c.repl();
        return c.out.integer(1);
    }
    if (ieq(sub, "get"))
    {
        if (c.n != 3) return sub_arity("get");
        if (live_type(c, c.a[2]) == "none")
        {
            c.notify('m', "keymiss", c.a[2]);
            return c.out.err("ERR no such key");
        }
        if (!c.st.blessed(c.a[2])) return c.out.arr(0);
        c.out.arr(1);
        return c.out.bulk("NO-EVICT");
    }
    if (ieq(sub, "scan"))
    {
        if (c.n < 4) return sub_arity("scan");
        uint64_t cursor = 0;
        if (!scan_cursor(c.a[2], cursor)) return c.out.err("ERR invalid cursor");
        if (!ieq(c.a[3], "no-evict")) return c.out.syntax();
        int64_t count = 1024;
        if (c.n == 6)
        {
            if (!ieq(c.a[4], "count")) return c.out.syntax();
            if (!pi64(c.a[5], count)) return c.out.not_int();
            if (count < 1) return c.out.err("ERR value is out of range, value must between 1 and 9223372036854775807");
        }
        else if (c.n != 4)
            return c.out.syntax();
        std::vector<std::pair<uint64_t, std::string_view>> walk;
        for (const auto& k : c.st.blessed_keys())
        {
            const uint64_t pos = bless_pos(k);
            if (pos >= cursor) walk.emplace_back(pos, k);
        }
        std::sort(walk.begin(), walk.end());
        std::vector<std::string_view> found;
        uint64_t next = 0;
        size_t i = 0;
        for (int64_t taken = 0; i < walk.size(); ++taken)
        {
            if (taken >= count && walk[i].first != walk[i - 1].first) { next = walk[i].first; break; }
            if (c.st.get_pttl(walk[i].second) != -2) found.push_back(walk[i].second);
            ++i;
        }
        c.out.arr(2);
        c.out.bulk(std::to_string(next));
        c.out.arr(found.size());
        for (auto k : found) c.out.bulk(k);
        return;
    }
    c.out.err("ERR unknown subcommand '" + std::string(sub) + "'. Try BLESS HELP.");
}

constexpr ext_cmd cmds[] = {
    {"getex", cmd_getex, xf_write},
    {"digest", cmd_digest, 0},
    {"delex", cmd_delex, xf_write},
    {"lcs", cmd_lcs, 0},
    {"msetnx", cmd_msetnx, xf_write},
    {"msetex", cmd_msetex, xf_write},
    {"increx", cmd_increx, xf_write},
    {"lpos", cmd_lpos, 0},
    {"lpushx", cmd_lpushx, xf_write},
    {"rpushx", cmd_rpushx, xf_write},
    {"lmpop", cmd_lmpop, xf_write},
    {"blmpop", cmd_blmpop, xf_write | xf_block},
    {"blmove", cmd_blmove, xf_write | xf_block},
    {"brpoplpush", cmd_brpoplpush, xf_write | xf_block},
    {"lmovem", cmd_lmovem, xf_write},
    {"blmovem", cmd_blmovem, xf_write | xf_block},
    {"sort", cmd_sort, 0},
    {"sort_ro", cmd_sort_ro, 0},
    {"migrate", cmd_migrate, xf_write},
    {"bless", cmd_bless, 0},
};

}   // namespace

ext_family ext_family_core()
{
    return { cmds, std::size(cmds) };
}
