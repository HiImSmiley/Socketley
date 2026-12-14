// The deadlines Redis 8 gives a hash's fields and a set's members (HEXPIRE and its kin, HGETEX, HSETEX, HGETDEL,
// SADDEX, SEXPIRE and its kin), and the rest of the hash and set commands the core lacked: HINCRBYFLOAT, HRANDFIELD,
// HIMPORT, SINTERCARD, SUNIONCARD and SDIFFCARD.  The deadlines themselves live in the store (member_ttl.h); this file
// answers the commands and tells the clients, the followers and the journal what expired.
#include "cache_instance.h"
#include "cache_ext.h"
#include "cache_ext_impl.h"
#include "cache_ext_state.h"
#include "cache_store.h"
#include "hll.h"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <random>
#include <unordered_set>

#include "../../shared/ipc/cache_command.h"
#include "../../shared/util/wall_clock.h"

// What reaches into the instance: the counters, the replication record of an effect, the store's observer.
struct core_ttl
{
    // Members of `key` that expired, as Redis tells it: the notifications, the counters, an HDEL or SREM to the
    // followers and the journal, and the WATCH and tracking of the key.
    static void expired(void* ctx, std::string_view key, bool hash, const std::vector<std::string>& members,
                        bool key_gone, bool active)
    {
        auto& ci = *static_cast<cache_instance*>(ctx);
        ci.m_stat_expired_subkeys += members.size();
        if (active) ci.m_stat_expired_subkeys_active += members.size();
        std::vector<std::string_view> rec;
        rec.reserve(members.size() + 2);
        rec.emplace_back(hash ? "HDEL" : "SREM");
        rec.emplace_back(key);
        for (const auto& m : members) rec.emplace_back(m);
        // What expired is no write of the command that happened to find it, so it is not counted as one.
        const uint64_t seq = ci.m_write_seq;
        log(ci, key, rec);
        ci.m_write_seq = seq;
        // A Redis replica hears one HDEL or SREM per member, at once.
        if (SOCKETLEY_UNLIKELY(ci.m_xs && !ci.m_xs->rreplicas.empty()))
            for (const auto& m : members) ci.rrepl_send_now({hash ? "HDEL" : "SREM", std::string(key), m});
        if (!key_gone || active) ci.keyspace_notify(hash ? nk_hash : nk_set, hash ? "hexpired" : "sexpired", key);
        if (key_gone) ci.keyspace_notify(nk_generic, "del", key);
        ci.note_key_written(key);
        if (SOCKETLEY_UNLIKELY(!ci.m_trackers.empty())) ci.tracking_invalidate(key, nullptr);
    }

    // An effect to the followers and the journal, as ext_ctx::repl_as writes it.
    static void log(cache_instance& ci, std::string_view key, const std::vector<std::string_view>& args)
    {
        if (!ci.write_done()) return;
        if (key.find(' ') != std::string_view::npos || key.find('\n') != std::string_view::npos)
        {
            ci.repl_unfaithful(key);
            return;
        }
        std::string rec = "rapply ";
        rec.append(key.empty() ? std::string_view("-") : key);
        rec.push_back(' ');
        socketley::stream_args_encode(rec, args.data(), args.size());
        ci.replicate_command(rec);
    }

    // Members a command deleted because the deadline it gave had passed, which Redis counts as expired.
    static void count(cache_instance& ci, size_t n) { ci.m_stat_expired_subkeys += n; }

    // This connection's HIMPORT fieldsets, made at the first.
    static std::vector<client_meta::fieldset>* fieldsets(client_connection* conn, bool make)
    {
        if (!conn) return nullptr;
        if (!conn->cl_meta)
        {
            if (!make) return nullptr;
            conn->cl_meta = std::make_unique<client_meta>();
        }
        return &conn->cl_meta->fieldsets;
    }
};

void cache_instance::attach_member_expiry()
{
    m_store.on_member_expired(&core_ttl::expired, this);
    m_store.on_key_expired(&cache_instance::rrepl_key_expired, this);
}

void cache_instance::expire_named_members(const std::string_view* args, int argc)
{
    thread_local std::vector<std::string_view> keys;
    keys.clear();
    cache_spec_keys(args, argc, keys, false);
    if (keys.empty()) return;
    const int64_t now = socketley::wall::now_ms();
    for (std::string_view k : keys) m_store.expire_members(k, now, false);
}

bool cache_instance::himport_spelled(client_connection* conn, const std::string_view* args, int argc,
                                     std::vector<std::string>& out)
{
    if (argc < 4) return false;
    out.clear();
    out.emplace_back(args[0]);
    out.emplace_back("SETFIELDS");
    out.emplace_back(args[2]);
    // A fieldset this connection lacks (-2) or one the values do not fit (-1) is told to the owner, which answers
    // WRONGTYPE before either, as Redis does.
    out.emplace_back("-2");
    const auto* sets = core_ttl::fieldsets(conn, false);
    if (!sets) return true;
    for (const auto& fs : *sets)
    {
        if (fs.name != args[3]) continue;
        if (static_cast<size_t>(argc - 4) != fs.fields.size())
        {
            out.back() = "-1";
            return true;
        }
        out.back() = std::to_string(fs.fields.size());
        for (const auto& f : fs.fields) out.push_back(f);
        for (size_t i = 0; i < fs.fields.size(); ++i) out.emplace_back(args[4 + fs.order[i]]);
        return true;
    }
    return true;
}

namespace
{

constexpr std::string_view oom_text = "OOM command not allowed when used memory > 'maxmemory'.";
// The farthest deadline Redis keeps for a field or a member: 48 bits of milliseconds, a quarter of them.
constexpr int64_t sub_max_ms = 0x0000FFFFFFFFFFFFll >> 2;

// ─── small helpers ─────────────────────────────────────────────────────────

enum class held { none, hash, set, other };

// What `key` holds, its own deadline looked at first.
held holds(ext_ctx& c, std::string_view key)
{
    c.st.check_expiry(key);
    const std::string_view t = c.st.type(key);
    if (t == "none") return held::none;
    if (t == "hash") return held::hash;
    if (t == "set") return held::set;
    return held::other;
}

std::string i64s(int64_t v) { return std::to_string(v); }

// A long in [lo, hi] as getRangeLongFromObjectOrReply reads it, `msg` answering both a non-number and one out of range.
bool range_long(ext_ctx& c, std::string_view s, int64_t lo, int64_t hi, int64_t& v, const char* msg)
{
    const bool num = pi64(s, v);
    if (num && v >= lo && v <= hi) return true;
    if (msg) c.out.err(std::string("ERR ") + msg);
    else if (!num) c.out.not_int();
    else c.out.err("ERR value is out of range, value must between " + i64s(lo) + " and " + i64s(hi));
    return false;
}

// A deadline argument as Redis's parseSubkeyExpireTime reads it: `base` added (now for EX and PX, 0 for the AT forms).
bool sub_time(ext_ctx& c, std::string_view s, bool seconds, int64_t base, int64_t& at)
{
    int64_t v = 0;
    if (!pi64(s, v)) { c.out.not_int(); return false; }
    if (v < 0) { c.out.err("ERR invalid expire time, must be >= 0"); return false; }
    const auto bad = [&] {
        c.out.err("ERR invalid expire time in '" + lower(c.a[0]) + "' command");
        return false;
    };
    if (seconds)
    {
        if (v > sub_max_ms / 1000) return bad();
        v *= 1000;
    }
    if (v > sub_max_ms - base) return bad();
    at = v + base;
    return true;
}

// The members' names as the arguments that named them, for a record or a reply.
struct names
{
    std::vector<std::string_view> v;
    void add(std::string_view s) { v.push_back(s); }
    bool empty() const { return v.empty(); }
    size_t size() const { return v.size(); }
};

// An effect to the followers: `head` then the names.
void repl_names(ext_ctx& c, std::string_view key, std::initializer_list<std::string_view> head, const names& n)
{
    std::vector<std::string_view> a(head);
    a.insert(a.end(), n.v.begin(), n.v.end());
    c.repl_as(key, a);
}

// The key a command emptied is gone: Redis's "del" for it.
void gone_if_empty(ext_ctx& c, std::string_view key, held was)
{
    if (was != held::none && !c.st.exists(key)) c.notify('g', "del", key);
}

bool member_of(ext_ctx& c, std::string_view key, bool hash, std::string_view m)
{
    if (hash)
    {
        const hash_inner* h = c.st.hash_ptr(key);
        return h && h->contains(m);
    }
    return c.st.sismember(key, m);
}

bool take(ext_ctx& c, std::string_view key, bool hash, std::string_view m)
{
    return hash ? c.st.hdel(key, m) : c.st.srem(key, m);
}

// ─── HEXPIRE, HPEXPIRE, HEXPIREAT, HPEXPIREAT, SEXPIRE, SPEXPIRE, SEXPIREAT, SPEXPIREAT ─────

enum : int { c_nx = 1, c_xx = 2, c_gt = 4, c_lt = 8 };

struct expire_args
{
    int64_t at{0};
    int count_at{-1};   // the numfields argument
    int first{-1};
    int count{0};
    int cond{0};
};

// The deadline at a[2], then FIELDS (MEMBERS) and the conditions in any order, as parseHashCommandArgs reads them.
bool parse_expire(ext_ctx& c, bool hash, bool seconds, int64_t base, expire_args& o)
{
    if (!sub_time(c, c.a[2], seconds, base, o.at)) return false;
    const std::string_view kw = hash ? "fields" : "members";
    for (int i = 3; i < c.n; ++i)
    {
        const std::string_view arg = c.a[i];
        if (ieq(arg, kw))
        {
            if (o.count_at != -1)
            {
                c.out.err(hash ? "ERR FIELDS keyword specified multiple times"
                               : "ERR MEMBERS keyword specified multiple times");
                return false;
            }
            if (i >= c.n - 2)
            {
                c.out.err(hash ? "ERR FIELDS requires at least numfields and one field argument"
                               : "ERR MEMBERS requires at least nummembers and one member argument");
                return false;
            }
            int64_t num = 0;
            if (!range_long(c, c.a[i + 1], 1, INT_MAX, num,
                            hash ? "Parameter `numFields` should be greater than 0"
                                 : "Parameter `numMembers` should be greater than 0"))
                return false;
            o.count_at = i + 1;
            o.first = i + 2;
            if (num > c.n - o.first)
            {
                c.out.err("ERR wrong number of arguments");
                return false;
            }
            o.count = static_cast<int>(num);
            i = o.first + o.count - 1;
            continue;
        }
        if (ieq(arg, "nx")) o.cond |= c_nx;
        else if (ieq(arg, "xx")) o.cond |= c_xx;
        else if (ieq(arg, "gt")) o.cond |= c_gt;
        else if (ieq(arg, "lt")) o.cond |= c_lt;
        else
        {
            c.out.err("ERR unknown argument: " + std::string(arg));
            return false;
        }
    }
    if (o.count_at == -1)
    {
        c.out.err(hash ? "ERR missing FIELDS argument" : "ERR missing MEMBERS argument");
        return false;
    }
    if (__builtin_popcount(static_cast<unsigned>(o.cond)) > 1)
    {
        c.out.err("ERR Multiple condition flags specified");
        return false;
    }
    return true;
}

// One member given a deadline: -2 none, 0 a condition refused it, 1 set, 2 deleted for a deadline already passed.
int expire_one(ext_ctx& c, std::string_view key, bool hash, std::string_view m, int64_t at, int cond, int64_t now)
{
    if (!member_of(c, key, hash, m)) return -2;
    const int64_t prev = c.st.member_ttl(key, m);
    // A follower sets what its leader decided, as Redis obeys its master.
    if (!(c.applying() && !hash))
    {
        if (prev < 0)
        {
            if (cond & (c_xx | c_gt)) return 0;
        }
        else
        {
            if ((cond & c_nx) || ((cond & c_gt) && prev >= at) || ((cond & c_lt) && prev <= at)) return 0;
            if (hash && prev == at) return 1;
        }
    }
    if (at <= now)
    {
        take(c, key, hash, m);
        return 2;
    }
    c.st.set_member_ttl(key, m, at);
    return 1;
}

void expire_generic(ext_ctx& c, bool hash, bool seconds, bool absolute)
{
    const std::string_view key = c.a[1];
    const held h = holds(c, key);
    if (h != held::none && h != (hash ? held::hash : held::set)) return c.out.wrongtype();
    const int64_t now = c.now_ms();
    expire_args o;
    if (!parse_expire(c, hash, seconds, absolute ? 0 : now, o)) return;
    c.out.arr(static_cast<size_t>(o.count));
    if (h == held::none)
    {
        for (int i = 0; i < o.count; ++i) c.out.integer(-2);
        return;
    }
    names updated, deleted;
    for (int i = 0; i < o.count; ++i)
    {
        const std::string_view m = c.a[o.first + i];
        const int r = expire_one(c, key, hash, m, o.at, o.cond, now);
        if (r == 1) updated.add(m);
        else if (r == 2) deleted.add(m);
        c.out.integer(r);
    }
    if (!deleted.empty())
    {
        if (hash) core_ttl::count(c.ci, deleted.size());
        repl_names(c, key, {hash ? "HDEL" : "SREM", key}, deleted);
        c.notify(hash ? 'h' : 's', hash ? "hdel" : "srem", key);
    }
    if (!updated.empty())
    {
        c.notify(hash ? 'h' : 's', hash ? "hexpire" : "sexpire", key);
        const std::string when = i64s(o.at);
        const std::string cnt = i64s(static_cast<int64_t>(updated.size()));
        repl_names(c, key, {hash ? "HPEXPIREAT" : "SPEXPIREAT", key, when, hash ? "FIELDS" : "MEMBERS", cnt}, updated);
        c.ttl_marked();
    }
    gone_if_empty(c, key, h);
}

void cmd_hexpire(ext_ctx& c) { expire_generic(c, true, true, false); }
void cmd_hpexpire(ext_ctx& c) { expire_generic(c, true, false, false); }
void cmd_hexpireat(ext_ctx& c) { expire_generic(c, true, true, true); }
void cmd_hpexpireat(ext_ctx& c) { expire_generic(c, true, false, true); }
void cmd_sexpire(ext_ctx& c) { expire_generic(c, false, true, false); }
void cmd_spexpire(ext_ctx& c) { expire_generic(c, false, false, false); }
void cmd_sexpireat(ext_ctx& c) { expire_generic(c, false, true, true); }
void cmd_spexpireat(ext_ctx& c) { expire_generic(c, false, false, true); }

// ─── HTTL, HPTTL, HEXPIRETIME, HPEXPIRETIME, HPERSIST and their set twins ───

// FIELDS (MEMBERS) at a[2] and a count at a[3] that matches what follows, as httlGenericCommand reads them.
bool fixed_block(ext_ctx& c, bool hash, int64_t& num)
{
    if (!ieq(c.a[2], hash ? "fields" : "members"))
    {
        c.out.err(hash ? "ERR Mandatory argument FIELDS is missing or not at the right position"
                       : "ERR Mandatory argument MEMBERS is missing or not at the right position");
        return false;
    }
    if (!range_long(c, c.a[3], 1, INT64_MAX, num,
                    hash ? "Number of fields must be a positive integer" : "Number of members must be a positive integer"))
        return false;
    if (num != c.n - 4)
    {
        c.out.err(hash ? "ERR The `numfields` parameter must match the number of arguments"
                       : "ERR The `nummembers` parameter must match the number of arguments");
        return false;
    }
    return true;
}

void ttl_generic(ext_ctx& c, bool hash, bool seconds, bool absolute)
{
    const std::string_view key = c.a[1];
    const held h = holds(c, key);
    if (h != held::none && h != (hash ? held::hash : held::set)) return c.out.wrongtype();
    int64_t num = 0;
    if (!fixed_block(c, hash, num)) return;
    const int64_t now = c.now_ms();
    const int64_t base = absolute ? 0 : now;
    c.out.arr(static_cast<size_t>(num));
    for (int i = 4; i < c.n; ++i)
    {
        const std::string_view m = c.a[i];
        if (h == held::none || !member_of(c, key, hash, m)) { c.out.integer(-2); continue; }
        const int64_t at = c.st.member_ttl(key, m);
        if (at < 0) c.out.integer(-1);
        else if (at < now) c.out.integer(-2);
        else c.out.integer(seconds ? (at + 999 - base) / 1000 : at - base);
    }
}

void cmd_httl(ext_ctx& c) { ttl_generic(c, true, true, false); }
void cmd_hpttl(ext_ctx& c) { ttl_generic(c, true, false, false); }
void cmd_hexpiretime(ext_ctx& c) { ttl_generic(c, true, true, true); }
void cmd_hpexpiretime(ext_ctx& c) { ttl_generic(c, true, false, true); }
void cmd_sttl(ext_ctx& c) { ttl_generic(c, false, true, false); }
void cmd_spttl(ext_ctx& c) { ttl_generic(c, false, false, false); }
void cmd_sexpiretime(ext_ctx& c) { ttl_generic(c, false, true, true); }
void cmd_spexpiretime(ext_ctx& c) { ttl_generic(c, false, false, true); }

void persist_generic(ext_ctx& c, bool hash)
{
    const std::string_view key = c.a[1];
    const held h = holds(c, key);
    if (h != held::none && h != (hash ? held::hash : held::set)) return c.out.wrongtype();
    int64_t num = 0;
    if (!fixed_block(c, hash, num)) return;
    c.out.arr(static_cast<size_t>(num));
    const int64_t now = c.now_ms();
    names done;
    for (int i = 4; i < c.n; ++i)
    {
        const std::string_view m = c.a[i];
        if (h == held::none || !member_of(c, key, hash, m)) { c.out.integer(-2); continue; }
        const int64_t at = c.st.member_ttl(key, m);
        if (at < 0) { c.out.integer(-1); continue; }
        if (at < now && !c.applying()) { c.out.integer(-2); continue; }
        c.st.set_member_ttl(key, m, member_deadlines::none);
        done.add(m);
        c.out.integer(1);
    }
    if (done.empty()) return;
    c.notify(hash ? 'h' : 's', hash ? "hpersist" : "spersist", key);
    const std::string cnt = i64s(static_cast<int64_t>(done.size()));
    repl_names(c, key, {hash ? "HPERSIST" : "SPERSIST", key, hash ? "FIELDS" : "MEMBERS", cnt}, done);
}

void cmd_hpersist(ext_ctx& c) { persist_generic(c, true); }
void cmd_spersist(ext_ctx& c) { persist_generic(c, false); }

// ─── HGETDEL ───────────────────────────────────────────────────────────────

void cmd_hgetdel(ext_ctx& c)
{
    const std::string_view key = c.a[1];
    const held h = holds(c, key);
    if (h != held::none && h != held::hash) return c.out.wrongtype();
    int64_t num = 0;
    if (!fixed_block(c, true, num)) return;
    c.out.arr(static_cast<size_t>(num));
    names deleted;
    for (int i = 4; i < c.n; ++i)
    {
        const hash_inner* hp = c.st.hash_ptr(key);
        std::string_view v;
        if (!hp || !hp->get(c.a[i], v)) { c.out.null(); continue; }
        c.out.bulk(v);
        c.st.hdel(key, c.a[i]);
        deleted.add(c.a[i]);
    }
    if (deleted.empty()) return;
    c.notify('h', "hdel", key);
    repl_names(c, key, {"HDEL", key}, deleted);
    gone_if_empty(c, key, h);
}

// ─── HGETEX and HSETEX ─────────────────────────────────────────────────────

enum : int
{
    f_ex = 1, f_px = 2, f_exat = 4, f_pxat = 8, f_persist = 16, f_keepttl = 32, f_fxx = 64, f_fnx = 128,
    f_expire = f_ex | f_px | f_exat | f_pxat
};

struct fx_args
{
    int flags{0};
    int64_t at{0};
    int first{-1};
    int count{0};
};

// HGETEX's and HSETEX's options in any order, as parseHashFieldExpireArgs reads them; `set` for HSETEX.
bool parse_fx(ext_ctx& c, bool set, fx_args& o)
{
    const int per = set ? 2 : 1;
    const char* conflict = set ? "ERR Only one of EX, PX, EXAT, PXAT or KEEPTTL arguments can be specified"
                               : "ERR Only one of EX, PX, EXAT, PXAT or PERSIST arguments can be specified";
    for (int i = 2; i < c.n; ++i)
    {
        const std::string_view arg = c.a[i];
        if (ieq(arg, "fields"))
        {
            if (o.first != -1) { c.out.err("ERR FIELDS keyword specified multiple times"); return false; }
            if (i + 1 >= c.n) { c.out.arity(c.a[0]); return false; }
            int64_t num = 0;
            if (!range_long(c, c.a[i + 1], 1, INT_MAX, num, "invalid number of fields")) return false;
            o.first = i + 2;
            o.count = static_cast<int>(num);
            if (static_cast<int64_t>(o.first) + num * per > c.n) { c.out.err("ERR wrong number of arguments"); return false; }
            i = o.first + o.count * per - 1;
            continue;
        }
        int flag = 0;
        bool seconds = false, relative = false;
        if (ieq(arg, "ex")) { flag = f_ex; seconds = true; relative = true; }
        else if (ieq(arg, "px")) { flag = f_px; relative = true; }
        else if (ieq(arg, "exat")) { flag = f_exat; seconds = true; }
        else if (ieq(arg, "pxat")) flag = f_pxat;
        if (flag)
        {
            if (o.flags & (f_expire | f_keepttl | f_persist)) { c.out.err(conflict); return false; }
            if (i >= c.n - 1) { c.out.err("ERR missing expire time"); return false; }
            o.flags |= flag;
            ++i;
            if (!sub_time(c, c.a[i], seconds, relative ? c.now_ms() : 0, o.at)) return false;
        }
        else if (!set && ieq(arg, "persist"))
        {
            if (o.flags & (f_expire | f_persist)) { c.out.err(conflict); return false; }
            o.flags |= f_persist;
        }
        else if (set && ieq(arg, "keepttl"))
        {
            if (o.flags & (f_expire | f_keepttl)) { c.out.err(conflict); return false; }
            o.flags |= f_keepttl;
        }
        else if (set && (ieq(arg, "fxx") || ieq(arg, "fnx")))
        {
            if (o.flags & (f_fxx | f_fnx)) { c.out.err("ERR Only one of FXX or FNX arguments can be specified"); return false; }
            o.flags |= ieq(arg, "fxx") ? f_fxx : f_fnx;
        }
        else
        {
            c.out.err("ERR unknown argument: " + std::string(arg));
            return false;
        }
    }
    if (o.first == -1) { c.out.err("ERR missing FIELDS argument"); return false; }
    return true;
}

// A field given a deadline with no condition, as hashTypeSetEx does: 1 set, 2 deleted for one already passed.
int set_deadline(ext_ctx& c, std::string_view key, std::string_view f, int64_t at, int64_t now)
{
    if (c.st.member_ttl(key, f) == at) return 1;
    if (at <= now)
    {
        c.st.hdel(key, f);
        return 2;
    }
    c.st.set_member_ttl(key, f, at);
    return 1;
}

void cmd_hgetex(ext_ctx& c)
{
    const std::string_view key = c.a[1];
    const held h = holds(c, key);
    if (h != held::none && h != held::hash) return c.out.wrongtype();
    fx_args o;
    if (!parse_fx(c, false, o)) return;
    c.out.arr(static_cast<size_t>(o.count));
    if (h == held::none)
    {
        for (int i = 0; i < o.count; ++i) c.out.null();
        return;
    }
    const int64_t now = c.now_ms();
    names updated, deleted;
    for (int i = o.first; i < o.first + o.count; ++i)
    {
        const std::string_view f = c.a[i];
        const hash_inner* hp = c.st.hash_ptr(key);
        std::string_view v;
        if (!hp || !hp->get(f, v)) { c.out.null(); continue; }
        c.out.bulk(v);
        if (!o.flags) continue;
        if (o.flags & f_persist)
        {
            if (c.st.member_ttl(key, f) < 0) continue;
            c.st.set_member_ttl(key, f, member_deadlines::none);
            updated.add(f);
            continue;
        }
        if (set_deadline(c, key, f, o.at, now) == 2) deleted.add(f);
        else updated.add(f);
    }
    if (!updated.empty())
    {
        const std::string cnt = i64s(static_cast<int64_t>(updated.size()));
        if (o.flags & f_persist)
        {
            c.notify('h', "hpersist", key);
            repl_names(c, key, {"HPERSIST", key, "FIELDS", cnt}, updated);
        }
        else
        {
            c.notify('h', "hexpire", key);
            const std::string when = i64s(o.at);
            repl_names(c, key, {"HPEXPIREAT", key, when, "FIELDS", cnt}, updated);
            c.ttl_marked();
        }
    }
    if (!deleted.empty())
    {
        core_ttl::count(c.ci, deleted.size());
        repl_names(c, key, {"HDEL", key}, deleted);
        if (updated.empty()) c.notify('h', "hdel", key);
    }
    gone_if_empty(c, key, h);
}

void cmd_hsetex(ext_ctx& c)
{
    fx_args o;
    if (!parse_fx(c, true, o)) return;
    const std::string_view key = c.a[1];
    const held h = holds(c, key);
    if (h != held::none && h != held::hash) return c.out.wrongtype();
    if (h == held::none && (o.flags & f_fxx)) return c.out.integer(0);
    if (o.flags & (f_fxx | f_fnx))
    {
        int found = 0;
        for (int i = 0; i < o.count; ++i) found += member_of(c, key, true, c.a[o.first + 2 * i]) ? 1 : 0;
        if (((o.flags & f_fnx) && found != 0) || ((o.flags & f_fxx) && found != o.count)) return c.out.integer(0);
    }
    if (!c.st.check_memory(0)) return c.out.err(oom_text);
    const bool expiring = (o.flags & f_expire) != 0;
    const bool keep = (o.flags & (f_expire | f_keepttl)) != 0;
    const int64_t now = c.now_ms();
    names fields, updated, deleted;
    std::vector<std::string_view> rec{"HSETEX", key};
    std::string when;
    if (expiring) { when = i64s(o.at); rec.emplace_back("PXAT"); rec.emplace_back(when); }
    else if (o.flags & f_keepttl) rec.emplace_back("KEEPTTL");
    const std::string cnt = i64s(o.count);
    rec.emplace_back("FIELDS");
    rec.emplace_back(cnt);
    for (int i = 0; i < o.count; ++i)
    {
        const std::string_view f = c.a[o.first + 2 * i], v = c.a[o.first + 2 * i + 1];
        if (!c.st.hset(key, f, v, nullptr, keep))
        {
            if (!fields.empty()) c.notify('h', "hset", key);
            return c.out.err(oom_text);
        }
        if (i == 0 && h == held::none) c.notify('n', "new", key);
        fields.add(f);
        rec.push_back(f);
        rec.push_back(v);
        if (expiring)
        {
            if (set_deadline(c, key, f, o.at, now) == 2) deleted.add(f);
            else updated.add(f);
        }
    }
    c.notify('h', "hset", key);
    if (!deleted.empty())
    {
        core_ttl::count(c.ci, deleted.size());
        c.notify('h', "hdel", key);
        // The fields went as soon as they came: the followers are told of both.
        c.repl_as(key, rec);
        repl_names(c, key, {"HDEL", key}, deleted);
    }
    else
    {
        if (!updated.empty())
        {
            c.notify('h', "hexpire", key);
            c.ttl_marked();
        }
        c.repl_as(key, rec);
    }
    c.out.integer(1);
    if (!c.st.exists(key)) c.notify('g', "del", key);
}

// ─── HINCRBYFLOAT ──────────────────────────────────────────────────────────

// A long double as Redis's string2ld reads one: no spaces, no nan, no overflow.
bool parse_ld(std::string_view s, long double& v)
{
    if (s.empty() || s.size() >= 5 * 1024) return false;
    if (std::isspace(static_cast<unsigned char>(s[0]))) return false;
    const std::string buf(s);
    char* end = nullptr;
    errno = 0;
    const long double d = std::strtold(buf.c_str(), &end);
    if (end != buf.c_str() + buf.size()) return false;
    if (errno == ERANGE && (d == HUGE_VALL || d == -HUGE_VALL || std::fpclassify(d) == FP_ZERO)) return false;
    if (std::isnan(d)) return false;
    v = d;
    return true;
}

// A long double as Redis writes one for people: seventeen decimals, the zeros that trail them dropped.
std::string ld_text(long double v)
{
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

void cmd_hincrbyfloat(ext_ctx& c)
{
    long double incr = 0;
    if (!parse_ld(c.a[3], incr)) return c.out.not_float();
    if (std::isinf(incr)) return c.out.err("ERR value is NaN or Infinity");
    const std::string_view key = c.a[1], f = c.a[2];
    const held h = holds(c, key);
    if (h != held::none && h != held::hash) return c.out.wrongtype();
    long double value = 0;
    if (const hash_inner* hp = c.st.hash_ptr(key))
    {
        std::string_view cur;
        if (hp->get(f, cur) && !parse_ld(cur, value)) return c.out.err("ERR hash value is not a float");
    }
    value += incr;
    if (std::isnan(value) || std::isinf(value)) return c.out.err("ERR increment would produce NaN or Infinity");
    const std::string text = ld_text(value);
    if (!c.st.hset(key, f, text, nullptr, true)) return c.out.err(oom_text);
    c.out.bulk(text);
    // Its own notification comes from the core's watch over every command (cache_core_a.cpp).
    c.repl_as(key, {"HSETEX", key, "KEEPTTL", "FIELDS", "1", f, text});
}

// ─── HRANDFIELD ────────────────────────────────────────────────────────────

std::mt19937_64& rng()
{
    thread_local std::mt19937_64 r{std::random_device{}()};
    return r;
}

// One field picked at random: a packed hash walked to an index, a table's bucket drawn until one holds a field.
hash_inner::value_type pick(const hash_inner& h)
{
    const size_t n = h.size();
    if (h.packed())
    {
        auto it = h.begin();
        for (size_t k = std::uniform_int_distribution<size_t>(0, n - 1)(rng()); k > 0; --k) ++it;
        return *it;
    }
    const size_t buckets = h.bucket_count();
    for (;;)
    {
        const size_t b = std::uniform_int_distribution<size_t>(0, buckets - 1)(rng());
        size_t in = 0;
        for (auto it = h.begin(b); it != h.end(b); ++it) ++in;
        if (in == 0) continue;
        size_t k = std::uniform_int_distribution<size_t>(0, in - 1)(rng());
        auto it = h.begin(b);
        while (k-- > 0) ++it;
        return *it;
    }
}

void cmd_hrandfield(ext_ctx& c)
{
    const std::string_view key = c.a[1];
    if (c.n == 2)
    {
        const held h = holds(c, key);
        if (h == held::none) return c.out.null();
        if (h != held::hash) return c.out.wrongtype();
        const hash_inner* hp = c.st.hash_ptr(key);
        return c.out.bulk(pick(*hp).first);
    }
    int64_t l = 0;
    if (!range_long(c, c.a[2], -INT64_MAX, INT64_MAX, l, nullptr)) return;
    const bool values = c.n == 4;
    if (c.n > 4 || (c.n == 4 && !ieq(c.a[3], "withvalues"))) return c.out.syntax();
    if (values && (l < -INT64_MAX / 2 || l > INT64_MAX / 2)) return c.out.err("ERR value is out of range");
    const held h = holds(c, key);
    if (h == held::none) return c.out.arr(0);
    if (h != held::hash) return c.out.wrongtype();
    const hash_inner& hs = *c.st.hash_ptr(key);
    const auto emit = [&](std::string_view f, std::string_view v) {
        if (values && c.out.r3) c.out.arr(2);
        c.out.bulk(f);
        if (values) c.out.bulk(v);
    };
    const size_t size = hs.size();
    if (l == 0) return c.out.arr(0);
    if (l < 0 || l == 1)
    {
        const size_t count = l < 0 ? static_cast<size_t>(-l) : 1;
        c.out.arr(values && !c.out.r3 ? count * 2 : count);
        for (size_t i = 0; i < count; ++i)
        {
            const auto fv = pick(hs);
            emit(fv.first, fv.second);
        }
        return;
    }
    const size_t count = static_cast<size_t>(l);
    c.out.arr(values && !c.out.r3 ? std::min(count, size) * 2 : std::min(count, size));
    if (count >= size)
    {
        for (const auto& [f, v] : hs) emit(f, v);
        return;
    }
    // Distinct fields: the whole hash drawn down when most of it is asked for, else picks until enough differ.
    std::vector<std::pair<std::string_view, std::string_view>> all;
    if (count * 3 > size)
    {
        all.reserve(size);
        for (const auto& [f, v] : hs) all.emplace_back(f, v);
        std::shuffle(all.begin(), all.end(), rng());
        all.resize(count);
    }
    else
    {
        std::unordered_set<std::string_view> seen;
        seen.reserve(count);
        while (all.size() < count)
        {
            const auto fv = pick(hs);
            if (seen.insert(fv.first).second) all.push_back(fv);
        }
    }
    for (const auto& [f, v] : all) emit(f, v);
}

// ─── HIMPORT ───────────────────────────────────────────────────────────────

// Redis's template order: shorter names first, then by their bytes.
bool tmpl_less(std::string_view x, std::string_view y)
{
    if (x.size() != y.size()) return x.size() < y.size();
    return std::memcmp(x.data(), y.data(), x.size()) < 0;
}

// The hash a fieldset and its values make, in template order, and what Redis tells of it.
void himport_store(ext_ctx& c, std::string_view key, const std::vector<std::string_view>& fields,
                   const std::vector<std::string_view>& vals)
{
    const held h = holds(c, key);
    if (!c.st.check_memory(0)) return c.out.err(oom_text);
    if (h != held::none) c.st.del(key);
    for (size_t i = 0; i < fields.size(); ++i)
        if (!c.st.hset(key, fields[i], vals[i])) return c.out.err(oom_text);
    c.st.mark_template(key);
    c.notify(h == held::none ? 'n' : 'o', h == held::none ? "new" : "overwritten", key);
    c.notify('h', "hset", key);
    std::vector<std::string_view> rec{"HIMPORT", "SETFIELDS", key};
    const std::string cnt = i64s(static_cast<int64_t>(fields.size()));
    rec.emplace_back(cnt);
    rec.insert(rec.end(), fields.begin(), fields.end());
    rec.insert(rec.end(), vals.begin(), vals.end());
    c.repl_as(key, rec);
    c.out.ok();
}

void cmd_himport(ext_ctx& c)
{
    const std::string_view sub = c.a[1];
    if (ieq(sub, "prepare"))
    {
        if (c.n < 4) return c.out.err("ERR wrong number of arguments for 'himport|prepare' command");
        std::vector<uint32_t> order(static_cast<size_t>(c.n - 3));
        for (size_t i = 0; i < order.size(); ++i) order[i] = static_cast<uint32_t>(i);
        std::stable_sort(order.begin(), order.end(),
                         [&](uint32_t x, uint32_t y) { return tmpl_less(c.a[3 + x], c.a[3 + y]); });
        for (size_t i = 1; i < order.size(); ++i)
            if (c.a[3 + order[i - 1]] == c.a[3 + order[i]]) return c.out.err("ERR duplicate field name in fieldset");
        client_meta::fieldset fs;
        fs.name = std::string(c.a[2]);
        for (uint32_t k : order) fs.fields.emplace_back(c.a[3 + k]);
        fs.order = std::move(order);
        auto* sets = core_ttl::fieldsets(c.conn, true);
        if (!sets) return c.out.ok();
        auto it = std::find_if(sets->begin(), sets->end(), [&](const auto& s) { return s.name == fs.name; });
        if (it != sets->end()) *it = std::move(fs);
        else sets->push_back(std::move(fs));
        return c.out.ok();
    }
    if (ieq(sub, "set"))
    {
        if (c.n < 5) return c.out.err("ERR wrong number of arguments for 'himport|set' command");
        if (c.readonly_refused()) return;
        const std::string_view key = c.a[2];
        const held h = holds(c, key);
        if (h != held::none && h != held::hash) return c.out.wrongtype();
        const auto* sets = core_ttl::fieldsets(c.conn, false);
        const client_meta::fieldset* fs = nullptr;
        if (sets)
            for (const auto& s : *sets)
                if (s.name == c.a[3]) fs = &s;
        if (!fs) return c.out.err("ERR no such fieldset");
        if (static_cast<size_t>(c.n - 4) != fs->fields.size())
            return c.out.err("ERR value count does not match fieldset field count");
        std::vector<std::string_view> fields(fs->fields.begin(), fs->fields.end()), vals;
        for (uint32_t k : fs->order) vals.push_back(c.a[4 + k]);
        return himport_store(c, key, fields, vals);
    }
    // The form a leader, the journal or a sibling shard sends: the fields spelled out in template order.
    if (ieq(sub, "setfields") && c.n >= 4)
    {
        if (c.readonly_refused()) return;
        const std::string_view key = c.a[2];
        int64_t num = 0;
        if (!pi64(c.a[3], num) || num < -2 || num == 0 || (num > 0 && num * 2 != c.n - 4)) return c.out.syntax();
        const held h = holds(c, key);
        if (h != held::none && h != held::hash) return c.out.wrongtype();
        if (num == -2) return c.out.err("ERR no such fieldset");
        if (num == -1) return c.out.err("ERR value count does not match fieldset field count");
        std::vector<std::string_view> fields(c.a + 4, c.a + 4 + num), vals(c.a + 4 + num, c.a + c.n);
        return himport_store(c, key, fields, vals);
    }
    if (ieq(sub, "discard"))
    {
        if (c.n != 3) return c.out.err("ERR wrong number of arguments for 'himport|discard' command");
        auto* sets = core_ttl::fieldsets(c.conn, false);
        if (!sets) return c.out.integer(0);
        auto it = std::find_if(sets->begin(), sets->end(), [&](const auto& s) { return s.name == c.a[2]; });
        if (it == sets->end()) return c.out.integer(0);
        sets->erase(it);
        return c.out.integer(1);
    }
    if (ieq(sub, "discardall"))
    {
        if (c.n != 2) return c.out.err("ERR wrong number of arguments for 'himport|discardall' command");
        auto* sets = core_ttl::fieldsets(c.conn, false);
        const size_t n = sets ? sets->size() : 0;
        if (sets) sets->clear();
        return c.out.integer(static_cast<int64_t>(n));
    }
    c.out.err("ERR unknown subcommand '" + std::string(sub) + "'. Try HIMPORT HELP.");
}

// ─── SADDEX ────────────────────────────────────────────────────────────────

enum : int { m_mxx = 256, m_mnx = 512 };

bool parse_saddex(ext_ctx& c, fx_args& o)
{
    for (int i = 2; i < c.n; ++i)
    {
        const std::string_view arg = c.a[i];
        if (ieq(arg, "members"))
        {
            if (o.first != -1) { c.out.err("ERR MEMBERS keyword specified multiple times"); return false; }
            if (i + 1 >= c.n) { c.out.arity(c.a[0]); return false; }
            int64_t num = 0;
            if (!range_long(c, c.a[i + 1], 1, INT_MAX, num, "invalid number of members")) return false;
            o.first = i + 2;
            o.count = static_cast<int>(num);
            if (static_cast<int64_t>(o.first) + num > c.n) { c.out.err("ERR wrong number of arguments"); return false; }
            i = o.first + o.count - 1;
            continue;
        }
        int flag = 0;
        bool seconds = false, relative = false;
        if (ieq(arg, "ex")) { flag = f_ex; seconds = true; relative = true; }
        else if (ieq(arg, "px")) { flag = f_px; relative = true; }
        else if (ieq(arg, "exat")) { flag = f_exat; seconds = true; }
        else if (ieq(arg, "pxat")) flag = f_pxat;
        constexpr const char* conflict = "ERR Only one of EX, PX, EXAT, PXAT or KEEPTTL arguments can be specified";
        if (flag)
        {
            if (o.flags & (f_expire | f_keepttl)) { c.out.err(conflict); return false; }
            if (i >= c.n - 1) { c.out.err("ERR missing expire time"); return false; }
            o.flags |= flag;
            ++i;
            if (!sub_time(c, c.a[i], seconds, relative ? c.now_ms() : 0, o.at)) return false;
        }
        else if (ieq(arg, "keepttl"))
        {
            if (o.flags & (f_expire | f_keepttl)) { c.out.err(conflict); return false; }
            o.flags |= f_keepttl;
        }
        else if (ieq(arg, "mxx") || ieq(arg, "mnx"))
        {
            if (o.flags & (m_mxx | m_mnx)) { c.out.err("ERR Only one of MXX or MNX arguments can be specified"); return false; }
            o.flags |= ieq(arg, "mxx") ? m_mxx : m_mnx;
        }
        else
        {
            c.out.err("ERR unknown argument: " + std::string(arg));
            return false;
        }
    }
    if (o.first == -1) { c.out.err("ERR missing MEMBERS argument"); return false; }
    return true;
}

void cmd_saddex(ext_ctx& c)
{
    fx_args o;
    if (!parse_saddex(c, o)) return;
    const std::string_view key = c.a[1];
    const held h = holds(c, key);
    if (h != held::none && h != held::set) return c.out.wrongtype();
    if (h == held::none && (o.flags & m_mxx)) return c.out.integer(0);
    const bool expiring = (o.flags & f_expire) != 0;
    const int64_t now = c.now_ms();
    const bool past = expiring && o.at <= now;
    if (h != held::none && (o.flags & (m_mxx | m_mnx)))
    {
        int found = 0;
        for (int i = 0; i < o.count; ++i) found += c.st.sismember(key, c.a[o.first + i]) ? 1 : 0;
        if (((o.flags & m_mnx) && found != 0) || ((o.flags & m_mxx) && found != o.count)) return c.out.integer(0);
    }
    names added, updated, deleted;
    if (past)
    {
        for (int i = 0; i < o.count; ++i)
            if (c.st.srem(key, c.a[o.first + i])) deleted.add(c.a[o.first + i]);
        if (!deleted.empty())
        {
            c.notify('s', "srem", key);
            repl_names(c, key, {"SREM", key}, deleted);
        }
        c.out.integer(deleted.empty() ? 0 : 1);
        gone_if_empty(c, key, h);
        return;
    }
    if (!c.st.check_memory(0)) return c.out.err(oom_text);
    bool made = false;
    for (int i = 0; i < o.count; ++i)
    {
        const std::string_view m = c.a[o.first + i];
        const bool had = c.st.sismember(key, m);
        const int64_t cur = had ? c.st.member_ttl(key, m) : member_deadlines::none;
        const bool changed = !had || (expiring ? cur != o.at : (cur >= 0 && !(o.flags & f_keepttl)));
        if (!changed) continue;
        if (!had && c.st.sadd(key, m) != 1)
        {
            if (!added.empty()) c.notify('s', "sadd", key);
            return c.out.err(oom_text);
        }
        if (!had && h == held::none && !made)
        {
            made = true;
            c.notify('n', "new", key);
        }
        if (expiring)
        {
            c.st.set_member_ttl(key, m, o.at);
            updated.add(m);
        }
        else if (had)
            c.st.set_member_ttl(key, m, member_deadlines::none);
        added.add(m);
    }
    if (expiring && c.st.exists(key)) c.st.mark_member_ttl_capable(key);
    if (!added.empty())
    {
        c.notify('s', "sadd", key);
        if (!updated.empty()) c.notify('s', "sexpire", key);
        const std::string cnt = i64s(static_cast<int64_t>(added.size()));
        const std::string when = i64s(o.at);
        if (expiring) repl_names(c, key, {"SADDEX", key, "PXAT", when, "MEMBERS", cnt}, added);
        else if (o.flags & f_keepttl) repl_names(c, key, {"SADDEX", key, "KEEPTTL", "MEMBERS", cnt}, added);
        else repl_names(c, key, {"SADDEX", key, "MEMBERS", cnt}, added);
        if (expiring) c.ttl_marked();
    }
    c.out.integer(added.empty() ? 0 : 1);
}

// ─── SINTERCARD, SUNIONCARD, SDIFFCARD ─────────────────────────────────────

enum class card_op { inter, uni, diff };

void card_generic(ext_ctx& c, card_op op)
{
    int64_t numkeys = 0;
    if (!range_long(c, c.a[1], 1, INT64_MAX, numkeys, "numkeys should be greater than 0")) return;
    if (numkeys > c.n - 2) return c.out.err("ERR Number of keys can't be greater than number of args");
    int64_t limit = 0;
    bool approx = false;
    for (int64_t j = 2 + numkeys; j < c.n; ++j)
    {
        const std::string_view opt = c.a[j];
        if (ieq(opt, "limit") && j + 1 < c.n)
        {
            ++j;
            if (!range_long(c, c.a[j], 0, INT64_MAX, limit, "LIMIT can't be negative")) return;
        }
        else if (op == card_op::uni && ieq(opt, "approx"))
            approx = true;
        else
            return c.out.syntax();
    }
    const size_t k = static_cast<size_t>(numkeys);
    std::vector<const set_inner*> sets(k, nullptr);
    for (size_t i = 0; i < k; ++i)
    {
        const std::string_view key = c.a[2 + i];
        const held h = holds(c, key);
        if (h == held::none) continue;
        if (h != held::set) return c.out.wrongtype();
        sets[i] = c.st.set_ptr(key);
    }
    const uint64_t cap = limit > 0 ? static_cast<uint64_t>(limit) : UINT64_MAX;
    uint64_t n = 0;
    if (op == card_op::inter)
    {
        // The smallest set walked, every other asked of each of its members.
        if (std::find(sets.begin(), sets.end(), nullptr) != sets.end()) return c.out.integer(0);
        size_t least = 0;
        for (size_t i = 1; i < k; ++i)
            if (sets[i]->size() < sets[least]->size()) least = i;
        for (const auto& m : *sets[least])
        {
            bool all = true;
            for (size_t i = 0; i < k && all; ++i)
                if (i != least && sets[i]->count(m) == 0) all = false;
            if (all && ++n >= cap) break;
        }
        return c.out.integer(static_cast<int64_t>(n));
    }
    if (op == card_op::diff)
    {
        if (!sets[0]) return c.out.integer(0);
        for (const auto& m : *sets[0])
        {
            bool elsewhere = false;
            for (size_t i = 1; i < k && !elsewhere; ++i)
                elsewhere = sets[i] && (sets[i] == sets[0] || sets[i]->count(m) != 0);
            if (!elsewhere && ++n >= cap) break;
        }
        return c.out.integer(static_cast<int64_t>(n));
    }
    if (approx)
    {
        // Redis's HyperLogLog over every member, the estimate capped by the limit.
        std::vector<uint8_t> regs(cache_hll::REGS, 0);
        for (const set_inner* s : sets)
            if (s)
                for (const auto& m : *s)
                {
                    int idx = 0;
                    const int run = cache_hll::pat_len(m, idx);
                    if (run > regs[static_cast<size_t>(idx)]) regs[static_cast<size_t>(idx)] = static_cast<uint8_t>(run);
                }
        const uint64_t est = cache_hll::estimate(regs.data());
        return c.out.integer(static_cast<int64_t>(std::min(est, cap)));
    }
    // A member counts in the first set that holds it.
    for (size_t i = 0; i < k && n < cap; ++i)
    {
        if (!sets[i]) continue;
        for (const auto& m : *sets[i])
        {
            bool before = false;
            for (size_t j = 0; j < i && !before; ++j)
                before = sets[j] && (sets[j] == sets[i] || sets[j]->count(m) != 0);
            if (!before && ++n >= cap) break;
        }
    }
    c.out.integer(static_cast<int64_t>(n));
}

void cmd_sintercard(ext_ctx& c) { card_generic(c, card_op::inter); }
void cmd_sunioncard(ext_ctx& c) { card_generic(c, card_op::uni); }
void cmd_sdiffcard(ext_ctx& c) { card_generic(c, card_op::diff); }

const ext_cmd cmds[] = {
    {"hexpire", cmd_hexpire, xf_write},
    {"hpexpire", cmd_hpexpire, xf_write},
    {"hexpireat", cmd_hexpireat, xf_write},
    {"hpexpireat", cmd_hpexpireat, xf_write},
    {"httl", cmd_httl, 0},
    {"hpttl", cmd_hpttl, 0},
    {"hexpiretime", cmd_hexpiretime, 0},
    {"hpexpiretime", cmd_hpexpiretime, 0},
    {"hpersist", cmd_hpersist, xf_write},
    {"hgetdel", cmd_hgetdel, xf_write},
    {"hgetex", cmd_hgetex, xf_write},
    {"hsetex", cmd_hsetex, xf_write},
    {"hincrbyfloat", cmd_hincrbyfloat, xf_write},
    {"hrandfield", cmd_hrandfield, 0},
    {"himport", cmd_himport, 0},
    {"saddex", cmd_saddex, xf_write},
    {"sexpire", cmd_sexpire, xf_write},
    {"spexpire", cmd_spexpire, xf_write},
    {"sexpireat", cmd_sexpireat, xf_write},
    {"spexpireat", cmd_spexpireat, xf_write},
    {"sttl", cmd_sttl, 0},
    {"spttl", cmd_spttl, 0},
    {"sexpiretime", cmd_sexpiretime, 0},
    {"spexpiretime", cmd_spexpiretime, 0},
    {"spersist", cmd_spersist, xf_write},
    {"sintercard", cmd_sintercard, 0},
    {"sunioncard", cmd_sunioncard, 0},
    {"sdiffcard", cmd_sdiffcard, 0},
};

}   // namespace

ext_family ext_family_core2()
{
    return { cmds, std::size(cmds) };
}
