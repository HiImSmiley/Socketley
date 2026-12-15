// The core's third share of Redis 8's gaps: the sorted set commands the core lacked (lex ranges, the set algebra,
// ZRANDMEMBER, ZMSCORE, ZMPOP, ZMOVE and the blocking pops) and ZRANGE's and ZRANK's newer options; the stream
// commands and options of Redis 8.2 to 8.8; and pub/sub's PUBSUB and shard channels.
#include "cache_instance.h"
#include "cache_ext.h"
#include "cache_ext_impl.h"
#include "cache_ext_state.h"
#include "cache_store.h"
#include "resp_command_table.h"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <functional>
#include <iostream>
#include <random>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "../../shared/ipc/cache_shard_map.h"
#include "../../shared/util/glob_match.h"

namespace
{

constexpr std::string_view oom_text = "OOM command not allowed when used memory > 'maxmemory'.";

using zitem = std::pair<std::string_view, double>;
using zowned = std::pair<std::string, double>;

std::string i64s(int64_t v) { return std::to_string(v); }

// ─── small parsers ─────────────────────────────────────────────────────────

// A long in [lo, hi] as getRangeLongFromObjectOrReply reads it, `msg` answering both failures when given.
bool range_long(rw& out, std::string_view s, int64_t lo, int64_t hi, int64_t& v, const char* msg)
{
    if (!pi64(s, v))
    {
        if (msg) out.err(std::string("ERR ") + msg);
        else out.not_int();
        return false;
    }
    if (v < lo || v > hi)
    {
        if (msg) out.err(std::string("ERR ") + msg);
        else out.err("ERR value is out of range, value must between " + i64s(lo) + " and " + i64s(hi));
        return false;
    }
    return true;
}

// A blocking timeout in seconds, as Redis's getTimeoutFromObjectOrReply reads one; false when answered.
bool block_timeout(rw& out, std::string_view s, double& secs)
{
    if (s.empty() || s.size() >= 5 * 1024 || std::isspace(static_cast<unsigned char>(s[0])))
    {
        out.err("ERR timeout is not a float or out of range");
        return false;
    }
    const std::string buf(s);
    char* end = nullptr;
    errno = 0;
    long double v = std::strtold(buf.c_str(), &end);
    if (end != buf.c_str() + buf.size() || std::isnan(v) ||
        (errno == ERANGE && (v == HUGE_VALL || v == -HUGE_VALL || std::fpclassify(v) == FP_ZERO)))
    {
        out.err("ERR timeout is not a float or out of range");
        return false;
    }
    v *= 1000.0L;
    if (v > static_cast<long double>(LLONG_MAX))
    {
        out.err("ERR timeout is out of range");
        return false;
    }
    const long long ms = static_cast<long long>(std::ceil(v));
    if (ms < 0)
    {
        out.err("ERR timeout is negative");
        return false;
    }
    secs = static_cast<double>(ms) / 1000.0;
    return true;
}

// A score bound as zslParseRange reads it: '(' makes it open, the rest is strtod's whole text, nan refused.
bool score_bound(std::string_view s, double& v, bool& ex)
{
    ex = !s.empty() && s[0] == '(';
    if (ex) s.remove_prefix(1);
    if (s.size() > 512) return false;
    char buf[520];
    std::memcpy(buf, s.data(), s.size());
    buf[s.size()] = 0;
    if (std::strlen(buf) != s.size()) return false;
    char* end = nullptr;
    v = std::strtod(buf, &end);
    return *end == 0 && !std::isnan(v);
}

// One end of a lex range: "-" and "+" the open ends, '[' and '(' a closed and an open member.
struct lex_bound
{
    std::string_view v;
    int8_t inf{0};   // -1 below everything, +1 above everything
    bool ex{false};
};

bool lex_parse(std::string_view s, lex_bound& b)
{
    if (s.empty()) return false;
    switch (s[0])
    {
        case '+':
            if (s.size() != 1) return false;
            b = { {}, 1, true };
            return true;
        case '-':
            if (s.size() != 1) return false;
            b = { {}, -1, true };
            return true;
        case '(':
            b = { s.substr(1), 0, true };
            return true;
        case '[':
            b = { s.substr(1), 0, false };
            return true;
        default:
            return false;
    }
}

// ─── sorted sets: what a range names ───────────────────────────────────────

struct zrange_q
{
    enum kind_t : uint8_t { rank, score, lex, unset };
    kind_t kind{unset};
    bool rev{false}, rev_fixed{false}, withscores{false};
    int64_t off{0}, lim{-1};
    int64_t start{0}, stop{0};
    double smin{0}, smax{0};
    bool sminex{false}, smaxex{false};
    lex_bound lmin, lmax;
};

// ZRANGE's options from after the range's two ends at a[first], a[first + 1], and then the range itself, in
// zrangeGenericCommand's order; false when answered.
bool zrange_parse(rw& out, const std::string_view* a, int n, int first, bool store, zrange_q& q)
{
    const bool kind_fixed = q.kind != zrange_q::unset;
    for (int j = first + 2; j < n; ++j)
    {
        const int left = n - j - 1;
        if (!store && ieq(a[j], "withscores")) q.withscores = true;
        else if (ieq(a[j], "limit") && left >= 2)
        {
            if (!pi64(a[j + 1], q.off) || !pi64(a[j + 2], q.lim))
            {
                out.not_int();
                return false;
            }
            j += 2;
        }
        else if (!q.rev_fixed && ieq(a[j], "rev")) { q.rev = true; q.rev_fixed = true; }
        else if (!kind_fixed && q.kind == zrange_q::unset && ieq(a[j], "bylex")) q.kind = zrange_q::lex;
        else if (!kind_fixed && q.kind == zrange_q::unset && ieq(a[j], "byscore")) q.kind = zrange_q::score;
        else
        {
            out.syntax();
            return false;
        }
    }
    if (q.kind == zrange_q::unset) q.kind = zrange_q::rank;
    if (q.lim != -1 && q.kind == zrange_q::rank)
    {
        out.err("ERR syntax error, LIMIT is only supported in combination with either BYSCORE or BYLEX");
        return false;
    }
    if (q.withscores && q.kind == zrange_q::lex)
    {
        out.err("ERR syntax error, WITHSCORES not supported in combination with BYLEX");
        return false;
    }
    std::string_view lo = a[first], hi = a[first + 1];
    if (q.rev && q.kind != zrange_q::rank) std::swap(lo, hi);
    switch (q.kind)
    {
        case zrange_q::rank:
            if (!pi64(lo, q.start) || !pi64(hi, q.stop))
            {
                out.not_int();
                return false;
            }
            return true;
        case zrange_q::score:
            if (!score_bound(lo, q.smin, q.sminex) || !score_bound(hi, q.smax, q.smaxex))
            {
                out.err("ERR min or max is not a float");
                return false;
            }
            return true;
        default:
            if (!lex_parse(lo, q.lmin) || !lex_parse(hi, q.lmax))
            {
                out.err("ERR min or max not valid string range item");
                return false;
            }
            return true;
    }
}

size_t rank_at(const zskiplist& z, zskiplist::const_iterator e)
{
    return e == z.end() ? z.size() : z.rank(e->first, e->second);
}

// The ranks [from, to) a score range covers.
void score_window(const zskiplist& z, double mn, bool mnex, double mx, bool mxex, size_t& from, size_t& to)
{
    from = rank_at(z, z.lower_bound_score(mn, !mnex));
    to = rank_at(z, z.lower_bound_score(mx, mxex));
}

// The ranks [from, to) a lex range covers, read among the members of the first member's score as Redis reads one.
void lex_window(const zskiplist& z, const lex_bound& mn, const lex_bound& mx, size_t& from, size_t& to, bool rev = false)
{
    const size_t size = z.size();
    from = to = 0;
    if (size == 0) return;
    const double s0 = z.begin()->first;
    auto last = z.end();
    --last;
    // Members of several scores are walked in order as Redis walks a listpack: from the first member past the
    // minimum (the last one under the maximum in reverse) for as long as they stay in range.
    if (SOCKETLEY_UNLIKELY(last->first != s0))
    {
        const auto ge_min = [&](std::string_view m) {
            return mn.inf ? mn.inf < 0 : mn.ex ? m > mn.v : m >= mn.v;
        };
        const auto le_max = [&](std::string_view m) {
            return mx.inf ? mx.inf > 0 : mx.ex ? m < mx.v : m <= mx.v;
        };
        if (!mn.inf && !mx.inf && (mn.v > mx.v || (mn.v == mx.v && (mn.ex || mx.ex)))) return;
        if (mn.inf > 0 || mx.inf < 0) return;
        if (!ge_min(last->second) || !le_max(z.begin()->second)) return;
        size_t r = 0;
        if (!rev)
        {
            auto e = z.begin();
            while (e != z.end() && !ge_min(e->second)) { ++e; ++r; }
            from = to = r;
            while (e != z.end() && le_max(e->second)) { ++e; ++to; }
            return;
        }
        auto e = last;
        r = size - 1;
        while (!le_max(e->second))
        {
            if (e == z.begin()) return;
            --e;
            --r;
        }
        to = from = r + 1;
        while (ge_min(e->second))
        {
            --from;
            if (e == z.begin()) break;
            --e;
        }
        return;
    }
    const auto at_is = [&](size_t r, std::string_view m) {
        if (r >= size) return false;
        const auto e = z.at(r);
        return e->first == s0 && e->second == m;
    };
    if (mn.inf) from = mn.inf < 0 ? 0 : size;
    else
    {
        from = z.lower_rank(s0, mn.v);
        if (mn.ex && at_is(from, mn.v)) ++from;
    }
    if (mx.inf) to = mx.inf > 0 ? size : 0;
    else
    {
        to = z.lower_rank(s0, mx.v);
        if (!mx.ex && at_is(to, mx.v)) ++to;
    }
}

// `n` members from rank `first` on, or down from it when `down`.
void take_run(const zskiplist& z, size_t first, size_t n, bool down, std::vector<zitem>& out)
{
    out.reserve(out.size() + n);
    auto e = z.at(first);
    for (size_t i = 0; i < n && e != z.end(); ++i)
    {
        out.emplace_back(e->second, e->first);
        if (down)
        {
            if (e == z.begin()) break;
            --e;
        }
        else ++e;
    }
}

// The members a range names, in the order it answers them.
void zcollect(const zskiplist& z, const zrange_q& q, std::vector<zitem>& out)
{
    const int64_t llen = static_cast<int64_t>(z.size());
    if (q.kind == zrange_q::rank)
    {
        int64_t s = q.start, e = q.stop;
        if (s < 0) s += llen;
        if (e < 0) e += llen;
        if (s < 0) s = 0;
        if (s > e || s >= llen) return;
        if (e >= llen) e = llen - 1;
        const size_t n = static_cast<size_t>(e - s + 1);
        if (!q.rev) take_run(z, static_cast<size_t>(s), n, false, out);
        else take_run(z, static_cast<size_t>(llen - 1 - s), n, true, out);
        return;
    }
    size_t from = 0, to = 0;
    if (q.kind == zrange_q::score) score_window(z, q.smin, q.sminex, q.smax, q.smaxex, from, to);
    else lex_window(z, q.lmin, q.lmax, from, to, q.rev);
    if (to <= from || q.off < 0) return;
    size_t have = to - from;
    if (static_cast<uint64_t>(q.off) >= have) return;
    have -= static_cast<size_t>(q.off);
    const size_t n = q.lim < 0 ? have : std::min(have, static_cast<size_t>(q.lim));
    if (n == 0) return;
    if (!q.rev) take_run(z, from + static_cast<size_t>(q.off), n, false, out);
    else take_run(z, to - 1 - static_cast<size_t>(q.off), n, true, out);
}

// Members, with their scores when asked: flat in RESP2, [member, score] pairs in RESP3.
template <typename V>
void zreply(rw& out, const V& v, bool withscores)
{
    out.arr(withscores && !out.r3 ? v.size() * 2 : v.size());
    for (const auto& [m, sc] : v)
    {
        if (withscores && out.r3) out.arr(2);
        out.bulk(m);
        if (withscores) out.dbl(sc);
    }
}

// The sorted set at `key` after its deadline; null when missing, `wrong` when the key holds another type.
const zset_inner* zfind(ext_ctx& c, std::string_view key, bool& wrong)
{
    c.st.check_expiry(key);
    const zset_inner* z = c.st.zset_ptr(key);
    wrong = !z && c.st.holds_other_type(key, 'z');
    return z;
}

// setKey's events for a key a command wrote whole: "new", or "overwritten" and maybe "type_changed".
void note_set_key(ext_ctx& c, std::string_view key, std::string_view old_type, std::string_view new_type)
{
    if (old_type == "none")
    {
        c.notify('n', "new", key);
        return;
    }
    c.notify('o', "overwritten", key);
    if (old_type != new_type) c.notify('c', "type_changed", key);
}

// `dst` replaced by a sorted set of `items` (nothing deletes it), answered its size and told as `event`.
void store_zset(ext_ctx& c, std::string_view dst, const std::vector<zowned>& items, std::string_view event)
{
    c.st.check_expiry(dst);
    const std::string old_type(c.st.type(dst));
    if (items.empty())
    {
        const bool had = c.st.del(dst);
        c.out.integer(0);
        if (had)
        {
            c.notify('g', "del", dst);
            c.repl_key(dst);
        }
        return;
    }
    c.st.del(dst);
    for (const auto& [m, sc] : items)
        if (c.st.zadd(dst, sc, m) < 0)
        {
            c.st.del(dst);
            c.out.err(oom_text);
            return;
        }
    c.out.integer(static_cast<int64_t>(items.size()));
    note_set_key(c, dst, old_type, "zset");
    c.notify('z', event, dst);
    c.repl_key(dst);
}

std::vector<zowned> own(const std::vector<zitem>& v)
{
    std::vector<zowned> o;
    o.reserve(v.size());
    for (const auto& [m, sc] : v) o.emplace_back(std::string(m), sc);
    return o;
}

// ─── ZRANGE's family ───────────────────────────────────────────────────────

// ZRANGE, ZRANGEBYLEX, ZREVRANGEBYLEX: read `key` by `q`.
void zrange_read(ext_ctx& c, std::string_view key, zrange_q& q, int first)
{
    if (!zrange_parse(c.out, c.a, c.n, first, false, q)) return;
    bool wrong = false;
    const zset_inner* z = zfind(c, key, wrong);
    if (wrong) return c.out.wrongtype();
    std::vector<zitem> v;
    if (z) zcollect(z->order, q, v);
    zreply(c.out, v, q.withscores);
}

void cmd_zrangebylex(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("zrangebylex");
    zrange_q q;
    q.kind = zrange_q::lex;
    q.rev_fixed = true;
    zrange_read(c, c.a[1], q, 2);
}

void cmd_zrevrangebylex(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("zrevrangebylex");
    zrange_q q;
    q.kind = zrange_q::lex;
    q.rev = q.rev_fixed = true;
    zrange_read(c, c.a[1], q, 2);
}

void cmd_zrangestore(ext_ctx& c)
{
    if (c.n < 5) return c.out.arity("zrangestore");
    zrange_q q;
    if (!zrange_parse(c.out, c.a, c.n, 3, true, q)) return;
    bool wrong = false;
    const zset_inner* z = zfind(c, c.a[2], wrong);
    if (wrong) return c.out.wrongtype();
    if (!z) c.notify('m', "keymiss", c.a[2]);
    std::vector<zitem> v;
    if (z) zcollect(z->order, q, v);
    store_zset(c, c.a[1], own(v), "zrangestore");
}

void cmd_zlexcount(ext_ctx& c)
{
    if (c.n != 4) return c.out.arity("zlexcount");
    lex_bound mn, mx;
    if (!lex_parse(c.a[2], mn) || !lex_parse(c.a[3], mx)) return c.out.err("ERR min or max not valid string range item");
    bool wrong = false;
    const zset_inner* z = zfind(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    size_t from = 0, to = 0;
    if (z) lex_window(z->order, mn, mx, from, to);
    c.out.integer(to > from ? static_cast<int64_t>(to - from) : 0);
}

void cmd_zremrangebylex(ext_ctx& c)
{
    if (c.n != 4) return c.out.arity("zremrangebylex");
    lex_bound mn, mx;
    if (!lex_parse(c.a[2], mn) || !lex_parse(c.a[3], mx)) return c.out.err("ERR min or max not valid string range item");
    bool wrong = false;
    const zset_inner* z = zfind(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    if (!z) return c.out.integer(0);
    size_t from = 0, to = 0;
    lex_window(z->order, mn, mx, from, to);
    if (to <= from) return c.out.integer(0);
    std::vector<zitem> v;
    take_run(z->order, from, to - from, false, v);
    const std::vector<zowned> doomed = own(v);
    for (const auto& d : doomed) c.st.zrem(c.a[1], d.first);
    c.out.integer(static_cast<int64_t>(doomed.size()));
    c.notify('z', "zremrangebylex", c.a[1]);
    if (!c.st.exists(c.a[1])) c.notify('g', "del", c.a[1]);
    c.repl();
}

// ─── ZMSCORE, ZRANDMEMBER ──────────────────────────────────────────────────

void cmd_zmscore(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("zmscore");
    bool wrong = false;
    const zset_inner* z = zfind(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    c.out.arr(static_cast<size_t>(c.n - 2));
    for (int i = 2; i < c.n; ++i)
    {
        double sc = 0;
        if (z && z->score_of(c.a[i], sc)) c.out.dbl(sc);
        else c.out.null();
    }
}

std::mt19937_64& rng()
{
    thread_local std::mt19937_64 g{ std::random_device{}() };
    return g;
}

size_t below(size_t n)
{
    return static_cast<size_t>(std::uniform_int_distribution<uint64_t>(0, n - 1)(rng()));
}

void cmd_zrandmember(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("zrandmember");
    bool wrong = false;
    if (c.n >= 3)
    {
        int64_t l = 0;
        if (!range_long(c.out, c.a[2], -INT64_MAX, INT64_MAX, l, nullptr)) return;
        bool withscores = false;
        if (c.n > 4 || (c.n == 4 && !ieq(c.a[3], "withscores"))) return c.out.syntax();
        if (c.n == 4)
        {
            withscores = true;
            if (l < -INT64_MAX / 2 || l > INT64_MAX / 2) return c.out.err("ERR value is out of range");
        }
        const zset_inner* z = zfind(c, c.a[1], wrong);
        if (wrong) return c.out.wrongtype();
        if (!z || l == 0) return c.out.arr(0);
        const zskiplist& ord = z->order;
        const size_t size = ord.size();
        std::vector<zitem> v;
        if (l < 0)
        {
            // Repeats allowed: each draw from the whole set.
            const uint64_t want = static_cast<uint64_t>(-l);
            const bool small = size <= 128;
            std::vector<zitem> all;
            if (small) for (auto e = ord.begin(); e != ord.end(); ++e) all.emplace_back(e->second, e->first);
            v.reserve(static_cast<size_t>(std::min<uint64_t>(want, 1u << 20)));
            for (uint64_t i = 0; i < want; ++i)
            {
                const size_t r = below(size);
                if (small) v.push_back(all[r]);
                else
                {
                    const auto e = ord.at(r);
                    v.emplace_back(e->second, e->first);
                }
            }
            return zreply(c.out, v, withscores);
        }
        const size_t want = static_cast<size_t>(l);
        if (want >= size)
        {
            for (auto e = ord.begin(); e != ord.end(); ++e) v.emplace_back(e->second, e->first);
            return zreply(c.out, v, withscores);
        }
        // Distinct members: a partial shuffle of the ranks.
        std::vector<size_t> ranks(size);
        for (size_t i = 0; i < size; ++i) ranks[i] = i;
        for (size_t i = 0; i < want; ++i) std::swap(ranks[i], ranks[i + below(size - i)]);
        // A big set's sample of more than a third comes back highest first, as Redis 8.12's B+tree walk gives it.
        if (ord.big() && want * 3 > size)
            std::sort(ranks.begin(), ranks.begin() + static_cast<std::ptrdiff_t>(want), std::greater<size_t>());
        for (size_t i = 0; i < want; ++i)
        {
            const auto e = ord.at(ranks[i]);
            v.emplace_back(e->second, e->first);
        }
        return zreply(c.out, v, withscores);
    }
    const zset_inner* z = zfind(c, c.a[1], wrong);
    if (wrong) return c.out.wrongtype();
    if (!z || z->empty()) return c.out.null();
    c.out.bulk(z->order.at(below(z->size()))->second);
}

// ─── ZUNION, ZINTER, ZDIFF and their STORE forms, ZINTERCARD ───────────────

enum class zop { uni, inter, diff };
enum class zagg { sum, min, max, count };

// One input: a sorted set, a set (every score 1) or nothing.
struct zsrc
{
    const zset_inner* z{nullptr};
    const set_inner* s{nullptr};
    double weight{1};
    size_t size() const { return z ? z->size() : s ? s->size() : 0; }
    bool find(std::string_view m, double& sc) const
    {
        if (z) return z->score_of(m, sc);
        if (s && s->contains(m)) { sc = 1; return true; }
        return false;
    }
    template <typename F>
    void each(F&& f) const
    {
        if (z) for (auto e = z->order.begin(); e != z->order.end(); ++e) f(e->second, e->first);
        else if (s) for (std::string_view m : *s) f(m, 1.0);
    }
};

double weighted(double sc, double w, zagg agg)
{
    const double v = agg == zagg::count ? w : w * sc;
    return std::isnan(v) ? 0 : v;
}

void aggregate(double& t, double v, zagg agg)
{
    switch (agg)
    {
        case zagg::sum:
        case zagg::count:
            t += v;
            if (std::isnan(t)) t = 0;
            break;
        case zagg::min: t = v < t ? v : t; break;
        case zagg::max: t = v > t ? v : t; break;
    }
}

bool zitem_less(const zitem& a, const zitem& b)
{
    if (a.second != b.second) return a.second < b.second;
    return a.first < b.first;
}

// zunionInterDiffGenericCommand: `dst` empty for the reading forms, `nki` the index of numkeys.
void zsetop(ext_ctx& c, zop op, bool store, bool card, std::string_view cmd)
{
    const int nki = store ? 2 : 1;
    int64_t setnum = 0;
    if (!pi64(c.a[nki], setnum)) return c.out.not_int();
    if (setnum < 1) return c.out.err("ERR at least 1 input key is needed for '" + std::string(cmd) + "' command");
    if (setnum > c.n - (nki + 1)) return c.out.syntax();
    std::vector<zsrc> src(static_cast<size_t>(setnum));
    int j = nki + 1;
    for (int64_t i = 0; i < setnum; ++i, ++j)
    {
        const std::string_view k = c.a[j];
        c.st.check_expiry(k);
        src[i].z = c.st.zset_ptr(k);
        if (!src[i].z)
        {
            src[i].s = c.st.set_ptr(k);
            if (!src[i].s && c.st.holds_other_type(k, 'z')) return c.out.wrongtype();
            if (!src[i].s && store) c.notify('m', "keymiss", k);
        }
    }
    zagg agg = zagg::sum;
    bool withscores = false;
    int64_t limit = 0;
    while (j < c.n)
    {
        const int remaining = c.n - j;
        if (op != zop::diff && !card && remaining >= setnum + 1 && ieq(c.a[j], "weights"))
        {
            ++j;
            for (int64_t i = 0; i < setnum; ++i, ++j)
                if (!pf64(c.a[j], src[i].weight)) return c.out.err("ERR weight value is not a float");
        }
        else if (op != zop::diff && !card && remaining >= 2 && ieq(c.a[j], "aggregate"))
        {
            ++j;
            if (ieq(c.a[j], "sum")) agg = zagg::sum;
            else if (ieq(c.a[j], "min")) agg = zagg::min;
            else if (ieq(c.a[j], "max")) agg = zagg::max;
            else if (ieq(c.a[j], "count")) agg = zagg::count;
            else return c.out.syntax();
            ++j;
        }
        else if (remaining >= 1 && !store && !card && ieq(c.a[j], "withscores"))
        {
            ++j;
            withscores = true;
        }
        else if (card && remaining >= 2 && ieq(c.a[j], "limit"))
        {
            ++j;
            if (!pi64(c.a[j], limit) || limit < 0) return c.out.err("ERR LIMIT can't be negative");
            ++j;
        }
        else
            return c.out.syntax();
    }
    if (op != zop::diff)
        std::stable_sort(src.begin(), src.end(), [](const zsrc& x, const zsrc& y) { return x.size() < y.size(); });

    std::vector<zitem> res;
    if (op == zop::inter)
    {
        uint64_t count = 0;
        if (src[0].size() > 0)
        {
            bool stop = false;
            src[0].each([&](std::string_view m, double sc) {
                if (stop) return;
                double score = weighted(sc, src[0].weight, agg);
                size_t i = 1;
                for (; i < src.size(); ++i)
                {
                    double v = 0;
                    if (!src[i].find(m, v)) break;
                    if (!card) aggregate(score, weighted(v, src[i].weight, agg), agg);
                }
                if (i < src.size()) return;
                if (card)
                {
                    ++count;
                    if (limit && count >= static_cast<uint64_t>(limit)) stop = true;
                }
                else
                    res.emplace_back(m, score);
            });
        }
        if (card) return c.out.integer(static_cast<int64_t>(count));
    }
    else if (op == zop::uni)
    {
        std::unordered_map<std::string_view, double> acc;
        acc.reserve(src.empty() ? 0 : src.back().size());
        for (const zsrc& s : src)
            s.each([&](std::string_view m, double sc) {
                const double v = weighted(sc, s.weight, agg);
                auto [it, fresh] = acc.try_emplace(m, v);
                if (!fresh) aggregate(it->second, v, agg);
            });
        res.reserve(acc.size());
        for (const auto& [m, sc] : acc) res.emplace_back(m, sc);
    }
    else
    {
        src[0].each([&](std::string_view m, double sc) {
            double v = 0;
            for (size_t i = 1; i < src.size(); ++i)
                if (src[i].find(m, v)) return;
            res.emplace_back(m, sc);
        });
    }
    std::sort(res.begin(), res.end(), zitem_less);
    if (store)
        return store_zset(c, c.a[1], own(res),
                          op == zop::uni ? "zunionstore" : op == zop::inter ? "zinterstore" : "zdiffstore");
    zreply(c.out, res, withscores);
}

void cmd_zunion(ext_ctx& c) { if (c.n < 3) return c.out.arity("zunion"); zsetop(c, zop::uni, false, false, "zunion"); }
void cmd_zinter(ext_ctx& c) { if (c.n < 3) return c.out.arity("zinter"); zsetop(c, zop::inter, false, false, "zinter"); }
void cmd_zdiff(ext_ctx& c) { if (c.n < 3) return c.out.arity("zdiff"); zsetop(c, zop::diff, false, false, "zdiff"); }
void cmd_zintercard(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("zintercard");
    zsetop(c, zop::inter, false, true, "zintercard");
}
void cmd_zunionstore(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("zunionstore");
    zsetop(c, zop::uni, true, false, "zunionstore");
}
void cmd_zinterstore(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("zinterstore");
    zsetop(c, zop::inter, true, false, "zinterstore");
}
void cmd_zdiffstore(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("zdiffstore");
    zsetop(c, zop::diff, true, false, "zdiffstore");
}

// ─── pops: ZMPOP, BZMPOP, BZPOPMIN, BZPOPMAX ───────────────────────────────

bool where_of(rw& out, std::string_view s, bool& max)
{
    if (ieq(s, "min")) max = false;
    else if (ieq(s, "max")) max = true;
    else
    {
        out.syntax();
        return false;
    }
    return true;
}

// Up to `count` members popped from one end of `key`, which holds some; with `nested` answered [key, [[m, s]...]],
// else [key, m, s] for the one.
void zpop_from(ext_ctx& c, std::string_view key, bool max, int64_t count, bool nested)
{
    const std::string k(key);
    const size_t have = c.st.zcard(k);
    const size_t n = static_cast<size_t>(std::min<int64_t>(count, static_cast<int64_t>(have)));
    std::vector<zowned> got;
    got.reserve(n);
    for (size_t i = 0; i < n; ++i)
    {
        std::string m;
        double sc = 0;
        if (!c.st.zpop(k, max, m, sc)) break;
        got.emplace_back(std::move(m), sc);
    }
    if (nested)
    {
        c.out.arr(2);
        c.out.bulk(k);
        c.out.arr(got.size());
        for (const auto& [m, sc] : got)
        {
            c.out.arr(2);
            c.out.bulk(m);
            c.out.dbl(sc);
        }
    }
    else
    {
        c.out.arr(3);
        c.out.bulk(k);
        c.out.bulk(got[0].first);
        c.out.dbl(got[0].second);
    }
    c.notify('z', max ? "zpopmax" : "zpopmin", k);
    if (!c.st.exists(k)) c.notify('g', "del", k);
    std::vector<std::string_view> r{ "ZREM", k };
    for (const auto& g : got) r.push_back(g.first);
    c.repl_as(k, r);
}

// The first of `keys` holding members is popped from; false when none did (after a WRONGTYPE, answered).
bool zpop_first(ext_ctx& c, const std::vector<std::string_view>& keys, bool max, int64_t count, bool nested,
                bool& answered)
{
    answered = false;
    for (auto k : keys)
    {
        bool wrong = false;
        const zset_inner* z = zfind(c, k, wrong);
        // Woken for a key that is no sorted set now, it waits on as Redis's does.
        if (wrong && c.waking()) continue;
        if (wrong)
        {
            c.out.wrongtype();
            answered = true;
            return false;
        }
        if (!z || z->empty()) continue;
        zpop_from(c, k, max, count, nested);
        return true;
    }
    return false;
}

void zmpop(ext_ctx& c, bool block)
{
    const int ni = block ? 2 : 1;
    int64_t numkeys = 0;
    if (!range_long(c.out, c.a[ni], 1, INT64_MAX, numkeys, "numkeys should be greater than 0")) return;
    // More keys than arguments is the syntax error the index below would find, said before the sum can overflow.
    if (numkeys >= c.n) return c.out.syntax();
    const int64_t wi = ni + numkeys + 1;
    if (wi >= c.n) return c.out.syntax();
    bool max = false;
    if (!where_of(c.out, c.a[wi], max)) return;
    int64_t count = -1;
    for (int64_t j = wi + 1; j < c.n; ++j)
    {
        if (count == -1 && ieq(c.a[j], "count") && j + 1 < c.n)
        {
            if (!range_long(c.out, c.a[++j], 1, INT64_MAX, count, "count should be greater than 0")) return;
        }
        else
            return c.out.syntax();
    }
    if (count == -1) count = 1;
    double secs = 0;
    if (block && !block_timeout(c.out, c.a[1], secs)) return;
    const std::vector<std::string_view> keys(c.a + ni + 1, c.a + wi);
    bool answered = false;
    if (zpop_first(c, keys, max, count, true, answered) || answered) return;
    if (!block) return c.out.null_array();
    c.block(keys, secs);
}

void cmd_zmpop(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("zmpop");
    zmpop(c, false);
}

void cmd_bzmpop(ext_ctx& c)
{
    if (c.n < 5) return c.out.arity("bzmpop");
    zmpop(c, true);
}

void bzpop(ext_ctx& c, bool max)
{
    if (c.n < 3) return c.out.arity(max ? "bzpopmax" : "bzpopmin");
    double secs = 0;
    if (!block_timeout(c.out, c.a[c.n - 1], secs)) return;
    const std::vector<std::string_view> keys(c.a + 1, c.a + c.n - 1);
    bool answered = false;
    if (zpop_first(c, keys, max, 1, false, answered) || answered) return;
    c.block(keys, secs);
}

void cmd_bzpopmin(ext_ctx& c) { bzpop(c, false); }
void cmd_bzpopmax(ext_ctx& c) { bzpop(c, true); }

// ─── ZMOVE, ZMOVEMEMBER, BZMOVE ────────────────────────────────────────────

// Members of `src` moved into `dst` with their scores, as zmoveBegin, zmoveAdd and zmoveEnd do: the answer is the moved
// [member, score] pairs or a null array.
struct zmover
{
    ext_ctx& c;
    std::string_view src, dst;
    std::string dst_type;
    size_t moved{0}, added{0}, updated{0};
    std::string body;   // the pairs, written once their count is known
    rw w;

    zmover(ext_ctx& cx, std::string_view s, std::string_view d) : c(cx), src(s), dst(d), w{ body, cx.out.r3 } {}

    // Both keys checked: false when answered (a missing or empty source, WRONGTYPE, a set into itself).
    bool begin()
    {
        bool wrong = false;
        const zset_inner* z = zfind(c, src, wrong);
        if (wrong) { c.out.wrongtype(); return false; }
        if (!z) { c.out.null_array(); return false; }
        const zset_inner* d = zfind(c, dst, wrong);
        if (wrong) { c.out.wrongtype(); return false; }
        if (z == d || z->empty()) { c.out.null_array(); return false; }
        dst_type = d ? "zset" : "none";
        return true;
    }

    // One member put into the destination under NX (1) or XX (2); false when the condition kept it out.
    bool add(std::string_view m, double sc, int cond)
    {
        double old = 0;
        const bool had = c.st.zscore(dst, m, old);
        if ((cond == 1 && had) || (cond == 2 && !had)) return false;
        if (!had)
        {
            if (c.st.zadd(dst, sc, m) < 0) return false;
            ++added;
        }
        else if (old != sc)
        {
            c.st.zadd(dst, sc, m);
            ++updated;
        }
        ++moved;
        w.arr(2);
        w.bulk(m);
        w.dbl(sc);
        return true;
    }

    void end(std::string_view event)
    {
        if (moved == 0) return c.out.null_array();
        c.out.arr(moved);
        c.out.b.append(body);
        // The destination was made by the first add, before the source changed.
        c.touched(src);
        if (added || updated) c.touched(dst);
        if (dst_type == "none" && added) c.notify('n', "new", dst);
        c.notify('z', event, src);
        if (!c.st.exists(src)) c.notify('g', "del", src);
        if (added || updated) c.notify('z', "zadd", dst);
        c.ready(dst);
    }
};

// Up to `count` members from one end of the source, or the lowest of a score range: a run of ranks moved.
size_t zmove_run(ext_ctx& c, std::string_view src, std::string_view dst, bool max, const zrange_q* range, int64_t count)
{
    zmover mv(c, src, dst);
    if (!mv.begin()) return 0;
    const zskiplist& ord = c.st.zset_ptr(src)->order;
    std::vector<zitem> v;
    if (range)
    {
        size_t from = 0, to = 0;
        score_window(ord, range->smin, range->sminex, range->smax, range->smaxex, from, to);
        if (to > from) take_run(ord, from, std::min<size_t>(to - from, static_cast<size_t>(count)), false, v);
    }
    else
    {
        const size_t n = std::min<size_t>(ord.size(), static_cast<size_t>(count));
        take_run(ord, max ? ord.size() - 1 : 0, n, max, v);
    }
    const std::vector<zowned> items = own(v);
    for (const auto& [m, sc] : items)
        if (mv.add(m, sc, 0)) c.st.zrem(src, m);
    mv.end(range ? "zrem" : max ? "zpopmax" : "zpopmin");
    return mv.moved;
}

// The "[COUNT count]" tail at a[idx]; false when answered.
bool zmove_count(ext_ctx& c, int idx, int64_t& count)
{
    if (idx == c.n) return true;
    if (idx + 2 != c.n || !ieq(c.a[idx], "count"))
    {
        c.out.syntax();
        return false;
    }
    return range_long(c.out, c.a[idx + 1], 1, INT64_MAX, count, "count should be greater than 0");
}

void cmd_zmove(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("zmove");
    const bool byscore = ieq(c.a[3], "byscore");
    bool max = false;
    int64_t count = 1;
    zrange_q q;
    if (byscore)
    {
        if (c.n < 6) return c.out.arity("zmove");
        if (!score_bound(c.a[4], q.smin, q.sminex) || !score_bound(c.a[5], q.smax, q.smaxex))
            return c.out.err("ERR min or max is not a float");
        count = INT64_MAX;
    }
    else if (!where_of(c.out, c.a[3], max))
        return;
    if (!zmove_count(c, byscore ? 6 : 4, count)) return;
    if (zmove_run(c, c.a[1], c.a[2], max, byscore ? &q : nullptr, count) > 0) c.repl();
}

void cmd_bzmove(ext_ctx& c)
{
    if (c.n < 5) return c.out.arity("bzmove");
    bool max = false;
    if (!where_of(c.out, c.a[3], max)) return;
    double secs = 0;
    if (!block_timeout(c.out, c.a[4], secs)) return;
    int64_t count = 1;
    if (!zmove_count(c, 5, count)) return;
    bool wrong = false;
    const zset_inner* z = zfind(c, c.a[1], wrong);
    if (wrong && !c.waking()) return c.out.wrongtype();
    if (z && !z->empty())
    {
        if (zmove_run(c, c.a[1], c.a[2], max, nullptr, count) == 0) return;
        if (c.n == 7) c.repl_as(c.a[1], { "ZMOVE", c.a[1], c.a[2], c.a[3], c.a[5], c.a[6] });
        else c.repl_as(c.a[1], { "ZMOVE", c.a[1], c.a[2], c.a[3] });
        return;
    }
    if (c.waking()) return;
    if (c.a[1] == c.a[2]) return c.out.null_array();
    c.block({ c.a[1] }, secs);
}

void cmd_zmovemember(ext_ctx& c)
{
    if (c.n < 6) return c.out.arity("zmovemember");
    int cond = 0;
    int first = 0;
    int64_t num = 0;
    for (int j = 3; j < c.n; ++j)
    {
        if (ieq(c.a[j], "nx") && !(cond & 1)) cond |= 1;
        else if (ieq(c.a[j], "xx") && !(cond & 2)) cond |= 2;
        else if (ieq(c.a[j], "members") && !first && j + 1 < c.n)
        {
            if (!range_long(c.out, c.a[j + 1], 1, INT64_MAX, num, "Number of members must be a positive integer"))
                return;
            first = j + 2;
            if (num > c.n - first) return c.out.err("ERR The `num-members` parameter must match the number of arguments");
            j += static_cast<int>(num) + 1;
        }
        else
            return c.out.syntax();
    }
    if (!first) return c.out.err("ERR Mandatory argument MEMBERS is missing");
    if ((cond & 1) && (cond & 2)) return c.out.err("ERR XX and NX options at the same time are not compatible");
    zmover mv(c, c.a[1], c.a[2]);
    if (!mv.begin()) return;
    const size_t srclen = c.st.zcard(c.a[1]);
    for (int j = first; j < first + num && mv.moved < srclen; ++j)
    {
        double sc = 0;
        if (!c.st.zscore(c.a[1], c.a[j], sc)) continue;
        if (mv.add(c.a[j], sc, cond)) c.st.zrem(c.a[1], c.a[j]);
    }
    mv.end("zrem");
    if (mv.moved) c.repl();
}

void cmd_xstream(ext_ctx& c);
void cmd_ssubscribe(ext_ctx& c);
void cmd_sunsubscribe(ext_ctx& c);
void cmd_spublish(ext_ctx& c);
void cmd_pubsub(ext_ctx& c);

ext_cmd cmds[] = {
    { "zrangebylex", cmd_zrangebylex, 0 },
    { "zrevrangebylex", cmd_zrevrangebylex, 0 },
    { "zrangestore", cmd_zrangestore, xf_write },
    { "zlexcount", cmd_zlexcount, 0 },
    { "zremrangebylex", cmd_zremrangebylex, xf_write },
    { "zmscore", cmd_zmscore, 0 },
    { "zrandmember", cmd_zrandmember, 0 },
    { "zunion", cmd_zunion, 0 },
    { "zinter", cmd_zinter, 0 },
    { "zdiff", cmd_zdiff, 0 },
    { "zintercard", cmd_zintercard, 0 },
    { "zunionstore", cmd_zunionstore, xf_write },
    { "zinterstore", cmd_zinterstore, xf_write },
    { "zdiffstore", cmd_zdiffstore, xf_write },
    { "zmpop", cmd_zmpop, xf_write },
    { "bzmpop", cmd_bzmpop, xf_write | xf_block },
    { "bzpopmin", cmd_bzpopmin, xf_write | xf_block },
    { "bzpopmax", cmd_bzpopmax, xf_write | xf_block },
    { "zmove", cmd_zmove, xf_write },
    { "bzmove", cmd_bzmove, xf_write | xf_block },
    { "zmovemember", cmd_zmovemember, xf_write },
    { "xdelex", cmd_xstream, xf_write },
    { "xackdel", cmd_xstream, xf_write },
    { "xnack", cmd_xstream, xf_write },
    { "xcfgset", cmd_xstream, xf_write },
    { "xidmprecord", cmd_xstream, xf_write },
    { "ssubscribe", cmd_ssubscribe, 0 },
    { "sunsubscribe", cmd_sunsubscribe, 0 },
    { "spublish", cmd_spublish, 0 },
    { "pubsub", cmd_pubsub, 0 },
};

}   // namespace

// ─── the core's ZRANGE and ZRANK options ────────────────────────────────────

void cache_instance::core_b_zrange(client_connection* conn, std::string_view* args, int argc)
{
    ext_ctx c{ *this, conn, args, argc, fnv1a_lower(args[0]), rw{ conn->response_buf, false }, m_store };
    zrange_q q;
    if (fnv1a_lower(args[0]) == fnv1a("zrevrange"))
    {
        q.kind = zrange_q::rank;
        q.rev = q.rev_fixed = true;
    }
    zrange_read(c, args[1], q, 2);
}

void cache_instance::core_b_zrank(client_connection* conn, std::string_view* args, int argc)
{
    ext_ctx c{ *this, conn, args, argc, fnv1a_lower(args[0]), rw{ conn->response_buf, false }, m_store };
    const bool rev = fnv1a_lower(args[0]) == fnv1a("zrevrank");
    if (argc > 4) return c.out.arity(rev ? "zrevrank" : "zrank");
    if (!ieq(args[3], "withscore")) return c.out.syntax();
    bool wrong = false;
    const zset_inner* z = zfind(c, args[1], wrong);
    if (wrong) return c.out.wrongtype();
    double sc = 0;
    if (!z || !z->score_of(args[2], sc)) return c.out.null_array();
    const size_t r = z->order.rank(sc, args[2]);
    c.out.arr(2);
    c.out.integer(static_cast<int64_t>(rev ? z->size() - 1 - r : r));
    c.out.dbl(sc);
}

// ─── pub/sub: PUBSUB and the shard channels ─────────────────────────────────

struct core_b
{
    // A shard channel verb's confirmation, a push under RESP3, with a nil name when `name` is null.
    static void confirm(std::string& b, bool push, std::string_view verb, const std::string_view* name, uint32_t n)
    {
        b.append(push ? ">3\r\n" : "*3\r\n", 4);
        resp::encode_bulk_into(b, verb);
        if (name) resp::encode_bulk_into(b, *name);
        else b.append("$-1\r\n", 5);
        resp::encode_integer_into(b, n);
    }

    // The stream commands of Redis 8.2 on, which the stream code answers.
    static void stream(ext_ctx& c) { c.ci.stream_command(c.conn, c.h, c.a, c.n, c.out.b); }

    static void ssubscribe(ext_ctx& c)
    {
        if (c.n < 2) { c.out.arity("ssubscribe"); return; }
        if (c.in_multi() || c.in_script())
        {
            c.out.err("ERR SSUBSCRIBE isn't allowed for a DENY BLOCKING client");
            return;
        }
        client_connection* conn = c.conn;
        for (int i = 1; i < c.n; ++i)
        {
            if (c.st.ssubscribe(conn->fd, c.a[i])) ++conn->ssub_count;
            confirm(c.out.b, conn->resp_proto == 3, "ssubscribe", &c.a[i], conn->ssub_count);
        }
    }

    static void sunsubscribe(ext_ctx& c)
    {
        client_connection* conn = c.conn;
        const bool push = conn->resp_proto == 3;
        auto one = [&](std::string_view name) {
            if (c.st.sunsubscribe(conn->fd, name) && conn->ssub_count) --conn->ssub_count;
            confirm(c.out.b, push, "sunsubscribe", &name, conn->ssub_count);
        };
        if (c.n > 1)
        {
            for (int i = 1; i < c.n; ++i) one(c.a[i]);
            return;
        }
        const std::vector<std::string> held = c.st.ssubscriptions_of(conn->fd);
        for (const std::string& name : held) one(name);
        if (held.empty()) confirm(c.out.b, push, "sunsubscribe", nullptr, conn->ssub_count);
    }

    // The shard channel's subscribers on this shard told, as publish() tells a channel's: how many were reached.
    // Set while SPUBLISH is sent to every shard, when the publisher's own message cannot follow its reply.
    static inline thread_local bool fanning = false;

    static int deliver(cache_instance& ci, std::string_view channel, std::string_view message,
                       client_connection* self, std::string* mine)
    {
        const auto* subs = ci.m_store.get_ssubscribers(channel);
        if (!subs || subs->empty()) return 0;
        std::string frames[2];
        int count = 0;
        // A copy, because a subscriber dropped below leaves the set this walks.
        const std::vector<int> fds(subs->begin(), subs->end());
        for (int fd : fds)
        {
            if (fd < 0 || fd >= cache_instance::MAX_FDS || !ci.m_conn_idx[fd]) continue;
            client_connection* to = ci.m_conn_idx[fd];
            if (to->closing || to->is_follower) continue;
            if (to->write_queue.bytes() >= ci.write_buffer_bytes())
            {
                std::cerr << "[cache] subscriber " << fd << " on shard channel '" << channel
                          << "' is not draining its socket (" << to->write_queue.bytes()
                          << " bytes queued), dropping its subscription\n";
                to->closing = true;
                continue;
            }
            const int f = to->resp_proto == 3 ? 1 : 0;
            std::string& out = frames[f];
            if (out.empty())
            {
                out.append(f ? ">3\r\n$8\r\nsmessage\r\n" : "*3\r\n$8\r\nsmessage\r\n");
                resp::encode_bulk_into(out, channel);
                resp::encode_bulk_into(out, message);
            }
            // The publisher's own message follows its reply, as Redis sends it.
            if (to == self && !fanning)
            {
                *mine = out;
                ++count;
                continue;
            }
            to->write_queue.push_coalesced(out, client_connection::WRITE_COALESCE_LIMIT);
            if (!to->write_pending && SOCKETLEY_UNLIKELY(!ci.flush_write_queue(to)))
            {
                to->closing = true;
                continue;
            }
            ++count;
        }
        return count;
    }

    static void spublish(ext_ctx& c)
    {
        if (c.n != 3) { c.out.arity("spublish"); return; }
        std::string mine;
        c.out.integer(deliver(c.ci, c.a[1], c.a[2], c.conn, &mine));
        c.out.b.append(mine);
    }

    // The names of `m` matching `pat` (all of them when it is null), an array.
    static void names(rw& out, const channel_map& m, const std::string_view* pat)
    {
        std::vector<std::string_view> v;
        for (const auto& [name, fds] : m)
            if (!pat || socketley::glob_match(*pat, name)) v.emplace_back(name);
        out.arr(v.size());
        for (std::string_view n : v) out.bulk(n);
    }

    static void pubsub(ext_ctx& c)
    {
        rw& out = c.out;
        if (c.n < 2) { out.arity("pubsub"); return; }
        const uint32_t sub = fnv1a_lower(c.a[1]);
        auto bad = [&] {
            out.err("ERR unknown subcommand or wrong number of arguments for '" + std::string(c.a[1]) +
                    "'. Try PUBSUB HELP.");
        };
        switch (sub)
        {
            case fnv1a("help"):
            {
                if (c.n != 2) { out.arity("pubsub|help"); return; }
                static const char* const lines[] = {
                    "PUBSUB <subcommand> [<arg> [value] [opt] ...]. Subcommands are:",
                    "CHANNELS [<pattern>]",
                    "    Return the currently active channels matching a <pattern> (default: '*').",
                    "NUMPAT",
                    "    Return number of subscriptions to patterns.",
                    "NUMSUB [<channel> ...]",
                    "    Return the number of subscribers for the specified channels, excluding",
                    "    pattern subscriptions(default: no channels).",
                    "SHARDCHANNELS [<pattern>]",
                    "    Return the currently active shard level channels matching a <pattern> (default: '*').",
                    "SHARDNUMSUB [<shardchannel> ...]",
                    "    Return the number of subscribers for the specified shard level channel(s)",
                    "HELP",
                    "    Print this help.",
                };
                out.arr(std::size(lines));
                for (const char* l : lines) out.simple(l);
                return;
            }
            case fnv1a("channels"):
            case fnv1a("shardchannels"):
                if (c.n > 3) { bad(); return; }
                names(out, sub == fnv1a("channels") ? c.st.channels() : c.st.schannels(), c.n == 3 ? &c.a[2] : nullptr);
                return;
            case fnv1a("numsub"):
            case fnv1a("shardnumsub"):
            {
                out.arr(2 * static_cast<size_t>(c.n - 2));
                for (int i = 2; i < c.n; ++i)
                {
                    const auto* s = sub == fnv1a("numsub") ? c.st.get_subscribers(c.a[i]) : c.st.get_ssubscribers(c.a[i]);
                    out.bulk(c.a[i]);
                    out.integer(s ? static_cast<int64_t>(s->size()) : 0);
                }
                return;
            }
            case fnv1a("numpat"):
                // The patterns themselves to a shard that gathers them, which counts each once over all shards.
                if (c.n == 3 && c.a[2] == "\x01patterns")
                {
                    names(out, c.st.patterns(), nullptr);
                    return;
                }
                if (c.n != 2) { out.arity("pubsub|numpat"); return; }
                out.integer(static_cast<int64_t>(c.st.patterns().size()));
                return;
            default:
            {
                std::string m = "ERR unknown subcommand '";
                m.append(c.a[1].substr(0, 128));
                m += "'. Try PUBSUB HELP.";
                out.err(m);
                return;
            }
        }
    }
};

namespace
{
void cmd_xstream(ext_ctx& c) { core_b::stream(c); }
void cmd_ssubscribe(ext_ctx& c) { core_b::ssubscribe(c); }
void cmd_sunsubscribe(ext_ctx& c) { core_b::sunsubscribe(c); }
void cmd_spublish(ext_ctx& c) { core_b::spublish(c); }
void cmd_pubsub(ext_ctx& c) { core_b::pubsub(c); }

// A command as one RESP array, as a sibling shard is sent it.
void resp_cmd(std::string& out, const std::string_view* a, int n)
{
    resp::encode_array_header_into(out, n);
    for (int i = 0; i < n; ++i) resp::encode_bulk_into(out, a[i]);
}

// One RESP2 line from `p` at `i`, its text without the type byte, false at the end.
bool resp_line(std::string_view p, size_t& i, char& type, std::string_view& text)
{
    if (i >= p.size()) return false;
    const size_t e = p.find("\r\n", i);
    if (e == std::string_view::npos) return false;
    type = p[i];
    text = p.substr(i + 1, e - i - 1);
    i = e + 2;
    return true;
}

// The bulk strings of an array reply, false when `p` is not one.
bool resp_bulks(std::string_view p, std::vector<std::string_view>& v, std::vector<int64_t>* ints)
{
    size_t i = 0;
    char t;
    std::string_view x;
    int64_t n = 0;
    if (!resp_line(p, i, t, x) || t != '*' || !pi64(x, n) || n < 0) return false;
    for (int64_t k = 0; k < n; ++k)
    {
        int64_t len = 0;
        if (!resp_line(p, i, t, x)) return false;
        if (t == ':' && ints)
        {
            if (!pi64(x, len)) return false;
            ints->push_back(len);
            continue;
        }
        if (t != '$' || !pi64(x, len) || len < 0 || i + static_cast<size_t>(len) + 2 > p.size()) return false;
        v.push_back(p.substr(i, static_cast<size_t>(len)));
        i += static_cast<size_t>(len) + 2;
    }
    return true;
}
}   // namespace

bool cache_instance::core_b_sub_refused(client_connection* conn, std::string_view* args, int argc)
{
    switch (fnv1a_lower(args[0]))
    {
        case fnv1a("ping"): case fnv1a("quit"): case fnv1a("reset"):
        case fnv1a("subscribe"): case fnv1a("psubscribe"): case fnv1a("ssubscribe"):
        case fnv1a("unsubscribe"): case fnv1a("punsubscribe"): case fnv1a("sunsubscribe"):
            return false;
        default:
            break;
    }
    // An unknown command or a wrong count is answered as such first, as Redis checks them before this.
    const resp_command_info* info = cache_command_info(args[0]);
    if (!info) return false;
    if (!info->help3.empty() && argc > 1)
    {
        std::string full(info->name);
        full += '|';
        for (char ch : args[1]) full += static_cast<char>(ch >= 'A' && ch <= 'Z' ? ch + 32 : ch);
        const resp_command_info* sub = cache_command_info(full);
        if (!sub) return false;
        info = sub;
    }
    if (info->arity >= 0 ? argc != info->arity : argc < -info->arity) return false;
    std::string m = "ERR Can't execute '";
    m += info->name;
    m += "': only (P|S)SUBSCRIBE / (P|S)UNSUBSCRIBE / PING / QUIT / RESET are allowed in this context";
    run_in_reply_order(conn, [&] { resp::encode_error_code_into(conn->response_buf, m); });
    return true;
}

bool cache_instance::core_b_merge(cache_merge m, const std::string_view* parts, size_t n, std::string& out)
{
    // A shard's error is the answer, as every shard is configured alike.
    for (size_t i = 0; i < n; ++i)
        if (!parts[i].empty() && parts[i][0] == '-')
        {
            out.append(parts[i]);
            return true;
        }
    if (m == cache_merge::pairs_sum)
    {
        std::vector<std::string_view> names;
        std::vector<int64_t> total;
        for (size_t i = 0; i < n; ++i)
        {
            std::vector<std::string_view> v;
            std::vector<int64_t> counts;
            if (!resp_bulks(parts[i], v, &counts) || v.size() != counts.size()) return false;
            if (i == 0)
            {
                names = v;
                total = counts;
            }
            else if (counts.size() != total.size()) return false;
            else
                for (size_t k = 0; k < counts.size(); ++k) total[k] += counts[k];
        }
        resp::encode_array_header_into(out, static_cast<int>(2 * names.size()));
        for (size_t k = 0; k < names.size(); ++k)
        {
            resp::encode_bulk_into(out, names[k]);
            resp::encode_integer_into(out, total[k]);
        }
        return true;
    }
    std::vector<std::string_view> all;
    for (size_t i = 0; i < n; ++i)
        if (!resp_bulks(parts[i], all, nullptr)) return false;
    std::sort(all.begin(), all.end());
    all.erase(std::unique(all.begin(), all.end()), all.end());
    if (m == cache_merge::names_count)
    {
        resp::encode_integer_into(out, static_cast<int64_t>(all.size()));
        return true;
    }
    resp::encode_array_header_into(out, static_cast<int>(all.size()));
    for (std::string_view s : all) resp::encode_bulk_into(out, s);
    return true;
}

bool cache_instance::core_b_route(client_connection* conn, uint32_t h, std::string_view* args, int argc)
{
    const bool shard_verb = h == fnv1a("ssubscribe") || h == fnv1a("sunsubscribe") || h == fnv1a("spublish");
    if (!shard_verb && h != fnv1a("pubsub")) return false;
    if (shard_verb)
    {
        // A shard channel is a key to Redis Cluster: one slot per command, and on a node's own port the node that
        // owns it.
        const int last = h == fnv1a("spublish") ? std::min(argc, 2) : argc;
        uint32_t slot = 0;
        for (int i = 1; i < last; ++i)
        {
            const uint32_t s = cache_slot_of(args[i]);
            if (i > 1 && s != slot)
            {
                run_in_reply_order(conn, [&] {
                    resp::encode_error_code_into(conn->response_buf,
                                                 "CROSSSLOT Keys in request don't hash to the same slot");
                });
                return true;
            }
            slot = s;
        }
        const uint32_t owner = cache_shard_of_slot(slot, m_shard_n);
        if (conn->cluster_port && last > 1 && owner != m_shard_i)
        {
            const std::string_view k = args[1];
            run_in_reply_order(conn, [&] { emit_moved(conn, k, owner, true); });
            return true;
        }
        // A subscriber is held by the shard its connection is on, so a publish reaches every shard.
        if (h == fnv1a("spublish") && argc == 3 && can_cross(conn))
        {
            std::string raw;
            resp_cmd(raw, args, argc);
            const uint32_t s = slot_open(conn, true, cache_merge::sum, m_shard_n);
            core_b::fanning = true;
            for (uint32_t sh = 0; sh < m_shard_n; ++sh) route_part(conn, sh, s, sh, raw, true);
            core_b::fanning = false;
            return true;
        }
        run_in_reply_order(conn, [&] { process_resp_command_local(conn, args, argc, h); });
        return true;
    }
    // A node's own port answers for the node, as a cluster node does; the shared port for the whole cache.
    if (conn->cluster_port || argc < 2 || !can_cross(conn)) return false;
    const uint32_t sub = fnv1a_lower(args[1]);
    cache_merge m;
    std::string raw;
    if ((sub == fnv1a("channels") || sub == fnv1a("shardchannels")) && argc <= 3)
        m = cache_merge::names;
    else if (sub == fnv1a("numsub") || sub == fnv1a("shardnumsub"))
        m = cache_merge::pairs_sum;
    else if (sub == fnv1a("numpat") && argc == 2)
    {
        m = cache_merge::names_count;
        const std::string_view v[3] = { args[0], args[1], "\x01patterns" };
        resp_cmd(raw, v, 3);
    }
    else
        return false;
    if (raw.empty()) resp_cmd(raw, args, argc);
    const uint32_t s = slot_open(conn, true, m, m_shard_n);
    for (uint32_t sh = 0; sh < m_shard_n; ++sh) route_part(conn, sh, s, sh, raw, true);
    return true;
}

ext_family ext_family_core3()
{
    return { cmds, std::size(cmds) };
}
