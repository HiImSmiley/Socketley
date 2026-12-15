// The stream commands, Redis 8.0's to the error text, in one place for both
// protocols, the replication log and the readers a write wakes.
#include "cache_instance.h"
#include "cache_ext_state.h"
#include "resp_parser.h"
#include "../../cli/command_hashing.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/ascii.h"
#include "../../shared/util/wall_clock.h"
#include "../../shared/util/xxhash.h"

#include <bit>
#include <chrono>
#include <cstring>

namespace
{
using sv = std::string_view;

constexpr sv wrongtype = "WRONGTYPE Operation against a key holding the wrong kind of value";
constexpr sv bad_id    = "Invalid stream ID specified as stream command argument";
constexpr sv syntax    = "syntax error";
constexpr sv not_int   = "value is not an integer or out of range";
constexpr sv oom       = "OOM command not allowed when used memory > 'maxmemory'.";

using socketley::ascii::iequals;

void err(std::string& rb, sv m) { resp::encode_error_into(rb, m); }

// ENTRIESREAD past what the stream has ever taken is brought down to that count, as Redis does.
template <typename Stream>
int64_t clamp_read(int64_t entries_read, const Stream& s)
{
    if (entries_read != -1 && static_cast<uint64_t>(entries_read) > s.entries_added())
        return static_cast<int64_t>(s.entries_added());
    return entries_read;
}
void err_code(std::string& rb, sv m) { resp::encode_error_code_into(rb, m); }

void err_arity(std::string& rb, sv name)
{
    rb.append("-ERR wrong number of arguments for '");
    resp::append_one_line(rb, name);
    rb.append("' command\r\n");
}

void err_subcommand(std::string& rb, sv sub, sv container)
{
    rb.append("-ERR unknown subcommand '");
    resp::append_one_line(rb, sub.substr(0, 128));
    rb.append("'. Try ");
    rb.append(container);
    rb.append(" HELP.\r\n");
}

void err_subcommand_syntax(std::string& rb, sv sub, sv container)
{
    rb.append("-ERR unknown subcommand or wrong number of arguments for '");
    resp::append_one_line(rb, sub.substr(0, 128));
    rb.append("'. Try ");
    rb.append(container);
    rb.append(" HELP.\r\n");
}

void put_id(std::string& rb, stream_id id)
{
    char b[stream_id::text_max];
    resp::encode_bulk_into(rb, sv(b, id.format(b)));
}

void put_entry(std::string& rb, const stream_log::entry& e)
{
    rb.append("*2\r\n", 4);
    put_id(rb, e.id);
    resp::encode_array_header_into(rb, static_cast<int>(2 * e.pairs()));
    e.each([&](sv f, sv v) { resp::encode_bulk_into(rb, f); resp::encode_bulk_into(rb, v); });
}

// An entry as XREADGROUP CLAIM answers it: id, fields, how long it lay idle and how often it was delivered.
void put_claimed(std::string& rb, const stream_log::entry& e, int64_t idle, int64_t count)
{
    rb.append("*4\r\n", 4);
    put_id(rb, e.id);
    resp::encode_array_header_into(rb, static_cast<int>(2 * e.pairs()));
    e.each([&](sv f, sv v) { resp::encode_bulk_into(rb, f); resp::encode_bulk_into(rb, v); });
    resp::encode_integer_into(rb, idle);
    resp::encode_integer_into(rb, count);
}

// A delivery counted, except past FATAL's LLONG_MAX, which stays.
void bump(uint64_t& count)
{
    if (count < static_cast<uint64_t>(INT64_MAX)) ++count;
}

// When the first pending entry still in the stream was delivered, in the group's delivery order; false for none.
bool first_delivery(const stream_inner& s, const stream_log::group& g, int64_t& when)
{
    for (const stream_log::nack* nk = g.t_head; nk; nk = nk->t_next)
    {
        stream_log::entry e;
        if (!s.find(nk->id, e)) continue;
        when = nk->delivery_ms;
        return true;
    }
    return false;
}

// IDMPAUTO's id for a message: 128 bits from its field-value pairs, the same whatever order they come in.
std::string idmp_auto_iid(const sv* fv, size_t pairs)
{
    uint64_t sum_a = 0, sum_b = 0, xor_a = 0, xor_b = 0;
    std::string buf;
    for (size_t i = 0; i < pairs; ++i)
    {
        // The field's length between field and value, so "ab"+"c" and "a"+"bc" differ.
        const sv f = fv[2 * i], v = fv[2 * i + 1];
        const uint64_t flen = f.size();
        buf.assign(f.data(), f.size());
        buf.append(reinterpret_cast<const char*>(&flen), sizeof(flen));
        buf.append(v.data(), v.size());
        const uint64_t ha = socketley::xxhash::xxh64(buf.data(), buf.size(), 0x6964'6d70'6175'746full);
        const uint64_t hb = socketley::xxhash::xxh64(buf.data(), buf.size(), 0x7061'6972'6861'7368ull);
        sum_a += ha;
        sum_b += hb;
        xor_a ^= ha;
        xor_b ^= hb;
    }
    const uint64_t lo = sum_a ^ std::rotl(xor_b, 1), hi = sum_b ^ std::rotl(xor_a, 1);
    std::string out(16, '\0');
    std::memcpy(out.data(), &lo, 8);
    std::memcpy(out.data() + 8, &hi, 8);
    return out;
}

// Whether XREADGROUP CLAIM `claim` finds an entry to take now, measured as Redis does, in unsigned milliseconds.
bool stream_claimable(const stream_inner& s, const stream_log::group& g, int64_t claim, int64_t now)
{
    int64_t when = 0;
    return first_delivery(s, g, when)
        && static_cast<uint64_t>(now) - static_cast<uint64_t>(when) >= static_cast<uint64_t>(claim);
}

void put_null(std::string& rb)       { rb.append("$-1\r\n", 5); }
void put_null_array(std::string& rb) { rb.append("*-1\r\n", 5); }

// A range bound, open when it starts with '(' as XRANGE's grammar has it.
bool parse_interval(sv arg, stream_id& id, bool& excl, uint64_t missing_seq)
{
    excl = arg.size() > 1 && arg[0] == '(';
    if (excl) return stream_parse_id(arg.substr(1), id, missing_seq, true, nullptr);
    return stream_parse_id(arg, id, missing_seq, false, nullptr);
}

std::string id_text(stream_id id) { return id.str(); }

// What XADD and XTRIM were asked to trim, and XADD's id.
struct trim_args
{
    stream_log::trim_spec spec;
    bool      nomkstream{false};
    bool      id_given{false};
    bool      seq_given{true};
    stream_id id;
    int       strategy{-1};   // KEEPREF (0, the default), DELREF (1) or ACKED (2)
    // XADD's IDMP producer and id, or IDMPAUTO's producer with the id taken from the fields.
    sv        idmp_pid;
    sv        idmp_iid;
    bool      idmp_auto{false};
};

// The trim `t` asks for, by its strategy.
uint64_t run_trim(stream_inner& st, const trim_args& t)
{
    return t.strategy > 0 ? st.trim_refs(t.spec, t.strategy == 2) : st.trim(t.spec);
}

// Redis's streamParseAddOrTrimArgsOrReply, answering the id's position or -1
// with the error already written.
// `obey` is a record's XADD, whose IDMP comes with the id its primary gave it.
int parse_trim(sv* a, int argc, bool xadd, trim_args& t, std::string& rb, uint64_t node_entries, bool obey = false)
{
    using by = stream_log::trim_by;
    bool limit_given = false;
    int i = 2;
    for (; i < argc; ++i)
    {
        const int more = argc - 1 - i;
        const sv  o = a[i];
        // A byte compare, since `*` is what nearly every XADD sends and a string compare there was a call per entry.
        if (xadd && o.size() == 1 && o[0] == '*')
            break;
        const bool maxlen = iequals(o, "maxlen");
        if ((maxlen || iequals(o, "minid")) && more)
        {
            if (t.spec.by != by::none)
            {
                err(rb, "syntax error, MAXLEN and MINID options at the same time are not compatible");
                return -1;
            }
            t.spec.approx = false;
            if (more >= 2 && a[i + 1] == "~") { t.spec.approx = true; ++i; }
            else if (more >= 2 && a[i + 1] == "=") ++i;
            if (maxlen)
            {
                int64_t v = 0;
                if (!stream_strict_ll(a[i + 1], v)) { err(rb, not_int); return -1; }
                if (v < 0) { err(rb, "The MAXLEN argument must be >= 0."); return -1; }
                t.spec.maxlen = static_cast<uint64_t>(v);
                t.spec.by = by::maxlen;
            }
            else
            {
                if (!stream_parse_id(a[i + 1], t.spec.minid, 0, true, nullptr)) { err(rb, bad_id); return -1; }
                t.spec.by = by::minid;
            }
            ++i;
        }
        else if (iequals(o, "limit") && more)
        {
            int64_t v = 0;
            if (!stream_strict_ll(a[i + 1], v)) { err(rb, not_int); return -1; }
            if (v < 0) { err(rb, "The LIMIT argument must be >= 0."); return -1; }
            t.spec.limit = v;
            limit_given = true;
            ++i;
        }
        else if (t.strategy < 0 && (iequals(o, "keepref") || iequals(o, "delref") || iequals(o, "acked")))
            t.strategy = iequals(o, "keepref") ? 0 : iequals(o, "delref") ? 1 : 2;
        else if (xadd && iequals(o, "nomkstream"))
            t.nomkstream = true;
        else if (xadd && ((iequals(o, "idmpauto") && more) || (iequals(o, "idmp") && more >= 2)))
        {
            const bool autoid = iequals(o, "idmpauto");
            if (!t.idmp_pid.empty() || t.idmp_auto)
            {
                err(rb, "syntax error, IDMP/IDMPAUTO specified multiple times");
                return -1;
            }
            if (a[i + 1].empty())
            {
                err(rb, autoid ? "syntax error, IDMPAUTO requires a non-empty producer ID"
                               : "syntax error, IDMP requires a non-empty producer ID");
                return -1;
            }
            if (!autoid && a[i + 2].empty()) { err(rb, "syntax error, IDMP requires a non-empty idempotent ID"); return -1; }
            t.idmp_pid = a[i + 1];
            t.idmp_auto = autoid;
            if (!autoid) t.idmp_iid = a[i + 2];
            i += autoid ? 1 : 2;
        }
        else if (xadd)
        {
            if (!stream_parse_id(o, t.id, 0, true, &t.seq_given)) { err(rb, bad_id); return -1; }
            if (!t.idmp_pid.empty() && !obey)
            {
                err(rb, "syntax error, IDMP/IDMPAUTO can be used only with auto-generated IDs");
                return -1;
            }
            t.id_given = true;
            break;
        }
        else
        {
            err(rb, syntax);
            return -1;
        }
    }
    if (t.spec.limit && t.spec.by == by::none)
    {
        err(rb, "syntax error, LIMIT cannot be used without specifying a trimming strategy");
        return -1;
    }
    if (!xadd && t.spec.by == by::none)
    {
        err(rb, "syntax error, XTRIM must be called with a trimming strategy");
        return -1;
    }
    if (limit_given)
    {
        if (!t.spec.approx)
        {
            err(rb, "syntax error, LIMIT cannot be used without the special ~ option");
            return -1;
        }
    }
    else
    {
        // A hundred blocks' worth, kept between 10000 and a million as Redis keeps it.
        const uint64_t lim = node_entries == 0 ? 10000 : node_entries > 10000 ? 1000000 : 100 * node_entries;
        t.spec.limit = t.spec.approx ? static_cast<int64_t>(lim) : 0;
    }
    return i;
}

}   // namespace

// ─── The commands ───────────────────────────────────────────────────────────

struct stream_commands
{
    using group    = stream_log::group;
    using consumer = stream_log::consumer;

    cache_instance& ci;
    std::string&    rb;

    bool readonly()
    {
        if (ci.m_mode != cache_mode_readonly) return false;
        err(rb, "readonly mode");
        return true;
    }

    // Whether the command runs inside EVAL or FCALL, where nothing may wait.
    bool in_script() const
    {
#ifndef SOCKETLEY_NO_LUA
        return ci.m_script_depth > 0;
#else
        return false;
#endif
    }

    // The stream at `key` or null, with `bad` set when the key holds another type.
    stream_inner* lookup(sv key, bool& bad)
    {
        if (ci.m_has_ttl_keys) ci.m_store.check_expiry(key);
        stream_inner* s = ci.m_store.stream_find(key);
        bad = !s && ci.m_store.holds_other_type(key, 'x');
        if (bad) err_code(rb, wrongtype);
        return s;
    }

    bool logging() const { return ci.write_done(); }

    void nogroup_key(sv key, sv grp)
    {
        rb.append("-NOGROUP No such key '");
        resp::append_one_line(rb, key);
        rb.append("' or consumer group '");
        resp::append_one_line(rb, grp);
        rb.append("'\r\n");
    }

    void nogroup_for(sv grp, sv key)
    {
        rb.append("-NOGROUP No such consumer group '");
        resp::append_one_line(rb, grp);
        rb.append("' for key name '");
        resp::append_one_line(rb, key);
        rb.append("'\r\n");
    }

    void repl_group(sv key, sv gname, const group& g)
    {
        if (!logging()) return;
        const std::string last = id_text(g.last), er = std::to_string(g.entries_read);
        ci.stream_repl(key, { "XGROUP", "SETID", key, gname, last, "ENTRIESREAD", er });
    }

    void repl_consumer(sv key, sv gname, const consumer& c)
    {
        if (!logging()) return;
        const std::string seen = std::to_string(c.seen_ms), active = std::to_string(c.active_ms);
        ci.stream_repl(key, { "XCONSUMER", key, gname, c.name, seen, active });
    }

    void repl_released(sv key, sv gname, stream_id id, const stream_log::nack& n)
    {
        if (!logging()) return;
        const std::string idt = id_text(id), count = std::to_string(n.count);
        ci.stream_repl(key, { "XNACK", key, gname, "", idt, "0", count, "RELEASED" });
    }

    void repl_nack(sv key, sv gname, sv cname, stream_id id, const stream_log::nack& n)
    {
        if (!logging()) return;
        const std::string idt = id_text(id), when = std::to_string(n.delivery_ms),
                          count = std::to_string(n.count);
        ci.stream_repl(key, { "XNACK", key, gname, cname, idt, when, count });
    }

    // ─── XADD ───────────────────────────────────────────────────────────────

    void xadd(sv* a, int argc)
    {
        if (argc < 5) { err_arity(rb, "xadd"); return; }
        if (readonly()) return;
        trim_args t;
        const int idpos = parse_trim(a, argc, true, t, rb, ci.m_store.stream_node_limits().entries,
                                     ci.m_stream_internal);
        if (idpos < 0) return;
        const int fpos = idpos + 1;
        if (argc - fpos < 2 || (argc - fpos) % 2) { err_arity(rb, "xadd"); return; }
        if (t.id_given && t.seq_given && t.id.is_zero())
        {
            err(rb, "The ID specified in XADD must be greater than 0-0");
            return;
        }

        const sv key = a[1];
        bool bad = false;
        stream_inner* s = lookup(key, bad);
        if (bad) return;
        if (!s && t.nomkstream) { put_null(rb); return; }

        // An id this producer already sent answers the entry it became, and adds nothing (a record's always adds).
        std::string auto_iid;
        if (t.idmp_auto) auto_iid = idmp_auto_iid(a + fpos, static_cast<size_t>(argc - fpos) / 2);
        const sv iid = t.idmp_auto ? sv(auto_iid) : t.idmp_iid;
        if (SOCKETLEY_UNLIKELY(s && !t.idmp_pid.empty() && !t.id_given))
        {
            // The clock is read here only, since a plain XADD reads it once below and every read is paid per entry.
            const int64_t now_ms = socketley::wall::now_ms();
            stream_id was;
            bool dup = false;
            ci.m_store.stream_change(key, *s, [&](stream_inner& st) { dup = st.idmp_find(t.idmp_pid, iid, now_ms, was, true); });
            if (dup) { put_id(rb, was); return; }
        }

        const stream_id last = s ? s->last_id() : stream_id{};
        if (last == stream_id::max())
        {
            err(rb, "The stream has exhausted the last possible ID, unable to add more items");
            return;
        }
        stream_id id;
        if (!t.id_given)
        {
            const uint64_t ms = static_cast<uint64_t>(socketley::wall::now_ms());
            if (ms > last.ms) id = { ms, 0 };
            else { id = last; id.incr(); }
        }
        else if (t.seq_given)
            id = t.id;
        else if (t.id.ms == last.ms)
        {
            // A sequence that would overflow is an id not above the top item (Redis 8 sets EDOM for it).
            if (last.seq == UINT64_MAX)
            {
                err(rb, "The ID specified in XADD is equal or smaller than the target stream top item");
                return;
            }
            id = { last.ms, last.seq + 1 };
        }
        else
            id = { t.id.ms, 0 };
        if (id <= last)
        {
            err(rb, "The ID specified in XADD is equal or smaller than the target stream top item");
            return;
        }

        const size_t pairs = static_cast<size_t>(argc - fpos) / 2;
        const stream_log::node_limits lim = ci.m_store.stream_node_limits();
        const size_t growth = s ? s->append_growth(id, a + fpos, pairs, lim)
                                : stream_inner{}.append_growth(id, a + fpos, pairs, lim);
        const bool made = !s;
        if (!s)                                        s = ci.m_store.stream_make(key, growth);
        else if (ci.m_store.stream_admit(key, growth)) s = ci.m_store.stream_find(key);
        else                                           s = nullptr;
        if (!s) { err_code(rb, oom); return; }

        uint64_t trimmed = 0;
        ci.m_store.stream_change(key, *s, [&](stream_inner& st) {
            if (made) st.idmp_defaults(idmp_setting("stream-idmp-duration"), idmp_setting("stream-idmp-maxsize"));
            st.append(id, a + fpos, pairs, lim);
            if (!t.idmp_pid.empty()) st.idmp_insert(t.idmp_pid, iid, id);
            if (t.spec.by != stream_log::trim_by::none) trimmed = run_trim(st, t);
        });
        char idb[stream_id::text_max];
        const sv ids(idb, id.format(idb));
        resp::encode_bulk_into(rb, ids);

        if (logging())
        {
            std::vector<sv> r;
            r.reserve(static_cast<size_t>(argc - fpos) + 3);
            r.push_back("XADD");
            r.push_back(key);
            if (!t.idmp_pid.empty())
            {
                r.push_back("IDMP");
                r.push_back(t.idmp_pid);
                r.push_back(iid);
            }
            r.push_back(ids);
            r.insert(r.end(), a + fpos, a + argc);
            ci.stream_repl(key, r.data(), r.size());
            if (trimmed) repl_trim(key, *s, t);
        }
        ci.stream_signal(key);
    }

    // ─── XRANGE, XREVRANGE, XLEN ────────────────────────────────────────────

    void xrange(sv* a, int argc, bool rev)
    {
        if (argc < 4) { err_arity(rb, rev ? "xrevrange" : "xrange"); return; }
        stream_id lo, hi;
        bool lox = false, hix = false;
        if (!parse_interval(rev ? a[3] : a[2], lo, lox, 0)) { err(rb, bad_id); return; }
        if (lox && !lo.incr()) { err(rb, "invalid start ID for the interval"); return; }
        if (!parse_interval(rev ? a[2] : a[3], hi, hix, UINT64_MAX)) { err(rb, bad_id); return; }
        if (hix && !hi.decr()) { err(rb, "invalid end ID for the interval"); return; }
        int64_t count = -1;
        for (int j = 4; j < argc; ++j)
        {
            if (iequals(a[j], "count") && argc - j - 1 >= 1)
            {
                if (!stream_strict_ll(a[j + 1], count)) { err(rb, not_int); return; }
                if (count < 0) count = 0;
                ++j;
            }
            else { err(rb, syntax); return; }
        }
        bool bad = false;
        stream_inner* s = lookup(a[1], bad);
        if (bad) return;
        if (!s) { rb.append("*0\r\n", 4); return; }
        ci.m_store.stream_get(a[1]);
        if (count == 0) { put_null_array(rb); return; }
        const uint64_t cap = count < 0 ? 0 : static_cast<uint64_t>(count);
        std::string& body = ci.m_stream_scratch;
        body.clear();
        uint64_t n = 0;
        s->walk(lo, hi, rev, [&](const stream_log::entry& e) {
            put_entry(body, e);
            ++n;
            return cap == 0 || n < cap;
        });
        resp::encode_array_header_into(rb, static_cast<int>(n));
        rb.append(body);
    }

    void xlen(sv* a, int argc)
    {
        if (argc != 2) { err_arity(rb, "xlen"); return; }
        bool bad = false;
        stream_inner* s = lookup(a[1], bad);
        if (bad) return;
        resp::encode_integer_into(rb, s ? static_cast<int64_t>(s->size()) : 0);
    }

    // ─── XREAD, XREADGROUP ──────────────────────────────────────────────────

    // One stream's part of an XREAD answer: its name and the entries past `gt`,
    // a group's deliveries recorded and replicated as they are made.
    // `budget` is MAXSIZE's: once the reply holds that many bytes no further entry is added, and `before` entries
    // were already served by the streams ahead of this one; the answer is how many this stream served.
    // `claim` is CLAIM's min idle time, -1 without it: pending entries idle that long come first, and with
    // `claim_only` nothing else does.
    uint64_t serve(sv key, stream_inner& s, stream_id gt, uint64_t count, group* g, sv gname,
                   sv cname, bool noack, bool history, std::string& out, size_t budget = 0, uint64_t before = 0,
                   int64_t claim = -1, bool claim_only = false)
    {
        std::string body;
        uint64_t n = 0;
        const auto more = [&] {
            if (budget && before + n > 0 && out.size() + body.size() + key.size() + 16 >= budget) return false;
            return count == 0 || n < count;
        };
        if (!g)
        {
            if (gt.incr())
                s.walk(gt, stream_id::max(), false, [&](const stream_log::entry& e) {
                    put_entry(body, e);
                    ++n;
                    return more();
                });
        }
        else
        {
            const int64_t now = socketley::wall::now_ms();
            ci.m_store.stream_change(key, s, [&](stream_inner& st) {
                consumer* c = st.find_consumer(*g, cname);
                if (!c) c = st.create_consumer(*g, cname, now);
                c->seen_ms = now;
                if (history)
                {
                    stream_id start = gt;
                    start.incr();
                    for (auto it = c->pel.lower_bound(start); it != c->pel.end() && more(); ++it)
                    {
                        stream_log::entry e;
                        if (st.find(*it, e))
                        {
                            put_entry(body, e);
                            stream_log::nack* nk = st.find_nack(*g, *it);
                            st.set_delivery(*g, *nk, now);
                            bump(nk->count);
                            repl_nack(key, gname, cname, *it, *nk);
                            c->active_ms = now;
                        }
                        else
                        {
                            body.append("*2\r\n", 4);
                            put_id(body, *it);
                            put_null_array(body);
                        }
                        ++n;
                    }
                }
                else
                {
                    if (claim >= 0)
                    {
                        // Up to the tail as it stood, since a claimed entry moves to the tail (Redis's loop guard).
                        stream_log::nack* const tail = g->t_tail;
                        for (stream_log::nack* nk = g->t_head; nk && more();)
                        {
                            stream_log::nack* const next = nk->t_next;
                            const uint64_t idle = static_cast<uint64_t>(now) - static_cast<uint64_t>(nk->delivery_ms);
                            if (idle < static_cast<uint64_t>(claim)) break;
                            stream_log::entry e;
                            if (st.find(nk->id, e))
                            {
                                put_claimed(body, e, static_cast<int64_t>(idle), static_cast<int64_t>(nk->count));
                                st.move_nack(nk->id, *nk, *c);
                                bump(nk->count);
                                st.set_delivery(*g, *nk, now);
                                c->active_ms = now;
                                repl_nack(key, gname, cname, nk->id, *nk);
                                ++n;
                            }
                            nk = nk == tail ? nullptr : next;
                        }
                    }
                    bool moved = false;
                    if (!claim_only && more() && gt.incr())
                        st.walk(gt, stream_id::max(), false, [&](const stream_log::entry& e) {
                            if (e.id > g->last) { st.advance(*g, e.id); moved = true; }
                            if (claim >= 0) put_claimed(body, e, 0, 0);
                            else            put_entry(body, e);
                            if (!noack)
                                repl_nack(key, gname, cname, e.id, st.deliver(*g, e.id, *c, now));
                            ++n;
                            return more();
                        });
                    // Only a delivery the group keeps pending makes its consumer active; a NOACK read does not.
                    if (n && !noack) c->active_ms = now;
                    if (moved) repl_group(key, gname, *g);
                }
                repl_consumer(key, gname, *c);
            });
        }
        out.append("*2\r\n", 4);
        resp::encode_bulk_into(out, key);
        resp::encode_array_header_into(out, static_cast<int>(n));
        out.append(body);
        return n;
    }

    void xread(client_connection* conn, sv* a, int argc, bool grp)
    {
        if (argc < (grp ? 7 : 4)) { err_arity(rb, grp ? "xreadgroup" : "xread"); return; }
        if (grp && readonly()) return;
        int64_t timeout = -1, count = 0, maxcount = 0, maxsize = 0, claim = -1;
        int sarg = 0, ns = 0;
        bool noack = false, has_group = false;
        sv gname, cname;
        for (int i = 1; i < argc; ++i)
        {
            const int more = argc - i - 1;
            const sv  o = a[i];
            if (iequals(o, "block") && more)
            {
                ++i;
                if (!stream_strict_ll(a[i], timeout)) { err(rb, "timeout is not an integer or out of range"); return; }
                if (timeout < 0) { err(rb, "timeout is negative"); return; }
            }
            else if (iequals(o, "count") && more)
            {
                ++i;
                if (!stream_strict_ll(a[i], count)) { err(rb, not_int); return; }
                if (count < 0) count = 0;
            }
            // Caps over every stream of the read together: entries, and the reply's bytes past its first entry.
            else if ((iequals(o, "maxcount") || iequals(o, "maxsize")) && more)
            {
                const bool mc = iequals(o, "maxcount");
                ++i;
                int64_t& v = mc ? maxcount : maxsize;
                if (!stream_strict_ll(a[i], v)) { err(rb, not_int); return; }
                if (v <= 0) { err(rb, mc ? "MAXCOUNT must be a positive integer" : "MAXSIZE must be a positive integer"); return; }
            }
            else if (iequals(o, "claim") && more)
            {
                if (!grp) { err(rb, "The CLAIM option is only supported by XREADGROUP. You called XREAD instead."); return; }
                ++i;
                if (!stream_strict_ll(a[i], claim)) { err(rb, "min-idle-time is not an integer or out of range"); return; }
                if (claim < 0) { err(rb, "min-idle-time must be a positive integer"); return; }
            }
            else if (iequals(o, "streams") && more)
            {
                sarg = i + 1;
                ns = argc - sarg;
                if (ns % 2)
                {
                    err(rb, grp ? "Unbalanced 'xreadgroup' list of streams: for each stream key an ID or '>' must be "
                                  "specified."
                                : "Unbalanced 'xread' list of streams: for each stream key an ID, '+', or '$' must be "
                                  "specified.");
                    return;
                }
                ns /= 2;
                break;
            }
            else if (iequals(o, "group") && more >= 2)
            {
                if (!grp) { err(rb, "The GROUP option is only supported by XREADGROUP. You called XREAD instead."); return; }
                gname = a[i + 1];
                cname = a[i + 2];
                has_group = true;
                i += 2;
            }
            else if (iequals(o, "noack"))
            {
                if (!grp) { err(rb, "The NOACK option is only supported by XREADGROUP. You called XREAD instead."); return; }
                noack = true;
            }
            else { err(rb, syntax); return; }
        }
        if (sarg == 0) { err(rb, syntax); return; }
        if (grp && !has_group) { err(rb, "Missing GROUP option for XREADGROUP"); return; }
        if (maxcount && count && maxcount < count) { err(rb, "MAXCOUNT must be greater than or equal to COUNT"); return; }

        std::vector<stream_id> ids(static_cast<size_t>(ns));
        std::vector<group*> groups(has_group ? static_cast<size_t>(ns) : 0);
        for (int i = 0; i < ns; ++i)
        {
            const sv key = a[sarg + i], ida = a[sarg + ns + i];
            bool bad = false;
            stream_inner* s = lookup(key, bad);
            if (bad) return;
            if (has_group)
            {
                group* g = s ? s->find_group(gname) : nullptr;
                if (!g)
                {
                    rb.append("-NOGROUP No such key '");
                    resp::append_one_line(rb, key);
                    rb.append("' or consumer group '");
                    resp::append_one_line(rb, gname);
                    rb.append("' in XREADGROUP with GROUP option\r\n");
                    return;
                }
                groups[static_cast<size_t>(i)] = g;
            }
            stream_id& id = ids[static_cast<size_t>(i)];
            if (ida == "$")
            {
                if (grp)
                {
                    err(rb, "The $ ID is meaningless in the context of XREADGROUP: you want to read the "
                            "history of this consumer by specifying a proper ID, or use the > ID to get "
                            "new messages. The $ ID would just return an empty result set.");
                    return;
                }
                id = s ? s->last_id() : stream_id{};
                continue;
            }
            // The stream's last entry, read as one past the id before it (Redis 8).
            if (ida == "+")
            {
                if (grp)
                {
                    err(rb, "The + ID is meaningless in the context of XREADGROUP: you want to read the "
                            "history of this consumer by specifying a proper ID, or use the > ID to get "
                            "new messages. The + ID would just return an empty result set.");
                    return;
                }
                id = {};
                if (s && s->size())
                {
                    id = s->last_live();
                    id.decr();
                }
                continue;
            }
            if (ida == ">")
            {
                if (!grp)
                {
                    err(rb, "The > ID can be specified only when calling XREADGROUP using the GROUP "
                            "<group> <consumer> option.");
                    return;
                }
                id = stream_id::max();
                continue;
            }
            if (!stream_parse_id(ida, id, 0, true, nullptr)) { err(rb, bad_id); return; }
        }

        std::string body;
        int served = 0;
        uint64_t total = 0;
        const size_t budget = static_cast<size_t>(maxsize);
        for (int i = 0; i < ns; ++i)
        {
            // The first stream is always served, so one entry past MAXSIZE still comes back.
            if (maxcount && total >= static_cast<uint64_t>(maxcount)) break;
            if (budget && total > 0 && body.size() >= budget) break;
            const sv key = a[sarg + i];
            stream_inner* s = ci.m_store.stream_find(key);
            if (!s) continue;
            stream_id gt = ids[static_cast<size_t>(i)];
            bool sync = false, history = false, claim_only = false;
            group* g = has_group ? groups[static_cast<size_t>(i)] : nullptr;
            if (g)
            {
                const bool claimable = claim >= 0 && stream_claimable(*s, *g, claim, socketley::wall::now_ms());
                if (gt != stream_id::max()) sync = history = true;
                else if (s->size() && s->last_live() > g->last) { sync = true; gt = g->last; }
                // A history read ignores CLAIM, and so does every stream after it, as in Redis.
                if (history) claim = -1;
                else if (!sync && claimable) sync = claim_only = true;
            }
            else if (s->size() && s->last_live() > gt)
                sync = true;
            // A group's reader is its consumer from the read on, served or not (Redis creates it before it serves).
            if (!sync && g)
            {
                const int64_t now = socketley::wall::now_ms();
                ci.m_store.stream_change(key, *s, [&](stream_inner& st) {
                    consumer* c = st.find_consumer(*g, cname);
                    if (!c) c = st.create_consumer(*g, cname, now);
                    c->seen_ms = now;
                    repl_consumer(key, gname, *c);
                });
            }
            if (!sync) continue;
            ++served;
            ci.m_store.stream_get(key);
            uint64_t want = static_cast<uint64_t>(count);
            if (maxcount)
            {
                const uint64_t left = static_cast<uint64_t>(maxcount) - total;
                if (want == 0 || left < want) want = left;
            }
            total += serve(key, *s, gt, want, g, gname, cname, noack, history, body, budget, total, claim, claim_only);
        }
        if (served)
        {
            resp::encode_array_header_into(rb, served);
            rb.append(body);
            return;
        }
        // A script's or a transaction's read never waits: it is answered as one without BLOCK.
        if (timeout == -1 || conn->in_exec || in_script()) { put_null_array(rb); return; }
        if (conn->fd < 0 || conn == ci.m_request_conn.get())
        {
            rb.append("-ERR ");
            resp::append_one_line(rb, a[0]);
            rb.append(" BLOCK needs a connection to wait on, and a cross-runtime request has none\r\n");
            return;
        }
        if (maxcount && (count == 0 || maxcount < count)) count = maxcount;
        ci.block_stream(conn, a + sarg, ids.data(), static_cast<size_t>(ns), gname, cname,
                        static_cast<uint64_t>(count), noack, timeout, claim);
    }

    // ─── XDEL, XTRIM ────────────────────────────────────────────────────────

    void xdel(sv* a, int argc)
    {
        if (argc < 3) { err_arity(rb, "xdel"); return; }
        if (readonly()) return;
        bool bad = false;
        stream_inner* s = lookup(a[1], bad);
        if (bad) return;
        if (!s) { resp::encode_integer_into(rb, 0); return; }
        std::vector<stream_id> ids(static_cast<size_t>(argc - 2));
        for (int j = 2; j < argc; ++j)
            if (!stream_parse_id(a[j], ids[static_cast<size_t>(j - 2)], 0, true, nullptr)) { err(rb, bad_id); return; }
        int64_t deleted = 0;
        ci.m_store.stream_change(a[1], *s, [&](stream_inner& st) {
            for (const stream_id& id : ids) if (st.erase(id)) ++deleted;
        });
        resp::encode_integer_into(rb, deleted);
        if (deleted && logging())
        {
            std::vector<sv> r(a, a + argc);
            r[0] = "XDEL";
            ci.stream_repl(a[1], r.data(), r.size());
        }
    }

    void xtrim(sv* a, int argc)
    {
        if (argc < 4) { err_arity(rb, "xtrim"); return; }
        if (readonly()) return;
        trim_args t;
        if (parse_trim(a, argc, false, t, rb, ci.m_store.stream_node_limits().entries) < 0) return;
        bool bad = false;
        stream_inner* s = lookup(a[1], bad);
        if (bad) return;
        if (!s) { resp::encode_integer_into(rb, 0); return; }
        uint64_t deleted = 0;
        ci.m_store.stream_change(a[1], *s, [&](stream_inner& st) { deleted = run_trim(st, t); });
        resp::encode_integer_into(rb, static_cast<int64_t>(deleted));
        if (deleted && logging()) repl_trim(a[1], *s, t);
    }

    // A trim to the followers as the exact one that leaves the length it left: a follower walking the same entries
    // in the same order under the same strategy stops where this one did.
    void repl_trim(sv key, const stream_inner& s, const trim_args& t)
    {
        const std::string len = std::to_string(s.size());
        if (t.strategy > 0) ci.stream_repl(key, { "XTRIM", key, "MAXLEN", "=", len, t.strategy == 2 ? "ACKED" : "DELREF" });
        else ci.stream_repl(key, { "XTRIM", key, "MAXLEN", "=", len });
    }

    // ─── XDELEX, XACKDEL ────────────────────────────────────────────────────

    // Their options from a[from]: the strategy and where the IDS block's ids start; false when answered.
    bool parse_delete(sv* a, int argc, int from, int& strategy, int& start, int64_t& numids)
    {
        strategy = -1;
        start = -1;
        for (int j = from; j < argc;)
        {
            const sv o = a[j];
            if (strategy < 0 && (iequals(o, "keepref") || iequals(o, "delref") || iequals(o, "acked")))
            {
                strategy = iequals(o, "keepref") ? 0 : iequals(o, "delref") ? 1 : 2;
                ++j;
            }
            else if (iequals(o, "ids") && j + 1 < argc)
            {
                if (!stream_strict_ll(a[j + 1], numids) || numids < 1)
                {
                    err(rb, "Number of IDs must be a positive integer");
                    return false;
                }
                if (numids > argc - j - 2)
                {
                    err(rb, "The `numids` parameter must match the number of arguments");
                    return false;
                }
                start = j + 2;
                j = start + static_cast<int>(numids);
            }
            else
            {
                err(rb, syntax);
                return false;
            }
        }
        if (start < 0)
        {
            err(rb, "IDS option is required");
            return false;
        }
        if (strategy < 0) strategy = 0;
        return true;
    }

    // An answer of "not there" for every id, as both answer a missing key.
    void all_missing(int64_t numids)
    {
        resp::encode_array_header_into(rb, static_cast<int>(numids));
        for (int64_t i = 0; i < numids; ++i) resp::encode_integer_into(rb, -1);
    }

    // XDELEX key [KEEPREF|DELREF|ACKED] IDS numids id...: per id -1 not there, 1 deleted, 2 kept for a group.
    void xdelex(sv* a, int argc)
    {
        if (argc < 5) { err_arity(rb, "xdelex"); return; }
        if (readonly()) return;
        bool bad = false;
        stream_inner* s = lookup(a[1], bad);
        if (bad) return;
        int strategy = 0, start = 0;
        int64_t numids = 0;
        if (!parse_delete(a, argc, 2, strategy, start, numids)) return;
        if (!s) return all_missing(numids);
        std::vector<stream_id> ids(static_cast<size_t>(numids));
        for (int64_t j = 0; j < numids; ++j)
            if (!stream_parse_id(a[start + j], ids[static_cast<size_t>(j)], 0, true, nullptr)) { err(rb, bad_id); return; }
        std::vector<int> res;
        int64_t deleted = 0;
        bool changed = false;
        ci.m_store.stream_change(a[1], *s, [&](stream_inner& st) {
            for (const stream_id& id : ids)
            {
                if (strategy == 2 && st.referenced(id)) { res.push_back(2); continue; }
                if (strategy == 1) changed |= st.drop_refs(id);
                const bool gone = st.erase(id);
                deleted += gone;
                res.push_back(gone ? 1 : -1);
            }
        });
        resp::encode_array_header_into(rb, static_cast<int>(res.size()));
        for (int r : res) resp::encode_integer_into(rb, r);
        if (deleted) ci.keyspace_notify(nk_stream, "xdel", a[1]);
        if ((deleted || changed) && logging())
        {
            std::vector<sv> r(a, a + argc);
            r[0] = "XDELEX";
            ci.stream_repl(a[1], r.data(), r.size());
        }
    }

    // XACKDEL key group [KEEPREF|DELREF|ACKED] IDS numids id...: each pending id acknowledged, then deleted as XDELEX.
    void xackdel(sv* a, int argc)
    {
        if (argc < 6) { err_arity(rb, "xackdel"); return; }
        if (readonly()) return;
        bool bad = false;
        stream_inner* s = lookup(a[1], bad);
        if (bad) return;
        int strategy = 0, start = 0;
        int64_t numids = 0;
        if (!parse_delete(a, argc, 3, strategy, start, numids)) return;
        group* g = s ? s->find_group(a[2]) : nullptr;
        if (!g) return all_missing(numids);
        std::vector<stream_id> ids(static_cast<size_t>(numids));
        for (int64_t j = 0; j < numids; ++j)
            if (!stream_parse_id(a[start + j], ids[static_cast<size_t>(j)], 0, true, nullptr)) { err(rb, bad_id); return; }
        std::vector<int> res;
        int64_t deleted = 0, acked = 0;
        ci.m_store.stream_change(a[1], *s, [&](stream_inner& st) {
            for (const stream_id& id : ids)
            {
                if (!st.ack(*g, id)) { res.push_back(-1); continue; }
                ++acked;
                if (strategy == 2 && st.referenced(id)) { res.push_back(2); continue; }
                if (strategy == 1) st.drop_refs(id);
                deleted += st.erase(id);
                res.push_back(1);
            }
        });
        resp::encode_array_header_into(rb, static_cast<int>(res.size()));
        for (int r : res) resp::encode_integer_into(rb, r);
        if (deleted) ci.keyspace_notify(nk_stream, "xdel", a[1]);
        if (acked && logging())
        {
            std::vector<sv> r(a, a + argc);
            r[0] = "XACKDEL";
            ci.stream_repl(a[1], r.data(), r.size());
        }
    }

    // ─── XGROUP ─────────────────────────────────────────────────────────────

    void xgroup(sv* a, int argc)
    {
        if (argc < 2) { err_arity(rb, "xgroup"); return; }
        const sv sub = a[1];
        const bool create = iequals(sub, "create"), setid = iequals(sub, "setid"), destroy = iequals(sub, "destroy"),
                   mkcons = iequals(sub, "createconsumer"), delcons = iequals(sub, "delconsumer"),
                   help = iequals(sub, "help");
        if (!(create || setid || destroy || mkcons || delcons || help))
        {
            err_subcommand(rb, sub, "XGROUP");
            return;
        }
        const bool arity_ok = create || setid ? argc >= 5 : destroy ? argc == 4 : help ? argc == 2 : argc == 5;
        if (!arity_ok)
        {
            const std::string n = std::string("xgroup|") + (create ? "create" : setid ? "setid"
                                  : destroy ? "destroy" : mkcons ? "createconsumer"
                                  : delcons ? "delconsumer" : "help");
            err_arity(rb, n);
            return;
        }
        if (help)
        {
            static constexpr sv lines[] = {
                "XGROUP <subcommand> [<arg> [value] [opt] ...]. Subcommands are:",
                "CREATE <key> <groupname> <id|$> [option]",
                "    Create a new consumer group. Options are:",
                "    * MKSTREAM",
                "      Create the empty stream if it does not exist.",
                "    * ENTRIESREAD entries_read",
                "      Set the group's entries_read counter (internal use).",
                "CREATECONSUMER <key> <groupname> <consumer>",
                "    Create a new consumer in the specified group.",
                "DELCONSUMER <key> <groupname> <consumer>",
                "    Remove the specified consumer.",
                "DESTROY <key> <groupname>",
                "    Remove the specified group.",
                "SETID <key> <groupname> <id|$> [ENTRIESREAD entries_read]",
                "    Set the current group ID and entries_read counter.",
                "HELP",
                "    Print this help.",
            };
            resp::encode_array_header_into(rb, static_cast<int>(std::size(lines)));
            for (sv l : lines) resp::encode_simple_into(rb, l);
            return;
        }
        if (readonly()) return;

        bool mkstream = false;
        int64_t entries_read = -1;
        for (int i = 5; i < argc;)
        {
            if (create && iequals(a[i], "mkstream")) { mkstream = true; ++i; }
            else if ((create || setid) && iequals(a[i], "entriesread") && i + 1 < argc)
            {
                if (!stream_strict_ll(a[i + 1], entries_read)) { err(rb, not_int); return; }
                if (entries_read < 0 && entries_read != -1)
                {
                    err(rb, "value for ENTRIESREAD must be positive or -1");
                    return;
                }
                i += 2;
            }
            else { err_subcommand_syntax(rb, sub, "XGROUP"); return; }
        }

        const sv key = a[2], gname = a[3];
        bool bad = false;
        stream_inner* s = lookup(key, bad);
        if (bad) return;
        group* g = s ? s->find_group(gname) : nullptr;
        if (!mkstream)
        {
            if (!s)
            {
                err(rb, "The XGROUP subcommand requires the key to exist. Note that for CREATE you may "
                        "want to use the MKSTREAM option to create an empty stream automatically.");
                return;
            }
            if (!g && (setid || mkcons || delcons)) { nogroup_for(gname, key); return; }
        }

        if (create)
        {
            if (argc > 8) { err_subcommand_syntax(rb, sub, "XGROUP"); return; }
            stream_id id;
            if (a[4] == "$") id = s ? s->last_id() : stream_id{};
            else if (!stream_parse_id(a[4], id, 0, true, nullptr)) { err(rb, bad_id); return; }
            const bool made = !s;
            if (made)
                s = ci.m_store.stream_make(key, stream_inner{}.group_growth(gname));
            else if (!g)
                s = ci.m_store.stream_admit(key, s->group_growth(gname)) ? ci.m_store.stream_find(key) : nullptr;
            if (!s) { err_code(rb, oom); return; }
            bool fresh = false;
            ci.m_store.stream_change(key, *s, [&](stream_inner& st) {
                if (made) st.idmp_defaults(idmp_setting("stream-idmp-duration"), idmp_setting("stream-idmp-maxsize"));
                entries_read = clamp_read(entries_read, st);
                fresh = st.create_group(gname, id, entries_read) != nullptr;
            });
            if (!fresh) { err_code(rb, "BUSYGROUP Consumer Group name already exists"); return; }
            resp::encode_ok_into(rb);
            if (logging())
            {
                const std::string ids = id_text(id), er = std::to_string(entries_read);
                if (made) ci.stream_repl(key, { "XGROUP", "CREATE", key, gname, ids, "MKSTREAM", "ENTRIESREAD", er });
                else      ci.stream_repl(key, { "XGROUP", "CREATE", key, gname, ids, "ENTRIESREAD", er });
            }
            return;
        }
        if (setid)
        {
            if (argc != 5 && argc != 7) { err_subcommand_syntax(rb, sub, "XGROUP"); return; }
            stream_id id;
            if (a[4] == "$") id = s->last_id();
            else if (!stream_parse_id(a[4], id, 0, false, nullptr)) { err(rb, bad_id); return; }
            g->last = id;
            g->entries_read = clamp_read(entries_read, *s);
            ci.m_store.stream_get(key);
            resp::encode_ok_into(rb);
            repl_group(key, gname, *g);
            return;
        }
        if (destroy)
        {
            bool gone = false;
            if (g) ci.m_store.stream_change(key, *s, [&](stream_inner& st) { gone = st.destroy_group(gname); });
            resp::encode_integer_into(rb, gone ? 1 : 0);
            if (gone)
            {
                if (logging()) ci.stream_repl(key, { "XGROUP", "DESTROY", key, gname });
                ci.stream_signal(key);
            }
            return;
        }
        if (mkcons)
        {
            if (!ci.m_store.stream_admit(key, stream_log::consumer_growth(a[4]))) { err_code(rb, oom); return; }
            s = ci.m_store.stream_find(key);
            g = s->find_group(gname);
            bool made = false;
            ci.m_store.stream_change(key, *s, [&](stream_inner& st) {
                made = st.create_consumer(*g, a[4], socketley::wall::now_ms()) != nullptr;
            });
            resp::encode_integer_into(rb, made ? 1 : 0);
            if (made && logging()) ci.stream_repl(key, { "XGROUP", "CREATECONSUMER", key, gname, a[4] });
            return;
        }
        int64_t pending = -1;
        ci.m_store.stream_change(key, *s, [&](stream_inner& st) { pending = st.delete_consumer(*g, a[4]); });
        resp::encode_integer_into(rb, pending < 0 ? 0 : pending);
        if (pending >= 0 && logging()) ci.stream_repl(key, { "XGROUP", "DELCONSUMER", key, gname, a[4] });
    }

    // ─── XSETID ─────────────────────────────────────────────────────────────

    void xsetid(sv* a, int argc)
    {
        if (argc < 3) { err_arity(rb, "xsetid"); return; }
        if (readonly()) return;
        stream_id id, maxdel;
        int64_t added = -1;
        if (!stream_parse_id(a[2], id, 0, true, nullptr)) { err(rb, bad_id); return; }
        for (int i = 3; i < argc;)
        {
            const int more = argc - 1 - i;
            if (iequals(a[i], "entriesadded") && more)
            {
                if (!stream_strict_ll(a[i + 1], added)) { err(rb, not_int); return; }
                if (added < 0) { err(rb, "entries_added must be positive"); return; }
                i += 2;
            }
            else if (iequals(a[i], "maxdeletedid") && more)
            {
                if (!stream_parse_id(a[i + 1], maxdel, 0, true, nullptr)) { err(rb, bad_id); return; }
                if (id < maxdel)
                {
                    err(rb, "The ID specified in XSETID is smaller than the provided max_deleted_entry_id");
                    return;
                }
                i += 2;
            }
            else { err(rb, syntax); return; }
        }
        bool bad = false;
        stream_inner* s = lookup(a[1], bad);
        if (bad) return;
        if (!s) { err(rb, "no such key"); return; }
        // Below an id already deleted, the stream would hand that id out again (Redis 8), checked before the top.
        if (id < s->max_deleted())
        {
            err(rb, "The ID specified in XSETID is smaller than current max_deleted_entry_id");
            return;
        }
        if (s->size() > 0)
        {
            if (id < s->last_live())
            {
                err(rb, "The ID specified in XSETID is smaller than the target stream top item");
                return;
            }
            if (added != -1 && s->size() > static_cast<uint64_t>(added))
            {
                err(rb, "The entries_added specified in XSETID is smaller than the target stream length");
                return;
            }
        }
        s->set_last(id);
        if (added != -1) s->set_entries_added(static_cast<uint64_t>(added));
        if (!maxdel.is_zero()) s->set_max_deleted(maxdel);
        ci.m_store.stream_get(a[1]);
        resp::encode_ok_into(rb);
        if (logging())
        {
            std::vector<sv> r(a, a + argc);
            r[0] = "XSETID";
            ci.stream_repl(a[1], r.data(), r.size());
        }
    }

    // ─── XACK ───────────────────────────────────────────────────────────────

    void xack(sv* a, int argc)
    {
        if (argc < 4) { err_arity(rb, "xack"); return; }
        if (readonly()) return;
        bool bad = false;
        stream_inner* s = lookup(a[1], bad);
        if (bad) return;
        group* g = s ? s->find_group(a[2]) : nullptr;
        if (!g) { resp::encode_integer_into(rb, 0); return; }
        std::vector<stream_id> ids(static_cast<size_t>(argc - 3));
        for (int j = 3; j < argc; ++j)
            if (!stream_parse_id(a[j], ids[static_cast<size_t>(j - 3)], 0, true, nullptr)) { err(rb, bad_id); return; }
        int64_t acked = 0;
        ci.m_store.stream_change(a[1], *s, [&](stream_inner& st) {
            for (const stream_id& id : ids) if (st.ack(*g, id)) ++acked;
        });
        resp::encode_integer_into(rb, acked);
        if (acked && logging())
        {
            std::vector<sv> r(a, a + argc);
            r[0] = "XACK";
            ci.stream_repl(a[1], r.data(), r.size());
        }
    }

    // ─── XPENDING ───────────────────────────────────────────────────────────

    void xpending(sv* a, int argc)
    {
        if (argc < 3) { err_arity(rb, "xpending"); return; }
        const bool summary = argc == 3;
        if (argc != 3 && (argc < 6 || argc > 9)) { err(rb, syntax); return; }
        stream_id lo, hi;
        int64_t count = 0, minidle = 0;
        sv cname;
        bool has_consumer = false;
        if (argc >= 6)
        {
            int at = 3;
            if (iequals(a[3], "idle"))
            {
                if (!stream_strict_ll(a[4], minidle)) { err(rb, not_int); return; }
                if (argc < 8) { err(rb, syntax); return; }
                at += 2;
            }
            if (!stream_strict_ll(a[at + 2], count)) { err(rb, not_int); return; }
            if (count < 0) count = 0;
            bool lox = false, hix = false;
            if (!parse_interval(a[at], lo, lox, 0)) { err(rb, bad_id); return; }
            if (lox && !lo.incr()) { err(rb, "invalid start ID for the interval"); return; }
            if (!parse_interval(a[at + 1], hi, hix, UINT64_MAX)) { err(rb, bad_id); return; }
            if (hix && !hi.decr()) { err(rb, "invalid end ID for the interval"); return; }
            if (at + 3 < argc) { cname = a[at + 3]; has_consumer = true; }
        }
        bool bad = false;
        stream_inner* s = lookup(a[1], bad);
        if (bad) return;
        group* g = s ? s->find_group(a[2]) : nullptr;
        if (!g) { nogroup_key(a[1], a[2]); return; }
        ci.m_store.stream_get(a[1]);

        if (summary)
        {
            rb.append("*4\r\n", 4);
            resp::encode_integer_into(rb, static_cast<int64_t>(g->pel.size()));
            if (g->pel.empty()) { put_null(rb); put_null(rb); put_null_array(rb); return; }
            put_id(rb, g->pel.begin()->first);
            put_id(rb, std::prev(g->pel.end())->first);
            int n = 0;
            for (const auto& [name, c] : g->consumers) if (!c.pel.empty()) ++n;
            resp::encode_array_header_into(rb, n);
            for (const auto& [name, c] : g->consumers)
            {
                if (c.pel.empty()) continue;
                rb.append("*2\r\n", 4);
                resp::encode_bulk_into(rb, name);
                resp::encode_bulk_into(rb, std::to_string(c.pel.size()));
            }
            return;
        }

        consumer* only = nullptr;
        if (has_consumer)
        {
            only = s->find_consumer(*g, cname);
            if (!only) { rb.append("*0\r\n", 4); return; }
        }
        const int64_t now = socketley::wall::now_ms();
        std::string& body = ci.m_stream_scratch;
        body.clear();
        int n = 0;
        const auto one = [&](stream_id id, const stream_log::nack& nk) {
            // A released entry has no owner and no idle time, and any IDLE filter lets it through.
            if (nk.owner && minidle && now - nk.delivery_ms < minidle) return;
            ++n;
            --count;
            body.append("*4\r\n", 4);
            put_id(body, id);
            resp::encode_bulk_into(body, nk.owner ? nk.owner->name : sv{});
            const int64_t idle = nk.owner ? std::max<int64_t>(now - nk.delivery_ms, 0) : -1;
            resp::encode_integer_into(body, idle);
            resp::encode_integer_into(body, static_cast<int64_t>(nk.count));
        };
        if (only)
        {
            for (auto it = only->pel.lower_bound(lo); count && it != only->pel.end() && *it <= hi; ++it)
                one(*it, g->pel.find(*it)->second);
        }
        else
        {
            for (auto it = g->pel.lower_bound(lo); count && it != g->pel.end() && it->first <= hi; ++it)
                one(it->first, it->second);
        }
        resp::encode_array_header_into(rb, n);
        rb.append(body);
    }

    // ─── XCLAIM, XAUTOCLAIM ─────────────────────────────────────────────────

    void xclaim(sv* a, int argc)
    {
        if (argc < 6) { err_arity(rb, "xclaim"); return; }
        if (readonly()) return;
        bool bad = false;
        stream_inner* s = lookup(a[1], bad);
        if (bad) return;
        group* g = s ? s->find_group(a[2]) : nullptr;
        if (!g) { nogroup_key(a[1], a[2]); return; }
        int64_t minidle = 0;
        if (!stream_strict_ll(a[4], minidle)) { err(rb, "Invalid min-idle-time argument for XCLAIM"); return; }
        if (minidle < 0) minidle = 0;
        std::vector<stream_id> ids;
        int j = 5;
        for (; j < argc; ++j)
        {
            stream_id id;
            if (!stream_parse_id(a[j], id, 0, true, nullptr)) break;
            ids.push_back(id);
        }
        const int64_t now = socketley::wall::now_ms();
        int64_t delivery = -1, retry = -1;
        bool force = false, justid = false;
        stream_id lastid;
        for (; j < argc; ++j)
        {
            const int more = argc - 1 - j;
            const sv o = a[j];
            if (iequals(o, "force")) force = true;
            else if (iequals(o, "justid")) justid = true;
            else if (iequals(o, "idle") && more)
            {
                if (!stream_strict_ll(a[++j], delivery)) { err(rb, "Invalid IDLE option argument for XCLAIM"); return; }
                delivery = now - delivery;
            }
            else if (iequals(o, "time") && more)
            {
                if (!stream_strict_ll(a[++j], delivery)) { err(rb, "Invalid TIME option argument for XCLAIM"); return; }
            }
            else if (iequals(o, "retrycount") && more)
            {
                if (!stream_strict_ll(a[++j], retry)) { err(rb, "Invalid RETRYCOUNT option argument for XCLAIM"); return; }
            }
            else if (iequals(o, "lastid") && more)
            {
                if (!stream_parse_id(a[++j], lastid, 0, true, nullptr)) { err(rb, bad_id); return; }
            }
            else
            {
                rb.append("-ERR Unrecognized XCLAIM option '");
                resp::append_one_line(rb, o);
                rb.append("'\r\n");
                return;
            }
        }
        if (delivery < 0 || delivery > now) delivery = now;

        std::string& body = ci.m_stream_scratch;
        body.clear();
        int n = 0;
        const sv key = a[1], gname = a[2], cname = a[3];
        ci.m_store.stream_change(key, *s, [&](stream_inner& st) {
            const bool moved = lastid > g->last;
            if (moved) g->last = lastid;
            // The consumer is made and seen whether or not anything is claimed, as Redis makes it.
            consumer* c = st.find_consumer(*g, cname);
            if (!c) c = st.create_consumer(*g, cname, now);
            c->seen_ms = now;
            for (const stream_id& id : ids)
            {
                stream_log::nack* nk = st.find_nack(*g, id);
                stream_log::entry e;
                if (!st.find(id, e))
                {
                    if (nk)
                    {
                        st.ack(*g, id);
                        if (logging()) { const std::string t = id_text(id); ci.stream_repl(key, { "XACK", key, gname, t }); }
                    }
                    continue;
                }
                if (force && !nk) nk = &st.force_nack(*g, id, now);
                if (!nk) continue;
                if (nk->owner && minidle && now - nk->delivery_ms < minidle) continue;
                st.move_nack(id, *nk, *c);
                st.set_delivery(*g, *nk, delivery);
                if (retry >= 0) nk->count = static_cast<uint64_t>(retry);
                else if (!justid) bump(nk->count);
                if (justid) put_id(body, id);
                else        put_entry(body, e);
                ++n;
                c->active_ms = now;
                repl_nack(key, gname, cname, id, *nk);
            }
            if (c) repl_consumer(key, gname, *c);
            if (moved) repl_group(key, gname, *g);
        });
        resp::encode_array_header_into(rb, n);
        rb.append(body);
    }

    void xautoclaim(sv* a, int argc)
    {
        if (argc < 6) { err_arity(rb, "xautoclaim"); return; }
        if (readonly()) return;
        int64_t minidle = 0;
        if (!stream_strict_ll(a[4], minidle)) { err(rb, "Invalid min-idle-time argument for XAUTOCLAIM"); return; }
        if (minidle < 0) minidle = 0;
        stream_id start;
        bool ex = false;
        if (!parse_interval(a[5], start, ex, 0)) { err(rb, bad_id); return; }
        if (ex && !start.incr()) { err(rb, "invalid start ID for the interval"); return; }
        int64_t count = 100;
        bool justid = false;
        for (int j = 6; j < argc; ++j)
        {
            const int more = argc - 1 - j;
            if (iequals(a[j], "count") && more)
            {
                if (!stream_strict_ll(a[j + 1], count) || count < 1 || count > INT64_MAX / 16)
                {
                    err(rb, "COUNT must be > 0");
                    return;
                }
                ++j;
            }
            else if (iequals(a[j], "justid")) justid = true;
            else { err(rb, syntax); return; }
        }
        bool bad = false;
        stream_inner* s = lookup(a[1], bad);
        if (bad) return;
        group* g = s ? s->find_group(a[2]) : nullptr;
        if (!g) { nogroup_key(a[1], a[2]); return; }

        const sv key = a[1], gname = a[2], cname = a[3];
        const int64_t now = socketley::wall::now_ms();
        std::string& body = ci.m_stream_scratch;
        body.clear();
        std::vector<stream_id> deleted;
        int n = 0;
        stream_id next;
        ci.m_store.stream_change(key, *s, [&](stream_inner& st) {
            int64_t attempts = count * 10;
            consumer* c = st.find_consumer(*g, cname);
            if (!c) c = st.create_consumer(*g, cname, now);
            c->seen_ms = now;
            auto it = g->pel.lower_bound(start);
            while (attempts-- > 0 && count > 0 && it != g->pel.end())
            {
                const stream_id id = it->first;
                stream_log::nack& nk = it->second;
                ++it;
                stream_log::entry e;
                if (!st.find(id, e))
                {
                    st.ack(*g, id);
                    deleted.push_back(id);
                    --count;
                    if (logging()) { const std::string t = id_text(id); ci.stream_repl(key, { "XACK", key, gname, t }); }
                    continue;
                }
                if (nk.owner && minidle && now - nk.delivery_ms < minidle) continue;
                st.move_nack(id, nk, *c);
                st.set_delivery(*g, nk, now);
                if (!justid) bump(nk.count);
                if (justid) put_id(body, id);
                else        put_entry(body, e);
                ++n;
                --count;
                c->active_ms = now;
                repl_nack(key, gname, cname, id, nk);
            }
            if (it != g->pel.end()) next = it->first;
            if (c) repl_consumer(key, gname, *c);
        });
        rb.append("*3\r\n", 4);
        put_id(rb, next);
        resp::encode_array_header_into(rb, n);
        rb.append(body);
        resp::encode_array_header_into(rb, static_cast<int>(deleted.size()));
        for (const stream_id& id : deleted) put_id(rb, id);
    }

    // ─── XINFO ──────────────────────────────────────────────────────────────

    void put_group_lag(std::string& out, const stream_inner& s, const group& g)
    {
        int64_t lag = 0;
        if (s.lag(g, lag)) resp::encode_integer_into(out, lag);
        else               put_null(out);
    }

    void put_entries_read(std::string& out, const group& g)
    {
        if (g.entries_read != -1) resp::encode_integer_into(out, g.entries_read);
        else                      put_null(out);
    }

    void xinfo(sv* a, int argc)
    {
        if (argc < 2) { err_arity(rb, "xinfo"); return; }
        const sv sub = a[1];
        const bool cons = iequals(sub, "consumers"), grps = iequals(sub, "groups"), strm = iequals(sub, "stream"),
                   help = iequals(sub, "help");
        if (!(cons || grps || strm || help)) { err_subcommand(rb, sub, "XINFO"); return; }
        const bool arity_ok = cons ? argc == 4 : grps ? argc == 3 : strm ? argc >= 3 : argc == 2;
        if (!arity_ok)
        {
            err_arity(rb, cons ? "xinfo|consumers" : grps ? "xinfo|groups" : strm ? "xinfo|stream" : "xinfo|help");
            return;
        }
        if (help)
        {
            static constexpr sv lines[] = {
                "XINFO <subcommand> [<arg> [value] [opt] ...]. Subcommands are:",
                "CONSUMERS <key> <groupname>",
                "    Show consumers of <groupname>.",
                "GROUPS <key>",
                "    Show the stream consumer groups.",
                "STREAM <key> [FULL [COUNT <count>]",
                "    Show information about the stream.",
                "HELP",
                "    Print this help.",
            };
            resp::encode_array_header_into(rb, static_cast<int>(std::size(lines)));
            for (sv l : lines) resp::encode_simple_into(rb, l);
            return;
        }
        bool bad = false;
        stream_inner* s = lookup(a[2], bad);
        if (bad) return;
        if (!s) { err(rb, "no such key"); return; }
        ci.m_store.stream_get(a[2]);
        const int64_t now = socketley::wall::now_ms();

        if (cons)
        {
            const group* g = s->find_group(a[3]);
            if (!g) { nogroup_for(a[3], a[2]); return; }
            resp::encode_array_header_into(rb, static_cast<int>(g->consumers.size()));
            for (const auto& [name, c] : g->consumers)
            {
                const int64_t idle = now - c.seen_ms;
                rb.append("*8\r\n", 4);
                resp::encode_bulk_into(rb, "name");
                resp::encode_bulk_into(rb, name);
                resp::encode_bulk_into(rb, "pending");
                resp::encode_integer_into(rb, static_cast<int64_t>(c.pel.size()));
                resp::encode_bulk_into(rb, "idle");
                resp::encode_integer_into(rb, idle < 0 ? 0 : idle);
                // Since the consumer last read or claimed an entry, and -1 when it never has (Redis 8).
                resp::encode_bulk_into(rb, "inactive");
                resp::encode_integer_into(rb, c.active_ms != -1 ? now - c.active_ms : -1);
            }
            return;
        }
        if (grps)
        {
            if (!s->groups()) { rb.append("*0\r\n", 4); return; }
            resp::encode_array_header_into(rb, static_cast<int>(s->group_count()));
            for (const auto& [name, g] : *s->groups())
            {
                resp::encode_array_header_into(rb, 12);
                resp::encode_bulk_into(rb, "name");
                resp::encode_bulk_into(rb, name);
                resp::encode_bulk_into(rb, "consumers");
                resp::encode_integer_into(rb, static_cast<int64_t>(g.consumers.size()));
                resp::encode_bulk_into(rb, "pending");
                resp::encode_integer_into(rb, static_cast<int64_t>(g.pel.size()));
                resp::encode_bulk_into(rb, "last-delivered-id");
                put_id(rb, g.last);
                resp::encode_bulk_into(rb, "entries-read");
                put_entries_read(rb, g);
                resp::encode_bulk_into(rb, "lag");
                put_group_lag(rb, *s, g);
            }
            return;
        }

        bool full = false;
        int64_t count = 10;
        const int optc = argc - 3;
        if (optc)
        {
            if ((optc != 1 && optc != 3) || !iequals(a[3], "full")
                || (optc == 3 && !iequals(a[4], "count")))
            {
                err_subcommand_syntax(rb, sub, "XINFO");
                return;
            }
            if (optc == 3)
            {
                if (!stream_strict_ll(a[5], count)) { err(rb, not_int); return; }
                if (count < 0) count = 10;
            }
            full = true;
        }
        const uint64_t cap = static_cast<uint64_t>(count);
        const size_t keys = s->block_count();
        resp::encode_array_header_into(rb, full ? 30 : 32);
        resp::encode_bulk_into(rb, "length");
        resp::encode_integer_into(rb, static_cast<int64_t>(s->size()));
        resp::encode_bulk_into(rb, "radix-tree-keys");
        resp::encode_integer_into(rb, static_cast<int64_t>(keys));
        resp::encode_bulk_into(rb, "radix-tree-nodes");
        resp::encode_integer_into(rb, static_cast<int64_t>(keys ? 2 * keys + 2 : 1));
        resp::encode_bulk_into(rb, "last-generated-id");
        put_id(rb, s->last_id());
        resp::encode_bulk_into(rb, "max-deleted-entry-id");
        put_id(rb, s->max_deleted());
        resp::encode_bulk_into(rb, "entries-added");
        resp::encode_integer_into(rb, static_cast<int64_t>(s->entries_added()));
        resp::encode_bulk_into(rb, "recorded-first-entry-id");
        put_id(rb, s->first_id());
        uint64_t pids = 0, iids = 0;
        s->idmp_tracked(socketley::wall::now_ms(), pids, iids);
        const uint64_t idmp[] = { s->idmp_duration(), s->idmp_maxsize(), pids, iids, s->idmp_added(), s->idmp_duplicates() };
        const sv idmp_names[] = { "idmp-duration", "idmp-maxsize", "pids-tracked", "iids-tracked", "iids-added",
                                  "iids-duplicates" };
        for (size_t k = 0; k < 6; ++k)
        {
            resp::encode_bulk_into(rb, idmp_names[k]);
            resp::encode_integer_into(rb, static_cast<int64_t>(idmp[k]));
        }
        if (!full)
        {
            resp::encode_bulk_into(rb, "groups");
            resp::encode_integer_into(rb, static_cast<int64_t>(s->group_count()));
            for (const bool last : { false, true })
            {
                resp::encode_bulk_into(rb, last ? "last-entry" : "first-entry");
                bool any = false;
                s->walk({}, stream_id::max(), last, [&](const stream_log::entry& e) {
                    put_entry(rb, e);
                    any = true;
                    return false;
                });
                if (!any) put_null(rb);
            }
            return;
        }
        resp::encode_bulk_into(rb, "entries");
        std::string body;
        uint64_t n = 0;
        s->walk({}, stream_id::max(), false, [&](const stream_log::entry& e) {
            put_entry(body, e);
            ++n;
            return cap == 0 || n < cap;
        });
        resp::encode_array_header_into(rb, static_cast<int>(n));
        rb.append(body);
        resp::encode_bulk_into(rb, "groups");
        resp::encode_array_header_into(rb, static_cast<int>(s->group_count()));
        if (!s->groups()) return;
        for (const auto& [name, g] : *s->groups())
        {
            rb.append("*16\r\n", 5);
            resp::encode_bulk_into(rb, "name");
            resp::encode_bulk_into(rb, name);
            resp::encode_bulk_into(rb, "last-delivered-id");
            put_id(rb, g.last);
            resp::encode_bulk_into(rb, "entries-read");
            put_entries_read(rb, g);
            resp::encode_bulk_into(rb, "lag");
            put_group_lag(rb, *s, g);
            resp::encode_bulk_into(rb, "pel-count");
            resp::encode_integer_into(rb, static_cast<int64_t>(g.pel.size()));
            resp::encode_bulk_into(rb, "nacked-count");
            resp::encode_integer_into(rb, static_cast<int64_t>(stream_log::nacked_count(g)));
            resp::encode_bulk_into(rb, "pending");
            const uint64_t pn = cap && g.pel.size() > cap ? cap : g.pel.size();
            resp::encode_array_header_into(rb, static_cast<int>(pn));
            uint64_t k = 0;
            for (auto it = g.pel.begin(); it != g.pel.end() && k < pn; ++it, ++k)
            {
                rb.append("*4\r\n", 4);
                put_id(rb, it->first);
                resp::encode_bulk_into(rb, it->second.owner ? it->second.owner->name : sv{});
                resp::encode_integer_into(rb, it->second.delivery_ms);
                resp::encode_integer_into(rb, static_cast<int64_t>(it->second.count));
            }
            resp::encode_bulk_into(rb, "consumers");
            resp::encode_array_header_into(rb, static_cast<int>(g.consumers.size()));
            for (const auto& [cn, c] : g.consumers)
            {
                rb.append("*10\r\n", 5);
                resp::encode_bulk_into(rb, "name");
                resp::encode_bulk_into(rb, cn);
                resp::encode_bulk_into(rb, "seen-time");
                resp::encode_integer_into(rb, c.seen_ms);
                resp::encode_bulk_into(rb, "active-time");
                resp::encode_integer_into(rb, c.active_ms);
                resp::encode_bulk_into(rb, "pel-count");
                resp::encode_integer_into(rb, static_cast<int64_t>(c.pel.size()));
                resp::encode_bulk_into(rb, "pending");
                const uint64_t cn_n = cap && c.pel.size() > cap ? cap : c.pel.size();
                resp::encode_array_header_into(rb, static_cast<int>(cn_n));
                uint64_t m = 0;
                for (auto it = c.pel.begin(); it != c.pel.end() && m < cn_n; ++it, ++m)
                {
                    const stream_log::nack& nk = g.pel.find(*it)->second;
                    rb.append("*3\r\n", 4);
                    put_id(rb, *it);
                    resp::encode_integer_into(rb, nk.delivery_ms);
                    resp::encode_integer_into(rb, static_cast<int64_t>(nk.count));
                }
            }
        }
    }

    // ─── XCFGSET, XIDMPRECORD ───────────────────────────────────────────────

    // A server setting for new streams' idempotent producers, its default when it was never set.
    uint64_t idmp_setting(std::string_view name)
    {
        const auto& cfg = ci.xs().config;
        const auto it = cfg.find(std::string(name));
        int64_t v = 0;
        if (it == cfg.end() || !stream_strict_ll(it->second, v) || v < 1) return stream_log::idmp_default;
        return static_cast<uint64_t>(v);
    }

    // XCFGSET key [IDMP-DURATION seconds] [IDMP-MAXSIZE entries]: a changed value forgets every producer's ids.
    void xcfgset(sv* a, int argc)
    {
        if (argc < 2) { err_arity(rb, "xcfgset"); return; }
        if (readonly()) return;
        bool bad = false;
        stream_inner* s = lookup(a[1], bad);
        if (bad) return;
        if (!s) { err(rb, "no such key"); return; }
        int64_t duration = -1, maxsize = -1;
        for (int i = 2; i < argc; ++i)
        {
            const bool more = argc - i - 1 > 0;
            const bool dur = iequals(a[i], "idmp-duration");
            if ((dur || iequals(a[i], "idmp-maxsize")) && more)
            {
                int64_t& v = dur ? duration : maxsize;
                if (v != -1) { err(rb, dur ? "IDMP-DURATION specified multiple times" : "IDMP-MAXSIZE specified multiple times"); return; }
                ++i;
                if (!stream_strict_ll(a[i], v)) { err(rb, not_int); return; }
                if (dur && (v < 1 || v > 86400)) { err(rb, "IDMP-DURATION must be between 1 and 86400 seconds"); return; }
                if (!dur && (v < 1 || v > 10000)) { err(rb, "IDMP-MAXSIZE must be between 1 and 10000 entries"); return; }
            }
            else { err(rb, syntax); return; }
        }
        if (duration == -1 && maxsize == -1) { err(rb, "At least one parameter must be specified"); return; }
        bool changed = false;
        ci.m_store.stream_change(a[1], *s, [&](stream_inner& st) { changed = st.idmp_configure(duration, maxsize); });
        resp::encode_ok_into(rb);
        if (changed && logging())
        {
            const std::string d = std::to_string(s->idmp_duration()), m = std::to_string(s->idmp_maxsize());
            ci.stream_repl(a[1], { "XCFGSET", a[1], "IDMP-DURATION", d, "IDMP-MAXSIZE", m });
        }
    }

    // XIDMPRECORD key pid iid id: producer `pid`'s id `iid` is the entry `id`, which must be in the stream.
    void xidmprecord(sv* a, int argc)
    {
        if (argc != 5) { err_arity(rb, "xidmprecord"); return; }
        if (readonly()) return;
        stream_id id;
        if (!stream_parse_id(a[4], id, 0, true, nullptr)) { err(rb, bad_id); return; }
        if (a[2].empty()) { err(rb, "producer ID must be non-empty"); return; }
        if (a[3].empty()) { err(rb, "idempotent ID must be non-empty"); return; }
        bool bad = false;
        stream_inner* s = lookup(a[1], bad);
        if (bad) return;
        if (!s) { err(rb, "no such key"); return; }
        stream_log::entry e;
        if (!s->find(id, e)) { err(rb, "No such message in stream"); return; }
        stream_id was;
        bool same = false, other = false;
        ci.m_store.stream_change(a[1], *s, [&](stream_inner& st) {
            if (st.idmp_find(a[2], a[3], socketley::wall::now_ms(), was, false))
            {
                same = was == id;
                other = !same;
            }
            // A record's id replaces one still held here, which its primary had already let go of.
            if (!same && (!other || ci.m_stream_internal)) st.idmp_insert(a[2], a[3], id);
        });
        if (other && !ci.m_stream_internal) { err(rb, "IID already exists for this producer with a different stream ID"); return; }
        resp::encode_ok_into(rb);
        if (!same && logging())
            ci.stream_repl(a[1], { "XIDMPRECORD", a[1], a[2], a[3], a[4] });
    }

    // ─── XNACK ──────────────────────────────────────────────────────────────

    // XNACK key group SILENT|FAIL|FATAL IDS numids id... [RETRYCOUNT n] [FORCE]: pending entries taken from their
    // consumers and put first in line for any XREADGROUP CLAIM.
    void xnack(sv* a, int argc)
    {
        if (argc < 7) { err_arity(rb, "xnack"); return; }
        if (readonly()) return;
        bool bad = false;
        stream_inner* s = lookup(a[1], bad);
        if (bad) return;
        group* g = s ? s->find_group(a[2]) : nullptr;
        if (!g) { nogroup_key(a[1], a[2]); return; }
        enum { silent, fail, fatal } mode;
        if (iequals(a[3], "silent"))     mode = silent;
        else if (iequals(a[3], "fail"))  mode = fail;
        else if (iequals(a[3], "fatal")) mode = fatal;
        else { err(rb, "mode must be SILENT, FAIL, or FATAL"); return; }
        int first = 0;
        int64_t numids = 0, retry = -1;
        bool force = false;
        for (int i = 4; i < argc; ++i)
        {
            const int more = argc - 1 - i;
            if (iequals(a[i], "ids") && more)
            {
                if (!stream_strict_ll(a[i + 1], numids) || numids < 1 || numids > INT32_MAX)
                { err(rb, "numids must be a positive integer"); return; }
                first = i + 2;
                if (numids > argc - first) { err(rb, "number of IDs doesn't match numids"); return; }
                i = first + static_cast<int>(numids) - 1;
            }
            else if (iequals(a[i], "force")) force = true;
            else if (iequals(a[i], "retrycount") && more)
            {
                ++i;
                if (!stream_strict_ll(a[i], retry)) { err(rb, not_int); return; }
                if (retry < 0) { err(rb, "Invalid RETRYCOUNT value, must be >= 0"); return; }
            }
            else
            {
                rb.append("-ERR Unrecognized XNACK option '");
                resp::append_one_line(rb, a[i]);
                rb.append("'\r\n");
                return;
            }
        }
        if (first == 0) { err(rb, "syntax error, expected IDS keyword"); return; }
        std::vector<stream_id> ids(static_cast<size_t>(numids));
        for (int64_t j = 0; j < numids; ++j)
            if (!stream_parse_id(a[first + j], ids[static_cast<size_t>(j)], 0, true, nullptr)) { err(rb, bad_id); return; }

        const auto set_count = [&](uint64_t& count) {
            if (retry >= 0)          count = static_cast<uint64_t>(retry);
            else if (mode == silent) count -= count > 0;
            else if (mode == fatal)  count = static_cast<uint64_t>(INT64_MAX);
        };
        const sv key = a[1], gname = a[2];
        int64_t nacked = 0;
        ci.m_store.stream_change(key, *s, [&](stream_inner& st) {
            for (const stream_id& id : ids)
            {
                stream_log::nack* nk = st.find_nack(*g, id);
                if (nk)
                {
                    set_count(nk->count);
                    st.release(*g, *nk);
                }
                else
                {
                    stream_log::entry e;
                    if (!force || !st.find(id, e)) continue;
                    nk = &st.release_new(*g, id);
                    set_count(nk->count);
                }
                ++nacked;
                repl_released(key, gname, id, *nk);
            }
        });
        if (nacked) ci.stream_signal(key);
        resp::encode_integer_into(rb, nacked);
    }

    // ─── The two verbs only a replication record may carry ──────────────────

    // XNACK key group consumer id delivery-ms count [RELEASED]: one pending entry, exactly, released ones put at the
    // end of the released entries and owned by nobody.
    void xnack_record(sv* a, int argc)
    {
        stream_id id;
        int64_t when = 0, count = 0;
        const bool released = argc == 8 && iequals(a[7], "released");
        if ((argc != 7 && !released) || !stream_parse_id(a[4], id, 0, true, nullptr)
            || !stream_strict_ll(a[5], when) || !stream_strict_ll(a[6], count) || count < 0)
        { err(rb, syntax); return; }
        stream_inner* s = ci.m_store.stream_find(a[1]);
        group* g = s ? s->find_group(a[2]) : nullptr;
        if (!g) { nogroup_key(a[1], a[2]); return; }
        ci.m_store.stream_change(a[1], *s, [&](stream_inner& st) {
            if (released)
            {
                stream_log::nack* nk = st.find_nack(*g, id);
                if (nk) st.release(*g, *nk);
                else    nk = &st.release_new(*g, id);
                nk->count = static_cast<uint64_t>(count);
                return;
            }
            consumer* c = st.find_consumer(*g, a[3]);
            if (!c) c = st.create_consumer(*g, a[3], when);
            stream_log::nack& nk = st.force_nack(*g, id, when);
            st.move_nack(id, nk, *c);
            st.set_delivery(*g, nk, when);
            nk.count = static_cast<uint64_t>(count);
        });
        resp::encode_ok_into(rb);
    }

    // XCONSUMER key group consumer seen-ms active-ms: one consumer's clocks, exactly.
    void xconsumer(sv* a, int argc)
    {
        int64_t seen = 0, active = 0;
        if (argc != 6 || !stream_strict_ll(a[4], seen) || !stream_strict_ll(a[5], active))
        { err(rb, syntax); return; }
        stream_inner* s = ci.m_store.stream_find(a[1]);
        group* g = s ? s->find_group(a[2]) : nullptr;
        if (!g) { nogroup_key(a[1], a[2]); return; }
        ci.m_store.stream_change(a[1], *s, [&](stream_inner& st) {
            consumer* c = st.find_consumer(*g, a[3]);
            if (!c) c = st.create_consumer(*g, a[3], seen);
            c->seen_ms = seen;
            c->active_ms = active;
        });
        resp::encode_ok_into(rb);
    }
};

// ─── Dispatch ───────────────────────────────────────────────────────────────

void cache_instance::stream_command(client_connection* conn, uint32_t h, std::string_view* args,
                                    int argc, std::string& rb)
{
    stream_commands x{ *this, rb };
    switch (h)
    {
        case fnv1a("xadd"):       x.xadd(args, argc); break;
        case fnv1a("xrange"):     x.xrange(args, argc, false); break;
        case fnv1a("xrevrange"):  x.xrange(args, argc, true); break;
        case fnv1a("xlen"):       x.xlen(args, argc); break;
        case fnv1a("xread"):      x.xread(conn, args, argc, false); break;
        case fnv1a("xreadgroup"): x.xread(conn, args, argc, true); break;
        case fnv1a("xdel"):       x.xdel(args, argc); break;
        case fnv1a("xtrim"):      x.xtrim(args, argc); break;
        case fnv1a("xgroup"):     x.xgroup(args, argc); break;
        case fnv1a("xsetid"):     x.xsetid(args, argc); break;
        case fnv1a("xack"):       x.xack(args, argc); break;
        case fnv1a("xpending"):   x.xpending(args, argc); break;
        case fnv1a("xclaim"):     x.xclaim(args, argc); break;
        case fnv1a("xautoclaim"): x.xautoclaim(args, argc); break;
        case fnv1a("xinfo"):      x.xinfo(args, argc); break;
        case fnv1a("xdelex"):     x.xdelex(args, argc); break;
        case fnv1a("xackdel"):    x.xackdel(args, argc); break;
        case fnv1a("xcfgset"):     x.xcfgset(args, argc); break;
        case fnv1a("xidmprecord"): x.xidmprecord(args, argc); break;
        case fnv1a("xnack"):
        {
            // A record names a consumer and then an id where the command has its mode and its options.
            stream_id rid;
            if (m_stream_internal && (argc == 7 || argc == 8) && stream_parse_id(args[4], rid, 0, true, nullptr))
                x.xnack_record(args, argc);
            else
                x.xnack(args, argc);
            break;
        }
        case fnv1a("xconsumer"):
            if (m_stream_internal)
            {
                x.xconsumer(args, argc);
                break;
            }
            [[fallthrough]];
        default:
            rb.append("-ERR unknown command '");
            resp::append_one_line(rb, args[0]);
            rb.append("'\r\n");
            break;
    }
}

// ─── The line protocol ──────────────────────────────────────────────────────

namespace
{

// One RESP value flattened onto a line, words separated by spaces.
bool flatten(std::string_view& p, std::string& line)
{
    if (p.empty()) return false;
    const char t = p.front();
    const size_t nl = p.find("\r\n");
    if (nl == std::string_view::npos) return false;
    const std::string_view head = p.substr(1, nl - 1);
    p.remove_prefix(nl + 2);
    const auto word = [&](std::string_view w) { if (!line.empty()) line.push_back(' '); line.append(w); };
    long long n = 0;
    std::from_chars(head.data(), head.data() + head.size(), n);
    switch (t)
    {
        case '+': case ':': case '-': word(head); return true;
        case '$':
            if (n < 0) { word("nil"); return true; }
            if (p.size() < static_cast<size_t>(n) + 2) return false;
            word(p.substr(0, static_cast<size_t>(n)));
            p.remove_prefix(static_cast<size_t>(n) + 2);
            return true;
        case '*':
            if (n < 0) { word("nil"); return true; }
            for (long long i = 0; i < n; ++i) if (!flatten(p, line)) return false;
            return true;
        default: return false;
    }
}

}   // namespace

// A RESP reply in the line protocol's words: a value on its line, an array one
// element a line and then "end", and an XREAD's streams one entry a line, the
// stream's name first.
static void resp_to_text(std::string_view p, std::string& out, bool per_entry)
{
    if (p.empty()) return;
    if (p[0] == '-')
    {
        std::string_view m = p.substr(1, p.find("\r\n") - 1);
        if (m.substr(0, 4) == "ERR ") m.remove_prefix(4);
        if (m.substr(0, 10) == "WRONGTYPE ") m = "type conflict";
        out.append("error: ");
        out.append(m);
        out.push_back('\n');
        return;
    }
    if (p[0] == '+')
    {
        std::string_view m = p.substr(1, p.find("\r\n") - 1);
        out.append(m == "OK" ? std::string_view("ok") : m);
        out.push_back('\n');
        return;
    }
    if (p[0] != '*' || p.compare(0, 4, "*-1\r") == 0)
    {
        std::string line;
        flatten(p, line);
        out.append(line);
        out.push_back('\n');
        return;
    }
    const size_t nl = p.find("\r\n");
    long long n = 0;
    std::from_chars(p.data() + 1, p.data() + nl, n);
    p.remove_prefix(nl + 2);
    for (long long i = 0; i < n; ++i)
    {
        if (per_entry && p.compare(0, 4, "*2\r\n") == 0)
        {
            // One stream: its name, then each entry on a line of its own.
            p.remove_prefix(4);
            std::string key;
            if (!flatten(p, key)) return;
            const size_t hl = p.find("\r\n");
            long long m = 0;
            std::from_chars(p.data() + 1, p.data() + hl, m);
            p.remove_prefix(hl + 2);
            for (long long k = 0; k < m; ++k)
            {
                std::string line = key;
                if (!flatten(p, line)) return;
                out.append(line);
                out.push_back('\n');
            }
            continue;
        }
        std::string line;
        if (!flatten(p, line)) return;
        out.append(line);
        out.push_back('\n');
    }
    out.append("end\n", 4);
}

void cache_instance::stream_text(client_connection* conn, std::string_view cmd, std::string_view args)
{
    std::vector<std::string_view> a;
    a.push_back(cmd);
    uint32_t h = fnv1a_lower(cmd);
    const bool record = h == fnv1a("xapply");
    if (record)
    {
        // "xapply <key> <encoded arguments>": the key is only for routing.
        const size_t sp = args.find(' ');
        a.clear();
        if (sp == std::string_view::npos || !stream_args_decode(args.substr(sp + 1), a) || a.empty())
        {
            conn->response_buf.append("error: malformed stream record\n");
            return;
        }
        h = fnv1a_lower(a[0]);
    }
    else
    {
        while (!args.empty())
        {
            const size_t sp = args.find(' ');
            const std::string_view w = args.substr(0, sp);
            if (!w.empty()) a.push_back(w);
            if (sp == std::string_view::npos) break;
            args.remove_prefix(sp + 1);
        }
    }
    std::string reply;
    const bool was = m_stream_internal;
    m_stream_internal = record && m_applying_replicated;
    stream_command(conn, h, a.data(), static_cast<int>(a.size()), reply);
    m_stream_internal = was;
    if (conn->blocked) return;
    resp_to_text(reply, conn->response_buf, h == fnv1a("xread") || h == fnv1a("xreadgroup"));
}

// ─── The replication log ────────────────────────────────────────────────────

void cache_instance::stream_repl(std::string_view key, const std::string_view* a, size_t n)
{
    if (!write_done()) return;
    // The key leads the record unframed, so a space in it would move where the
    // follower reads it, the rule every other record here keeps too.
    if (SOCKETLEY_UNLIKELY(key.find(' ') != std::string_view::npos))
    {
        repl_unfaithful(key);
        return;
    }
    std::string rec;
    rec.reserve(8 + key.size() + 16 * n);
    rec.append("xapply ");
    rec.append(key);
    rec.push_back(' ');
    stream_args_encode(rec, a, n);
    replicate_command(rec);
}

// ─── Readers that wait ──────────────────────────────────────────────────────

void cache_instance::stream_signal(std::string_view key)
{
    if (SOCKETLEY_LIKELY(m_stream_wait_key.empty())) return;
    if (m_stream_wait_key.find(key) == m_stream_wait_key.end()) return;
    for (const auto& k : m_stream_ready) if (k == key) return;
    m_stream_ready.emplace_back(key);
}

void cache_instance::serve_stream_ready()
{
    // Again while a served reader's own pipeline added to a stream, bounded so
    // two clients feeding each other cannot hold the turn.
    for (int round = 0; round < 16 && !m_stream_ready.empty(); ++round)
    {
        std::vector<std::string> ready;
        ready.swap(m_stream_ready);
        for (const std::string& key : ready)
        {
            auto ki = m_stream_wait_key.find(key);
            if (ki == m_stream_wait_key.end()) continue;
            // Copied, because serving a reader takes it off the queue being walked.
            const std::vector<uint64_t> seqs(ki->second.begin(), ki->second.end());
            for (const uint64_t seq : seqs) serve_stream_waiter(seq, key);
        }
    }
}

void cache_instance::serve_stream_waiter(uint64_t seq, std::string_view key)
{
    auto bi = m_blocked.find(seq);
    if (bi == m_blocked.end()) return;
    const blocked_pop& w = bi->second;
    client_connection* c = (w.fd >= 0 && w.fd < MAX_FDS) ? m_conn_idx[w.fd] : nullptr;
    if (!c || c->closing || c->is_follower) { forget_waiter(seq); return; }

    size_t k = 0;
    while (k < w.keys.size() && w.keys[k] != key) ++k;
    if (k == w.keys.size()) return;

    std::string reply;
    // A group reader whose key or group is gone is told what XREADGROUP itself answers then (Redis 8 runs the
    // read again).
    const auto nogroup = [&] {
        reply = "-NOGROUP No such key '";
        resp::append_one_line(reply, key);
        reply += "' or consumer group '";
        resp::append_one_line(reply, w.group);
        reply += "' in XREADGROUP with GROUP option\r\n";
    };
    if (m_has_ttl_keys) m_store.check_expiry(key);
    stream_inner* s = m_store.stream_find(key);
    if (!s)
    {
        if (w.group.empty()) return;
        nogroup();
    }
    else
    {
        stream_id gt = w.after[k];
        stream_log::group* g = nullptr;
        if (!w.group.empty())
        {
            g = s->find_group(w.group);
            if (!g) nogroup();
            else    gt = g->last;
        }
        if (reply.empty())
        {
            const bool fresh = s->last_id() > gt;
            const int64_t claim = g ? w.claim : -1;
            if (!fresh && !(claim >= 0 && stream_claimable(*s, *g, claim, socketley::wall::now_ms()))) return;
            const std::string gname = w.group, cname = w.consumer;
            const uint64_t count = w.count;
            const bool noack = w.noack;
            reply.append("*1\r\n", 4);
            stream_commands x{ *this, reply };
            x.serve(key, *s, fresh ? gt : stream_id::max(), count, g, gname, cname, noack, false, reply, 0, 0,
                    claim, !fresh);
        }
    }
    forget_waiter(seq);
    deliver_late(c, reply);
}

int64_t cache_instance::stream_claim_due(const blocked_pop& w, int64_t now_ms)
{
    // The earliest first delivery over the keys, or now when nothing is pending, plus the min idle time.
    int64_t first = INT64_MAX;
    for (const std::string& k : w.keys)
    {
        const stream_inner* s = m_store.stream_find(k);
        const stream_log::group* g = s ? s->find_group(w.group) : nullptr;
        int64_t when = 0;
        if (g && first_delivery(*s, *g, when) && when < first) first = when;
    }
    return (first == INT64_MAX ? now_ms : first) + w.claim;
}

void cache_instance::deliver_late(client_connection* c, std::string_view resp_reply)
{
    // A woken XREAD's or XREADGROUP's answer, a map of key to entries under RESP3.
    static const auto keyed = resp3::parse("k");
    std::string three;
    if (c->resp_mode && c->resp_proto == 3 && resp3::convert(resp_reply, keyed.get(), three))
        c->write_queue.push_coalesced(three, client_connection::WRITE_COALESCE_LIMIT);
    else if (c->resp_mode)
        c->write_queue.push_coalesced(resp_reply, client_connection::WRITE_COALESCE_LIMIT);
    else
    {
        std::string text;
        resp_to_text(resp_reply, text, true);
        c->write_queue.push_coalesced(text, client_connection::WRITE_COALESCE_LIMIT);
    }
    c->blocked = false;
    if (!c->write_pending && SOCKETLEY_UNLIKELY(!flush_write_queue(c)))
    {
        c->closing = true;
        return;
    }
    pump(c);
    if (SOCKETLEY_UNLIKELY(!flush_responses(c)))
        c->closing = true;
}

bool cache_instance::block_stream(client_connection* conn, const std::string_view* keys,
                                  const stream_id* ids, size_t n, std::string_view group,
                                  std::string_view consumer, uint64_t count, bool noack,
                                  int64_t timeout_ms, int64_t claim)
{
    // One waiter per descriptor, block_pop()'s invariant for the same reason.
    if (SOCKETLEY_UNLIKELY(conn->blocked))
        return false;
    blocked_pop w;
    w.fd       = conn->fd;
    w.resp     = conn->resp_mode;
    w.seq      = ++m_block_seq;
    w.stream   = true;
    w.group    = group;
    w.consumer = consumer;
    w.count    = count ? count : 1000;          // Redis's XREAD_BLOCKED_DEFAULT_COUNT
    w.noack    = noack;
    w.claim    = claim;
    for (size_t i = 0; i < n; ++i)
    {
        // A key named twice waits once, on its first id, as Redis's does.
        if (std::find(w.keys.begin(), w.keys.end(), keys[i]) != w.keys.end()) continue;
        w.keys.emplace_back(keys[i]);
        w.after.push_back(ids[i]);
    }
    if (claim >= 0) w.claim_due = stream_claim_due(w, socketley::wall::now_ms());
    // As BLPOP's: a wait past some thirty years would overflow the clock into the past.
    if (timeout_ms > 0 && timeout_ms < 1'000'000'000'000LL)
        w.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

    const uint64_t seq = w.seq;
    blocked_pop& parked = m_blocked.emplace(seq, std::move(w)).first->second;
    if (parked.needs_tick())
        ++m_ticking_waiters;
    parked.slots.reserve(parked.keys.size());
    for (const auto& k : parked.keys)
    {
        auto& q = m_stream_wait_key[k];
        parked.slots.push_back(q.insert(q.end(), seq));
    }
    m_wait_fd[conn->fd] = seq;
    conn->blocked = true;
    arm_block_timer();
    return true;
}
