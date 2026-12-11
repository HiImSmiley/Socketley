// db_exec's reading operators (plan sqldb_P61 8.7.3): scans by key range, the relational operators over batches, and
// the set-returning functions, each a coroutine yielding batches of up to 256 rows.
#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstring>
#include <ctime>
#include <deque>
#include <limits>
#include <numeric>
#include <unordered_map>
#include <unordered_set>
#if defined(__x86_64__)
#include <emmintrin.h>
#endif

#include "../../shared/util/nh_hash.h"
#include "../../shared/util/small_vector.h"
#include "../../shared/util/substr_find.h"
#include "db_datetime.h"
#include "db_gist_tree.h"
#include "db_exec_internal.h"
#include "db_funcs_registry.h"
#include "db_geo.h"
#include "db_gist.h"
#include "db_range.h"
#include "db_json.h"
#include "db_jsonpath.h"
#include "db_keys.h"
#include "db_pages.h"
#include "db_partition.h"
#include "db_pg_keywords.h"

namespace socketley::sql::db::exec
{

namespace
{

// ── helpers ─────────────────────────────────────────────────────────────────

void shape(batch& b, const std::vector<type_ref>& types)
{
    b.reset(types.size());
    for (size_t i = 0; i < types.size(); ++i)
        b.cols[i].type = types[i];
}

// What a hash aggregate holds before it spills, Postgres' hash_mem.
uint64_t hash_mem(const exec_options& o) { return o.hash_mem ? o.hash_mem : o.work_mem; }

// A batch's rows where `keep` holds, moved to the front.
void compact(batch& b, const column& keep)
{
    uint16_t w = 0;
    for (uint16_t r = 0; r < b.rows; ++r)
    {
        if (keep.null(r) || !keep.values[r].b)
            continue;
        if (w != r)
            for (column& c : b.cols)
            {
                c.values[w] = c.values[r];
                c.set_null(w, c.null(r));
            }
        ++w;
    }
    b.rows = w;
}

// Runs a filter over `b` and keeps its rows; false on an error or a wait (env says which).
eval_status filter_batch(const node& n, const program& p, batch& b, const row_ref* outer, env& e, evaluator& ev)
{
    const eval_status s = run_program(p, &b, b.rows, outer, e, ev);
    if (s == eval_status::ok)
    {
        const uint16_t before = b.rows;
        if (n.track_reads)
        {
            const column& keep = ev.regs[p.result];
            n.read_at.clear();
            for (uint16_t i = 0; i < before; ++i)
                if (!keep.null(i) && keep.values[i].b)
                    n.read_at.push_back(i);
            n.read_base = n.read;
            n.read += before;
        }
        compact(b, ev.regs[p.result]);
        n.removed += before - b.rows;
    }
    return s;
}

// The key of `v` into `k`, which it replaces.
void encode_values_to(std::span<const type_ref> types, std::span<const datum> v, const std::vector<bool>& nulls,
                      std::string& k, std::span<const bool> desc = {})
{
    socketley::small_vector<bool, 32> n(nulls.size());
    for (size_t i = 0; i < nulls.size(); ++i)
        n[i] = nulls[i];
    socketley::small_vector<bool, 32> dd(types.size());
    for (size_t i = 0; i < types.size(); ++i)
        dd[i] = i < desc.size() && desc[i];
    k.clear();
    encode_key(types, v, std::span<const bool>(n.data(), n.size()), std::span<const bool>(dd.data(), dd.size()), k);
}

std::string encode_values(std::span<const type_ref> types, std::span<const datum> v, const std::vector<bool>& nulls,
                          std::span<const bool> desc = {})
{
    std::string k;
    encode_values_to(types, v, nulls, k, desc);
    return k;
}

// A key bound from its programs, each column in the tree's direction; `null` when a column is NULL (no rows).
eval_status bound_key(const key_bound& b, const std::vector<bool>& desc, const row_ref* outer, env& e, evaluator& ev,
                      std::string& out, bool& null)
{
    std::vector<type_ref> types;
    std::vector<datum> vals;
    std::vector<bool> nulls;
    arena keep;
    for (const program& p : b.columns)
    {
        datum d{};
        bool n = false;
        if (p.code.size() == 1 && p.code[0].op == opcode::param && p.result == p.code[0].a)
        {
            // A bare $n, as a prepared point read has it, taken without a batch to run it over.
            const uint32_t at = p.code[0].b;
            n = at >= e.params.values.size() || e.params.nulls[at];
            if (!n)
                d = e.params.values[at];
        }
        else if (const eval_status s = run_scalar(p, outer, e, ev, d, n); s != eval_status::ok)
            return s;
        if (n)
        {
            null = true;
            return eval_status::ok;
        }
        datum c{};
        copy_value(p.type, d, keep, c);
        types.push_back(p.type);
        vals.push_back(c);
        nulls.push_back(false);
    }
    null = false;
    const std::unique_ptr<bool[]> dd(new bool[types.size() + 1]);
    for (size_t i = 0; i < types.size(); ++i)
        dd[i] = i < desc.size() && desc[i];
    out = encode_values(types, vals, nulls, std::span<const bool>(dd.get(), types.size()));
    return eval_status::ok;
}

// Whether a key is within the range's bounds (prefix bounds: a bound stands for every key it begins).
struct range_check
{
    std::optional<std::string> lo, hi;
    bool lo_inc{true}, hi_inc{true};
    bool below(std::string_view k) const
    {
        if (!lo)
            return false;
        if (lo_inc)
            return k < *lo;
        return k < *lo || k.starts_with(*lo);
    }
    bool above(std::string_view k) const
    {
        if (!hi)
            return false;
        if (hi_inc)
            return k > *hi && !k.starts_with(*hi);
        return k >= *hi;
    }
};

// The range's bounds evaluated; `empty` when a bound column is NULL.
eval_status open_range(const key_range& r, const row_ref* outer, env& e, evaluator& ev, range_check& rc, bool& empty)
{
    rc = range_check{};
    empty = false;
    if (r.lower)
    {
        std::string k;
        bool null = false;
        const eval_status s = bound_key(*r.lower, r.desc, outer, e, ev, k, null);
        if (s != eval_status::ok)
            return s;
        if (null)
            return empty = true, eval_status::ok;
        rc.lo = k;
        rc.lo_inc = r.lower->inclusive;
    }
    if (r.upper)
    {
        std::string k;
        bool null = false;
        const eval_status s = bound_key(*r.upper, r.desc, outer, e, ev, k, null);
        if (s != eval_status::ok)
            return s;
        if (null)
            return empty = true, eval_status::ok;
        rc.hi = k;
        rc.hi_inc = r.upper->inclusive;
    }
    return eval_status::ok;
}

// One bound column's value appended to `out` as its key in the tree's direction; `null` when it is NULL.
eval_status key_column(const program& p, bool desc, const row_ref* outer, env& e, evaluator& ev, std::string& out,
                       bool& null)
{
    datum d{};
    null = false;
    if (p.code.size() == 1 && p.code[0].op == opcode::param && p.result == p.code[0].a)
    {
        const uint32_t at = p.code[0].b;
        null = at >= e.params.values.size() || e.params.nulls[at];
        if (!null)
            d = e.params.values[at];
    }
    else if (const eval_status s = run_scalar(p, outer, e, ev, d, null); s != eval_status::ok)
        return s;
    if (null)
        return eval_status::ok;
    const bool no_null[1] = {false};
    const bool dir[1] = {desc};
    encode_key(std::span<const type_ref>(&p.type, 1), std::span<const datum>(&d, 1), no_null, dir, out);
    return eval_status::ok;
}

// A range's probes: one for a range without lists, none when a bound is NULL; with lists each combination of their
// keys and the single values as a key prefix, in the tree's order without repeats, the range's last column after it.
eval_status open_ranges(const key_range& r, const row_ref* outer, env& e, evaluator& ev, std::vector<range_check>& out)
{
    out.clear();
    if (r.lists.empty())
    {
        range_check rc;
        bool empty = false;
        if (const eval_status s = open_range(r, outer, e, ev, rc, empty); s != eval_status::ok)
            return s;
        if (!empty)
            out.push_back(std::move(rc));
        return eval_status::ok;
    }
    const auto desc = [&](size_t i) { return i < r.desc.size() && r.desc[i]; };
    const key_bound& b = r.lower ? *r.lower : *r.upper;
    std::vector<std::string> prefixes{std::string()}, keys, next;
    for (size_t i = 0; i < r.prefix;)
    {
        keys.clear();
        size_t width = 1;
        const key_list* l = nullptr;
        for (const key_list& x : r.lists)
            if (x.at == i)
                l = &x;
        bool null = false;
        if (!l)
        {
            std::string k;
            if (const eval_status s = key_column(b.columns[i], desc(i), outer, e, ev, k, null); s != eval_status::ok)
                return s;
            if (null)
                return eval_status::ok;
            keys.push_back(std::move(k));
        }
        else if (l->array)
        {
            datum d{};
            if (const eval_status s = run_scalar(*l->array, outer, e, ev, d, null); s != eval_status::ok)
                return s;
            if (null)
                return eval_status::ok;
            arena a;
            array_value v;
            if (!array_read(d.s, a, v))
            {
                e.fail("XX000", "an array that does not decode");
                return eval_status::error;
            }
            const type_ref t{v.elem, -1, l->array->type.coll};
            const bool no_null[1] = {false};
            const bool dir[1] = {desc(i)};
            for (size_t k = 0; k < v.items.size(); ++k)
                if (!v.nulls[k])
                    encode_key(std::span<const type_ref>(&t, 1), std::span<const datum>(&v.items[k], 1), no_null, dir,
                               keys.emplace_back());
        }
        else
        {
            width = l->rows.front().size();
            for (const std::vector<program>& row : l->rows)
            {
                std::string k;
                for (size_t j = 0; j < row.size() && !null; ++j)
                    if (const eval_status s = key_column(row[j], desc(i + j), outer, e, ev, k, null); s != eval_status::ok)
                        return s;
                // An item with a NULL equals nothing.
                if (!std::exchange(null, false))
                    keys.push_back(std::move(k));
            }
        }
        std::sort(keys.begin(), keys.end());
        keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
        if (keys.empty())
            return eval_status::ok;
        next.clear();
        for (const std::string& p : prefixes)
            for (const std::string& k : keys)
                next.push_back(p + k);
        prefixes.swap(next);
        i += width;
    }
    std::optional<std::string> lo, hi;
    for (const auto& [bound, into] : {std::pair{&r.lower, &lo}, std::pair{&r.upper, &hi}})
        if (*bound && (*bound)->columns.size() > r.prefix)
        {
            bool null = false;
            std::string k;
            if (const eval_status s = key_column((*bound)->columns[r.prefix], desc(r.prefix), outer, e, ev, k, null);
                s != eval_status::ok)
                return s;
            if (null)
                return eval_status::ok;
            *into = std::move(k);
        }
    for (std::string& p : prefixes)
    {
        range_check rc;
        rc.lo = lo ? p + *lo : p;
        rc.lo_inc = lo ? r.lower->inclusive : true;
        rc.hi = hi ? p + *hi : std::move(p);
        rc.hi_inc = hi ? r.upper->inclusive : true;
        out.push_back(std::move(rc));
    }
    return eval_status::ok;
}

std::string start_key(const range_check& rc, bool reverse)
{
    if (!reverse)
        return rc.lo ? (rc.lo_inc ? *rc.lo : keys::prefix_end(*rc.lo)) : std::string();
    if (!rc.hi)
        return std::string();
    return rc.hi_inc ? keys::prefix_end(*rc.hi) : *rc.hi;
}

// A probe narrowed to a split's range [lo, hi): the later start and the earlier stop win.
void cut_probe(const env::key_cut& c, range_check& rc)
{
    if (!c.lo.empty() && start_key(rc, false) < c.lo)
    {
        rc.lo = c.lo;
        rc.lo_inc = true;
    }
    if (const std::string stop = start_key(rc, true); !c.hi.empty() && (stop.empty() || stop > c.hi))
    {
        rc.hi = c.hi;
        rc.hi_inc = false;
    }
}

// The table row's columns asked for into the batch's next row; the hidden row id is the key's int8.
bool decode_into(const std::vector<type_ref>& table_columns, const std::vector<uint16_t>& want, std::string_view row,
                 std::string_view key, batch& out, db_error& err, const missing_values* missing = nullptr)
{
    socketley::small_vector<uint16_t, 32> stored;
    for (const uint16_t c : want)
        if (c != hidden_row_id && c != absent_column)
            stored.push_back(c);
    socketley::small_vector<datum, 32> vals(stored.size());
    socketley::small_vector<bool, 32> nulls(stored.size());
    if (!decode_row(table_columns, row, std::span<const uint16_t>(stored.data(), stored.size()), out.values,
                    std::span<datum>(vals.data(), vals.size()), std::span<bool>(nulls.data(), nulls.size()), missing))
    {
        err = db_error{"XX001", "a stored row that does not decode"};
        return false;
    }
    const uint16_t r = out.rows;
    size_t k = 0;
    for (size_t i = 0; i < want.size(); ++i)
    {
        column& c = out.cols[i];
        if (want[i] == hidden_row_id)
        {
            keys::reader rd(key);
            int64_t id = 0;
            rd.take_int(id);
            c.values[r].i64 = id;
            c.set_null(r, false);
            continue;
        }
        if (want[i] == absent_column)
        {
            c.set_null(r, true);
            continue;
        }
        c.values[r] = vals[k];
        c.set_null(r, nulls[k]);
        ++k;
    }
    ++out.rows;
    return true;
}

bool read_entry(std::string_view row, std::string_view& table_key, std::string_view& values)
{
    uint64_t n = 0;
    size_t at = 0;
    for (int shift = 0; shift < 64; shift += 7)
    {
        if (at >= row.size())
            return false;
        const auto b = static_cast<uint8_t>(row[at++]);
        n |= uint64_t{static_cast<uint8_t>(b & 0x7f)} << shift;
        if (!(b & 0x80))
            break;
    }
    if (at + n > row.size())
        return false;
    table_key = row.substr(at, n);
    values = row.substr(at + n);
    return true;
}

#define SQL_TRY_EVAL(expr)                                                                                             \
    for (;;)                                                                                                           \
    {                                                                                                                  \
        const eval_status s_ = (expr);                                                                                 \
        if (s_ == eval_status::ok)                                                                                     \
            break;                                                                                                     \
        if (s_ == eval_status::error)                                                                                  \
        {                                                                                                              \
            for (;;)                                                                                                   \
                co_yield nullptr;                                                                                      \
        }                                                                                                              \
        if (std::exchange(e.pending_host, false))                                                                      \
        {                                                                                                              \
            co_await wait_awaiter{e, e.host_arm()};                                                                    \
            continue;                                                                                                  \
        }                                                                                                              \
        sublink_run* const pending_ = std::exchange(e.pending_sublink, nullptr);                                       \
        co_await hand_awaiter{&pending_->s};                                                                           \
    }

#define SQL_FAIL()                                                                                                     \
    for (;;)                                                                                                           \
    co_yield nullptr

// ── scans ───────────────────────────────────────────────────────────────────

// A scan's stored rows into its batch: one decoder for the columns read, the hidden row id from the key, a column
// nothing reads left NULL undecoded.
struct row_reader
{
    row_reader(const std::vector<type_ref>& table_columns, std::vector<uint16_t> columns, const std::vector<bool>& skip,
               const missing_values* missing)
    {
        for (size_t i = 0; i < columns.size(); ++i)
            if (columns[i] == hidden_row_id)
                row_ids.push_back(static_cast<uint16_t>(i));
            else if (i < skip.size() && skip[i])
            {
                columns[i] = UINT16_MAX - 1;
                unread.push_back(static_cast<uint16_t>(i));
            }
        dec = row_decoder(table_columns, columns, missing);
        targets.resize(columns.size());
    }
    // `out` emptied to the scan's columns, the unread ones NULL in every row.
    void reshape(batch& out, const std::vector<type_ref>& types)
    {
        shape(out, types);
        for (size_t i = 0; i < targets.size(); ++i)
            targets[i] = decode_target{out.cols[i].values, out.cols[i].nulls};
        for (const uint16_t c : unread)
            std::fill(std::begin(out.cols[c].nulls), std::end(out.cols[c].nulls), ~uint64_t{0});
    }
    // The row under `key` as the batch's next row; false for bytes that are no row.
    [[gnu::always_inline]] bool put(std::string_view row, std::string_view key, batch& out) const
    {
        if (!dec.decode(row, out.values, targets.data(), out.rows))
            return false;
        for (const uint16_t c : row_ids)
        {
            keys::reader rd(key);
            int64_t id = 0;
            rd.take_int(id);
            out.cols[c].values[out.rows].i64 = id;
            out.cols[c].set_null(out.rows, false);
        }
        ++out.rows;
        return true;
    }

    std::vector<uint16_t> row_ids, unread;
    row_decoder dec;
    std::vector<decode_target> targets;
};

// A conjunct `column ~~ '%lit%'` of a scan's filter over a stored text column at a fixed start: a row whose stored
// field lacks `lit` fails the filter, so the scan drops it on its bytes; the filter still decides the rows kept.
struct stored_contains
{
    uint16_t col{0};      // the stored column
    uint32_t start{0};
    socketley::substr_finder lit;
    bool whole{false};    // the check is the whole filter, so a row whose field holds `lit` passes it
};

std::vector<stored_contains> contains_checks(const scan_node& n)
{
    std::vector<stored_contains> out;
    if (!n.filter)
        return out;
    const program& p = *n.filter;
    std::unordered_map<reg, const instruction*> def;
    for (const instruction& in : p.code)
        def[in.a] = &in;
    std::vector<reg> todo{p.result};
    while (!todo.empty())
    {
        const reg r = todo.back();
        todo.pop_back();
        const auto it = def.find(r);
        if (it == def.end())
            continue;
        const instruction& in = *it->second;
        if (in.op == opcode::and_)
        {
            todo.push_back(static_cast<reg>(in.b));
            todo.push_back(static_cast<reg>(in.c));
            continue;
        }
        if (in.op != opcode::call || !in.func || !in.func->func || in.func->func->name != "~~" || in.args.size() != 2 ||
            in.func->func->args.size() != 2 || in.func->func->args[0] != types::text ||
            in.func->func->args[1] != types::text)
            continue;
        const auto a = def.find(in.args[0]), b = def.find(in.args[1]);
        if (a == def.end() || b == def.end() || a->second->op != opcode::column || b->second->op != opcode::constant ||
            a->second->b >= n.columns.size() || b->second->b >= p.constants.size() || p.constants[b->second->b].second)
            continue;
        const std::string_view pat = p.constants[b->second->b].first.s.view();
        if (pat.size() < 3 || pat.front() != '%' || pat.back() != '%')
            continue;
        const std::string_view lit = pat.substr(1, pat.size() - 2);
        if (lit.find_first_of("%_\\") != std::string_view::npos)
            continue;
        const uint16_t col = n.columns[a->second->b];
        if (col == hidden_row_id || col >= n.table_columns.size() || n.table_columns[col].oid != types::text)
            continue;
        if (const auto at = fixed_start(n.table_columns, col))
            out.push_back({col, *at, socketley::substr_finder(lit), r == p.result});
    }
    return out;
}

// A conjunct `column <relation> <range no row changes>` of a scan's filter over a stored range column of a fixed-width
// subtype at a fixed start: the stored range compared as keys with the other side, computed once per round of the scan.
struct stored_range
{
    uint16_t col{0};
    uint32_t start{0};
    range_relation rel{};
    uint8_t width{0};
    bool whole{false};          // the check is the whole filter
    std::shared_ptr<program> side;   // the other side's steps alone
    bool ready{false};          // the other side computed this round, and not NULL
    range_keys<4> y4;
    range_keys<8> y8;
};

std::vector<stored_range> range_checks(const scan_node& n)
{
    std::vector<stored_range> out;
    if (!n.filter)
        return out;
    const program& p = *n.filter;
    std::unordered_map<reg, size_t> def;
    for (size_t i = 0; i < p.code.size(); ++i)
        def[p.code[i].a] = i;
    // The steps a register is made of, when every one of them reads no row; empty otherwise.
    const auto row_free = [&](reg r, std::vector<bool>& take) {
        std::vector<reg> todo{r};
        while (!todo.empty())
        {
            const reg x = todo.back();
            todo.pop_back();
            const auto it = def.find(x);
            if (it == def.end())
                return false;
            const instruction& in = p.code[it->second];
            if (!in.once)
                return false;
            if (take[it->second])
                continue;
            take[it->second] = true;
            if (in.op == opcode::call)
                for (const reg a : in.args)
                    todo.push_back(a);
            else if (in.op != opcode::constant && in.op != opcode::param && in.op != opcode::outer)
            {
                todo.push_back(static_cast<reg>(in.b));
                if (in.op != opcode::cast && in.op != opcode::neg)
                    todo.push_back(static_cast<reg>(in.c));
            }
        }
        return true;
    };
    std::vector<reg> todo{p.result};
    while (!todo.empty())
    {
        const reg r = todo.back();
        todo.pop_back();
        const auto it = def.find(r);
        if (it == def.end())
            continue;
        const instruction& in = p.code[it->second];
        if (in.op == opcode::and_)
        {
            todo.push_back(static_cast<reg>(in.b));
            todo.push_back(static_cast<reg>(in.c));
            continue;
        }
        range_relation rel;
        if (in.op != opcode::call || !in.func || !in.func->func || in.args.size() != 2 ||
            !fn::range_relation_of(*in.func->func, rel))
            continue;
        const auto a = def.find(in.args[0]);
        if (a == def.end() || p.code[a->second].op != opcode::column || p.code[a->second].b >= n.columns.size())
            continue;
        const uint16_t col = n.columns[p.code[a->second].b];
        if (col == hidden_row_id || col >= n.table_columns.size())
            continue;
        const type_oid t = n.table_columns[col].oid;
        const range_shape* s = range_of(t);
        if (!s || s->oid != t || p.regs[in.args[1]].oid != t)
            continue;
        const size_t w = fixed_width(s->subtype);
        const auto at = fixed_start(n.table_columns, col);
        std::vector<bool> take(p.code.size(), false);
        if (!w || !at || !row_free(in.args[1], take))
            continue;
        auto side = std::make_shared<program>(p);
        side->code.clear();
        for (size_t i = 0; i < p.code.size(); ++i)
            if (take[i])
                side->code.push_back(p.code[i]);
        side->result = in.args[1];
        side->type = p.regs[in.args[1]];
        stored_range c;
        c.col = col;
        c.start = *at;
        c.rel = rel;
        c.width = static_cast<uint8_t>(w);
        c.whole = r == p.result;
        c.side = std::move(side);
        out.push_back(std::move(c));
    }
    return out;
}

// pg_stat's counters of one scan node: a scan counted as each round opens, its rows as it reads them, added at the
// round's end or when a LIMIT drops the scan.  `index`: a read by a key, of that index (a primary key's: the table).
struct scan_tally
{
    rel_stats* table{nullptr};
    rel_stats* index{nullptr};
    uint64_t read{0}, fetched{0};
    int64_t at{0};
    bool clustered{false};   // the primary key's tree, whose entries are the rows
    scan_tally(env& e, tree_id t, tree_id i, bool keyed) : at(e.cx.xact_ts)
    {
        if (!e.opt.stats)
            return;
        table = &e.opt.stats->tables[t];
        if (keyed)
            index = &e.opt.stats->indexes[i];
        clustered = t == i;
    }
    scan_tally(const scan_tally&) = delete;
    scan_tally& operator=(const scan_tally&) = delete;
    void open()
    {
        if (!table)
            return;
        flush();
        rel_stats& s = index ? *index : *table;
        if (index)
        {
            ++table->idx_scan;
            table->last_idx_scan = at;
            ++s.idx_scan;
            s.last_idx_scan = at;
        }
        else
        {
            ++s.seq_scan;
            s.last_seq_scan = at;
        }
    }
    void flush()
    {
        if (!table)
            return;
        if (index)
        {
            if (clustered)
                fetched = read;
            index->idx_tup_read += read;
            index->idx_tup_fetch += fetched;
            table->idx_tup_fetch += fetched;
        }
        else
        {
            table->seq_tup_read += read;
            table->idx_tup_fetch += fetched;   // a bitmap heap scan's rows
        }
        read = fetched = 0;
    }
    ~scan_tally() { flush(); }
};

// A top-n's bound of one integer key at a fixed place, its worst kept value copied for one page's cells: true for a row
// that cannot enter the top-n.
template <class T>
auto int_cut(T worst, bool desc, size_t col, uint32_t off)
{
    return [worst, desc, col, off](std::string_view row) {
        const auto* p = reinterpret_cast<const uint8_t*>(row.data());
        T v;
        if (short_head_clear(p, row.size(), col) && off + sizeof(T) <= row.size() - 2)
            std::memcpy(&v, p + 2 + off, sizeof(T));
        else if (datum d; read_fixed_slow(row, col, fixed_field{off, sizeof(T) == 4 ? phys::int32 : phys::int64}, d))
        {
            if constexpr (sizeof(T) == 4)
                v = d.i32;
            else
                v = d.i64;
        }
        else
            return false;
        return desc ? v <= worst : v >= worst;
    };
}

// The cells of a run on their page that the scan's checks on stored bytes pass, viewed into `run`, outside the
// coroutine so the loop keeps its state in registers; the cells taken, short of c.n at the first one not all inline or
// past the range (`past`).  `pass1` counts the rows the stored check alone passed through the filter, `read` the rows
// inside the range (pg_stat's tuples read).
template <class Past, class Check>
size_t take_cells(const cell_run& c, const range_check& rc, bool reverse, bool inside, bool begun, bool by_bound,
                  const Past& past_bound, bool by_contains, const Check& check, row_run& run, uint32_t& pass1,
                  uint32_t& read, bool& past)
{
    size_t k = 0, m = 0;
    uint32_t p1 = 0, r = 0;
    const bool clear = inside && begun;
    for (int i = c.at; k < c.n; ++k, i += c.dir)
    {
        const char *key, *row;
        uint16_t klen, rlen;
        if (!leaf_cell_plain(c.page, static_cast<uint16_t>(i), key, klen, row, rlen))
            break;
        const std::string_view kv(key, klen), rv(row, rlen);
        if (!clear)
        {
            if (!inside && (reverse ? rc.below(kv) : rc.above(kv)))
            {
                past = true;
                break;
            }
            if (reverse ? rc.above(kv) : rc.below(kv))
                continue;
        }
        ++r;
        int passed = 0;
        if ((by_bound && past_bound(rv)) || (by_contains && (passed = check(rv)) == 0))
            continue;
        run.keys[m] = kv;
        run.rows[m] = rv;
        ++m;
        p1 += passed == 1;
    }
    run.n = m;
    pass1 = p1;
    read = r;
    return k;
}

// A statement of a scan run in its participant (plan P3): the answer, waited for in the scan's coroutine.
struct part_answer
{
    bool done{false};
    db_error err;
    routine_answer a;
    std::function<void()> ready;
};

std::shared_ptr<part_answer> part_ask(env& e, uint32_t slot, std::string sql)
{
    auto w = std::make_shared<part_answer>();
    e.cx.host->part_call(slot, std::move(sql), {}, false, [w](db_error err, routine_answer a) {
        w->err = std::move(err);
        w->a = std::move(a);
        w->done = true;
        if (w->ready)
            std::exchange(w->ready, nullptr)();
    });
    return w;
}

// A partition on another shard read through a cursor in the transaction's participant there, a batch at a time, its
// values from their text and the scan's filter run here.
stream remote_scan_op(const scan_node& n, env& e, const row_ref* outer)
{
    static uint64_t cursors = 0;
    evaluator fev;
    batch out;
    std::shared_ptr<part_answer> w;
    const auto wait = [&](std::function<void()> cb) {
        if (w->done)
            return cb();
        w->ready = std::move(cb);
    };
    for (;;)
    {
        shape(out, n.out);
        if (!e.cx.host)
        {
            e.fail("0A000", "a partition on another shard is read through a session");
            SQL_FAIL();
        }
        const uint32_t slot = n.remote - 1;
        const std::string cur = "skl_part_" + std::to_string(++cursors);
        std::string sql = "DECLARE " + cur + " NO SCROLL CURSOR FOR SELECT ";
        for (size_t i = 0; i < n.columns.size(); ++i)
            sql += (i ? ", " : "") + (n.columns[i] == hidden_row_id    ? std::string("ctid")
                                      : n.remote_names[n.columns[i]].empty() ? std::string("NULL")
                                                                             : n.remote_names[n.columns[i]]);
        sql += (n.columns.empty() ? "1 FROM " : " FROM ") + n.remote_table;
        for (size_t k = 0; k < n.remote_order.size(); ++k)
            sql += (k ? ", " : " ORDER BY ") + n.remote_order[k] + (n.reverse ? " DESC" : "");
        w = part_ask(e, slot, std::move(sql));
        if (!w->done)
            co_await wait_awaiter{e, wait};
        if (!w->err.sqlstate.empty())
        {
            e.fail(w->err);
            SQL_FAIL();
        }
        constexpr size_t fetch_rows = 4096;
        for (bool more = true; more;)
        {
            w = part_ask(e, slot, "FETCH " + std::to_string(fetch_rows) + " FROM " + cur);
            if (!w->done)
                co_await wait_awaiter{e, wait};
            if (!w->err.sqlstate.empty())
            {
                e.fail(w->err);
                SQL_FAIL();
            }
            more = w->a.rows.size() == fetch_rows;
            for (const auto& row : w->a.rows)
            {
                if (row.size() < n.columns.size() && !n.columns.empty())
                {
                    e.fail("XX000", "a participant's row has fewer columns than its scan");
                    SQL_FAIL();
                }
                for (size_t i = 0; i < n.columns.size(); ++i)
                {
                    column& c = out.cols[i];
                    if (!row[i])
                    {
                        c.set_null(out.rows, true);
                        continue;
                    }
                    const type_ref t = n.columns[i] == hidden_row_id ? type_ref{types::tid, -1}
                                                                     : n.table_columns[n.columns[i]];
                    db_error err;
                    if (!from_text(t, *row[i], out.values, c.values[out.rows], err, e.cx.tz))
                    {
                        e.fail(err);
                        SQL_FAIL();
                    }
                    c.set_null(out.rows, false);
                }
                ++out.rows;
                if (out.rows == batch_rows)
                {
                    if (n.filter)
                        SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
                    if (out.rows)
                        co_yield &out;
                    shape(out, n.out);
                    co_await checkpoint_awaiter{e};
                }
            }
        }
        w = part_ask(e, slot, "CLOSE " + cur);
        if (!w->done)
            co_await wait_awaiter{e, wait};
        if (out.rows && n.filter)
            SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

stream scan_op(const scan_node& n, env& e, const row_ref* outer)
{
    evaluator kev, fev;
    batch out;
    std::vector<range_check> probes;
    // A column nothing reads is no stored column to the decoder and stays NULL.
    std::vector<uint16_t> decoded = n.columns;
    std::vector<uint16_t> unread;
    for (size_t i = 0; i < n.unread.size() && i < decoded.size(); ++i)
        if (n.unread[i])
        {
            decoded[i] = UINT16_MAX - 1;
            unread.push_back(static_cast<uint16_t>(i));
        }
    const row_decoder dec(n.table_columns, decoded, n.missing.get());
    std::vector<decode_target> targets(n.columns.size());
    std::vector<uint16_t> row_ids;   // the output columns of the hidden row id, read from the key
    for (size_t i = 0; i < n.columns.size(); ++i)
        if (n.columns[i] == hidden_row_id)
            row_ids.push_back(static_cast<uint16_t>(i));
    // No column of a row is read (count(*), a filter the stored check decides): its row is only counted.
    const bool blind = dec.reads_nothing() && row_ids.empty();
    row_run run;
    uint32_t decided = 0;   // the rows of `out` the stored check alone has passed through the filter
    const auto reshape = [&] {
        decided = 0;
        shape(out, n.out);
        for (size_t i = 0; i < targets.size(); ++i)
            targets[i] = decode_target{out.cols[i].values, out.cols[i].nulls};
        for (const uint16_t c : unread)
            std::fill(std::begin(out.cols[c].nulls), std::end(out.cols[c].nulls), ~uint64_t{0});
    };
    // A top-n above whose first key is a stored column at a fixed place: a row past its last kept one is not decoded.
    const std::vector<stored_contains> contains = e.opt.analyze ? std::vector<stored_contains>{} : contains_checks(n);
    std::vector<stored_range> ranges = e.opt.analyze ? std::vector<stored_range>{} : range_checks(n);
    evaluator rev;
    // 0: a row the checks drop, 1: one they pass, 2: one only the filter decides (a NULL, a row older than the column)
    const auto check = [&](std::string_view row) {
        int r = 1;
        for (const stored_contains& c : contains)
            if (std::string_view f; !read_bytes_at(row, c.col, c.start, f))
                r = 2;
            else if (!c.lit.in(f))
                return 0;
        for (const stored_range& c : ranges)
        {
            std::string_view f;
            if (!c.ready || !read_bytes_at(row, c.col, c.start, f))
            {
                r = 2;
                continue;
            }
            const bytes_view b{f.data(), static_cast<uint32_t>(f.size())};
            if (c.width == 4)
            {
                range_keys<4> x;
                x.read(b);
                if (!key_relation(c.rel, x, c.y4))
                    return 0;
            }
            else
            {
                range_keys<8> x;
                x.read(b);
                if (!key_relation(c.rel, x, c.y8))
                    return 0;
            }
        }
        return r;
    };
    const bool on_stored = !contains.empty() || !ranges.empty();
    const bool decides = contains.size() + ranges.size() == 1 && (contains.empty() ? ranges[0].whole : contains[0].whole);
    const auto filter_needed = [&] { return n.filter && !(decides && decided == out.rows); };
    std::optional<env::scan_bound> bound;   // a copy: e.bounds may grow while this scan runs
    size_t bound_col = 0;
    fixed_field bound_at;
    datum bv{};
    const bool keyed = n.range.lower || n.range.upper;
    scan_tally tally(e, n.tree, n.tree, keyed);
    for (;;)
    {
        tally.open();
        SQL_TRY_EVAL(open_ranges(n.range, outer, e, kev, probes));
        // The stored range checks' other sides for this round; one that fails or waits is left to the filter.
        for (stored_range& c : ranges)
        {
            datum d{};
            bool null = false;
            const bool had = e.failed(), waited = e.pending_host;
            c.ready = run_scalar(*c.side, outer, e, rev, d, null) == eval_status::ok && !e.failed() && !null;
            if (!had && e.failed())
                e.err = db_error{};
            e.pending_host = waited;
            if (c.ready && c.width == 4)
                c.y4.read(d.s);
            else if (c.ready)
                c.y8.read(d.s);
        }
        if (e.cut && e.cut->scan == &n)
            for (range_check& rc : probes)
                cut_probe(*e.cut, rc);
        reshape();
        bound.reset();
        if (!n.point && !e.opt.analyze)
            for (const env::scan_bound& b : e.bounds)
                if (b.scan == &n && b.column < n.columns.size() && n.columns[b.column] != hidden_row_id)
                    if (const auto f = fixed_field_of(n.table_columns, n.columns[b.column]);
                        f && f->rep != phys::boolean)
                    {
                        bound = b;
                        bound_col = n.columns[b.column];
                        bound_at = *f;
                    }
        const auto past_bound = [&](std::string_view row) {
            if (bound->worst->empty() || (*bound->worst_n)[0] || !read_fixed(row, bound_col, bound_at, bv))
                return false;
            const sort_key& k = (*bound->keys)[0];
            const datum& w = (*bound->worst)[0];
            int cmp = 0;
            switch (bound_at.rep)
            {
            case phys::int16: cmp = (bv.i16 > w.i16) - (bv.i16 < w.i16); break;
            case phys::int32: cmp = (bv.i32 > w.i32) - (bv.i32 < w.i32); break;
            case phys::int64: cmp = (bv.i64 > w.i64) - (bv.i64 < w.i64); break;
            default: cmp = compare(k.expr.type.oid, bv, w); break;
            }
            if (k.desc)
                cmp = -cmp;
            return bound->keys->size() == 1 ? cmp >= 0 : cmp > 0;
        };
        uint32_t want = n.yield_at;   // a LIMIT's rows go up at once, then batches twice as big
        for (size_t pi = 0; pi < probes.size(); ++pi)
        {
            const range_check& rc = probes[n.reverse ? probes.size() - 1 - pi : pi];
            if (n.point)
            {
                std::string row;
                step g;
                for (;;)
                {
                    auto ready = std::make_shared<std::function<void()>>();
                    g = e.t->get(n.tree, *rc.lo, row, [ready] {
                        if (*ready)
                            (*ready)();
                    }, true);
                    if (g != step::wait)
                        break;
                    const auto wait_arm = [ready](std::function<void()> cb) { *ready = std::move(cb); };
                    co_await wait_awaiter{e, wait_arm};
                }
                if (g == step::error)
                {
                    e.fail(e.t->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : e.t->read_error());
                    SQL_FAIL();
                }
                if (g == step::row)
                {
                    ++tally.read;
                    // A point read decodes only the columns read, as the range scan below.
                    if (!dec.decode(row, out.values, targets.data(), out.rows))
                    {
                        e.fail(db_error{"XX001", "a stored row that does not decode"});
                        SQL_FAIL();
                    }
                    for (const uint16_t c : row_ids)
                    {
                        keys::reader rd(*rc.lo);
                        int64_t id = 0;
                        rd.take_int(id);
                        out.cols[c].values[out.rows].i64 = id;
                        out.cols[c].set_null(out.rows, false);
                    }
                    ++out.rows;
                }
            }
            else
            {
                auto cur = e.t->scan(n.tree, start_key(rc, n.reverse), n.reverse, start_key(rc, !n.reverse), true);
                bool by_run = false;   // the next cell is not all inline: next_run brings it
                for (bool past = false; !past;)
                {
                    // A run is decoded whole before the batch can be handed on: its rows view pages only until then.
                    // A store that shows its cells in place has them checked on the page, and only the rows that pass
                    // viewed for the decoder; a cell not all inline comes by next_run, alone.
                    const size_t room = (want ? want : batch_rows) - out.rows;
                    cell_run cells;
                    step st = step::row;
                    const bool in_place = !by_run && cur->next_cells(cells, room, st);
                    by_run = false;
                    if (!in_place)
                        st = cur->next_run(run, room);
                    if (st == step::wait)
                    {
                        const auto wait_arm = [&](std::function<void()> cb) { cur->when_ready(std::move(cb)); };
                        co_await wait_awaiter{e, wait_arm};
                        continue;
                    }
                    if (st == step::error)
                    {
                        e.fail(e.t->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : e.t->read_error());
                        SQL_FAIL();
                    }
                    if (st == step::end)
                        break;
                    const bool on_bytes = bound || on_stored;   // a check on the stored row before its decoding
                    uint32_t passes = 0;
                    bool inside = true, begun = true;
                    if (in_place)
                    {
                        // The cells come in key order: the last one inside clears the far end's check, the first one
                        // the near end's.
                        const page_view pv(cells.page);
                        inside = !(n.reverse ? rc.below(pv.key(cells.last())) : rc.above(pv.key(cells.last())));
                        begun = !(n.reverse ? rc.above(pv.key(cells.at)) : rc.below(pv.key(cells.at)));
                        if (inside && begun && !on_bytes && blind)   // count(*): the cells are the rows
                        {
                            tally.read += cells.n;
                            out.rows = static_cast<uint16_t>(out.rows + cells.n);
                            cur->took(cells.n);
                            run.n = 0;
                        }
                        else
                        {
                            uint32_t read = 0;
                            const auto take = [&](const auto& cut) {
                                return take_cells(cells, rc, n.reverse, inside, begun, bound.has_value(), cut,
                                                  on_stored, check, run, passes, read, past);
                            };
                            // A bound of one integer key is checked against a copy of its worst value, not through it.
                            const bool one = bound && !bound->worst->empty() && !(*bound->worst_n)[0] &&
                                             bound->keys->size() == 1;
                            const size_t k =
                                one && bound_at.rep == phys::int32
                                    ? take(int_cut<int32_t>((*bound->worst)[0].i32, (*bound->keys)[0].desc, bound_col,
                                                            bound_at.offset))
                                : one && bound_at.rep == phys::int64
                                    ? take(int_cut<int64_t>((*bound->worst)[0].i64, (*bound->keys)[0].desc, bound_col,
                                                            bound_at.offset))
                                    : take(past_bound);
                            cur->took(k);
                            tally.read += read;
                            by_run = k == 0 && !past;
                        }
                        inside = begun = true;   // what run holds passed every check
                    }
                    else
                    {
                        inside = !(n.reverse ? rc.below(run.keys[run.n - 1]) : rc.above(run.keys[run.n - 1]));
                        begun = !(n.reverse ? rc.above(run.keys[0]) : rc.below(run.keys[0]));
                    }
                    bool decode_failed = false;
                    // A run whose rows are all inside and read for no column (count(*)) is counted, not walked.
                    if (!in_place && inside && begun && !on_bytes && blind)
                    {
                        tally.read += run.n;
                        out.rows = static_cast<uint16_t>(out.rows + run.n);
                        run.n = 0;
                    }
                    // The run's counters in locals, not the frame: the decoder's call would make every row reload them.
                    uint16_t rows = out.rows;
                    uint32_t seen = 0;
                    const bool clear = inside && begun, by_bound = !in_place && bound.has_value(),
                               by_contains = !in_place && on_stored;
                    const decode_target* const tg = targets.data();
                    // Every row of the run inside, none checked on its bytes, no row id: the run decoded as one.
                    if (clear && !by_bound && !by_contains && !blind && row_ids.empty() && run.n)
                    {
                        if (!dec.decode_run(run.rows, run.n, out.values, tg, rows))
                            decode_failed = true;
                        else
                        {
                            rows = static_cast<uint16_t>(rows + run.n);
                            seen += static_cast<uint32_t>(run.n);
                        }
                        run.n = 0;
                    }
                    for (size_t i = 0, rn = run.n; i < rn; ++i)
                    {
                        const std::string_view k = run.keys[i];
                        if (!clear)
                        {
                            if (!inside && (n.reverse ? rc.below(k) : rc.above(k)))
                            {
                                past = true;
                                break;
                            }
                            if (n.reverse ? rc.above(k) : rc.below(k))
                                continue;
                        }
                        ++seen;
                        int passed = 0;
                        if ((by_bound && past_bound(run.rows[i])) || (by_contains && (passed = check(run.rows[i])) == 0))
                            continue;
                        if (!blind && !dec.decode(run.rows[i], out.values, tg, rows))
                        {
                            decode_failed = true;
                            break;
                        }
                        for (const uint16_t c : row_ids)
                        {
                            keys::reader rd(k);
                            int64_t id = 0;
                            rd.take_int(id);
                            out.cols[c].values[rows].i64 = id;
                            out.cols[c].set_null(rows, false);
                        }
                        ++rows;
                        passes += passed == 1;
                    }
                    out.rows = rows;
                    // In place, take_cells counted the page's rows already.
                    tally.read += in_place ? 0 : seen;
                    decided += passes;
                    if (decode_failed)
                    {
                        e.fail(db_error{"XX001", "a stored row that does not decode"});
                        SQL_FAIL();
                    }
                    if (out.rows == batch_rows || (want && out.rows >= want))
                    {
                        if (filter_needed())
                            SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
                        if (out.rows)
                            co_yield &out;
                        reshape();
                        want = std::min<uint32_t>(batch_rows, want * 2);
                        co_await checkpoint_awaiter{e};
                    }
                }
            }
            if (out.rows == batch_rows)
            {
                if (filter_needed())
                    SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
                if (out.rows)
                    co_yield &out;
                reshape();
                co_await checkpoint_awaiter{e};
            }
        }
        if (out.rows && filter_needed())
            SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

stream index_scan_op(const index_scan_node& n, env& e, const row_ref* outer)
{
    evaluator kev, fev;
    batch out;
    std::vector<uint16_t> all(n.index_columns.size());
    std::iota(all.begin(), all.end(), uint16_t{0});
    std::vector<range_check> probes;
    row_reader rr(n.table_columns, n.index_only ? std::vector<uint16_t>{} : n.columns, n.unread, n.missing.get());
    scan_tally tally(e, n.table, n.index, true);
    for (;;)
    {
        tally.open();
        SQL_TRY_EVAL(open_ranges(n.range, outer, e, kev, probes));
        rr.reshape(out, n.out);
        uint32_t want = n.yield_at;   // as scan_op's
        for (size_t pi = 0; pi < probes.size(); ++pi)
        {
            const range_check& rc = probes[n.reverse ? probes.size() - 1 - pi : pi];
            auto cur = e.t->scan(n.index, start_key(rc, n.reverse), n.reverse, start_key(rc, !n.reverse), true);
            for (;;)
            {
                std::string_view k, row;
                const step st = cur->next(k, row);
                if (st == step::wait)
                {
                    const auto wait_arm = [&](std::function<void()> cb) { cur->when_ready(std::move(cb)); };
                    co_await wait_awaiter{e, wait_arm};
                    continue;
                }
                if (st == step::error)
                {
                    e.fail(e.t->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : e.t->read_error());
                    SQL_FAIL();
                }
                if (st == step::end)
                    break;
                if (n.reverse ? rc.below(k) : rc.above(k))
                    break;
                if (n.reverse ? rc.above(k) : rc.below(k))
                    continue;
                ++tally.read;
                std::string_view table_key, values;
                db_error err;
                if (!read_entry(row, table_key, values))
                {
                    e.fail("XX001", "an index entry that does not decode");
                    SQL_FAIL();
                }
                if (n.index_only)
                {
                    if (!decode_into(n.index_columns, n.columns, values, table_key, out, err))
                    {
                        e.fail(err);
                        SQL_FAIL();
                    }
                }
                else
                {
                    // The table's row by its key, as this transaction sees it; an entry whose row is gone is skipped.
                    std::string trow;
                    const std::string tkey(table_key);
                    step g;
                    for (;;)
                    {
                        auto ready = std::make_shared<std::function<void()>>();
                        g = e.t->get(n.table, tkey, trow, [ready] {
                            if (*ready)
                                (*ready)();
                        }, true);
                        if (g != step::wait)
                            break;
                        const auto wait_arm = [ready](std::function<void()> cb) { *ready = std::move(cb); };
                        co_await wait_awaiter{e, wait_arm};
                    }
                    if (g == step::error)
                    {
                        e.fail(e.t->read_error());
                        SQL_FAIL();
                    }
                    if (g == step::end)
                        continue;
                    ++tally.fetched;
                    if (!rr.put(trow, tkey, out))
                    {
                        e.fail(db_error{"XX001", "a stored row that does not decode"});
                        SQL_FAIL();
                    }
                }
                if (out.rows == batch_rows || (want && out.rows >= want))
                {
                    if (n.filter)
                        SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
                    if (out.rows)
                        co_yield &out;
                    rr.reshape(out, n.out);
                    want = std::min<uint32_t>(batch_rows, want * 2);
                    co_await checkpoint_awaiter{e};
                }
            }
        }
        if (out.rows && n.filter)
            SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

// pgvector's ordered read of an hnsw index (vector_scan_node): the graph's nearest keys and the transaction's own,
// their rows as it sees them, given by the ORDER BY's distance on each; where the graph cannot answer (no query
// value, other dimensions, own entries on pages) every entry of the index is read instead, which is exact.
// ORDER BY col <-> point over a GiST index (Postgres' amcanorderbyop): cells, entries and rows in one queue by their
// least distance, a row given once nothing left in the queue can be nearer; rows whose column is NULL come last.
stream gist_knn_op(const vector_scan_node& n, env& e, const row_ref* outer)
{
    evaluator qev, fev;
    batch out;
    struct item
    {
        double d;
        uint8_t kind;   // 0 a row, 1 an index entry, 2 a cell, 3 the plane past the rings: at one distance rows go first
        gist::knn_cell cell;
        std::string_view key, row;   // in `held`
    };
    const auto later = [](const item& a, const item& b) { return a.d != b.d ? a.d > b.d : a.kind > b.kind; };
    scan_tally tally(e, n.table, n.index, true);
    // Points: a cell of more than 8 entries is split, which the walk's start near q keeps rare.
    const size_t cell_cap = n.gist_cls == gin::opclass::point_ops ? 8 : 32;
    constexpr size_t probe_n = 33;
    for (;;)
    {
        tally.open();
        datum qd{};
        bool qnull = false;
        SQL_TRY_EVAL(run_scalar(n.query, outer, e, qev, qd, qnull));
        // A class in Lua walks its tree: a node's place in the queue the distance of the entry leading to it.
        const auto lua = n.gist_cls == gin::opclass::lua_ops
                             ? gist_tree::class_of(n.table_columns[n.column].oid)
                             : nullptr;
        // A NULL point leaves every distance NULL: any order is the ORDER BY's.
        const geo_point q = qnull || lua ? geo_point{} : geo_point_of(qd.s);
        std::vector<item> heap;
        arena held;   // the keys and rows the heap's items view
        std::vector<uint64_t> expanded;   // a Lua class's nodes read, each reached by more than one edge read once
        std::vector<gist::knn_cell> roots;
        // The points read so far and the area in codes they lay in: a cell they say holds more than a read takes is
        // split unread.
        double dense_n = 0, dense_area = 0;
        // A point's walk reads the cells in rings around q's own, the rest of the plane one item at the rings' edge;
        // past the second ring the cells on the path to the root cover it, any entry they read again taken once.
        gist::knn_cell centre{};
        uint32_t ring = 0;
        std::vector<gist::knn_cell> beyond;
        if (lua)
        {
            if (!qnull)
                heap.push_back({0, 2, gist::knn_cell{0, 0, gist_tree::root_id, 0}, {}, {}});
        }
        else if (n.gist_cls == gin::opclass::point_ops && !qnull)
        {
            // The density at q from the entries at and after its code: the walk starts at a cell of a few entries,
            // the siblings along its path to the root standing for the rest of the plane.
            std::string pfrom, pto;
            gist::knn_probe_key(n.part, q.x, q.y, pfrom);
            pto = keys::prefix_end(pfrom.substr(0, 2));
            auto cur = e.t->scan(n.index, pfrom, false, pto, true);
            uint64_t first = 0, last = 0;
            size_t seen = 0;
            for (;;)
            {
                std::string_view k, row;
                const step st = cur->next(k, row);
                if (st == step::wait)
                {
                    const auto wait_arm = [&](std::function<void()> cb) { cur->when_ready(std::move(cb)); };
                    co_await wait_awaiter{e, wait_arm};
                    continue;
                }
                if (st == step::error)
                {
                    e.fail(e.t->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : e.t->read_error());
                    SQL_FAIL();
                }
                if (st == step::end || k >= std::string_view(pto))
                    break;
                last = gist::knn_code(k);
                if (!seen)
                    first = last;
                if (++seen == probe_n)
                    break;
            }
            if (seen == probe_n)
            {
                gist::knn_start(last - first, seen - 1, 4, q.x, q.y, roots);
                dense_n = static_cast<double>(seen - 1);
                dense_area = static_cast<double>(last - first);
                if (!roots.empty() && roots[0].size < 32)
                {
                    centre = roots[0];
                    ring = 1;
                    beyond.assign(roots.begin() + 1, roots.end());
                    gist::knn_ring(centre, 1, roots);
                    roots.insert(roots.begin(), centre);
                }
            }
            else
                gist::knn_roots(n.gist_cls, roots);
        }
        else
            gist::knn_roots(n.gist_cls, roots);
        for (const gist::knn_cell& c : roots)
            heap.push_back({gist::knn_bound(n.gist_cls, c, q.x, q.y), 2, c, {}, {}});
        if (ring)
            heap.push_back({gist::knn_beyond(centre, ring, q.x, q.y), 3, centre, {}, {}});
        std::make_heap(heap.begin(), heap.end(), later);
        std::unordered_set<std::string_view> taken;
        std::string from, to, trow;
        // A cell's index keys end to end, each one's end in got_end: kept from cell to cell.
        std::string got_keys;
        std::vector<uint32_t> got_end;
        arena scratch;
        const uint16_t want_col[1] = {n.column};
        uint32_t want = n.yield_at ? n.yield_at : 8;
        shape(out, n.out);
        const auto flush = [&]() -> bool { return out.rows >= want; };
        while (!heap.empty())
        {
            std::pop_heap(heap.begin(), heap.end(), later);
            item it = std::move(heap.back());
            heap.pop_back();
            if (it.kind == 0)
            {
                db_error err;
                if (!decode_into(n.table_columns, n.columns, it.row, it.key, out, err, n.missing.get()))
                {
                    e.fail(err);
                    SQL_FAIL();
                }
                if (flush())
                {
                    tally.read += out.rows;
                    tally.fetched += out.rows;
                    if (n.filter)
                        SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
                    if (out.rows)
                        co_yield &out;
                    shape(out, n.out);
                    want = std::min<uint32_t>(batch_rows, want * 2);
                }
                continue;
            }
            if (it.kind == 3)
            {
                if (++ring <= 2)
                {
                    gist::knn_ring(centre, ring, roots);
                    heap.push_back({gist::knn_beyond(centre, ring, q.x, q.y), 3, centre, {}, {}});
                    std::push_heap(heap.begin(), heap.end(), later);
                }
                else
                    roots = std::move(beyond);
                for (const gist::knn_cell& c : roots)
                {
                    heap.push_back({gist::knn_bound(n.gist_cls, c, q.x, q.y), 2, c, {}, {}});
                    std::push_heap(heap.begin(), heap.end(), later);
                }
                continue;
            }
            if (it.kind == 1)
            {
                if (!taken.insert(it.key).second)
                    continue;
                step got;
                for (;;)
                {
                    auto ready = std::make_shared<std::function<void()>>();
                    got = e.t->get(n.table, it.key, trow, [ready] {
                        if (*ready)
                            (*ready)();
                    }, true);
                    if (got != step::wait)
                        break;
                    const auto wait_arm = [ready](std::function<void()> cb) { *ready = std::move(cb); };
                    co_await wait_awaiter{e, wait_arm};
                }
                if (got == step::error)
                {
                    e.fail(e.t->read_error());
                    SQL_FAIL();
                }
                if (got == step::end)
                    continue;
                // The distance from the row's own value, as the ORDER BY's operator measures it.
                scratch.clear();
                datum v{};
                bool vnull = false;
                if (!decode_row(n.table_columns, trow, want_col, scratch, std::span<datum>(&v, 1),
                                std::span<bool>(&vnull, 1), n.missing.get()))
                {
                    e.fail("XX001", "a stored row that does not decode");
                    SQL_FAIL();
                }
                double d = 0;
                if (!vnull && !qnull && lua)
                {
                    db_error fe;
                    if (!lua->distance(v, qd, d, fe))
                    {
                        e.fail(fe);
                        SQL_FAIL();
                    }
                }
                else if (!vnull && !qnull)
                    d = n.gist_cls == gin::opclass::point_ops ? geo::distance(geo_point_of(v.s), q)
                                                              : geo::distance(q, geo_box_of(v.s));
                if (std::isnan(d))
                    d = INFINITY;
                heap.push_back({d, 0, {}, it.key, held.copy(trow).view()});
                std::push_heap(heap.begin(), heap.end(), later);
                continue;
            }
            if (lua)
            {
                // A node of the tree, once: each entry at its value's distance as a row to read, each child at the
                // least distance of the keys of the edges to it.
                const uint64_t id = it.cell.x;
                if (std::find(expanded.begin(), expanded.end(), id) != expanded.end())
                    continue;
                expanded.push_back(id);
                // The cursor reads past `stop`: the loop ends there itself.
                const std::string from = gist_tree::node_key(id), stop = gist_tree::node_stop(id);
                auto cur = e.t->scan(n.index, from, false, stop, true);
                gist_tree::node_view nd;
                for (;;)
                {
                    std::string_view k, row;
                    const step st = cur->next(k, row);
                    if (st == step::wait)
                    {
                        const auto wait_arm = [&](std::function<void()> cb) { cur->when_ready(std::move(cb)); };
                        co_await wait_awaiter{e, wait_arm};
                        continue;
                    }
                    if (st == step::error)
                    {
                        e.fail(e.t->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : e.t->read_error());
                        SQL_FAIL();
                    }
                    if (st != step::row || k >= std::string_view(stop))
                        break;
                    if (!nd.add(id, k, row))
                    {
                        e.fail("XX001", "a GiST node that does not decode");
                        SQL_FAIL();
                    }
                }
                db_error fe;
                for (auto& [tk, value] : nd.entries)
                {
                    double d = 0;
                    if (!lua->distance(gist_tree::value_of(value), qd, d, fe))
                    {
                        e.fail(fe);
                        SQL_FAIL();
                    }
                    if (std::isnan(d))
                        d = INFINITY;
                    heap.push_back({d, 1, {}, held.copy(tk).view(), {}});
                    std::push_heap(heap.begin(), heap.end(), later);
                }
                for (const gist_tree::node_view::child& ch : nd.children)
                {
                    double least = INFINITY;
                    for (const std::string& key : ch.keys)
                    {
                        double d = 0;
                        if (!lua->distance(gist_tree::value_of(key), qd, d, fe))
                        {
                            e.fail(fe);
                            SQL_FAIL();
                        }
                        if (!std::isnan(d))
                            least = std::min(least, d);
                    }
                    heap.push_back({least, 2, gist::knn_cell{0, 0, ch.id, 0}, {}, {}});
                    std::push_heap(heap.begin(), heap.end(), later);
                }
                co_await checkpoint_awaiter{e};
                continue;
            }
            // A cell: its entries once they are few, else its four quarters.
            const auto quarters = [&](const gist::knn_cell& cell) {
                const uint64_t h = 1ull << (cell.size - 1);
                for (int qd4 = 0; qd4 < 4; ++qd4)
                {
                    gist::knn_cell c{cell.level, static_cast<uint8_t>(cell.size - 1), cell.x + (qd4 & 1 ? h : 0),
                                     cell.y + (qd4 & 2 ? h : 0)};
                    heap.push_back({gist::knn_bound(n.gist_cls, c, q.x, q.y), 2, c, {}, {}});
                    std::push_heap(heap.begin(), heap.end(), later);
                }
            };
            const double area = std::ldexp(1.0, 2 * it.cell.size);
            if (it.cell.size > 0 && dense_n > 0 && area * dense_n > static_cast<double>(cell_cap) * dense_area)
            {
                quarters(it.cell);
                continue;
            }
            gist::knn_range(n.gist_cls, n.part, it.cell, from, to);
            got_keys.clear();
            got_end.clear();
            bool more = false;
            {
                auto cur = e.t->scan(n.index, from, false, to, true);
                for (;;)
                {
                    std::string_view k, row;
                    const step st = cur->next(k, row);
                    if (st == step::wait)
                    {
                        const auto wait_arm = [&](std::function<void()> cb) { cur->when_ready(std::move(cb)); };
                        co_await wait_awaiter{e, wait_arm};
                        continue;
                    }
                    if (st == step::error)
                    {
                        e.fail(e.t->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : e.t->read_error());
                        SQL_FAIL();
                    }
                    if (st == step::end || k >= std::string_view(to))
                        break;
                    if (got_end.size() == cell_cap && it.cell.size > 0)
                    {
                        more = true;
                        break;
                    }
                    got_keys += k;
                    got_end.push_back(static_cast<uint32_t>(got_keys.size()));
                }
            }
            if (dense_n > 0)
            {
                dense_n += static_cast<double>(got_end.size() + (more ? 1 : 0));
                dense_area += area;
            }
            if (more)
            {
                quarters(it.cell);
                continue;
            }
            for (size_t g = 0, at = 0; g < got_end.size(); at = got_end[g++])
            {
                const std::string_view k(got_keys.data() + at, got_end[g] - at);
                std::string_view table_key;
                const double d = gist::knn_entry(n.gist_cls, k, q.x, q.y, table_key);
                heap.push_back({d, 1, {}, held.copy(table_key).view(), {}});
                std::push_heap(heap.begin(), heap.end(), later);
            }
            co_await checkpoint_awaiter{e};
        }
        // The rows the index does not hold, their column NULL, after every distance.
        {
            auto cur = e.t->scan(n.table, {}, false, {}, true);
            for (;;)
            {
                std::string_view k, row;
                const step st = cur->next(k, row);
                if (st == step::wait)
                {
                    const auto wait_arm = [&](std::function<void()> cb) { cur->when_ready(std::move(cb)); };
                    co_await wait_awaiter{e, wait_arm};
                    continue;
                }
                if (st == step::error)
                {
                    e.fail(e.t->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : e.t->read_error());
                    SQL_FAIL();
                }
                if (st == step::end)
                    break;
                scratch.clear();
                datum v{};
                bool vnull = false;
                if (!decode_row(n.table_columns, row, want_col, scratch, std::span<datum>(&v, 1),
                                std::span<bool>(&vnull, 1), n.missing.get()))
                {
                    e.fail("XX001", "a stored row that does not decode");
                    SQL_FAIL();
                }
                if (!vnull)
                    continue;
                db_error err;
                if (!decode_into(n.table_columns, n.columns, row, k, out, err, n.missing.get()))
                {
                    e.fail(err);
                    SQL_FAIL();
                }
                if (out.rows == batch_rows)
                {
                    tally.read += out.rows;
                    tally.fetched += out.rows;
                    if (n.filter)
                        SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
                    if (out.rows)
                        co_yield &out;
                    shape(out, n.out);
                }
            }
        }
        tally.read += out.rows;
        tally.fetched += out.rows;
        if (out.rows && n.filter)
            SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

stream vector_scan_op(const vector_scan_node& n, env& e, const row_ref* outer)
{
    evaluator qev, oev, fev;
    batch out, probe;
    struct found
    {
        double d;
        bool null;
        std::string key, row;
    };
    scan_tally tally(e, n.table, n.index, true);
    for (;;)
    {
        tally.open();
        // A mirror asks the owner's graph, whose answer it reads as the owner would.
        vec::remote_graphs* const far = e.opt.vectors ? nullptr : e.opt.owner_graphs;
        if (!e.opt.vectors && !far)
        {
            e.fail(std::string(needs_owner_state), "an hnsw index read");
            SQL_FAIL();
        }
        datum qd{};
        bool qnull = false;
        SQL_TRY_EVAL(run_scalar(n.query, outer, e, qev, qd, qnull));
        const std::string q = qnull ? std::string() : std::string(qd.s.view());
        std::shared_ptr<vec::hnsw_graph> g;
        std::string qp;
        bool exact = qnull;
        if (!far)
        {
            g = e.opt.vectors->ensure(n.index, n.cls, n.options);
            if (g->st == vec::hnsw_graph::state::building)
            {
                const auto wait_arm = [g](std::function<void()> cb) { g->waiters.push_back(std::move(cb)); };
                co_await wait_awaiter{e, wait_arm};
            }
            exact = exact || g->st != vec::hnsw_graph::state::ready || !g->usable() || !g->prepare(q, qp) || !g->fits(qp);
        }
        else
            exact = exact || e.t->changed(n.index);
        std::vector<std::string> own;
        if (!exact && !far && e.t->changed(n.index) && g->built_by != e.t->id())
            exact = !e.t->own_keys(n.index, [&](std::string_view k, bool deleted) {
                if (!deleted)
                    own.emplace_back(k);
            });
        bool lazy = !exact && own.empty() && n.cls.m != vec::metric::cosine;
        std::unordered_set<std::string> taken;
        std::string hit_key, hit_row;
        size_t ef = std::max<uint32_t>(e.opt.ef_search, 1);
        std::vector<std::pair<float, uint32_t>> near;
        std::shared_ptr<vec::remote_graphs::found> told;
        size_t found_n = 0;   // the neighbours the last search gave
        std::vector<std::string> keys;
        std::vector<found> rows;
        std::vector<size_t> order;
        for (size_t round = 0;; ++round)
        {
            keys.clear();
            if (!exact && far)
            {
                told = std::make_shared<vec::remote_graphs::found>();
                const auto wait_arm = [&](std::function<void()> cb) {
                    far->search(n.table, n.index, n.cls, n.options, q, ef, e.t->snapshot_ts(), told, std::move(cb));
                };
                co_await wait_awaiter{e, wait_arm};
                // A wider search the owner cannot answer ends the iterative scan: an exact read would repeat rows.
                if (told->exact && round > 0)
                    break;
                exact = told->exact;
                lazy = lazy && !exact;
                found_n = told->keys.size();
                if (!exact && !lazy)
                    for (const std::string_view k : told->keys)
                        if (taken.emplace(k).second)
                            keys.emplace_back(k);
            }
            if (exact)
            {
                auto cur = e.t->scan(n.index, {}, false, {}, true);
                for (;;)
                {
                    std::string_view k, row;
                    const step st = cur->next(k, row);
                    if (st == step::wait)
                    {
                        const auto wait_arm = [&](std::function<void()> cb) { cur->when_ready(std::move(cb)); };
                        co_await wait_awaiter{e, wait_arm};
                        continue;
                    }
                    if (st == step::error)
                    {
                        e.fail(e.t->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : e.t->read_error());
                        SQL_FAIL();
                    }
                    if (st == step::end)
                        break;
                    keys.emplace_back(k);
                }
            }
            else if (!far)
            {
                // On a helper thread: the loop serves the other sessions meanwhile.
                auto got = std::make_shared<vec::hnsw_registry::neighbours>();
                const auto wait_arm = [&](std::function<void()> cb) {
                    e.opt.vectors->search(g, qp, ef, e.t->snapshot_ts(), got, std::move(cb));
                };
                co_await wait_awaiter{e, wait_arm};
                near = std::move(*got);
                found_n = near.size();
                if (!lazy)
                    for (const auto& [d, node] : near)
                        if (std::string k(g->key(node)); taken.insert(k).second)
                            keys.push_back(std::move(k));
                if (round == 0)
                    for (std::string& k : own)
                        if (taken.insert(k).second)
                            keys.push_back(std::move(k));
            }
            // The graph's order is the distance's own where it measured the values as stored (not a cosine class's
            // normalized ones) and the transaction added none: rows read as the consumer asks, about as many as LIMIT.
            if (lazy)
            {
                shape(out, n.out);
                uint32_t want = n.yield_at ? n.yield_at : 8;
                auto ready = std::make_shared<std::function<void()>>();
                for (size_t i = 0; i < found_n; ++i)
                {
                    hit_key.assign(far ? told->keys[i] : g->key(near[i].second));
                    if (!taken.insert(hit_key).second)
                        continue;
                    step got;
                    for (;;)
                    {
                        *ready = nullptr;
                        got = e.t->get(n.table, hit_key, hit_row, [ready] {
                            if (*ready)
                                (*ready)();
                        }, true);
                        if (got != step::wait)
                            break;
                        const auto wait_arm = [ready](std::function<void()> cb) { *ready = std::move(cb); };
                        co_await wait_awaiter{e, wait_arm};
                    }
                    if (got == step::error)
                    {
                        e.fail(e.t->read_error());
                        SQL_FAIL();
                    }
                    if (got == step::end)
                        continue;
                    db_error err;
                    if (!decode_into(n.table_columns, n.columns, hit_row, hit_key, out, err, n.missing.get()))
                    {
                        e.fail(err);
                        SQL_FAIL();
                    }
                    if (out.rows >= want)
                    {
                        tally.read += out.rows;
                        tally.fetched += out.rows;
                        if (n.filter)
                            SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
                        if (out.rows)
                            co_yield &out;
                        shape(out, n.out);
                        want = std::min<uint32_t>(batch_rows, want * 2);
                    }
                }
                tally.read += out.rows;
                tally.fetched += out.rows;
                if (out.rows && n.filter)
                    SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
                if (out.rows)
                    co_yield &out;
            }
            else
            {
                // Each row as the transaction sees it, and its distance by the ORDER BY's own expression.
                rows.clear();
                for (size_t i = 0; i < keys.size(); i += batch_rows)
                {
                    shape(probe, n.out);
                    const size_t first = rows.size();
                    for (size_t j = i; j < keys.size() && j < i + batch_rows; ++j)
                    {
                        std::string trow;
                        step got;
                        for (;;)
                        {
                            auto ready = std::make_shared<std::function<void()>>();
                            got = e.t->get(n.table, keys[j], trow, [ready] {
                                if (*ready)
                                    (*ready)();
                            }, true);
                            if (got != step::wait)
                                break;
                            const auto wait_arm = [ready](std::function<void()> cb) { *ready = std::move(cb); };
                            co_await wait_awaiter{e, wait_arm};
                        }
                        if (got == step::error)
                        {
                            e.fail(e.t->read_error());
                            SQL_FAIL();
                        }
                        if (got == step::end)
                            continue;
                        db_error err;
                        if (!decode_into(n.table_columns, n.columns, trow, keys[j], probe, err, n.missing.get()))
                        {
                            e.fail(err);
                            SQL_FAIL();
                        }
                        rows.push_back({0, false, std::move(keys[j]), std::move(trow)});
                    }
                    if (probe.rows == 0)
                        continue;
                    SQL_TRY_EVAL(run_program(n.order, &probe, probe.rows, outer, e, oev));
                    const column& dc = oev.regs[n.order.result];
                    for (uint16_t r = 0; r < probe.rows; ++r)
                    {
                        rows[first + r].null = dc.null(r);
                        rows[first + r].d = dc.null(r) ? 0 : dc.values[r].f64;
                    }
                    co_await checkpoint_awaiter{e};
                }
                order.resize(rows.size());
                std::iota(order.begin(), order.end(), size_t{0});
                // Nearest first, a NaN after every number and NULL last, as the ORDER BY sorts them.
                std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
                    const found& x = rows[a];
                    const found& y = rows[b];
                    if (x.null != y.null)
                        return y.null;
                    const bool xn = std::isnan(x.d), yn = std::isnan(y.d);
                    if (xn != yn)
                        return yn;
                    return !xn && x.d < y.d;
                });
                shape(out, n.out);
                for (const size_t i : order)
                {
                    db_error err;
                    if (!decode_into(n.table_columns, n.columns, rows[i].row, rows[i].key, out, err, n.missing.get()))
                    {
                        e.fail(err);
                        SQL_FAIL();
                    }
                    if (out.rows == batch_rows)
                    {
                        tally.read += out.rows;
                        tally.fetched += out.rows;
                        if (n.filter)
                            SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
                        if (out.rows)
                            co_yield &out;
                        shape(out, n.out);
                    }
                }
                tally.read += out.rows;
                tally.fetched += out.rows;
                if (out.rows && n.filter)
                    SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
                if (out.rows)
                    co_yield &out;
            }
            // hnsw.iterative_scan: the graph searched again wider, its new rows after, until max_scan_tuples.
            if (exact || !e.opt.iterative_scan || found_n < ef || ef >= e.opt.max_scan_tuples)
                break;
            ef = static_cast<size_t>(std::min<uint64_t>(ef * 2, e.opt.max_scan_tuples));
        }
        co_yield nullptr;
    }
}

// A jsonpath search's tree over its items' table keys, each list sorted: ANDs intersect, ORs unite.
std::vector<std::string> tree_keys(const gin::search& q, int at, const std::vector<std::vector<std::string>>& lists)
{
    const gin::search::node& n = q.nodes[static_cast<size_t>(at)];
    if (n.key >= 0)
        return lists[static_cast<size_t>(n.key)];
    std::vector<std::string> acc, next;
    for (size_t i = 0; i < n.args.size(); ++i)
    {
        std::vector<std::string> x = tree_keys(q, n.args[i], lists);
        if (i == 0)
        {
            acc = std::move(x);
            continue;
        }
        next.clear();
        if (n.or_)
            std::set_union(acc.begin(), acc.end(), x.begin(), x.end(), std::back_inserter(next));
        else
            std::set_intersection(acc.begin(), acc.end(), x.begin(), x.end(), std::back_inserter(next));
        acc.swap(next);
    }
    return acc;
}

stream gin_scan_op(const gin_scan_node& n, env& e, const row_ref* outer)
{
    evaluator kev, fev;
    batch out;
    row_run run;   // an item's index entries, read in place on their pages
    // A get that waits wakes the scan through this one slot, armed again before each wait.
    auto ready = std::make_shared<std::function<void()>>();
    std::string trow;   // the row a key found, its buffer kept from one get to the next
    std::vector<range_check> probes;
    // The table's scan is counted once a round, each index its conditions read once too (BitmapAnd, BitmapOr).
    scan_tally tally(e, n.table, n.table, false);
    std::vector<rel_stats*> read_indexes;
    if (e.opt.stats)
        for (const gin_scan_node::condition& c : n.conds)
            if (rel_stats* x = &e.opt.stats->indexes[c.index];
                std::find(read_indexes.begin(), read_indexes.end(), x) == read_indexes.end())
                read_indexes.push_back(x);
    for (;;)
    {
        tally.flush();
        if (tally.table)
        {
            ++tally.table->idx_scan;
            tally.table->last_idx_scan = tally.at;
        }
        for (rel_stats* x : read_indexes)
        {
            ++x->idx_scan;
            x->last_idx_scan = tally.at;
        }
        // The table keys found, `all` while no condition narrowed the rows, `none` once one left none.
        std::vector<std::string> keys, list, merged;
        std::vector<size_t> arm_found;
        bool all = false, none = false;
        const size_t arms = n.arm_end.empty() ? 1 : n.arm_end.size();
        for (size_t a = 0, from = 0; a < arms; ++a)
        {
            const size_t to = n.arm_end.empty() ? n.conds.size() : n.arm_end[a];
            // The items every row must hold (all_of conditions, and each condition is ANDed), each with its index,
            // and per any_of condition the table keys of its items united.
            std::vector<std::pair<tree_id, std::string>> required;
            std::vector<std::vector<std::string>> unions;
            std::vector<std::string> found_keys;
            bool arm_all = true, arm_none = false;
            const bool by_tree = a < n.arm_trees.size() && n.arm_trees[a];
            if (by_tree)
            {
                // The range's table keys, sorted: an index gives them in its own order.
                const gin_scan_node::tree_read& tr = *n.arm_trees[a];
                arm_all = false;
                SQL_TRY_EVAL(open_ranges(tr.range, outer, e, kev, probes));
                for (const range_check& rc : probes)
                {
                    auto cur = e.t->scan(tr.tree, start_key(rc, false), false, start_key(rc, true), true);
                    for (;;)
                    {
                        std::string_view k, row;
                        const step st = cur->next(k, row);
                        if (st == step::wait)
                        {
                            const auto wait_arm = [&](std::function<void()> cb) { cur->when_ready(std::move(cb)); };
                            co_await wait_awaiter{e, wait_arm};
                            continue;
                        }
                        if (st == step::error)
                        {
                            e.fail(e.t->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"}
                                                                      : e.t->read_error());
                            SQL_FAIL();
                        }
                        if (st == step::end || rc.above(k))
                            break;
                        if (rc.below(k))
                            continue;
                        std::string_view table_key = k, values;
                        if (tr.index && !read_entry(row, table_key, values))
                        {
                            e.fail("XX001", "an index entry that does not decode");
                            SQL_FAIL();
                        }
                        found_keys.emplace_back(table_key);
                    }
                }
                std::sort(found_keys.begin(), found_keys.end());
                found_keys.erase(std::unique(found_keys.begin(), found_keys.end()), found_keys.end());
                arm_none = found_keys.empty();
            }
            for (size_t ci = from; ci < to; ++ci)
            {
                const gin_scan_node::condition& c = n.conds[ci];
                datum v{};
                bool null = false;
                SQL_TRY_EVAL(run_scalar(c.value, outer, e, kev, v, null));
                if (null)
                {
                    arm_none = true;
                    break;
                }
                if (c.cls == gin::opclass::lua_ops)
                {
                    // A tree in Lua (db_gist_tree.h): down every edge whose key the class's consistent keeps, each
                    // node once, its entries' rows.
                    const auto lua = gist_tree::class_of(c.type);
                    const int16_t strategy = lua ? lua->strategy(c.op, false) : 0;
                    std::vector<std::string> found;
                    std::vector<uint64_t> todo{gist_tree::root_id}, seen;
                    while (lua && !todo.empty())
                    {
                        const uint64_t id = todo.back();
                        todo.pop_back();
                        if (std::find(seen.begin(), seen.end(), id) != seen.end())
                            continue;
                        seen.push_back(id);
                        // The cursor reads past `stop`: the loop ends there itself.
                        const std::string from = gist_tree::node_key(id), stop = gist_tree::node_stop(id);
                        auto cur = e.t->scan(c.index, from, false, stop, true);
                        gist_tree::node_view nd;
                        for (;;)
                        {
                            std::string_view k, row;
                            const step st = cur->next(k, row);
                            if (st == step::wait)
                            {
                                const auto wait_arm = [&](std::function<void()> cb) { cur->when_ready(std::move(cb)); };
                                co_await wait_awaiter{e, wait_arm};
                                continue;
                            }
                            if (st == step::error)
                            {
                                e.fail(e.t->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : e.t->read_error());
                                SQL_FAIL();
                            }
                            if (st != step::row || k >= std::string_view(stop))
                                break;
                            if (!nd.add(id, k, row))
                            {
                                e.fail("XX001", "a GiST node that does not decode");
                                SQL_FAIL();
                            }
                        }
                        db_error fe;
                        for (auto& [tk, value] : nd.entries)
                        {
                            bool keep = false;
                            if (!lua->consistent(gist_tree::value_of(value), v, strategy, true, keep, fe))
                            {
                                e.fail(fe);
                                SQL_FAIL();
                            }
                            if (keep)
                                found.push_back(std::move(tk));
                        }
                        for (const gist_tree::node_view::child& ch : nd.children)
                            for (const std::string& key : ch.keys)
                            {
                                bool keep = false;
                                if (!lua->consistent(gist_tree::value_of(key), v, strategy, false, keep, fe))
                                {
                                    e.fail(fe);
                                    SQL_FAIL();
                                }
                                if (keep)
                                {
                                    todo.push_back(ch.id);
                                    break;
                                }
                            }
                    }
                    std::sort(found.begin(), found.end());
                    found.erase(std::unique(found.begin(), found.end()), found.end());
                    arm_all = false;
                    if (found.empty())
                    {
                        arm_none = true;
                        break;
                    }
                    unions.push_back(std::move(found));
                    continue;
                }
                gin::search q;
                gin::query(c.cls, c.part, c.op, c.type, v, q);
                if (q.k == gin::search::kind::everything)
                    continue;
                arm_all = false;
                if (q.k == gin::search::kind::nothing)
                {
                    arm_none = true;
                    break;
                }
                if (q.k == gin::search::kind::all_of)
                {
                    for (std::string& k : q.keys)
                        required.emplace_back(c.index, std::move(k));
                    continue;
                }
                // Each item's table keys: united, or for a jsonpath's search kept apart for its tree.
                std::vector<std::string> found;
                std::vector<std::vector<std::string>> per_item;
                for (size_t ki = 0; ki < q.keys.size(); ++ki)
                {
                    const std::string& item = q.keys[ki];
                    // GiST's keys are the starts of key ranges, each with its end beside it.
                    const std::string* stop = ki < q.ends.size() ? &q.ends[ki] : nullptr;
                    list.clear();
                    auto cur = e.t->scan(c.index, item, false, stop ? *stop : keys::prefix_end(item), true);
                    for (bool past = false; !past;)
                    {
                        const step st = cur->next_run(run, row_run::cap);
                        if (st == step::wait)
                        {
                            const auto wait_arm = [&](std::function<void()> cb) { cur->when_ready(std::move(cb)); };
                            co_await wait_awaiter{e, wait_arm};
                            continue;
                        }
                        if (st == step::error)
                        {
                            e.fail(e.t->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : e.t->read_error());
                            SQL_FAIL();
                        }
                        if (st == step::end)
                            break;
                        for (size_t r = 0; r < run.n; ++r)
                        {
                            // The stop bounds the write set's rows, not the pages': past the item ends its rows.
                            const std::string_view k = run.keys[r];
                            if (stop ? k >= std::string_view(*stop) : !k.starts_with(item))
                            {
                                past = true;
                                break;
                            }
                            std::string_view table_key, values;
                            if (!read_entry(run.rows[r], table_key, values))
                            {
                                e.fail("XX001", "an index entry that does not decode");
                                SQL_FAIL();
                            }
                            if (c.spans && !gist::span_meets(q, values))
                                continue;
                            list.emplace_back(table_key);
                        }
                    }
                    if (q.k == gin::search::kind::tree)
                    {
                        per_item.push_back(std::move(list));
                        list.clear();
                        continue;
                    }
                    // The items' table keys gathered, then put in order once: a key range's come by cell first.
                    found.insert(found.end(), std::make_move_iterator(list.begin()), std::make_move_iterator(list.end()));
                }
                if (q.k == gin::search::kind::tree)
                    found = tree_keys(q, q.root, per_item);
                else if (q.keys.size() > 1 || !q.ends.empty())
                {
                    std::sort(found.begin(), found.end());
                    found.erase(std::unique(found.begin(), found.end()), found.end());
                }
                if (found.empty())
                {
                    arm_none = true;
                    break;
                }
                unions.push_back(std::move(found));
            }
            from = to;
            std::sort(required.begin(), required.end());
            required.erase(std::unique(required.begin(), required.end()), required.end());
            if (!by_tree && !arm_none && !arm_all)
            {
                // A leapfrog join of the required items and the unions: each source moves to the least key all may
                // still hold, a tree item by a few steps and then by a cursor opened at that key, so a frequent item
                // is skipped over rather than read whole (Postgres' GIN fast scan does the same over its posting
                // trees).  The items of several indexes meet here as well: their entries end in the same table keys.
                struct source
                {
                    const std::pair<tree_id, std::string>* item{nullptr};   // a required item, read from its tree
                    const std::vector<std::string>* list{nullptr};
                    size_t at{0};
                    std::unique_ptr<txn_cursor> cur;
                    std::string key;
                    bool have{false};
                };
                std::vector<source> src;
                for (const auto& item : required)
                    src.push_back(source{&item, nullptr, 0, nullptr, {}, false});
                for (const auto& u : unions)
                    src.push_back(source{nullptr, &u, 0, nullptr, {}, false});
                std::string target;
                size_t agree = 0;
                bool ended = false;
                for (size_t i = 0; !ended; i = (i + 1) % src.size())
                {
                    source& x = src[i];
                    if (x.list)
                    {
                        const auto it =
                            std::lower_bound(x.list->begin() + static_cast<ptrdiff_t>(x.at), x.list->end(), target);
                        x.at = static_cast<size_t>(it - x.list->begin());
                        if (it == x.list->end())
                            break;
                        x.key = *it;
                    }
                    else
                    {
                        const std::string& item = x.item->second;
                        for (int steps = 0; !(x.have && x.key >= target); ++steps)
                        {
                            if (!x.cur || steps == 8)
                                x.cur = e.t->scan(x.item->first, item + target, false, keys::prefix_end(item), true);
                            std::string_view k, row;
                            const step st = x.cur->next(k, row);
                            if (st == step::wait)
                            {
                                const auto wait_arm = [&](std::function<void()> cb) { x.cur->when_ready(std::move(cb)); };
                                co_await wait_awaiter{e, wait_arm};
                                continue;
                            }
                            if (st == step::error)
                            {
                                e.fail(e.t->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"}
                                                                          : e.t->read_error());
                                SQL_FAIL();
                            }
                            if (st == step::end || !k.starts_with(item))
                            {
                                ended = true;
                                break;
                            }
                            std::string_view table_key, values;
                            if (!read_entry(row, table_key, values))
                            {
                                e.fail("XX001", "an index entry that does not decode");
                                SQL_FAIL();
                            }
                            x.key.assign(table_key);
                            x.have = true;
                        }
                        if (ended)
                            break;
                    }
                    if (agree == 0 || x.key != target)
                    {
                        target = x.key;
                        agree = 1;
                    }
                    else
                        ++agree;
                    if (agree == src.size())
                    {
                        found_keys.push_back(target);
                        // The least key past this one.
                        target.push_back('\0');
                        agree = 0;
                    }
                }
                if (found_keys.empty())
                    arm_none = true;
            }
            arm_found.push_back(arm_none || arm_all ? 0 : found_keys.size());
            if (arms == 1)
            {
                all = arm_all && !arm_none;
                none = arm_none;
                keys = std::move(found_keys);
                break;
            }
            // An arm of a BitmapOr: its rows join the others'; one that narrows nothing takes every row.
            if (arm_none)
                continue;
            if (arm_all)
            {
                all = true;
                break;
            }
            merged.clear();
            std::set_union(keys.begin(), keys.end(), found_keys.begin(), found_keys.end(), std::back_inserter(merged));
            keys.swap(merged);
        }
        if (arms > 1 && !all && keys.empty())
            none = true;
        if (e.opt.analyze && !n.children.empty())
        {
            node& ix = *n.children[0];
            ++ix.loops;
            // A BitmapAnd or BitmapOr gives a bitmap, not rows: Postgres counts it 0.
            ix.actual_rows += none || all || !ix.children.empty() ? 0 : keys.size();
            // A BitmapAnd's indexes are read together, each counted with what they found together.
            for (size_t c = 0; c < ix.children.size(); ++c)
            {
                ++ix.children[c]->loops;
                ix.children[c]->actual_rows += arms > 1 ? (c < arm_found.size() ? arm_found[c] : 0) : arm_found[0];
            }
        }
        shape(out, n.out);
        const auto flush = [&]() { return n.filter && out.rows; };
        if (!none && all)
        {
            // No condition narrows the rows (an empty @>, ?& of nothing): every row, each checked.
            auto cur = e.t->scan(n.table, {}, false, {}, true);
            for (;;)
            {
                std::string_view k, row;
                const step st = cur->next(k, row);
                if (st == step::wait)
                {
                    const auto wait_arm = [&](std::function<void()> cb) { cur->when_ready(std::move(cb)); };
                    co_await wait_awaiter{e, wait_arm};
                    continue;
                }
                if (st == step::error)
                {
                    e.fail(e.t->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : e.t->read_error());
                    SQL_FAIL();
                }
                if (st == step::end)
                    break;
                db_error err;
                if (!decode_into(n.table_columns, n.columns, row, k, out, err, n.missing.get()))
                {
                    e.fail(err);
                    SQL_FAIL();
                }
                if (out.rows == batch_rows)
                {
                    tally.fetched += out.rows;
                    if (flush())
                        SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
                    if (out.rows)
                        co_yield &out;
                    shape(out, n.out);
                    co_await checkpoint_awaiter{e};
                }
            }
        }
        else if (!none)
            for (const std::string& tkey : keys)
            {
                // The row by its key, as this transaction sees it; an entry whose row is gone is skipped.
                step g;
                for (;;)
                {
                    *ready = nullptr;
                    g = e.t->get(n.table, tkey, trow, [ready] {
                        if (*ready)
                            (*ready)();
                    }, true);
                    if (g != step::wait)
                        break;
                    const auto wait_arm = [ready](std::function<void()> cb) { *ready = std::move(cb); };
                    co_await wait_awaiter{e, wait_arm};
                }
                if (g == step::error)
                {
                    e.fail(e.t->read_error());
                    SQL_FAIL();
                }
                if (g == step::end)
                    continue;
                db_error err;
                if (!decode_into(n.table_columns, n.columns, trow, tkey, out, err, n.missing.get()))
                {
                    e.fail(err);
                    SQL_FAIL();
                }
                if (out.rows == batch_rows)
                {
                    tally.fetched += out.rows;
                    if (flush())
                        SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
                    if (out.rows)
                        co_yield &out;
                    shape(out, n.out);
                    co_await checkpoint_awaiter{e};
                }
            }
        tally.fetched += out.rows;
        if (flush())
            SQL_TRY_EVAL(filter_batch(n, *n.filter, out, outer, e, fev));
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

// ── values, project, filter ─────────────────────────────────────────────────

stream values_op(const values_node& n, env& e, const row_ref* outer)
{
    evaluator ev;
    batch out;
    for (;;)
    {
        shape(out, n.out);
        for (const auto& row : n.rows)
        {
            for (size_t c = 0; c < row.size(); ++c)
            {
                datum d{};
                bool null = false;
                SQL_TRY_EVAL(run_scalar(row[c], outer, e, ev, d, null));
                out.cols[c].set_null(out.rows, null);
                if (!null)
                    copy_value(out.cols[c].type, d, out.values, out.cols[c].values[out.rows]);
            }
            if (++out.rows == batch_rows)
            {
                co_yield &out;
                shape(out, n.out);
            }
        }
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

stream system_scan_op(const system_scan_node& n, env& e, const row_ref*)
{
    batch out;
    for (;;)
    {
        std::vector<std::vector<std::optional<std::string>>> rows;
        db_error err;
        if (e.cx.host)
        {
            e.host_wait->fired = false;
            e.host_wait->wake = nullptr;
            const auto a = e.cx.host->system_ready(n.relation, err, [slot = e.host_wait] {
                if (slot->wake)
                    std::exchange(slot->wake, nullptr)();
                else
                    slot->fired = true;
            });
            if (a == session_host::answer::wait)
            {
                co_await wait_awaiter{e, e.host_arm()};
                continue;
            }
            if (a == session_host::answer::error)
            {
                e.fail(err);
                SQL_FAIL();
            }
        }
        if (!e.cx.host || !e.cx.host->system_rows(n.relation, rows, err))
        {
            e.fail(err.sqlstate.empty() ? db_error{"0A000", "the system catalogs are not kept here"} : err);
            SQL_FAIL();
        }
        shape(out, n.out);
        for (const auto& row : rows)
        {
            const uint16_t r = out.rows;
            for (size_t c = 0; c < n.out.size(); ++c)
            {
                const bool null = c >= row.size() || !row[c];
                out.cols[c].set_null(r, null);
                if (!null && !from_text(n.out[c], *row[c], out.values, out.cols[c].values[r], err, e.cx.tz))
                {
                    e.fail(err);
                    SQL_FAIL();
                }
            }
            ++out.rows;
            if (out.rows == batch_rows)
            {
                co_yield &out;
                shape(out, n.out);
            }
        }
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

stream project_op(const project_node& n, env& e, const row_ref* outer)
{
    stream child = build(*n.children[0], e, outer);
    std::vector<evaluator> evs(n.exprs.size());
    batch out;
    for (;;)
    {
        for (;;)
        {
            const batch* in = co_await child.next();
            if (e.failed())
                SQL_FAIL();
            if (!in)
                break;
            shape(out, n.out);
            out.rows = in->rows;
            for (size_t c = 0; c < n.exprs.size(); ++c)
            {
                const program& p = n.exprs[c];
                if (const column* bare = bare_column(p, in))
                {
                    const column& src = *bare;
                    std::copy(src.values, src.values + in->rows, out.cols[c].values);
                    std::copy(std::begin(src.nulls), std::end(src.nulls), out.cols[c].nulls);
                    continue;
                }
                SQL_TRY_EVAL(run_program(p, in, in->rows, outer, e, evs[c]));
                const column& r = evs[c].regs[p.result];
                for (uint16_t i = 0; i < in->rows; ++i)
                {
                    out.cols[c].set_null(i, r.null(i));
                    if (!r.null(i))
                        copy_value(out.cols[c].type, r.values[i], out.values, out.cols[c].values[i]);
                }
            }
            co_yield &out;
        }
        co_yield nullptr;
    }
}

stream filter_op(const filter_node& n, env& e, const row_ref* outer)
{
    stream child = build(*n.children[0], e, outer);
    evaluator ev;
    batch out;
    for (;;)
    {
        for (;;)
        {
            const batch* in = co_await child.next();
            if (e.failed())
                SQL_FAIL();
            if (!in)
                break;
            SQL_TRY_EVAL(run_program(n.predicate, in, in->rows, outer, e, ev));
            const column& keep = ev.regs[n.predicate.result];
            out.reset(in->cols.size());
            for (size_t c = 0; c < in->cols.size(); ++c)
                out.cols[c].type = in->cols[c].type;
            for (uint16_t r = 0; r < in->rows; ++r)
                if (!keep.null(r) && keep.values[r].b)
                {
                    for (size_t c = 0; c < in->cols.size(); ++c)
                    {
                        out.cols[c].values[out.rows] = in->cols[c].values[r];
                        out.cols[c].set_null(out.rows, in->cols[c].null(r));
                    }
                    ++out.rows;
                }
            n.removed += in->rows - out.rows;
            if (out.rows)
                co_yield &out;
        }
        co_yield nullptr;
    }
}

// ── buffered rows ───────────────────────────────────────────────────────────

// Rows of one width side by side in one array, rows[i] the i-th as a span: no allocation per row.  A span is
// good until the next row is added.
template <class T>
struct flat_rows
{
    size_t width{0}, count{0};
    std::vector<T> cells;
    size_t size() const { return count; }
    bool empty() const { return count == 0; }
    std::span<T> operator[](size_t i) { return {cells.data() + i * width, width}; }
    std::span<const T> operator[](size_t i) const { return {cells.data() + i * width, width}; }
    std::span<const T> front() const { return (*this)[0]; }
    // A new row of `w` value-made cells; every row of a buffer has the first one's width.
    std::span<T> add(size_t w)
    {
        if (count == 0)
            width = w;
        cells.resize(cells.size() + width);
        return (*this)[count++];
    }
    void push_back(std::span<const T> r)
    {
        const std::span<T> d = add(r.size());
        std::copy_n(r.begin(), std::min(r.size(), d.size()), d.begin());
    }
    void clear()
    {
        cells.clear();
        count = 0;
    }
};

using null_flags = std::span<const uint8_t>;

// Rows kept past their batch: each value copied into the buffer's own arena.
struct row_buffer
{
    std::vector<type_ref> types;
    flat_rows<datum> rows;
    flat_rows<uint8_t> nulls;
    arena a;
    void add(const batch& b, uint16_t r)
    {
        const std::span<datum> v = rows.add(b.cols.size());
        const std::span<uint8_t> n = nulls.add(b.cols.size());
        for (size_t c = 0; c < b.cols.size(); ++c)
        {
            n[c] = b.cols[c].null(r);
            if (!n[c])
                copy_value(b.cols[c].type, b.cols[c].values[r], a, v[c]);
        }
    }
    void put(size_t i, batch& out) const
    {
        const uint16_t r = out.rows++;
        const std::span<const datum> v = rows[i];
        const std::span<const uint8_t> n = nulls[i];
        for (size_t c = 0; c < out.cols.size() && c < v.size(); ++c)
        {
            out.cols[c].values[r] = v[c];
            out.cols[c].set_null(r, n[c]);
        }
    }
    void clear()
    {
        rows.clear();
        nulls.clear();
        a.clear();
    }
};

// A CTE's rows as far as its readers have pulled them, and its subplan to pull more from.
struct cte_rows
{
    row_buffer rows;
    stream child;
    bool done{false};
};

int compare_keys(const std::vector<sort_key>& keys, std::span<const datum> a, null_flags an, std::span<const datum> b,
                 null_flags bn)
{
    for (size_t k = 0; k < keys.size(); ++k)
    {
        const bool x = an[k], y = bn[k];
        int c = 0;
        if (x || y)
        {
            if (x == y)
                continue;
            // NULLs last ascending and first descending unless NULLS FIRST/LAST said otherwise.
            const bool nulls_first = keys[k].nulls_first;
            c = x ? (nulls_first ? -1 : 1) : (nulls_first ? 1 : -1);
            if (c)
                return c;
            continue;
        }
        c = compare(keys[k].expr.type, a[k], b[k]);
        if (keys[k].desc)
            c = -c;
        if (c)
            return c;
    }
    return 0;
}

// Sort keys of each buffered row, evaluated over its batch.
struct keyed
{
    flat_rows<datum> k;
    flat_rows<uint8_t> kn;
    arena a;
    void clear()
    {
        k.clear();
        kn.clear();
        a.clear();
    }
};

eval_status key_batch(const std::vector<sort_key>& keys, const batch& b, const row_ref* outer, env& e,
                      std::vector<evaluator>& evs, keyed& out)
{
    const size_t base = out.k.size();
    for (uint16_t i = 0; i < b.rows; ++i)
    {
        out.k.add(keys.size());
        out.kn.add(keys.size());
    }
    for (size_t j = 0; j < keys.size(); ++j)
    {
        const eval_status s = run_program(keys[j].expr, &b, b.rows, outer, e, evs[j]);
        if (s != eval_status::ok)
        {
            out.k.count = base;
            out.k.cells.resize(base * out.k.width);
            out.kn.count = base;
            out.kn.cells.resize(base * out.kn.width);
            return s;
        }
        const column& r = evs[j].regs[keys[j].expr.result];
        for (uint16_t i = 0; i < b.rows; ++i)
        {
            out.kn[base + i][j] = r.null(i);
            if (!r.null(i))
                copy_value(keys[j].expr.type, r.values[i], out.a, out.k[base + i][j]);
        }
    }
    return eval_status::ok;
}

// The bytes a buffer of rows takes, its values and their vectors.
size_t held(const row_buffer& b, const keyed& k)
{
    const size_t cols = b.rows.empty() ? 0 : b.rows.width + (k.k.empty() ? 0 : k.k.width);
    return b.a.bytes() + k.a.bytes() + b.rows.size() * (cols * 24 + 96);
}

void put_varint(std::string& out, uint64_t v)
{
    while (v >= 0x80)
    {
        out += static_cast<char>((v & 0x7f) | 0x80);
        v >>= 7;
    }
    out += static_cast<char>(v);
}

// A sorted run written to the spill file: where it starts and how many bytes it has.
struct sort_run
{
    uint64_t at{0}, bytes{0};
};

// The rows of a buffer in order, each its keys then its columns as a stored row behind its length, written as one run.
task<bool> write_run(spill_file& f, const std::vector<sort_key>& keys, const std::vector<type_ref>& cols,
                     row_buffer& buf, keyed& kk, std::vector<sort_run>& runs)
{
    std::vector<size_t> order(buf.rows.size());
    std::iota(order.begin(), order.end(), size_t{0});
    std::stable_sort(order.begin(), order.end(),
                     [&](size_t x, size_t y) { return compare_keys(keys, kk.k[x], kk.kn[x], kk.k[y], kk.kn[y]) < 0; });
    std::vector<type_ref> types;
    for (const sort_key& k : keys)
        types.push_back(k.expr.type);
    types.insert(types.end(), cols.begin(), cols.end());
    sort_run run;
    std::string chunk;
    bool first = true;
    const std::unique_ptr<bool[]> nb(new bool[types.size() + 1]);
    std::vector<datum> vals(types.size());
    for (const size_t i : order)
    {
        for (size_t c = 0; c < keys.size(); ++c)
        {
            vals[c] = kk.k[i][c];
            nb[c] = kk.kn[i][c];
        }
        for (size_t c = 0; c < cols.size(); ++c)
        {
            vals[keys.size() + c] = buf.rows[i][c];
            nb[keys.size() + c] = buf.nulls[i][c];
        }
        std::string row;
        encode_row(types, vals, std::span<const bool>(nb.get(), types.size()), row);
        put_varint(chunk, row.size());
        chunk += row;
        if (chunk.size() >= (1u << 20))
        {
            uint64_t at = 0;
            if (!co_await f.append(std::string_view(chunk), at))
                co_return false;
            if (first)
                run.at = at;
            first = false;
            chunk.clear();
        }
    }
    if (!chunk.empty() || first)
    {
        uint64_t at = 0;
        if (!co_await f.append(std::move(chunk), at))
            co_return false;
        if (first)
            run.at = at;
    }
    run.bytes = f.size() - run.at;
    runs.push_back(run);
    buf.clear();
    kk.clear();
    co_return true;
}

// One run read back in blocks, its current row decoded.
struct run_reader
{
    sort_run run;
    uint64_t read{0};          // bytes of the run fetched so far
    std::string block;
    size_t pos{0};
    std::vector<datum> vals;
    std::vector<uint8_t> nulls;
    arena a;
    bool has{false};
};

// The run's next row when its block holds the record whole: true with r.has, false when it is short of it or the
// record does not decode (`bad`, XX001 said).  No coroutine, so a run read row by row costs none per row.
bool next_buffered(env& e, run_reader& r, const std::vector<type_ref>& types, bool& bad)
{
    r.has = false;
    r.a.clear();
    bad = false;
    // A whole record in the block: its length, then its bytes.
    uint64_t len = 0;
    size_t p = r.pos;
    bool have_len = false;
    for (int shift = 0; shift < 64 && p < r.block.size(); shift += 7)
    {
        const auto b = static_cast<uint8_t>(r.block[p++]);
        len |= uint64_t{static_cast<uint8_t>(b & 0x7f)} << shift;
        if (!(b & 0x80))
        {
            have_len = true;
            break;
        }
    }
    if (!have_len || p + len > r.block.size())
        return false;
    std::vector<uint16_t> all(types.size());
    std::iota(all.begin(), all.end(), uint16_t{0});
    r.vals.assign(types.size(), datum{});
    const std::unique_ptr<bool[]> nb(new bool[types.size() + 1]);
    if (!decode_row(types, std::string_view(r.block).substr(p, len), all, r.a, r.vals,
                    std::span<bool>(nb.get(), types.size())))
    {
        e.fail("XX001", "a spilled row that does not decode");
        bad = true;
        return false;
    }
    r.nulls.assign(nb.get(), nb.get() + types.size());
    r.pos = p + len;
    r.has = true;
    return true;
}

// The run's next row, its next block read first when the one held ends inside it; r.has false at the run's end.
task<bool> advance(env& e, spill_file& f, run_reader& r, const std::vector<type_ref>& types)
{
    for (;;)
    {
        bool bad = false;
        if (next_buffered(e, r, types, bad))
            co_return true;
        if (bad)
            co_return false;
        if (r.read >= r.run.bytes)
            co_return true;   // the run is through
        // The rest of the block kept, the next part of the run behind it.
        std::string more;
        const uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(256u << 10, r.run.bytes - r.read));
        if (!co_await f.read(r.run.at + r.read, want, more))
            co_return false;
        if (more.empty())
            co_return true;
        r.read += more.size();
        r.block = r.block.substr(r.pos) + more;
        r.pos = 0;
    }
}

// A top-n's rows cut to the first `count` of the order, earlier rows first on ties; `worst` the last of them.
void keep_first(const sort_node& n, const std::vector<column>& cols, size_t count, row_buffer& buf, keyed& keys,
                std::vector<datum>& worst, std::vector<uint8_t>& worst_n, arena& worst_a)
{
    std::vector<size_t> order(buf.rows.size());
    std::iota(order.begin(), order.end(), size_t{0});
    const auto less = [&](size_t x, size_t y) {
        const int c = compare_keys(n.keys, keys.k[x], keys.kn[x], keys.k[y], keys.kn[y]);
        return c < 0 || (c == 0 && x < y);
    };
    std::nth_element(order.begin(), order.begin() + static_cast<ptrdiff_t>(count - 1), order.end(), less);
    const size_t last = order[count - 1];
    order.resize(count);
    std::sort(order.begin(), order.end());
    row_buffer nb;
    nb.types = buf.types;
    keyed nk;
    for (const size_t i : order)
    {
        const std::span<datum> v = nb.rows.add(buf.rows.width);
        for (size_t c = 0; c < v.size(); ++c)
            if (!buf.nulls[i][c])
                copy_value(cols[c].type, buf.rows[i][c], nb.a, v[c]);
        nb.nulls.push_back(buf.nulls[i]);
        const std::span<datum> k = nk.k.add(n.keys.size());
        for (size_t j = 0; j < k.size(); ++j)
            if (!keys.kn[i][j])
                copy_value(n.keys[j].expr.type, keys.k[i][j], nk.a, k[j]);
        nk.kn.push_back(keys.kn[i]);
    }
    worst_a.clear();
    worst.assign(n.keys.size(), datum{});
    worst_n.assign(keys.kn[last].begin(), keys.kn[last].end());
    for (size_t j = 0; j < worst.size(); ++j)
        if (!worst_n[j])
            copy_value(n.keys[j].expr.type, keys.k[last][j], worst_a, worst[j]);
    buf = std::move(nb);
    keys = std::move(nk);
}

stream sort_op(const sort_node& n, env& e, const row_ref* outer)
{
    stream child = build(*n.children[0], e, outer);
    std::vector<evaluator> evs(n.keys.size());
    evaluator cev;
    batch out;
    std::vector<type_ref> spill_types;
    for (const sort_key& k : n.keys)
        spill_types.push_back(k.expr.type);
    spill_types.insert(spill_types.end(), n.out.begin(), n.out.end());
    std::vector<datum> worst;
    std::vector<uint8_t> worst_n;
    // A top-n whose first key is a column of the scan below, through projections of columns, hands that scan its last
    // kept row.
    const node* below = n.children[0].get();
    uint32_t key_col = UINT32_MAX;
    if (n.count && !n.keys.empty() && n.keys[0].expr.code.size() == 1 && n.keys[0].expr.code[0].op == opcode::column &&
        n.keys[0].expr.code[0].a == n.keys[0].expr.result)
        key_col = n.keys[0].expr.code[0].b;
    while (key_col != UINT32_MAX && below->kind == node_kind::project)
    {
        const auto& pr = static_cast<const project_node&>(*below);
        // A volatile column (nextval) is computed for each row the scan hands up, so no row may stay below.
        const bool volatile_ = std::any_of(pr.exprs.begin(), pr.exprs.end(), [](const program& p) { return p.volatile_; });
        const program* x = key_col < pr.exprs.size() && !volatile_ ? &pr.exprs[key_col] : nullptr;
        key_col = x && x->code.size() == 1 && x->code[0].op == opcode::column && x->result == x->code[0].a ? x->code[0].b
                                                                                                          : UINT32_MAX;
        below = below->children[0].get();
    }
    if (key_col != UINT32_MAX && key_col < UINT16_MAX && below->kind == node_kind::scan)
    {
        const env::scan_bound b{below, &n.keys, static_cast<uint16_t>(key_col), &worst, &worst_n};
        auto it = std::find_if(e.bounds.begin(), e.bounds.end(), [&](const env::scan_bound& x) { return x.scan == b.scan; });
        if (it == e.bounds.end())
            e.bounds.push_back(b);
        else
            *it = b;
    }
    for (;;)
    {
        row_buffer buf;
        keyed keys;
        std::unique_ptr<spill_file> file;
        std::vector<sort_run> runs;
        keyed kb;
        worst.clear();
        worst_n.clear();
        arena worst_a;
        size_t peak = 0;
        int64_t limit = -1;
        if (n.count)
        {
            datum d{};
            bool null = false;
            SQL_TRY_EVAL(run_scalar(*n.count, outer, e, cev, d, null));
            limit = null ? -1 : (n.count->type.oid == types::int4 ? d.i32 : d.i64);
            // A negative or NULL OFFSET keeps nothing more; the limit above refuses the negative one.
            if (n.offset && limit >= 0)
            {
                SQL_TRY_EVAL(run_scalar(*n.offset, outer, e, cev, d, null));
                const int64_t skip = null ? 0 : (n.offset->type.oid == types::int4 ? d.i32 : d.i64);
                if (skip > 0)
                    limit = skip > std::numeric_limits<int64_t>::max() - limit ? -1 : limit + skip;
            }
        }
        for (;;)
        {
            const batch* in = co_await child.next();
            if (e.failed())
                SQL_FAIL();
            if (!in)
                break;
            if (limit == 0)
                continue;
            if (limit < 0 || worst.empty())
            {
                SQL_TRY_EVAL(key_batch(n.keys, *in, outer, e, evs, keys));
                for (uint16_t r = 0; r < in->rows; ++r)
                    buf.add(*in, r);
            }
            else
            {
                // A top-n holds at most twice its count, and a row not before the worst one kept is not taken at all.
                kb.clear();
                SQL_TRY_EVAL(key_batch(n.keys, *in, outer, e, evs, kb));
                for (uint16_t r = 0; r < in->rows; ++r)
                {
                    if (!worst.empty() && compare_keys(n.keys, kb.k[r], kb.kn[r], worst, worst_n) >= 0)
                        continue;
                    buf.add(*in, r);
                    const std::span<datum> k = keys.k.add(n.keys.size());
                    for (size_t j = 0; j < n.keys.size(); ++j)
                        if (!kb.kn[r][j])
                            copy_value(n.keys[j].expr.type, kb.k[r][j], keys.a, k[j]);
                    keys.kn.push_back(kb.kn[r]);
                }
            }
            peak = std::max(peak, held(buf, keys));
            if (limit > 0 && buf.rows.size() >= 2 * static_cast<size_t>(limit) + batch_rows)
                keep_first(n, in->cols, static_cast<size_t>(limit), buf, keys, worst, worst_n, worst_a);
            // Past work_mem the rows so far go to a sorted run of the spill file (a top-n keeps only its first rows).
            if (limit < 0 && e.opt.work_mem && held(buf, keys) > e.opt.work_mem)
            {
                if (!file)
                    file = std::make_unique<spill_file>(e);
                if (!co_await write_run(*file, n.keys, n.out, buf, keys, runs))
                    SQL_FAIL();
            }
        }
        shape(out, n.out);
        n.used = !runs.empty() ? sort_node::method::external_merge
                 : worst.empty() ? sort_node::method::quicksort : sort_node::method::top_n;
        n.space_kb = (!runs.empty() ? file->size() + 1023 : peak + 1023) / 1024;
        if (runs.empty())
        {
            std::vector<size_t> order(buf.rows.size());
            std::iota(order.begin(), order.end(), size_t{0});
            const auto less = [&](size_t x, size_t y) { return compare_keys(n.keys, keys.k[x], keys.kn[x], keys.k[y], keys.kn[y]) < 0; };
            if (limit >= 0 && static_cast<size_t>(limit) < order.size())
            {
                // Earlier rows win ties at the cut, as keep_first lets them win.
                std::partial_sort(order.begin(), order.begin() + limit, order.end(), [&](size_t x, size_t y) {
                    const int c = compare_keys(n.keys, keys.k[x], keys.kn[x], keys.k[y], keys.kn[y]);
                    return c < 0 || (c == 0 && x < y);
                });
                order.resize(static_cast<size_t>(limit));
            }
            else
                std::stable_sort(order.begin(), order.end(), less);
            for (const size_t i : order)
            {
                buf.put(i, out);
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
        }
        else
        {
            // The rest as a last run, then the runs merged: the least head of all, the earlier run on ties.
            if (!buf.rows.empty() && !co_await write_run(*file, n.keys, n.out, buf, keys, runs))
                SQL_FAIL();
            std::vector<std::unique_ptr<run_reader>> readers;
            for (const sort_run& r : runs)
            {
                auto rd = std::make_unique<run_reader>();
                rd->run = r;
                if (bool bad = false; !next_buffered(e, *rd, spill_types, bad))
                {
                    if (bad)
                        SQL_FAIL();
                    if (!co_await advance(e, *file, *rd, spill_types))
                        SQL_FAIL();
                }
                readers.push_back(std::move(rd));
            }
            const size_t nk = n.keys.size();
            const auto key_less = [&](const run_reader& x, const run_reader& y) {
                return compare_keys(n.keys, std::span<const datum>(x.vals).first(nk), null_flags(x.nulls).first(nk),
                                    std::span<const datum>(y.vals).first(nk), null_flags(y.nulls).first(nk)) < 0;
            };
            for (;;)
            {
                run_reader* best = nullptr;
                for (auto& rd : readers)
                    if (rd->has && (!best || key_less(*rd, *best)))
                        best = rd.get();
                if (!best)
                    break;
                const uint16_t o = out.rows++;
                for (size_t c = 0; c < n.out.size(); ++c)
                {
                    const bool null = best->nulls[nk + c];
                    out.cols[c].set_null(o, null);
                    if (!null)
                        copy_value(out.cols[c].type, best->vals[nk + c], out.values, out.cols[c].values[o]);
                }
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
                if (bool bad = false; !next_buffered(e, *best, spill_types, bad))
                {
                    if (bad)
                        SQL_FAIL();
                    if (!co_await advance(e, *file, *best, spill_types))
                        SQL_FAIL();
                }
            }
        }
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

stream limit_op(const limit_node& n, env& e, const row_ref* outer)
{
    stream child = build(*n.children[0], e, outer);
    evaluator ev;
    std::vector<evaluator> tev(n.ties_on.size());
    batch out;
    for (;;)
    {
        int64_t count = -1, offset = 0;
        if (n.count)
        {
            datum d{};
            bool null = false;
            SQL_TRY_EVAL(run_scalar(*n.count, outer, e, ev, d, null));
            if (!null)
            {
                count = n.count->type.oid == types::int4 ? d.i32 : d.i64;
                if (count < 0)
                {
                    e.fail("2201W", "LIMIT must not be negative");
                    SQL_FAIL();
                }
            }
        }
        if (n.offset)
        {
            datum d{};
            bool null = false;
            SQL_TRY_EVAL(run_scalar(*n.offset, outer, e, ev, d, null));
            if (!null)
            {
                offset = n.offset->type.oid == types::int4 ? d.i32 : d.i64;
                if (offset < 0)
                {
                    e.fail("2201X", "OFFSET must not be negative");
                    SQL_FAIL();
                }
            }
        }
        int64_t seen = 0, given = 0;
        bool tied_tail = false;
        keyed last;
        for (;;)
        {
            if (count >= 0 && given >= count && !n.with_ties)
                break;
            const batch* in = co_await child.next();
            if (e.failed())
                SQL_FAIL();
            if (!in)
                break;
            keyed kk;
            if (n.with_ties)
                SQL_TRY_EVAL(key_batch(n.ties_on, *in, outer, e, tev, kk));
            shape(out, [&] {
                std::vector<type_ref> t;
                for (const column& c : in->cols)
                    t.push_back(c.type);
                return t;
            }());
            bool stop = false;
            for (uint16_t r = 0; r < in->rows; ++r)
            {
                if (seen++ < offset)
                    continue;
                if (count >= 0 && given >= count)
                {
                    // WITH TIES: the rows equal to the last one on the order go along.
                    if (!n.with_ties || last.k.empty() ||
                        compare_keys(n.ties_on, kk.k[r], kk.kn[r], last.k[0], last.kn[0]) != 0)
                    {
                        stop = true;
                        break;
                    }
                    tied_tail = true;
                }
                for (size_t c = 0; c < in->cols.size(); ++c)
                {
                    out.cols[c].values[out.rows] = in->cols[c].values[r];
                    out.cols[c].set_null(out.rows, in->cols[c].null(r));
                }
                ++out.rows;
                ++given;
                if (n.with_ties && count >= 0 && given == count)
                {
                    last.k.clear();
                    last.kn.clear();
                    last.k.push_back(kk.k[r]);
                    last.kn.push_back(kk.kn[r]);
                    // The kept key's values live in kk's arena, which `last` takes over.
                    std::swap(last.a, kk.a);
                }
            }
            if (out.rows)
                co_yield &out;
            if (stop)
                break;
        }
        (void)tied_tail;
        co_yield nullptr;
    }
}

stream unique_op(const unique_node& n, env& e, const row_ref* outer)
{
    stream child = build(*n.children[0], e, outer);
    std::vector<evaluator> evs(n.on.size());
    batch out;
    for (;;)
    {
        keyed last;   // the key of the last row given, carried from one batch to the next
        for (;;)
        {
            const batch* in = co_await child.next();
            if (e.failed())
                SQL_FAIL();
            if (!in)
                break;
            keyed kk;
            SQL_TRY_EVAL(key_batch(n.on, *in, outer, e, evs, kk));
            shape(out, [&] {
                std::vector<type_ref> t;
                for (const column& c : in->cols)
                    t.push_back(c.type);
                return t;
            }());
            for (uint16_t r = 0; r < in->rows; ++r)
            {
                const bool same = r ? compare_keys(n.on, kk.k[r], kk.kn[r], kk.k[r - 1], kk.kn[r - 1]) == 0
                                    : !last.k.empty() && compare_keys(n.on, kk.k[0], kk.kn[0], last.k[0], last.kn[0]) == 0;
                if (same)
                    continue;
                for (size_t c = 0; c < in->cols.size(); ++c)
                {
                    out.cols[c].values[out.rows] = in->cols[c].values[r];
                    out.cols[c].set_null(out.rows, in->cols[c].null(r));
                }
                ++out.rows;
            }
            if (in->rows)
            {
                // The batch's last key lives in kk's arena, which `last` takes over.
                last.k.clear();
                last.kn.clear();
                last.k.push_back(kk.k[in->rows - 1]);
                last.kn.push_back(kk.kn[in->rows - 1]);
                std::swap(last.a, kk.a);
            }
            if (out.rows)
                co_yield &out;
        }
        co_yield nullptr;
    }
}

// ── aggregates ──────────────────────────────────────────────────────────────

// One aggregate's state, its bytes and numeric owned by the group.
// The groups of a pass by their key: an open-addressing table of hash tags and group numbers.  A key of integer kinds
// only (at most two) is compared as its values, any other as its encoding, which is GROUP BY's equality.
class group_index
{
public:
    static constexpr uint32_t none = UINT32_MAX;
    struct ikey
    {
        uint64_t w[2]{};
        uint32_t nulls{0};
        bool operator==(const ikey&) const = default;
    };

    void setup(std::span<const type_ref> ktypes)
    {
        m_ints = !ktypes.empty() && ktypes.size() <= 2;
        m_rep.clear();
        for (const type_ref& t : ktypes)
        {
            const type_info* ti = type_of(t.oid);
            const phys r = ti ? ti->rep : phys::bytes;
            m_rep.push_back(r);
            if (r != phys::boolean && r != phys::int16 && r != phys::int32 && r != phys::int64)
                m_ints = false;
        }
        const nh_key& k = process_nh_key();
        m_s0 = k.k[0];
        m_s1 = k.k[1];
    }
    bool ints() const { return m_ints; }
    // Key k's value of an integer kind as one word.
    uint64_t word(size_t k, const datum& v) const
    {
        switch (m_rep[k])
        {
        case phys::boolean: return v.b ? 1 : 0;
        case phys::int16: return static_cast<uint64_t>(static_cast<int64_t>(v.i16));
        case phys::int32: return static_cast<uint64_t>(static_cast<int64_t>(v.i32));
        default: return static_cast<uint64_t>(v.i64);
        }
    }
    uint64_t hash(const ikey& k) const
    {
        return nh_detail::fmix(nh_detail::fmix(k.w[0] ^ m_s0) ^ k.w[1] ^ (uint64_t{k.nulls} << 60) ^ m_s1);
    }
    static uint64_t hash(std::string_view b) { return nh_hash(b); }
    uint32_t find(uint64_t h, const ikey& k) const
    {
        return probe(h, [&](uint32_t g) { return m_ikeys[g] == k; });
    }
    uint32_t find(uint64_t h, std::string_view b) const
    {
        return probe(h, [&](uint32_t g) { return m_bkeys[g] == b; });
    }
    // Group `gid`, the next number, under its key; a byte key views memory that outlives the pass.
    void add(uint64_t h, const ikey& k)
    {
        m_ikeys.push_back(k);
        put(h);
    }
    void add(uint64_t h, std::string_view b)
    {
        m_bkeys.push_back(b);
        put(h);
    }
    void clear()
    {
        m_hashes.clear();
        m_ikeys.clear();
        m_bkeys.clear();
        std::fill(m_slots.begin(), m_slots.end(), 0);
    }

private:
    template <class Eq>
    uint32_t probe(uint64_t h, const Eq& eq) const
    {
        if (m_slots.empty())
            return none;
        const auto tag = static_cast<uint32_t>(h >> 32);
        for (size_t i = h & m_mask;; i = (i + 1) & m_mask)
        {
            const uint64_t s = m_slots[i];
            if (!s)
                return none;
            if (static_cast<uint32_t>(s >> 32) == tag && eq(static_cast<uint32_t>(s) - 1))
                return static_cast<uint32_t>(s) - 1;
        }
    }
    void put(uint64_t h)
    {
        m_hashes.push_back(h);
        if (m_hashes.size() * 2 > m_slots.size())
        {
            // Half full at most: twice the room, every group placed again.
            m_slots.assign(std::max<size_t>(64, m_slots.size() * 2), 0);
            m_mask = m_slots.size() - 1;
            for (size_t g = 0; g < m_hashes.size(); ++g)
                place(m_hashes[g], static_cast<uint32_t>(g));
        }
        else
            place(h, static_cast<uint32_t>(m_hashes.size() - 1));
    }
    void place(uint64_t h, uint32_t g)
    {
        size_t i = h & m_mask;
        while (m_slots[i])
            i = (i + 1) & m_mask;
        m_slots[i] = (h >> 32 << 32) | (uint64_t{g} + 1);
    }

    bool m_ints{false};
    std::vector<phys> m_rep;
    uint64_t m_s0{0}, m_s1{0};
    std::vector<uint64_t> m_slots;   // a slot: the hash's top 32 bits, then the group number + 1; 0 is empty
    size_t m_mask{0};
    std::vector<uint64_t> m_hashes;   // per group
    std::vector<ikey> m_ikeys;
    std::vector<std::string_view> m_bkeys;
};

struct agg_state
{
    datum v{};
    bool null{true};
    // Where a state of bytes or a numeric keeps its value, made for such a state only: an integer state stays small.
    struct held_value
    {
        std::string bytes;
        numeric num;
    };
    std::unique_ptr<held_value> held;
    held_value& hold()
    {
        if (!held)
            held = std::make_unique<held_value>();
        return *held;
    }
    // DISTINCT's arguments already stepped, and ORDER BY's arguments stepped at the end: made for a call that has
    // either, so a plain aggregate's state stays small.
    struct extra
    {
        group_index seen;   // DISTINCT's argument lists so far, set up at the first
        bool seen_ready{false};
        std::vector<type_ref> seen_types;
        arena seen_bytes;
        std::string buf;
        row_buffer ordered;
    };
    std::unique_ptr<extra> more;
    extra& kept()
    {
        if (!more)
            more = std::make_unique<extra>();
        return *more;
    }
};

struct group
{
    std::vector<datum> keys;
    std::vector<bool> key_nulls;
    std::vector<agg_state> aggs;
};

void keep_state(const type_ref& t, agg_state& s, const datum& v, bool null)
{
    s.null = null;
    if (null)
        return;
    // count's, sum's and avg's usual states are held in the datum itself: no look at the type per row.
    if (t.oid == types::int8 || t.oid == types::int4 || t.oid == types::float8 || t.oid == types::bool_)
    {
        s.v = v;
        return;
    }
    const type_info* i = type_of(t.oid);
    const phys rep = i ? i->rep : phys::bytes;
    if (rep == phys::bytes)
    {
        // A step that appended in place (agg_target) left the state where it is.
        std::string& b = s.hold().bytes;
        if (v.s.p != b.data() || v.s.n != b.size())
            b.assign(v.s.p, v.s.n);
        s.v.s = bytes_view{b.data(), static_cast<uint32_t>(b.size())};
    }
    else if (rep == phys::numeric)
    {
        numeric& num = s.hold().num;
        num = *v.num;
        s.v.num = &num;
    }
    else
        s.v = v;
}

bool step_agg(const agg_call& c, agg_state& s, std::span<const datum> args, std::span<const bool> nulls,
              std::span<const type_oid> types, eval_context& cx, db_error& err)
{
    const agg_info* ai = c.func->agg;
    if (c.func->strict && std::any_of(nulls.begin(), nulls.end(), [](bool b) { return b; }))
        return true;
    if (!ai || !ai->step)
    {
        err = db_error{"0A000", "aggregate " + std::string(c.func->name) + " is not supported here"};
        return false;
    }
    socketley::small_vector<datum, 8> av{s.v};
    av.insert(av.end(), args.begin(), args.end());
    socketley::small_vector<bool, 8> nb{s.null};
    nb.insert(nb.end(), nulls.begin(), nulls.end());
    datum out{};
    bool out_null = false;
    cx.types = types;
    cx.agg_state = s.held ? &s.held->bytes : nullptr;
    cx.coll = c.args.empty() ? 0 : c.args[0].type.coll;
    const bool ok = ai->step(cx, std::span<const datum>(av.data(), av.size()), std::span<const bool>(nb.data(), nb.size()),
                             out, out_null, err);
    cx.agg_state = nullptr;
    if (!ok)
        return false;
    keep_state(ai->state, s, out, out_null);
    return true;
}

void init_state(const agg_call& c, agg_state& s)
{
    const agg_info* ai = c.func->agg;
    s = agg_state{};
    if (ai && !ai->init_null)
    {
        s.null = false;
        // Every byte: datum{} zeroes only the union's first member, a bool, and count reads its state as i64.
        std::memset(&s.v, 0, sizeof s.v);
    }
}

bool final_agg(const agg_call& c, agg_state& s, eval_context& cx, std::span<const type_oid> types, datum& out,
               bool& null, db_error& err)
{
    const agg_info* ai = c.func->agg;
    if (s.null)
        return null = true, true;
    if (!ai->final)
    {
        out = s.v;
        null = false;
        return true;
    }
    const bool nb[1] = {false};
    cx.types = types;
    null = false;
    return ai->final(cx, std::span<const datum>(&s.v, 1), std::span<const bool>(nb, 1), out, null, err);
}

// A state of an exact inline step taken into another of the same call, as stepping both states' rows into it would.
bool combine_fast(agg_fast f, agg_state& into, const agg_state& from)
{
    if (from.null)
        return true;
    if (into.null)
    {
        into.v = from.v;
        into.null = false;
        return true;
    }
    switch (f)
    {
    case agg_fast::count_star:
    case agg_fast::count_any:
    case agg_fast::sum_i16:
    case agg_fast::sum_i32:
        return !__builtin_add_overflow(into.v.i64, from.v.i64, &into.v.i64);
    case agg_fast::min_i16: if (from.v.i16 < into.v.i16) into.v = from.v; return true;
    case agg_fast::min_i32: if (from.v.i32 < into.v.i32) into.v = from.v; return true;
    case agg_fast::min_i64: if (from.v.i64 < into.v.i64) into.v = from.v; return true;
    case agg_fast::max_i16: if (from.v.i16 > into.v.i16) into.v = from.v; return true;
    case agg_fast::max_i32: if (from.v.i32 > into.v.i32) into.v = from.v; return true;
    case agg_fast::max_i64: if (from.v.i64 > into.v.i64) into.v = from.v; return true;
    default: return false;
    }
}

// The grouping set whose groups the others are made from, or SIZE_MAX: it holds every set's keys and each call's
// state combines exactly (a float sum would round in another order than Postgres' row by row).
size_t derive_set(const aggregate_node& n)
{
    if (n.kind != node_kind::hash_agg || n.grouping_sets.size() < 2)
        return SIZE_MAX;
    for (const agg_call& c : n.aggs)
    {
        const agg_fast f = c.func && c.func->agg ? c.func->agg->fast : agg_fast::none;
        if (c.distinct || !c.order.empty() || f == agg_fast::none || f == agg_fast::sum_f32 || f == agg_fast::sum_f64)
            return SIZE_MAX;
    }
    for (size_t s = 0; s < n.grouping_sets.size(); ++s)
    {
        const auto& big = n.grouping_sets[s];
        const bool holds = !big.empty() && std::all_of(n.grouping_sets.begin(), n.grouping_sets.end(), [&](const auto& o) {
            return std::all_of(o.begin(), o.end(), [&](uint16_t k) { return std::find(big.begin(), big.end(), k) != big.end(); });
        });
        if (holds)
            return s;
    }
    return SIZE_MAX;
}

// One row's input to the aggregates: its group key and each call's arguments, evaluated, and whether the call's
// FILTER left the row out.
struct agg_input
{
    std::vector<datum> keys;
    std::vector<bool> key_nulls;
    std::vector<std::vector<datum>> args;   // each call's arguments, then its ORDER BY keys
    std::vector<std::vector<bool>> arg_nulls;
    std::vector<bool> skip;
};

// The groups of one pass over the input (the child's rows, or a spilled partition's).
struct agg_pass
{
    std::deque<group> groups;
    group_index index;
    arena key_arena;
    size_t state_bytes{0};
    // One integer key's groups by the key's distance from `dense_lo`, for keys within dense_n of the first one; its
    // fixed 64 KB stay outside work_mem, as Postgres' bucket array does.
    static constexpr uint64_t dense_n = 16384;
    std::vector<uint32_t> dense;
    uint64_t dense_lo{0};
    size_t bytes(size_t per_group) const { return key_arena.bytes() + state_bytes + groups.size() * per_group; }
};

// A call's step for one row of its group: DISTINCT's check, ORDER BY's keeping, else the step itself.
bool feed(const agg_call& c, agg_state& s, const std::vector<datum>& av, const std::vector<bool>& an,
          std::span<const type_oid> types, eval_context& cx, size_t& state_bytes, db_error& err)
{
    if (c.distinct)
    {
        // The argument list's equality is the key encoding's, as GROUP BY's.
        agg_state::extra& x = s.kept();
        if (!x.seen_ready)
        {
            for (const program& p : c.args)
                x.seen_types.push_back(equality_type(p.type));
            x.seen.setup(x.seen_types);
            x.seen_ready = true;
        }
        if (x.seen.ints())
        {
            group_index::ikey k;
            for (size_t j = 0; j < c.args.size(); ++j)
            {
                if (an[j])
                    k.nulls |= 1u << j;
                else
                    k.w[j] = x.seen.word(j, av[j]);
            }
            const uint64_t h = x.seen.hash(k);
            if (x.seen.find(h, k) != group_index::none)
                return true;
            x.seen.add(h, k);
            state_bytes += sizeof(k) + 16;
        }
        else
        {
            encode_values_to(x.seen_types, std::span<const datum>(av.data(), c.args.size()), an, x.buf);
            const uint64_t h = group_index::hash(x.buf);
            if (x.seen.find(h, x.buf) != group_index::none)
                return true;
            x.seen.add(h, x.seen_bytes.copy(x.buf).view());
            state_bytes += x.buf.size() + 32;
        }
    }
    if (!c.order.empty())
    {
        // The arguments and the order keys kept together, sorted and stepped when the group is whole.
        const size_t width = c.args.size() + c.order.size();
        batch one;
        one.reset(width);
        for (size_t j = 0; j < width; ++j)
        {
            one.cols[j].type = j < c.args.size() ? c.args[j].type : c.order[j - c.args.size()].type;
            one.cols[j].values[0] = av[j];
            one.cols[j].set_null(0, an[j]);
        }
        one.rows = 1;
        row_buffer& ordered = s.kept().ordered;
        const size_t before = ordered.a.bytes();
        ordered.add(one, 0);
        state_bytes += ordered.a.bytes() - before + width * 24 + 64;
        return true;
    }
    socketley::small_vector<bool, 8> nb(an.size());
    for (size_t j = 0; j < an.size(); ++j)
        nb[j] = an[j];
    const bool had = s.held != nullptr;
    const size_t before = had ? s.held->bytes.size() : 0;
    if (!step_agg(c, s, av, std::span<const bool>(nb.data(), nb.size()), types, cx, err))
        return false;
    if (s.held)
        state_bytes += (had ? 0 : sizeof(agg_state::held_value)) + (s.held->bytes.size() > before ? s.held->bytes.size() - before : 0);
    return true;
}

// A group's row: its keys, then each call's result (ORDER BY's kept arguments stepped in their order first).
eval_status finish_group(const aggregate_node& n, group& g, const std::vector<std::vector<type_oid>>& arg_types,
                         env& e, batch& out)
{
    eval_context cx = e.cx;
    arena step_arena;
    cx.out = &step_arena;
    db_error err;
    for (size_t a = 0; a < n.aggs.size(); ++a)
    {
        const agg_call& c = n.aggs[a];
        if (c.order.empty())
            continue;
        agg_state& s = g.aggs[a];
        std::vector<sort_key> sk;
        for (size_t j = 0; j < c.order.size(); ++j)
            sk.push_back(sort_key{c.order[j], j < c.order_desc.size() && c.order_desc[j],
                                  j < c.order_nulls_first.size() && c.order_nulls_first[j]});
        const row_buffer& ordered = s.kept().ordered;
        std::vector<size_t> order(ordered.rows.size());
        std::iota(order.begin(), order.end(), size_t{0});
        const size_t na = c.args.size();
        std::stable_sort(order.begin(), order.end(), [&](size_t x, size_t y) {
            return compare_keys(sk, ordered.rows[x].subspan(na), ordered.nulls[x].subspan(na), ordered.rows[y].subspan(na),
                                ordered.nulls[y].subspan(na)) < 0;
        });
        for (const size_t i : order)
        {
            const std::unique_ptr<bool[]> nb(new bool[c.args.size() + 1]);
            for (size_t j = 0; j < c.args.size(); ++j)
                nb[j] = ordered.nulls[i][j];
            if (!step_agg(c, s, std::span<const datum>(ordered.rows[i]).first(c.args.size()),
                          std::span<const bool>(nb.get(), c.args.size()), arg_types[a], cx, err))
            {
                e.fail(err);
                return eval_status::error;
            }
            step_arena.clear();
        }
    }
    const uint16_t r = out.rows;
    for (size_t k = 0; k < g.keys.size(); ++k)
    {
        out.cols[k].set_null(r, g.key_nulls[k]);
        if (!g.key_nulls[k])
            copy_value(out.cols[k].type, g.keys[k], out.values, out.cols[k].values[r]);
    }
    for (size_t a = 0; a < n.aggs.size(); ++a)
    {
        datum v{};
        bool null = false;
        eval_context fx = e.cx;
        fx.out = &out.values;
        if (!final_agg(n.aggs[a], g.aggs[a], fx, arg_types[a], v, null, err))
        {
            e.fail(err);
            return eval_status::error;
        }
        column& c = out.cols[g.keys.size() + a];
        c.set_null(r, null);
        if (!null)
            copy_value(c.type, v, out.values, c.values[r]);
    }
    ++out.rows;
    return eval_status::ok;
}

// A partition of rows a hash aggregate spilled, to be aggregated in a pass of its own.
struct agg_partition
{
    std::unique_ptr<spill_file> file;
    std::string chunk;   // what is not written yet
    int depth{0};
};

constexpr size_t agg_partitions = 32;
// A partition pass's table that one core's L2 holds, and what all partitions' unwritten chunks may hold together.
constexpr uint64_t flat_l2_table = 256 << 10, flat_chunks_bytes = 16 << 20;


// A GROUP BY of up to four integer keys whose calls all step inline: a group is a row of words in one open-addressed
// table, its states beside its key, and a row spilled past hash_mem is a row of words too.
bool flat_agg_fits(const aggregate_node& n)
{
    if (n.kind != node_kind::hash_agg || n.keys.empty() || n.keys.size() > 4 || n.aggs.size() > 16)
        return false;
    // Grouping sets only where one set holds every key and the others are made from its groups.
    if (!n.grouping_sets.empty())
    {
        const size_t f = derive_set(n);
        if (f == SIZE_MAX)
            return false;
        uint64_t held = 0;
        for (const uint16_t k : n.grouping_sets[f])
            held |= uint64_t{1} << k;
        if (held != (uint64_t{1} << n.keys.size()) - 1)
            return false;
    }
    for (const program& k : n.keys)
    {
        const type_info* ti = type_of(k.type.oid);
        const phys r = ti ? ti->rep : phys::bytes;
        if (r != phys::boolean && r != phys::int16 && r != phys::int32 && r != phys::int64)
            return false;
    }
    return std::all_of(n.aggs.begin(), n.aggs.end(), [](const agg_call& c) {
        return c.func && c.func->agg && c.func->agg->fast != agg_fast::none && !c.distinct && c.order.empty() &&
               c.args.size() <= 1;
    });
}

namespace
{
// A value of an integer or float kind as the word a flat group keeps it in.
uint64_t flat_word(phys r, const datum& v)
{
    switch (r)
    {
    case phys::boolean: return v.b ? 1 : 0;
    case phys::int16: return static_cast<uint64_t>(static_cast<int64_t>(v.i16));
    case phys::int32: return static_cast<uint64_t>(static_cast<int64_t>(v.i32));
    case phys::float32: { uint32_t b = 0; std::memcpy(&b, &v.f32, 4); return b; }
    case phys::float64: { uint64_t b = 0; std::memcpy(&b, &v.f64, 8); return b; }
    default: return static_cast<uint64_t>(v.i64);
    }
}

datum flat_datum(phys r, uint64_t w)
{
    datum d{};
    switch (r)
    {
    case phys::boolean: d.b = w != 0; break;
    case phys::int16: d.i16 = static_cast<int16_t>(w); break;
    case phys::int32: d.i32 = static_cast<int32_t>(w); break;
    case phys::float32: { const auto b = static_cast<uint32_t>(w); std::memcpy(&d.f32, &b, 4); break; }
    case phys::float64: std::memcpy(&d.f64, &w, 8); break;
    default: d.i64 = static_cast<int64_t>(w); break;
    }
    return d;
}

// How a call's argument and state are held as words.
phys flat_arg(agg_fast f)
{
    switch (f)
    {
    case agg_fast::sum_i16: case agg_fast::min_i16: case agg_fast::max_i16: return phys::int16;
    case agg_fast::sum_i32: case agg_fast::min_i32: case agg_fast::max_i32: return phys::int32;
    case agg_fast::sum_f32: return phys::float32;
    case agg_fast::sum_f64: return phys::float64;
    default: return phys::int64;
    }
}

phys flat_state(agg_fast f)
{
    switch (f)
    {
    case agg_fast::min_i16: case agg_fast::max_i16: return phys::int16;
    case agg_fast::min_i32: case agg_fast::max_i32: return phys::int32;
    case agg_fast::sum_f32: return phys::float32;
    case agg_fast::sum_f64: return phys::float64;
    default: return phys::int64;
    }
}

// The bits of a flat group's word after its keys: key k NULL, call a's state set, the slot in use.
constexpr uint64_t flat_used = uint64_t{1} << 63;
constexpr uint64_t flat_set(size_t a) { return uint64_t{1} << (16 + a); }
// A spilled row's: argument a NULL, the row left out of call a by its FILTER.
constexpr uint64_t flat_arg_null(size_t a) { return uint64_t{1} << (16 + a); }
constexpr uint64_t flat_skip(size_t a) { return uint64_t{1} << (40 + a); }

// `w` words copied without a call: a grouping's records and states are a few words, and a call per row was a fifth of
// group1m's time.
[[gnu::always_inline]] inline void flat_copy(void* to, const void* from, size_t w)
{
    switch (w)
    {
    case 1: __builtin_memcpy(to, from, 8); return;
    case 2: __builtin_memcpy(to, from, 16); return;
    case 3: __builtin_memcpy(to, from, 24); return;
    case 4: __builtin_memcpy(to, from, 32); return;
    case 5: __builtin_memcpy(to, from, 40); return;
    case 6: __builtin_memcpy(to, from, 48); return;
    case 7: __builtin_memcpy(to, from, 56); return;
    case 8: __builtin_memcpy(to, from, 64); return;
    default: std::memcpy(to, from, w * 8);
    }
}

// A partition's next line of spilled rows, gathered where the cache keeps it and written out whole.
struct alignas(64) flat_line
{
    uint64_t w[8];
};

// A full line to its chunk past the caches: the partition's next row comes a fanout of rows later, its line gone by then.
[[gnu::always_inline]] inline void flat_stream(void* to, const flat_line& l)
{
#if defined(__x86_64__)
    const auto* s = reinterpret_cast<const __m128i*>(l.w);
    auto* d = static_cast<__m128i*>(to);
    _mm_stream_si128(d, _mm_load_si128(s));
    _mm_stream_si128(d + 1, _mm_load_si128(s + 1));
    _mm_stream_si128(d + 2, _mm_load_si128(s + 2));
    _mm_stream_si128(d + 3, _mm_load_si128(s + 3));
#else
    std::memcpy(to, l.w, 64);
#endif
}

// The streamed lines seen by whoever reads the chunk next, the kernel's copy on another core too.
inline void flat_fence()
{
#if defined(__x86_64__)
    _mm_sfence();
#endif
}

// Call a's step of one argument word into group g's state; false on a sum past bigint.
[[gnu::always_inline]] inline bool flat_step(agg_fast f, uint64_t* g, size_t nk, size_t a, uint64_t w, bool null)
{
    uint64_t& m = g[nk];
    uint64_t& v = g[nk + 1 + a];
    if (f == agg_fast::count_star)
        return ++v, true;
    if (null)
        return true;
    if (f == agg_fast::count_any)
        return ++v, true;
    if (!(m & flat_set(a)))
    {
        m |= flat_set(a);
        v = w;
        return true;
    }
    switch (f)
    {
    case agg_fast::sum_i16:
    case agg_fast::sum_i32:
    {
        int64_t s = static_cast<int64_t>(v);
        if (__builtin_add_overflow(s, static_cast<int64_t>(w), &s))
            return false;
        v = static_cast<uint64_t>(s);
        return true;
    }
    case agg_fast::sum_f32:
    {
        const float s = flat_datum(phys::float32, v).f32 + flat_datum(phys::float32, w).f32;
        datum d{};
        d.f32 = s;
        v = flat_word(phys::float32, d);
        return true;
    }
    case agg_fast::sum_f64:
    {
        datum d{};
        d.f64 = flat_datum(phys::float64, v).f64 + flat_datum(phys::float64, w).f64;
        v = flat_word(phys::float64, d);
        return true;
    }
    case agg_fast::min_i16: case agg_fast::min_i32: case agg_fast::min_i64:
        if (static_cast<int64_t>(w) < static_cast<int64_t>(v))
            v = w;
        return true;
    default:
        if (static_cast<int64_t>(w) > static_cast<int64_t>(v))
            v = w;
        return true;
    }
}

// Group g's state of call a taken into group `to`'s, as stepping g's rows into it would; false on a sum past bigint.
bool flat_combine(agg_fast f, uint64_t* to, const uint64_t* g, size_t nk, size_t a)
{
    const uint64_t v = g[nk + 1 + a];
    if (f == agg_fast::count_star || f == agg_fast::count_any)
        return to[nk + 1 + a] += v, true;
    if (!(g[nk] & flat_set(a)))
        return true;
    if (!(to[nk] & flat_set(a)))
    {
        to[nk] |= flat_set(a);
        to[nk + 1 + a] = v;
        return true;
    }
    return flat_step(f, to, nk, a, v, false);
}

// One pass's groups: rows of `w` words, open-addressed by their keys' hash, at most `limit` bytes.
// A pass's table words with every slot free again, for the next pass's table of that size.
struct flat_spare
{
    std::vector<uint64_t> words;
    size_t cap{0};
};

struct flat_table
{
    size_t nk{0}, w{0};
    std::vector<uint64_t> init;   // a new group's words after its keys
    std::vector<uint64_t> words;
    size_t cap{0}, groups{0};
    uint64_t limit{UINT64_MAX};
    uint64_t s0{0};
    // One integer key's groups within direct_n keys of the first one sit at the key's place, its states beside it:
    // no hash, and keys in order touch the table in order.
    static constexpr uint64_t direct_n = 16384;
    std::vector<uint64_t> direct;
    uint64_t lo{0};
    bool direct_tried{false};

    void direct_setup(uint64_t first)
    {
        direct_tried = true;
        if (nk != 1 || direct_n * w * 8 > limit / 2)
            return;
        lo = first & ~(direct_n - 1);
        direct.assign(direct_n * w, 0);
    }
    uint64_t* direct_find(uint64_t k)
    {
        if (direct.empty() || k - lo >= direct_n)
            return nullptr;
        uint64_t* g = &direct[(k - lo) * w];
        if (!(g[1] & flat_used))
        {
            g[0] = k;
            std::copy(init.begin(), init.end(), g + 1);
        }
        return g;
    }
    // Every slot, the direct ones first: a group is a slot whose word after its keys is in use.
    size_t slots() const { return direct.size() / std::max<size_t>(w, 1) + cap; }
    const uint64_t* slot(size_t i) const
    {
        const size_t d = direct.size() / std::max<size_t>(w, 1);
        return i < d ? &direct[i * w] : &words[(i - d) * w];
    }

    uint64_t hash(const uint64_t* k, uint64_t nulls) const
    {
        uint64_t h = s0 ^ (nulls << 59);
        for (size_t i = 0; i < nk; ++i)
            h = nh_detail::fmix(h ^ k[i]);
        return h;
    }
    flat_spare* spare{nullptr};
    size_t top{0};   // the largest table within limit, found at the first growth: a full table is asked per row
    // Room for `more` groups, the table grown at once to the power of two they need while within limit (the first
    // table is made whatever its size): a batch's groups never move while it runs.
    void make_room(size_t more)
    {
        if ((groups + more) * 4 <= cap * 3)
            return;
        if (!top)
            for (top = 256; top < (size_t{1} << 40) && top * 2 * w * 8 <= limit;)
                top *= 2;
        size_t ncap = cap ? cap * 2 : 256;
        if (cap && ncap > top)
            return;
        while (ncap < top && (groups + more) * 4 > ncap * 3)
            ncap *= 2;
        {
            std::vector<uint64_t> old;
            old.swap(words);
            if (!cap && spare && spare->cap == ncap)
            {
                words.swap(spare->words);
                spare->cap = 0;
            }
            else
                words.assign(ncap * w, 0);
            const size_t ocap = cap;
            cap = ncap;
            for (size_t i = 0; i < ocap; ++i)
            {
                const uint64_t* s = &old[i * w];
                if (!(s[nk] & flat_used))
                    continue;
                size_t j = hash(s, s[nk] & 0xF) & (cap - 1);
                while (words[j * w + nk] & flat_used)
                    j = (j + 1) & (cap - 1);
                std::memcpy(&words[j * w], s, w * 8);
            }
        }
    }
    // Slot i made free again after its group went out, so the table can be the next pass's without zeroing it.
    void free_slot(size_t i)
    {
        const size_t d = direct.size() / std::max<size_t>(w, 1);
        if (i >= d)
            words[(i - d) * w + nk] = 0;
    }
    // The group of key `k`, made while the table is under three quarters full; null for a key not held past that.
    [[gnu::always_inline]] uint64_t* find(const uint64_t* k, uint64_t nulls, uint64_t h)
    {
        for (size_t i = h & (cap - 1);; i = (i + 1) & (cap - 1))
        {
            uint64_t* s = &words[i * w];
            if (!(s[nk] & flat_used))
            {
                if ((groups + 1) * 4 > cap * 3)
                    return nullptr;
                for (size_t j = 0; j < nk; ++j)
                    s[j] = k[j];
                flat_copy(s + nk, init.data(), init.size());
                s[nk] |= nulls;
                ++groups;
                return s;
            }
            bool same = (s[nk] & 0xF) == nulls;
            for (size_t j = 0; j < nk && same; ++j)
                same = s[j] == k[j];
            if (same)
                return s;
        }
    }
};

// Call a's step over a batch's rows into their groups (none: the row went to a partition); false on a sum past bigint.
template <agg_fast F>
bool flat_steps(uint64_t* const* at, uint16_t rows, size_t nk, size_t a, const column* x, const column* f)
{
    for (uint16_t i = 0; i < rows; ++i)
    {
        uint64_t* g = at[i];
        if (!g || (f && (f->null(i) || !f->values[i].b)))
            continue;
        uint64_t& v = g[nk + 1 + a];
        if constexpr (F == agg_fast::count_star)
            ++v;
        else
        {
            if (x->null(i))
                continue;
            if constexpr (F == agg_fast::count_any)
                ++v;
            else
            {
                const datum& d = x->values[i];
                uint64_t wd = 0;
                if constexpr (F == agg_fast::sum_i16 || F == agg_fast::min_i16 || F == agg_fast::max_i16)
                    wd = static_cast<uint64_t>(static_cast<int64_t>(d.i16));
                else if constexpr (F == agg_fast::sum_i32 || F == agg_fast::min_i32 || F == agg_fast::max_i32)
                    wd = static_cast<uint64_t>(static_cast<int64_t>(d.i32));
                else if constexpr (F == agg_fast::min_i64 || F == agg_fast::max_i64)
                    wd = static_cast<uint64_t>(d.i64);
                else
                    wd = flat_word(F == agg_fast::sum_f32 ? phys::float32 : phys::float64, d);
                uint64_t& m = g[nk];
                if (!(m & flat_set(a)))
                {
                    m |= flat_set(a);
                    v = wd;
                }
                else if (!flat_step(F, g, nk, a, wd, false))
                    return false;
            }
        }
    }
    return true;
}
}   // namespace

stream flat_agg_op(const aggregate_node& n, env& e, const row_ref* outer)
{
    stream child = build(*n.children[0], e, outer);
    const size_t nk = n.keys.size(), na = n.aggs.size(), w = nk + 1 + na;
    std::vector<evaluator> kev(nk), aev(na), fev(na);
    std::vector<const column*> kc(nk), ac(na), fc(na);   // each program's column for the batch: its input's, or its run's
    std::vector<phys> krep(nk), arep(na), srep(na);
    std::vector<agg_fast> fast(na);
    std::vector<std::vector<type_oid>> arg_types(na);
    std::vector<uint64_t> init(1 + na, 0);
    init[0] = flat_used;
    for (size_t k = 0; k < nk; ++k)
    {
        const type_info* ti = type_of(n.keys[k].type.oid);
        krep[k] = ti ? ti->rep : phys::int64;
    }
    for (size_t a = 0; a < na; ++a)
    {
        fast[a] = n.aggs[a].func->agg->fast;
        arep[a] = flat_arg(fast[a]);
        srep[a] = flat_state(fast[a]);
        for (const program& p : n.aggs[a].args)
            arg_types[a].push_back(p.type.oid);
        if (!n.aggs[a].func->agg->init_null)
            init[0] |= flat_set(a);
    }
    const size_t finest = n.grouping_sets.empty() ? SIZE_MAX : derive_set(n);
    const size_t set_cols = n.set_keys.empty() ? 0 : n.set_keys[0].size();
    const nh_key& hk = process_nh_key();
    batch out;
    std::string buf;
    uint64_t rec[4 + 1 + 16];
    uint64_t keys[batch_rows * 4];
    uint8_t kn[batch_rows];
    uint64_t* at[batch_rows];
    // Groups the planner expects past hash_mem: the first pass keeps an L2 table and sends the rest to as many
    // partitions as make each partition's groups fit one, and a partition's table is made at its size at once.
    const uint64_t slot_bytes = w * 8 * 4 / 3 + 1;
    const double est = std::max(n.rows, 1.0);
    const bool wide = e.opt.work_mem && est * static_cast<double>(slot_bytes) > static_cast<double>(hash_mem(e.opt));
    size_t fanout = agg_partitions;
    if (wide)
        while (fanout < 1024 && est * static_cast<double>(slot_bytes) / static_cast<double>(fanout) > flat_l2_table)
            fanout *= 2;
    // Far more groups than the first pass's table holds: a row would mostly probe it full in vain, so each goes to its
    // partition at once.  Only on a count of the key columns: a guess for an expression or a grouping set (ROLLUP's
    // `k % 10`, a tenth of the rows) sent all of a 1,000-group rollup to disk.
    const bool straight = wide && n.groups_counted &&
                          est * static_cast<double>(slot_bytes) > 8.0 * static_cast<double>(flat_l2_table);
    flat_spare spare;
    for (;;)
    {
        struct partition
        {
            std::unique_ptr<spill_file> file;
            std::shared_ptr<flat_line[]> chunk;   // made once and never zeroed, its first `used` bytes written; shared with a write in flight
            size_t used{0}, cap{0};
            size_t fill{0};   // the words of its line not in the chunk yet
            int depth{0};
        };
        std::deque<partition> todo;
        size_t next_part = 0;
        bool from_child = true;
        int depth = 0;
        // ROLLUP, CUBE: the finest set's groups in the passes, every other set's in a table of its own made from them.
        std::vector<flat_table> dt(finest == SIZE_MAX ? 0 : n.grouping_sets.size());
        for (flat_table& d : dt)
        {
            d.nk = nk;
            d.w = w;
            d.init = init;
            d.s0 = hk.k[0];
        }
        const auto fold = [&](const uint64_t* g) {
            for (size_t set = 0; set < dt.size(); ++set)
            {
                if (set == finest)
                    continue;
                uint64_t k[4]{};
                uint64_t keep = 0;
                for (const uint16_t i : n.grouping_sets[set])
                    keep |= uint64_t{1} << i;
                for (size_t i = 0; i < nk; ++i)
                    k[i] = (keep >> i) & 1 ? g[i] : 0;
                const uint64_t nulls = (g[nk] & keep & 0xF) | (~keep & ((uint64_t{1} << nk) - 1));
                flat_table& d = dt[set];
                d.make_room(1);
                uint64_t* to = d.find(k, nulls, d.hash(k, nulls));
                for (size_t a = 0; a < na; ++a)
                    if (!flat_combine(fast[a], to, g, nk, a))
                        return false;
            }
            return true;
        };
        // A group's row: its keys (those its set leaves out NULL), its set's numbers, then the calls' results.
        const auto put_row = [&](const uint64_t* g, size_t set) {
            const uint16_t r = out.rows;
            for (size_t k = 0; k < nk; ++k)
            {
                const bool null = (g[nk] >> k) & 1;
                out.cols[k].set_null(r, null);
                if (!null)
                    out.cols[k].values[r] = flat_datum(krep[k], g[k]);
            }
            for (size_t j = 0; j < set_cols; ++j)
            {
                out.cols[nk + j].set_null(r, false);
                out.cols[nk + j].values[r].i32 = n.set_keys[set][j];
            }
            for (size_t a = 0; a < na; ++a)
            {
                // A call without a final function (count, sum of integers, min, max) gives its state as it is.
                if (!n.aggs[a].func->agg->final)
                {
                    column& c = out.cols[nk + set_cols + a];
                    const bool held = g[nk] & flat_set(a);
                    c.set_null(r, !held);
                    if (held)
                        c.values[r] = flat_datum(srep[a], g[nk + 1 + a]);
                    continue;
                }
                agg_state st;
                st.null = !(g[nk] & flat_set(a));
                st.v = flat_datum(srep[a], g[nk + 1 + a]);
                datum v{};
                bool null = false;
                eval_context fx = e.cx;
                fx.out = &out.values;
                db_error err;
                if (!final_agg(n.aggs[a], st, fx, arg_types[a], v, null, err))
                {
                    e.fail(err);
                    return false;
                }
                column& c = out.cols[nk + set_cols + a];
                c.set_null(r, null);
                if (!null)
                    copy_value(c.type, v, out.values, c.values[r]);
            }
            ++out.rows;
            return true;
        };
        for (;;)
        {
            if (!from_child)
                depth = todo[next_part - 1].depth;
            flat_table t;
            t.nk = nk;
            t.w = w;
            t.init = init;
            t.spare = &spare;
            t.s0 = hk.k[0];
            if (e.opt.work_mem && depth < 4)
                t.limit = wide && from_child ? std::min(hash_mem(e.opt), flat_l2_table) : hash_mem(e.opt);
            t.direct_tried = !from_child;   // a partition's keys are none the direct window took
            std::vector<partition> parts(depth == 0 ? fanout : agg_partitions);
            const size_t chunk_max = std::clamp<size_t>(flat_chunks_bytes / parts.size(), 16 << 10, 1 << 20);
            // A row of a group not held to its partition, by its hash mixed anew at each depth; the partitions are a power
            // of two, so no division picks one.
            const uint64_t part_mask = parts.size() - 1;
            // A partition's chunk made at its bound, or twice as big when one step sent it more rows than that.
            const auto grow = [&](partition& pt) {
                const size_t cap = std::max(pt.cap * 2, (chunk_max / 64 + 2) * 64);
                auto c = std::shared_ptr<flat_line[]>(new flat_line[cap / 64]);
                if (pt.used)
                    std::memcpy(static_cast<void*>(c.get()), pt.chunk.get(), pt.used);
                pt.chunk = std::move(c);
                pt.cap = cap;
            };
            std::unique_ptr<flat_line[]> lines(new flat_line[parts.size()]);
            // Lines streamed past the caches only where nearly every row spills; a smaller spill stays in L2/L3 for its write.
            const bool streamed = straight;
            const size_t rec_bytes = w * 8;
            const auto spill = [&](const uint64_t* r, uint64_t h) __attribute__((always_inline)) {
                const size_t pi =
                    nh_detail::fmix(h ^ (0x9E3779B97F4A7C15ull * static_cast<uint64_t>(depth + 1))) & part_mask;
                partition& pt = parts[pi];
                if (!streamed)
                {
                    if (pt.used + rec_bytes > pt.cap) [[unlikely]]
                        grow(pt);
                    flat_copy(reinterpret_cast<char*>(pt.chunk.get()) + pt.used, r, w);
                    pt.used += rec_bytes;
                    return;
                }
                flat_line& ln = lines[pi];
                size_t f = pt.fill;
                for (size_t j = 0; j < w;)
                {
                    const size_t take = std::min(w - j, 8 - f);
                    flat_copy(ln.w + f, r + j, take);
                    j += take;
                    f += take;
                    if (f == 8)
                    {
                        if (pt.used + 64 > pt.cap) [[unlikely]]
                            grow(pt);
                        flat_stream(reinterpret_cast<char*>(pt.chunk.get()) + pt.used, ln);
                        pt.used += 64;
                        f = 0;
                    }
                }
                pt.fill = f;
            };
            // A partition's written bytes with its line's rest, which its file copies; the partition starts empty after.
            const auto chunk_out = [&](partition& pt) {
                if (pt.used + 64 > pt.cap)
                    grow(pt);
                char* const b = reinterpret_cast<char*>(pt.chunk.get());
                std::memcpy(b + pt.used, lines[static_cast<size_t>(&pt - parts.data())].w, pt.fill * 8);
                flat_fence();
                const std::string_view v(b, pt.used + pt.fill * 8);
                pt.used = 0;
                pt.fill = 0;
                return v;
            };
            const auto fail_sum = [&] { e.fail("22003", "bigint out of range"); };
            if (from_child)
            {
                for (;;)
                {
                    const batch* in = co_await child.next();
                    if (e.failed())
                        SQL_FAIL();
                    if (!in)
                        break;
                    for (size_t k = 0; k < nk; ++k)
                        if (!(kc[k] = bare_column(n.keys[k], in)))
                        {
                            SQL_TRY_EVAL(run_program(n.keys[k], in, in->rows, outer, e, kev[k]));
                            kc[k] = &kev[k].regs[n.keys[k].result];
                        }
                    for (size_t a = 0; a < na; ++a)
                    {
                        ac[a] = fc[a] = nullptr;
                        if (!n.aggs[a].args.empty() && !(ac[a] = bare_column(n.aggs[a].args[0], in)))
                        {
                            SQL_TRY_EVAL(run_program(n.aggs[a].args[0], in, in->rows, outer, e, aev[a]));
                            ac[a] = &aev[a].regs[n.aggs[a].args[0].result];
                        }
                        if (n.aggs[a].filter && !(fc[a] = bare_column(*n.aggs[a].filter, in)))
                        {
                            SQL_TRY_EVAL(run_program(*n.aggs[a].filter, in, in->rows, outer, e, fev[a]));
                            fc[a] = &fev[a].regs[n.aggs[a].filter->result];
                        }
                    }
                    // The batch's key words column by column, then each row's group, then each call over the rows.
                    const uint16_t rows = in->rows;
                    std::fill(kn, kn + rows, uint8_t{0});
                    for (size_t k = 0; k < nk; ++k)
                    {
                        const column& c = *kc[k];
                        uint64_t* kw = keys + k;
                        for (uint16_t i = 0; i < rows; ++i)
                        {
                            const bool null = c.null(i);
                            kn[i] |= static_cast<uint8_t>(null) << k;
                            kw[i * nk] = null ? 0 : flat_word(krep[k], c.values[i]);
                        }
                    }
                    if (!t.direct_tried && !straight)
                        for (uint16_t i = 0; i < rows; ++i)
                            if (!kn[i])
                            {
                                t.direct_setup(keys[i * nk]);
                                break;
                            }
                    if (!straight)
                        t.make_room(rows);
                    for (uint16_t i = 0; i < rows; ++i)
                    {
                        const uint64_t* k = keys + i * nk;
                        if (!straight && !kn[i] && (at[i] = t.direct_find(k[0])))
                            continue;
                        const uint64_t h = t.hash(k, kn[i]);
                        at[i] = straight ? nullptr : t.find(k, kn[i], h);
                        if (at[i])
                            continue;
                        // Not held and no room: the row as words to its partition.
                        flat_copy(rec, k, nk);
                        rec[nk] = kn[i];
                        for (size_t a = 0; a < na; ++a)
                        {
                            rec[nk + 1 + a] = 0;
                            if (n.aggs[a].filter)
                            {
                                const column& f = *fc[a];
                                if (f.null(i) || !f.values[i].b)
                                    rec[nk] |= flat_skip(a);
                            }
                            if (n.aggs[a].args.empty())
                                continue;
                            const column& x = *ac[a];
                            if (x.null(i))
                                rec[nk] |= flat_arg_null(a);
                            else
                                rec[nk + 1 + a] = flat_word(arep[a], x.values[i]);
                        }
                        spill(rec, h);
                    }
                    for (size_t a = 0; a < na; ++a)
                    {
                        const column* f = fc[a];
                        const column* x = ac[a];
                        bool ok = true;
                        switch (fast[a])
                        {
                        case agg_fast::count_star: ok = flat_steps<agg_fast::count_star>(at, rows, nk, a, x, f); break;
                        case agg_fast::count_any: ok = flat_steps<agg_fast::count_any>(at, rows, nk, a, x, f); break;
                        case agg_fast::sum_i16: ok = flat_steps<agg_fast::sum_i16>(at, rows, nk, a, x, f); break;
                        case agg_fast::sum_i32: ok = flat_steps<agg_fast::sum_i32>(at, rows, nk, a, x, f); break;
                        case agg_fast::sum_f32: ok = flat_steps<agg_fast::sum_f32>(at, rows, nk, a, x, f); break;
                        case agg_fast::sum_f64: ok = flat_steps<agg_fast::sum_f64>(at, rows, nk, a, x, f); break;
                        case agg_fast::min_i16: ok = flat_steps<agg_fast::min_i16>(at, rows, nk, a, x, f); break;
                        case agg_fast::min_i32: ok = flat_steps<agg_fast::min_i32>(at, rows, nk, a, x, f); break;
                        case agg_fast::min_i64: ok = flat_steps<agg_fast::min_i64>(at, rows, nk, a, x, f); break;
                        case agg_fast::max_i16: ok = flat_steps<agg_fast::max_i16>(at, rows, nk, a, x, f); break;
                        case agg_fast::max_i32: ok = flat_steps<agg_fast::max_i32>(at, rows, nk, a, x, f); break;
                        case agg_fast::max_i64: ok = flat_steps<agg_fast::max_i64>(at, rows, nk, a, x, f); break;
                        case agg_fast::none: break;
                        }
                        if (!ok)
                        {
                            fail_sum();
                            SQL_FAIL();
                        }
                    }
                    for (partition& pt : parts)
                        if (pt.used >= chunk_max)
                        {
                            if (!pt.file)
                                pt.file = std::make_unique<spill_file>(e);
                            uint64_t off = 0;
                            const std::string_view bytes = chunk_out(pt);
                            if (!co_await pt.file->append(pt.chunk, bytes, off))
                                SQL_FAIL();
                        }
                }
            }
            else
            {
                partition& src = todo[next_part - 1];
                const uint64_t size = src.file->size(), step = ((1u << 20) / (w * 8)) * (w * 8);
                if (wide && depth == 1)
                    t.make_room(static_cast<size_t>(
                        std::min(static_cast<double>(size / (w * 8)), est / static_cast<double>(fanout) * 1.25)));
                for (uint64_t off = 0; off < size; off += step)
                {
                    const auto len = static_cast<uint32_t>(std::min<uint64_t>(step, size - off));
                    if (!co_await src.file->read(off, len, buf))
                        SQL_FAIL();
                    for (size_t r = 0; r + w * 8 <= buf.size(); r += w * 8)
                    {
                        flat_copy(rec, buf.data() + r, w);
                        const uint64_t nulls = rec[nk] & 0xF;
                        if ((t.groups + 1) * 4 > t.cap * 3)
                            t.make_room(1);
                        const uint64_t h = t.hash(rec, nulls);
                        uint64_t* g = t.find(rec, nulls, h);
                        if (!g)
                        {
                            spill(rec, h);
                            continue;
                        }
                        for (size_t a = 0; a < na; ++a)
                            if (!(rec[nk] & flat_skip(a)) &&
                                !flat_step(fast[a], g, nk, a, rec[nk + 1 + a], (rec[nk] & flat_arg_null(a)) != 0))
                            {
                                fail_sum();
                                SQL_FAIL();
                            }
                    }
                    for (partition& pt : parts)
                        if (pt.used >= chunk_max)
                        {
                            if (!pt.file)
                                pt.file = std::make_unique<spill_file>(e);
                            uint64_t o = 0;
                            const std::string_view bytes = chunk_out(pt);
                            if (!co_await pt.file->append(pt.chunk, bytes, o))
                                SQL_FAIL();
                        }
                }
                src.file.reset();
            }
            // The partitions' rest written, each a pass of its own after this one.
            for (partition& pt : parts)
            {
                if (!pt.used && !pt.fill && !pt.file)
                    continue;
                if (!pt.file)
                    pt.file = std::make_unique<spill_file>(e);
                if (pt.used || pt.fill)
                {
                    uint64_t off = 0;
                    const std::string_view bytes = chunk_out(pt);
                    if (!co_await pt.file->append(pt.chunk, bytes, off))
                        SQL_FAIL();
                }
                pt.chunk.reset();
                pt.cap = 0;
                pt.depth = depth + 1;
                todo.push_back(std::move(pt));
            }
            shape(out, n.out);
            for (size_t i = 0; i < t.slots(); ++i)
            {
                const uint64_t* g = t.slot(i);
                if (!(g[nk] & flat_used))
                    continue;
                if (!put_row(g, finest == SIZE_MAX ? 0 : finest))
                    SQL_FAIL();
                if (finest != SIZE_MAX && !fold(g))
                {
                    fail_sum();
                    SQL_FAIL();
                }
                t.free_slot(i);
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
            if (out.rows)
                co_yield &out;
            if (t.cap)
            {
                spare.words = std::move(t.words);
                spare.cap = t.cap;
            }
            if (next_part >= todo.size())
                break;
            ++next_part;
            from_child = false;
        }
        // The other sets' groups, made from every pass's finest groups; a set without keys has its group even over no rows.
        if (finest != SIZE_MAX)
        {
            shape(out, n.out);
            for (size_t set = 0; set < dt.size(); ++set)
            {
                if (set == finest)
                    continue;
                flat_table& d = dt[set];
                if (n.grouping_sets[set].empty())
                {
                    const uint64_t zero[4]{};
                    const uint64_t nulls = (uint64_t{1} << nk) - 1;
                    d.make_room(1);
                    d.find(zero, nulls, d.hash(zero, nulls));
                }
                for (size_t i = 0; i < d.cap; ++i)
                {
                    const uint64_t* g = &d.words[i * w];
                    if (!(g[nk] & flat_used))
                        continue;
                    if (!put_row(g, set))
                        SQL_FAIL();
                    if (out.rows == batch_rows)
                    {
                        co_yield &out;
                        shape(out, n.out);
                    }
                }
            }
            if (out.rows)
                co_yield &out;
        }
        co_yield nullptr;
    }
}

stream aggregate_op(const aggregate_node& n, env& e, const row_ref* outer)
{
    stream child = build(*n.children[0], e, outer);
    std::vector<evaluator> kev(n.keys.size());
    std::vector<std::vector<evaluator>> aev(n.aggs.size());
    std::vector<evaluator> fev(n.aggs.size());
    for (size_t i = 0; i < n.aggs.size(); ++i)
        aev[i].resize(n.aggs[i].args.size() + n.aggs[i].order.size());
    batch out;
    std::vector<type_ref> ktypes;
    for (const program& p : n.keys)
        ktypes.push_back(equality_type(p.type));
    // The set's number and its GROUPING() values follow the keys.
    const size_t set_cols = n.set_keys.empty() ? 0 : n.set_keys[0].size();
    ktypes.insert(ktypes.end(), set_cols, type_ref{types::int4, -1});
    const size_t nkeys = ktypes.size();
    // A set's keys from a row's: the ones it leaves out NULL, its numbers after them.
    const auto set_row = [&](size_t s, const std::vector<datum>& keys, const std::vector<bool>& nulls, std::vector<datum>& k,
                             std::vector<bool>& kn) {
        k.assign(nkeys, datum{});
        kn.assign(nkeys, true);
        for (const uint16_t i : n.grouping_sets[s])
        {
            k[i] = keys[i];
            kn[i] = nulls[i];
        }
        for (size_t j = 0; j < set_cols; ++j)
        {
            k[n.keys.size() + j].i32 = n.set_keys[s][j];
            kn[n.keys.size() + j] = false;
        }
    };
    std::vector<std::vector<type_oid>> arg_types(n.aggs.size());
    // A spilled row: its keys, every call's arguments, then each call's FILTER verdict.
    std::vector<type_ref> spill_types = ktypes;
    for (size_t a = 0; a < n.aggs.size(); ++a)
    {
        for (const program& p : n.aggs[a].args)
        {
            arg_types[a].push_back(p.type.oid);
            spill_types.push_back(p.type);
        }
        for (const program& p : n.aggs[a].order)
            spill_types.push_back(p.type);
    }
    for (size_t a = 0; a < n.aggs.size(); ++a)
        spill_types.push_back(type_ref{types::bool_, -1});
    const size_t per_group = 96 + n.keys.size() * 24 + n.aggs.size() * sizeof(agg_state);
    const bool sorted = n.kind == node_kind::sort_agg;
    // ROLLUP, CUBE: the set holding every other set's keys is grouped from the rows, the others from its groups.
    const size_t finest = derive_set(n);
    // Every call a count(*) without FILTER: a batch without keys is counted at once.
    const bool counts_only = std::all_of(n.aggs.begin(), n.aggs.end(), [](const agg_call& c) {
        return !c.filter && !c.distinct && c.order.empty() && c.func->agg->fast == agg_fast::count_star;
    });
    for (;;)
    {
        // The passes: the child's rows first, then each partition spilled on the way.
        std::deque<agg_partition> todo;   // a deque: the pass reading one adds others behind it
        size_t next_part = 0;
        bool from_child = true;
        int depth = 0;
        for (;;)
        {
            agg_pass p;
            eval_context cx = e.cx;
            arena step_arena;
            cx.out = &step_arena;
            db_error err;
            bool spilling = false;
            // While deriving, only the finest set's groups are made from rows; past work_mem the rest are made from
            // them and the rows go on to every set.
            bool derive = from_child && finest != SIZE_MAX, derive_full = false;
            std::vector<agg_partition> parts(agg_partitions);
            const auto new_group = [&](std::vector<datum> k, std::vector<bool> kn) {
                group g;
                g.keys = std::move(k);
                g.key_nulls = std::move(kn);
                g.aggs.resize(n.aggs.size());
                for (size_t a = 0; a < n.aggs.size(); ++a)
                    init_state(n.aggs[a], g.aggs[a]);
                p.groups.push_back(std::move(g));
                return p.groups.size() - 1;
            };
            if (n.grouping_sets.empty() && n.keys.empty())
                new_group({}, {});
            p.index.setup(ktypes);
            shape(out, n.out);
            // One input row to its group; a row of a new group once the pass is past work_mem goes to a partition.
            // The sorted aggregate gives a group as soon as the next one begins.
            agg_input in_row;
            std::vector<datum> row_keys;
            std::vector<bool> row_nulls;
            std::string key_buf;   // the row's group key, its room kept from row to row
            // The group of key (in_row.keys, in_row.key_nulls): its number or none, its hash and its integer key.
            group_index::ikey ik;
            uint64_t kh = 0;
            const auto find_group = [&] {
                if (p.index.ints())
                {
                    ik = group_index::ikey{};
                    for (size_t k = 0; k < nkeys; ++k)
                    {
                        if (in_row.key_nulls[k])
                            ik.nulls |= 1u << k;
                        else
                            ik.w[k] = p.index.word(k, in_row.keys[k]);
                    }
                    kh = p.index.hash(ik);
                    return p.index.find(kh, ik);
                }
                encode_values_to(ktypes, in_row.keys, in_row.key_nulls, key_buf);
                kh = group_index::hash(key_buf);
                return p.index.find(kh, key_buf);
            };
            // A new group's key into the index, a byte key copied where the pass keeps its keys.
            const auto index_group = [&] {
                if (p.index.ints())
                    p.index.add(kh, ik);
                else
                    p.index.add(kh, p.key_arena.copy(key_buf).view());
            };
            // The other sets' groups made from the finest set's, whose keys stay in the pass's arena.
            const auto derive_groups = [&] {
                const size_t made = p.groups.size();
                std::vector<datum> fk;
                std::vector<bool> fn;
                for (size_t g = 0; g < made; ++g)
                {
                    if (p.groups[g].keys[n.keys.size()].i32 != n.set_keys[finest][0])
                        continue;
                    fk = p.groups[g].keys;
                    fn = p.groups[g].key_nulls;
                    for (size_t s = 0; s < n.grouping_sets.size(); ++s)
                    {
                        if (s == finest)
                            continue;
                        set_row(s, fk, fn, in_row.keys, in_row.key_nulls);
                        uint32_t to = find_group();
                        if (to == group_index::none)
                        {
                            to = static_cast<uint32_t>(new_group(in_row.keys, in_row.key_nulls));
                            index_group();
                        }
                        for (size_t a = 0; a < n.aggs.size(); ++a)
                            if (!combine_fast(n.aggs[a].func->agg->fast, p.groups[to].aggs[a], p.groups[g].aggs[a]))
                                return e.fail("22003", "bigint out of range"), false;
                    }
                }
                return true;
            };
            agg_state* states[batch_rows];   // each row's calls' states, by the batch path
            std::vector<datum> spill_vals(spill_types.size());   // a spilled row's values, kept from row to row
            const std::unique_ptr<bool[]> spill_nulls(new bool[spill_types.size() + 1]);
            std::string spill_row;
            std::vector<datum> call_args;       // a call's arguments for its step function, kept from row to row
            std::vector<bool> call_nulls;
            // A set without keys is a group even over no rows, made in the first pass alone.
            if (from_child)
                for (size_t s = 0; s < n.grouping_sets.size(); ++s)
                    if (n.grouping_sets[s].empty())
                    {
                        set_row(s, {}, {}, in_row.keys, in_row.key_nulls);
                        find_group();
                        new_group(in_row.keys, in_row.key_nulls);
                        index_group();
                    }
            bool have_row = false;
            const batch* in = nullptr;
            uint16_t r = 0;
            std::unique_ptr<run_reader> reader;
            agg_partition* source = nullptr;
            if (!from_child)
            {
                source = &todo[next_part - 1];
                reader = std::make_unique<run_reader>();
                reader->run = sort_run{0, source->file->size()};
                depth = source->depth;
            }
            for (;;)
            {
                // The next row: from the child's batches or the partition's file.
                have_row = false;
                if (from_child)
                {
                    while (!in || r >= in->rows)
                    {
                        in = co_await child.next();
                        r = 0;
                        if (e.failed())
                            SQL_FAIL();
                        if (!in)
                            break;
                        for (size_t k = 0; k < n.keys.size(); ++k)
                            SQL_TRY_EVAL(run_program(n.keys[k], in, in->rows, outer, e, kev[k]));
                        for (size_t a = 0; a < n.aggs.size(); ++a)
                        {
                            for (size_t j = 0; j < n.aggs[a].args.size(); ++j)
                                SQL_TRY_EVAL(run_program(n.aggs[a].args[j], in, in->rows, outer, e, aev[a][j]));
                            for (size_t j = 0; j < n.aggs[a].order.size(); ++j)
                                SQL_TRY_EVAL(run_program(n.aggs[a].order[j], in, in->rows, outer, e, aev[a][n.aggs[a].args.size() + j]));
                            if (n.aggs[a].filter)
                                SQL_TRY_EVAL(run_program(*n.aggs[a].filter, in, in->rows, outer, e, fev[a]));
                        }
                        step_arena.clear();
                    }
                    if (in && !sorted && !spilling)
                    {
                        // The batch's rest at once, per grouping set: each row's group, then every call stepped over the rows.
                        uint16_t stop = r;
                        const bool one_int_key = n.grouping_sets.empty() && nkeys == 1 && p.index.ints();
                        for (size_t si = 0; si < (derive ? 1 : std::max<size_t>(1, n.grouping_sets.size())); ++si)
                        {
                            const size_t set = derive ? finest : si;
                            stop = r;
                            // Without keys every row has the one group, whose states a count(*) alone never reads per row.
                            if (!nkeys && n.grouping_sets.empty())
                            {
                                if (!counts_only)
                                    std::fill(states + r, states + in->rows, p.groups[0].aggs.data());
                                stop = in->rows;
                            }
                            // The last group's states, so a run of one group (no keys, sorted keys) indexes the deque once.
                            uint32_t last_g = group_index::none;
                            agg_state* last_s = nullptr;
                            while (stop < in->rows)
                            {
                                const uint16_t i = stop++;
                                uint32_t g = 0;
                                bool dense_key = false, hit = false;
                                uint64_t kw = 0;
                                if (one_int_key)
                                {
                                    const column& c = kev[0].regs[n.keys[0].result];
                                    if (!c.null(i))
                                    {
                                        dense_key = true;
                                        kw = p.index.word(0, c.values[i]);
                                        const uint64_t d = kw - p.dense_lo;
                                        if (d < agg_pass::dense_n && !p.dense.empty() && p.dense[d] != group_index::none)
                                            g = p.dense[d], hit = true;
                                    }
                                }
                                if (nkeys && !hit)
                                {
                                    std::vector<datum>& rk = n.grouping_sets.empty() ? in_row.keys : row_keys;
                                    std::vector<bool>& rn = n.grouping_sets.empty() ? in_row.key_nulls : row_nulls;
                                    rk.assign(n.keys.size(), datum{});
                                    rn.assign(n.keys.size(), false);
                                    for (size_t k = 0; k < n.keys.size(); ++k)
                                    {
                                        const column& c = kev[k].regs[n.keys[k].result];
                                        rn[k] = c.null(i);
                                        if (!c.null(i))
                                            rk[k] = c.values[i];
                                    }
                                    if (!n.grouping_sets.empty())
                                        set_row(set, row_keys, row_nulls, in_row.keys, in_row.key_nulls);
                                    g = find_group();
                                    if (g == group_index::none)
                                    {
                                        std::vector<datum> kv = in_row.keys;
                                        for (size_t k = 0; k < kv.size(); ++k)
                                            if (!in_row.key_nulls[k])
                                                copy_value(ktypes[k], in_row.keys[k], p.key_arena, kv[k]);
                                        g = static_cast<uint32_t>(new_group(std::move(kv), in_row.key_nulls));
                                        index_group();
                                        if (depth < 4 && e.opt.work_mem && p.bytes(per_group) > hash_mem(e.opt))
                                            (derive ? derive_full : spilling) = true;
                                    }
                                    if (dense_key)
                                    {
                                        if (p.dense.empty())
                                        {
                                            p.dense_lo = kw & ~(agg_pass::dense_n - 1);
                                            p.dense.assign(agg_pass::dense_n, group_index::none);
                                        }
                                        if (kw - p.dense_lo < agg_pass::dense_n)
                                            p.dense[kw - p.dense_lo] = g;
                                    }
                                }
                                if (g != last_g)
                                {
                                    last_g = g;
                                    last_s = p.groups[g].aggs.data();
                                }
                                states[i] = last_s;
                                // A grouping set's batch runs whole, past the bound by at most a batch of groups per set.
                                if (spilling && n.grouping_sets.empty())
                                    break;
                            }
                            for (size_t a = 0; a < n.aggs.size(); ++a)
                            {
                                const agg_call& c = n.aggs[a];
                                const column* f = c.filter ? &fev[a].regs[c.filter->result] : nullptr;
                                const auto skip = [&](uint16_t i) { return f && (f->null(i) || !f->values[i].b); };
                                const agg_fast fast = c.distinct || !c.order.empty() ? agg_fast::none : c.func->agg->fast;
                                const column* x = c.args.empty() ? nullptr : &aev[a][0].regs[c.args[0].result];
                                switch (fast)
                                {
                                case agg_fast::count_star:
                                    // Without keys every row has the one group: the batch counts at once.
                                    if (nkeys == 0 && n.grouping_sets.empty() && !f)
                                    {
                                        p.groups[0].aggs[a].v.i64 += stop - r;
                                        break;
                                    }
                                    for (uint16_t i = r; i < stop; ++i)
                                        if (!skip(i))
                                            ++states[i][a].v.i64;
                                    break;
                                case agg_fast::count_any:
                                    for (uint16_t i = r; i < stop; ++i)
                                        if (!skip(i) && !x->null(i))
                                            ++states[i][a].v.i64;
                                    break;
                                case agg_fast::sum_i16:
                                case agg_fast::sum_i32:
                                    for (uint16_t i = r; i < stop; ++i)
                                    {
                                        if (skip(i) || x->null(i))
                                            continue;
                                        agg_state& st = states[i][a];
                                        const int64_t v = fast == agg_fast::sum_i16 ? x->values[i].i16 : x->values[i].i32;
                                        if (st.null)
                                        {
                                            st.v.i64 = v;
                                            st.null = false;
                                        }
                                        else if (__builtin_add_overflow(st.v.i64, v, &st.v.i64))
                                        {
                                            e.fail("22003", "bigint out of range");
                                            SQL_FAIL();
                                        }
                                    }
                                    break;
                                case agg_fast::sum_f32:
                                    for (uint16_t i = r; i < stop; ++i)
                                        if (!skip(i) && !x->null(i))
                                        {
                                            agg_state& st = states[i][a];
                                            st.v.f32 = (st.null ? 0.0f : st.v.f32) + x->values[i].f32;
                                            st.null = false;
                                        }
                                    break;
                                case agg_fast::sum_f64:
                                    for (uint16_t i = r; i < stop; ++i)
                                        if (!skip(i) && !x->null(i))
                                        {
                                            agg_state& st = states[i][a];
                                            st.v.f64 = (st.null ? 0.0 : st.v.f64) + x->values[i].f64;
                                            st.null = false;
                                        }
                                    break;
                                case agg_fast::min_i16:
                                case agg_fast::min_i32:
                                case agg_fast::min_i64:
                                case agg_fast::max_i16:
                                case agg_fast::max_i32:
                                case agg_fast::max_i64:
                                {
                                    const bool max = fast >= agg_fast::max_i16;
                                    const auto val = [&](const datum& d) -> int64_t {
                                        if (fast == agg_fast::min_i16 || fast == agg_fast::max_i16)
                                            return d.i16;
                                        if (fast == agg_fast::min_i32 || fast == agg_fast::max_i32)
                                            return d.i32;
                                        return d.i64;
                                    };
                                    for (uint16_t i = r; i < stop; ++i)
                                    {
                                        if (skip(i) || x->null(i))
                                            continue;
                                        agg_state& st = states[i][a];
                                        const int64_t v = val(x->values[i]);
                                        if (st.null || (max ? v > val(st.v) : v < val(st.v)))
                                            st.v = x->values[i];
                                        st.null = false;
                                    }
                                    break;
                                }
                                case agg_fast::none:
                                {
                                    const size_t na = c.args.size();
                                    const agg_info* ai = c.func->agg;
                                    // Neither DISTINCT nor ORDER BY: the step called directly, its state and arguments on
                                    // the stack, as feed and step_agg would call it.
                                    constexpr size_t few = 8;
                                    if (!c.distinct && c.order.empty() && ai && ai->step && na < few)
                                    {
                                        const column* cols[few];
                                        for (size_t j = 0; j < na; ++j)
                                            cols[j] = &aev[a][j].regs[c.args[j].result];
                                        datum sv[few];
                                        bool sn[few];
                                        cx.types = arg_types[a];
                                        cx.coll = c.args.empty() ? 0 : c.args[0].type.coll;
                                        bool failed = false;
                                        for (uint16_t i = r; i < stop && !failed; ++i)
                                        {
                                            if (skip(i))
                                                continue;
                                            bool any = false;
                                            for (size_t j = 0; j < na; ++j)
                                            {
                                                sn[j + 1] = cols[j]->null(i);
                                                sv[j + 1] = sn[j + 1] ? datum{} : cols[j]->values[i];
                                                any |= sn[j + 1];
                                            }
                                            if (any && c.func->strict)
                                                continue;
                                            agg_state& st = states[i][a];
                                            sv[0] = st.v;
                                            sn[0] = st.null;
                                            const bool had = st.held != nullptr;
                                            const size_t before = had ? st.held->bytes.size() : 0;
                                            cx.agg_state = had ? &st.held->bytes : nullptr;
                                            datum o{};
                                            bool on = false;
                                            if (!ai->step(cx, std::span<const datum>(sv, na + 1), std::span<const bool>(sn, na + 1),
                                                          o, on, err))
                                            {
                                                failed = true;
                                                break;
                                            }
                                            keep_state(ai->state, st, o, on);
                                            if (st.held)
                                                p.state_bytes += (had ? 0 : sizeof(agg_state::held_value)) +
                                                                 (st.held->bytes.size() > before ? st.held->bytes.size() - before : 0);
                                        }
                                        cx.agg_state = nullptr;
                                        if (failed)
                                        {
                                            e.fail(err);
                                            SQL_FAIL();
                                        }
                                        break;
                                    }
                                    std::vector<datum>& av = call_args;
                                    std::vector<bool>& an = call_nulls;
                                    for (uint16_t i = r; i < stop; ++i)
                                    {
                                        if (skip(i))
                                            continue;
                                        av.clear();
                                        an.clear();
                                        for (size_t j = 0; j < na + c.order.size(); ++j)
                                        {
                                            const program& prog = j < na ? c.args[j] : c.order[j - na];
                                            const column& col = aev[a][j].regs[prog.result];
                                            an.push_back(col.null(i));
                                            av.push_back(col.null(i) ? datum{} : col.values[i]);
                                        }
                                        if (!feed(c, states[i][a], av, an, arg_types[a], cx, p.state_bytes, err))
                                        {
                                            e.fail(err);
                                            SQL_FAIL();
                                        }
                                    }
                                    break;
                                }
                                }
                            }
                        }
                        r = stop;
                        if (derive_full)
                        {
                            if (!derive_groups())
                                SQL_FAIL();
                            derive = false;
                            spilling = true;
                        }
                        continue;
                    }
                    if (in)
                    {
                        in_row.keys.assign(n.keys.size(), datum{});
                        in_row.key_nulls.assign(n.keys.size(), false);
                        for (size_t k = 0; k < n.keys.size(); ++k)
                        {
                            const column& c = kev[k].regs[n.keys[k].result];
                            in_row.key_nulls[k] = c.null(r);
                            if (!c.null(r))
                                in_row.keys[k] = c.values[r];
                        }
                        in_row.args.resize(n.aggs.size());
                        in_row.arg_nulls.resize(n.aggs.size());
                        in_row.skip.assign(n.aggs.size(), false);
                        for (size_t a = 0; a < n.aggs.size(); ++a)
                        {
                            in_row.args[a].clear();
                            in_row.arg_nulls[a].clear();
                            if (n.aggs[a].filter)
                            {
                                const column& f = fev[a].regs[n.aggs[a].filter->result];
                                in_row.skip[a] = f.null(r) || !f.values[r].b;
                            }
                            const size_t na = n.aggs[a].args.size();
                            for (size_t j = 0; j < na + n.aggs[a].order.size(); ++j)
                            {
                                const program& prog = j < na ? n.aggs[a].args[j] : n.aggs[a].order[j - na];
                                const column& col = aev[a][j].regs[prog.result];
                                in_row.arg_nulls[a].push_back(col.null(r));
                                in_row.args[a].push_back(col.null(r) ? datum{} : col.values[r]);
                            }
                        }
                        ++r;
                        have_row = true;
                    }
                }
                else
                {
                    if (bool bad = false; !next_buffered(e, *reader, spill_types, bad))
                    {
                        if (bad)
                            SQL_FAIL();
                        if (!co_await advance(e, *source->file, *reader, spill_types))
                            SQL_FAIL();
                    }
                    if (reader->has)
                    {
                        size_t at = 0;
                        in_row.keys.assign(reader->vals.begin(), reader->vals.begin() + static_cast<ptrdiff_t>(nkeys));
                        in_row.key_nulls.assign(reader->nulls.begin(), reader->nulls.begin() + static_cast<ptrdiff_t>(nkeys));
                        at = nkeys;
                        in_row.args.assign(n.aggs.size(), {});
                        in_row.arg_nulls.assign(n.aggs.size(), {});
                        for (size_t a = 0; a < n.aggs.size(); ++a)
                            for (size_t j = 0; j < n.aggs[a].args.size() + n.aggs[a].order.size(); ++j, ++at)
                            {
                                in_row.args[a].push_back(reader->vals[at]);
                                in_row.arg_nulls[a].push_back(reader->nulls[at]);
                            }
                        in_row.skip.assign(n.aggs.size(), false);
                        for (size_t a = 0; a < n.aggs.size(); ++a, ++at)
                            in_row.skip[a] = reader->vals[at].b;
                        have_row = true;
                    }
                }
                if (!have_row)
                {
                    if (derive && !derive_groups())
                        SQL_FAIL();
                    break;
                }
                // A child's row joins a group of each grouping set; a spilled one was made for its set already.
                const size_t sets = from_child ? std::max<size_t>(1, n.grouping_sets.size()) : 1;
                if (from_child && !n.grouping_sets.empty())
                {
                    row_keys.swap(in_row.keys);
                    row_nulls.swap(in_row.key_nulls);
                }
                for (size_t set = 0; set < sets; ++set)
                {
                    if (from_child && !n.grouping_sets.empty())
                    {
                        set_row(set, row_keys, row_nulls, in_row.keys, in_row.key_nulls);
                    }
                    size_t gi = 0;
                    if (nkeys)
                    {
                        // GROUP BY's equality is the key encoding's: NULLs form one group, 12.5 and 12.50 one.
                        const uint32_t found = find_group();
                        if (found != group_index::none)
                            gi = found;
                        else if (spilling)
                        {
                            // A row of a group not in memory: its partition, by the key's hash mixed anew at each depth.
                            const size_t part =
                                nh_detail::fmix(kh ^ (0x9E3779B97F4A7C15ull * static_cast<uint64_t>(depth + 1))) % agg_partitions;
                            agg_partition& pt = parts[part];
                            size_t at = 0;
                            const auto put = [&](const datum& v, bool null) {
                                spill_vals[at] = v;
                                spill_nulls[at++] = null;
                            };
                            for (size_t k = 0; k < nkeys; ++k)
                                put(in_row.keys[k], in_row.key_nulls[k]);
                            for (size_t a = 0; a < n.aggs.size(); ++a)
                                for (size_t j = 0; j < in_row.args[a].size(); ++j)
                                    put(in_row.args[a][j], in_row.arg_nulls[a][j]);
                            for (size_t a = 0; a < n.aggs.size(); ++a)
                            {
                                datum b{};
                                b.b = in_row.skip[a];
                                put(b, false);
                            }
                            spill_row.clear();
                            encode_row(spill_types, std::span<const datum>(spill_vals.data(), at),
                                       std::span<const bool>(spill_nulls.get(), at), spill_row);
                            put_varint(pt.chunk, spill_row.size());
                            pt.chunk += spill_row;
                            if (pt.chunk.size() >= (1u << 20))
                            {
                                if (!pt.file)
                                    pt.file = std::make_unique<spill_file>(e);
                                uint64_t at = 0;
                                if (!co_await pt.file->append(std::string_view(pt.chunk), at))
                                    SQL_FAIL();
                                pt.chunk.clear();
                            }
                            continue;
                        }
                        else
                        {
                            if (sorted && !p.groups.empty())
                            {
                                // The sorted input's group before this one is whole.
                                if (finish_group(n, p.groups.front(), arg_types, e, out) != eval_status::ok)
                                    SQL_FAIL();
                                p.groups.clear();
                                p.index.clear();
                                p.dense.clear();
                                p.key_arena.clear();
                                p.state_bytes = 0;
                                if (out.rows == batch_rows)
                                {
                                    co_yield &out;
                                    shape(out, n.out);
                                }
                            }
                            std::vector<datum> kv = in_row.keys;
                            for (size_t k = 0; k < kv.size(); ++k)
                                if (!in_row.key_nulls[k])
                                    copy_value(ktypes[k], in_row.keys[k], p.key_arena, kv[k]);
                            gi = new_group(std::move(kv), in_row.key_nulls);
                            index_group();
                            if (!sorted && depth < 4 && e.opt.work_mem && p.bytes(per_group) > hash_mem(e.opt))
                                spilling = true;
                        }
                    }
                    group& g = p.groups[gi];
                    for (size_t a = 0; a < n.aggs.size(); ++a)
                    {
                        if (in_row.skip[a])
                            continue;
                        if (!feed(n.aggs[a], g.aggs[a], in_row.args[a], in_row.arg_nulls[a], arg_types[a], cx, p.state_bytes, err))
                        {
                            e.fail(err);
                            SQL_FAIL();
                        }
                    }
                }
            }
            // The partitions' rest written, each a pass of its own after this one.
            for (agg_partition& pt : parts)
            {
                if (pt.chunk.empty() && !pt.file)
                    continue;
                if (!pt.file)
                    pt.file = std::make_unique<spill_file>(e);
                if (!pt.chunk.empty())
                {
                    uint64_t at = 0;
                    if (!co_await pt.file->append(std::string_view(pt.chunk), at))
                        SQL_FAIL();
                    pt.chunk.clear();
                }
                pt.depth = depth + 1;
                todo.push_back(std::move(pt));
            }
            for (group& g : p.groups)
            {
                if (finish_group(n, g, arg_types, e, out) != eval_status::ok)
                    SQL_FAIL();
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
            if (out.rows)
            {
                co_yield &out;
                shape(out, n.out);
            }
            if (next_part >= todo.size())
                break;
            ++next_part;
            from_child = false;
        }
        co_yield nullptr;
    }
}

// ── joins ───────────────────────────────────────────────────────────────────

// The inner side of a nested loop runs again for the next outer row and reuses its batch, so its values are copied.
void put_joined_copy(batch& out, const batch* l, uint16_t lr, size_t lcols, const batch* r, int rr)
{
    const uint16_t o = out.rows++;
    for (size_t c = 0; c < lcols && c < out.cols.size(); ++c)
    {
        out.cols[c].values[o] = l->cols[c].values[lr];
        out.cols[c].set_null(o, l->cols[c].null(lr));
    }
    for (size_t c = lcols; c < out.cols.size(); ++c)
    {
        if (rr < 0 || !r || r->cols[c - lcols].null(static_cast<uint16_t>(rr)))
        {
            out.cols[c].set_null(o, true);
            continue;
        }
        copy_value(out.cols[c].type, r->cols[c - lcols].values[rr], out.values, out.cols[c].values[o]);
        out.cols[c].set_null(o, false);
    }
}

void put_joined(batch& out, const batch* l, uint16_t lr, size_t lcols, const batch* r, int rr)
{
    const uint16_t o = out.rows++;
    for (size_t c = 0; c < lcols && c < out.cols.size(); ++c)
    {
        out.cols[c].values[o] = l->cols[c].values[lr];
        out.cols[c].set_null(o, l->cols[c].null(lr));
    }
    for (size_t c = lcols; c < out.cols.size(); ++c)
    {
        if (rr < 0 || !r)
            out.cols[c].set_null(o, true);
        else
        {
            out.cols[c].values[o] = r->cols[c - lcols].values[rr];
            out.cols[c].set_null(o, r->cols[c - lcols].null(static_cast<uint16_t>(rr)));
        }
    }
}

// A left row and an inner one side by side, as the join condition reads them.
void combine(batch& comb, const batch& l, uint16_t lr, const batch& r)
{
    comb.reset(l.cols.size() + r.cols.size());
    comb.rows = r.rows;
    for (size_t c = 0; c < l.cols.size(); ++c)
    {
        comb.cols[c].type = l.cols[c].type;
        for (uint16_t i = 0; i < r.rows; ++i)
        {
            comb.cols[c].values[i] = l.cols[c].values[lr];
            comb.cols[c].set_null(i, l.cols[c].null(lr));
        }
    }
    for (size_t c = 0; c < r.cols.size(); ++c)
    {
        comb.cols[l.cols.size() + c].type = r.cols[c].type;
        std::copy(r.cols[c].values, r.cols[c].values + r.rows, comb.cols[l.cols.size() + c].values);
        std::copy(std::begin(r.cols[c].nulls), std::end(r.cols[c].nulls), comb.cols[l.cols.size() + c].nulls);
    }
}

stream nested_loop_op(const nested_loop_node& n, env& e, const row_ref* outer)
{
    stream left = build(*n.children[0], e, outer);
    row_ref inner_outer;
    stream inner = build(*n.children[1], e, n.inner_reads_left ? &inner_outer : outer);
    evaluator ev;
    batch out, comb;
    const size_t lcols = n.children[0]->out.size();
    const bool semi = n.type == join_type::semi, anti = n.type == join_type::anti;
    if (n.type == join_type::right || n.type == join_type::full)
    {
        // RIGHT and FULL: the inner side, which no outer row parameterizes then, read once and kept with a flag of
        // whether a row matched, its unmatched rows given at the end.
        row_buffer inner_rows;
        batch ib;
        for (;;)
        {
            inner_outer.clear();
            if (outer)
            {
                inner_outer.values.assign(lcols, datum{});
                inner_outer.nulls.assign(lcols, true);
                inner_outer.values.insert(inner_outer.values.end(), outer->values.begin(), outer->values.end());
                inner_outer.nulls.insert(inner_outer.nulls.end(), outer->nulls.begin(), outer->nulls.end());
            }
            inner_rows.clear();
            for (;;)
            {
                const batch* r = co_await inner.next();
                if (e.failed())
                    SQL_FAIL();
                if (!r)
                    break;
                for (uint16_t i = 0; i < r->rows; ++i)
                    inner_rows.add(*r, i);
            }
            std::vector<bool> inner_matched(inner_rows.rows.size(), false);
            shape(out, n.out);
            for (;;)
            {
                const batch* l = co_await left.next();
                if (e.failed())
                    SQL_FAIL();
                if (!l)
                    break;
                for (uint16_t lr = 0; lr < l->rows; ++lr)
                {
                    bool matched = false;
                    for (size_t at = 0; at < inner_rows.rows.size();)
                    {
                        shape(ib, n.children[1]->out);
                        const size_t from = at;
                        while (at < inner_rows.rows.size() && ib.rows < batch_rows)
                            inner_rows.put(at++, ib);
                        const column* keep = nullptr;
                        if (n.on)
                        {
                            combine(comb, *l, lr, ib);
                            SQL_TRY_EVAL(run_program(*n.on, &comb, comb.rows, outer, e, ev));
                            keep = &ev.regs[n.on->result];
                        }
                        for (uint16_t i = 0; i < ib.rows; ++i)
                        {
                            if (keep && (keep->null(i) || !keep->values[i].b))
                                continue;
                            matched = true;
                            inner_matched[from + i] = true;
                            put_joined(out, l, lr, lcols, &ib, i);
                            if (out.rows == batch_rows)
                            {
                                co_yield &out;
                                shape(out, n.out);
                            }
                        }
                    }
                    if (!matched && n.type == join_type::full)
                    {
                        put_joined(out, l, lr, lcols, nullptr, -1);
                        if (out.rows == batch_rows)
                        {
                            co_yield &out;
                            shape(out, n.out);
                        }
                    }
                }
                if (out.rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
            for (size_t i = 0; i < inner_rows.rows.size(); ++i)
            {
                if (inner_matched[i])
                    continue;
                const uint16_t o = out.rows++;
                for (size_t c = 0; c < lcols; ++c)
                    out.cols[c].set_null(o, true);
                for (size_t c = lcols; c < out.cols.size(); ++c)
                {
                    out.cols[c].values[o] = inner_rows.rows[i][c - lcols];
                    out.cols[c].set_null(o, inner_rows.nulls[i][c - lcols]);
                }
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
            if (out.rows)
                co_yield &out;
            co_yield nullptr;
        }
    }
    for (;;)
    {
        shape(out, n.out);
        for (;;)
        {
            const batch* l = co_await left.next();
            if (e.failed())
                SQL_FAIL();
            if (!l)
                break;
            for (uint16_t lr = 0; lr < l->rows; ++lr)
            {
                // The inner side's outer row: this left row, then the loop's own outer row.
                inner_outer.clear();
                for (size_t c = 0; c < l->cols.size(); ++c)
                {
                    inner_outer.values.push_back(l->cols[c].values[lr]);
                    inner_outer.nulls.push_back(l->cols[c].null(lr));
                }
                if (outer)
                {
                    inner_outer.values.insert(inner_outer.values.end(), outer->values.begin(), outer->values.end());
                    inner_outer.nulls.insert(inner_outer.nulls.end(), outer->nulls.begin(), outer->nulls.end());
                }
                bool matched = false, round_done = false;
                for (;;)
                {
                    const batch* r = co_await inner.next();
                    if (e.failed())
                        SQL_FAIL();
                    if (!r)
                    {
                        round_done = true;
                        break;
                    }
                    if (matched && (semi || anti))
                        continue;   // the round is read to its end so the inner side starts the next one fresh
                    const column* keep = nullptr;
                    if (n.on)
                    {
                        combine(comb, *l, lr, *r);
                        SQL_TRY_EVAL(run_program(*n.on, &comb, comb.rows, outer, e, ev));
                        keep = &ev.regs[n.on->result];
                    }
                    for (uint16_t rr = 0; rr < r->rows; ++rr)
                    {
                        if (keep && (keep->null(rr) || !keep->values[rr].b))
                            continue;
                        matched = true;
                        if (semi || anti)
                            break;
                        put_joined_copy(out, l, lr, lcols, r, rr);
                        if (out.rows == batch_rows)
                        {
                            co_yield &out;
                            shape(out, n.out);
                        }
                    }
                }
                (void)round_done;
                if ((semi && matched) || (anti && !matched) || (n.type == join_type::left && !matched))
                {
                    put_joined(out, l, lr, semi || anti ? out.cols.size() : lcols, nullptr, -1);
                    if (out.rows == batch_rows)
                    {
                        co_yield &out;
                        shape(out, n.out);
                    }
                }
            }
            // The left batch stays valid until the next one is asked for, so what points into it goes up first.
            if (out.rows)
            {
                co_yield &out;
                shape(out, n.out);
            }
        }
        co_yield nullptr;
    }
}

stream hash_join_op(const hash_join_node& n, env& e, const row_ref* outer)
{
    stream left = build(*n.children[0], e, outer);
    stream right = build(*n.children[1], e, outer);
    std::vector<evaluator> lev(n.left_keys.size()), rev(n.right_keys.size());
    evaluator xev;
    batch out, comb, rb;
    const size_t lcols = n.children[0]->out.size();
    const bool semi = n.type == join_type::semi, anti = n.type == join_type::anti;
    const bool keep_right = n.type == join_type::right || n.type == join_type::full;
    const bool keep_left = n.type == join_type::left || n.type == join_type::full;
    std::vector<type_ref> ktypes;
    for (const program& p : n.right_keys)
        ktypes.push_back(equality_type(p.type));
    // The joined rows waiting to be written, each by its left row and its right one (none: NULLs), and the columns
    // of each side some program reads; the others stay NULL.
    uint16_t lsel[batch_rows];
    uint32_t rsel[batch_rows];
    uint16_t pend = 0;
    std::vector<uint16_t> lread, rread, unread;
    for (size_t k = 0; k < n.out.size(); ++k)
        (k < n.unread.size() && n.unread[k] ? unread : k < lcols ? lread : rread).push_back(static_cast<uint16_t>(k));
    const auto reshape = [&] {
        shape(out, n.out);
        for (const uint16_t k : unread)
            std::fill(std::begin(out.cols[k].nulls), std::end(out.cols[k].nulls), ~uint64_t{0});
    };
    for (;;)
    {
        // The right side built: its rows, and per key the chain of its rows in their order.
        row_buffer build_rows;
        group_index table;
        table.setup(ktypes);
        std::vector<uint32_t> first, last, next;   // per key its first and last row; per row the key's next one
        std::vector<datum> kv;   // a row's key, its room kept from row to row
        std::vector<bool> kn;
        std::string key_buf;
        bool right_has_null = false;
        // The key in kv/kn: its hash and, of integers, its words; else its encoding in key_buf.
        group_index::ikey ik;
        const auto hash_key = [&] {
            if (table.ints())
            {
                ik = group_index::ikey{};
                for (size_t k = 0; k < kv.size(); ++k)
                    ik.w[k] = table.word(k, kv[k]);
                return table.hash(ik);
            }
            encode_values_to(ktypes, kv, kn, key_buf);
            return group_index::hash(key_buf);
        };
        for (;;)
        {
            const batch* r = co_await right.next();
            if (e.failed())
                SQL_FAIL();
            if (!r)
                break;
            for (size_t k = 0; k < n.right_keys.size(); ++k)
                SQL_TRY_EVAL(run_program(n.right_keys[k], r, r->rows, outer, e, rev[k]));
            for (uint16_t i = 0; i < r->rows; ++i)
            {
                kv.assign(n.right_keys.size(), datum{});
                kn.assign(n.right_keys.size(), false);
                bool any_null = false;
                for (size_t k = 0; k < n.right_keys.size(); ++k)
                {
                    const column& c = rev[k].regs[n.right_keys[k].result];
                    kn[k] = c.null(i);
                    any_null = any_null || kn[k];
                    if (!kn[k])
                        kv[k] = c.values[i];
                }
                build_rows.add(*r, i);
                next.push_back(group_index::none);
                if (any_null)
                {
                    right_has_null = true;
                    continue;   // a NULL key matches nothing, though an outer join still keeps its row
                }
                const uint64_t h = hash_key();
                const auto row = static_cast<uint32_t>(build_rows.rows.size() - 1);
                const uint32_t g = table.ints() ? table.find(h, ik) : table.find(h, key_buf);
                if (g == group_index::none)
                {
                    if (table.ints())
                        table.add(h, ik);
                    else
                        table.add(h, build_rows.a.copy(key_buf).view());
                    first.push_back(row);
                    last.push_back(row);
                }
                else
                {
                    next[last[g]] = row;
                    last[g] = row;
                }
            }
        }
        std::vector<bool> right_matched(build_rows.rows.size(), false);
        const auto write_pending = [&](const batch& lb) {
            const uint16_t o = out.rows;
            for (const uint16_t k : lread)
            {
                const column& src = lb.cols[k];
                column& dst = out.cols[k];
                for (uint16_t i = 0; i < pend; ++i)
                {
                    dst.values[o + i] = src.values[lsel[i]];
                    dst.set_null(o + i, src.null(lsel[i]));
                }
            }
            for (const uint16_t k : rread)
            {
                column& dst = out.cols[k];
                const size_t rc = k - lcols;
                for (uint16_t i = 0; i < pend; ++i)
                {
                    if (rsel[i] == group_index::none)
                    {
                        dst.set_null(o + i, true);
                        continue;
                    }
                    dst.values[o + i] = build_rows.rows[rsel[i]][rc];
                    dst.set_null(o + i, build_rows.nulls[rsel[i]][rc]);
                }
            }
            out.rows = static_cast<uint16_t>(o + pend);
            pend = 0;
        };
        reshape();
        shape(rb, n.children[1]->out);
        for (;;)
        {
            const batch* l = co_await left.next();
            if (e.failed())
                SQL_FAIL();
            if (!l)
                break;
            for (size_t k = 0; k < n.left_keys.size(); ++k)
                SQL_TRY_EVAL(run_program(n.left_keys[k], l, l->rows, outer, e, lev[k]));
            for (uint16_t lr = 0; lr < l->rows; ++lr)
            {
                kv.assign(n.left_keys.size(), datum{});
                kn.assign(n.left_keys.size(), false);
                bool any_null = false;
                for (size_t k = 0; k < n.left_keys.size(); ++k)
                {
                    const column& c = lev[k].regs[n.left_keys[k].result];
                    kn[k] = c.null(lr);
                    any_null = any_null || kn[k];
                    if (!kn[k])
                        kv[k] = c.values[lr];
                }
                bool matched = false;
                const uint64_t h = any_null ? 0 : hash_key();
                const uint32_t g = any_null ? group_index::none : table.ints() ? table.find(h, ik) : table.find(h, key_buf);
                if (g != group_index::none && !n.extra)
                {
                    // Every row of the key matches: its pair waits to be written with the others, column by column.
                    matched = true;
                    for (uint32_t c = first[g]; c != group_index::none; c = next[c])
                    {
                        if (keep_right)
                            right_matched[c] = true;
                        if (semi || anti)
                            break;
                        lsel[pend] = lr;
                        rsel[pend] = c;
                        if (out.rows + ++pend == batch_rows)
                        {
                            write_pending(*l);
                            co_yield &out;
                            reshape();
                        }
                    }
                }
                else if (g != group_index::none)
                {
                    write_pending(*l);
                    // The candidates in batches, for the rest of the ON clause.
                    for (uint32_t at = first[g]; at != group_index::none;)
                    {
                        shape(rb, n.children[1]->out);
                        uint32_t cands[batch_rows];
                        while (at != group_index::none && rb.rows < batch_rows)
                        {
                            cands[rb.rows] = at;
                            build_rows.put(at, rb);
                            at = next[at];
                        }
                        combine(comb, *l, lr, rb);
                        SQL_TRY_EVAL(run_program(*n.extra, &comb, comb.rows, outer, e, xev));
                        const column* keep = &xev.regs[n.extra->result];
                        for (uint16_t i = 0; i < rb.rows; ++i)
                        {
                            if (keep->null(i) || !keep->values[i].b)
                                continue;
                            matched = true;
                            right_matched[cands[i]] = true;
                            if (semi || anti)
                                break;
                            put_joined(out, l, lr, lcols, &rb, i);
                            if (out.rows == batch_rows)
                            {
                                co_yield &out;
                                reshape();
                            }
                        }
                        if (matched && (semi || anti))
                            break;
                    }
                }
                // NOT IN's anti join: a NULL on either side leaves no row.
                const bool null_blocks = n.null_aware && (any_null || right_has_null) && !(build_rows.rows.empty());
                if ((semi && matched) || (anti && !matched && !null_blocks) || (keep_left && !matched))
                {
                    lsel[pend] = lr;
                    rsel[pend] = group_index::none;
                    if (out.rows + ++pend == batch_rows)
                    {
                        write_pending(*l);
                        co_yield &out;
                        reshape();
                    }
                }
            }
            write_pending(*l);
            if (out.rows)
            {
                co_yield &out;
                reshape();
            }
        }
        if (keep_right)
        {
            // The right rows nothing matched, with NULLs for the left side.
            for (size_t i = 0; i < build_rows.rows.size(); ++i)
            {
                if (right_matched[i])
                    continue;
                const uint16_t o = out.rows++;
                for (size_t c = 0; c < lcols; ++c)
                    out.cols[c].set_null(o, true);
                for (size_t c = lcols; c < out.cols.size(); ++c)
                {
                    out.cols[c].values[o] = build_rows.rows[i][c - lcols];
                    out.cols[c].set_null(o, build_rows.nulls[i][c - lcols]);
                }
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    reshape();
                }
            }
        }
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

// A merge join's inputs come sorted on the keys; its output keeps the left order, as the hash join over the right
// side does, so it runs as one (right and full joins give the unmatched right rows at the end).
stream merge_join_op(const merge_join_node& n, env& e, const row_ref* outer)
{
    stream left = build(*n.children[0], e, outer);
    stream right = build(*n.children[1], e, outer);
    std::vector<evaluator> lev(n.left_keys.size()), rev(n.right_keys.size());
    evaluator xev;
    batch out, comb, rb;
    const size_t lcols = n.children[0]->out.size();
    const bool semi = n.type == join_type::semi, anti = n.type == join_type::anti;
    const bool keep_right = n.type == join_type::right || n.type == join_type::full;
    const bool keep_left = n.type == join_type::left || n.type == join_type::full;
    std::vector<type_ref> ktypes;
    for (const program& p : n.right_keys)
        ktypes.push_back(equality_type(p.type));
    for (;;)
    {
        row_buffer build_rows;
        std::unordered_map<std::string, std::vector<size_t>> table;
        std::vector<datum> kv;   // a row's key, its room kept from row to row
        std::vector<bool> kn;
        std::string key_buf;
        for (;;)
        {
            const batch* r = co_await right.next();
            if (e.failed())
                SQL_FAIL();
            if (!r)
                break;
            for (size_t k = 0; k < n.right_keys.size(); ++k)
                SQL_TRY_EVAL(run_program(n.right_keys[k], r, r->rows, outer, e, rev[k]));
            for (uint16_t i = 0; i < r->rows; ++i)
            {
                kv.assign(n.right_keys.size(), datum{});
                kn.assign(n.right_keys.size(), false);
                bool any_null = false;
                for (size_t k = 0; k < n.right_keys.size(); ++k)
                {
                    const column& c = rev[k].regs[n.right_keys[k].result];
                    kn[k] = c.null(i);
                    any_null = any_null || kn[k];
                    if (!kn[k])
                        kv[k] = c.values[i];
                }
                build_rows.add(*r, i);
                if (!any_null)
                {
                    encode_values_to(ktypes, kv, kn, key_buf);
                    table[key_buf].push_back(build_rows.rows.size() - 1);
                }
            }
        }
        std::vector<bool> right_matched(build_rows.rows.size(), false);
        shape(out, n.out);
        for (;;)
        {
            const batch* l = co_await left.next();
            if (e.failed())
                SQL_FAIL();
            if (!l)
                break;
            for (size_t k = 0; k < n.left_keys.size(); ++k)
                SQL_TRY_EVAL(run_program(n.left_keys[k], l, l->rows, outer, e, lev[k]));
            for (uint16_t lr = 0; lr < l->rows; ++lr)
            {
                kv.assign(n.left_keys.size(), datum{});
                kn.assign(n.left_keys.size(), false);
                bool any_null = false;
                for (size_t k = 0; k < n.left_keys.size(); ++k)
                {
                    const column& c = lev[k].regs[n.left_keys[k].result];
                    kn[k] = c.null(lr);
                    any_null = any_null || kn[k];
                    if (!kn[k])
                        kv[k] = c.values[lr];
                }
                bool matched = false;
                if (!any_null)
                    if (const auto it = table.find(encode_values(ktypes, kv, kn)); it != table.end())
                    {
                        const std::vector<size_t>& cands = it->second;
                        for (size_t at = 0; at < cands.size();)
                        {
                            shape(rb, n.children[1]->out);
                            const size_t from = at;
                            while (at < cands.size() && rb.rows < batch_rows)
                                build_rows.put(cands[at++], rb);
                            const column* keep = nullptr;
                            if (n.extra)
                            {
                                combine(comb, *l, lr, rb);
                                SQL_TRY_EVAL(run_program(*n.extra, &comb, comb.rows, outer, e, xev));
                                keep = &xev.regs[n.extra->result];
                            }
                            for (uint16_t i = 0; i < rb.rows; ++i)
                            {
                                if (keep && (keep->null(i) || !keep->values[i].b))
                                    continue;
                                matched = true;
                                right_matched[cands[from + i]] = true;
                                if (semi || anti)
                                    break;
                                put_joined(out, l, lr, lcols, &rb, i);
                                if (out.rows == batch_rows)
                                {
                                    co_yield &out;
                                    shape(out, n.out);
                                }
                            }
                            if (matched && (semi || anti))
                                break;
                        }
                    }
                if ((semi && matched) || (anti && !matched) || (keep_left && !matched))
                {
                    put_joined(out, l, lr, semi || anti ? out.cols.size() : lcols, nullptr, -1);
                    if (out.rows == batch_rows)
                    {
                        co_yield &out;
                        shape(out, n.out);
                    }
                }
            }
            if (out.rows)
            {
                co_yield &out;
                shape(out, n.out);
            }
        }
        if (keep_right)
            for (size_t i = 0; i < build_rows.rows.size(); ++i)
            {
                if (right_matched[i])
                    continue;
                const uint16_t o = out.rows++;
                for (size_t c = 0; c < lcols; ++c)
                    out.cols[c].set_null(o, true);
                for (size_t c = lcols; c < out.cols.size(); ++c)
                {
                    out.cols[c].values[o] = build_rows.rows[i][c - lcols];
                    out.cols[c].set_null(o, build_rows.nulls[i][c - lcols]);
                }
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

// ── append, set operations, materialize ─────────────────────────────────────

stream append_op(const append_node& n, env& e, const row_ref* outer)
{
    // The leaves the parameters' values leave no row in are not read (a NULL one leaves none in any).
    std::vector<bool> keep;
    if (n.router && n.leaf_of.size() == n.children.size())
    {
        partition_router::limits lim(n.key_types.size());
        bool none = false;
        for (const append_node::by_param& b : n.by_params)
        {
            if (b.param >= e.params.values.size() || e.params.nulls[b.param])
            {
                none = true;
                break;
            }
            const datum& d = e.params.values[b.param];
            if (b.op == '=')
            {
                lim.eq_known[b.column] = true;
                lim.eq[b.column] = d;
                continue;
            }
            std::string key;
            row_part_key(n.key_types[b.column], d, key);
            const bool lower = b.op == '>' || b.op == 'g';
            std::string& at = lower ? lim.lo[b.column] : lim.hi[b.column];
            if (at.empty() || (lower ? key > at : key < at))
            {
                at = key;
                (lower ? lim.lo_incl : lim.hi_incl)[b.column] = b.op == 'g' || b.op == 'l';
            }
        }
        keep = none ? std::vector<bool>(n.router->leaves().size(), false) : n.router->prune(lim);
    }
    std::vector<stream> kids;
    for (size_t i = 0; i < n.children.size(); ++i)
        if (keep.empty() || (n.leaf_of[i] < keep.size() && keep[n.leaf_of[i]]))
            kids.push_back(build(*n.children[i], e, outer));
    for (;;)
    {
        for (stream& k : kids)
            for (;;)
            {
                const batch* b = co_await k.next();
                if (e.failed())
                    SQL_FAIL();
                if (!b)
                    break;
                co_yield b;
            }
        co_yield nullptr;
    }
}

stream set_op_op(const set_op_node& n, env& e, const row_ref* outer)
{
    stream l = build(*n.children[0], e, outer);
    stream r = build(*n.children[1], e, outer);
    batch out;
    for (;;)
    {
        // Rows by their encoding (NULLs equal, as set operations compare): the first copy of each and how often.
        row_buffer rows;
        std::unordered_map<std::string, std::pair<size_t, int64_t>> left, right;
        std::vector<std::string> order;
        const auto take = [&](const batch& b, bool is_left) {
            std::vector<type_ref> t;
            for (const column& c : b.cols)
                t.push_back(c.type);
            for (uint16_t i = 0; i < b.rows; ++i)
            {
                std::vector<datum> v(b.cols.size());
                std::vector<bool> nn(b.cols.size());
                for (size_t c = 0; c < b.cols.size(); ++c)
                {
                    nn[c] = b.cols[c].null(i);
                    if (!nn[c])
                        v[c] = b.cols[c].values[i];
                }
                const std::string k = encode_values(t, v, nn);
                auto& m = is_left ? left : right;
                auto it = m.find(k);
                if (it == m.end())
                {
                    size_t at = SIZE_MAX;
                    if (!left.contains(k) && !right.contains(k))
                    {
                        rows.add(b, i);
                        at = rows.rows.size() - 1;
                        order.push_back(k);
                    }
                    else
                        at = left.contains(k) ? left[k].first : right[k].first;
                    m.emplace(k, std::make_pair(at, 1));
                }
                else
                    ++it->second.second;
            }
        };
        for (int side = 0; side < 2; ++side)
            for (;;)
            {
                const batch* b = co_await (side == 0 ? l : r).next();
                if (e.failed())
                    SQL_FAIL();
                if (!b)
                    break;
                take(*b, side == 0);
            }
        shape(out, n.out);
        for (const std::string& k : order)
        {
            const auto li = left.find(k), ri = right.find(k);
            const int64_t lc = li == left.end() ? 0 : li->second.second, rc = ri == right.end() ? 0 : ri->second.second;
            const size_t at = li != left.end() ? li->second.first : ri->second.first;
            int64_t times = 0;
            switch (n.op)
            {
            case set_op_node::op_kind::union_: times = n.all ? lc + rc : 1; break;
            case set_op_node::op_kind::intersect: times = n.all ? std::min(lc, rc) : (lc && rc ? 1 : 0); break;
            case set_op_node::op_kind::except: times = n.all ? std::max<int64_t>(lc - rc, 0) : (lc && !rc ? 1 : 0); break;
            }
            for (int64_t t = 0; t < times; ++t)
            {
                rows.put(at, out);
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
        }
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

// A materialized child: computed in the first round, read again from the start in every later one.
stream materialize_op(const node& n, env& e, const row_ref* outer)
{
    stream child = build(*n.children[0], e, outer);
    row_buffer rows;
    bool have = false;
    batch out;
    for (;;)
    {
        if (!have)
        {
            for (;;)
            {
                const batch* b = co_await child.next();
                if (e.failed())
                    SQL_FAIL();
                if (!b)
                    break;
                for (uint16_t i = 0; i < b->rows; ++i)
                    rows.add(*b, i);
            }
            have = true;
        }
        shape(out, n.out);
        for (size_t i = 0; i < rows.rows.size(); ++i)
        {
            rows.put(i, out);
            if (out.rows == batch_rows)
            {
                co_yield &out;
                shape(out, n.out);
            }
        }
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

}   // namespace

namespace
{

stream cte_scan_op(const cte_scan_node& n, env& e, const row_ref* outer)
{
    if (n.correlated)
    {
        // A WITH query reading the outer row is computed again at each rescan, over the row as it is then.
        const node& sub = *e.p->subplans[n.subplan];
        for (;;)
        {
            stream child = build(sub.kind == node_kind::materialize ? *sub.children[0] : sub, e, outer);
            for (;;)
            {
                const batch* b = co_await child.next();
                if (e.failed())
                    SQL_FAIL();
                if (!b)
                    break;
                co_yield b;
            }
            co_yield nullptr;
        }
    }
    batch out;
    for (;;)
    {
        // The subplan runs only as far as its readers read, as Postgres' CteScan pulls its tuplestore.
        auto& any = e.ctes[n.subplan];
        std::shared_ptr<cte_rows> slot = std::static_pointer_cast<cte_rows>(any);
        if (!slot)
        {
            slot = std::make_shared<cte_rows>();
            // The rows are kept here, so the Materialize the planner put over the query is passed over.
            const node& sub = *e.p->subplans[n.subplan];
            slot->child = build(sub.kind == node_kind::materialize ? *sub.children[0] : sub, e, nullptr);
            any = slot;
        }
        shape(out, n.out);
        for (size_t i = 0;; ++i)
        {
            while (i >= slot->rows.rows.size() && !slot->done)
            {
                // What is here goes out before the subplan runs on: a reader that stops early stops it.
                // Another reader may have run the subplan on, or to its end, while this one was yielded: checked again.
                if (out.rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                    continue;
                }
                const batch* b = co_await slot->child.next();
                if (e.failed())
                    SQL_FAIL();
                if (!b)
                {
                    slot->done = true;
                    slot->child = stream();
                    break;
                }
                for (uint16_t r = 0; r < b->rows; ++r)
                    slot->rows.add(*b, r);
            }
            if (i >= slot->rows.rows.size())
                break;
            slot->rows.put(i, out);
            if (out.rows == batch_rows)
            {
                co_yield &out;
                shape(out, n.out);
            }
        }
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

// ── WITH RECURSIVE ──────────────────────────────────────────────────────────

// Whether `n` reads the worktable `id`, itself or through a WITH query it scans.
bool reads_worktable(const node& n, uint32_t id, const plan& p)
{
    if (n.kind == node_kind::worktable_scan && static_cast<const worktable_scan_node&>(n).id == id)
        return true;
    if (n.kind == node_kind::cte_scan && reads_worktable(*p.subplans[static_cast<const cte_scan_node&>(n).subplan], id, p))
        return true;
    for (const node_ptr& c : n.children)
        if (reads_worktable(*c, id, p))
            return true;
    return false;
}

// The WITH queries `n` scans that read the worktable `id`, which each round of its recursive term computes again.
void per_round_ctes(const node& n, uint32_t id, const plan& p, std::vector<uint32_t>& out)
{
    if (n.kind == node_kind::cte_scan)
    {
        const uint32_t sp = static_cast<const cte_scan_node&>(n).subplan;
        if (std::find(out.begin(), out.end(), sp) == out.end() && reads_worktable(*p.subplans[sp], id, p))
        {
            out.push_back(sp);
            per_round_ctes(*p.subplans[sp], id, p, out);
        }
    }
    for (const node_ptr& c : n.children)
        per_round_ctes(*c, id, p, out);
}

// The first child's rows, then the second's over the rows the round before gave, until a round gives none; each
// row goes out as it comes, as Postgres' RecursiveUnion returns it, so a reader that stops early stops the recursion.
stream recursive_union_op(const recursive_union_node& n, env& e, const row_ref* outer)
{
    stream first = build(*n.children[0], e, outer);
    stream rest = build(*n.children[1], e, outer);
    std::vector<uint32_t> per_round;
    per_round_ctes(*n.children[1], n.id, *e.p, per_round);
    batch out;
    for (;;)
    {
        std::unordered_set<std::string> seen;
        // This round's new rows, the next round's worktable; the one before lives on only while a reader holds it.
        auto cur = std::make_shared<row_buffer>();
        // A row new to the output (always with UNION ALL) goes out and into the next round's worktable.
        const auto take = [&](const batch& b, uint16_t r) {
            if (!n.all)
            {
                std::vector<type_ref> t;
                std::vector<datum> v(b.cols.size());
                std::vector<bool> nn(b.cols.size());
                for (size_t c = 0; c < b.cols.size(); ++c)
                {
                    t.push_back(b.cols[c].type);
                    nn[c] = b.cols[c].null(r);
                    if (!nn[c])
                        v[c] = b.cols[c].values[r];
                }
                if (!seen.insert(encode_values(t, v, nn)).second)
                    return;
            }
            cur->add(b, r);
        };
        for (stream* s = &first;;)
        {
            for (;;)
            {
                const batch* b = co_await s->next();
                if (e.failed())
                    SQL_FAIL();
                if (!b)
                    break;
                const size_t had = cur->rows.size();
                for (uint16_t r = 0; r < b->rows; ++r)
                    take(*b, r);
                shape(out, n.out);
                for (size_t i = had; i < cur->rows.size(); ++i)
                {
                    cur->put(i, out);
                    if (out.rows == batch_rows)
                    {
                        co_yield &out;
                        shape(out, n.out);
                    }
                }
                if (out.rows)
                    co_yield &out;
            }
            if (cur->rows.empty())
                break;
            e.ctes_work[n.id] = std::exchange(cur, std::make_shared<row_buffer>());
            for (const uint32_t sp : per_round)
                e.ctes.erase(sp);
            s = &rest;
            co_await checkpoint_awaiter{e};
        }
        e.ctes_work.erase(n.id);
        co_yield nullptr;
    }
}

// The rows the last round of its recursive union gave.
stream worktable_scan_op(const worktable_scan_node& n, env& e, const row_ref* outer)
{
    (void)outer;
    batch out;
    for (;;)
    {
        const auto it = e.ctes_work.find(n.id);
        const std::shared_ptr<row_buffer> work = it == e.ctes_work.end() ? nullptr : std::static_pointer_cast<row_buffer>(it->second);
        shape(out, n.out);
        if (work)
            for (size_t i = 0; i < work->rows.size(); ++i)
            {
                work->put(i, out);
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

// ── COPY FROM STDIN ─────────────────────────────────────────────────────────

stream copy_source_op(const copy_source_node& n, env& e, const row_ref* outer)
{
    copy_reader rd(n.options, n.out.size());
    evaluator wev;
    batch out;
    std::vector<std::optional<std::string>> fields;
    std::vector<bool> quoted;
    uint64_t skipped = 0;   // rows ON_ERROR IGNORE left out
    uint64_t nulled = 0;    // rows ON_ERROR SET_NULL put a NULL in
    // A field given as DEFAULT's marker takes its column's default, made per row.
    evaluator dev, cev;
    batch value;   // one value a domain's CHECK reads
    value.reset(1);
    batch none;
    none.reset(0);
    none.rows = 1;
    if (n.options.header_match)
        rd.expect_header(n.names);
    e.copy.relation = n.relation;
    e.copy.reader = &rd;
    // The rows' places point into this frame's reader, so they go with it, however the statement ends.
    struct unhook
    {
        env& e;
        ~unhook()
        {
            e.copy.lines.clear();
            e.copy.row = UINT16_MAX;
            e.copy.reader = nullptr;
        }
    } unhooked{e};
    // Made once: an error object per row costs its strings' construction on every row that has none.
    db_error err;
    for (;;)
    {
        shape(out, n.out);
        e.copy.lines.clear();
        e.copy.row = UINT16_MAX;
        rd.hold(false);
        // The reader is fed while it holds less than the session may, so what the client sends past that waits in the
        // session's buffer, which stops reading the client when full; a row longer than that takes it all.
        bool starved = false;
        for (;;)
        {
            // What came in so far goes to the reader; it gives the rows that are whole.
            if (!e.copy.bytes.empty() && (starved || rd.buffered() < env::copy_feed::room))
            {
                starved = false;
                const bool full = e.copy.bytes.size() >= env::copy_feed::room;
                rd.feed(e.copy.bytes);
                e.copy.bytes.clear();
                if (full && e.copy.drained)
                    e.copy.drained();
            }
            if (!err.sqlstate.empty())
                err = db_error{};
            // The end is the end only once every byte that came is in the reader.
            const auto r = rd.next(fields, quoted, e.copy.done && e.copy.bytes.empty(), err);
            if (r == copy_reader::result::error)
            {
                err.context = "COPY " + n.relation + ", line " + std::to_string(rd.line()) + err.context;
                e.fail(std::move(err));
                SQL_FAIL();
            }
            if (r == copy_reader::result::end)
                break;
            if (r == copy_reader::result::more)
            {
                // The lines whole before CopyFail are read first, so the line is the one it was waiting for, as
                // Postgres' cur_lineno counts it.
                if (e.copy.failed)
                {
                    db_error f{"57014", "COPY from stdin failed: " + e.copy.message};
                    f.context = "COPY " + n.relation + ", line " + std::to_string(rd.line() + 1);
                    e.fail(std::move(f));
                    SQL_FAIL();
                }
                if (out.rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                    e.copy.lines.clear();
                    e.copy.row = UINT16_MAX;
                    rd.hold(false);
                }
                if (!e.copy.bytes.empty())
                {
                    starved = true;
                    continue;
                }
                // Until the session hands over more (or the end).
                const auto wait_arm = [slot = e.copy.slot](std::function<void()> cb) {
                    if (slot->fired)
                    {
                        slot->fired = false;
                        return cb();
                    }
                    slot->wake = std::move(cb);
                };
                co_await wait_awaiter{e, wait_arm};
                continue;
            }
            // Postgres' CONTEXT: the line, or the column and its value when one does not read.
            const auto where = [&](std::string m, const std::string* column, std::string_view value) {
                db_error x{"22P04", std::move(m)};
                x.context = "COPY " + n.relation + ", line " + std::to_string(rd.line()) +
                            (column ? ", column " + *column : std::string()) + ": \"" + copy_printout(value) + "\"";
                return x;
            };
            if (fields.size() > n.out.size())
            {
                e.fail(where("extra data after last expected column", nullptr, rd.raw()));
                SQL_FAIL();
            }
            // Column by column, as Postgres reads them: a field missing, a value that does not read, in that order.
            const uint16_t o = out.rows;
            bool skip = false, row_nulled = false;
            for (size_t c = 0; c < n.out.size() && !skip; ++c)
            {
                if (c >= fields.size())
                {
                    e.fail(where("missing data for column \"" + n.names[c] + "\"", nullptr, rd.raw()));
                    SQL_FAIL();
                }
                // CSV: FORCE_NOT_NULL reads an unquoted NULL string as itself, FORCE_NULL a quoted one as NULL.
                std::optional<std::string>& f = fields[c];
                const bool q = c < quoted.size() && quoted[c];
                if (!f && !rd.defaulted(c) && c < n.force_not_null.size() && n.force_not_null[c])
                    f = n.options.null_string;
                else if (f && q && c < n.force_null.size() && n.force_null[c] && *f == n.options.null_string)
                    f.reset();
                if (!f && rd.defaulted(c))
                {
                    if (!n.defaults[c])
                    {
                        db_error x = where("unexpected default marker in COPY data", nullptr, rd.raw());
                        x.detail = "Column \"" + n.names[c] + "\" has no default value.";
                        e.fail(std::move(x));
                        SQL_FAIL();
                    }
                    SQL_TRY_EVAL(run_program(*n.defaults[c], &none, 1, outer, e, dev));
                    const column& v = dev.regs[n.defaults[c]->result];
                    out.cols[c].set_null(o, v.null(0));
                    if (!v.null(0))
                        copy_value(n.out[c], v.values[0], out.values, out.cols[c].values[o]);
                    continue;
                }
                // A NOT NULL domain's input function refuses a NULL, softly under ON_ERROR IGNORE (domain_in).
                const bool null_refused = !f && c < n.domain_not_null.size() && !n.domain_not_null[c].empty();
                if (!f && !null_refused)
                {
                    out.cols[c].set_null(o, true);
                    continue;
                }
                datum d{};
                if (null_refused)
                    err = db_error{"23502", "domain " + n.domain_not_null[c] + " does not allow null values"};
                bool read = !null_refused && from_text(n.out[c], *f, out.values, d, err, e.cx.tz);
                // The domain's CHECKs, which its input function runs, softly under ON_ERROR.
                for (const copy_source_node::domain_check& k : n.domain_checks)
                {
                    if (!read || k.column != c)
                        continue;
                    value.cols[0].type = n.out[c];
                    value.cols[0].values[0] = d;
                    value.cols[0].set_null(0, false);
                    value.rows = 1;
                    SQL_TRY_EVAL(run_program(k.expr, &value, 1, outer, e, cev));
                    const column& v = cev.regs[k.expr.result];
                    if (!v.null(0) && !v.values[0].b)
                    {
                        err = db_error{"23514", "value for domain " + k.domain + " violates check constraint \"" +
                                                    k.name + "\""};
                        read = false;
                    }
                }
                if (!read)
                {
                    if (n.options.on_error_set_null)
                    {
                        // ON_ERROR SET_NULL: the value is NULL, unless the column's domain refuses one.
                        if (c < n.domain_not_null.size() && !n.domain_not_null[c].empty())
                        {
                            const std::string& dom = n.domain_not_null[c];
                            db_error x = where("domain " + dom + " does not allow null values", &n.names[c],
                                               f ? std::string_view(*f) : "");
                            if (!f)
                                x.context = "COPY " + n.relation + ", line " + std::to_string(rd.line()) +
                                            ", column " + n.names[c] + ": null input";
                            x.sqlstate = "23502";
                            x.detail = "ON_ERROR SET_NULL cannot be applied because column \"" + n.names[c] +
                                       "\" (domain " + dom + ") does not accept null values.";
                            e.fail(std::move(x));
                            SQL_FAIL();
                        }
                        if (!std::exchange(row_nulled, true))
                            ++nulled;
                        if (f && n.options.verbosity == copy_options::log_verbosity::verbose)
                        {
                            db_error note{"00000", "setting to null due to data type incompatibility at line " +
                                                       std::to_string(rd.line()) + " for column \"" + n.names[c] +
                                                       "\": \"" + copy_printout(*f) + "\""};
                            note.context = "COPY " + n.relation;
                            e.cx.host->notice(note);
                        }
                        out.cols[c].set_null(o, true);
                        continue;
                    }
                    if (n.options.on_error_ignore)
                    {
                        // ON_ERROR IGNORE: the row is skipped, and told of one by one with LOG_VERBOSITY VERBOSE.
                        ++skipped;
                        if (n.options.verbosity == copy_options::log_verbosity::verbose)
                        {
                            db_error note{"00000", "skipping row due to data type incompatibility at line " +
                                                       std::to_string(rd.line()) + " for column \"" + n.names[c] +
                                                       "\": " + (f ? "\"" + copy_printout(*f) + "\""
                                                                    : std::string("null input"))};
                            note.context = "COPY " + n.relation;
                            e.cx.host->notice(note);
                        }
                        if (n.options.reject_limit > 0 && static_cast<int64_t>(skipped) > n.options.reject_limit)
                        {
                            db_error x = where("skipped more than REJECT_LIMIT (" +
                                                   std::to_string(n.options.reject_limit) +
                                                   ") rows due to data type incompatibility",
                                               nullptr, rd.raw());
                            x.sqlstate = "22P02";
                            e.fail(std::move(x));
                            SQL_FAIL();
                        }
                        skip = true;
                        break;
                    }
                    db_error x = where(std::move(err.message), &n.names[c], f ? std::string_view(*f) : "");
                    if (!f)
                        x.context = "COPY " + n.relation + ", line " + std::to_string(rd.line()) + ", column " +
                                    n.names[c] + ": null input";
                    x.sqlstate = err.sqlstate;
                    x.detail = std::move(err.detail);
                    x.hint = std::move(err.hint);
                    e.fail(std::move(x));
                    SQL_FAIL();
                }
                out.cols[c].values[o] = d;
                out.cols[c].set_null(o, false);
            }
            if (skip)
                continue;
            ++out.rows;
            // The batch's rows keep their text in the reader until it is handed on, so no row is copied.
            rd.hold(true);
            e.copy.lines.push_back({rd.line(), {rd.raw_at(), static_cast<uint32_t>(rd.raw().size())}});
            if (n.where)
            {
                // COPY FROM ... WHERE: a row it does not take leaves.
                batch one;
                one.reset(n.out.size());
                for (size_t c = 0; c < n.out.size(); ++c)
                {
                    one.cols[c].type = n.out[c];
                    one.cols[c].values[0] = out.cols[c].values[o];
                    one.cols[c].set_null(0, out.cols[c].null(o));
                }
                one.rows = 1;
                SQL_TRY_EVAL(run_program(*n.where, &one, 1, outer, e, wev));
                const column& w = wev.regs[n.where->result];
                if (w.null(0) || !w.values[0].b)
                {
                    --out.rows;
                    e.copy.lines.pop_back();
                }
            }
            if (out.rows == batch_rows)
            {
                co_yield &out;
                shape(out, n.out);
                e.copy.lines.clear();
                e.copy.row = UINT16_MAX;
                rd.hold(false);
                co_await checkpoint_awaiter{e};
            }
        }
        if (out.rows)
            co_yield &out;
        e.copy.lines.clear();
        e.copy.row = UINT16_MAX;
        // Told once every row is in, as an error of a later row ends the COPY without them.
        if (skipped && n.options.verbosity != copy_options::log_verbosity::silent)
            e.cx.host->notice(db_error{"00000", std::to_string(skipped) + (skipped == 1 ? " row was" : " rows were") +
                                                    " skipped due to data type incompatibility"});
        if (nulled && n.options.verbosity != copy_options::log_verbosity::silent)
            e.cx.host->notice(db_error{"00000", "in " + std::to_string(nulled) + (nulled == 1 ? " row" : " rows") +
                                                    ", columns were set to null due to data type incompatibility"});
        co_yield nullptr;
    }
}

// ── window functions ────────────────────────────────────────────────────────

stream window_op(const window_node& n, env& e, const row_ref* outer)
{
    stream child = build(*n.children[0], e, outer);
    batch out;
    const size_t ccols = n.children[0]->out.size();
    for (;;)
    {
        row_buffer rows;
        // Per window: the partition and order keys of each row; per call: its arguments and filter.
        std::vector<keyed> part(n.windows.size()), ord(n.windows.size());
        std::vector<std::vector<evaluator>> pev(n.windows.size()), oev(n.windows.size());
        for (size_t w = 0; w < n.windows.size(); ++w)
        {
            pev[w].resize(n.windows[w].partition.size());
            oev[w].resize(n.windows[w].order.size());
        }
        std::vector<keyed> args(n.calls.size());
        std::vector<std::vector<evaluator>> aev(n.calls.size());
        std::vector<std::vector<sort_key>> arg_keys(n.calls.size());
        std::vector<std::vector<bool>> passes(n.calls.size());
        std::vector<evaluator> fev(n.calls.size());
        for (size_t c = 0; c < n.calls.size(); ++c)
        {
            for (const program& p : n.calls[c].args)
                arg_keys[c].push_back(sort_key{p, false, false});
            aev[c].resize(arg_keys[c].size());
        }
        for (;;)
        {
            const batch* b = co_await child.next();
            if (e.failed())
                SQL_FAIL();
            if (!b)
                break;
            for (size_t w = 0; w < n.windows.size(); ++w)
            {
                std::vector<sort_key> pk;
                for (const program& p : n.windows[w].partition)
                    pk.push_back(sort_key{p, false, false});
                SQL_TRY_EVAL(key_batch(pk, *b, outer, e, pev[w], part[w]));
                SQL_TRY_EVAL(key_batch(n.windows[w].order, *b, outer, e, oev[w], ord[w]));
            }
            for (size_t c = 0; c < n.calls.size(); ++c)
            {
                SQL_TRY_EVAL(key_batch(arg_keys[c], *b, outer, e, aev[c], args[c]));
                if (n.calls[c].filter)
                {
                    SQL_TRY_EVAL(run_program(*n.calls[c].filter, b, b->rows, outer, e, fev[c]));
                    const column& f = fev[c].regs[n.calls[c].filter->result];
                    for (uint16_t i = 0; i < b->rows; ++i)
                        passes[c].push_back(!f.null(i) && f.values[i].b);
                }
                else
                    passes[c].resize(passes[c].size() + b->rows, true);
            }
            for (uint16_t i = 0; i < b->rows; ++i)
                rows.add(*b, i);
        }
        const size_t total = rows.rows.size();
        // Each call's value per row, in the input's order.
        std::vector<std::vector<datum>> res(n.calls.size(), std::vector<datum>(total));
        std::vector<std::vector<bool>> res_null(n.calls.size(), std::vector<bool>(total, true));
        arena res_arena;
        eval_context cx = e.cx;
        arena step_arena;
        cx.out = &step_arena;
        db_error err;
        for (size_t w = 0; w < n.windows.size(); ++w)
        {
            const window_spec& ws = n.windows[w];
            std::vector<sort_key> pk;
            for (const program& p : ws.partition)
                pk.push_back(sort_key{p, false, false});
            // The rows in partition, then window order; stable, so ties keep the input's order.
            std::vector<size_t> idx(total);
            std::iota(idx.begin(), idx.end(), size_t{0});
            std::stable_sort(idx.begin(), idx.end(), [&](size_t x, size_t y) {
                const int c = compare_keys(pk, part[w].k[x], part[w].kn[x], part[w].k[y], part[w].kn[y]);
                if (c)
                    return c < 0;
                return compare_keys(ws.order, ord[w].k[x], ord[w].kn[x], ord[w].k[y], ord[w].kn[y]) < 0;
            });
            size_t ps = 0;
            while (ps < total)
            {
                size_t pe = ps + 1;
                while (pe < total && compare_keys(pk, part[w].k[idx[ps]], part[w].kn[idx[ps]], part[w].k[idx[pe]],
                                                  part[w].kn[idx[pe]]) == 0)
                    ++pe;
                const size_t len = pe - ps;
                // Peer groups: rows equal on the window's order.
                std::vector<size_t> peer_start(len), peer_end(len), group_no(len);
                for (size_t i = 0, g = 0; i < len;)
                {
                    size_t j = i + 1;
                    while (j < len && compare_keys(ws.order, ord[w].k[idx[ps + i]], ord[w].kn[idx[ps + i]],
                                                   ord[w].k[idx[ps + j]], ord[w].kn[idx[ps + j]]) == 0)
                        ++j;
                    for (size_t k = i; k < j; ++k)
                    {
                        peer_start[k] = i;
                        peer_end[k] = j;
                        group_no[k] = g;
                    }
                    ++g;
                    i = j;
                }
                const size_t groups = len ? group_no[len - 1] + 1 : 0;
                // The frame of row i of the partition: [begin, end) by its mode and edges.
                const auto offset_of_edge = [&](const frame_edge& fe, size_t i, int64_t& v) -> bool {
                    if (!fe.offset)
                        return true;
                    evaluator oe;
                    datum d{};
                    bool null = false;
                    if (run_scalar(*fe.offset, outer, e, oe, d, null) != eval_status::ok)
                        return false;
                    (void)i;
                    if (null)
                    {
                        err = db_error{"22004", "frame starting offset must not be null"};
                        return false;
                    }
                    v = fe.offset->type.oid == types::int4 ? d.i32 : fe.offset->type.oid == types::int2 ? d.i16 : d.i64;
                    if (v < 0)
                    {
                        err = db_error{"22013", "frame starting offset must not be negative"};
                        return false;
                    }
                    return true;
                };
                int64_t start_off = 0, end_off = 0;
                if (!offset_of_edge(ws.start, 0, start_off) || !offset_of_edge(ws.end, 0, end_off))
                {
                    if (!err.sqlstate.empty())
                        e.fail(err);
                    else if (!e.failed())
                        e.fail("0A000", "a frame offset that is not a constant");
                    SQL_FAIL();
                }
                const auto frame = [&](size_t i, size_t& fb, size_t& fend) {
                    const auto edge = [&](const frame_edge& fe, int64_t off, bool is_end) -> size_t {
                        using k = frame_edge::kind;
                        switch (fe.k)
                        {
                        case k::unbounded_preceding: return 0;
                        case k::unbounded_following: return len;
                        case k::current_row:
                            if (ws.frame_mode == window_spec::mode::rows)
                                return is_end ? i + 1 : i;
                            return is_end ? peer_end[i] : peer_start[i];
                        case k::preceding:
                        case k::following:
                        {
                            const int64_t sgn = fe.k == k::preceding ? -1 : 1;
                            if (ws.frame_mode == window_spec::mode::rows)
                            {
                                const int64_t at = static_cast<int64_t>(i) + sgn * off + (is_end ? 1 : 0);
                                return static_cast<size_t>(std::clamp<int64_t>(at, 0, static_cast<int64_t>(len)));
                            }
                            if (ws.frame_mode == window_spec::mode::groups)
                            {
                                const int64_t g = static_cast<int64_t>(group_no[i]) + sgn * off;
                                if (g < 0)
                                    return 0;
                                if (g >= static_cast<int64_t>(groups))
                                    return len;
                                // The first row of group g (start) or the end of it.
                                size_t r = 0;
                                while (r < len && static_cast<int64_t>(group_no[r]) < g)
                                    ++r;
                                if (is_end)
                                    while (r < len && static_cast<int64_t>(group_no[r]) == g)
                                        ++r;
                                return r;
                            }
                            // RANGE with an offset: by the single order key's value plus or minus the offset.
                            if (ws.order.size() != 1)
                                return is_end ? len : 0;
                            const datum& cur = ord[w].k[idx[ps + i]][0];
                            const bool cur_null = ord[w].kn[idx[ps + i]][0];
                            const type_oid t = ws.order[0].expr.type.oid;
                            const bool desc = ws.order[0].desc;
                            const auto value = [&](size_t r) -> double {
                                const datum& d = ord[w].k[idx[ps + r]][0];
                                switch (t)
                                {
                                case types::int2: return d.i16;
                                case types::int4: return d.i32;
                                case types::float4: return d.f32;
                                case types::float8: return d.f64;
                                case types::numeric: return d.num->to_double();
                                default: return static_cast<double>(d.i64);
                                }
                            };
                            if (cur_null)
                                return is_end ? peer_end[i] : peer_start[i];
                            const double target = value(i) + (desc ? -1 : 1) * sgn * static_cast<double>(off);
                            size_t r = 0;
                            if (!is_end)
                            {
                                while (r < len && !ord[w].kn[idx[ps + r]][0] && (desc ? value(r) > target : value(r) < target))
                                    ++r;
                            }
                            else
                            {
                                while (r < len && (ord[w].kn[idx[ps + r]][0] ||
                                                   (desc ? value(r) >= target : value(r) <= target)))
                                {
                                    if (ord[w].kn[idx[ps + r]][0] && !ws.order[0].nulls_first)
                                        break;
                                    ++r;
                                }
                            }
                            (void)cur;
                            return r;
                        }
                        }
                        return 0;
                    };
                    fb = edge(ws.start, start_off, false);
                    fend = edge(ws.end, end_off, true);
                    if (fend < fb)
                        fend = fb;
                };
                for (size_t c = 0; c < n.calls.size(); ++c)
                {
                    const window_call& call = n.calls[c];
                    if (call.window != w)
                        continue;
                    const std::string_view fname = call.func->name;
                    std::vector<type_oid> at;
                    for (const program& p : call.args)
                        at.push_back(p.type.oid);
                    const bool value_fn = fname == "lag" || fname == "lead" || fname == "first_value" ||
                                          fname == "last_value" || fname == "nth_value";
                    if (call.nulls && len && !call.func->agg && !value_fn)
                    {
                        e.fail("0A000", "function " + std::string(fname) + " does not allow RESPECT/IGNORE NULLS");
                        SQL_FAIL();
                    }
                    const bool ignore_nulls = call.nulls == 1;
                    for (size_t i = 0; i < len; ++i)
                    {
                        const size_t row = idx[ps + i];
                        datum v{};
                        bool null = true;
                        agg_state s;   // an aggregate's value without a final step points into it until it is copied
                        const auto arg_at = [&](size_t r, size_t k, datum& d) {
                            d = args[c].k[idx[ps + r]][k];
                            return !args[c].kn[idx[ps + r]][k];
                        };
                        const auto null_at = [&](size_t r) { return args[c].kn[idx[ps + r]][0] != 0; };
                        // EXCLUDE: the current row, its group, or its peers but itself.
                        const auto excluded = [&](size_t r, size_t cur) {
                            return (ws.excl == window_spec::exclude::current_row && r == cur) ||
                                   (ws.excl == window_spec::exclude::group && peer_start[r] == peer_start[cur]) ||
                                   (ws.excl == window_spec::exclude::ties && peer_start[r] == peer_start[cur] && r != cur);
                        };
                        if (call.func->agg)
                        {
                            // An aggregate over the frame.
                            size_t fb = 0, fe = 0;
                            frame(i, fb, fe);
                            agg_call ac;
                            ac.func = call.func;
                            ac.args = call.args;
                            init_state(ac, s);
                            for (size_t r = fb; r < fe; ++r)
                            {
                                if (!passes[c][idx[ps + r]])
                                    continue;
                                if (excluded(r, i))
                                    continue;
                                std::vector<datum> av(call.args.size());
                                const std::unique_ptr<bool[]> an(new bool[call.args.size() + 1]);
                                for (size_t k = 0; k < call.args.size(); ++k)
                                    an[k] = !arg_at(r, k, av[k]);
                                if (!step_agg(ac, s, av, std::span<const bool>(an.get(), call.args.size()), at, cx, err))
                                {
                                    e.fail(err);
                                    SQL_FAIL();
                                }
                            }
                            eval_context fx = e.cx;
                            fx.out = &res_arena;
                            if (!final_agg(ac, s, fx, at, v, null, err))
                            {
                                e.fail(err);
                                SQL_FAIL();
                            }
                            step_arena.clear();
                        }
                        else if (fname == "row_number")
                        {
                            v.i64 = static_cast<int64_t>(i) + 1;
                            null = false;
                        }
                        else if (fname == "rank")
                        {
                            v.i64 = static_cast<int64_t>(peer_start[i]) + 1;
                            null = false;
                        }
                        else if (fname == "dense_rank")
                        {
                            v.i64 = static_cast<int64_t>(group_no[i]) + 1;
                            null = false;
                        }
                        else if (fname == "percent_rank")
                        {
                            v.f64 = len > 1 ? static_cast<double>(peer_start[i]) / static_cast<double>(len - 1) : 0.0;
                            null = false;
                        }
                        else if (fname == "cume_dist")
                        {
                            v.f64 = static_cast<double>(peer_end[i]) / static_cast<double>(len);
                            null = false;
                        }
                        else if (fname == "ntile")
                        {
                            datum k{};
                            if (!arg_at(i, 0, k) || k.i32 <= 0)
                            {
                                e.fail("22014", "argument of ntile must be greater than zero");
                                SQL_FAIL();
                            }
                            // Postgres' ntile: the first len % k buckets one row larger.
                            const size_t buckets = static_cast<size_t>(k.i32);
                            const size_t per = len / buckets, extra = len % buckets;
                            const size_t big = extra * (per + 1);
                            v.i32 = static_cast<int32_t>(i < big ? i / (per + 1) + 1 : (per ? (i - big) / per + extra + 1 : i + 1));
                            null = false;
                        }
                        else if (fname == "lag" || fname == "lead")
                        {
                            int64_t off = 1;
                            if (call.args.size() > 1)
                            {
                                datum d{};
                                if (!arg_at(i, 1, d))
                                {
                                    res_null[c][row] = true;
                                    continue;
                                }
                                off = d.i32;
                            }
                            const int64_t rel = fname == "lag" ? -off : off;
                            int64_t at_row = static_cast<int64_t>(i) + rel;
                            // IGNORE NULLS: the |rel|-th row with a value, counted from the current row out.
                            if (ignore_nulls && rel != 0)
                            {
                                const int64_t step = rel > 0 ? 1 : -1;
                                int64_t want = rel > 0 ? rel : -rel;
                                at_row = static_cast<int64_t>(i);
                                while (want > 0)
                                {
                                    at_row += step;
                                    if (at_row < 0 || at_row >= static_cast<int64_t>(len))
                                        break;
                                    if (!null_at(static_cast<size_t>(at_row)))
                                        --want;
                                }
                            }
                            if (at_row >= 0 && at_row < static_cast<int64_t>(len))
                                null = !arg_at(static_cast<size_t>(at_row), 0, v);
                            else if (call.args.size() > 2)
                                null = !arg_at(i, 2, v);
                        }
                        else if (fname == "first_value" || fname == "last_value" || fname == "nth_value")
                        {
                            size_t fb = 0, fe = 0;
                            frame(i, fb, fe);
                            int64_t pick = fname == "first_value" ? static_cast<int64_t>(fb)
                                         : fname == "last_value" ? static_cast<int64_t>(fe) - 1 : -1;
                            if (fname == "nth_value")
                            {
                                datum d{};
                                if (!arg_at(i, 1, d) || d.i32 <= 0)
                                {
                                    e.fail("22016", "argument of nth_value must be greater than zero");
                                    SQL_FAIL();
                                }
                                pick = static_cast<int64_t>(fb) + d.i32 - 1;
                            }
                            // The first, last or n-th row of the frame, past the rows EXCLUDE takes out and, with IGNORE
                            // NULLS, those without a value.
                            if ((ignore_nulls || ws.excl != window_spec::exclude::none) && fe > fb)
                            {
                                int64_t want = fname == "nth_value" ? pick - static_cast<int64_t>(fb) : 0;
                                const bool back = fname == "last_value";
                                pick = -1;
                                for (size_t k = 0; k < fe - fb; ++k)
                                {
                                    const size_t r = back ? fe - 1 - k : fb + k;
                                    if (excluded(r, i) || (ignore_nulls && null_at(r)))
                                        continue;
                                    if (want-- == 0)
                                    {
                                        pick = static_cast<int64_t>(r);
                                        break;
                                    }
                                }
                            }
                            if (fe > fb && pick >= static_cast<int64_t>(fb) && pick < static_cast<int64_t>(fe))
                                null = !arg_at(static_cast<size_t>(pick), 0, v);
                        }
                        else
                        {
                            e.fail("0A000", "window function " + std::string(fname) + " is not supported");
                            SQL_FAIL();
                        }
                        res_null[c][row] = null;
                        if (!null)
                            copy_value(call.result, v, res_arena, res[c][row]);
                    }
                }
                ps = pe;
            }
        }
        shape(out, n.out);
        for (size_t r = 0; r < total; ++r)
        {
            rows.put(r, out);
            const uint16_t o = out.rows - 1;
            for (size_t c = 0; c < n.calls.size(); ++c)
            {
                out.cols[ccols + c].values[o] = res[c][r];
                out.cols[ccols + c].set_null(o, res_null[c][r]);
            }
            if (out.rows == batch_rows)
            {
                co_yield &out;
                shape(out, n.out);
            }
        }
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

// ── set-returning functions ─────────────────────────────────────────────────

stream zip_op(const zip_node& n, env& e, const row_ref* outer)
{
    std::vector<stream> kids;
    for (const auto& c : n.children)
        kids.push_back(build(*c, e, outer));
    const size_t k = kids.size();
    batch out;
    for (;;)
    {
        std::vector<const batch*> cur(k, nullptr);
        std::vector<uint16_t> pos(k, 0);
        std::vector<bool> ended(k, false);
        int64_t ordinal = 0;
        shape(out, n.out);
        for (;;)
        {
            bool any = false;
            for (size_t i = 0; i < k; ++i)
            {
                while (!ended[i] && (!cur[i] || pos[i] >= cur[i]->rows))
                {
                    const batch* b = co_await kids[i].next();
                    if (e.failed())
                        SQL_FAIL();
                    if (!b)
                        ended[i] = true, cur[i] = nullptr;
                    else
                        cur[i] = b, pos[i] = 0;
                }
                any = any || !ended[i];
            }
            if (!any)
                break;
            const uint16_t r = out.rows++;
            size_t c = 0;
            for (size_t i = 0; i < k; ++i)
            {
                for (size_t j = 0; j < n.children[i]->out.size(); ++j, ++c)
                {
                    const bool null = ended[i] || cur[i]->cols[j].null(pos[i]);
                    out.cols[c].set_null(r, null);
                    if (!null)
                        copy_value(out.cols[c].type, cur[i]->cols[j].values[pos[i]], out.values, out.cols[c].values[r]);
                }
                if (!ended[i])
                    ++pos[i];
            }
            if (n.ordinality)
            {
                out.cols[c].values[r].i64 = ++ordinal;
                out.cols[c].set_null(r, false);
            }
            if (out.rows == batch_rows)
            {
                co_yield &out;
                shape(out, n.out);
            }
        }
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

// A record a function returns against the column definition list, as Postgres' tupledesc_match.
static bool row_shape_matches(const std::vector<type_ref>& got, const std::vector<type_ref>& want, size_t n, db_error& e)
{
    e = db_error{"42804", "function return row and query-specified return row do not match"};
    if (got.size() != n)
        e.detail = "Returned row contains " + std::to_string(got.size()) +
                   (got.size() == 1 ? " attribute" : " attributes") + ", but query expects " + std::to_string(n) + ".";
    for (size_t c = 0; e.detail.empty() && c < n; ++c)
        if (got[c].oid != want[c].oid)
            e.detail = std::string("Returned type ") + message_type_name(got[c].oid) + " at ordinal position " +
                       std::to_string(c + 1) + ", but query expects " + message_type_name(want[c].oid) + ".";
    return e.detail.empty();
}

stream function_scan_op(const function_scan_node& n, env& e, const row_ref* outer)
{
    evaluator ev;
    batch out;
    for (;;)
    {
        std::vector<datum> args(n.args.size());
        std::vector<bool> nulls(n.args.size());
        arena keep;
        for (size_t i = 0; i < n.args.size(); ++i)
        {
            datum d{};
            bool null = false;
            SQL_TRY_EVAL(run_scalar(n.args[i], outer, e, ev, d, null));
            nulls[i] = null;
            if (!null)
                copy_value(n.args[i].type, d, keep, args[i]);
        }
        shape(out, n.out);
        int64_t ordinal = 0;
        const size_t vcols = n.out.size() - (n.ordinality ? 1 : 0);
        // One output row from up to two values; the ordinality after them.
        const auto emit = [&](std::initializer_list<std::pair<datum, bool>> vals) {
            const uint16_t r = out.rows++;
            size_t c = 0;
            if (n.expand_row && vals.size() == 1)
            {
                // A record's fields, each a column; a NULL record is NULL in each.
                const auto& [d, null] = *vals.begin();
                arena a;
                record_value v;
                if (!null)
                    record_read(d.s, a, v);
                for (; c < vcols; ++c)
                {
                    const bool fnull = null || c >= v.values.size() || v.nulls[c];
                    out.cols[c].set_null(r, fnull);
                    if (!fnull)
                        copy_value(out.cols[c].type, v.values[c], out.values, out.cols[c].values[r]);
                }
            }
            for (const auto& [d, null] : vals)
            {
                if (n.expand_row && vals.size() == 1)
                    break;
                if (c >= vcols)
                    break;
                out.cols[c].set_null(r, null);
                if (!null)
                    copy_value(out.cols[c].type, d, out.values, out.cols[c].values[r]);
                ++c;
            }
            if (n.ordinality)
            {
                out.cols[vcols].values[r].i64 = ++ordinal;
                out.cols[vcols].set_null(r, false);
            }
        };
        const std::string_view f = n.func ? n.func->name : std::string_view();
        const bool strict_null = std::any_of(nulls.begin(), nulls.end(), [](bool b) { return b; });
        if (n.value)
        {
            // A LANGUAGE sql or plpgsql call: its value is the row, or its array's elements the rows.
            datum d{};
            bool null = false;
            SQL_TRY_EVAL(run_scalar(*n.value, outer, e, ev, d, null));
            if (!n.elements)
                emit({{d, null}});
            else if (!null)
            {
                arena held;
                array_value v;
                array_read(d.s, held, v);
                for (size_t k = 0; k < v.items.size(); ++k)
                {
                    emit({{v.items[k], static_cast<bool>(v.nulls[k])}});
                    if (out.rows == batch_rows)
                    {
                        co_yield &out;
                        shape(out, n.out);
                        co_await checkpoint_awaiter{e};
                    }
                }
            }
        }
        else if (n.func && n.func->routine)
        {
            // A function CREATE FUNCTION made: the session runs it and hands its rows, a value per column each.
            std::vector<datum> vals;
            std::vector<bool> vnull;
            if (!(strict_null && n.func->strict))
            {
                eval_context cx = e.cx;
                cx.out = &keep;
                std::vector<type_oid> tt;
                for (const auto& a : n.args)
                    tt.push_back(a.type.oid);
                cx.types = tt;
                std::vector<std::string> names = n.record_names;
                if (names.empty() && n.func->out_columns.size() > 1)
                    for (const auto& oc : n.func->out_columns)
                        names.emplace_back(oc.first);
                const std::unique_ptr<bool[]> an(new bool[nulls.size() + 1]);
                for (size_t i = 0; i < nulls.size(); ++i)
                    an[i] = nulls[i];
                db_error fe;
                if (!e.cx.host)
                    fe = db_error{"0A000", "a function CREATE FUNCTION made needs a session to run"};
                if (!e.cx.host || !e.cx.host->call_routine_rows(*n.func->routine, cx, args,
                                                                std::span<const bool>(an.get(), nulls.size()), names,
                                                                std::span<const type_ref>(n.out.data(), vcols), vals,
                                                                vnull, fe))
                {
                    e.fail(fe);
                    SQL_FAIL();
                }
            }
            for (size_t at = 0; vcols && at + vcols <= vals.size(); at += vcols)
            {
                const uint16_t r = out.rows++;
                for (size_t c = 0; c < vcols; ++c)
                {
                    out.cols[c].set_null(r, vnull[at + c]);
                    if (!vnull[at + c])
                        copy_value(out.cols[c].type, vals[at + c], out.values, out.cols[c].values[r]);
                }
                if (n.ordinality)
                {
                    out.cols[vcols].values[r].i64 = ++ordinal;
                    out.cols[vcols].set_null(r, false);
                }
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                    co_await checkpoint_awaiter{e};
                }
            }
        }
        else if (n.func && !n.func->set_returning && n.func->fn && !f.ends_with("_populate_record"))
        {
            // A scalar function in FROM is one row of its value, NULL for a strict one of a NULL.
            datum d{};
            bool null = strict_null && n.func->strict;
            if (!null)
            {
                eval_context cx = e.cx;
                cx.out = &keep;
                std::vector<type_oid> tt;
                for (const auto& a : n.args)
                    tt.push_back(a.type.oid);
                cx.types = tt;
                std::vector<datum> av(args.begin(), args.end());
                const std::unique_ptr<bool[]> an(new bool[nulls.size() + 1]);
                for (size_t i = 0; i < nulls.size(); ++i)
                    an[i] = nulls[i];
                db_error fe;
                if (!n.func->fn(cx, av, std::span<const bool>(an.get(), nulls.size()), d, null, fe))
                {
                    e.fail(fe);
                    SQL_FAIL();
                }
            }
            emit({{d, null}});
        }
        else if (strict_null && n.func && n.func->strict)
            ;   // a strict set-returning function of a NULL gives no rows
        else if (f == "generate_series")
        {
            const type_oid t = n.args[0].type.oid;
            if (t == types::int4 || t == types::int8)
            {
                const auto get = [&](size_t i) { return t == types::int4 ? int64_t{args[i].i32} : args[i].i64; };
                const int64_t a0 = get(0), a1 = get(1), stepv = n.args.size() > 2 ? get(2) : 1;
                if (stepv == 0)
                {
                    e.fail("22023", "step size cannot equal zero");
                    SQL_FAIL();
                }
                for (int64_t v = a0; stepv > 0 ? v <= a1 : v >= a1; v += stepv)
                {
                    datum d{};
                    if (t == types::int4)
                        d.i32 = static_cast<int32_t>(v);
                    else
                        d.i64 = v;
                    emit({{d, false}});
                    if (out.rows == batch_rows)
                    {
                        co_yield &out;
                        shape(out, n.out);
                        co_await checkpoint_awaiter{e};
                    }
                    if ((stepv > 0 && v > INT64_MAX - stepv) || (stepv < 0 && v < INT64_MIN - stepv))
                        break;
                }
            }
            else if (t == types::numeric)
            {
                const numeric a0 = *args[0].num, a1 = *args[1].num;
                const numeric stepv = n.args.size() > 2 ? *args[2].num : numeric::from_int(1);
                // generate_series_numeric's checks, in its order: start, stop, then the step.
                const char* bad = nullptr;
                for (const auto& [v, what] : {std::pair{&a0, "start value"}, {&a1, "stop value"}, {&stepv, "step size"}})
                    if (!bad && !v->finite())
                        bad = what;
                if (bad)
                {
                    const numeric& v = !a0.finite() ? a0 : !a1.finite() ? a1 : stepv;
                    e.fail("22023", std::string(bad) +
                                        (v.what() == numeric::kind::nan ? " cannot be NaN" : " cannot be infinity"));
                    SQL_FAIL();
                }
                if (stepv.zero())
                {
                    e.fail("22023", "step size cannot equal zero");
                    SQL_FAIL();
                }
                // The values carry the larger scale of start and step, as Postgres' generate_series_numeric.
                const int32_t scale = std::max(a0.scale(), stepv.scale());
                for (numeric v = a0; stepv.negative() ? v.compare(a1) >= 0 : v.compare(a1) <= 0; v = numeric::add(v, stepv))
                {
                    datum d{};
                    d.num = out.values.own(v.round(scale));
                    emit({{d, false}});
                    if (out.rows == batch_rows)
                    {
                        co_yield &out;
                        shape(out, n.out);
                        co_await checkpoint_awaiter{e};
                    }
                }
            }
            else
            {
                // timestamp and timestamptz by an interval.
                const interval_v stepv = args[2].iv;
                if (stepv.micros == 0 && stepv.days == 0 && stepv.months == 0)
                {
                    e.fail("22023", "step size cannot equal zero");
                    SQL_FAIL();
                }
                if (dt::interval_infinite(stepv))
                {
                    e.fail("22023", "step size cannot be infinite");
                    SQL_FAIL();
                }
                const bool up = dt::interval_compare(stepv, interval_v{0, 0, 0}) > 0;
                const zone* tz = t == types::timestamptz ? (e.cx.tz ? e.cx.tz : nullptr) : nullptr;
                zone named;
                if (n.args.size() > 3)
                {
                    db_error ze;
                    if (!dt::zone_by_name(args[3].s.view(), e.cx.tz, named, ze))
                    {
                        e.fail(ze.sqlstate, ze.message);
                        SQL_FAIL();
                    }
                    tz = &named;
                }
                int64_t v = args[0].i64;
                for (int64_t k = 1; up ? v <= args[1].i64 : v >= args[1].i64; ++k)
                {
                    datum d{};
                    d.i64 = v;
                    emit({{d, false}});
                    if (out.rows == batch_rows)
                    {
                        co_yield &out;
                        shape(out, n.out);
                        co_await checkpoint_awaiter{e};
                    }
                    // start + k * step, as Postgres adds the step to the last value each time.
                    int64_t nv = 0;
                    if (!dt::add_interval(v, stepv, tz, nv))
                        break;
                    v = nv;
                    (void)k;
                }
            }
        }
        else if (f == "pg_get_keywords")
        {
            for (size_t at = 0; at < pg_keywords.size();)
            {
                const size_t sp = pg_keywords.find(' ', at);
                const std::string_view word = pg_keywords.substr(at, sp - at);
                const char code = pg_keywords[sp + 1];
                at = sp + 3;
                const char cat = static_cast<char>(std::toupper(static_cast<unsigned char>(code)));
                const bool bare = cat == code;
                const std::string_view desc = cat == 'U'   ? "unreserved"
                                              : cat == 'C' ? "unreserved (cannot be function or type name)"
                                              : cat == 'T' ? "reserved (can be function or type name)"
                                                           : "reserved";
                datum w{}, c{}, b{}, d{}, bd{};
                w.s = out.values.copy(word);
                c.s = out.values.copy(std::string_view(&cat, 1));
                b.b = bare;
                d.s = out.values.copy(desc);
                bd.s = out.values.copy(bare ? std::string_view("can be bare label") : std::string_view("requires AS"));
                emit({{w, false}, {c, false}, {b, false}, {d, false}, {bd, false}});
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
        }
        else if (f == "pg_available_extensions")
            for (const builtin_extension& x : builtin_extensions)
            {
                datum nm{}, v{}, l{}, c{};
                nm.s = out.values.copy(x.name);
                v.s = out.values.copy(x.version);
                l.s = out.values.copy("$system");
                c.s = out.values.copy(x.comment);
                emit({{nm, false}, {v, false}, {l, false}, {c, false}});
            }
        else if (f == "aclexplode")
        {
            // Each aclitem's rights a row each in the order of their letters, PUBLIC's grantee 0, roles by to_regrole.
            static constexpr std::string_view letters = "arwdDxtXUCTcsAm";
            static constexpr std::string_view names[] = {"INSERT", "SELECT", "UPDATE", "DELETE", "TRUNCATE",
                                                         "REFERENCES", "TRIGGER", "EXECUTE", "USAGE", "CREATE",
                                                         "TEMPORARY", "CONNECT", "SET", "ALTER SYSTEM", "MAINTAIN"};
            const auto role = [&](std::string_view name, datum& d) {
                d.i64 = 0;
                std::optional<std::string> id;
                db_error err;
                const std::optional<std::string> arg[1] = {std::string(name)};
                if (!name.empty() && e.cx.host && e.cx.host->catalog_call("to_regrole", arg, id, err) && id &&
                    std::from_chars(id->data(), id->data() + id->size(), d.i64).ec != std::errc{})
                    d.i64 = 0;
            };
            array_value v;
            arena a;
            array_read(args[0].s, a, v);
            for (size_t i = 0; i < v.items.size(); ++i)
            {
                if (v.nulls[i])
                    continue;
                // grantee=rights/grantor, a name in double quotes where it needs them, "" inside one a quote.
                const std::string_view item = v.items[i].s.view();
                size_t at = 0;
                const auto read_name = [&](char stop) {
                    std::string n;
                    bool quoted = false;
                    for (; at < item.size(); ++at)
                    {
                        const char c = item[at];
                        if (c == '"' && quoted && at + 1 < item.size() && item[at + 1] == '"')
                            n += item[++at];
                        else if (c == '"')
                            quoted = !quoted;
                        else if (c == stop && !quoted)
                            break;
                        else
                            n += c;
                    }
                    ++at;
                    return n;
                };
                const std::string grantee = read_name('=');
                const size_t slash = item.find('/', at);
                const std::string_view rights = item.substr(at, slash - at);
                at = slash == std::string_view::npos ? item.size() : slash + 1;
                const std::string grantor = read_name('\0');
                datum gr{}, ge{};
                role(grantor, gr);
                role(grantee, ge);
                for (size_t k = 0; k < letters.size(); ++k)
                    if (const size_t p = rights.find(letters[k]); p != std::string_view::npos)
                    {
                        datum kind{}, grantable{};
                        kind.s = out.values.copy(names[k]);
                        grantable.b = p + 1 < rights.size() && rights[p + 1] == '*';
                        emit({{gr, false}, {ge, false}, {kind, false}, {grantable, false}});
                        if (out.rows == batch_rows)
                        {
                            co_yield &out;
                            shape(out, n.out);
                        }
                    }
            }
        }
        else if (f == "pg_options_to_table")
        {
            // reloptions' "name=value" items, each split at its first '='.
            array_value v;
            arena a;
            array_read(args[0].s, a, v);
            for (size_t i = 0; i < v.items.size(); ++i)
            {
                if (v.nulls[i])
                    continue;
                const std::string_view item = v.items[i].s.view();
                const size_t eq = item.find('=');
                datum k{}, val{};
                k.s = out.values.copy(item.substr(0, eq));
                if (eq != std::string_view::npos)
                    val.s = out.values.copy(item.substr(eq + 1));
                emit({{k, false}, {val, eq == std::string_view::npos}});
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
        }
        else if (f == "pg_get_publication_tables")
        {
            // VARIADIC arr hands the names as one array, a plain call as one text each; (names, relid) one table's.
            const bool one = n.args.size() == 2 && n.args[1].type.oid == types::oid;
            std::vector<std::string> names;
            for (size_t i = 0; i < (one ? 1 : n.args.size()); ++i)
            {
                if (nulls[i])
                    continue;
                if (n.args[i].type.oid != types::text_array)
                {
                    names.emplace_back(args[i].s.view());
                    continue;
                }
                array_value v;
                arena a;
                array_read(args[i].s, a, v);
                for (size_t k = 0; k < v.items.size(); ++k)
                    if (!v.nulls[k])
                        names.emplace_back(v.items[k].s.view());
            }
            std::vector<std::vector<std::optional<std::string>>> rows;
            db_error err;
            if (one)
            {
                if (nulls[1])
                    names.clear();
                const std::string relid = std::to_string(static_cast<uint32_t>(args[1].i32));
                for (const std::string& name : names)
                {
                    std::vector<std::vector<std::optional<std::string>>> of;
                    if (e.cx.host && e.cx.host->publication_tables({name}, of, err))
                        for (auto& r : of)
                            if (r.size() > 1 && r[1] == relid)
                                rows.push_back(std::move(r));
                }
            }
            else if (!e.cx.host || !e.cx.host->publication_tables(names, rows, err))
            {
                e.fail(err.sqlstate.empty() ? db_error{"0A000", "pg_get_publication_tables needs a session"} : err);
                SQL_FAIL();
            }
            static const type_ref kinds[4] = {{types::oid, -1}, {types::oid, -1}, {types::int2vector, -1}, {types::text, -1}};
            for (const auto& r : rows)
            {
                std::vector<std::pair<datum, bool>> vals;
                for (size_t c = 0; c < 4; ++c)
                {
                    datum d{};
                    if (c < r.size() && r[c] && !from_text(kinds[c], *r[c], out.values, d, err))
                    {
                        e.fail(err);
                        SQL_FAIL();
                    }
                    vals.emplace_back(d, c >= r.size() || !r[c]);
                }
                emit({vals[0], vals[1], vals[2], vals[3]});
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
        }
        else if (f == "pg_partition_tree" || f == "pg_partition_ancestors")
        {
            std::vector<std::optional<std::string>> in(1);
            if (!nulls[0])
                in[0] = std::to_string(static_cast<uint32_t>(args[0].i32));
            std::vector<std::vector<std::optional<std::string>>> rows;
            db_error err;
            if (!e.cx.host || !e.cx.host->catalog_rows(f, in, rows, err))
            {
                e.fail(err.sqlstate.empty() ? db_error{"0A000", std::string(f) + "() needs a session"} : err);
                SQL_FAIL();
            }
            const size_t w = f == "pg_partition_tree" ? 4 : 1;
            static const type_ref kinds[4] = {{types::regclass, -1}, {types::regclass, -1}, {types::bool_, -1}, {types::int4, -1}};
            for (const auto& r : rows)
            {
                std::pair<datum, bool> vals[4];
                for (size_t c = 0; c < w; ++c)
                {
                    datum d{};
                    const bool null = c >= r.size() || !r[c];
                    if (!null && !from_text(c < 2 ? type_ref{types::oid, -1} : kinds[c], *r[c], out.values, d, err))
                    {
                        e.fail(err);
                        SQL_FAIL();
                    }
                    vals[c] = {d, null};
                }
                if (w == 4)
                    emit({vals[0], vals[1], vals[2], vals[3]});
                else
                    emit({vals[0]});
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
        }
        else if (f == "pg_ls_waldir")
        {
            std::vector<std::vector<std::optional<std::string>>> rows;
            db_error err;
            if (!e.cx.host || !e.cx.host->catalog_rows(f, {}, rows, err))
            {
                e.fail(err.sqlstate.empty() ? db_error{"0A000", "pg_ls_waldir() needs a session"} : err);
                SQL_FAIL();
            }
            static const type_ref kinds[3] = {{types::text, -1}, {types::int8, -1}, {types::timestamptz, -1}};
            for (const auto& r : rows)
            {
                std::pair<datum, bool> vals[3];
                for (size_t c = 0; c < 3; ++c)
                {
                    datum d{};
                    if (!from_text(kinds[c], *r[c], out.values, d, err))
                    {
                        e.fail(err);
                        SQL_FAIL();
                    }
                    vals[c] = {d, false};
                }
                emit({vals[0], vals[1], vals[2]});
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
        }
        else if (f == "pg_get_sequence_data")
        {
            std::optional<int64_t> last;
            bool called = false;
            db_error err;
            for (;;)
            {
                // The sequence's state may be on a page not yet read: the operator waits on the session for it.
                e.host_wait->fired = false;
                e.host_wait->wake = nullptr;
                const auto a = e.cx.host ? e.cx.host->sequence_data(static_cast<uint32_t>(args[0].i32), last, called, err,
                                                                    [slot = e.host_wait] {
                                                                        if (slot->wake)
                                                                            std::exchange(slot->wake, nullptr)();
                                                                        else
                                                                            slot->fired = true;
                                                                    })
                                         : session_host::answer::error;
                if (a == session_host::answer::wait)
                {
                    co_await wait_awaiter{e, e.host_arm()};
                    continue;
                }
                if (a == session_host::answer::error)
                {
                    e.fail(err.sqlstate.empty() ? db_error{"0A000", "pg_get_sequence_data needs a session"} : err);
                    SQL_FAIL();
                }
                break;
            }
            datum l{}, c{}, at{};
            l.i64 = last.value_or(0);
            c.b = called;
            // The log's end for the page's LSN: no change to the sequence is newer, which is what a subscriber keeps.
            std::optional<std::string> lsn;
            if (last && !((e.cx.host->catalog_call("pg_current_wal_lsn", {}, lsn, err) ||
                           e.cx.host->catalog_call("pg_last_wal_replay_lsn", {}, lsn, err)) &&
                          lsn && from_text({types::pg_lsn, -1}, *lsn, out.values, at, err)))
            {
                e.fail(err);
                SQL_FAIL();
            }
            emit({{l, !last}, {c, !last}, {at, !last}});
        }
        else if (f == "unnest" && n.func->args.size() == 1 && n.func->args[0] == types::anymultirange)
        {
            // unnest(anymultirange): its ranges in order.
            const range_shape* rs = n.out.empty() ? nullptr : range_of(n.out[0].oid);
            arena a;
            std::vector<range_value> v;
            if (rs)
                multirange_read(rs->subtype, args[0].s, a, v);
            for (const range_value& r : v)
            {
                datum d{};
                d.s = range_write(rs->subtype, r, a);
                emit({{d, false}});
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
        }
        else if (f == "unnest" || f == "generate_subscripts" || f == "_pg_expandarray")
        {
            array_value v;
            arena a;
            array_read(args[0].s, a, v);
            if (f == "_pg_expandarray")
                for (size_t i = 0; i < v.items.size(); ++i)
                {
                    datum at{};
                    at.i32 = static_cast<int32_t>(i + 1);
                    emit({{v.items[i], static_cast<bool>(v.nulls[i])}, {at, false}});
                    if (out.rows == batch_rows)
                    {
                        co_yield &out;
                        shape(out, n.out);
                    }
                }
            else if (f == "unnest")
                for (size_t i = 0; i < v.items.size(); ++i)
                {
                    // Records taken apart by a column definition list hold its types, as Postgres checks them.
                    if (n.expand_row && !v.nulls[i])
                    {
                        arena ra;
                        record_value rv;
                        record_read(v.items[i].s, ra, rv);
                        db_error me;
                        if (!row_shape_matches(rv.types, n.out, vcols, me))
                        {
                            e.fail(me);
                            SQL_FAIL();
                        }
                    }
                    emit({{v.items[i], static_cast<bool>(v.nulls[i])}});
                    if (out.rows == batch_rows)
                    {
                        co_yield &out;
                        shape(out, n.out);
                    }
                }
            else
            {
                const int32_t dim = args[1].i32;
                if (dim >= 1 && dim <= static_cast<int32_t>(v.dims.size()))
                    for (int32_t s = 0; s < v.dims[static_cast<size_t>(dim - 1)]; ++s)
                    {
                        datum d{};
                        d.i32 = v.lbounds[static_cast<size_t>(dim - 1)] + s;
                        emit({{d, false}});
                        if (out.rows == batch_rows)
                        {
                            co_yield &out;
                            shape(out, n.out);
                        }
                    }
            }
        }
        else if (f.ends_with("_to_record") || f.ends_with("_to_recordset") || f.ends_with("_populate_recordset") ||
                 f.ends_with("_populate_record"))
        {
            // populate_record: each object's members by the column names, NULL where one is missing or JSON null.
            const bool populate = f.find("_populate_record") != std::string_view::npos;
            const size_t src = populate ? 1 : 0;
            // A NULL document: populate_record answers its base, populate_recordset nothing.
            if (populate && nulls[src])
            {
                if (!f.ends_with("set"))
                    emit({{args[0], nulls[0]}});
                co_yield &out;
                break;
            }
            json::jvalue v;
            jsonb::read(args[src].s.view(), v);
            const bool set = f.ends_with("set");
            const bool binary = f.starts_with("jsonb");
            // Postgres' json functions name what they got; its jsonb ones say "non-array".
            const auto what = [&] {
                return v.k == json::jvalue::kind::object  ? "an object"
                       : v.k == json::jvalue::kind::array ? "an array"
                                                          : "a scalar";
            };
            if (set && v.k != json::jvalue::kind::array)
            {
                e.fail("22023", "cannot call " + std::string(f) + " on " +
                                    (binary ? std::string("a non-array") : std::string(what())));
                SQL_FAIL();
            }
            if (!set && v.k != json::jvalue::kind::object)
            {
                e.fail("22023", "cannot call populate_composite on " + std::string(what()));
                SQL_FAIL();
            }
            // populate_recordset takes its fields from the base argument's type, a missing one from its value.
            std::vector<std::string> names = n.record_names;
            std::vector<type_ref> col_types(n.out.begin(), n.out.begin() + static_cast<std::ptrdiff_t>(vcols));
            std::vector<type_oid> domains;
            record_value base;
            bool has_base = false;
            if (populate)
            {
                has_base = !nulls[0] && record_read(args[0].s, keep, base);
                // A base of type record takes its fields from its value, a NULL one from the column definition list.
                if (const std::shared_ptr<const composite_shape> sh = composite_of(n.args[0].type.oid))
                {
                    names = sh->names;
                    col_types = sh->types;
                    domains = sh->domains;
                }
                else if (has_base)
                {
                    names = base.names;
                    col_types = base.types;
                }
                else if (names.empty())
                {
                    db_error re{"42804", "could not determine row type for result of " + std::string(f)};
                    re.hint = "Provide a non-null record argument, or call the function in the FROM clause using a "
                              "column definition list.";
                    e.fail(re);
                    SQL_FAIL();
                }
            }
            domain_set ds;
            ds.rules = n.domains;
            ds.e = &e;
            ds.result = n.result_domain;
            const std::string_view text_src = args[src].s.view();
            for (size_t i = 0; i < (set ? v.items.size() : 1); ++i)
            {
                const json::jvalue& o = set ? v.items[i] : v;
                if (o.k != json::jvalue::kind::object)
                {
                    e.fail("22023", set ? "argument of " + std::string(f) + " must be an array of objects"
                                        : "cannot call " + std::string(f) + " on a non-object");
                    SQL_FAIL();
                }
                // json keeps a json source's own text for json fields; a jsonb source has none.
                std::optional<std::string_view> raw;
                if (!binary)
                    raw = set ? fn::json_step(text_src, nullptr, static_cast<int64_t>(i))
                              : std::optional<std::string_view>(text_src);
                record_value rv;
                db_error ce;
                const fn::populate_context pc{binary, e.cx.tz, n.domains.empty() ? nullptr : &ds, out.values};
                if (!fn::json_populate_fields(o, raw, names, col_types, domains, has_base ? &base : nullptr, pc, rv, ce))
                {
                    e.fail(ce);
                    SQL_FAIL();
                }
                if (populate)
                {
                    if (!n.record_names.empty() && !row_shape_matches(col_types, n.out, vcols, ce))
                    {
                        e.fail(ce);
                        SQL_FAIL();
                    }
                    datum d{};
                    d.s = record_write(rv, keep);
                    if (ds.result && !ds.check(ds.result, type_ref{}, d, false, ce))
                    {
                        e.fail(ce);
                        SQL_FAIL();
                    }
                    emit({{d, false}});
                }
                else
                {
                    const uint16_t r = out.rows++;
                    for (size_t c = 0; c < vcols && c < rv.values.size(); ++c)
                    {
                        out.cols[c].set_null(r, rv.nulls[c]);
                        out.cols[c].values[r] = rv.values[c];
                    }
                    if (n.ordinality)
                    {
                        out.cols[vcols].values[r].i64 = ++ordinal;
                        out.cols[vcols].set_null(r, false);
                    }
                }
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
        }
        else if (f.starts_with("jsonb_path_query"))
        {
            jsonpath::run_options o;
            o.throw_errors = !(args.size() > 3 && args[3].b);
            o.use_tz = f.ends_with("_tz");
            o.tz = e.cx.tz;
            o.now_us = e.cx.xact_ts;
            o.deadline_us = e.cx.deadline_us;
            o.clock = e.cx.now_us;
            if (e.cx.host)
            {
                session_host* h = e.cx.host;
                o.notice = [h](const db_error& w) { h->notice(w); };
            }
            const std::string_view vars = args.size() > 2 ? args[2].s.view() : std::string_view("{}");
            std::vector<std::string> found;
            db_error pe;
            jsonpath::run(args[1].s.view(), args[0].s.view(), &vars, o, &found, pe);
            if (pe)
            {
                e.fail(pe);
                SQL_FAIL();
            }
            for (std::string& s : found)
            {
                datum d{};
                d.s = out.values.own(std::move(s));
                emit({{d, false}});
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
        }
        else if (f.starts_with("json"))
        {
            json::jvalue v;
            const std::string_view text = args[0].s.view();
            jsonb::read(text, v);
            const bool binary = f.starts_with("jsonb");
            const bool as_text = f.ends_with("_text");
            const auto value_datum = [&](const json::jvalue& x, datum& d) -> bool {
                std::string s;
                if (as_text)
                {
                    if (x.k == json::jvalue::kind::null)
                        return false;
                    if (x.k == json::jvalue::kind::string)
                        s = x.s;
                    else if (binary)
                        jsonb::write(x, s);
                    else
                        jsonb::write_json(x, s);
                }
                else if (binary)
                    jsonb::write(x, s);
                else
                    jsonb::write_json(x, s);
                d.s = out.values.own(std::move(s));
                return true;
            };
            if (f.ends_with("object_keys") || f.ends_with("_each") || f.ends_with("_each_text"))
            {
                if (v.k != json::jvalue::kind::object)
                {
                    e.fail("22023", std::string("cannot call ") + std::string(f) + " on " +
                                        (v.k == json::jvalue::kind::array ? "an array" : "a scalar"));
                    SQL_FAIL();
                }
                // jsonb in its stored member order, json as written.
                json::jvalue src = v;
                if (binary)
                {
                    std::string canon;
                    jsonb::write(v, canon);
                    jsonb::read(canon, src);
                }
                for (const auto& [k, x] : src.members)
                {
                    datum kd{};
                    kd.s = out.values.copy(k);
                    if (f.ends_with("object_keys"))
                        emit({{kd, false}});
                    else
                    {
                        datum vd{};
                        const bool has = value_datum(x, vd);
                        emit({{kd, false}, {vd, !has}});
                    }
                    if (out.rows == batch_rows)
                    {
                        co_yield &out;
                        shape(out, n.out);
                    }
                }
            }
            else
            {
                if (v.k != json::jvalue::kind::array)
                {
                    e.fail("22023", v.k == json::jvalue::kind::object ? "cannot extract elements from an object"
                                                                       : "cannot extract elements from a scalar");
                    SQL_FAIL();
                }
                for (const auto& x : v.items)
                {
                    datum vd{};
                    const bool has = value_datum(x, vd);
                    emit({{vd, !has}});
                    if (out.rows == batch_rows)
                    {
                        co_yield &out;
                        shape(out, n.out);
                    }
                }
            }
        }
        else if (f == "pg_input_error_info")
        {
            db_error input_err, err;
            if (!input_check(args[0].s.view(), args[1].s.view(), e.cx.tz, input_err, err, e.cx.host))
            {
                e.fail(err);
                SQL_FAIL();
            }
            const auto text_or_null = [&](const std::string& v) -> std::pair<datum, bool> {
                datum d{};
                if (v.empty())
                    return {d, true};
                d.s = out.values.copy(v);
                return {d, false};
            };
            emit({text_or_null(input_err.message), text_or_null(input_err.detail), text_or_null({}),
                  text_or_null(input_err.sqlstate)});
        }
        else if (f == "pg_get_publication_sequences")
        {
            std::vector<std::optional<std::string>> in(1);
            if (!nulls[0])
                in[0] = std::string(args[0].s.view());
            std::vector<std::vector<std::optional<std::string>>> rows;
            db_error err;
            if (!e.cx.host || !e.cx.host->catalog_rows(f, in, rows, err))
            {
                e.fail(err.sqlstate.empty() ? db_error{"0A000", "pg_get_publication_sequences() needs a session"} : err);
                SQL_FAIL();
            }
            for (const auto& r : rows)
            {
                datum d{};
                if (!from_text({types::oid, -1}, *r[0], out.values, d, err))
                {
                    e.fail(err);
                    SQL_FAIL();
                }
                emit({{d, false}});
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    shape(out, n.out);
                }
            }
        }
        else if (f == "pg_listening_channels")
        {
            if (e.cx.host)
                for (const std::string& ch : e.cx.host->listening_channels())
                {
                    datum d{};
                    d.s = out.values.copy(ch);
                    emit({{d, false}});
                    if (out.rows == batch_rows)
                    {
                        co_yield &out;
                        shape(out, n.out);
                    }
                }
        }
        else if (f == "regexp_matches" || f == "regexp_split_to_table")
        {
            // Through the scalar functions: regexp_match with the global flag repeated, regexp_split_to_array.
            resolved r;
            db_error re;
            std::vector<type_oid> at;
            for (const program& p : n.args)
                at.push_back(p.type.oid);
            const bool matches = f == "regexp_matches";
            if (!resolve_function(matches ? "regexp_match" : "regexp_split_to_array", std::vector<type_oid>{types::text, types::text}, r, re))
            {
                e.fail(re);
                SQL_FAIL();
            }
            if (!matches && n.args.size() > 2 && args[2].s.view().find('g') != std::string_view::npos)
            {
                e.fail("22023", "regexp_split_to_table() does not support the \"global\" option");
                SQL_FAIL();
            }
            const std::string flags = n.args.size() > 2 ? std::string(args[2].s.view()) : std::string();
            eval_context cx = e.cx;
            cx.out = &out.values;
            if (!matches)
            {
                datum res{};
                bool null = false;
                datum av[3] = {args[0], args[1], datum{}};
                av[2].s = keep.copy(flags);
                const bool an[3] = {false, false, false};
                const type_oid tt[3] = {types::text, types::text, types::text};
                cx.types = std::span<const type_oid>(tt, n.args.size() > 2 ? 3 : 2);
                if (!r.func->fn(cx, std::span<const datum>(av, n.args.size() > 2 ? 3 : 2), std::span<const bool>(an, n.args.size() > 2 ? 3 : 2),
                                res, null, re))
                {
                    e.fail(re);
                    SQL_FAIL();
                }
                array_value parts;
                arena a;
                array_read(res.s, a, parts);
                for (size_t i = 0; i < parts.items.size(); ++i)
                {
                    emit({{parts.items[i], static_cast<bool>(parts.nulls[i])}});
                    if (out.rows == batch_rows)
                    {
                        co_yield &out;
                        shape(out, n.out);
                    }
                }
            }
            else
            {
                // Every match over the whole string, so ^ and $ and an empty match read it as Postgres does.
                std::vector<datum> rows;
                if (!fn::regexp_matches_rows(cx, args[0].s.view(), args[1].s.view(),
                                             n.args.size() > 2 ? args[2].s.view() : std::string_view(), rows, re))
                {
                    e.fail(re);
                    SQL_FAIL();
                }
                for (const datum& d : rows)
                {
                    emit({{d, false}});
                    if (out.rows == batch_rows)
                    {
                        co_yield &out;
                        shape(out, n.out);
                    }
                }
            }
        }
        else
        {
            e.fail("0A000", "set-returning function " + std::string(f) + " is not supported in FROM yet");
            SQL_FAIL();
        }
        if (out.rows)
            co_yield &out;
        co_yield nullptr;
    }
}

stream build_op(const node& n, env& e, const row_ref* outer);

double mono_ms()
{
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<double>(ts.tv_sec) * 1e3 + static_cast<double>(ts.tv_nsec) / 1e6;
}

// EXPLAIN ANALYZE's figures, as InstrStartNode/InstrStopNode take them: a round is a loop, its first return the startup.
stream instrumented(const node& n, stream s)
{
    for (;;)
    {
        ++n.loops;
        double round = 0;
        bool first = true;
        for (;;)
        {
            const double t = mono_ms();
            const batch* b = co_await s.next();
            const double d = mono_ms() - t;
            round += d;
            n.actual_ms += d;
            if (first)
            {
                n.actual_first_ms += round;
                first = false;
            }
            if (!b)
                break;
            n.actual_rows += b->rows;
            co_yield b;
        }
        co_yield nullptr;
    }
}

}   // namespace

void env::copy_context(db_error& x) const
{
    const size_t r = copy.of ? (*copy.of)[copy.row] : copy.row;
    if (r >= copy.lines.size())
        return;
    const auto& [line, at] = copy.lines[r];
    // A key's refusal comes from Postgres' buffered inserts, whose line text is gone by then: the line alone.
    const bool keyed = x.sqlstate == "23505" || x.sqlstate == "23P01";
    std::string where = "COPY " + copy.relation + ", line " + std::to_string(line) +
                        (keyed ? std::string() : ": \"" + copy_printout(copy.reader->kept(at.first, at.second)) + "\"");
    x.context = x.context.empty() ? std::move(where) : x.context + "\n" + where;
}

namespace
{

// WITH's changes `which`, each run to its end into the rows its name reads; they are not the statement's count.
stream run_changes(env& e, const std::vector<uint32_t>& which)
{
    const uint64_t affected = e.affected;
    for (const uint32_t s : which)
    {
        auto rows = std::make_shared<cte_rows>();
        stream child = build(*e.p->subplans[s], e, nullptr);
        for (;;)
        {
            const batch* b = co_await child.next();
            if (e.failed())
                SQL_FAIL();
            if (!b)
                break;
            for (uint16_t i = 0; i < b->rows; ++i)
                rows->rows.add(*b, i);
        }
        rows->done = true;
        e.ctes[s] = rows;
    }
    e.affected = affected;
    SQL_FAIL();
}

}   // namespace

stream changes_then_root(env& e)
{
    // A change the statement reads runs before it, any other after it, as Postgres' ExecPostprocessPlan runs those.
    e.t->statement_view(true);
    {
        stream before = run_changes(e, e.p->first);
        co_await before.next();
        if (e.failed())
            SQL_FAIL();
    }
    stream root = build(*e.p->root, e, nullptr);
    for (;;)
    {
        const batch* b = co_await root.next();
        if (!b)
            break;
        co_yield b;
    }
    if (e.failed())
        SQL_FAIL();
    stream after = run_changes(e, e.p->after);
    co_await after.next();
    if (!e.failed())
        e.t->statement_view(false);
    SQL_FAIL();
}

namespace
{

stream build_op(const node& n, env& e, const row_ref* outer);

// Whether a split can combine an aggregate call's results: count, and an integer sum, min or max.
bool split_combines(const agg_call& c)
{
    if (c.distinct || !c.order.empty() || !c.func || !c.func->agg)
        return false;
    switch (c.func->agg->fast)
    {
    case agg_fast::count_star:
    case agg_fast::count_any:
    case agg_fast::sum_i16:
    case agg_fast::sum_i32:
    case agg_fast::min_i16:
    case agg_fast::min_i32:
    case agg_fast::min_i64:
    case agg_fast::max_i16:
    case agg_fast::max_i32:
    case agg_fast::max_i64: return true;
    default: return false;
    }
}

// The scan a split below `n` cuts, or null.
const node* split_scan(const node& n)
{
    switch (n.kind)
    {
    case node_kind::scan:
    {
        const auto& s = static_cast<const scan_node&>(n);
        return s.point || s.reverse || !s.tree || s.remote ? nullptr : &n;
    }
    case node_kind::project:
    case node_kind::filter: return n.children.empty() || !n.children[0] ? nullptr : split_scan(*n.children[0]);
    case node_kind::hash_join:
    {
        // Each probe row lands in one range; RIGHT and FULL would give the built side's unmatched rows per range.
        const auto t = static_cast<const hash_join_node&>(n).type;
        if (t == join_type::right || t == join_type::full || n.children.size() != 2 || !n.children[0])
            return nullptr;
        return split_scan(*n.children[0]);
    }
    default: return nullptr;
    }
}

// A split's runs combined: an aggregate's groups merged call by call, or a top-n's rows ordered again.
struct split_merge
{
    const node& top;
    bool agg{false};
    size_t nk{0};
    std::vector<agg_fast> how;
    std::vector<type_ref> types;
    row_buffer rows;                                        // a group's keys and results, or a top-n's rows
    std::unordered_multimap<uint64_t, size_t> groups;       // a group's row by its keys' hash
    explicit split_merge(const node& t) : top(t)
    {
        agg = t.kind == node_kind::hash_agg || t.kind == node_kind::sort_agg;
        types = t.out;
        if (agg)
        {
            const auto& a = static_cast<const aggregate_node&>(t);
            nk = a.keys.size();
            for (const agg_call& c : a.aggs)
                how.push_back(c.func->agg->fast);
        }
    }
    void add(const batch& b)
    {
        for (uint16_t r = 0; r < b.rows; ++r)
        {
            if (!agg)
            {
                rows.add(b, r);
                continue;
            }
            uint64_t h = nk;
            for (size_t k = 0; k < nk; ++k)
                h = h * 0x9E3779B97F4A7C15ull + (b.cols[k].null(r) ? 0x51 : hash(b.cols[k].type.oid, b.cols[k].values[r]));
            size_t at = SIZE_MAX;
            for (auto [it, end] = groups.equal_range(h); it != end && at == SIZE_MAX; ++it)
            {
                const std::span<const datum> v = rows.rows[it->second];
                const std::span<const uint8_t> vn = rows.nulls[it->second];
                bool same = true;
                for (size_t k = 0; k < nk && same; ++k)
                    same = vn[k] == b.cols[k].null(r) &&
                           (vn[k] || compare(b.cols[k].type.oid, v[k], b.cols[k].values[r]) == 0);
                if (same)
                    at = it->second;
            }
            if (at == SIZE_MAX)
            {
                groups.emplace(h, rows.rows.size());
                rows.add(b, r);
                continue;
            }
            const std::span<datum> v = rows.rows[at];
            const std::span<uint8_t> vn = rows.nulls[at];
            for (size_t i = 0; i < how.size(); ++i)
            {
                const column& c = b.cols[nk + i];
                datum& g = v[nk + i];
                if (c.null(r))
                    continue;
                if (vn[nk + i])
                {
                    g = c.values[r];
                    vn[nk + i] = 0;
                    continue;
                }
                switch (how[i])
                {
                case agg_fast::count_star:
                case agg_fast::count_any:
                case agg_fast::sum_i16:
                case agg_fast::sum_i32: g.i64 += c.values[r].i64; break;
                case agg_fast::min_i16:
                case agg_fast::min_i32:
                case agg_fast::min_i64:
                    if (compare(c.type.oid, c.values[r], g) < 0)
                        g = c.values[r];
                    break;
                default:
                    if (compare(c.type.oid, c.values[r], g) > 0)
                        g = c.values[r];
                    break;
                }
            }
        }
    }
};

stream split_op(const node& top, env& e, const row_ref* outer)
{
    const env::split_plan sp = *e.split;
    e.split.reset();   // the runs build the top itself
    const auto& sc = static_cast<const scan_node&>(*sp.scan);
    batch out;
    evaluator ev;
    std::vector<evaluator> kev;
    // Only the part of the tree the scan reads is cut, and a part of a few leaves is not cut at all: a range of rows
    // that costs less than a trip to another shard runs here, as one.
    size_t min_leaves = 128;
    std::string lo, hi;
    if (sc.range.lower || sc.range.upper || !sc.range.lists.empty())
    {
        std::vector<range_check> probes;
        SQL_TRY_EVAL(open_ranges(sc.range, outer, e, ev, probes));
        if (probes.empty())
            min_leaves = SIZE_MAX;   // no key can match: nothing to cut
        for (size_t i = 0; i < probes.size(); ++i)
        {
            std::string a = start_key(probes[i], false), b = start_key(probes[i], true);
            if (i == 0 || a < lo)
                lo = std::move(a);
            if (i == 0 || (!hi.empty() && (b.empty() || b > hi)))
                hi = std::move(b);
        }
    }
    for (;;)
    {
        std::vector<std::string> keys;
        struct slot
        {
            bool fired{false};
            std::function<void()> wake;
        };
        for (;;)
        {
            auto s = std::make_shared<slot>();
            const step st = e.t->split_keys(sc.tree, e.opt.split, lo, hi, min_leaves, keys, [s] {
                if (s->wake)
                    std::exchange(s->wake, nullptr)();
                else
                    s->fired = true;
            });
            if (st == step::error)
            {
                e.fail(e.t->read_error());
                SQL_FAIL();
            }
            if (st != step::wait)
                break;
            const auto wait_arm = [s](std::function<void()> cb) {
                if (s->fired)
                    cb();
                else
                    s->wake = std::move(cb);
            };
            co_await wait_awaiter{e, wait_arm};
        }
        if (keys.empty())
        {
            // Nothing cut: the statement runs as it does unsplit, with no merge of one range's rows.
            stream run = build(top, e, outer);
            for (;;)
            {
                const batch* b = co_await run.next();
                if (e.failed())
                    SQL_FAIL();
                if (!b)
                    break;
                co_yield b;
            }
            for (;;)
                co_yield nullptr;
        }
        ++g_splits;
        split_merge m(top);
        m.rows.types = m.types;
        const size_t n = keys.size() + 1;
        const auto lo_of = [&keys](size_t i) { return i ? keys[i - 1] : std::string(); };
        const auto hi_of = [&keys, n](size_t i) { return i + 1 < n ? keys[i] : std::string(); };
        // The ranges past the first go to the other shards while this one runs the first.
        struct far
        {
            size_t open{0};
            std::vector<uint8_t> got;   // 0: running, 1: its rows came, 2: it runs here
            std::vector<std::string> rows;
            std::function<void()> wake;
        };
        struct far_guard
        {
            std::shared_ptr<exec_options::remote_ranges> r;
            std::shared_ptr<far> f;
            ~far_guard()
            {
                if (r && f->open && r->cancel)
                    r->cancel();
            }
        };
        auto fr = std::make_shared<far>();
        fr->got.assign(n, 2);
        fr->rows.resize(n);
        // Another shard runs a range only of what reads the same everywhere: no volatile call, no subplan.
        const bool far_ok = n > 1 && !outer && e.opt.remote && e.p->subplans.empty() && split_steady(top);
        const far_guard guard{far_ok ? e.opt.remote : nullptr, fr};
        if (guard.r)
        {
            uint32_t ix = 0;
            const uint64_t print = plan_print(*e.p->root, &top, ix);
            fr->open = n - 1;
            for (size_t i = 1; i < n; ++i)
                fr->got[i] = 0;
            for (size_t i = 1; i < n; ++i)
                guard.r->run(ix, print, lo_of(i), hi_of(i), [fr, i](bool ok, std::string rows) {
                    if (fr->got[i])
                        return;
                    fr->got[i] = ok ? 1 : 3;
                    fr->rows[i] = std::move(rows);
                    if (--fr->open == 0 && fr->wake)
                        std::exchange(fr->wake, nullptr)();
                });
        }
        for (size_t i = 0; i < n; ++i)
        {
            if (i && guard.r)
            {
                if (fr->open)
                {
                    const auto wait_arm = [fr](std::function<void()> cb) {
                        if (fr->open)
                            fr->wake = std::move(cb);
                        else
                            cb();
                    };
                    co_await wait_awaiter{e, wait_arm};
                }
                if (e.failed())
                    SQL_FAIL();
                if (fr->got[i] == 3)
                {
                    ++g_ranges_refused;
                    g_ranges_refused_why = fr->rows[i];
                }
                if (fr->got[i] == 1)
                {
                    ++g_ranges_elsewhere;
                    const std::string rows = std::exchange(fr->rows[i], {});
                    batch kb;
                    for (size_t at = 0; at < rows.size();)
                    {
                        if (!get_rows(rows, m.types, kb, at))
                        {
                            e.fail(db_error{"XX000", "a shard's rows of a range did not decode"});
                            SQL_FAIL();
                        }
                        m.add(kb);
                    }
                    continue;
                }
            }
            e.cut = env::key_cut{sp.scan, lo_of(i), hi_of(i)};
            stream run = build(top, e, outer);
            for (;;)
            {
                const batch* b = co_await run.next();
                if (e.failed())
                    SQL_FAIL();
                if (!b)
                    break;
                m.add(*b);
            }
        }
        e.cut.reset();
        std::vector<size_t> order(m.rows.rows.size());
        for (size_t i = 0; i < order.size(); ++i)
            order[i] = i;
        size_t take = order.size();
        if (!m.agg)
        {
            // The ranges' top rows in the order again, cut to the count.
            const auto& sn = static_cast<const sort_node&>(top);
            datum d{};
            bool null = false;
            SQL_TRY_EVAL(run_scalar(*sn.count, outer, e, ev, d, null));
            const int64_t count = null ? -1 : sn.count->type.oid == types::int4 ? d.i32 : d.i64;
            keyed kk;
            kev.resize(sn.keys.size());
            batch kb;
            for (size_t i = 0; i < order.size();)
            {
                shape(kb, m.types);
                while (i < order.size() && kb.rows < batch_rows)
                    m.rows.put(i++, kb);
                SQL_TRY_EVAL(key_batch(sn.keys, kb, outer, e, kev, kk));
            }
            std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
                return compare_keys(sn.keys, kk.k[a], kk.kn[a], kk.k[b], kk.kn[b]) < 0;
            });
            if (count >= 0 && static_cast<uint64_t>(count) < take)
                take = static_cast<size_t>(count);
        }
        for (size_t i = 0; i < take;)
        {
            shape(out, m.types);
            while (i < take && out.rows < batch_rows)
                m.rows.put(order[i++], out);
            co_yield &out;
        }
        co_yield nullptr;
    }
}

}   // namespace

uint64_t g_ranges_elsewhere = 0, g_ranges_for_others = 0, g_splits = 0, g_ranges_refused = 0;
std::string g_ranges_refused_why;

bool split_steady(const node& n)
{
    const auto steady = [](const program& p) { return !p.volatile_; };
    const auto all = [&](const std::vector<program>& v) { return std::all_of(v.begin(), v.end(), steady); };
    const auto opt = [&](const std::optional<program>& p) { return !p || steady(*p); };
    bool ok = true;
    switch (n.kind)
    {
    case node_kind::scan: ok = opt(static_cast<const scan_node&>(n).filter); break;
    case node_kind::filter: ok = steady(static_cast<const filter_node&>(n).predicate); break;
    case node_kind::project: ok = all(static_cast<const project_node&>(n).exprs); break;
    case node_kind::hash_join:
    {
        const auto& j = static_cast<const hash_join_node&>(n);
        ok = all(j.left_keys) && all(j.right_keys) && opt(j.extra);
        break;
    }
    case node_kind::hash_agg:
    case node_kind::sort_agg:
    {
        const auto& a = static_cast<const aggregate_node&>(n);
        ok = all(a.keys);
        for (const agg_call& c : a.aggs)
            ok = ok && all(c.args) && opt(c.filter) && all(c.order);
        break;
    }
    case node_kind::sort:
    case node_kind::top_n:
    {
        const auto& t = static_cast<const sort_node&>(n);
        ok = opt(t.count) && opt(t.offset);
        for (const sort_key& k : t.keys)
            ok = ok && steady(k.expr);
        break;
    }
    default: return false;
    }
    for (const auto& c : n.children)
        ok = ok && c && split_steady(*c);
    return ok;
}

std::optional<env::split_plan> split_of(const node& root)
{
    for (const node* n = &root; n;)
    {
        if (n->kind == node_kind::hash_agg || n->kind == node_kind::sort_agg)
        {
            const auto& a = static_cast<const aggregate_node&>(*n);
            if (a.grouping_sets.empty() && std::all_of(a.aggs.begin(), a.aggs.end(), split_combines) &&
                !n->children.empty() && n->children[0])
                if (const node* s = split_scan(*n->children[0]))
                    return env::split_plan{n, s};
        }
        if (n->kind == node_kind::top_n)
        {
            const auto& t = static_cast<const sort_node&>(*n);
            if (t.count && !t.offset && !n->children.empty() && n->children[0])
                if (const node* s = split_scan(*n->children[0]))
                    return env::split_plan{n, s};
        }
        // Above it only what runs its input once.
        switch (n->kind)
        {
        case node_kind::project:
        case node_kind::filter:
        case node_kind::limit:
        case node_kind::sort:
        case node_kind::top_n:
        case node_kind::hash_agg:
        case node_kind::sort_agg:
        case node_kind::unique: n = n->children.empty() ? nullptr : n->children[0].get(); break;
        default: n = nullptr; break;
        }
    }
    return std::nullopt;
}

stream build(const node& n, env& e, const row_ref* outer)
{
    if (e.split && e.split->top == &n)
        return split_op(n, e, outer);
    if (e.opt.analyze)
        return instrumented(n, build_op(n, e, outer));
    return build_op(n, e, outer);
}

namespace
{

stream build_op(const node& n, env& e, const row_ref* outer)
{
    switch (n.kind)
    {
    case node_kind::scan:
        return static_cast<const scan_node&>(n).remote ? remote_scan_op(static_cast<const scan_node&>(n), e, outer)
                                                       : scan_op(static_cast<const scan_node&>(n), e, outer);
    case node_kind::index_scan: return index_scan_op(static_cast<const index_scan_node&>(n), e, outer);
    case node_kind::gin_scan: return gin_scan_op(static_cast<const gin_scan_node&>(n), e, outer);
    case node_kind::vector_scan:
        return static_cast<const vector_scan_node&>(n).gist ? gist_knn_op(static_cast<const vector_scan_node&>(n), e, outer)
                                                             : vector_scan_op(static_cast<const vector_scan_node&>(n), e, outer);
    case node_kind::gin_index: break;
    case node_kind::function_scan: return function_scan_op(static_cast<const function_scan_node&>(n), e, outer);
    case node_kind::values: return values_op(static_cast<const values_node&>(n), e, outer);
    case node_kind::project: return project_op(static_cast<const project_node&>(n), e, outer);
    case node_kind::filter: return filter_op(static_cast<const filter_node&>(n), e, outer);
    case node_kind::nested_loop: return nested_loop_op(static_cast<const nested_loop_node&>(n), e, outer);
    case node_kind::hash_join: return hash_join_op(static_cast<const hash_join_node&>(n), e, outer);
    case node_kind::merge_join: return merge_join_op(static_cast<const merge_join_node&>(n), e, outer);
    case node_kind::hash_agg:
    case node_kind::sort_agg:
        if (flat_agg_fits(static_cast<const aggregate_node&>(n)))
            return flat_agg_op(static_cast<const aggregate_node&>(n), e, outer);
        return aggregate_op(static_cast<const aggregate_node&>(n), e, outer);
    case node_kind::sort:
    case node_kind::top_n: return sort_op(static_cast<const sort_node&>(n), e, outer);
    case node_kind::limit: return limit_op(static_cast<const limit_node&>(n), e, outer);
    case node_kind::unique: return unique_op(static_cast<const unique_node&>(n), e, outer);
    case node_kind::append: return append_op(static_cast<const append_node&>(n), e, outer);
    case node_kind::set_op: return set_op_op(static_cast<const set_op_node&>(n), e, outer);
    case node_kind::lock_rows: return build_lock_rows(static_cast<const lock_rows_node&>(n), e, outer);
    case node_kind::insert:
    case node_kind::update:
    case node_kind::delete_: return build_modify(static_cast<const modify_node&>(n), e, outer);
    case node_kind::window: return window_op(static_cast<const window_node&>(n), e, outer);
    case node_kind::materialize: return materialize_op(n, e, outer);
    case node_kind::cte_scan: return cte_scan_op(static_cast<const cte_scan_node&>(n), e, outer);
    case node_kind::system_scan: return system_scan_op(static_cast<const system_scan_node&>(n), e, outer);
    case node_kind::result: break;
    case node_kind::routine: return build_routine(static_cast<const routine_node&>(n), e, outer);
    case node_kind::recursive_union: return recursive_union_op(static_cast<const recursive_union_node&>(n), e, outer);
    case node_kind::worktable_scan: return worktable_scan_op(static_cast<const worktable_scan_node&>(n), e, outer);
    case node_kind::copy_source: return copy_source_op(static_cast<const copy_source_node&>(n), e, outer);
    case node_kind::zip: return zip_op(static_cast<const zip_node&>(n), e, outer);
    }
    // A node with no input of its own: one row of no columns.
    static const values_node* one_row = [] {
        auto* v = new values_node;
        v->rows.emplace_back();
        return v;
    }();
    return values_op(*one_row, e, outer);
}

}   // namespace

void row_of(const batch& b, uint16_t row, row_ref& out)
{
    out.clear();
    for (const column& c : b.cols)
    {
        out.values.push_back(c.values[row]);
        out.nulls.push_back(c.null(row));
    }
}

void copy_row(const batch& src, uint16_t row, batch& dst)
{
    const uint16_t r = dst.rows++;
    for (size_t c = 0; c < dst.cols.size() && c < src.cols.size(); ++c)
    {
        dst.cols[c].set_null(r, src.cols[c].null(row));
        if (!src.cols[c].null(row))
            copy_value(dst.cols[c].type, src.cols[c].values[row], dst.values, dst.cols[c].values[r]);
    }
}

}   // namespace socketley::sql::db::exec

namespace socketley::sql::db
{

uint64_t ranges_run_for_others() { return exec::g_ranges_for_others; }
uint64_t ranges_run_elsewhere() { return exec::g_ranges_elsewhere; }
uint64_t splits_run() { return exec::g_splits; }
uint64_t ranges_refused() { return exec::g_ranges_refused; }
const std::string& ranges_refused_why() { return exec::g_ranges_refused_why; }

uint64_t plan_print(const node& root, const node* top, uint32_t& index)
{
    uint64_t h = 0xcbf29ce484222325ull;
    uint32_t at = 0;
    const auto walk = [&](const auto& self, const node& n) -> void {
        if (&n == top)
            index = at;
        ++at;
        h = (h ^ (static_cast<uint64_t>(n.kind) + 1)) * 0x100000001b3ull;
        if (n.kind == node_kind::scan)
            h = (h ^ static_cast<const scan_node&>(n).tree) * 0x100000001b3ull;
        h = (h ^ n.out.size()) * 0x100000001b3ull;
        for (const auto& c : n.children)
            if (c)
                self(self, *c);
            else
                h = (h ^ 0xff) * 0x100000001b3ull;
    };
    walk(walk, root);
    return h;
}

void put_rows(const batch& b, std::string& out)
{
    const size_t nc = b.cols.size();
    std::vector<type_ref> types(nc);
    for (size_t c = 0; c < nc; ++c)
        types[c] = b.cols[c].type;
    std::vector<datum> v(nc);
    std::unique_ptr<bool[]> nulls(new bool[nc]);
    std::string row;
    for (uint16_t r = 0; r < b.rows; ++r)
    {
        for (size_t c = 0; c < nc; ++c)
        {
            nulls[c] = b.cols[c].null(r);
            v[c] = b.cols[c].values[r];
        }
        row.clear();
        encode_row(types, v, std::span<const bool>(nulls.get(), nc), row);
        const uint32_t len = static_cast<uint32_t>(row.size());
        out.append(reinterpret_cast<const char*>(&len), 4);
        out += row;
    }
}

bool get_rows(std::string_view in, const std::vector<type_ref>& types, batch& b, size_t& at)
{
    const size_t nc = types.size();
    b.reset(nc);
    for (size_t c = 0; c < nc; ++c)
        b.cols[c].type = types[c];
    std::vector<uint16_t> want(nc);
    for (size_t c = 0; c < nc; ++c)
        want[c] = static_cast<uint16_t>(c);
    std::vector<datum> v(nc);
    std::unique_ptr<bool[]> nulls(new bool[nc]);
    while (at < in.size() && b.rows < batch_rows)
    {
        uint32_t len = 0;
        if (in.size() - at < 4)
            return false;
        std::memcpy(&len, in.data() + at, 4);
        at += 4;
        if (in.size() - at < len ||
            !decode_row(types, in.substr(at, len), want, b.values, v, std::span<bool>(nulls.get(), nc)))
            return false;
        at += len;
        for (size_t c = 0; c < nc; ++c)
        {
            b.cols[c].values[b.rows] = v[c];
            b.cols[c].set_null(b.rows, nulls[c]);
        }
        ++b.rows;
    }
    return true;
}

}   // namespace socketley::sql::db
