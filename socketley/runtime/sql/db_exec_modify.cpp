// db_exec's changes (plan sqldb_P61 8.7.3, 6.4): INSERT with its defaults, NOT NULL, CHECK, unique indexes and ON
// CONFLICT, UPDATE and DELETE by their rows' keys with READ COMMITTED's recheck of a newer row, the index entries that
// follow each row, foreign keys (checked at the statement's end or at commit when deferred, their actions on the
// referencing rows), RETURNING, and SELECT ... FOR UPDATE's row locks.
#include <algorithm>
#include <cmath>
#include <memory>
#include <span>
#include <unordered_set>

#include "../../shared/util/small_vector.h"
#include "db_exec_internal.h"
#include "db_gist.h"
#include "db_gist_tree.h"
#include "db_pl_ints.h"
#include "db_plpgsql.h"
#include "db_trigger.h"
#include "db_hnsw.h"
#include "db_keys.h"
#include "db_partition.h"

namespace socketley::sql::db
{

namespace
{

// A vector<bool>'s values as an array, for the spans the row and key encoders read.
std::unique_ptr<bool[]> flags(const std::vector<bool>& v)
{
    std::unique_ptr<bool[]> b(new bool[v.size() + 1]);
    std::copy(v.begin(), v.end(), b.get());
    return b;
}

}   // namespace

namespace
{

// The columns of a key or a stored row, gathered per row into memory the row before kept.
struct columns_scratch
{
    std::vector<type_ref> types;
    std::vector<datum> values;
    std::unique_ptr<bool[]> nulls, desc;
    size_t cap{0}, n{0};
    void reset(size_t want)
    {
        types.clear();
        values.clear();
        n = 0;
        if (want > cap)
        {
            cap = std::max(want, 2 * cap);
            nulls.reset(new bool[cap]);
            desc.reset(new bool[cap]);
        }
    }
    void add(type_ref t, const datum& v, bool null, bool d)
    {
        types.push_back(t);
        values.push_back(v);
        nulls[n] = null;
        desc[n++] = d;
    }
    std::span<const bool> null_span() const { return {nulls.get(), n}; }
    std::span<const bool> desc_span() const { return {desc.get(), n}; }
};
thread_local columns_scratch t_key_cols, t_entry_cols;

void append_unique_prefix(const target_table::index& ix, std::span<const type_ref> table_types,
                          std::span<const datum> row, std::span<const bool> nulls, std::string& k)
{
    columns_scratch& c = t_key_cols;
    c.reset(ix.columns.size());
    for (size_t i = 0; i < ix.columns.size(); ++i)
        c.add(table_types[ix.columns[i]], row[ix.columns[i]], nulls[ix.columns[i]], i < ix.desc.size() && ix.desc[i]);
    encode_key(c.types, c.values, c.null_span(), c.desc_span(), k);
}

}   // namespace

std::string unique_prefix(const target_table::index& ix, std::span<const type_ref> table_types, std::span<const datum> row,
                          std::span<const bool> nulls)
{
    std::string k;
    append_unique_prefix(ix, table_types, row, nulls, k);
    return k;
}

void index_entry(const target_table::index& ix, std::span<const type_ref> table_types, std::span<const datum> row,
                 std::span<const bool> nulls, std::span<const uint16_t> key_columns, std::string_view table_key,
                 std::string& key, std::string& entry)
{
    if (ix.vector)
    {
        // A vector index: the table key and the value after it; a NULL value has no entry, as pgvector indexes none.
        key.clear();
        entry.clear();
        const uint16_t c = ix.columns[0];
        if (nulls[c])
            return;
        key.assign(table_key);
        uint64_t n = table_key.size();
        while (n >= 0x80)
        {
            entry += static_cast<char>((n & 0x7f) | 0x80);
            n >>= 7;
        }
        entry += static_cast<char>(n);
        entry.append(table_key);
        entry.append(row[c].s.p, row[c].s.n);
        return;
    }
    // The key: the index's columns in its directions, then the table's key, so equal values stay apart.
    key.clear();
    append_unique_prefix(ix, table_types, row, nulls, key);
    key.append(table_key);
    // The entry's row: the table key's length and bytes, then the index's columns and the key's as a stored row.
    entry.clear();
    uint64_t n = table_key.size();
    while (n >= 0x80)
    {
        entry += static_cast<char>((n & 0x7f) | 0x80);
        n >>= 7;
    }
    entry += static_cast<char>(n);
    entry.append(table_key);
    columns_scratch& c = t_entry_cols;
    c.reset(ix.columns.size() + std::max<size_t>(key_columns.size(), 1));
    for (const uint16_t col : ix.columns)
        c.add(table_types[col], row[col], nulls[col], false);
    if (key_columns.empty())
    {
        // No primary key: the row id, which the table key is.
        keys::reader rd(table_key);
        int64_t id = 0;
        rd.take_int(id);
        datum d{};
        d.i64 = id;
        c.add(type_ref{types::int8, -1}, d, false, false);
    }
    for (const uint16_t col : key_columns)
        c.add(table_types[col], row[col], nulls[col], false);
    encode_row(c.types, c.values, c.null_span(), entry);
}

void gin_entries(const target_table::index& ix, std::span<const type_ref> table_types, std::span<const datum> row,
                 std::span<const bool> nulls, std::string_view table_key, std::vector<std::string>& keys,
                 std::string& entry)
{
    keys.clear();
    for (size_t k = 0; k < ix.columns.size() && k < ix.gin.size(); ++k)
        if (const uint16_t c = ix.columns[k]; !nulls[c])
            gin::value_items(ix.gin[k], static_cast<uint8_t>(k), table_types[c].oid, row[c], keys);
    // An EXCLUDE's: the parts' values, in the entry and behind its `=` parts' items in the composite key.
    constexpr size_t max_parts = 32;
    datum parts[max_parts];
    bool part_nulls[max_parts];
    const size_t np = std::min(ix.columns.size(), max_parts);
    if (ix.exclude)
    {
        bool any_null = false;
        for (size_t k = 0; k < np; ++k)
        {
            parts[k] = row[ix.columns[k]];
            part_nulls[k] = nulls[ix.columns[k]];
            any_null |= part_nulls[k];
        }
        std::string item;
        if (!any_null)
            exclusion_item(*ix.exclude, std::span<const datum>(parts, np), item);
        if (!item.empty())
            keys.push_back(std::move(item));
    }
    std::sort(keys.begin(), keys.end());
    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
    for (std::string& k : keys)
        k.append(table_key);
    entry.clear();
    uint64_t n = table_key.size();
    while (n >= 0x80)
    {
        entry += static_cast<char>((n & 0x7f) | 0x80);
        n >>= 7;
    }
    entry += static_cast<char>(n);
    entry.append(table_key);
    if (ix.exclude)
        exclusion_values(*ix.exclude, std::span<const datum>(parts, np), std::span<const bool>(part_nulls, np), entry);
    else if (gist::spans_in_entry(ix.gin) && !nulls[ix.columns[0]])
        gist::entry_span(table_types[ix.columns[0]].oid, row[ix.columns[0]], entry);
}

}   // namespace socketley::sql::db

namespace socketley::sql::db::exec
{

namespace
{

#define SQL_FAIL()                                                                                                     \
    for (;;)                                                                                                           \
    co_yield nullptr

#define SQL_AWAIT_SUBLINK()                                                                                            \
    if (std::exchange(e.pending_host, false))                                                                          \
        co_await wait_awaiter{e, e.host_arm()};                                                                        \
    else                                                                                                               \
    {                                                                                                                  \
        sublink_run* const pending_ = std::exchange(e.pending_sublink, nullptr);                                       \
        co_await hand_awaiter{&pending_->s};                                                                           \
    }

// In an operator: evaluate, waiting on a sublink as often as it takes; an error ends the operator.
#define SQL_TRY_EVAL(expr)                                                                                             \
    for (;;)                                                                                                           \
    {                                                                                                                  \
        const eval_status s_ = (expr);                                                                                 \
        if (s_ == eval_status::ok)                                                                                     \
            break;                                                                                                     \
        if (s_ == eval_status::error)                                                                                  \
            SQL_FAIL();                                                                                                \
        SQL_AWAIT_SUBLINK()                                                                                            \
    }

// In a task: the same, an error answering false.
#define TASK_TRY_EVAL(expr)                                                                                            \
    for (;;)                                                                                                           \
    {                                                                                                                  \
        const eval_status s_ = (expr);                                                                                 \
        if (s_ == eval_status::ok)                                                                                     \
            break;                                                                                                     \
        if (s_ == eval_status::error)                                                                                  \
            co_return false;                                                                                           \
        SQL_AWAIT_SUBLINK()                                                                                            \
    }

// The answer of a txn call that comes through a callback, now or later.
template <typename T>
struct reply
{
    struct state
    {
        std::optional<T> v;
        std::function<void()> ready;
    };
    std::shared_ptr<state> s = std::make_shared<state>();   // one allocation for the answer and its waiter
    std::optional<T>* v = &s->v;
    std::function<void(T)> sink() const
    {
        return [s = s](T x) {
            s->v = std::move(x);
            if (s->ready)
                s->ready();
        };
    }
    std::function<void(std::function<void()>)> arm() const
    {
        return [s = s](std::function<void()> cb) { s->ready = std::move(cb); };
    }
};

#define SQL_AWAIT_REPLY(rp)                                                                                            \
    if (!*(rp).v)                                                                                                      \
    co_await wait_awaiter{e, (rp).arm()}

// A table row as values in table order, its bytes and numerics in `a`.
struct table_row
{
    std::vector<datum> v;
    std::vector<bool> null;
    arena a;
    std::string key;
    // Empty with n columns, its arena's block kept for the next row.
    void reset(size_t n)
    {
        v.assign(n, datum{});
        null.assign(n, true);
        a.clear();
        key.clear();
    }
    void copy_from(const target_table& t, const table_row& o)
    {
        a.clear();
        v.assign(o.v.size(), datum{});
        null = o.null;
        for (size_t c = 0; c < o.v.size(); ++c)
            if (!null[c])
                copy_value(t.columns[c], o.v[c], a, v[c]);
        key = o.key;
    }
};

bool decode_all(const target_table& t, std::string_view bytes, table_row& r)
{
    socketley::small_vector<uint16_t, 32> all(t.columns.size());
    for (size_t i = 0; i < all.size(); ++i)
        all[i] = static_cast<uint16_t>(i);
    r.a.clear();
    r.v.assign(t.columns.size(), datum{});
    socketley::small_vector<bool, 32> nb(t.columns.size());
    if (!decode_row(t.columns, bytes, std::span<const uint16_t>(all.data(), all.size()), r.a, r.v,
                    std::span<bool>(nb.data(), nb.size()), t.missing.get()))
        return false;
    r.null.assign(t.columns.size(), false);
    for (size_t i = 0; i < t.columns.size(); ++i)
        r.null[i] = nb[i];
    return true;
}

std::string encode_table_row(const target_table& t, const table_row& r)
{
    socketley::small_vector<bool, 32> nb(r.null.size());
    for (size_t i = 0; i < nb.size(); ++i)
        nb[i] = r.null[i];
    std::string s;
    encode_row(t.columns, r.v, std::span<const bool>(nb.data(), nb.size()), s);
    return s;
}

std::string key_of(std::span<const type_ref> types, std::span<const datum> v, std::span<const bool> desc)
{
    socketley::small_vector<bool, 16> nb(types.size(), false);
    socketley::small_vector<bool, 16> db(types.size());
    for (size_t i = 0; i < types.size(); ++i)
        db[i] = i < desc.size() && desc[i];
    std::string k;
    encode_key(types, v, std::span<const bool>(nb.data(), nb.size()), std::span<const bool>(db.data(), db.size()), k);
    return k;
}

// A key value as the type it is compared with in a foreign key whose two sides' types differ (int4 referencing int8 or
// numeric, float4 float8, date timestamp): false when no value of `to` equals it, as no cross-type equality would hold.
bool key_value_as(type_ref from, type_ref to, const datum& in, arena& a, datum& out, const zone* tz)
{
    out = datum{};
    if (from.oid == to.oid || ((from.oid == types::text || from.oid == types::varchar) &&
                               (to.oid == types::text || to.oid == types::varchar)))
    {
        out = in;
        return true;
    }
    const bool int_in = from.oid == types::int2 || from.oid == types::int4 || from.oid == types::int8;
    const int64_t v = from.oid == types::int2 ? in.i16 : from.oid == types::int4 ? in.i32 : in.i64;
    if (int_in && to.oid == types::int8)
    {
        out.i64 = v;
        return true;
    }
    if (int_in && to.oid == types::int4)
    {
        out.i32 = static_cast<int32_t>(v);
        return v >= INT32_MIN && v <= INT32_MAX;
    }
    if (int_in && to.oid == types::int2)
    {
        out.i16 = static_cast<int16_t>(v);
        return v >= INT16_MIN && v <= INT16_MAX;
    }
    if (from.oid == types::float4 && to.oid == types::float8)
    {
        out.f64 = in.f32;
        return true;
    }
    if (from.oid == types::float8 && to.oid == types::float4)
    {
        out.f32 = static_cast<float>(in.f64);
        return static_cast<double>(out.f32) == in.f64;
    }
    // Any other pair through the text form, kept only when it reads back as the value it was.
    std::string s, back;
    db_error err;
    to_text(from, in, s, tz);
    if (!from_text(to, s, a, out, err, tz))
        return false;
    to_text(to, out, back, tz);
    datum rt{};
    return from_text(from, back, a, rt, err, tz) && compare(from.oid, rt, in) == 0;
}

// A foreign key's columns of one side encoded as the other side's key; empty when a value has no equal there.
std::string key_as(std::span<const type_ref> from, std::span<const type_ref> to, std::span<const datum> v,
                   std::span<const bool> desc, const zone* tz)
{
    arena a;
    std::vector<datum> kv(v.size());
    for (size_t i = 0; i < v.size(); ++i)
        if (!key_value_as(from[i], to[i], v[i], a, kv[i], tz))
            return std::string();
    return key_of(to, kv, desc);
}

std::string table_key_of(const target_table& t, const table_row& r)
{
    socketley::small_vector<type_ref, 16> kt;
    socketley::small_vector<datum, 16> kv;
    socketley::small_vector<bool, 16> db;
    for (size_t i = 0; i < t.key.size(); ++i)
    {
        kt.push_back(t.columns[t.key[i]]);
        kv.push_back(r.v[t.key[i]]);
        db.push_back(i < t.key_desc.size() && t.key_desc[i]);
    }
    return key_of(std::span<const type_ref>(kt.data(), kt.size()), std::span<const datum>(kv.data(), kv.size()),
                  std::span<const bool>(db.data(), db.size()));
}

std::span<const bool> nulls_of(const table_row& r, std::unique_ptr<bool[]>& keep)
{
    keep.reset(new bool[r.null.size() + 1]);
    for (size_t i = 0; i < r.null.size(); ++i)
        keep[i] = r.null[i];
    return std::span<const bool>(keep.get(), r.null.size());
}

// A one-row batch of a table row, which CHECK, an index's WHERE, RETURNING and the recheck read in table order.
void row_batch(const target_table& t, const table_row& r, batch& b)
{
    b.reset(t.columns.size());
    for (size_t c = 0; c < t.columns.size(); ++c)
    {
        b.cols[c].type = t.columns[c];
        b.cols[c].values[0] = r.v[c];
        b.cols[c].set_null(0, r.null[c]);
    }
    b.rows = 1;
}

std::string value_text(type_ref t, const datum& d, bool null, const zone* tz)
{
    if (null)
        return "null";
    std::string s;
    to_text(type_ref{t.oid, -1}, d, s, tz);
    return s;
}

// Postgres' DETAIL of a key: "Key (a, b)=(1, x) already exists."
std::string key_detail(const target_table& t, std::span<const uint16_t> cols, const table_row& r, const zone* tz,
                       const std::string& tail)
{
    std::string names, values;
    for (size_t i = 0; i < cols.size(); ++i)
    {
        if (i)
        {
            names += ", ";
            values += ", ";
        }
        const bool slot = cols[i] < t.slot_types.size();
        names += slot ? t.slot_names[cols[i]] : cols[i] < t.names.size() ? t.names[cols[i]] : "?";
        values += value_text(slot ? t.slot_types[cols[i]] : t.columns[cols[i]], r.v[cols[i]], r.null[cols[i]], tz);
    }
    return "Key (" + names + ")=(" + values + ") " + tail;
}

// The primary key's constraint, as Postgres names it by default.
std::string pkey_name(const target_table& t) { return t.relation + "_pkey"; }

// Whether a partial index takes the row (no WHERE: always).
eval_status index_takes(const target_table::index& ix, const target_table& t, const table_row& r, env& e, evaluator& ev,
                        bool& takes)
{
    takes = true;
    if (!ix.where)
        return eval_status::ok;
    batch b;
    row_batch(t, r, b);
    const eval_status s = run_program(*ix.where, &b, 1, nullptr, e, ev);
    if (s != eval_status::ok)
        return s;
    const column& c = ev.regs[ix.where->result];
    takes = !c.null(0) && c.values[0].b;
    return eval_status::ok;
}

bool unique_applies(const target_table::index& ix, const table_row& r)
{
    if (!ix.unique)
        return false;
    if (ix.nulls_not_distinct)
        return true;
    for (const uint16_t c : ix.columns)
        if (r.null[c])
            return false;
    return true;
}

// Postgres' ExecBuildSlotValueDescription: "(v1, null, ...)", each value cut at 64 bytes and "..." past that.
std::string failing_row(const target_table& t, const table_row& r, const zone* tz)
{
    std::string out = "Failing row contains (";
    bool first = true;
    for (size_t c = 0; c < t.columns.size(); ++c)
    {
        if (c < t.dropped.size() && t.dropped[c])
            continue;
        out += first ? "" : ", ";
        first = false;
        if (r.null[c])
        {
            out += "null";
            continue;
        }
        std::string v;
        to_text(t.columns[c], r.v[c], v, tz);
        if (v.size() > 64)
        {
            size_t n = 64;
            while (n > 0 && (static_cast<unsigned char>(v[n]) & 0xC0) == 0x80)
                --n;
            v = v.substr(0, n) + "...";
        }
        out += v;
    }
    return out + ").";
}

// A routed table's row outside the bound of the partition the table itself is.
eval_status partition_violation(const modify_node& n, const datum* v, const bool* null, env& e)
{
    table_row r;
    r.v.assign(v, v + n.table.columns.size());
    r.null.assign(null, null + n.table.columns.size());
    e.fail(db_error{"23514", "new row for relation \"" + n.router->parent().name + "\" violates partition constraint",
                    failing_row(n.table, r, e.cx.tz)});
    return eval_status::error;
}

eval_status not_null_violation(const target_table& t, const table_row& r, size_t c, env& e)
{
    e.fail(db_error{"23502", "null value in column \"" + (c < t.names.size() ? t.names[c] : std::string("?")) +
                                 "\" of relation \"" + t.relation + "\" violates not-null constraint",
                    failing_row(t, r, e.cx.tz)});
    return eval_status::error;
}

// Whether an UPDATE changed the row, as MySQL compares the stored values: text in another case counts as a change.
bool row_changed(const target_table& t, const table_row& o, const table_row& n)
{
    for (size_t c = 0; c < t.columns.size(); ++c)
    {
        if (o.null[c] != n.null[c])
            return true;
        if (o.null[c])
            continue;
        const type_info* ti = type_of(t.columns[c].oid);
        if (ti && ti->rep == phys::bytes ? o.v[c].s.view() != n.v[c].s.view()
                                         : compare(t.columns[c].oid, o.v[c], n.v[c]) != 0)
            return true;
    }
    return false;
}

// MySQL's ON UPDATE columns that `set` does not assign, given their value in a row the UPDATE changed.
eval_status on_update_row(const target_table& t, std::span<const std::pair<uint16_t, program>> set, table_row& nw,
                          env& e, std::vector<evaluator>& ev)
{
    if (t.on_update.empty())
        return eval_status::ok;
    ev.resize(t.on_update.size());
    batch b;
    row_batch(t, nw, b);
    for (size_t k = 0; k < t.on_update.size(); ++k)
    {
        const uint16_t c = t.on_update[k].first;
        if (std::any_of(set.begin(), set.end(), [c](const auto& x) { return x.first == c; }))
            continue;
        const program& p = t.on_update[k].second;
        if (const eval_status s = run_program(p, &b, 1, nullptr, e, ev[k]); s != eval_status::ok)
            return s;
        const column& v = ev[k].regs[p.result];
        nw.null[c] = v.null(0);
        if (!nw.null[c])
            copy_value(t.columns[c], v.values[0], nw.a, nw.v[c]);
    }
    return eval_status::ok;
}

// A new or changed row's generated columns, then the checks it passes before it is written: NOT NULL, then each
// CHECK (NULL passes).
eval_status check_row(const target_table& t, table_row& r, env& e, std::vector<evaluator>& cev, uint8_t path = 1)
{
    cev.resize(std::max(cev.size(), t.checks.size() + t.generated.size()));
    batch b;
    if (!t.generated.empty())
    {
        row_batch(t, r, b);
        for (size_t k = 0; k < t.generated.size(); ++k)
            if (const eval_status s = run_program(t.generated[k].second, &b, 1, nullptr, e, cev[t.checks.size() + k]);
                s != eval_status::ok)
                return s;
        for (size_t k = 0; k < t.generated.size(); ++k)
        {
            const uint16_t c = t.generated[k].first;
            const column& v = cev[t.checks.size() + k].regs[t.generated[k].second.result];
            r.null[c] = v.null(0);
            if (!r.null[c])
                copy_value(t.columns[c], v.values[0], r.a, r.v[c]);
        }
    }
    // A domain's NOT NULL is its value's, checked before the table's own.
    for (size_t c = 0; c < t.domain_not_null.size() && c < r.null.size(); ++c)
        if (r.null[c] && !t.domain_not_null[c].empty())
        {
            e.fail(db_error{"23502", "domain " + t.domain_not_null[c] + " does not allow null values"});
            return eval_status::error;
        }
    for (size_t c = 0; c < t.columns.size(); ++c)
        if (c < t.not_null.size() && t.not_null[c] && r.null[c])
            return not_null_violation(t, r, c, e);
    if (t.checks.empty())
        return eval_status::ok;
    row_batch(t, r, b);
    for (size_t k = 0; k < t.checks.size(); ++k)
    {
        if (!(t.checks[k].paths & path))
            continue;
        const eval_status s = run_program(t.checks[k].expr, &b, 1, nullptr, e, cev[k]);
        if (s != eval_status::ok)
            return s;
        const column& c = cev[k].regs[t.checks[k].expr.result];
        // A policy's check fails on NULL as on false, as Postgres' WITH CHECK OPTION does.
        if (t.checks[k].rls && (c.null(0) || !c.values[0].b))
        {
            e.fail(db_error{"42501", "new row violates row-level security policy " +
                                         (t.checks[k].policy.empty() ? std::string() : "\"" + t.checks[k].policy + "\" ") +
                                         "for table \"" + t.checks[k].name + "\""});
            return eval_status::error;
        }
        // ExecPartitionCheck: NULL leaves the partition as false does.
        if (t.checks[k].stays && (c.null(0) || !c.values[0].b))
        {
            e.fail(db_error{"0A000", "invalid ON UPDATE specification",
                            "The result tuple would appear in a different partition than the original tuple."});
            return eval_status::error;
        }
        if (t.checks[k].partition && (c.null(0) || !c.values[0].b))
        {
            e.fail(db_error{"23514", "new row for relation \"" + t.checks[k].name + "\" violates partition constraint",
                            failing_row(t, r, e.cx.tz)});
            return eval_status::error;
        }
        if (!c.null(0) && !c.values[0].b)
        {
            if (!t.checks[k].domain.empty())
            {
                db_error de{"23514", "value for domain " + t.checks[k].domain + " violates check constraint \"" +
                                         t.checks[k].name + "\""};
                de.column = t.checks[k].column;
                de.row = e.row_no ? e.row_no : e.affected + 1;
                e.fail(std::move(de));
            }
            else if (!t.checks[k].view.empty())
                e.fail(db_error{"44000", "new row violates check option for view \"" + t.checks[k].view + "\"",
                                failing_row(t, r, e.cx.tz)});
            else
                e.fail(db_error{"23514", "new row for relation \"" + t.relation + "\" violates check constraint \"" +
                                             t.checks[k].name + "\"", failing_row(t, r, e.cx.tz)});
            return eval_status::error;
        }
    }
    return eval_status::ok;
}

// ── existence probes, for the foreign keys ──────────────────────────────────

// Whether a key with `prefix` (that `pred` takes, when given) is in `tree` as the transaction sees it; done(1) found,
// done(0) none, done(-1) with the error.
void probe(std::shared_ptr<txn> t, tree_id tree, std::string prefix,
           std::function<bool(std::string_view, std::string_view)> pred, std::function<void(int, db_error)> done)
{
    auto cur = std::shared_ptr<txn_cursor>(t->scan(tree, prefix, false, keys::prefix_end(prefix)));
    auto step_fn = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weak = step_fn;
    *step_fn = [t, cur, prefix, pred, done, weak]() {
        for (;;)
        {
            std::string_view k, row;
            const step st = cur->next(k, row);
            if (st == step::wait)
            {
                auto self = weak.lock();
                cur->when_ready([self] {
                    if (self)
                        (*self)();
                });
                return;
            }
            if (st == step::error)
                return done(-1, t->read_error());
            if (st == step::end || !k.starts_with(prefix))
                return done(0, {});
            if (!pred || pred(k, row))
                return done(1, {});
        }
    };
    // The probe keeps itself alive until it answers.
    auto keep = step_fn;
    (*keep)();
}

// The referenced key looked up: found, or 23503.
void find_referenced(std::shared_ptr<txn> t, bool primary, tree_id tree, const std::string& key, const std::string& msg,
                     const std::string& det, std::function<void(db_error)> done)
{
    // No key: the value has no equal of the referenced key's type (key_as), or no partition takes it (tree 0).
    if (key.empty() || !tree)
        return done(db_error{"23503", msg, det});
    if (primary)
    {
        // Locked FOR KEY SHARE, so a concurrent delete of the referenced row waits on this transaction.
        t->lock_row(tree, key, row_mode::key_share, lock_wait::block, [done, msg, det](txn::lock_outcome o) {
            if (o.k == txn::lock_outcome::kind::error)
                return done(o.err);
            if (o.k == txn::lock_outcome::kind::gone || o.k == txn::lock_outcome::kind::skipped)
                return done(db_error{"23503", msg, det});
            done({});
        });
        return;
    }
    probe(t, tree, key, nullptr, [done, msg, det](int r, db_error e) {
        if (r < 0)
            return done(e);
        done(r == 0 ? db_error{"23503", msg, det} : db_error{});
    });
}

// The row a deferred check was queued for, read back when it runs: Postgres' RI_FKey_check skips a row that is gone or
// whose key columns were changed since, the change having queued a check of its own.
struct checked_row
{
    tree_id tree{0};
    std::string key;                                 // the row's own, in the table's tree
    std::shared_ptr<target_table> shape;             // the columns to decode it with
    std::vector<uint16_t> columns;                   // the foreign key's
    std::vector<type_ref> types;
    std::vector<bool> desc;
    const zone* tz{nullptr};
};

// A row's foreign key to check: the referenced key must be found (23503 otherwise).
txn::deferred_check child_check(std::weak_ptr<txn> wt, const target_table::foreign_key& fk, tree_id tree, bool primary,
                                std::string key, std::string relation, std::string detail,
                                std::shared_ptr<const checked_row> row = {})
{
    std::string msg = "insert or update on table \"" + relation + "\" violates foreign key constraint \"" + fk.name + "\"";
    std::string det = detail + " is not present in table \"" + fk.ref_relation + "\".";
    return [wt, primary, tree, key, msg, det, row](std::function<void(db_error)> done) {
        auto t = wt.lock();
        if (!t)
            return done({});
        if (!row)
            return find_referenced(t, primary, tree, key, msg, det, std::move(done));
        auto same = [row, key](std::string_view k, std::string_view bytes) {
            if (k != row->key)
                return false;
            table_row r;
            if (!decode_all(*row->shape, bytes, r))
                return false;
            std::vector<datum> kv;
            std::vector<type_ref> from;
            for (const uint16_t c : row->columns)
            {
                if (r.null[c])
                    return false;
                kv.push_back(r.v[c]);
                from.push_back(row->shape->columns[c]);
            }
            const std::unique_ptr<bool[]> rd(new bool[row->desc.size() + 1]);
            for (size_t i = 0; i < row->desc.size(); ++i)
                rd[i] = row->desc[i];
            return key_as(from, row->types, kv, std::span<const bool>(rd.get(), row->desc.size()), row->tz) == key;
        };
        probe(t, row->tree, row->key, same, [t, primary, tree, key, msg, det, done](int r, db_error e) {
            if (r < 0)
                return done(e);
            if (r == 0)
                return done({});
            find_referenced(t, primary, tree, key, msg, det, done);
        });
    };
}

// The referencing rows of a key of this table: their child's index (by prefix) or a scan of the child comparing.
struct referencing_rows
{
    tree_id tree{0};
    std::string prefix;
    std::function<bool(std::string_view, std::string_view)> pred;
};

referencing_rows referencing_of(const target_table::referencing& rf, const target_table& t, const table_row& r,
                                const zone* tz)
{
    referencing_rows out;
    // The key as the child's columns hold it; a value no child column can equal is referenced by no row.
    auto keep = std::make_shared<arena>();
    auto vals = std::make_shared<std::vector<datum>>();
    std::vector<type_ref> kt;
    bool found = true;
    for (size_t i = 0; i < rf.key.size(); ++i)
    {
        const type_ref ct = rf.child->columns[rf.child_columns[i]];
        datum d{}, kept{};
        found = found && key_value_as(t.columns[rf.key[i]], ct, r.v[rf.key[i]], *keep, d, tz);
        copy_value(ct, d, *keep, kept);
        kt.push_back(ct);
        vals->push_back(kept);
    }
    if (!found)
    {
        out.tree = rf.child->tree;
        out.pred = [](std::string_view, std::string_view) { return false; };
        return out;
    }
    if (rf.child_index)
    {
        out.tree = rf.child_index;
        out.prefix = key_of(kt, *vals, {});
        return out;
    }
    // No index over the child's columns: every child row is read and compared.
    out.tree = rf.child->tree;
    auto child = rf.child;
    auto cols = rf.child_columns;
    out.pred = [child, cols, vals, keep](std::string_view, std::string_view row) {
        table_row cr;
        if (!decode_all(*child, row, cr))
            return false;
        for (size_t i = 0; i < cols.size(); ++i)
            if (cr.null[cols[i]] || compare(child->columns[cols[i]].oid, cr.v[cols[i]], (*vals)[i]) != 0)
                return false;
        return true;
    };
    return out;
}

txn::deferred_check parent_check(std::weak_ptr<txn> wt, const target_table::referencing& rf, referencing_rows rr,
                                 std::string relation, std::string detail, bool restrict, const std::string& name)
{
    // ri_ReportViolation: RESTRICT names its setting.
    std::string msg = "update or delete on table \"" + relation + "\" violates " +
                      (restrict ? "RESTRICT setting of " : "") + "foreign key constraint \"" + name +
                      "\" on table \"" + rf.child_relation + "\"";
    std::string det = detail + (restrict ? " is referenced from table \"" : " is still referenced from table \"") +
                      rf.child_relation + "\".";
    return [wt, rr, msg, det](std::function<void(db_error)> done) {
        auto t = wt.lock();
        if (!t)
            return done({});
        probe(t, rr.tree, rr.prefix, rr.pred, [done, msg, det](int r, db_error e) {
            if (r < 0)
                return done(e);
            done(r == 1 ? db_error{"23503", msg, det} : db_error{});
        });
    };
}

// What one change of a statement keeps across its rows: the checks for its end, the rows it touched.
struct change_state
{
    std::vector<txn::deferred_check> at_end;
    std::unordered_set<std::string> touched;
    // An UPDATE whose rows may leave their partition: the table it names.
    const relation_desc* move_root{nullptr};
    // An insert's rows of `load_table` may be loaded from the bottom (txn::insert).
    std::optional<txn::load_hint> load;
    tree_id load_table{0};
    std::vector<evaluator> cev, wev;
};

// A value as a literal of a statement a participant runs: its text, quoted, cast to the type it is stored as there.
std::string part_literal(const target_table& t, size_t c, const datum& d, bool null, const zone* tz)
{
    if (null)
        return "NULL";
    std::string text, out = "'";
    to_text(t.columns[c], d, text, tz);
    for (const char ch : text)
    {
        if (ch == '\'')
            out += '\'';
        out += ch;
    }
    return out + "'::" + t.remote_types[c];
}

// The WHERE that finds a row in its participant's table: its primary key, or the row id it has there.
std::string part_where(const target_table& t, const table_row& r, const zone* tz)
{
    std::string w;
    if (t.key.empty())
    {
        keys::reader rd(r.key);
        int64_t id = 0;
        rd.take_int(id);
        return "ctid = '(" + std::to_string(static_cast<uint64_t>(id) >> 16) + "," + std::to_string(id & 0xffff) + ")'";
    }
    for (const uint16_t c : t.key)
        w += (w.empty() ? "" : " AND ") + t.remote_names[c] + " = " + part_literal(t, c, r.v[c], r.null[c], tz);
    return w;
}

// A statement run in the transaction's participant of a partition on another shard, its error the statement's, the
// participant's name of the table's key put back to the leaf's; its answer in `out` when one is asked for.
task<bool> part_send(env& e, const target_table& t, std::string sql, std::string copy, routine_answer* out = nullptr)
{
    const uint32_t slot = t.remote - 1;
    if (!e.cx.host)
    {
        e.fail("0A000", "a partition on another shard is written through a session");
        co_return false;
    }
    reply<std::pair<db_error, routine_answer>> rp;
    auto sink = rp.sink();
    e.cx.host->part_call(slot, std::move(sql), std::move(copy), true,
                         [sink](db_error err, routine_answer a) { sink({std::move(err), std::move(a)}); });
    SQL_AWAIT_REPLY(rp);
    if (db_error err = (*rp.v)->first; !err.sqlstate.empty())
    {
        const std::string theirs = "\"" + t.remote_table + "_pkey\"";
        if (const size_t at = err.message.find(theirs); at != std::string::npos)
            err.message.replace(at, theirs.size(), "\"" + pkey_name(t) + "\"");
        e.fail(err);
        co_return false;
    }
    if (out)
        *out = std::move((*rp.v)->second);
    co_return true;
}

// The rows held for a partition on another shard sent as one COPY.
task<bool> part_flush_one(env& e, const target_table& t, part_insert_rows& b)
{
    if (!b.rows)
        co_return true;
    std::string cols;
    for (const std::string& n : t.remote_names)
        if (!n.empty())
            cols += (cols.empty() ? "" : ", ") + n;
    std::string copy = std::move(b.copy);
    b.copy.clear();
    b.rows = 0;
    co_return co_await part_send(e, t, "COPY " + t.remote_table + " (" + cols + ") FROM STDIN", std::move(copy));
}

task<bool> part_flush(env& e)
{
    for (auto& [t, b] : e.part_inserts)
        if (!co_await part_flush_one(e, *t, b))
            co_return false;
    e.part_inserts.clear();
    co_return true;
}

}   // namespace

stream parts_after_root(env& e, stream root)
{
    for (;;)
    {
        const batch* b = co_await root.next();
        if (!b)
            break;
        co_yield b;
    }
    if (e.failed())
        SQL_FAIL();
    if (!co_await part_flush(e))
        SQL_FAIL();
    SQL_FAIL();
}

namespace
{

// A change of a row of a partition on another shard: an insert held for one COPY, an update or delete run there by the
// row's key, after the inserts held before it.
task<bool> part_change(env& e, const target_table& t, const table_row* old, const table_row* nw)
{
    if (!t.foreign_keys.empty() || !t.referenced_by.empty())
    {
        e.fail("0A000", "foreign keys of a partition held on another shard are not supported");
        co_return false;
    }
    if (!old)
    {
        part_insert_rows& b = e.part_inserts[&t];
        std::string text;
        bool first = true;
        for (size_t c = 0; c < t.columns.size(); ++c)
        {
            if (t.remote_names[c].empty())
                continue;
            if (!first)
                b.copy += '\t';
            first = false;
            if (nw->null[c])
            {
                b.copy += "\\N";
                continue;
            }
            text.clear();
            to_text(t.columns[c], nw->v[c], text, e.cx.tz);
            for (const char ch : text)
                switch (ch)
                {
                case '\\': b.copy += "\\\\"; break;
                case '\t': b.copy += "\\t"; break;
                case '\n': b.copy += "\\n"; break;
                case '\r': b.copy += "\\r"; break;
                default: b.copy += ch;
                }
        }
        b.copy += '\n';
        // Sent before the end only to a shard the statement does not read.
        const bool read_there = !e.p || std::find(e.p->part_reads.begin(), e.p->part_reads.end(), t.remote - 1) !=
                                             e.p->part_reads.end();
        if (++b.rows >= 4096 && !read_there)
            co_return co_await part_flush_one(e, t, b);
        co_return true;
    }
    if (!nw)
        co_return co_await part_send(e, t, "DELETE FROM " + t.remote_table + " WHERE " + part_where(t, *old, e.cx.tz), {});
    std::string set;
    for (size_t c = 0; c < t.columns.size(); ++c)
        if (!t.remote_names[c].empty())
            set += (set.empty() ? "" : ", ") + t.remote_names[c] + " = " + part_literal(t, c, nw->v[c], nw->null[c], e.cx.tz);
    co_return co_await part_send(e, t, "UPDATE " + t.remote_table + " SET " + set + " WHERE " + part_where(t, *old, e.cx.tz),
                                 {});
}

// A row of a partition on another shard as its participant answered it, its columns in table order.
bool part_row(env& e, const target_table& t, const std::vector<std::optional<std::string>>& v, table_row& out)
{
    out.reset(t.columns.size());
    size_t i = 0;
    for (size_t c = 0; c < t.columns.size(); ++c)
    {
        if (t.remote_names[c].empty())
            continue;
        const auto& x = i < v.size() ? v[i] : std::nullopt;
        ++i;
        if (!x)
            continue;
        db_error ferr;
        if (!from_text(t.columns[c], *x, out.a, out.v[c], ferr, e.cx.tz))
        {
            e.fail(ferr);
            return false;
        }
        out.null[c] = false;
    }
    return true;
}

// A row of a partition on another shard locked there for an UPDATE or DELETE and read as it is now, READ COMMITTED's
// newer row when another transaction changed it: `found` false when it is gone.
task<bool> part_lock(env& e, const target_table& t, const std::string& key, std::span<const datum> kv, table_row& out,
                     bool& found)
{
    table_row probe;
    probe.reset(t.columns.size());
    probe.key = key;
    for (size_t i = 0; i < t.key.size() && i < kv.size(); ++i)
    {
        probe.v[t.key[i]] = kv[i];
        probe.null[t.key[i]] = false;
    }
    std::string cols;
    for (const std::string& n : t.remote_names)
        if (!n.empty())
            cols += (cols.empty() ? "" : ", ") + n;
    reply<std::pair<db_error, routine_answer>> rp;
    auto sink = rp.sink();
    e.cx.host->part_call(t.remote - 1,
                         "SELECT " + cols + " FROM " + t.remote_table + " WHERE " + part_where(t, probe, e.cx.tz) +
                             " FOR UPDATE",
                         {}, true, [sink](db_error err, routine_answer a) { sink({std::move(err), std::move(a)}); });
    SQL_AWAIT_REPLY(rp);
    const auto& [err, a] = **rp.v;
    if (!err.sqlstate.empty())
    {
        e.fail(err);
        co_return false;
    }
    found = !a.rows.empty();
    if (!found)
        co_return true;
    if (!part_row(e, t, a.rows.front(), out))
        co_return false;
    out.key = key;
    co_return true;
}

// ON CONFLICT on a partition held on another shard: the row in the way read there and locked as the action asks, else
// this row inserted there; a row another transaction inserts meanwhile is looked for again.
task<bool> part_upsert(env& e, const modify_node& n, const target_table& t, std::span<const int> arbiters,
                       const table_row& nr, table_row& old, bool& found, bool& inserted)
{
    const modify_node::conflict& oc = *n.on_conflict;
    if (t.key.empty() && (oc.do_update || oc.do_select))
    {
        e.fail("0A000", "ON CONFLICT DO UPDATE on a partition held on another shard needs a primary key");
        co_return false;
    }
    std::vector<std::string> finds;
    std::string target;
    for (const int a : arbiters)
    {
        const target_table::index* ix = a < 0 ? nullptr : &t.indexes[static_cast<size_t>(a)];
        const std::span<const uint16_t> cols = ix ? std::span<const uint16_t>(ix->columns) : std::span<const uint16_t>(t.key);
        if (ix && (ix->where || std::any_of(cols.begin(), cols.end(), [&](uint16_t c) { return c >= t.columns.size(); })))
        {
            e.fail("0A000", "ON CONFLICT on a partition held on another shard takes an index of its columns alone");
            co_return false;
        }
        std::string w, names;
        bool open = false;   // a NULL where NULLs are distinct: no row is in the way under this index
        for (const uint16_t c : cols)
        {
            names += (names.empty() ? "" : ", ") + t.remote_names[c];
            w += (w.empty() ? "" : " AND ") + t.remote_names[c];
            if (nr.null[c])
            {
                open = open || !ix || !ix->nulls_not_distinct;
                w += " IS NULL";
            }
            else
                w += " = " + part_literal(t, c, nr.v[c], false, e.cx.tz);
        }
        if (!open)
            finds.push_back(std::move(w));
        if (arbiters.size() == 1)
            target = "(" + names + ") ";
    }
    std::string lock;
    if (oc.do_update)
        lock = " FOR UPDATE";
    else if (oc.do_select && oc.lock)
        lock = *oc.lock == row_mode::key_share ? " FOR KEY SHARE"
             : *oc.lock == row_mode::share     ? " FOR SHARE"
             : *oc.lock == row_mode::update    ? " FOR UPDATE"
                                               : " FOR NO KEY UPDATE";
    std::string cols, values;
    for (size_t c = 0; c < t.columns.size(); ++c)
        if (!t.remote_names[c].empty())
        {
            cols += (cols.empty() ? "" : ", ") + t.remote_names[c];
            values += (values.empty() ? "" : ", ") + part_literal(t, c, nr.v[c], nr.null[c], e.cx.tz);
        }
    for (int tries = 0;; ++tries)
    {
        for (const std::string& w : finds)
        {
            routine_answer a;
            if (!co_await part_send(e, t, "SELECT " + cols + " FROM " + t.remote_table + " WHERE " + w + " LIMIT 1" + lock,
                                    {}, &a))
                co_return false;
            if (a.rows.empty())
                continue;
            if (!part_row(e, t, a.rows.front(), old))
                co_return false;
            old.key = table_key_of(t, old);
            found = true;
            co_return true;
        }
        // Three rows in a row that another transaction inserted and then removed: given up as Postgres' retry is not.
        if (tries == 3)
        {
            e.fail("40001", "could not serialize access due to concurrent update");
            co_return false;
        }
        routine_answer a;
        if (!co_await part_send(e, t,
                                "INSERT INTO " + t.remote_table + " (" + cols + ") VALUES (" + values + ") ON CONFLICT " +
                                    target + "DO NOTHING RETURNING 1",
                                {}, &a))
            co_return false;
        if (!a.rows.empty())
        {
            inserted = true;
            co_return true;
        }
    }
}

// The row with its index expressions' values after its columns, as the index entries read it; `r` itself when the
// table has none.
eval_status slot_row(const target_table& t, const table_row& r, env& e, std::vector<evaluator>& ev, table_row& out,
                     const table_row*& use)
{
    use = &r;
    if (t.exprs.empty())
        return eval_status::ok;
    batch b;
    row_batch(t, r, b);
    out.v = r.v;
    out.null = r.null;
    out.key = r.key;
    out.a.clear();
    ev.resize(t.exprs.size());
    for (size_t k = 0; k < t.exprs.size(); ++k)
    {
        const eval_status s = run_program(t.exprs[k].p, &b, 1, nullptr, e, ev[k]);
        if (s != eval_status::ok)
            return s;
        const column& c = ev[k].regs[t.exprs[k].p.result];
        datum d{};
        if (!c.null(0))
            copy_value(t.exprs[k].type, c.values[0], out.a, d);
        out.v.push_back(d);
        out.null.push_back(c.null(0));
    }
    use = &out;
    return eval_status::ok;
}

task<bool> run_check(env& e, txn::deferred_check c)
{
    reply<db_error> rp;
    c(rp.sink());
    SQL_AWAIT_REPLY(rp);
    if (**rp.v)
    {
        e.fail(**rp.v);
        co_return false;
    }
    co_return true;
}

// An UPDATE of no key column takes FOR NO KEY UPDATE, so a foreign key's FOR KEY SHARE does not wait for it, as
// Postgres' ExecUpdateLockMode decides from the columns set: the primary key's and those of a whole unique index.
row_mode update_mode(const target_table& t, std::span<const uint16_t> set)
{
    const auto in = [&](const std::vector<uint16_t>& cols) {
        return std::any_of(set.begin(), set.end(), [&](uint16_t c) { return std::find(cols.begin(), cols.end(), c) != cols.end(); });
    };
    if (in(t.key))
        return row_mode::update;
    for (const target_table::index& ix : t.indexes)
        if (ix.unique && !ix.where && in(ix.columns))
            return row_mode::update;
    return row_mode::no_key_update;
}

row_mode update_mode(const target_table& t, const std::vector<std::pair<uint16_t, program>>& set)
{
    std::vector<uint16_t> cols;
    for (const auto& [c, p] : set)
        cols.push_back(c);
    return update_mode(t, cols);
}

task<bool> lock_row(env& e, tree_id tree, const std::string& key, row_mode m, lock_wait w, txn::lock_outcome& out)
{
    reply<txn::lock_outcome> rp;
    e.t->lock_row(tree, key, m, w, rp.sink());
    SQL_AWAIT_REPLY(rp);
    out = **rp.v;
    if (out.k == txn::lock_outcome::kind::error)
    {
        e.fail(out.err);
        co_return false;
    }
    co_return true;
}

task<bool> write_change(env& e, const target_table& t, const table_row* old, table_row* nw, change_state& cs,
                        bool row_written, const table_row* moved_to = nullptr);

// The keys of the child rows referencing a key, as the transaction sees them.
task<bool> child_keys(env& e, const target_table::referencing& rf, const referencing_rows& rr, std::vector<std::string>& out)
{
    auto cur = e.t->scan(rr.tree, rr.prefix, false, keys::prefix_end(rr.prefix));
    for (;;)
    {
        std::string_view k, row;
        const step st = cur->next(k, row);
        if (st == step::wait)
        {
            co_await wait_awaiter{e, [&](std::function<void()> cb) { cur->when_ready(std::move(cb)); }};
            continue;
        }
        if (st == step::error)
        {
            e.fail(e.t->read_error());
            co_return false;
        }
        if (st == step::end || !k.starts_with(rr.prefix))
            break;
        // The child's own rows (a scan, or a prefix of its primary key): the key is the row's.
        if (rr.pred || rr.tree == rf.child->tree)
        {
            if (!rr.pred || rr.pred(k, row))
                out.emplace_back(k);
            continue;
        }
        // An index entry: the child's key is in its row.
        uint64_t len = 0;
        size_t at = 0;
        for (int sh = 0; sh < 64 && at < row.size(); sh += 7)
        {
            const auto b = static_cast<uint8_t>(row[at++]);
            len |= uint64_t{static_cast<uint8_t>(b & 0x7f)} << sh;
            if (!(b & 0x80))
                break;
        }
        out.emplace_back(row.substr(at, len));
    }
    co_return true;
}

// ON DELETE / ON UPDATE of a referenced key: the child rows deleted, set NULL, or given the new key.
task<bool> act_on_children(env& e, const target_table::referencing& rf, const target_table& t, const table_row& old,
                           const table_row* nw, change_state& cs)
{
    std::vector<std::string> keys_;
    if (!co_await child_keys(e, rf, referencing_of(rf, t, old, e.cx.tz), keys_))
        co_return false;
    const fk_action act = nw ? rf.on_update : rf.on_delete;
    const target_table& ct = *rf.child;
    std::vector<evaluator> dev;
    batch db;
    for (const std::string& k : keys_)
    {
        // A cascade's or SET NULL's update sets the foreign key's columns, a delete takes the whole row.
        const bool sets = act == fk_action::cascade ? nw != nullptr : act == fk_action::set_null || act == fk_action::set_default;
        txn::lock_outcome lo;
        if (!co_await lock_row(e, ct.tree, k, sets ? update_mode(ct, act == fk_action::set_null && !nw && !rf.set_columns.empty() ? rf.set_columns : rf.child_columns)
                                                       : row_mode::update, lock_wait::block, lo))
            co_return false;
        if (lo.k != txn::lock_outcome::kind::ok && lo.k != txn::lock_outcome::kind::changed)
            continue;
        table_row cold;
        decode_all(ct, lo.row, cold);
        cold.key = k;
        if (act == fk_action::cascade && !nw)
        {
            if (!co_await write_change(e, ct, &cold, nullptr, cs, false))
                co_return false;
            continue;
        }
        table_row cnew;
        cnew.copy_from(ct, cold);
        if (act == fk_action::cascade)
            for (size_t i = 0; i < rf.child_columns.size(); ++i)
            {
                const uint16_t pc = rf.key[i], cc = rf.child_columns[i];
                cnew.null[cc] = nw->null[pc];
                datum d{};
                if (!cnew.null[cc] && !key_value_as(t.columns[pc], ct.columns[cc], nw->v[pc], cnew.a, d, e.cx.tz))
                {
                    const type_oid to = ct.columns[cc].oid;
                    e.fail(db_error{"22003", to == types::int2   ? std::string("smallint out of range")
                                             : to == types::int4 ? std::string("integer out of range")
                                             : to == types::int8 ? std::string("bigint out of range")
                                                                 : "value out of range for the type of column \"" +
                                                                       ct.names[cc] + "\" of relation \"" +
                                                                       ct.relation + "\""});
                    co_return false;
                }
                if (!cnew.null[cc])
                    copy_value(ct.columns[cc], d, cnew.a, cnew.v[cc]);
            }
        else
        {
            // SET NULL / SET DEFAULT: the listed columns (ON DELETE only), else every key column.
            const auto& cols = !nw && !rf.set_columns.empty() ? rf.set_columns : rf.child_columns;
            for (const uint16_t cc : cols)
                cnew.null[cc] = true;
            if (act == fk_action::set_default)
                for (size_t k = 0; k < rf.defaults.size(); ++k)
                {
                    const uint16_t cc = rf.defaults[k].first;
                    if (std::find(cols.begin(), cols.end(), cc) == cols.end())
                        continue;
                    dev.resize(rf.defaults.size());
                    row_batch(ct, cold, db);
                    TASK_TRY_EVAL(run_program(rf.defaults[k].second, &db, 1, nullptr, e, dev[k]));
                    const column& v = dev[k].regs[rf.defaults[k].second.result];
                    cnew.null[cc] = v.null(0);
                    if (!cnew.null[cc])
                        copy_value(ct.columns[cc], v.values[0], cnew.a, cnew.v[cc]);
                }
            // RI_FKey_setdefault: a default equal to the key that went leaves the row referencing it, which the
            // child's own check would not see as a change.
            const bool same = act == fk_action::set_default &&
                              std::all_of(rf.child_columns.begin(), rf.child_columns.end(), [&](uint16_t cc) {
                                  return !cnew.null[cc] && !cold.null[cc] &&
                                         compare(ct.columns[cc].oid, cnew.v[cc], cold.v[cc]) == 0;
                              });
            if (same)
            {
                const std::string kd = key_detail(t, rf.key, old, e.cx.tz, "");
                e.fail(db_error{"23503", "update or delete on table \"" + t.relation + "\" violates foreign key constraint \"" +
                                             rf.name + "\" on table \"" + rf.child_relation + "\"",
                                kd.substr(0, kd.size() - 1) + " is still referenced from table \"" + rf.child_relation + "\"."});
                co_return false;
            }
        }
        TASK_TRY_EVAL(check_row(ct, cnew, e, cs.cev));
        cnew.key = ct.key.empty() ? cold.key : table_key_of(ct, cnew);
        if (!co_await write_change(e, ct, &cold, &cnew, cs, false))
            co_return false;
    }
    co_return true;
}

// A change of one row: the foreign keys both ways, the unique indexes, the row, its index entries.  `old` null for
// an insert, `nw` null for a delete; `row_written` when an ON CONFLICT probe already inserted the row.  A row leaving
// its partition is deleted here with `moved_to` its new values, which the keys referencing it through its table see as
// an update of the key, as Postgres 15 has it.
task<bool> write_change(env& e, const target_table& t, const table_row* old, table_row* nw, change_state& cs,
                        bool row_written, const table_row* moved_to)
{
    // Counted as it is tried, as Postgres counts a heap tuple a later check of the statement makes dead.
    {
        txn::tup_counts& n = e.t->tups_of(t.tree);
        if (!old)
            ++n.ins;
        else if (!nw)
            ++n.del;
        else
            ++n.upd;
    }
    // A row its ON CONFLICT already inserted there is counted only.
    // An if, not `co_return row_written || co_await ...`: GCC 13 runs a co_await of a co_return past its short circuit.
    if (t.remote)
    {
        if (row_written)
            co_return true;
        co_return co_await part_change(e, t, old, nw);
    }
    std::unique_ptr<bool[]> on_, nn_;
    const table_row* after = nw ? nw : moved_to;
    const auto changed = [&](std::span<const uint16_t> cols) {
        if (!old || !after)
            return true;
        for (const uint16_t c : cols)
        {
            if (old->null[c] != after->null[c])
                return true;
            if (!old->null[c] && compare(t.columns[c].oid, old->v[c], after->v[c]) != 0)
                return true;
        }
        return false;
    };
    // A referenced key changes when its image does, as Postgres' ri_KeysEqual sees it: -0 to 0 cascades.
    const auto image_changed = [&](std::span<const uint16_t> cols) {
        if (changed(cols))
            return true;
        for (const uint16_t c : cols)
            if (!old->null[c] &&
                ((t.columns[c].oid == types::float8 && std::signbit(old->v[c].f64) != std::signbit(after->v[c].f64)) ||
                 (t.columns[c].oid == types::float4 && std::signbit(old->v[c].f32) != std::signbit(after->v[c].f32))))
                return true;
        return false;
    };
    const std::weak_ptr<txn> wt = e.t;
    // This row's foreign keys, at the statement's end or at commit; a row that moved queues its deferred ones again,
    // since a queued check reads the old key.
    const bool moved = old && nw && old->key != nw->key;
    if (nw)
        for (const auto& fk : t.foreign_keys)
        {
            if (!changed(fk.columns) && !(moved && e.t->deferred(fk.name, fk.deferrable, fk.initially_deferred)))
                continue;
            size_t nulls = 0;
            for (const uint16_t c : fk.columns)
                nulls += nw->null[c];
            if (nulls == fk.columns.size())
                continue;
            if (nulls)
            {
                if (!fk.match_full)
                    continue;
                e.fail(db_error{"23503", "insert or update on table \"" + t.relation + "\" violates foreign key constraint \"" +
                                             fk.name + "\"", "MATCH FULL does not allow mixing of null and nonnull key values."});
                co_return false;
            }
            std::vector<datum> kv;
            std::vector<type_ref> from;
            for (const uint16_t c : fk.columns)
            {
                kv.push_back(nw->v[c]);
                from.push_back(t.columns[c]);
            }
            const std::unique_ptr<bool[]> rd = flags(fk.ref_desc);
            std::string key = key_as(from, fk.ref_types, kv, std::span<const bool>(rd.get(), fk.ref_desc.size()), e.cx.tz);
            tree_id tree = fk.ref_tree;
            bool primary = fk.ref_primary;
            if (fk.ref_router)
            {
                // The leaf of the referenced table its key belongs in, by the key's values as that table's columns.
                const size_t n = fk.ref_router->parent().columns.size();
                std::vector<datum> pv(n);
                const std::unique_ptr<bool[]> pn(new bool[n + 1]);
                std::fill(pn.get(), pn.get() + n, true);
                arena a;
                bool fits = true;
                for (size_t k = 0; fits && k < fk.columns.size(); ++k)
                {
                    fits = key_value_as(t.columns[fk.columns[k]], fk.ref_types[k], nw->v[fk.columns[k]], a, pv[fk.ref_at[k]],
                                        e.cx.tz);
                    pn[fk.ref_at[k]] = false;
                }
                const int leaf = fits ? fk.ref_router->route(pv, std::span<const bool>(pn.get(), n)) : -1;
                tree = leaf < 0 ? 0 : fk.ref_leaves[static_cast<size_t>(leaf)].first;
                primary = leaf < 0 || fk.ref_leaves[static_cast<size_t>(leaf)].second;
            }
            std::string kd = key_detail(t, fk.columns, *nw, e.cx.tz, "");
            kd.pop_back();
            if (e.t->deferred(fk.name, fk.deferrable, fk.initially_deferred))
            {
                auto row = std::make_shared<checked_row>();
                row->tree = t.tree;
                row->key = nw->key;
                row->shape = std::make_shared<target_table>();
                row->shape->columns = t.columns;
                row->shape->missing = t.missing;
                row->columns = fk.columns;
                row->types = fk.ref_types;
                row->desc = fk.ref_desc;
                row->tz = e.cx.tz;
                e.t->defer(child_check(wt, fk, tree, primary, std::move(key), t.relation, std::move(kd), std::move(row)),
                           fk.name, t.tree);
            }
            else
                cs.at_end.push_back(child_check(wt, fk, tree, primary, std::move(key), t.relation, std::move(kd)));
        }
    // The rows that reference this one: RESTRICT now, NO ACTION at the end, the actions on them.
    std::vector<const target_table::referencing*> own_actions;
    if (old)
        for (const auto& rf : t.referenced_by)
        {
            // A move answers a key referencing its leaf itself as a delete.
            const table_row* upd = nw ? nw : rf.cloned ? moved_to : nullptr;
            if (upd && !image_changed(rf.key))
                continue;
            const fk_action act = upd ? rf.on_update : rf.on_delete;
            if (act == fk_action::restrict || act == fk_action::no_action)
            {
                const std::string kd = key_detail(t, rf.key, *old, e.cx.tz, "");
                const std::string* name = &rf.name;
                const std::string* relation = &t.relation;
                if (!nw && upd && cs.move_root)
                    for (const auto& [ref, n] : rf.levels)
                        if (ref == cs.move_root->id)
                        {
                            name = &n;
                            relation = &cs.move_root->name;
                        }
                auto check = parent_check(wt, rf, referencing_of(rf, t, *old, e.cx.tz), *relation, kd.substr(0, kd.size() - 1),
                                          act == fk_action::restrict, *name);
                if (act == fk_action::restrict)
                {
                    if (!co_await run_check(e, std::move(check)))
                        co_return false;
                }
                else if (e.t->deferred(rf.name, rf.deferrable, rf.initially_deferred))
                    e.t->defer(std::move(check), rf.name, t.tree);
                else
                    cs.at_end.push_back(std::move(check));
                continue;
            }
            // A table's own rows are acted on once this row is written, as Postgres' after trigger does: the row
            // itself may be one of them.
            if (rf.child->tree == t.tree)
            {
                own_actions.push_back(&rf);
                continue;
            }
            if (!co_await act_on_children(e, rf, t, *old, upd, cs))
                co_return false;
        }
    // The unique indexes whose value is new, before anything of this row is written.
    cs.wev.resize(std::max(cs.wev.size(), t.indexes.size()));
    std::vector<char> old_takes(t.indexes.size(), 0), new_takes(t.indexes.size(), 0);
    for (size_t x = 0; x < t.indexes.size(); ++x)
    {
        bool tk = false;
        if (old)
        {
            TASK_TRY_EVAL(index_takes(t.indexes[x], t, *old, e, cs.wev[x], tk));
            old_takes[x] = tk;
        }
        if (nw)
        {
            TASK_TRY_EVAL(index_takes(t.indexes[x], t, *nw, e, cs.wev[x], tk));
            new_takes[x] = tk;
        }
    }
    // The rows as the indexes read them, their expressions' values after the columns.
    table_row ox, nx;
    const table_row* os = old;
    const table_row* ns = nw;
    std::vector<evaluator> oxev, nxev;
    if (old)
        TASK_TRY_EVAL(slot_row(t, *old, e, oxev, ox, os));
    if (nw)
        TASK_TRY_EVAL(slot_row(t, *nw, e, nxev, nx, ns));
    const std::span<const type_ref> slot_types = t.exprs.empty() ? std::span<const type_ref>(t.columns)
                                                                  : std::span<const type_ref>(t.slot_types);
    const auto slot_changed = [&](std::span<const uint16_t> cols) {
        if (!os || !ns)
            return true;
        for (const uint16_t c : cols)
        {
            if (os->null[c] != ns->null[c])
                return true;
            if (!os->null[c] && compare(slot_types[c].oid, os->v[c], ns->v[c]) != 0)
                return true;
        }
        return false;
    };
    if (nw)
        for (size_t x = 0; x < t.indexes.size(); ++x)
        {
            const auto& ix = t.indexes[x];
            if (!new_takes[x] || !unique_applies(ix, *ns) || (old && old_takes[x] && !slot_changed(ix.columns)))
                continue;
            std::string prefix = unique_prefix(ix, slot_types, ns->v, nulls_of(*ns, nn_));
            reply<db_error> rp;
            // A deferrable one only notes a conflict now and checks again at the statement's end or the commit.
            e.t->check_unique(ix.tree, prefix, rp.sink(), ix.deferrable);
            SQL_AWAIT_REPLY(rp);
            db_error err = **rp.v;
            if (err && ix.deferrable && err.sqlstate == "23505")
            {
                std::string msg = "duplicate key value violates unique constraint \"" + ix.name + "\"";
                std::string det = key_detail(t, ix.columns, *ns, e.cx.tz, "already exists.");
                txn::deferred_check check = [wt, tree = ix.tree, prefix, msg, det](std::function<void(db_error)> done) {
                    auto tx = wt.lock();
                    if (!tx)
                        return done({});
                    tx->recheck_unique(tree, prefix, [done, msg, det](db_error r) {
                        if (r && r.sqlstate == "23505")
                            return done(db_error{"23505", msg, det});
                        done(std::move(r));
                    });
                };
                if (e.t->deferred(ix.name, true, ix.initially_deferred))
                    e.t->defer(std::move(check), ix.name, t.tree);
                else
                    cs.at_end.push_back(std::move(check));
                continue;
            }
            if (err)
            {
                if (err.sqlstate == "23505")
                {
                    err.message = "duplicate key value violates unique constraint \"" + ix.name + "\"";
                    err.detail = key_detail(t, ix.columns, *ns, e.cx.tz, "already exists.");
                }
                e.fail(err);
                co_return false;
            }
        }
    // The EXCLUDE constraints whose parts' values are new: now, at the statement's end where deferrable, or at the
    // commit where deferred, as Postgres checks them.
    if (nw)
        for (size_t x = 0; x < t.indexes.size(); ++x)
        {
            const auto& ix = t.indexes[x];
            if (!ix.exclude || !new_takes[x] || (old && old_takes[x] && !slot_changed(ix.columns)))
                continue;
            const exclusion_spec& spec = *ix.exclude;
            const std::span<const bool> nulls = nulls_of(*ns, nn_);
            std::vector<datum> parts(ix.columns.size());
            std::unique_ptr<bool[]> pn(new bool[ix.columns.size()]());
            bool any_null = false;
            for (size_t k = 0; k < ix.columns.size(); ++k)
            {
                parts[k] = ns->v[ix.columns[k]];
                pn[k] = nulls[ix.columns[k]];
                any_null |= pn[k];
            }
            if (any_null)
                continue;
            std::string values;
            exclusion_values(spec, parts, std::span<const bool>(pn.get(), parts.size()), values);
            std::string names;
            for (size_t k = 0; k < ix.columns.size(); ++k)
                names += (k ? ", " : "") + t.slot_names[ix.columns[k]];
            const std::string mine = "Key (" + names + ")=(" + exclusion_text(spec, values, e.cx.tz) + ")";
            const std::string message = "conflicting key value violates exclusion constraint \"" + spec.name + "\"";
            const auto answer = [names, mine, message, spec = ix.exclude, tz = e.cx.tz](db_error err,
                                                                                        const std::string& other) {
                if (err.sqlstate == "23P01")
                    return db_error{"23P01", message,
                                    mine + " conflicts with existing key (" + names + ")=(" +
                                        exclusion_text(*spec, other, tz) + ")."};
                return err;
            };
            if (ix.deferrable)
            {
                // The row's entry under its composite key, or its grid item's, which a later change may have moved.
                std::string item;
                exclusion_item(spec, parts, item);
                if (item.empty())
                {
                    std::vector<std::string> items;
                    const auto g = static_cast<size_t>(spec.grid);
                    gin::value_items(spec.cls[g], static_cast<uint8_t>(g), spec.types[g].oid, parts[g], items);
                    item = items.empty() ? std::string() : items.front();
                }
                std::vector<std::string> ek;
                std::string entry;
                gin_entries(ix, slot_types, ns->v, nulls, nw->key, ek, entry);
                txn::deferred_check check = [wt, tree = ix.tree, spec = ix.exclude, values, key = nw->key,
                                             at = item + nw->key, entry, tz = e.cx.tz, session = e.cx.session,
                                             answer](std::function<void(db_error)> done) {
                    auto tx = wt.lock();
                    if (!tx)
                        return done({});
                    exclusion_check(tx, tree, spec, values, {key}, tz, session,
                                    [done, answer](db_error err, std::string other) { done(answer(std::move(err), other)); },
                                    at, entry);
                };
                if (e.t->deferred(ix.name, true, ix.initially_deferred))
                    e.t->defer(std::move(check), ix.name, t.tree);
                else
                    cs.at_end.push_back(std::move(check));
                continue;
            }
            std::vector<std::string> self{nw->key};
            if (old && old->key != nw->key)
                self.push_back(old->key);
            reply<std::pair<db_error, std::string>> rp;
            auto sink = rp.sink();
            exclusion_check(e.t, ix.tree, ix.exclude, std::move(values), std::move(self), e.cx.tz, e.cx.session,
                            [sink](db_error err, std::string other) { sink({std::move(err), std::move(other)}); });
            SQL_AWAIT_REPLY(rp);
            if (db_error err = answer((*rp.v)->first, (*rp.v)->second); !err.sqlstate.empty())
            {
                e.fail(err);
                co_return false;
            }
        }
    // The row; the change feed keeps it as stored, both sides, when the transaction captures.
    e.t->changed();
    const bool feed = e.t->captures();
    std::string nrow = nw && (feed || !row_written) ? encode_table_row(t, *nw) : std::string();
    const auto row_bytes = [&] { return feed ? nrow : std::move(nrow); };
    if (!nw)
    {
        if (db_error err = e.t->erase(t.tree, old->key))
        {
            e.fail(err);
            co_return false;
        }
    }
    else if (old && old->key == nw->key)
    {
        if (db_error err = e.t->put(t.tree, nw->key, row_bytes()))
        {
            e.fail(err);
            co_return false;
        }
    }
    else if (!row_written)
    {
        if (old)
            if (db_error err = e.t->erase(t.tree, old->key))
            {
                e.fail(err);
                co_return false;
            }
        // A table without a primary key is keyed by a new row id here, which no other transaction holds.
        const bool fresh = !old && t.rowid_state != 0;
        const txn::load_hint* hint = !old && cs.load && cs.load_table == t.tree ? &*cs.load : nullptr;
        std::string row = row_bytes();
        std::optional<db_error> now = e.t->insert_now(t.tree, nw->key, row, false, fresh, hint);
        if (!now)
        {
            reply<db_error> rp;
            e.t->insert(t.tree, nw->key, std::move(row), rp.sink(), false, fresh, hint);
            SQL_AWAIT_REPLY(rp);
            now = std::move(*rp.v);
        }
        db_error& err = *now;
        if (err)
        {
            if (err.sqlstate == "23505")
            {
                err.message = "duplicate key value violates unique constraint \"" + pkey_name(t) + "\"";
                err.detail = key_detail(t, t.key, *nw, e.cx.tz, "already exists.");
            }
            e.fail(err);
            co_return false;
        }
    }
    if (feed)
    {
        // Per publication with a row filter on the table: whether the old row (1) and the new one (2) pass it.
        std::vector<std::pair<uint32_t, uint8_t>> passes;
        for (const auto& [pub, f] : t.row_filters)
        {
            uint8_t bits = 0;
            evaluator fev;
            const auto takes = [&](const table_row& r) {
                batch b;
                row_batch(t, r, b);
                if (run_program(f, &b, 1, nullptr, e, fev) != eval_status::ok)
                    return false;
                const column& c = fev.regs[f.result];
                return !c.null(0) && c.values[0].b;
            };
            if (old && takes(*old))
                bits |= 1;
            if (nw && takes(*nw))
                bits |= 2;
            passes.emplace_back(pub, bits);
        }
        // The old row only where a reader needs it: a delete, a key that changed, FULL identity, a filter, the feed's.
        const bool keep_old = old && (!nw || old->key != nw->key || t.full_identity || !t.row_filters.empty() ||
                                      e.t->keeps_before());
        e.t->capture(t.tree, !old ? 'c' : !nw ? 'd' : 'u', nw ? nw->key : old->key,
                     keep_old ? encode_table_row(t, *old) : std::string(), nrow, std::move(passes));
    }
    // The index entries that come and go with it.
    for (size_t x = 0; x < t.indexes.size(); ++x)
    {
        const auto& ix = t.indexes[x];
        if (!ix.gin.empty())
        {
            // The keys the row loses and those it gains; both lists come sorted.
            std::vector<std::string> ok, nk;
            std::string oentry, entry;
            if (old && old_takes[x])
                gin_entries(ix, slot_types, os->v, nulls_of(*os, on_), old->key, ok, oentry);
            if (nw && new_takes[x])
                gin_entries(ix, slot_types, ns->v, nulls_of(*ns, nn_), nw->key, nk, entry);
            // A tree in Lua (db_gist_tree.h): the old value's entry out and the new one's in, where they differ.
            if (ix.gin.size() == 1 && ix.gin[0] == gin::opclass::lua_ops)
            {
                const uint16_t col = ix.columns[0];
                const bool kept = old && nw && old_takes[x] && new_takes[x] && old->key == nw->key &&
                                  !slot_changed(ix.columns);
                const auto lua = gist_tree::class_of(slot_types[col].oid);
                for (int side = 0; side < 2 && !kept && lua; ++side)
                {
                    const table_row* rw = side == 0 ? (old && old_takes[x] ? os : nullptr) : (nw && new_takes[x] ? ns : nullptr);
                    if (!rw || rw->null[col])
                        continue;
                    reply<db_error> rp;
                    std::string value(rw->v[col].s.view()), tk(side == 0 ? old->key : nw->key);
                    if (side == 0)
                        gist_tree::remove(e.t, ix.tree, lua, std::move(value), std::move(tk), rp.sink());
                    else
                        gist_tree::insert(e.t, ix.tree, lua, std::move(value), std::move(tk), rp.sink());
                    SQL_AWAIT_REPLY(rp);
                    if (db_error err = **rp.v; !err.sqlstate.empty())
                    {
                        e.fail(err);
                        co_return false;
                    }
                }
                continue;
            }
            // An EXCLUDE's entry carries the values, which may change under the same keys.
            const bool same_entry = oentry == entry;
            size_t i = 0, j = 0;
            while (i < ok.size() || j < nk.size())
            {
                const int c = i == ok.size() ? 1 : j == nk.size() ? -1 : ok[i].compare(nk[j]);
                db_error err;
                if (c < 0)
                    err = e.t->erase(ix.tree, ok[i++]);
                else if (c > 0 || !same_entry)
                    err = e.t->put(ix.tree, nk[j++], entry), i += c == 0;
                else
                    ++i, ++j;
                if (err)
                {
                    e.fail(err);
                    co_return false;
                }
            }
            continue;
        }
        std::string ok, oe, nk, ne;
        if (old && old_takes[x])
            index_entry(ix, slot_types, os->v, nulls_of(*os, on_), t.key, old->key, ok, oe);
        if (nw && new_takes[x])
            index_entry(ix, slot_types, ns->v, nulls_of(*ns, nn_), t.key, nw->key, nk, ne);
        if (db_error err; ix.vector && !ne.empty() &&
                          !vec::index_value_ok(slot_types[ix.columns[0]].oid, vec::entry_value(ne), err))
        {
            e.fail(err);
            co_return false;
        }
        if (!ok.empty() && ok != nk)
            if (db_error err = e.t->erase(ix.tree, ok))
            {
                e.fail(err);
                co_return false;
            }
        if (!nk.empty() && (ok != nk || oe != ne))
            if (db_error err = e.t->put(ix.tree, nk, ne))
            {
                e.fail(err);
                co_return false;
            }
    }
    for (const auto* rf : own_actions)
        if (!co_await act_on_children(e, *rf, t, *old, nw ? nw : rf->cloned ? moved_to : nullptr, cs))
            co_return false;
    if (e.t->held_back())
        co_await wait_awaiter{e, [&](std::function<void()> cb) { e.t->when_caught_up(std::move(cb)); }};
    co_return true;
}

}   // namespace

bool stored_entry(const target_table& t, size_t x, std::string_view table_key, std::string_view row, eval_context cx,
                  std::shared_ptr<txn> tx, bool& takes, bool& unique, std::string& prefix, std::string& key,
                  std::string& entry, db_error& err, std::vector<std::string>* gin_keys)
{
    table_row r;
    if (!decode_all(t, row, r))
    {
        err = db_error{"XX001", "a row of \"" + t.relation + "\" does not decode"};
        return false;
    }
    r.key.assign(table_key);
    arena scratch;
    env e;
    e.t = std::move(tx);
    e.cx = cx;
    e.cx.out = &scratch;
    // Index expressions and predicates are immutable and hold no subquery: they never wait.
    const auto ran = [&](eval_status s) {
        if (s == eval_status::ok)
            return true;
        err = e.failed() ? e.err : db_error{"XX000", "an index expression waited"};
        return false;
    };
    const target_table::index& ix = t.indexes[x];
    evaluator wev;
    if (!ran(index_takes(ix, t, r, e, wev, takes)) || !takes)
        return !e.failed();
    table_row rx;
    const table_row* rs = &r;
    std::vector<evaluator> xev;
    if (!ran(slot_row(t, r, e, xev, rx, rs)))
        return false;
    const std::span<const type_ref> types =
        t.exprs.empty() ? std::span<const type_ref>(t.columns) : std::span<const type_ref>(t.slot_types);
    std::unique_ptr<bool[]> nb;
    const std::span<const bool> nulls = nulls_of(*rs, nb);
    if (!ix.gin.empty())
    {
        unique = false;
        // A tree in Lua takes the part's value itself, none for NULL.
        if (gin_keys && ix.gin.size() == 1 && ix.gin[0] == gin::opclass::lua_ops)
        {
            gin_keys->clear();
            if (!nulls[ix.columns[0]])
                gin_keys->emplace_back(rs->v[ix.columns[0]].s.view());
        }
        else if (gin_keys)
            gin_entries(ix, types, rs->v, nulls, table_key, *gin_keys, entry);
        return true;
    }
    unique = unique_applies(ix, *rs);
    prefix = unique_prefix(ix, types, rs->v, nulls);
    index_entry(ix, types, rs->v, nulls, t.key, table_key, key, entry);
    return true;
}

std::string stored_detail(const target_table& t, size_t x, std::string_view table_key, std::string_view row,
                          eval_context cx, std::shared_ptr<txn> tx, const std::string& tail)
{
    table_row r;
    if (!decode_all(t, row, r))
        return {};
    r.key.assign(table_key);
    arena scratch;
    env e;
    e.t = std::move(tx);
    e.cx = cx;
    e.cx.out = &scratch;
    table_row rx;
    const table_row* rs = &r;
    std::vector<evaluator> xev;
    if (slot_row(t, r, e, xev, rx, rs) != eval_status::ok)
        return {};
    return key_detail(t, t.indexes[x].columns, *rs, cx.tz, tail);
}

// ── triggers ────────────────────────────────────────────────────────────────

// Whether trigger `t` fires for the operation (trigger_insert, _update or _delete).
bool fires(const row_trigger& t, uint16_t op)
{
    return (t.type & op) && (op != trigger_update || t.on_update);
}

char op_char(uint16_t op)
{
    return op == trigger_insert ? 'I' : op == trigger_update ? 'U' : 'D';
}

void put_text(type_ref t, std::string_view s, arena& a, row_ref& f, size_t at)
{
    db_error err;
    datum d{};
    if (at < f.values.size() && from_text(t, s, a, d, err))
    {
        f.values[at] = d;
        f.nulls[at] = false;
    }
}

// A row's frame: NEW's and OLD's values (NULL where the operation has none), TG_*, FOUND false, the variables NULL.
void frame_of(const row_trigger& t, const target_table& tt, uint16_t op, const table_row* nw, const table_row* old,
              arena& a, row_ref& f)
{
    const size_t n = tt.columns.size();
    f.values.assign(t.frame.size(), datum{});
    f.nulls.assign(t.frame.size(), true);
    for (size_t c = 0; c < n && 2 * n <= f.values.size(); ++c)
    {
        if (nw && !nw->null[c])
        {
            copy_value(tt.columns[c], nw->v[c], a, f.values[c]);
            f.nulls[c] = false;
        }
        if (old && !old->null[c])
        {
            copy_value(tt.columns[c], old->v[c], a, f.values[n + c]);
            f.nulls[n + c] = false;
        }
    }
    const size_t g = 2 * n;
    if (f.values.size() < g + tg_count)
        return;
    const type_ref text{types::text, -1}, name{types::name, -1};
    put_text(text, op == trigger_insert ? "INSERT" : op == trigger_update ? "UPDATE" : "DELETE", a, f, g + tg_op);
    put_text(name, t.name, a, f, g + tg_name);
    put_text(text, t.type & trigger_before ? "BEFORE" : "AFTER", a, f, g + tg_when);
    put_text(text, "ROW", a, f, g + tg_level);
    put_text(name, t.table, a, f, g + tg_table_name);
    put_text(name, t.schema, a, f, g + tg_table_schema);
    put_text({types::oid, -1}, std::to_string(t.relation), a, f, g + tg_relid);
    put_text(name, t.table, a, f, g + tg_relname);
    put_text({types::int4, -1}, std::to_string(t.args.size()), a, f, g + tg_nargs);
    put_text({types::text_array, -1}, trigger_argv(t.args), a, f, g + tg_argv);
    put_text({types::bool_, -1}, "f", a, f, g + tg_found);
}

// The cached runs of the trigger's sublinks: its frame is another for each row.
void forget_sublinks(env& e, const row_trigger& t)
{
    if (t.subplans_from == t.subplans_to)
        return;
    std::erase_if(e.sublinks, [&](const auto& kv) {
        const auto* in = static_cast<const instruction*>(kv.first.first);
        return in->b >= t.subplans_from && in->b < t.subplans_to;
    });
}

// The statement's parameters while a trigger's frame stands in for them, given back however the run ends.
struct frame_swap
{
    env& e;
    row_ref& f;
    frame_swap(env& en, row_ref& fr) : e(en), f(fr) { std::swap(e.params, f); }
    ~frame_swap() { std::swap(e.params, f); }
};

std::string datum_text(type_ref t, const datum& d)
{
    std::string s;
    to_text(type_ref{t.oid, -1}, d, s, nullptr);
    return s;
}

// Where a PL/pgSQL body's frame is: a trigger's in the statement's parameters, read as them, a function's in a row of
// its own, read as the programs' outer row.
// A set-returning function's rows so far, from RETURN NEXT and RETURN QUERY.
struct pl_rows
{
    arena a;
    std::vector<datum> items;
    std::vector<bool> nulls;
};

struct pl_place
{
    row_ref& slots;
    const row_ref* outer;
    pl_rows* rows{nullptr};
};

// A value into the frame's slot `at`, its bytes into `a`.
bool set_slot(env& e, const pl_body& t, pl_place f, uint32_t at, const datum& d, bool null, arena& a)
{
    if (at >= f.slots.values.size())
        return true;
    if (null && at >= t.vars_first && at - t.vars_first < t.var_not_null.size() && t.var_not_null[at - t.vars_first])
    {
        e.fail("22004", "null value cannot be assigned to variable \"" + t.var_names[at - t.vars_first] +
                            "\" declared NOT NULL");
        return false;
    }
    f.slots.nulls[at] = null;
    if (!null)
        copy_value(t.frame[at], d, a, f.slots.values[at]);
    return true;
}

// A RAISE or a failed ASSERT as the error or notice it is.
task<bool> raise_of(env& e, const pl_step& st, const row_ref* outer)
{
    std::vector<std::optional<std::string>> args;
    for (const program& p : st.args)
    {
        evaluator ev;
        datum d{};
        bool null = false;
        TASK_TRY_EVAL(run_scalar(p, outer, e, ev, d, null));
        args.push_back(null ? std::nullopt : std::optional<std::string>(datum_text(p.type, d)));
    }
    db_error err;
    err.sqlstate = st.sqlstate;
    if (st.k == pl_step::kind::assert_)
    {
        err.sqlstate = "P0004";
        err.message = !args.empty() && args[0] ? *args[0] : std::string("assertion failed");
        e.fail(std::move(err));
        co_return false;
    }
    if (st.format)
        err.message = pl_format(*st.format, args);
    for (const auto& [name, p] : st.options)
    {
        evaluator ev;
        datum d{};
        bool null = false;
        TASK_TRY_EVAL(run_scalar(p, outer, e, ev, d, null));
        if (null)
        {
            e.fail("22004", "RAISE statement option cannot be null");
            co_return false;
        }
        std::string v = datum_text(p.type, d);
        if (name == "errcode")
        {
            std::string state = pl_condition_state(v);
            if (state.empty() && v.size() == 5)
                state = v;
            if (state.empty())
            {
                e.fail("42704", "unrecognized exception condition \"" + v + "\"");
                co_return false;
            }
            err.sqlstate = state;
        }
        else if (name == "message")
            err.message = v;
        else if (name == "detail")
            err.detail = v;
        else if (name == "hint")
            err.hint = v;
    }
    if (err.message.empty() && !st.format)
        err.message = !st.sqlstate.empty() && st.level == "exception" && err.sqlstate == st.sqlstate
                          ? st.sqlstate
                          : err.sqlstate;
    if (st.level == "exception")
    {
        if (err.sqlstate.empty())
            err.sqlstate = "P0001";
        e.fail(std::move(err));
        co_return false;
    }
    if (st.level == "log" || st.level == "debug")
        co_return true;
    err.sqlstate = st.level == "warning" ? "01000" : "00000";
    err.warning = st.level == "warning";
    if (e.cx.host)
        e.cx.host->notice(err);
    co_return true;
}

task<bool> run_steps(env& e, const pl_body& t, pl_place f, const std::vector<pl_step>& steps, arena& a, int& ret,
                     const pl_step*& at);

// What `ret` holds once an EXIT or a CONTINUE ran, `at` left at it for its label.
constexpr int ret_exit = 5, ret_continue = 6;

// The frame's values moved to a new arena once the old one holds mostly values assigned over since: a loop assigns
// a string slot again on each turn, and its old bytes would stay to the end.
void compact_frame(const pl_body& t, pl_place f, arena& a, size_t& live)
{
    if (a.bytes() < (64u << 10) + 2 * live)
        return;
    arena b;
    for (size_t i = 0; i < f.slots.values.size() && i < t.frame.size(); ++i)
        if (!f.slots.nulls[i])
            copy_value(t.frame[i], f.slots.values[i], b, f.slots.values[i]);
    a = std::move(b);
    live = a.bytes();
}

// One turn of loop `loop`'s body: `stop` once the loop ends, by its own EXIT, an outer one's or a RETURN (`ret` kept
// for those), and a CONTINUE of this loop taken.
task<bool> loop_turn(env& e, const pl_body& t, pl_place f, const pl_step& loop, arena& a, int& ret, const pl_step*& at,
                     bool& stop, size_t& live)
{
    stop = false;
    // Postgres checks for a cancel as each statement starts: the body's first one is named, the loop where it has none.
    const pl_step* first = loop.body.empty() ? &loop : &loop.body.front();
    if (e.interrupted())
    {
        at = first;
        co_return false;
    }
    if (!co_await run_steps(e, t, f, loop.body, a, ret, at))
        co_return false;
    if (ret == ret_exit || ret == ret_continue)
    {
        if (at->label.empty() || at->label == loop.label)
        {
            stop = ret == ret_exit;
            ret = 0;
        }
        else
            stop = true;
    }
    else if (ret)
        stop = true;
    compact_frame(t, f, a, live);
    if (!stop)
        at = first;
    co_await checkpoint_awaiter{e};
    co_return true;
}

// A PL/pgSQL body's steps over its frame; `ret` 1 NEW, 2 OLD, 3 NULL, 4 a value (in the frame's last slot) once a
// RETURN ran, 5 and 6 while an EXIT or a CONTINUE leaves the loops and blocks up to its label.
// `at` is the step running, left at the innermost one that failed for its CONTEXT.
// A loop whose body only assigns, tests, exits and continues over programs scalar_program runs: its turns run here
// without a coroutine or an evaluator per step.
struct fast_loop
{
    struct op
    {
        enum class kind : uint8_t { assign, test, jump, exit_, continue_ } k{kind::assign};
        const scalar_program* sp{nullptr};   // the value or the condition (none: always)
        uint32_t to{0};                      // assign: the slot; test: the op after a false condition; jump: the next
        const pl_step* st{nullptr};
        const program* prog{nullptr};        // what `sp` runs
    };
    std::vector<op> ops;
    std::vector<std::unique_ptr<scalar_program>> progs;
    const scalar_program* cond{nullptr};   // WHILE's
    std::unique_ptr<pl_ints> ints;         // the body as integer steps over registers, where it is one
    arena scratch;
    eval_context cx;

    // WHILE's condition: 1 true, 0 false or NULL, -1 failed.
    int holds(env& e, pl_place f)
    {
        datum d{};
        bool null = false;
        db_error err;
        if (!cond->run({}, f.outer ? &f.outer->values : nullptr, f.outer ? &f.outer->nulls : nullptr, cx, d, null, err))
        {
            e.fail(std::move(err));
            return -1;
        }
        return !null && d.b ? 1 : 0;
    }

    const scalar_program* make(const program& p)
    {
        // A trigger's body reads its frame as the statement's parameters: those runs keep the general form.
        for (const instruction& in : p.code)
            if (in.op == opcode::param)
                return nullptr;
        auto sp = scalar_program::make(p);
        if (!sp)
            return nullptr;
        progs.push_back(std::move(sp));
        return progs.back().get();
    }

    bool build(const pl_step& loop, const std::vector<pl_step>& steps)
    {
        using K = pl_step::kind;
        using O = op::kind;
        for (const pl_step& st : steps)
            switch (st.k)
            {
            case K::assign:
            {
                const scalar_program* sp = make(st.value);
                if (!sp)
                    return false;
                ops.push_back({O::assign, sp, st.slot, &st, &st.value});
                break;
            }
            case K::if_:
            {
                std::vector<size_t> ends;
                for (const auto& [cond, body] : st.branches)
                {
                    const scalar_program* sp = make(cond);
                    if (!sp)
                        return false;
                    const size_t test = ops.size();
                    ops.push_back({O::test, sp, 0, &st, &cond});
                    if (!build(loop, body))
                        return false;
                    ends.push_back(ops.size());
                    ops.push_back({O::jump, nullptr, 0, &st, nullptr});
                    ops[test].to = static_cast<uint32_t>(ops.size());
                }
                if (!build(loop, st.otherwise))
                    return false;
                for (const size_t end : ends)
                    ops[end].to = static_cast<uint32_t>(ops.size());
                break;
            }
            case K::exit_:
            case K::continue_:
            {
                if (!st.label.empty() && st.label != loop.label)
                    return false;
                const scalar_program* sp = st.cond ? make(*st.cond) : nullptr;
                if (st.cond && !sp)
                    return false;
                ops.push_back({st.k == K::exit_ ? O::exit_ : O::continue_, sp, 0, &st, st.cond ? &*st.cond : nullptr});
                break;
            }
            default:
                return false;
            }
        return true;
    }

    // The frame's integers into the registers, before the first turn.
    void load(pl_place f)
    {
        for (const uint32_t s : ints->slots())
            ints->load(s, f.slots.values[s], f.slots.nulls[s]);
    }

    // Up to 256 turns over the registers, `i` a FOR's next value: 1 more to come, 0 the loop ended (its values in the
    // frame again), -1 failed with `at` at the step.
    int run_ints(env& e, const pl_body& t, pl_place f, int64_t& i, int64_t upper, int64_t step, bool reverse, bool& any,
                 const pl_step*& at)
    {
        uint32_t ran = 0;
        int32_t idx = -1;
        db_error err;
        const pl_ints::stop s = ints->run(256, i, upper, step, reverse, ran, err, idx);
        any = any || ran;
        if (s == pl_ints::stop::turns)
            return 1;
        for (const uint32_t slot : ints->slots())
            if (ints->writes(slot))
            {
                datum d{};
                bool null = true;
                ints->store(slot, d, null);
                f.slots.values[slot] = d;
                f.slots.nulls[slot] = null;
            }
        if (s == pl_ints::stop::error)
        {
            if (idx >= 0)
                at = ops[static_cast<size_t>(idx)].st;
            e.fail(std::move(err));
            return -1;
        }
        if (s == pl_ints::stop::not_null)
        {
            const op& o = ops[static_cast<size_t>(idx)];
            at = o.st;
            e.fail("22004", "null value cannot be assigned to variable \"" + t.var_names[o.to - t.vars_first] +
                                "\" declared NOT NULL");
            return -1;
        }
        return 0;
    }

    // One turn: 0 the next, 1 an EXIT of this loop, -1 failed with `at` at the step.
    int turn(env& e, const pl_body& t, pl_place f, arena& a, const pl_step*& at)
    {
        using O = op::kind;
        if (scratch.bytes() > (64u << 10))
            scratch.clear();
        for (size_t pc = 0; pc < ops.size();)
        {
            const op& o = ops[pc];
            if (o.k == O::jump)
            {
                pc = o.to;
                continue;
            }
            datum d{};
            bool null = false;
            if (o.sp)
            {
                db_error err;
                if (!o.sp->run({}, f.outer ? &f.outer->values : nullptr, f.outer ? &f.outer->nulls : nullptr, cx, d, null, err))
                {
                    at = o.st;
                    e.fail(std::move(err));
                    return -1;
                }
            }
            switch (o.k)
            {
            case O::assign:
                if (!set_slot(e, t, f, o.to, d, null, a))
                {
                    at = o.st;
                    return -1;
                }
                ++pc;
                break;
            case O::test:
                pc = !null && d.b ? pc + 1 : o.to;
                break;
            default:
                if (o.sp && (null || !d.b))
                {
                    ++pc;
                    break;
                }
                return o.k == O::exit_ ? 1 : 0;
            }
        }
        return 0;
    }
};

// The loop's fast form, or none when a step needs the general one.
std::unique_ptr<fast_loop> fast_loop_of(env& e, const pl_body& t, const pl_step& loop)
{
    auto fl = std::make_unique<fast_loop>();
    if (!fl->build(loop, loop.body))
        return nullptr;
    if (loop.k == pl_step::kind::while_ && !(loop.cond && (fl->cond = fl->make(*loop.cond))))
        return nullptr;
    {
        std::vector<pl_ints::stmt> body;
        body.reserve(fl->ops.size());
        for (const fast_loop::op& o : fl->ops)
        {
            const bool nn = o.k == fast_loop::op::kind::assign && o.to >= t.vars_first &&
                            o.to - t.vars_first < t.var_not_null.size() && t.var_not_null[o.to - t.vars_first];
            body.push_back({static_cast<pl_ints::stmt::kind>(o.k), o.prog, o.to, nn});
        }
        std::vector<uint8_t> widths(t.frame.size(), 0);
        for (size_t i = 0; i < widths.size(); ++i)
        {
            const type_oid w = t.frame[i].oid;
            widths[i] = w == types::int2 ? 2 : w == types::int4 ? 4 : w == types::int8 ? 8 : 0;
        }
        fl->ints = pl_ints::make(body, loop.k == pl_step::kind::while_ ? &*loop.cond : nullptr, widths,
                                 loop.k == pl_step::kind::for_int ? static_cast<int64_t>(loop.slot) : -1, opcode::outer,
                                 loop.k == pl_step::kind::loop);
    }
    fl->cx = e.cx;
    fl->cx.out = &fl->scratch;
    return fl;
}

task<bool> run_steps(env& e, const pl_body& t, pl_place f, const std::vector<pl_step>& steps, arena& a, int& ret,
                     const pl_step*& at)
{
    using K = pl_step::kind;
    const uint32_t found = static_cast<uint32_t>(t.vars_first - 1);
    for (const pl_step& st : steps)
    {
        if (ret)
            co_return true;
        at = &st;
        switch (st.k)
        {
        case K::block:
            if (!co_await run_steps(e, t, f, st.body, a, ret, at))
                co_return false;
            if (ret == ret_exit && at->label == st.label)
                ret = 0;
            break;
        case K::exit_:
        case K::continue_:
        {
            if (st.cond)
            {
                evaluator ev;
                datum d{};
                bool null = false;
                TASK_TRY_EVAL(run_scalar(*st.cond, f.outer, e, ev, d, null));
                if (null || !d.b)
                    break;
            }
            ret = st.k == K::exit_ ? ret_exit : ret_continue;
            break;
        }
        case K::loop:
        case K::while_:
        {
            size_t live = a.bytes();
            if (auto fl = fast_loop_of(e, t, st))
            {
                const pl_step* first = st.body.empty() ? &st : &st.body.front();
                if (fl->ints)
                {
                    fl->load(f);
                    int64_t i = 0;
                    bool any = false;
                    for (;;)
                    {
                        const int r = fl->run_ints(e, t, f, i, 0, 1, false, any, at);
                        if (r < 0)
                            co_return false;
                        if (!r)
                            break;
                        if (e.interrupted())
                        {
                            at = first;
                            co_return false;
                        }
                        co_await checkpoint_awaiter{e};
                    }
                    at = &st;
                    break;
                }
                for (uint32_t turns = 1;; ++turns)
                {
                    if (st.k == K::while_)
                    {
                        const int h = fl->holds(e, f);
                        if (h < 0)
                            co_return false;
                        if (!h)
                            break;
                    }
                    const int r = fl->turn(e, t, f, a, at);
                    if (r < 0)
                        co_return false;
                    if (r)
                        break;
                    if (!(turns & 255))
                    {
                        if (e.interrupted())
                        {
                            at = first;
                            co_return false;
                        }
                        compact_frame(t, f, a, live);
                        co_await checkpoint_awaiter{e};
                    }
                }
                at = &st;
                break;
            }
            for (;;)
            {
                if (st.k == K::while_)
                {
                    evaluator ev;
                    datum d{};
                    bool null = false;
                    TASK_TRY_EVAL(run_scalar(*st.cond, f.outer, e, ev, d, null));
                    if (null || !d.b)
                        break;
                }
                bool stop = false;
                if (!co_await loop_turn(e, t, f, st, a, ret, at, stop, live))
                    co_return false;
                if (stop)
                    break;
                at = &st;
            }
            break;
        }
        case K::for_int:
        {
            // The bounds and the step read once, as integers; the loop ends before its variable would overflow.
            int64_t b[3] = {0, 0, 1};
            const char* what[3] = {"lower bound of FOR loop cannot be null", "upper bound of FOR loop cannot be null",
                                   "BY value of FOR loop cannot be null"};
            const program* ps[3] = {&st.value, &st.args[0], st.args.size() > 1 ? &st.args[1] : nullptr};
            for (int i = 0; i < 3; ++i)
            {
                if (!ps[i])
                    continue;
                evaluator ev;
                datum d{};
                bool null = false;
                TASK_TRY_EVAL(run_scalar(*ps[i], f.outer, e, ev, d, null));
                if (null)
                {
                    e.fail("22004", what[i]);
                    co_return false;
                }
                b[i] = d.i32;
            }
            if (b[2] <= 0)
            {
                e.fail("22023", "BY value of FOR loop must be greater than zero");
                co_return false;
            }
            bool any = false;
            size_t live = a.bytes();
            auto fl = fast_loop_of(e, t, st);
            const bool by_ints = fl && fl->ints;
            if (by_ints)
            {
                fl->load(f);
                int64_t i = b[0];
                for (;;)
                {
                    const int r = fl->run_ints(e, t, f, i, b[1], b[2], st.reverse, any, at);
                    if (r < 0)
                        co_return false;
                    if (!r)
                        break;
                    if (e.interrupted())
                    {
                        at = st.body.empty() ? &st : &st.body.front();
                        co_return false;
                    }
                    co_await checkpoint_awaiter{e};
                }
                at = &st;
                fl.reset();
            }
            uint32_t turns = 0;
            for (int64_t i = b[0]; !by_ints && (st.reverse ? i >= b[1] : i <= b[1]); i += st.reverse ? -b[2] : b[2])
            {
                any = true;
                datum d{};
                d.i32 = static_cast<int32_t>(i);
                f.slots.values[st.slot] = d;
                f.slots.nulls[st.slot] = false;
                if (fl)
                {
                    const int r = fl->turn(e, t, f, a, at);
                    if (r < 0)
                        co_return false;
                    if (r || (st.reverse ? i - b[2] < INT32_MIN : i + b[2] > INT32_MAX))
                        break;
                    if (!(++turns & 255))
                    {
                        if (e.interrupted())
                        {
                            at = st.body.empty() ? &st : &st.body.front();
                            co_return false;
                        }
                        compact_frame(t, f, a, live);
                        co_await checkpoint_awaiter{e};
                    }
                    at = &st;
                    continue;
                }
                bool stop = false;
                if (!co_await loop_turn(e, t, f, st, a, ret, at, stop, live))
                    co_return false;
                if (stop || (st.reverse ? i - b[2] < INT32_MIN : i + b[2] > INT32_MAX))
                    break;
                at = &st;
            }
            datum fd{};
            fd.b = any;
            set_slot(e, t, f, found, fd, false, a);
            break;
        }
        case K::for_rows:
        case K::foreach_:
        {
            // The query's rows, or the array, read once; each turn puts the next into the loop's variables.
            evaluator ev;
            datum d{};
            bool null = false;
            TASK_TRY_EVAL(run_scalar(st.value, f.outer, e, ev, d, null));
            if (null && st.k == K::foreach_)
            {
                e.fail("22004", "FOREACH expression must not be null");
                co_return false;
            }
            arena items;
            array_value v;
            if (!null)
                array_read(d.s, items, v);
            const size_t inner = st.k == K::foreach_ && st.slice > 0 ? [&] {
                size_t n = 1;
                for (size_t k = v.dims.size() - static_cast<size_t>(st.slice); k < v.dims.size(); ++k)
                    n *= static_cast<size_t>(v.dims[k]);
                return n;
            }() : 1;
            if (st.k == K::foreach_ && st.slice > 0 && static_cast<size_t>(st.slice) > v.dims.size())
            {
                e.fail("2202E", "slice dimension (" + std::to_string(st.slice) + ") is out of the valid range 0.." +
                                    std::to_string(v.dims.size()));
                co_return false;
            }
            size_t live = a.bytes();
            bool any = false;
            for (size_t k = 0; inner && k < v.items.size(); k += inner)
            {
                any = true;
                if (st.k == K::for_rows)
                {
                    record_value rv;
                    arena ra;
                    if (!v.nulls[k] && !record_read(v.items[k].s, ra, rv))
                    {
                        e.fail("XX000", "a row of a FOR loop that does not read");
                        co_return false;
                    }
                    for (size_t c = 0; c < st.slots.size(); ++c)
                        if (!set_slot(e, t, f, st.slots[c], c < rv.values.size() ? rv.values[c] : datum{},
                                      v.nulls[k] || c >= rv.values.size() || rv.nulls[c], a))
                            co_return false;
                }
                else if (st.slice == 0)
                {
                    if (!set_slot(e, t, f, st.slot, v.items[k], v.nulls[k], a))
                        co_return false;
                }
                else
                {
                    array_value part;
                    part.elem = v.elem;
                    part.dims.assign(v.dims.end() - st.slice, v.dims.end());
                    part.lbounds.assign(v.lbounds.end() - st.slice, v.lbounds.end());
                    part.items.assign(v.items.begin() + static_cast<std::ptrdiff_t>(k),
                                      v.items.begin() + static_cast<std::ptrdiff_t>(k + inner));
                    part.nulls.assign(v.nulls.begin() + static_cast<std::ptrdiff_t>(k),
                                      v.nulls.begin() + static_cast<std::ptrdiff_t>(k + inner));
                    arena pa;
                    datum pd{};
                    pd.s = array_write(part, pa);
                    if (!set_slot(e, t, f, st.slot, pd, false, a))
                        co_return false;
                }
                bool stop = false;
                if (!co_await loop_turn(e, t, f, st, a, ret, at, stop, live))
                    co_return false;
                if (stop)
                    break;
                at = &st;
            }
            if (st.k == K::for_rows)
            {
                datum fd{};
                fd.b = any;
                set_slot(e, t, f, found, fd, false, a);
            }
            break;
        }
        case K::assign:
        {
            evaluator ev;
            datum d{};
            bool null = false;
            TASK_TRY_EVAL(run_scalar(st.value, f.outer, e, ev, d, null));
            if (!set_slot(e, t, f, st.slot, d, null, a))
                co_return false;
            break;
        }
        case K::perform:
        {
            evaluator ev;
            datum d{};
            bool null = false;
            TASK_TRY_EVAL(run_scalar(st.value, f.outer, e, ev, d, null));
            datum fd{};
            fd.b = !null && d.i64 > 0;
            set_slot(e, t, f, found, fd, false, a);
            break;
        }
        case K::into:
        {
            if (st.strict_count)
            {
                evaluator ev;
                datum d{};
                bool null = false;
                TASK_TRY_EVAL(run_scalar(*st.strict_count, f.outer, e, ev, d, null));
                if (null || d.i64 == 0)
                {
                    e.fail("P0002", "query returned no rows");
                    co_return false;
                }
                if (d.i64 > 1)
                {
                    db_error more{"P0003", "query returned more than one row"};
                    more.hint = "Make sure the query returns a single row, or use LIMIT 1.";
                    e.fail(std::move(more));
                    co_return false;
                }
            }
            // The values first, then the slots: a target the query reads keeps its old value for the others.
            std::vector<std::pair<datum, bool>> got;
            arena tmp;
            for (const auto& [slot, p] : st.into)
            {
                evaluator ev;
                datum d{};
                bool null = false;
                TASK_TRY_EVAL(run_scalar(p, f.outer, e, ev, d, null));
                datum kept{};
                if (!null)
                    copy_value(p.type, d, tmp, kept);
                got.emplace_back(kept, null);
            }
            for (size_t i = 0; i < got.size(); ++i)
                if (!set_slot(e, t, f, st.into[i].first, got[i].first, got[i].second, a))
                    co_return false;
            if (st.found)
            {
                evaluator ev;
                datum d{};
                bool null = false;
                TASK_TRY_EVAL(run_scalar(*st.found, f.outer, e, ev, d, null));
                set_slot(e, t, f, found, d, null, a);
            }
            break;
        }
        case K::if_:
        {
            const std::vector<pl_step>* take = &st.otherwise;
            for (const auto& [cond, body] : st.branches)
            {
                evaluator ev;
                datum d{};
                bool null = false;
                TASK_TRY_EVAL(run_scalar(cond, f.outer, e, ev, d, null));
                if (!null && d.b)
                {
                    take = &body;
                    break;
                }
            }
            if (!co_await run_steps(e, t, f, *take, a, ret, at))
                co_return false;
            break;
        }
        case K::assert_:
        {
            evaluator ev;
            datum d{};
            bool null = false;
            TASK_TRY_EVAL(run_scalar(st.branches[0].first, f.outer, e, ev, d, null));
            if (null || !d.b)
            {
                co_await raise_of(e, st, f.outer);
                co_return false;
            }
            break;
        }
        case K::raise:
            if (!co_await raise_of(e, st, f.outer))
                co_return false;
            break;
        case K::return_new: ret = 1; break;
        case K::return_old: ret = 2; break;
        case K::return_null: ret = 3; break;
        case K::return_value:
        {
            evaluator ev;
            datum d{};
            bool null = false;
            TASK_TRY_EVAL(run_scalar(st.value, f.outer, e, ev, d, null));
            if (!set_slot(e, t, f, static_cast<uint32_t>(t.frame.size() - 1), d, null, a))
                co_return false;
            ret = 4;
            break;
        }
        case K::return_next:
        {
            evaluator ev;
            datum d{};
            bool null = false;
            TASK_TRY_EVAL(run_scalar(st.value, f.outer, e, ev, d, null));
            if (!f.rows)
                break;
            datum kept{};
            if (!null)
                copy_value(st.value.type, d, f.rows->a, kept);
            f.rows->items.push_back(kept);
            f.rows->nulls.push_back(null);
            break;
        }
        case K::return_query:
        {
            // The query's rows, an array of them, appended; FOUND says whether there were any.
            evaluator ev;
            datum d{};
            bool null = false;
            TASK_TRY_EVAL(run_scalar(st.value, f.outer, e, ev, d, null));
            array_value v;
            if (!null && f.rows)
                array_read(d.s, f.rows->a, v);
            if (f.rows)
                for (size_t k = 0; k < v.items.size(); ++k)
                {
                    f.rows->items.push_back(v.items[k]);
                    f.rows->nulls.push_back(v.nulls[k]);
                }
            datum fd{};
            fd.b = !v.items.empty();
            set_slot(e, t, f, found, fd, false, a);
            break;
        }
        }
    }
    co_return true;
}

// Whether a trigger's WHEN holds for the frame in e.params.
task<bool> when_holds(env& e, const row_trigger& t, bool& holds)
{
    holds = true;
    if (!t.when)
        co_return true;
    evaluator ev;
    datum d{};
    bool null = false;
    TASK_TRY_EVAL(run_scalar(*t.when, nullptr, e, ev, d, null));
    holds = !null && d.b;
    co_return true;
}

// The BEFORE ROW triggers of the operation over the row, in their order: NEW as they leave it in `nw`; `keep` false
// once one returned NULL (the row is skipped).
task<bool> before_rows(env& e, const modify_node& n, uint16_t op, table_row* nw, const table_row* old, bool& keep)
{
    keep = true;
    const target_table& tt = n.table;
    const size_t cols = tt.columns.size();
    for (const row_trigger& t : n.before_row)
    {
        if (!fires(t, op))
            continue;
        arena a;
        row_ref frame;
        frame_of(t, tt, op, nw, old, a, frame);
        forget_sublinks(e, t);
        int ret = 0;
        {
            frame_swap swap(e, frame);
            bool holds = true;
            if (!co_await when_holds(e, t, holds))
                co_return false;
            if (!holds)
                continue;
            if (t.lua)
            {
                trigger_args ta;
                ta.name = t.name;
                ta.when = "BEFORE";
                ta.level = "ROW";
                ta.op = op == trigger_insert ? "INSERT" : op == trigger_update ? "UPDATE" : "DELETE";
                ta.table = t.table;
                ta.schema = t.schema;
                ta.args = t.args;
                ta.columns = t.columns;
                ta.types = tt.columns;
                ta.has_new = nw != nullptr;
                ta.has_old = old != nullptr;
                // The frame is the environment's while swapped in.
                const row_ref& fr = e.params;
                for (size_t c = 0; c < cols; ++c)
                {
                    ta.new_values.push_back(fr.values[c]);
                    ta.new_nulls.push_back(fr.nulls[c]);
                    ta.old_values.push_back(fr.values[cols + c]);
                    ta.old_nulls.push_back(fr.nulls[cols + c]);
                }
                eval_context cx = e.cx;
                cx.out = &a;
                std::vector<datum> row;
                std::vector<bool> rn;
                bool skip = false;
                db_error fe{"0A000", "a trigger's LANGUAGE lua function needs a session to run"};
                if (!e.cx.host || !e.cx.host->call_trigger(*t.lua, cx, ta, row, rn, skip, fe))
                {
                    e.fail(fe);
                    co_return false;
                }
                if (skip)
                {
                    keep = false;
                    co_return true;
                }
                if (nw && row.size() == cols)
                    for (size_t c = 0; c < cols; ++c)
                    {
                        nw->null[c] = rn[c];
                        if (!rn[c])
                            copy_value(tt.columns[c], row[c], nw->a, nw->v[c]);
                    }
                continue;
            }
            for (size_t i = 0; i < t.var_init.size(); ++i)
                if (t.var_init[i])
                {
                    evaluator ev;
                    datum d{};
                    bool null = false;
                    for (;;)
                    {
                        const eval_status s_ = run_scalar(*t.var_init[i], nullptr, e, ev, d, null);
                        if (s_ == eval_status::ok)
                            break;
                        if (s_ == eval_status::error)
                        {
                            if (!t.init_folds.empty())
                                pl_add_line(e.err, t.init_folds);
                            pl_add_context(e.err, t.label, t.line, "during statement block local variable initialization");
                            co_return false;
                        }
                        SQL_AWAIT_SUBLINK()
                    }
                    if (!set_slot(e, t, {e.params, nullptr}, static_cast<uint32_t>(t.vars_first + i), d, null, a))
                        co_return false;
                }
                else if (i < t.var_not_null.size() && t.var_not_null[i])
                {
                    e.fail("22004", "variable \"" + t.var_names[i] + "\" must have a default value, since it's "
                                    "declared NOT NULL");
                    co_return false;
                }
            const pl_step* at = nullptr;
            if (!co_await run_steps(e, t, {e.params, nullptr}, t.body, a, ret, at))
            {
                if (at && e.failed())
                {
                    if (!at->folds.empty())
                        pl_add_line(e.err, at->folds);
                    pl_add_context(e.err, t.label, at->line, at->what, at->query);
                }
                co_return false;
            }
        }
        if (!ret)
        {
            e.fail("2F005", "control reached end of trigger procedure without RETURN");
            co_return false;
        }
        // NULL skips the row, and so does the record the operation has none of (OLD of an INSERT, NEW of a DELETE).
        if (ret == 3 || (ret == 2 && op == trigger_insert) || (ret == 1 && op == trigger_delete))
        {
            keep = false;
            co_return true;
        }
        if (!nw)
            continue;
        const size_t from = ret == 2 ? cols : 0;
        for (size_t c = 0; c < cols; ++c)
        {
            nw->null[c] = frame.nulls[from + c];
            if (!nw->null[c])
                copy_value(tt.columns[c], frame.values[from + c], nw->a, nw->v[c]);
        }
    }
    co_return true;
}

std::vector<std::optional<std::string>> row_texts(const target_table& tt, const table_row* r, const zone* tz)
{
    std::vector<std::optional<std::string>> out;
    if (!r)
        return out;
    for (size_t c = 0; c < tt.columns.size(); ++c)
        if (r->null[c])
            out.emplace_back(std::nullopt);
        else
        {
            std::string s;
            to_text(type_ref{tt.columns[c].oid, -1}, r->v[c], s, tz);
            out.emplace_back(std::move(s));
        }
    return out;
}

// The AFTER ROW triggers of the operation whose WHEN holds, queued with the row's images for the statement's end.
task<bool> queue_after(env& e, const modify_node& n, uint16_t op, const table_row* nw, const table_row* old)
{
    for (const row_trigger& t : n.after_row)
    {
        if (!fires(t, op))
            continue;
        if (t.when)
        {
            arena a;
            row_ref frame;
            frame_of(t, n.table, op, nw, old, a, frame);
            forget_sublinks(e, t);
            frame_swap swap(e, frame);
            bool holds = true;
            if (!co_await when_holds(e, t, holds))
                co_return false;
            if (!holds)
                continue;
        }
        trigger_event ev;
        ev.function = t.function;
        ev.relation = t.relation;
        ev.name = t.name;
        ev.type = t.type;
        ev.op = op_char(op);
        ev.args = t.args;
        ev.new_row = row_texts(n.table, nw, e.cx.tz);
        ev.old_row = row_texts(n.table, old, e.cx.tz);
        e.events.push_back(std::move(ev));
    }
    co_return true;
}

// A PL/pgSQL function's body over its frame: the variables' initial values, then the steps.
task<bool> run_routine(env& e, const pl_body& t, row_ref& frame, arena& a, int& ret, const pl_step*& at, pl_rows* rows)
{
    const pl_place f{frame, &frame, rows};
    for (size_t i = 0; i < t.var_init.size(); ++i)
        if (t.var_init[i])
        {
            evaluator ev;
            datum d{};
            bool null = false;
            TASK_TRY_EVAL(run_scalar(*t.var_init[i], &frame, e, ev, d, null));
            if (!set_slot(e, t, f, static_cast<uint32_t>(t.vars_first + i), d, null, a))
                co_return false;
        }
        else if (i < t.var_not_null.size() && t.var_not_null[i])
        {
            e.fail("22004", "variable \"" + t.var_names[i] + "\" must have a default value, since it's declared "
                            "NOT NULL");
            co_return false;
        }
    co_return co_await run_steps(e, t, f, t.body, a, ret, at);
}

stream build_routine(const routine_node& n, env& e, const row_ref* outer)
{
    stream child = build(*n.children[0], e, outer);
    const pl_body& t = n.same ? n.same->pl : n.pl;
    row_ref frame;
    arena a;
    batch out;
    for (;;)
    {
        // The child's one row is the frame's first slots; none (a strict function's NULL argument) gives no row.
        bool have = false;
        for (;;)
        {
            const batch* in = co_await child.next();
            if (e.failed())
                SQL_FAIL();
            if (!in)
                break;
            if (have || !in->rows)
                continue;
            have = true;
            a.clear();
            frame.values.assign(t.frame.size(), datum{});
            frame.nulls.assign(t.frame.size(), true);
            for (size_t c = 0; c < in->cols.size() && c < frame.values.size(); ++c)
            {
                frame.nulls[c] = in->cols[c].null(0);
                if (!frame.nulls[c])
                    copy_value(t.frame[c], in->cols[c].values[0], a, frame.values[c]);
            }
        }
        if (have)
        {
            int ret = 0;
            const pl_step* at = nullptr;
            pl_rows rows;
            if (!co_await run_routine(e, t, frame, a, ret, at, t.set ? &rows : nullptr))
            {
                // The step it failed at, or none while its variables took their initial values.
                if (e.failed() && !(at ? at->folds : t.init_folds).empty())
                    pl_add_line(e.err, at ? at->folds : t.init_folds);
                if (e.failed())
                    pl_add_context(e.err, t.label, at ? at->line : t.line,
                                   at ? at->what : "during statement block local variable initialization",
                                   at ? std::string_view(at->query) : std::string_view());
                SQL_FAIL();
            }
            if (!ret && !t.set && n.out[0].oid != void_type_oid)
            {
                e.fail("2F005", "control reached end of function without RETURN");
                SQL_FAIL();
            }
            out.reset(1);
            out.cols[0].type = n.out[0];
            if (t.set)
            {
                // A set's rows as the array its call takes apart.
                array_value v;
                v.elem = t.elem.oid;
                v.items = std::move(rows.items);
                v.nulls = std::move(rows.nulls);
                if (!v.items.empty())
                {
                    v.dims = {static_cast<int32_t>(v.items.size())};
                    v.lbounds = {1};
                }
                out.cols[0].set_null(0, false);
                out.cols[0].values[0].s = array_write(v, out.values);
            }
            else
            {
                const bool null = ret != 4 || frame.nulls.back();
                out.cols[0].set_null(0, null);
                if (!null)
                    copy_value(n.out[0], frame.values.back(), out.values, out.cols[0].values[0]);
            }
            out.rows = 1;
            co_yield &out;
        }
        co_yield nullptr;
    }
}

namespace
{

stream modify_over(const modify_node& n, env& e, const row_ref* outer, stream child);

// One batch as a stream, for a leaf's insert.
stream one_batch(const batch* b)
{
    co_yield b;
    co_yield nullptr;
}

// INSERT into a partitioned table: each row of the table's columns to the leaf the router names, a batch per leaf
// written by that leaf's own insert, whose RETURNING rows pass up.
stream route_over(const modify_node& n, env& e, const row_ref* outer, stream child)
{
    const size_t width = n.table.columns.size(), keyed = width + n.key_exprs.size();
    std::vector<batch> parts(n.leaves.size());
    std::vector<datum> row(keyed);
    std::unique_ptr<bool[]> nulls(new bool[keyed]);
    std::vector<evaluator> kev(n.key_exprs.size());
    evaluator bev;
    // COPY's: the row of the reader's batch each leaf's row is, for a refusal's CONTEXT.
    std::vector<std::vector<uint16_t>> part_rows;
    // RETURNING gives the rows in the order they came, so a leaf's rows go as soon as the next row goes elsewhere.
    const bool ordered = std::any_of(n.leaves.begin(), n.leaves.end(), [](const auto& l) { return !l->returning.empty(); });
    for (;;)
    {
        const batch* in = co_await child.next();
        if (e.failed())
            SQL_FAIL();
        if (!in)
            break;
        // The key's expressions over the whole batch, once.
        for (size_t k = 0; k < n.key_exprs.size(); ++k)
            SQL_TRY_EVAL(run_program(n.key_exprs[k], in, in->rows, outer, e, kev[k]));
        if (n.bound)
            SQL_TRY_EVAL(run_program(*n.bound, in, in->rows, outer, e, bev));
        if (!e.copy.lines.empty())
            part_rows.resize(n.leaves.size());
        for (uint16_t r = 0; r < in->rows;)
        {
            for (size_t i = 0; i < parts.size(); ++i)
            {
                parts[i].reset(n.leaves[i]->table.columns.size());
                for (size_t c = 0; c < parts[i].cols.size(); ++c)
                    parts[i].cols[c].type = n.leaves[i]->table.columns[c];
            }
            for (auto& p : part_rows)
                p.clear();
            int open = -1;
            for (; r < in->rows; ++r)
            {
                if (!e.copy.lines.empty())
                    e.copy.row = r;
                for (size_t c = 0; c < width; ++c)
                {
                    nulls[c] = in->cols[c].null(r);
                    row[c] = in->cols[c].values[r];
                }
                for (size_t k = 0; k < n.key_exprs.size(); ++k)
                {
                    const column& v = kev[k].regs[n.key_exprs[k].result];
                    nulls[width + k] = v.null(r);
                    row[width + k] = v.values[r];
                }
                if (n.bound)
                    if (const column& b = bev.regs[n.bound->result]; b.null(r) || !b.values[r].b)
                        SQL_TRY_EVAL(partition_violation(n, row.data(), nulls.get(), e));
                const partition_router::level* failed = nullptr;
                const int leaf = n.router->route(std::span<const datum>(row.data(), keyed),
                                                 std::span<const bool>(nulls.get(), keyed), &failed);
                if (leaf < 0)
                {
                    // Postgres names the partitioned table where no partition took the row, and that table's key.
                    const partition_router::level& top = failed ? *failed : n.router->top();
                    std::string cols, vals;
                    const auto& xs = n.router->expressions();
                    for (size_t k = 0; k < top.key.size(); ++k)
                    {
                        const uint16_t c = top.key[k];
                        const type_ref t = c < width ? n.table.columns[c] : xs[c - width].type;
                        cols += (k ? ", " : "") +
                                (c < width ? quote_identifier(n.router->parent().columns[c].name) : xs[c - width].sql);
                        vals += (k ? ", " : "") +
                                (nulls[c] ? std::string("null") : value_text(t, row[c], false, e.cx.tz));
                    }
                    e.fail(db_error{"23514",
                                    "no partition of relation \"" + (top.rel ? top.rel->name : n.router->parent().name) +
                                        "\" found for row",
                                    "Partition key of the failing row contains (" + cols + ") = (" + vals + ")."});
                    SQL_FAIL();
                }
                if (ordered && open >= 0 && leaf != open)
                    break;
                open = leaf;
                batch& b = parts[static_cast<size_t>(leaf)];
                if (!part_rows.empty())
                    part_rows[static_cast<size_t>(leaf)].push_back(r);
                const std::vector<int16_t>& map = n.leaf_maps[static_cast<size_t>(leaf)];
                for (size_t c = 0; c < b.cols.size(); ++c)
                    b.cols[c].set_null(b.rows, true);
                for (size_t c = 0; c < width; ++c)
                    if (map[c] >= 0 && !nulls[c])
                    {
                        column& col = b.cols[static_cast<size_t>(map[c])];
                        col.set_null(b.rows, false);
                        copy_value(col.type, row[c], b.values, col.values[b.rows]);
                    }
                ++b.rows;
            }
            for (size_t i = 0; i < parts.size(); ++i)
            {
                if (!parts[i].rows)
                    continue;
                stream leaf = modify_over(*n.leaves[i], e, outer, one_batch(&parts[i]));
                e.copy.of = part_rows.empty() ? nullptr : &part_rows[i];
                for (;;)
                {
                    const batch* got = co_await leaf.next();
                    if (e.failed())
                        SQL_FAIL();
                    if (!got)
                        break;
                    co_yield got;
                }
                e.copy.of = nullptr;
            }
        }
    }
    co_yield nullptr;
}

}   // namespace

stream build_modify(const modify_node& n, env& e, const row_ref* outer)
{
    if (n.router)
        return route_over(n, e, outer, build(*n.children[0], e, outer));
    return modify_over(n, e, outer, build(*n.children[0], e, outer));
}

namespace
{

stream modify_over(const modify_node& n, env& e, const row_ref* outer, stream child)
{
    const target_table& t = n.table;
    std::vector<evaluator> dev(t.columns.size()), sev(n.set.size()), rev(n.returning.size()), cset;
    const std::vector<program>* returning = &n.returning;   // a moved row's, for its new leaf's tableoid
    // Row by row defaults (volatile ones of two columns): each column's value per row, kept in row_values.
    std::vector<std::vector<std::optional<datum>>> dev_rows(t.columns.size());
    arena row_values;
    batch one;
    evaluator rcev, cwhere;
    std::vector<evaluator> cexist, ouev;
    change_state cs;
    if (n.move)
        cs.move_root = &n.move->router->parent();
    batch out;
    // Rows that leave this leaf for another, in the table's columns, inserted by n.move.
    batch moved;
    // A moved row's columns, then its key's expressions computed over them (kb, kev).
    const size_t move_width = n.move_map.size(), move_keys = n.move ? n.move->key_exprs.size() : 0;
    std::vector<datum> pv(move_width + move_keys);
    std::unique_ptr<bool[]> pn(new bool[move_width + move_keys + 1]);
    batch kb;
    std::vector<evaluator> kev(move_keys);
    evaluator bev;
    const auto fresh_moved = [&] {
        moved.reset(n.move_map.size());
        for (size_t k = 0; k < n.move_map.size(); ++k)
            moved.cols[k].type = n.move->table.columns[k];
    };
    if (n.move)
    {
        fresh_moved();
        // A row moved to a partition the statement reaches later is not read there again, as Postgres' command id
        // hides it from that scan.
        if (!e.t->statement_viewing())
            e.t->statement_view(true);
    }
    const auto fresh = [&] {
        out.reset(n.returning.size());
        for (size_t k = 0; k < n.returning.size(); ++k)
            out.cols[k].type = n.returning[k].type;
    };
    fresh();
    const bool is_insert = n.kind == node_kind::insert, is_update = n.kind == node_kind::update;
    // The index trees a load takes with the table; a unique one's check reads its entries row by row, so it keeps them
    // in the write set.
    if (is_insert && !n.on_conflict)
    {
        cs.load.emplace();
        cs.load->copy = n.copy;
        cs.load_table = t.tree;
        for (const auto& ix : t.indexes)
            if (!ix.unique && !ix.exclude && !(ix.gin.size() == 1 && ix.gin[0] == gin::opclass::lua_ops))
                cs.load->indexes.push_back(ix.tree);
    }
    // Without a primary key the rows' key is their row id (int8), which an insert takes from the session.
    const bool hidden = t.key.empty();
    if (hidden && !e.cx.host)
    {
        e.fail("0A000", "a table without a primary key needs a session for its row ids");
        SQL_FAIL();
    }
    std::vector<type_ref> key_types;
    for (const uint16_t c : t.key)
        key_types.push_back(t.columns[c]);
    if (hidden)
        key_types.push_back(type_ref{types::int8, -1});
    const std::unique_ptr<bool[]> key_desc = flags(t.key_desc);
    // RETURNING over a table row into `out`.
    const auto give = [&](const table_row& r, batch& b) {
        row_batch(t, r, b);
        return eval_status::ok;
    };
    // A partition's insert under a routed one has no child node: its rows come from the router.
    const node* child_node = n.children.empty() ? nullptr : n.children[0].get();
    if (child_node)
    {
        child_node->track_reads = e.p->mysql && !is_insert;
        child_node->read = 0;
        child_node->read_at.clear();
    }
    uint64_t consumed = 0, consumed_next = 0;   // the input rows before this batch
    for (;;)
    {
        const batch* in = co_await child.next();
        if (e.failed())
            SQL_FAIL();
        if (!in)
            break;
        consumed = consumed_next;
        consumed_next += in->rows;
        // The defaults of the columns INSERT does not give, and UPDATE's new values, over the child's rows.
        std::vector<bool> given(t.columns.size(), false);
        if (is_insert)
        {
            for (const uint16_t c : n.columns)
                given[c] = true;
            // Volatile defaults of two columns (nextval and currval of one sequence) run row by row, each row's in
            // column order, as Postgres computes a row's defaults.
            size_t volatile_defaults = 0;
            for (size_t c = 0; c < t.columns.size(); ++c)
                volatile_defaults += !given[c] && c < n.defaults.size() && n.defaults[c] && n.defaults[c]->volatile_;
            if (volatile_defaults > 1 && in->rows > 1)
            {
                row_values.clear();
                for (size_t c = 0; c < t.columns.size(); ++c)
                    if (!given[c] && c < n.defaults.size() && n.defaults[c])
                        dev_rows[c].assign(in->rows, std::nullopt);
                for (uint16_t r = 0; r < in->rows; ++r)
                {
                    one.reset(in->cols.size());
                    for (size_t i = 0; i < in->cols.size(); ++i)
                    {
                        one.cols[i].type = in->cols[i].type;
                        one.cols[i].values[0] = in->cols[i].values[r];
                        one.cols[i].set_null(0, in->cols[i].null(r));
                    }
                    one.rows = 1;
                    for (size_t c = 0; c < t.columns.size(); ++c)
                        if (!given[c] && c < n.defaults.size() && n.defaults[c])
                        {
                            SQL_TRY_EVAL(run_program(*n.defaults[c], &one, 1, outer, e, dev[c]));
                            const column& d = dev[c].regs[n.defaults[c]->result];
                            if (!d.null(0))
                            {
                                datum kept{};
                                copy_value(t.columns[c], d.values[0], row_values, kept);
                                dev_rows[c][r] = kept;
                            }
                        }
                }
            }
            else
            {
                dev_rows.assign(dev_rows.size(), {});
                for (size_t c = 0; c < t.columns.size(); ++c)
                    if (!given[c] && c < n.defaults.size() && n.defaults[c])
                        SQL_TRY_EVAL(run_program(*n.defaults[c], in, in->rows, outer, e, dev[c]));
            }
        }
        if (is_update)
            for (size_t k = 0; k < n.set.size(); ++k)
                SQL_TRY_EVAL(run_program(n.set[k].second, in, in->rows, outer, e, sev[k]));
        // The rows of one input row, kept across rows so their vectors and arenas are allocated once.
        table_row result, nr, old, nw;   // result: the row RETURNING reads
        for (uint16_t r = 0; r < in->rows; ++r)
        {
            bool gave = false;
            if (!e.copy.lines.empty())
                e.copy.row = r;
            if (is_insert)
            {
                nr.reset(t.columns.size());
                for (size_t i = 0; i < n.columns.size(); ++i)
                {
                    const uint16_t c = n.columns[i];
                    nr.null[c] = in->cols[i].null(r);
                    if (!nr.null[c])
                        copy_value(t.columns[c], in->cols[i].values[r], nr.a, nr.v[c]);
                }
                for (size_t c = 0; c < t.columns.size(); ++c)
                    if (!given[c] && c < n.defaults.size() && n.defaults[c] && !dev_rows[c].empty())
                    {
                        nr.null[c] = !dev_rows[c][r];
                        if (!nr.null[c])
                            copy_value(t.columns[c], *dev_rows[c][r], nr.a, nr.v[c]);
                    }
                    else if (!given[c] && c < n.defaults.size() && n.defaults[c])
                    {
                        const column& d = dev[c].regs[n.defaults[c]->result];
                        nr.null[c] = d.null(r);
                        if (!nr.null[c])
                            copy_value(t.columns[c], d.values[r], nr.a, nr.v[c]);
                    }
                if (!n.before_row.empty())
                {
                    bool keep = true;
                    if (!co_await before_rows(e, n, trigger_insert, &nr, nullptr, keep))
                        SQL_FAIL();
                    if (!keep)
                        continue;
                }
                SQL_TRY_EVAL(check_row(t, nr, e, cs.cev));
                for (const uint16_t c : t.key)
                    if (nr.null[c])
                    {
                        not_null_violation(t, nr, c, e);
                        SQL_FAIL();
                    }
                if (hidden)
                {
                    int64_t id = 0;
                    for (;;)
                    {
                        auto slot = std::make_shared<env::host_slot>();
                        db_error err;
                        // Named, not a temporary of the call: G++ 12 frees a std::function temporary in a coroutine twice.
                        std::function<void()> ready = [slot] {
                            if (slot->wake)
                                std::exchange(slot->wake, nullptr)();
                            else
                                slot->fired = true;
                        };
                        const auto a = e.cx.host->next_row_id(t.rowid_state, id, err, std::move(ready));
                        if (a == session_host::answer::ok)
                            break;
                        if (a == session_host::answer::error)
                        {
                            e.fail(err);
                            SQL_FAIL();
                        }
                        std::function<void(std::function<void()>)> arm = [slot](std::function<void()> cb) {
                            if (slot->fired)
                                return cb();
                            slot->wake = std::move(cb);
                        };
                        co_await wait_awaiter{e, std::move(arm)};
                    }
                    datum d{};
                    d.i64 = id;
                    const type_ref i8{types::int8, -1};
                    nr.key = key_of(std::span<const type_ref>(&i8, 1), std::span<const datum>(&d, 1), {});
                }
                else
                    nr.key = table_key_of(t, nr);
                bool row_written = false;
                std::string existing;   // ON CONFLICT: the key of the row in the way
                bool remote_have = false;   // and the row itself, read and locked on its partition's shard
                if (n.on_conflict && t.remote)
                {
                    std::vector<int> arbiters;
                    for (size_t ai = 0; ai < n.on_conflict->indexes.size(); ++ai)
                    {
                        bool counts = true;
                        if (ai < n.on_conflict->guards.size())
                            for (const program& g : n.on_conflict->guards[ai])
                            {
                                evaluator gev;
                                datum gd{};
                                bool gnull = false;
                                SQL_TRY_EVAL(run_scalar(g, nullptr, e, gev, gd, gnull));
                                counts = counts && !gnull && gd.b;
                            }
                        if (counts)
                            arbiters.push_back(n.on_conflict->indexes[ai]);
                    }
                    if (arbiters.empty() && !n.on_conflict->indexes.empty())
                    {
                        e.fail("42P10", "there is no unique or exclusion constraint matching the ON CONFLICT specification");
                        SQL_FAIL();
                    }
                    // The rows held for it go first, so this one meets them there.
                    if (const auto h = e.part_inserts.find(&t); h != e.part_inserts.end())
                        if (!co_await part_flush_one(e, t, h->second))
                            SQL_FAIL();
                    if (!co_await part_upsert(e, n, t, arbiters, nr, old, remote_have, row_written))
                        SQL_FAIL();
                    if (remote_have)
                        existing = old.key;
                }
                else if (n.on_conflict)
                {
                    // Each arbiter in turn: the first that holds a row like this one names the row in the way.
                    bool pk_arbiter = false, any_arbiter = false;
                    for (size_t ai = 0; ai < n.on_conflict->indexes.size(); ++ai)
                    {
                        const int arbiter = n.on_conflict->indexes[ai];
                        // A partial index whose predicate the target's WHERE implies only for these parameters.
                        bool counts = true;
                        if (ai < n.on_conflict->guards.size())
                            for (const program& g : n.on_conflict->guards[ai])
                            {
                                evaluator gev;
                                datum gd{};
                                bool gnull = false;
                                SQL_TRY_EVAL(run_scalar(g, nullptr, e, gev, gd, gnull));
                                counts = counts && !gnull && gd.b;
                            }
                        if (!counts)
                            continue;
                        any_arbiter = true;
                        if (arbiter >= static_cast<int>(t.indexes.size()))
                        {
                            e.fail("XX000", "ON CONFLICT's arbiter is not an index of the table");
                            SQL_FAIL();
                        }
                        if (arbiter < 0)
                        {
                            pk_arbiter = true;
                            continue;
                        }
                        if (!existing.empty())
                            break;
                        const auto& ix = t.indexes[static_cast<size_t>(arbiter)];
                        bool takes = true;
                        cs.wev.resize(std::max(cs.wev.size(), t.indexes.size()));
                        SQL_TRY_EVAL(index_takes(ix, t, nr, e, cs.wev[static_cast<size_t>(arbiter)], takes));
                        table_row nx;
                        const table_row* ns = &nr;
                        std::vector<evaluator> xev;
                        SQL_TRY_EVAL(slot_row(t, nr, e, xev, nx, ns));
                        // An EXCLUDE arbiter (DO NOTHING alone): a row the new one's values conflict with is in the way.
                        if (ix.exclude)
                        {
                            std::unique_ptr<bool[]> nb;
                            const std::span<const bool> nulls = nulls_of(*ns, nb);
                            std::vector<datum> parts(ix.columns.size());
                            std::unique_ptr<bool[]> pn(new bool[ix.columns.size()]());
                            bool any_null = false;
                            for (size_t k = 0; k < ix.columns.size(); ++k)
                            {
                                parts[k] = ns->v[ix.columns[k]];
                                pn[k] = nulls[ix.columns[k]];
                                any_null |= pn[k];
                            }
                            if (!takes || any_null)
                                continue;
                            std::string values;
                            exclusion_values(*ix.exclude, parts, std::span<const bool>(pn.get(), parts.size()), values);
                            reply<std::pair<db_error, std::string>> rp;
                            auto sink = rp.sink();
                            exclusion_check(e.t, ix.tree, ix.exclude, std::move(values), {nr.key}, e.cx.tz, e.cx.session,
                                            [sink](db_error err, std::string other) {
                                                sink({std::move(err), std::move(other)});
                                            });
                            SQL_AWAIT_REPLY(rp);
                            const db_error& err = (*rp.v)->first;
                            if (err.sqlstate == "23P01")
                                existing = nr.key;
                            else if (!err.sqlstate.empty())
                            {
                                e.fail(err);
                                SQL_FAIL();
                            }
                            continue;
                        }
                        if (takes && unique_applies(ix, *ns))
                        {
                            std::unique_ptr<bool[]> nb;
                            const std::string prefix = unique_prefix(
                                ix, t.exprs.empty() ? std::span<const type_ref>(t.columns) : std::span<const type_ref>(t.slot_types),
                                ns->v, nulls_of(*ns, nb));
                            reply<db_error> rp;
                            e.t->check_unique(ix.tree, prefix, rp.sink(), true);
                            SQL_AWAIT_REPLY(rp);
                            const db_error err = **rp.v;
                            if (err && err.sqlstate != "23505")
                            {
                                e.fail(err);
                                SQL_FAIL();
                            }
                            if (err)
                            {
                                // The conflicting row's key from the first entry under the prefix.
                                auto cur = e.t->scan(ix.tree, prefix, false, keys::prefix_end(prefix));
                                for (;;)
                                {
                                    std::string_view k, row;
                                    const step st = cur->next(k, row);
                                    if (st == step::wait)
                                    {
                                        co_await wait_awaiter{e, [&](std::function<void()> cb) { cur->when_ready(std::move(cb)); }};
                                        continue;
                                    }
                                    if (st == step::row && k.starts_with(prefix))
                                    {
                                        uint64_t len = 0;
                                        size_t at = 0;
                                        for (int sh = 0; sh < 64 && at < row.size(); sh += 7)
                                        {
                                            const auto b = static_cast<uint8_t>(row[at++]);
                                            len |= uint64_t{static_cast<uint8_t>(b & 0x7f)} << sh;
                                            if (!(b & 0x80))
                                                break;
                                        }
                                        existing.assign(row.substr(at, len));
                                    }
                                    break;
                                }
                                if (existing.empty())
                                {
                                    // Committed by another transaction after our snapshot: not visible to update.
                                    e.fail("40001", "could not serialize access due to concurrent update");
                                    SQL_FAIL();
                                }
                            }
                        }
                    }
                    if (!any_arbiter && !n.on_conflict->indexes.empty())
                    {
                        e.fail("42P10", "there is no unique or exclusion constraint matching the ON CONFLICT specification");
                        SQL_FAIL();
                    }
                    if (existing.empty() && pk_arbiter)
                    {
                        reply<db_error> rp;
                        e.t->insert(t.tree, nr.key, encode_table_row(t, nr), rp.sink(), true);
                        SQL_AWAIT_REPLY(rp);
                        const db_error err = **rp.v;
                        if (err && err.sqlstate != "23505")
                        {
                            e.fail(err);
                            SQL_FAIL();
                        }
                        if (err)
                            existing = nr.key;
                        else
                            row_written = true;
                    }
                }
                if (existing.empty())
                {
                    if (!co_await write_change(e, t, nullptr, &nr, cs, row_written))
                        SQL_FAIL();
                    if (!n.after_row.empty() && !co_await queue_after(e, n, trigger_insert, &nr, nullptr))
                        SQL_FAIL();
                    // Only ON CONFLICT DO UPDATE asks whether a row was touched before: a COPY of 10M rows held them all.
                    if (n.on_conflict)
                    {
                        cs.touched.insert(nr.key);
                        ++n.inserted;
                    }
                    ++e.affected;
                    ++e.changed;
                    if (!n.returning.empty())
                        result.copy_from(t, nr);
                    gave = true;
                }
                else if (n.on_conflict->do_select)
                {
                    ++n.conflicting;
                    // The row in the way: locked when FOR names a strength, else read as the transaction sees it.
                    std::string row;
                    bool have = remote_have;
                    if (!have && !n.on_conflict->lock)
                    {
                        step g;
                        for (;;)
                        {
                            auto ready = std::make_shared<std::function<void()>>();
                            g = e.t->get(t.tree, existing, row, [ready] {
                                if (*ready)
                                    (*ready)();
                            });
                            if (g != step::wait)
                                break;
                            co_await wait_awaiter{e, [ready](std::function<void()> cb) { *ready = std::move(cb); }};
                        }
                        if (g == step::error)
                        {
                            e.fail(e.t->read_error());
                            SQL_FAIL();
                        }
                        have = g == step::row;
                    }
                    // A row committed after the snapshot: READ COMMITTED takes the newest, the others refuse in lock_row.
                    if (!have)
                    {
                        txn::lock_outcome lo;
                        if (!co_await lock_row(e, t.tree, existing, n.on_conflict->lock.value_or(row_mode::key_share),
                                               lock_wait::block, lo))
                            SQL_FAIL();
                        if (lo.k != txn::lock_outcome::kind::ok && lo.k != txn::lock_outcome::kind::changed)
                        {
                            e.fail("40001", "could not serialize access due to concurrent update");
                            SQL_FAIL();
                        }
                        row = std::move(lo.row);
                    }
                    if (!remote_have && !decode_all(t, row, old))
                    {
                        e.fail("XX001", "a stored row that does not decode");
                        SQL_FAIL();
                    }
                    old.key = existing;
                    batch both;
                    both.reset(t.columns.size() * 2);
                    for (size_t c = 0; c < t.columns.size(); ++c)
                    {
                        both.cols[c].type = t.columns[c];
                        both.cols[c].values[0] = old.v[c];
                        both.cols[c].set_null(0, old.null[c]);
                        both.cols[t.columns.size() + c].type = t.columns[c];
                        both.cols[t.columns.size() + c].values[0] = nr.v[c];
                        both.cols[t.columns.size() + c].set_null(0, nr.null[c]);
                    }
                    both.rows = 1;
                    // Row security before WHERE: a row the policies hide is an error, not a row left out.
                    for (size_t k = 0; k < n.on_conflict->existing.size(); ++k)
                    {
                        const target_table::check& ck = n.on_conflict->existing[k];
                        cexist.resize(n.on_conflict->existing.size());
                        SQL_TRY_EVAL(run_program(ck.expr, &both, 1, outer, e, cexist[k]));
                        const column& v = cexist[k].regs[ck.expr.result];
                        if (v.null(0) || !v.values[0].b)
                        {
                            e.fail(db_error{"42501", "new row violates row-level security policy " +
                                                         (ck.policy.empty() ? std::string() : "\"" + ck.policy + "\" ") +
                                                         "(USING expression) for table \"" + ck.name + "\""});
                            SQL_FAIL();
                        }
                    }
                    if (n.on_conflict->where)
                    {
                        SQL_TRY_EVAL(run_program(*n.on_conflict->where, &both, 1, outer, e, cwhere));
                        const column& w = cwhere.regs[n.on_conflict->where->result];
                        if (w.null(0) || !w.values[0].b)
                        {
                            ++n.removed;
                            continue;
                        }
                    }
                    ++e.affected;
                    result.copy_from(t, old);
                    gave = true;
                }
                else if (!n.on_conflict->do_update)
                    ++n.conflicting;
                else
                {
                    ++n.conflicting;
                    if (!cs.touched.insert(existing).second || e.t->changed_in_statement(t.tree, existing))
                    {
                        db_error twice{"21000", "ON CONFLICT DO UPDATE command cannot affect row a second time"};
                        twice.hint = "Ensure that no rows proposed for insertion within the same command have duplicate "
                                     "constrained values.";
                        e.fail(std::move(twice));
                        SQL_FAIL();
                    }
                    if (!remote_have)
                    {
                        txn::lock_outcome lo;
                        if (!co_await lock_row(e, t.tree, existing, update_mode(t, n.on_conflict->set), lock_wait::block,
                                               lo))
                            SQL_FAIL();
                        if (lo.k != txn::lock_outcome::kind::ok && lo.k != txn::lock_outcome::kind::changed)
                        {
                            e.fail("40001", "could not serialize access due to concurrent delete");
                            SQL_FAIL();
                        }
                        decode_all(t, lo.row, old);
                    }
                    old.key = existing;
                    // SET and WHERE read the existing row, then EXCLUDED's columns.
                    batch both;
                    both.reset(t.columns.size() * 2);
                    for (size_t c = 0; c < t.columns.size(); ++c)
                    {
                        both.cols[c].type = t.columns[c];
                        both.cols[c].values[0] = old.v[c];
                        both.cols[c].set_null(0, old.null[c]);
                        both.cols[t.columns.size() + c].type = t.columns[c];
                        both.cols[t.columns.size() + c].values[0] = nr.v[c];
                        both.cols[t.columns.size() + c].set_null(0, nr.null[c]);
                    }
                    both.rows = 1;
                    // Row security before WHERE: the existing row must be one the UPDATE policies let it change.
                    for (size_t k = 0; k < n.on_conflict->existing.size(); ++k)
                    {
                        const target_table::check& ck = n.on_conflict->existing[k];
                        cexist.resize(n.on_conflict->existing.size());
                        SQL_TRY_EVAL(run_program(ck.expr, &both, 1, outer, e, cexist[k]));
                        const column& v = cexist[k].regs[ck.expr.result];
                        if (v.null(0) || !v.values[0].b)
                        {
                            e.fail(db_error{"42501", "new row violates row-level security policy " +
                                                         (ck.policy.empty() ? std::string() : "\"" + ck.policy + "\" ") +
                                                         "(USING expression) for table \"" + ck.name + "\""});
                            SQL_FAIL();
                        }
                    }
                    bool skip = false;
                    if (n.on_conflict->where)
                    {
                        SQL_TRY_EVAL(run_program(*n.on_conflict->where, &both, 1, outer, e, cwhere));
                        const column& w = cwhere.regs[n.on_conflict->where->result];
                        skip = w.null(0) || !w.values[0].b;
                        n.removed += skip;
                    }
                    if (!skip)
                    {
                        nw.copy_from(t, old);
                        cset.resize(n.on_conflict->set.size());
                        for (size_t k = 0; k < n.on_conflict->set.size(); ++k)
                        {
                            const auto& [col, prog] = n.on_conflict->set[k];
                            SQL_TRY_EVAL(run_program(prog, &both, 1, outer, e, cset[k]));
                            const column& v = cset[k].regs[prog.result];
                            nw.null[col] = v.null(0);
                            if (!v.null(0))
                                copy_value(t.columns[col], v.values[0], nw.a, nw.v[col]);
                        }
                        bool keep = true;
                        if (!n.before_row.empty() && !co_await before_rows(e, n, trigger_update, &nw, &old, keep))
                            SQL_FAIL();
                        if (keep)
                        {
                            // MySQL leaves a row its ON DUPLICATE KEY UPDATE does not change as it was, and counts 0.
                            const bool changed = (!e.p->mysql && t.on_update.empty()) || row_changed(t, old, nw);
                            if (changed)
                                SQL_TRY_EVAL(on_update_row(t, n.on_conflict->set, nw, e, ouev));
                            SQL_TRY_EVAL(check_row(t, nw, e, cs.cev, 2));
                            nw.key = hidden ? old.key : table_key_of(t, nw);
                            if ((changed || !e.p->mysql) && !co_await write_change(e, t, &old, &nw, cs, false))
                                SQL_FAIL();
                            if (!n.after_row.empty() && !co_await queue_after(e, n, trigger_update, &nw, &old))
                                SQL_FAIL();
                            ++e.affected;
                            e.changed += changed ? 2 : 0;
                            if (!n.returning.empty())
                                result.copy_from(t, nw);
                            gave = true;
                        }
                    }
                }
            }
            else
            {
                // UPDATE and DELETE: the row by its key, locked; under READ COMMITTED a newer row is tested again.
                socketley::small_vector<datum, 8> kv;
                for (const uint16_t c : n.key_from)
                    kv.push_back(in->cols[c].values[r]);
                bool key_null = false;
                for (const uint16_t c : n.key_from)
                    key_null = key_null || in->cols[c].null(r);
                if (key_null)
                    continue;
                const std::string key = key_of(key_types, kv, std::span<const bool>(key_desc.get(), hidden ? 0 : t.key.size()));
                // A row an earlier part of the statement changed is left alone, as Postgres' TM_SelfModified.
                if (cs.touched.contains(key) || e.t->changed_in_statement(t.tree, key))
                    continue;
                txn::lock_outcome lo;
                bool newer = false;
                if (t.remote)
                {
                    // Locked in its participant, which hands back the row as it is now: tested again as a newer one.
                    bool found = false;
                    if (!co_await part_lock(e, t, key, std::span<const datum>(kv.data(), kv.size()), old, found))
                        SQL_FAIL();
                    if (!found)
                        continue;
                    newer = true;
                }
                else
                {
                    if (!co_await lock_row(e, t.tree, key, is_update ? update_mode(t, n.set) : row_mode::update,
                                           lock_wait::block, lo))
                        SQL_FAIL();
                    if (lo.k != txn::lock_outcome::kind::ok && lo.k != txn::lock_outcome::kind::changed)
                        continue;
                    if (!decode_all(t, lo.row, old))
                    {
                        e.fail("XX001", "a stored row that does not decode");
                        SQL_FAIL();
                    }
                    old.key = key;
                    newer = lo.k == txn::lock_outcome::kind::changed;
                }
                if (newer && n.recheck)
                {
                    batch b;
                    row_batch(t, old, b);
                    SQL_TRY_EVAL(run_program(*n.recheck, &b, 1, outer, e, rcev));
                    const column& c = rcev.regs[n.recheck->result];
                    if (c.null(0) || !c.values[0].b)
                        continue;
                }
                cs.touched.insert(key);
                if (is_update)
                {
                    nw.copy_from(t, old);
                    if (newer)
                    {
                        // The new values again, over the child's row with the newer row in its place.
                        batch b;
                        b.reset(in->cols.size());
                        for (size_t c = 0; c < in->cols.size(); ++c)
                        {
                            b.cols[c].type = in->cols[c].type;
                            b.cols[c].values[0] = in->cols[c].values[r];
                            b.cols[c].set_null(0, in->cols[c].null(r));
                        }
                        for (size_t c = 0; c < n.row_from.size() && c < t.columns.size(); ++c)
                        {
                            b.cols[n.row_from[c]].values[0] = old.v[c];
                            b.cols[n.row_from[c]].set_null(0, old.null[c]);
                        }
                        b.rows = 1;
                        std::vector<evaluator> again(n.set.size());
                        for (size_t k = 0; k < n.set.size(); ++k)
                        {
                            SQL_TRY_EVAL(run_program(n.set[k].second, &b, 1, outer, e, again[k]));
                            const column& v = again[k].regs[n.set[k].second.result];
                            const uint16_t col = n.set[k].first;
                            nw.null[col] = v.null(0);
                            if (!v.null(0))
                                copy_value(t.columns[col], v.values[0], nw.a, nw.v[col]);
                        }
                    }
                    else
                        for (size_t k = 0; k < n.set.size(); ++k)
                        {
                            const column& v = sev[k].regs[n.set[k].second.result];
                            const uint16_t col = n.set[k].first;
                            nw.null[col] = v.null(r);
                            if (!v.null(r))
                                copy_value(t.columns[col], v.values[r], nw.a, nw.v[col]);
                        }
                    if (!n.before_row.empty())
                    {
                        bool keep = true;
                        if (!co_await before_rows(e, n, trigger_update, &nw, &old, keep))
                            SQL_FAIL();
                        if (!keep)
                            continue;
                    }
                    // MySQL writes and counts only a row the UPDATE changed.
                    const bool changed = (!e.p->mysql && t.on_update.empty()) || row_changed(t, old, nw);
                    if (changed)
                    {
                        SQL_TRY_EVAL(on_update_row(t, n.set, nw, e, ouev));
                        ++e.changed;
                    }
                    // MySQL names the row of an error by the rows its UPDATE read, the ones WHERE passed over too.
                    if (e.p->mysql)
                        e.row_no = child_node && child_node->read_at.size() == in->rows
                                       ? child_node->read_base + child_node->read_at[r] + 1
                                       : consumed + r + 1;
                    int to = n.move_leaf;
                    if (n.move)
                    {
                        for (size_t k = 0; k < n.move_map.size(); ++k)
                        {
                            const int16_t m = n.move_map[k];
                            pn[k] = m < 0 || nw.null[static_cast<size_t>(m)];
                            pv[k] = m < 0 ? datum{} : nw.v[static_cast<size_t>(m)];
                        }
                        if (move_keys || n.move->bound)
                        {
                            kb.reset(move_width);
                            kb.rows = 1;
                            for (size_t k = 0; k < move_width; ++k)
                            {
                                kb.cols[k].type = n.move->table.columns[k];
                                kb.cols[k].set_null(0, pn[k]);
                                kb.cols[k].values[0] = pv[k];
                            }
                            for (size_t k = 0; k < move_keys; ++k)
                            {
                                SQL_TRY_EVAL(run_program(n.move->key_exprs[k], &kb, 1, outer, e, kev[k]));
                                const column& v = kev[k].regs[n.move->key_exprs[k].result];
                                pn[move_width + k] = v.null(0);
                                pv[move_width + k] = v.values[0];
                            }
                        }
                        // A row the table's own partition no longer takes is refused, even where its leaf stays the same.
                        if (n.move->bound)
                        {
                            SQL_TRY_EVAL(run_program(*n.move->bound, &kb, 1, outer, e, bev));
                            if (const column& b = bev.regs[n.move->bound->result]; b.null(0) || !b.values[0].b)
                                SQL_TRY_EVAL(partition_violation(*n.move, pv.data(), pn.get(), e));
                        }
                        to = n.move->router->route(std::span<const datum>(pv.data(), pv.size()),
                                                   std::span<const bool>(pn.get(), pv.size()));
                    }
                    if (to != n.move_leaf)
                    {
                        // The row leaves this leaf; the table's routed insert puts it where its key belongs.
                        if (!co_await write_change(e, t, &old, nullptr, cs, false, &nw))
                            SQL_FAIL();
                        if (moved.rows == batch_rows)
                        {
                            // The UPDATE counts the rows it moves; their inserts do not count again.
                            const auto counts = std::pair{e.affected, e.changed};
                            stream s = route_over(*n.move, e, outer, one_batch(&moved));
                            while (co_await s.next())
                                if (e.failed())
                                    SQL_FAIL();
                            if (e.failed())
                                SQL_FAIL();
                            std::tie(e.affected, e.changed) = counts;
                            fresh_moved();
                        }
                        for (size_t k = 0; k < move_width; ++k)
                        {
                            moved.cols[k].set_null(moved.rows, pn[k]);
                            if (!pn[k])
                                copy_value(moved.cols[k].type, pv[k], moved.values, moved.cols[k].values[moved.rows]);
                        }
                        ++moved.rows;
                        if (!n.returning.empty())
                        {
                            result.copy_from(t, nw);
                            const oid dest = n.move->router->leaves()[static_cast<size_t>(to)].rel->id;
                            for (const auto& [leaf, ps] : n.returning_moved)
                                if (leaf == dest)
                                    returning = &ps;
                        }
                        ++e.affected;
                        ++e.changed;
                        gave = true;
                        goto returned;
                    }
                    SQL_TRY_EVAL(check_row(t, nw, e, cs.cev));
                    e.row_no = 0;
                    nw.key = hidden ? old.key : table_key_of(t, nw);
                    if (nw.key != old.key)
                        cs.touched.insert(nw.key);
                    if ((changed || !e.p->mysql) && !co_await write_change(e, t, &old, &nw, cs, false))
                        SQL_FAIL();
                    if (!n.after_row.empty() && !co_await queue_after(e, n, trigger_update, &nw, &old))
                        SQL_FAIL();
                    if (!n.returning.empty())
                        result.copy_from(t, nw);
                }
                else
                {
                    if (!n.before_row.empty())
                    {
                        bool keep = true;
                        if (!co_await before_rows(e, n, trigger_delete, nullptr, &old, keep))
                            SQL_FAIL();
                        if (!keep)
                            continue;
                    }
                    if (!co_await write_change(e, t, &old, nullptr, cs, false))
                        SQL_FAIL();
                    if (!n.after_row.empty() && !co_await queue_after(e, n, trigger_delete, nullptr, &old))
                        SQL_FAIL();
                    if (!n.returning.empty())
                        result.copy_from(t, old);
                    ++e.changed;
                }
                ++e.affected;
                gave = true;
            }
        returned:
            if (gave && !n.returning.empty())
            {
                const std::vector<program>& rp = *std::exchange(returning, &n.returning);
                batch b;
                give(result, b);
                if (n.returning_joined)
                {
                    const size_t base = b.cols.size();
                    b.cols.resize(base + in->cols.size());
                    for (size_t c = 0; c < in->cols.size(); ++c)
                    {
                        column& to = b.cols[base + c];
                        to.type = in->cols[c].type;
                        to.values[0] = in->cols[c].values[r];
                        to.set_null(0, in->cols[c].null(r));
                    }
                }
                const uint16_t o = out.rows;
                for (size_t k = 0; k < rp.size(); ++k)
                {
                    SQL_TRY_EVAL(run_program(rp[k], &b, 1, outer, e, rev[k]));
                    const column& c = rev[k].regs[rp[k].result];
                    out.cols[k].set_null(o, c.null(0));
                    if (!c.null(0))
                        copy_value(out.cols[k].type, c.values[0], out.values, out.cols[k].values[o]);
                }
                ++out.rows;
                if (out.rows == batch_rows)
                {
                    co_yield &out;
                    fresh();
                }
            }
        }
    }
    if (moved.rows)
    {
        const auto counts = std::pair{e.affected, e.changed};
        stream s = route_over(*n.move, e, outer, one_batch(&moved));
        while (co_await s.next())
            if (e.failed())
                SQL_FAIL();
        if (e.failed())
            SQL_FAIL();
        std::tie(e.affected, e.changed) = counts;
    }
    // The foreign keys not deferred, at the statement's end.
    for (auto& c : cs.at_end)
        if (!co_await run_check(e, std::move(c)))
            SQL_FAIL();
    cs.at_end.clear();
    if (out.rows)
        co_yield &out;
    for (;;)
        co_yield nullptr;
}

}   // namespace

// SELECT ... FOR UPDATE/SHARE: each row of the child locked by its targets' keys; a newer row under READ COMMITTED
// takes its place in the output and is tested against the WHERE again; a row gone or skipped is left out.
stream build_lock_rows(const lock_rows_node& n, env& e, const row_ref* outer)
{
    stream child = build(*n.children[0], e, outer);
    evaluator rev;
    batch out;
    uint64_t kept = 0;
    for (;;)
    {
        for (;;)
        {
            const batch* in = co_await child.next();
            if (e.failed())
                SQL_FAIL();
            if (!in)
                break;
            const auto fresh = [&] {
                out.reset(in->cols.size());
                for (size_t c = 0; c < in->cols.size(); ++c)
                    out.cols[c].type = in->cols[c].type;
            };
            fresh();
            for (uint16_t r = 0; r < in->rows; ++r)
            {
                // The row as the child gave it, then the newer rows of its targets put in.
                const uint16_t o = out.rows;
                for (size_t c = 0; c < in->cols.size(); ++c)
                {
                    out.cols[c].values[o] = in->cols[c].values[r];
                    out.cols[c].set_null(o, in->cols[c].null(r));
                }
                bool keep = true, newer = false;
                for (const auto& tg : n.targets)
                {
                    std::vector<datum> kv;
                    bool null = false;
                    for (const uint16_t c : tg.key_columns)
                    {
                        kv.push_back(in->cols[c].values[r]);
                        null = null || in->cols[c].null(r);
                    }
                    if (null)
                        continue;   // the outer join's missing side locks nothing
                    const std::string key = key_of(tg.key_types, kv, {});
                    if (e.t->changed_in_statement(tg.tree, key))
                    {
                        keep = false;
                        break;
                    }
                    txn::lock_outcome lo;
                    if (!co_await lock_row(e, tg.tree, key, n.mode, n.wait, lo))
                        SQL_FAIL();
                    if (lo.k == txn::lock_outcome::kind::gone || lo.k == txn::lock_outcome::kind::skipped)
                    {
                        keep = false;
                        break;
                    }
                    if (lo.k == txn::lock_outcome::kind::changed)
                    {
                        newer = true;
                        std::vector<uint16_t> all(tg.table_columns.size());
                        for (size_t i = 0; i < all.size(); ++i)
                            all[i] = static_cast<uint16_t>(i);
                        std::vector<datum> vals(all.size());
                        const std::unique_ptr<bool[]> nb(new bool[all.size() + 1]);
                        if (!decode_row(tg.table_columns, lo.row, all, out.values, vals, std::span<bool>(nb.get(), all.size()), tg.missing.get()))
                        {
                            e.fail("XX001", "a stored row that does not decode");
                            SQL_FAIL();
                        }
                        for (size_t i = 0; i < tg.row_columns.size() && i < vals.size(); ++i)
                        {
                            out.cols[tg.row_columns[i]].values[o] = vals[i];
                            out.cols[tg.row_columns[i]].set_null(o, nb[i]);
                        }
                    }
                }
                if (!keep)
                    continue;
                out.rows = o + 1;
                if (newer && n.recheck)
                {
                    batch one;
                    one.reset(out.cols.size());
                    for (size_t c = 0; c < out.cols.size(); ++c)
                    {
                        one.cols[c].type = out.cols[c].type;
                        one.cols[c].values[0] = out.cols[c].values[o];
                        one.cols[c].set_null(0, out.cols[c].null(o));
                    }
                    one.rows = 1;
                    SQL_TRY_EVAL(run_program(*n.recheck, &one, 1, outer, e, rev));
                    const column& c = rev.regs[n.recheck->result];
                    if (c.null(0) || !c.values[0].b)
                        out.rows = o;
                }
                if (out.rows > o && ++kept == n.budget)
                {
                    co_yield &out;
                    fresh();
                }
            }
            if (out.rows)
                co_yield &out;
        }
        co_yield nullptr;
    }
}

}   // namespace socketley::sql::db::exec

namespace socketley::sql::db
{

bool stored_index_entry(const target_table& t, size_t x, std::string_view table_key, std::string_view row,
                        eval_context cx, std::shared_ptr<txn> tx, bool& takes, bool& unique, std::string& prefix,
                        std::string& key, std::string& entry, db_error& err,
                        std::vector<std::string>* gin_keys)
{
    return exec::stored_entry(t, x, table_key, row, std::move(cx), std::move(tx), takes, unique, prefix, key, entry, err,
                              gin_keys);
}

std::string stored_key_detail(const target_table& t, size_t x, std::string_view table_key, std::string_view row,
                              eval_context cx, std::shared_ptr<txn> tx, const std::string& tail)
{
    return exec::stored_detail(t, x, table_key, row, std::move(cx), std::move(tx), tail);
}

}   // namespace socketley::sql::db

namespace socketley::sql::db
{

struct point_write::scratch
{
    exec::env e;
    exec::table_row old, nw;
    std::vector<exec::table_row> rows;    // INSERT's rows, made before the first is written
    std::vector<exec::evaluator> sev, cev;
    exec::evaluator vev;
    arena out;
    std::function<void(point_step, db_error)> done;
};

point_write::point_write() = default;
point_write::~point_write() = default;

namespace
{

// A change of the key, an index's, a foreign or a referenced key's column reaches past the row.
std::vector<bool> reaching(const target_table& t)
{
    std::vector<bool> reach(t.columns.size(), false);
    const auto mark = [&](std::span<const uint16_t> cols) {
        for (const uint16_t c : cols)
            if (c < reach.size())
                reach[c] = true;
    };
    mark(t.key);
    for (const auto& ix : t.indexes)
        mark(ix.columns);
    for (const auto& fk : t.foreign_keys)
        mark(fk.columns);
    for (const auto& rf : t.referenced_by)
        mark(rf.key);
    return reach;
}

// What every point change leaves to the executor: triggers, RETURNING, ON CONFLICT, the table's checks (row security's
// among them), generated, ON UPDATE and expression columns, publication row filters, partial indexes.
bool plain_change(const modify_node& m)
{
    const target_table& t = m.table;
    if (!m.returning.empty() || m.on_conflict || m.copy || !m.before_row.empty() || !m.after_row.empty() ||
        !t.checks.empty() || !t.generated.empty() || !t.on_update.empty() || !t.row_filters.empty() || !t.exprs.empty())
        return false;
    return std::none_of(t.indexes.begin(), t.indexes.end(), [](const auto& ix) { return ix.where.has_value(); });
}

bool point_insert_of(const modify_node& m, point_write& w)
{
    const target_table& t = m.table;
    if (!plain_change(m) || !t.foreign_keys.empty() || m.children.size() != 1)
        return false;
    for (const auto& ix : t.indexes)
        if (ix.unique || !ix.gin.empty())
            return false;
    const node* n = m.children[0].get();
    if (n->kind == node_kind::project && n->children.size() == 1)
    {
        w.shape = static_cast<const project_node*>(n);
        for (const program& x : w.shape->exprs)
            if (x.volatile_)
                return false;
        n = n->children[0].get();
    }
    if (n->kind != node_kind::values)
        return false;
    w.values = static_cast<const values_node*>(n);
    const size_t given = w.shape ? w.shape->exprs.size() : w.values->out.size();
    if (w.values->rows.empty() || given < m.columns.size() || (t.key.empty() && w.values->rows.size() != 1))
        return false;
    for (const auto& row : w.values->rows)
        for (const program& x : row)
            if (x.volatile_)
                return false;
    for (size_t c = 0; c < t.columns.size(); ++c)
        if (c < m.defaults.size() && m.defaults[c] && m.defaults[c]->volatile_ &&
            std::find(m.columns.begin(), m.columns.end(), c) == m.columns.end())
            return false;
    w.insert = &m;
    w.table = t.tree;
    w.lock = table_mode::row_exclusive;
    return true;
}

}   // namespace

std::unique_ptr<point_write> point_write_of(const plan& p)
{
    if (!p.root || !p.subplans.empty() || !p.first.empty() || !p.after.empty() || !p.unpopulated.empty() || p.mysql ||
        p.writes_temp || !p.before_statement.empty() || !p.after_statement.empty() || !p.part_slots.empty())
        return nullptr;
    auto w = std::make_unique<point_write>();
    w->p = &p;
    const node* n = p.root.get();
    if (p.tag == "INSERT" && n->kind == node_kind::insert)
        return point_insert_of(static_cast<const modify_node&>(*n), *w) ? std::move(w) : nullptr;
    if (p.tag == "UPDATE" && n->kind == node_kind::update)
    {
        const auto& m = static_cast<const modify_node&>(*n);
        const target_table& t = m.table;
        if (!plain_change(m) || m.children.size() != 1 || m.children[0]->kind != node_kind::scan || m.set.empty() ||
            t.key.empty() || m.row_from.size() != t.columns.size())
            return nullptr;
        const auto& s = static_cast<const scan_node&>(*m.children[0]);
        if (s.tree != t.tree || !exec::point_of_scan(s, nullptr, w->read))
            return nullptr;
        const std::vector<bool> reach = reaching(t);
        for (const auto& [c, prog] : m.set)
            if (c >= reach.size() || reach[c] || prog.volatile_)
                return nullptr;
        w->child_columns = s.columns;
        w->update = &m;
        w->mode = exec::update_mode(t, m.set);
        w->lock = table_mode::row_exclusive;
        w->table = t.tree;
        return w;
    }
    if (p.tag != "SELECT")
        return nullptr;
    const project_node* proj = nullptr;
    if (n->kind == node_kind::project && n->children.size() == 1)
    {
        proj = static_cast<const project_node*>(n);
        n = n->children[0].get();
    }
    if (n->kind != node_kind::lock_rows || n->children.size() != 1 || n->children[0]->kind != node_kind::scan)
        return nullptr;
    const auto& lk = static_cast<const lock_rows_node&>(*n);
    const auto& s = static_cast<const scan_node&>(*n->children[0]);
    if (lk.targets.size() != 1 || lk.targets[0].tree != s.tree || lk.wait != lock_wait::block ||
        !exec::point_of_scan(s, proj, w->read) || lk.targets[0].key_types.size() != w->read.key_types.size())
        return nullptr;
    // The executor locks by the key's plain values: a descending key column or another type names another key.
    for (size_t i = 0; i < w->read.key_types.size(); ++i)
        if (w->read.key_desc[i] || lk.targets[0].key_types[i].oid != w->read.key_types[i].oid)
            return nullptr;
    w->mode = lk.mode;
    w->lock = table_mode::row_share;
    w->table = s.tree;
    return w;
}

namespace
{

// The env as the statement's driver sets it for one run; `done` kept where a later turn finds it.
exec::env& point_env(point_write& w, const std::shared_ptr<txn>& tx, std::span<const std::pair<datum, bool>> params,
                     const eval_context& cx, std::function<void(point_step, db_error)> done)
{
    point_write::scratch& s = *w.s;
    exec::env& e = s.e;
    e.p = w.p;
    e.t = tx;
    s.out.clear();
    e.cx = cx;
    e.cx.out = &s.out;
    e.err = {};
    e.params.clear();
    for (const auto& [d, null] : params)
    {
        e.params.values.push_back(d);
        e.params.nulls.push_back(null);
    }
    e.param_types = w.p->params;
    s.done = std::move(done);
    return e;
}

// The env lets the transaction go before `done`, which may run this statement again at once.
void point_end(point_write& w, point_step st, db_error err)
{
    point_write::scratch& s = *w.s;
    s.e.t.reset();
    auto d = std::move(s.done);
    if (st == point_step::row)
        ++exec::g_point_statements;
    d(st, std::move(err));
}

db_error eval_error(const exec::env& e, const char* what)
{
    return e.failed() ? e.err : db_error{"XX000", what};
}

// INSERT's rows from `i` on, each written as write_change writes a new row whose table has no foreign or unique keys.
void insert_from(point_write& w, std::weak_ptr<txn> wt, size_t i)
{
    point_write::scratch& s = *w.s;
    const target_table& tt = w.insert->table;
    const auto tx = wt.lock();
    if (!tx)
        return point_end(w, point_step::error, db_error{"57P01", "the transaction ended"});
    if (i == s.rows.size())
        return point_end(w, point_step::row, {});
    exec::table_row& nr = s.rows[i];
    tx->changed();
    const bool feed = tx->captures();
    std::string nrow = exec::encode_table_row(tt, nr);
    std::string kept = feed ? nrow : std::string();
    tx->insert(tt.tree, nr.key, std::move(nrow),
               [&w, wt, i, kept = std::move(kept), feed](db_error err) {
        point_write::scratch& s = *w.s;
        const target_table& tt = w.insert->table;
        exec::table_row& nr = s.rows[i];
        const auto tx = wt.lock();
        if (!tx)
            return point_end(w, point_step::error, db_error{"57P01", "the transaction ended"});
        if (err)
        {
            if (err.sqlstate == "23505")
            {
                err.message = "duplicate key value violates unique constraint \"" + exec::pkey_name(tt) + "\"";
                err.detail = exec::key_detail(tt, tt.key, nr, s.e.cx.tz, "already exists.");
            }
            return point_end(w, point_step::error, std::move(err));
        }
        if (feed)
            tx->capture(tt.tree, 'c', nr.key, std::string(), kept);
        std::unique_ptr<bool[]> nn;
        std::string nk, ne;
        for (const auto& ix : tt.indexes)
        {
            index_entry(ix, tt.columns, nr.v, exec::nulls_of(nr, nn), tt.key, nr.key, nk, ne);
            if (db_error e = tx->put(ix.tree, nk, ne))
                return point_end(w, point_step::error, std::move(e));
        }
        ++w.count;
        insert_from(w, wt, i + 1);
    }, false, tt.key.empty() && tt.rowid_state != 0);
}

void run_point_insert(point_write& w, txn& t, std::span<const std::pair<datum, bool>> params, eval_context cx,
                      std::function<void(point_step, db_error)> done)
{
    const modify_node& m = *w.insert;
    const target_table& tt = m.table;
    point_write::scratch& s = *w.s;
    exec::env& e = point_env(w, t.shared_from_this(), params, cx, std::move(done));
    // Every row made and checked before the first is written, so a wait before then leaves the executor nothing done.
    const auto& vrows = w.values->rows;
    s.rows.resize(vrows.size());
    std::vector<bool> given(tt.columns.size(), false);
    for (const uint16_t c : m.columns)
        given[c] = true;
    const size_t width = w.values->out.size();
    batch b;
    for (size_t r = 0; r < vrows.size(); ++r)
    {
        b.reset(width);
        for (size_t c = 0; c < width; ++c)
        {
            datum d{};
            bool null = false;
            b.cols[c].type = w.values->out[c];
            if (exec::run_scalar(vrows[r][c], nullptr, e, s.vev, d, null) != exec::eval_status::ok)
                return point_end(w, point_step::error, eval_error(e, "a VALUES row did not evaluate"));
            b.cols[c].set_null(0, null);
            if (!null)
                exec::copy_value(b.cols[c].type, d, b.values, b.cols[c].values[0]);
        }
        b.rows = 1;
        exec::table_row& nr = s.rows[r];
        nr.reset(tt.columns.size());
        for (size_t i = 0; i < m.columns.size(); ++i)
        {
            const uint16_t c = m.columns[i];
            const column* v = &b.cols[i];
            if (w.shape)
            {
                s.sev.resize(w.shape->exprs.size());
                const program& x = w.shape->exprs[i];
                if (exec::run_program(x, &b, 1, nullptr, e, s.sev[i]) != exec::eval_status::ok)
                    return point_end(w, point_step::error, eval_error(e, "a VALUES row did not evaluate"));
                v = &s.sev[i].regs[x.result];
            }
            nr.null[c] = v->null(0);
            if (!nr.null[c])
                exec::copy_value(tt.columns[c], v->values[0], nr.a, nr.v[c]);
        }
        for (size_t c = 0; c < tt.columns.size(); ++c)
            if (!given[c] && c < m.defaults.size() && m.defaults[c])
            {
                datum d{};
                bool null = false;
                if (exec::run_scalar(*m.defaults[c], nullptr, e, s.vev, d, null) != exec::eval_status::ok)
                    return point_end(w, point_step::error, eval_error(e, "a default did not evaluate"));
                nr.null[c] = null;
                if (!null)
                    exec::copy_value(tt.columns[c], d, nr.a, nr.v[c]);
            }
        if (exec::check_row(tt, nr, e, s.cev) != exec::eval_status::ok)
            return point_end(w, point_step::error, eval_error(e, "a row check did not evaluate"));
        for (const uint16_t c : tt.key)
            if (nr.null[c])
            {
                exec::not_null_violation(tt, nr, c, e);
                return point_end(w, point_step::error, e.err);
            }
        if (!tt.key.empty())
            nr.key = exec::table_key_of(tt, nr);
    }
    if (tt.key.empty())
    {
        // A table without a primary key: the one row's id from the session, which may first reserve a block of them.
        int64_t id = 0;
        db_error err;
        switch (cx.host ? cx.host->next_row_id(tt.rowid_state, id, err, [] {}) : session_host::answer::wait)
        {
        case session_host::answer::ok: break;
        case session_host::answer::wait: return point_end(w, point_step::wait, {});
        case session_host::answer::error: return point_end(w, point_step::error, std::move(err));
        }
        datum d{};
        d.i64 = id;
        const type_ref i8{types::int8, -1};
        s.rows[0].key = exec::key_of(std::span<const type_ref>(&i8, 1), std::span<const datum>(&d, 1), {});
    }
    w.count = 0;
    insert_from(w, t.weak_from_this(), 0);
}

}   // namespace

void run_point_write(point_write& w, txn& t, std::span<const std::pair<datum, bool>> params, eval_context cx,
                     std::function<void(point_step, db_error)> done)
{
    if (!w.s)
        w.s = std::make_unique<point_write::scratch>();
    // A transaction whose writes wait for the store to catch up waits in the executor.
    if (t.held_back())
        return done(point_step::wait, {});
    if (w.insert)
        return run_point_insert(w, t, params, cx, std::move(done));
    const point_read& r = w.read;
    const size_t nk = r.key_types.size();
    datum kv[point_key_columns];
    bool kn[point_key_columns]{};
    for (size_t i = 0; i < nk; ++i)
    {
        // A NULL key column names no row, as the executor's range does.
        const uint32_t at = r.key_params[i];
        if (at >= params.size() || params[at].second)
            return done(point_step::none, {});
        kv[i] = params[at].first;
    }
    std::string key, row;
    encode_key(r.key_types, std::span<const datum>(kv, nk), std::span<const bool>(kn, nk),
               std::span<const bool>(r.key_desc, nk), key);
    // As the executor: the row its snapshot holds, then its lock, which may find a newer one.
    switch (t.get(r.tree, key, row, [] {}))
    {
    case step::wait: return done(point_step::wait, {});
    case step::end: return done(point_step::none, {});
    case step::error:
        return done(point_step::error,
                    t.read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : t.read_error());
    case step::row: break;
    }
    // The executor waits for a lock another holds, and tests a newer row against WHERE again: both are its to do.
    exec::env& e0 = point_env(w, t.shared_from_this(), params, cx, std::move(done));
    e0.t.reset();
    std::weak_ptr<txn> wt = t.weak_from_this();
    t.lock_row(r.tree, key, w.mode, lock_wait::skip, [&w, wt, key](txn::lock_outcome lo) {
        point_write::scratch& s = *w.s;
        const auto tx = wt.lock();
        if (!tx)
            return point_end(w, point_step::error, db_error{"57P01", "the transaction ended"});
        switch (lo.k)
        {
        case txn::lock_outcome::kind::ok: break;
        case txn::lock_outcome::kind::gone: return point_end(w, point_step::none, {});
        case txn::lock_outcome::kind::error: return point_end(w, point_step::error, std::move(lo.err));
        case txn::lock_outcome::kind::changed:
        case txn::lock_outcome::kind::skipped: return point_end(w, point_step::wait, {});
        }
        const point_read& r = w.read;
        w.count = 1;
        if (!w.update)
        {
            socketley::small_vector<datum, 32> vals(r.stored.size());
            socketley::small_vector<bool, 32> nulls(r.stored.size());
            if (!decode_row(r.table_columns, lo.row, r.stored, s.out, std::span<datum>(vals.data(), vals.size()),
                            std::span<bool>(nulls.data(), nulls.size()), r.missing.get()))
                return point_end(w, point_step::error, db_error{"XX001", "a stored row that does not decode"});
            w.text.resize(r.pick.size());
            w.null.assign(r.pick.size(), false);
            for (size_t i = 0; i < r.pick.size(); ++i)
            {
                w.null[i] = nulls[r.pick[i]];
                w.text[i].clear();
                if (!w.null[i])
                    to_text(r.types[i], vals[r.pick[i]], w.text[i], s.e.cx.tz);
            }
            return point_end(w, point_step::row, {});
        }
        const modify_node& m = *w.update;
        const target_table& tt = m.table;
        if (!exec::decode_all(tt, lo.row, s.old))
            return point_end(w, point_step::error, db_error{"XX001", "a stored row that does not decode"});
        exec::env& e = s.e;
        e.t = tx;
        // The SET over the child's row as the scan gives it, the old row's columns in its order.
        batch b;
        b.reset(w.child_columns.size());
        for (size_t c = 0; c < w.child_columns.size(); ++c)
        {
            b.cols[c].type = m.children[0]->out[c];
            b.cols[c].values[0] = s.old.v[w.child_columns[c]];
            b.cols[c].set_null(0, s.old.null[w.child_columns[c]]);
        }
        b.rows = 1;
        s.nw.copy_from(tt, s.old);
        s.sev.resize(m.set.size());
        for (size_t k = 0; k < m.set.size(); ++k)
        {
            const program& prog = m.set[k].second;
            if (exec::run_program(prog, &b, 1, nullptr, e, s.sev[k]) != exec::eval_status::ok)
                return point_end(w, point_step::error, eval_error(e, "a SET value did not evaluate"));
            const column& v = s.sev[k].regs[prog.result];
            const uint16_t col = m.set[k].first;
            s.nw.null[col] = v.null(0);
            if (!v.null(0))
                exec::copy_value(tt.columns[col], v.values[0], s.nw.a, s.nw.v[col]);
        }
        if (exec::check_row(tt, s.nw, e, s.cev) != exec::eval_status::ok)
            return point_end(w, point_step::error, eval_error(e, "a row check did not evaluate"));
        s.nw.key = key;
        // What write_change does for a row whose indexes, keys and references stay: the row put, and its capture.
        tx->changed();
        const bool feed = tx->captures();
        std::string nrow = exec::encode_table_row(tt, s.nw);
        if (db_error err = tx->put(tt.tree, key, feed ? nrow : std::move(nrow)))
            return point_end(w, point_step::error, std::move(err));
        if (feed)
            tx->capture(tt.tree, 'u', key,
                        tt.full_identity || tx->keeps_before() ? exec::encode_table_row(tt, s.old) : std::string(), nrow);
        point_end(w, point_step::row, {});
    });
}

}   // namespace socketley::sql::db
