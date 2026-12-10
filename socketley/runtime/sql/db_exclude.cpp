#include "db_exclude.h"

#include <algorithm>
#include <numeric>
#include <set>

#include "db_gist.h"
#include "db_gist_tree.h"
#include "db_keys.h"
#include "db_txn.h"

namespace socketley::sql::db
{

namespace
{

// The first byte of the lock keys, past the composite keys' and every part's.
constexpr char lock_mark = static_cast<char>(0xFE);

// The `=` parts' items, one after another.
std::string equal_prefix(const exclusion_spec& x, std::span<const datum> parts)
{
    std::string s, k;
    for (const uint8_t p : x.equal)
    {
        gist::scalar_key(p, x.types[p].oid, parts[p], k);
        s += k;
    }
    return s;
}

bool table_key_of(std::string_view row, std::string_view& table_key, std::string_view& values)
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

struct check_state
{
    std::shared_ptr<txn> t;
    tree_id index{0};
    std::shared_ptr<const exclusion_spec> x;
    std::string values;
    std::vector<std::string> self;
    const zone* tz{nullptr};
    uint64_t session{0};
    std::function<void(db_error, std::string)> done;
    std::string at, entry;   // a deferred check's: the row's entry as it was made

    arena a;
    std::vector<datum> mine;
    std::vector<uint16_t> all;
    std::vector<gist::exclusion_lock> locks;
    size_t lock_at{0};
    std::vector<std::pair<std::string, std::string>> ranges;
    size_t range_at{0};
    std::unique_ptr<txn_cursor> cur;
    std::set<std::string, std::less<>> seen;
};

void scan(std::shared_ptr<check_state> s);

// Whether every operator holds between the candidate's values and the row's.
bool conflicts(check_state& s, std::string_view theirs, db_error& err)
{
    const exclusion_spec& x = *s.x;
    const size_t n = x.types.size();
    arena a;
    std::vector<datum> v(n);
    std::unique_ptr<bool[]> nulls(new bool[n]());
    if (!decode_row(x.types, theirs, s.all, a, v, std::span<bool>(nulls.get(), n)))
    {
        err = db_error{"XX001", "an index entry that does not decode"};
        return false;
    }
    for (size_t k = 0; k < n; ++k)
    {
        if (nulls[k])
            return false;
        eval_context cx{&a, s.tz, 0, s.session};
        cx.types = x.args[k];
        const datum args[2] = {v[k], s.mine[k]};
        if (!x.fns[k])
        {
            const auto lua = gist_tree::class_of(x.types[k].oid);
            bool holds = false;
            if (!lua)
                err = db_error{"XX000", "the GiST class in Lua of exclusion constraint \"" + x.name + "\" is gone"};
            if (!lua || !lua->holds(x.ops[k], args[0], args[1], holds, err) || !holds)
                return false;
            continue;
        }
        const bool no[2] = {false, false};
        datum out{};
        bool null = false;
        if (!x.fns[k]->fn(cx, std::span<const datum>(args, 2), std::span<const bool>(no, 2), out, null, err))
            return false;
        if (null || !out.b)
            return false;
    }
    return true;
}

void scan(std::shared_ptr<check_state> s)
{
    for (; s->range_at < s->ranges.size(); ++s->range_at, s->cur.reset())
    {
        const auto& [from, stop] = s->ranges[s->range_at];
        if (!s->cur)
            s->cur = s->t->scan_newest(s->index, from, stop);
        for (;;)
        {
            std::string_view k, row;
            const step st = s->cur->next(k, row);
            if (st == step::wait)
            {
                s->cur->when_ready([s] { scan(s); });
                return;
            }
            if (st == step::error)
            {
                const db_error& re = s->t->read_error();
                return s->done(re.sqlstate.empty() ? db_error{"XX000", "a read failed"} : re, {});
            }
            if (st == step::end || k >= std::string_view(stop))
                break;
            std::string_view table_key, values;
            if (!table_key_of(row, table_key, values))
                return s->done(db_error{"XX001", "an index entry that does not decode"}, {});
            if (std::find(s->self.begin(), s->self.end(), table_key) != s->self.end() ||
                !s->seen.emplace(table_key).second)
                continue;
            db_error err;
            if (conflicts(*s, values, err))
                return s->done(db_error{"23P01", "conflicting key value violates exclusion constraint"},
                               std::string(values));
            if (!err.sqlstate.empty())
                return s->done(err, {});
        }
    }
    s->done({}, {});
}

void lock(std::shared_ptr<check_state> s)
{
    if (s->lock_at == s->locks.size())
        return scan(s);
    const gist::exclusion_lock& l = s->locks[s->lock_at++];
    s->t->lock_key(s->index, l.key, l.exclusive ? row_mode::update : row_mode::key_share, [s](db_error e) {
        if (!e.sqlstate.empty())
            return s->done(std::move(e), {});
        lock(s);
    });
}

// A deferred check's row: still under its entry with the same values, else another change has checked it.
void verify(std::shared_ptr<check_state> s)
{
    if (!s->cur)
        s->cur = s->t->scan_newest(s->index, s->at, s->at + '\0');
    std::string_view k, row;
    const step st = s->cur->next(k, row);
    if (st == step::wait)
    {
        s->cur->when_ready([s] { verify(s); });
        return;
    }
    if (st == step::error)
    {
        const db_error& re = s->t->read_error();
        return s->done(re.sqlstate.empty() ? db_error{"XX000", "a read failed"} : re, {});
    }
    const bool stands = st == step::row && k == s->at && row == s->entry;
    s->cur.reset();
    if (!stands)
        return s->done({}, {});
    lock(s);
}

// A class in Lua: its writers check one after another under one lock of the index, each walking the tree's newest
// state down the keys the operator's strategy keeps; a deferred check first finds the row's own entry, as verify does.
void lua_check(std::shared_ptr<check_state> s)
{
    s->t->lock_key(s->index, std::string(1, lock_mark) + 'L', row_mode::update, [s](db_error e) {
        if (!e.sqlstate.empty())
            return s->done(std::move(e), {});
        const auto lua = gist_tree::class_of(s->x->types[0].oid);
        if (!lua)
            return s->done(db_error{"XX000", "the GiST class in Lua of exclusion constraint \"" + s->x->name + "\" is gone"}, {});
        const std::string mine(s->mine[0].s.view());
        auto other = std::make_shared<std::string>();
        auto conflict = [s, lua, mine, other] {
            const int16_t strategy = lua->strategy(s->x->ops[0], false);
            gist_tree::walk(
                s->t, s->index,
                [s, lua, strategy](const std::string& key, db_error& err) {
                    bool keep = true;
                    if (strategy && !lua->consistent(gist_tree::value_of(key), s->mine[0], strategy, false, keep, err))
                        return false;
                    return keep;
                },
                [s, other](std::string_view tk, std::string_view value, db_error& err) {
                    if (std::find(s->self.begin(), s->self.end(), tk) != s->self.end() || !s->seen.emplace(tk).second)
                        return true;
                    const datum v = gist_tree::value_of(value);
                    const bool no = false;
                    std::string row;
                    encode_row(s->x->types, std::span<const datum>(&v, 1), std::span<const bool>(&no, 1), row);
                    if (!conflicts(*s, row, err))
                        return err.sqlstate.empty();
                    *other = std::move(row);
                    return false;
                },
                [s, other](db_error e) {
                    if (!e.sqlstate.empty())
                        return s->done(std::move(e), {});
                    if (!other->empty())
                        return s->done(db_error{"23P01", "conflicting key value violates exclusion constraint"}, *other);
                    s->done({}, {});
                });
        };
        if (s->at.empty())
            return conflict();
        auto found = std::make_shared<bool>(false);
        gist_tree::walk(
            s->t, s->index,
            [lua, mine](const std::string& key, db_error& err) {
                arena a;
                datum u{};
                bool same = false;
                return lua->union_(gist_tree::value_of(key), gist_tree::value_of(mine), a, u, err) &&
                       lua->same(gist_tree::value_of(key), u, same, err) && same;
            },
            [s, mine, found](std::string_view tk, std::string_view value, db_error&) {
                *found = !s->self.empty() && tk == s->self[0] && value == mine;
                return !*found;
            },
            [s, found, conflict](db_error e) {
                if (!e.sqlstate.empty())
                    return s->done(std::move(e), {});
                if (!*found)
                    return s->done({}, {});
                conflict();
            });
    });
}

}   // namespace

void exclusion_item(const exclusion_spec& x, std::span<const datum> parts, std::string& out)
{
    out.clear();
    if (x.equal.empty())
        return;
    out += exclusion_composite;
    out += equal_prefix(x, parts);
    if (x.grid >= 0)
    {
        std::vector<std::string> items;
        const auto g = static_cast<size_t>(x.grid);
        gin::value_items(x.cls[g], static_cast<uint8_t>(g), x.types[g].oid, parts[g], items);
        if (!items.empty())
            out += items.front();
    }
}

void exclusion_values(const exclusion_spec& x, std::span<const datum> parts, std::span<const bool> nulls, std::string& out)
{
    encode_row(x.types, parts, nulls, out);
}

void exclusion_check(std::shared_ptr<txn> t, tree_id index, std::shared_ptr<const exclusion_spec> x, std::string values,
                     std::vector<std::string> self, const zone* tz, uint64_t session,
                     std::function<void(db_error, std::string)> done, std::string at, std::string entry)
{
    auto s = std::make_shared<check_state>();
    s->at = std::move(at);
    s->entry = std::move(entry);
    s->t = std::move(t);
    s->index = index;
    s->x = std::move(x);
    s->values = std::move(values);
    s->self = std::move(self);
    s->tz = tz;
    s->session = session;
    s->done = std::move(done);
    const exclusion_spec& spec = *s->x;
    const size_t n = spec.types.size();
    s->mine.resize(n);
    s->all.resize(n);
    std::iota(s->all.begin(), s->all.end(), uint16_t{0});
    std::unique_ptr<bool[]> nulls(new bool[n]());
    if (!decode_row(spec.types, s->values, s->all, s->a, s->mine, std::span<bool>(nulls.get(), n)))
        return s->done(db_error{"XX001", "an index entry that does not decode"}, {});
    // A NULL in any part conflicts with nothing, as in Postgres.
    for (size_t k = 0; k < n; ++k)
        if (nulls[k])
            return s->done({}, {});
    if (spec.cls.size() == 1 && spec.cls[0] == gin::opclass::lua_ops)
        return lua_check(s);
    const std::string eq = equal_prefix(spec, s->mine);
    std::string head(1, lock_mark);
    head += eq;
    if (spec.grid >= 0)
    {
        const auto g = static_cast<size_t>(spec.grid);
        head += static_cast<char>(g);
        gist::exclusion_locks(spec.cls[g], spec.types[g].oid, s->mine[g], head, s->locks);
        gin::search q;
        gist::query(spec.cls[g], static_cast<uint8_t>(g), spec.ops[g], spec.types[g].oid, s->mine[g], q);
        if (q.k == gin::search::kind::nothing)
            return s->done({}, {});
        // Behind the `=` parts' items where there are any: the composite keys.
        const std::string lead = eq.empty() ? std::string() : exclusion_composite + eq;
        if (q.k == gin::search::kind::everything)
        {
            const std::string p(1, static_cast<char>(g));
            s->ranges.emplace_back(lead + p, lead + keys::prefix_end(p));
        }
        else
            for (size_t i = 0; i < q.keys.size(); ++i)
                s->ranges.emplace_back(lead + q.keys[i],
                                       lead + (i < q.ends.size() ? q.ends[i] : keys::prefix_end(q.keys[i])));
    }
    else
    {
        s->locks.push_back({head, true});
        const std::string lead = exclusion_composite + eq;
        s->ranges.emplace_back(lead, keys::prefix_end(lead));
    }
    std::sort(s->ranges.begin(), s->ranges.end());
    if (!s->at.empty())
        return verify(s);
    lock(s);
}

std::string exclusion_text(const exclusion_spec& x, std::string_view values, const zone* tz)
{
    const size_t n = x.types.size();
    arena a;
    std::vector<datum> v(n);
    std::vector<uint16_t> all(n);
    std::iota(all.begin(), all.end(), uint16_t{0});
    std::unique_ptr<bool[]> nulls(new bool[n]());
    if (!decode_row(x.types, values, all, a, v, std::span<bool>(nulls.get(), n)))
        return "?";
    std::string out;
    for (size_t k = 0; k < n; ++k)
    {
        if (k)
            out += ", ";
        if (nulls[k])
            out += "null";
        else
        {
            std::string one;
            to_text(type_ref{x.types[k].oid, -1}, v[k], one, tz);
            out += one;
        }
    }
    return out;
}

}   // namespace socketley::sql::db
