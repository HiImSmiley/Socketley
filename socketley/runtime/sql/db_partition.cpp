#include "db_partition.h"

#include <algorithm>
#include <functional>
#include <cctype>
#include <cstring>
#include <limits>

#include "../../shared/sql/pg_hash.h"
#include "db_collation.h"
#include "db_pgcatalog.h"

namespace socketley::sql::db
{

std::string part_type(type_ref t)
{
    return t.oid < first_user_oid ? format_type(t.oid, t.typmod) : std::string("text");
}

namespace
{

constexpr char tag_min = 0, tag_value = 1, tag_max = 2;

// A bound value in the text Postgres' get_const_expr writes without a type label: a number that is not negative and
// a boolean as they are, anything else quoted.
std::string const_text(type_ref t, const std::string& v)
{
    const bool number = t.oid == types::int2 || t.oid == types::int4 || t.oid == types::int8 ||
                        t.oid == types::numeric || t.oid == types::float4 || t.oid == types::float8 ||
                        t.oid == types::oid;
    if ((number && !v.empty() && v[0] != '-') || t.oid == types::bool_)
        return t.oid == types::bool_ ? (v == "t" ? "true" : "false") : v;
    std::string out = "'";
    for (const char c : v)
        out += c == '\'' ? std::string("''") : std::string(1, c);
    return out + "'";
}

std::string value_text(type_ref t, const partition_bound::value& v)
{
    if (v.inf)
        return v.inf < 0 ? "MINVALUE" : "MAXVALUE";
    return v.text ? const_text(t, *v.text) : "NULL";
}

const column_desc* column_at(const relation_desc& r, int16_t attnum)
{
    for (const column_desc& c : r.columns)
        if (c.attnum == attnum)
            return &c;
    return nullptr;
}

// The key's parts' types as their column or expression has them, each in its own collation.
std::vector<type_ref> own_types(const relation_desc& r)
{
    std::vector<type_ref> out;
    size_t e = 0;
    for (const int16_t a : r.partitioning->columns)
    {
        const column_desc* c = a ? column_at(r, a) : nullptr;
        out.push_back(c ? c->type : !a && e < r.partitioning->expr_types.size() ? r.partitioning->expr_types[e++] : type_ref{});
    }
    return out;
}

std::vector<type_ref> key_types(const relation_desc& r)
{
    std::vector<type_ref> out = own_types(r);
    const std::vector<uint32_t>& colls = r.partitioning->collations;
    for (size_t i = 0; i < out.size(); ++i)
        out[i].coll = collatable(out[i].oid) && i < colls.size() ? colls[i] : 0;
    return out;
}

// The key's parts as SQL over the table's columns: a column's quoted name, an expression as ruleutils prints it.
std::vector<std::string> key_sql(const relation_desc& r)
{
    std::vector<std::string> out;
    size_t e = 0;
    for (const int16_t a : r.partitioning->columns)
    {
        const column_desc* c = a ? column_at(r, a) : nullptr;
        out.push_back(c ? quote_identifier(c->name)
                        : !a && e < r.partitioning->exprs.size() ? r.partitioning->exprs[e++]
                                                                 : std::string("NULL"));
    }
    return out;
}

std::string range_key(std::span<const type_ref> types, const std::vector<partition_bound::value>& v, const zone* tz)
{
    std::string k;
    for (size_t i = 0; i < v.size() && i < types.size(); ++i)
        k += range_part_key(types[i], v[i], tz);
    return k;
}

// A list value's key; NULL has none.
std::string list_key(type_ref t, const partition_bound::value& v, const zone* tz)
{
    std::string k;
    if (!v.text)
        return k;
    arena a;
    datum d{};
    db_error e;
    if (from_text(t, *v.text, a, d, e, tz))
    {
        const bool no = false;
        encode_key(std::span<const type_ref>(&t, 1), std::span<const datum>(&d, 1), std::span<const bool>(&no, 1), {},
                   k);
    }
    return k;
}

}   // namespace

std::string range_part_key(type_ref t, const partition_bound::value& v, const zone* tz)
{
    if (v.inf)
        return std::string(1, v.inf < 0 ? tag_min : tag_max);
    std::string k(1, tag_value);
    if (!v.text)
        return k;
    arena a;
    datum d{};
    db_error e;
    if (from_text(t, *v.text, a, d, e, tz))
    {
        const bool no = false;
        encode_key(std::span<const type_ref>(&t, 1), std::span<const datum>(&d, 1), std::span<const bool>(&no, 1), {},
                   k);
    }
    return k;
}

void row_part_key(type_ref t, const datum& d, std::string& out)
{
    out += tag_value;
    const bool no = false;
    encode_key(std::span<const type_ref>(&t, 1), std::span<const datum>(&d, 1), std::span<const bool>(&no, 1), {},
               out);
}

bool hashable_for_partitions(type_ref t)
{
    switch (t.oid)
    {
    case types::bool_: case types::int2: case types::int4: case types::int8: case types::oid: case types::date:
    case types::time: case types::timestamp: case types::timestamptz: case types::text: case types::varchar:
    case types::bpchar: case types::bytea: case types::name: case types::uuid: case types::float4:
    case types::float8:
        return true;
    default:
        return false;
    }
}

bool partition_hash(type_ref t, const datum& d, uint64_t& out)
{
    namespace pg = socketley::sql::pg;
    const uint64_t seed = pg::hash_partition_seed;
    // hashtextextended under a nondeterministic collation: its sort key with the NUL ending it, so equals hash alike.
    if (const collator* c = collatable(t.oid) && t.coll ? collator_of(t.coll) : nullptr; c && !c->deterministic)
    {
        std::string_view v = d.s.view();
        if (t.oid == types::bpchar)
            while (!v.empty() && v.back() == ' ')
                v.remove_suffix(1);
        std::string k;
        c->key(v, k);
        k.push_back('\0');
        out = pg::hash_bytes_extended(k, seed);
        return true;
    }
    switch (t.oid)
    {
    // hashcharextended, hashint2extended, hashint4extended, hashoidextended: the value as a 32-bit word.
    case types::bool_: out = pg::hash_uint32_extended(d.b ? 1u : 0u, seed); return true;
    case types::int2: out = pg::hashint2extended(d.i16, seed); return true;
    case types::int4: case types::date: out = pg::hashint4extended(d.i32, seed); return true;
    case types::oid: out = pg::hash_uint32_extended(static_cast<uint32_t>(d.i32), seed); return true;
    case types::int8: case types::time: case types::timestamp: case types::timestamptz:
        out = pg::hashint8extended(d.i64, seed);
        return true;
    case types::text: case types::varchar: case types::bytea: case types::name:
        out = pg::hash_bytes_extended(d.s.view(), seed);
        return true;
    case types::bpchar: out = pg::hashbpcharextended(d.s.view(), seed); return true;
    case types::uuid:
        out = pg::hash_bytes_extended(std::string_view(reinterpret_cast<const char*>(d.uuid), 16), seed);
        return true;
    case types::float4: case types::float8:
    {
        // hashfloat8extended: zero (either sign) hashes to the seed, every NaN as the one NaN.
        double v = t.oid == types::float4 ? static_cast<double>(d.f32) : d.f64;
        if (v == 0.0)
        {
            out = seed;
            return true;
        }
        if (v != v)
            v = std::numeric_limits<double>::quiet_NaN();
        char b[8];
        std::memcpy(b, &v, 8);
        out = pg::hash_bytes_extended(std::string_view(b, 8), seed);
        return true;
    }
    default:
        return false;
    }
}

std::string bound_text(const relation_desc& parent, const partition_bound& b)
{
    using K = partition_bound::kind;
    const std::vector<type_ref> ts = parent.partitioning ? key_types(parent) : std::vector<type_ref>{};
    const auto list = [&](const std::vector<partition_bound::value>& v, bool same_type) {
        std::string s;
        for (size_t i = 0; i < v.size(); ++i)
            s += (i ? ", " : "") + value_text(same_type ? (ts.empty() ? type_ref{} : ts[0]) : (i < ts.size() ? ts[i] : type_ref{}), v[i]);
        return s;
    };
    switch (b.k)
    {
    case K::default_: return "DEFAULT";
    case K::list: return "FOR VALUES IN (" + list(b.in, true) + ")";
    case K::range: return "FOR VALUES FROM (" + list(b.from, false) + ") TO (" + list(b.to, false) + ")";
    case K::hash:
        return "FOR VALUES WITH (modulus " + std::to_string(b.modulus) + ", remainder " + std::to_string(b.remainder) +
               ")";
    case K::none: break;
    }
    return {};
}

std::string partition_key_text(const relation_desc& parent)
{
    if (!parent.partitioning)
        return {};
    const char s = parent.partitioning->strategy;
    std::string out = s == 'l' ? "LIST (" : s == 'h' ? "HASH (" : "RANGE (";
    const std::vector<std::string> parts = key_sql(parent);
    const std::vector<type_ref> keyed = key_types(parent), own = own_types(parent);
    for (size_t i = 0; i < parts.size(); ++i)
    {
        // An expression as pg_get_partkeydef prints it: a call as it is, anything else in parentheses of its own.
        std::string_view x = parts[i];
        size_t n = 0;
        while (n < x.size() && (std::isalnum(static_cast<unsigned char>(x[n])) || x[n] == '_' || x[n] == '.'))
            ++n;
        const bool call = n > 0 && n < x.size() && x[n] == '(' && x.back() == ')';
        out += (i ? ", " : "") + (parent.partitioning->columns[i] || call ? parts[i] : "(" + parts[i] + ")");
        if (keyed[i].coll != own[i].coll)
            out += collate_clause(keyed[i].coll);
    }
    return out + ")";
}

namespace
{

// A bound value as ruleutils' get_const_expr prints a Const of the key's type.
std::string pg_const(type_ref t, const std::string& v)
{
    std::string quoted = "'";
    for (const char c : v)
        quoted += c == '\'' ? std::string("''") : std::string(1, c);
    quoted += "'";
    const std::string label = "::" + format_type(t.oid, t.typmod);
    switch (t.oid)
    {
    case types::int4: return !v.empty() && v[0] != '-' ? v : quoted + label;
    case types::bool_: return v == "t" ? "true" : "false";
    case types::numeric:
        return !v.empty() && v[0] >= '0' && v[0] <= '9' && v.find_first_of("eE.") != std::string::npos && t.typmod < 0
                   ? v
                   : quoted + label;
    default: return quoted + label;
    }
}

// One partition's own quals (get_qual_for_list/range/hash), each an element of the implicit AND.
std::vector<std::string> own_quals(const catalog_view& cat, const relation_desc& parent, const partition_bound& b, oid self,
                                   bool for_default = false)
{
    using K = partition_bound::kind;
    const partition_key& key = *parent.partitioning;
    const std::vector<type_ref> ts = key_types(parent);
    const std::vector<std::string> cols = key_sql(parent);
    // A part compared in a collation other than its own is relabeled to its opclass's type, as Postgres prints it.
    std::vector<std::string> cmp = cols;
    {
        const std::vector<type_ref> own = own_types(parent);
        for (size_t i = 0; i < cmp.size() && i < own.size(); ++i)
            if (own[i].coll != ts[i].coll)
                cmp[i] = "(" + cols[i] + ")::" +
                         (ts[i].oid == types::varchar ? std::string("text") : format_type(ts[i].oid, -1));
    }
    const auto value = [&](size_t i, const std::string& v) { return pg_const(ts[i], v) + collate_clause(ts[i].coll); };
    const auto ands = [](const std::vector<std::string>& v) {
        if (v.size() == 1)
            return v[0];
        std::string s;
        for (size_t i = 0; i < v.size(); ++i)
            s += (i ? " AND " : "(") + v[i];
        return s + ")";
    };
    const auto ors = [](const std::vector<std::string>& v) {
        if (v.size() == 1)
            return v[0];
        std::string s;
        for (size_t i = 0; i < v.size(); ++i)
            s += (i ? " OR " : "(") + v[i];
        return s + ")";
    };
    std::vector<std::string> out;
    if (key.strategy == 'h')
    {
        std::string s = "satisfies_hash_partition('" + std::to_string(parent.id) + "'::oid, " + std::to_string(b.modulus) +
                        ", " + std::to_string(b.remainder);
        for (const std::string& c : cols)
            s += ", " + c;
        out.push_back(s + ")");
        return out;
    }
    std::vector<const relation_desc*> siblings;
    if (b.k == K::default_)
        for (const relation_desc* p : cat.partitions(parent.id))
            if (p->id != self && p->bound.k != K::default_)
                siblings.push_back(p);
    if (key.strategy == 'l')
    {
        std::vector<std::string> values;
        bool null = false;
        const auto take = [&](const partition_bound& x) {
            for (const partition_bound::value& v : x.in)
                if (v.text)
                    values.push_back(*v.text);
                else
                    null = true;
        };
        if (b.k == K::default_)
            for (const relation_desc* p : siblings)
                take(p->bound);
        else
            take(b);
        // A default partition's values are its siblings' in the order of their keys, as the bound info holds them.
        if (b.k == K::default_)
        {
            std::sort(values.begin(), values.end(), [&](const std::string& x, const std::string& y) {
                return range_part_key(ts[0], {x, 0}, nullptr) < range_part_key(ts[0], {y, 0}, nullptr);
            });
        }
        std::optional<std::string> op;
        if (values.size() == 1)
            op = "(" + cmp[0] + " = " + value(0, values[0]) + ")";
        else if (!values.empty())
        {
            std::string arr;
            for (size_t i = 0; i < values.size(); ++i)
                arr += (i ? ", " : "") + value(0, values[i]);
            op = "(" + cmp[0] + " = ANY (ARRAY[" + arr + "]))";
        }
        const std::string nulltest = "(" + cols[0] + (null ? " IS NULL)" : " IS NOT NULL)");
        if (!op)
            out.push_back(nulltest);
        else if (null)
            out.push_back("(" + nulltest + " OR " + *op + ")");
        else
        {
            out.push_back(nulltest);
            out.push_back(*op);
        }
        if (b.k == K::default_)
            out = {"(NOT " + ands(out) + ")"};
        return out;
    }
    std::vector<std::string> nulltests;
    for (const std::string& c : cols)
        nulltests.push_back("(" + c + " IS NOT NULL)");
    if (b.k == K::default_)
    {
        // The siblings in the order of their lower bounds, as the bound info sorts them.
        std::sort(siblings.begin(), siblings.end(), [&](const relation_desc* x, const relation_desc* y) {
            std::string kx, ky;
            for (size_t i = 0; i < ts.size(); ++i)
            {
                kx += range_part_key(ts[i], x->bound.from[i], nullptr);
                ky += range_part_key(ts[i], y->bound.from[i], nullptr);
            }
            return kx < ky;
        });
        std::vector<std::string> arms;
        for (const relation_desc* p : siblings)
        {
            const std::vector<std::string> q = own_quals(cat, parent, p->bound, p->id, true);
            if (!q.empty())
                arms.push_back(ands(q));
        }
        if (arms.empty())
            return {};
        std::vector<std::string> all = nulltests;
        all.push_back(ors(arms));
        return {"(NOT " + ands(all) + ")"};
    }
    if (!for_default)
        out = nulltests;
    const size_t n = cols.size();
    const auto lit = [&](size_t i, const partition_bound::value& v) { return value(i, *v.text); };
    const auto finite = [](const partition_bound::value& v) { return !v.inf && v.text; };
    size_t i = 0;
    for (; i < n; ++i)
    {
        if (!finite(b.from[i]) || !finite(b.to[i]))
            break;
        if (range_part_key(ts[i], b.from[i], nullptr) != range_part_key(ts[i], b.to[i], nullptr))
            break;
        out.push_back("(" + cmp[i] + " = " + lit(i, b.from[i]) + ")");
    }
    std::vector<std::string> lower_arms, upper_arms;
    bool next_lower = true, next_upper = true;
    for (size_t arm = 0; i < n && arm < n - i; ++arm)
    {
        std::vector<std::string> lo, hi;
        for (size_t j = i; j < n; ++j)
        {
            const partition_bound::value& l = b.from[j];
            const partition_bound::value& u = b.to[j];
            const partition_bound::value* ln = j + 1 < n ? &b.from[j + 1] : nullptr;
            const partition_bound::value* un = j + 1 < n ? &b.to[j + 1] : nullptr;
            if (next_lower && finite(l))
            {
                const char* op = j - i < arm ? " = " : (j == n - 1 || (ln && ln->inf < 0)) ? " >= " : " > ";
                lo.push_back("(" + cmp[j] + op + lit(j, l) + ")");
            }
            if (next_upper && finite(u))
            {
                const char* op = j - i < arm ? " = " : (un && un->inf > 0) ? " <= " : " < ";
                hi.push_back("(" + cmp[j] + op + lit(j, u) + ")");
            }
            if (j + 1 - i > arm)
            {
                if (!finite(l) || !ln || !finite(*ln))
                    next_lower = false;
                if (!finite(u) || !un || !finite(*un))
                    next_upper = false;
                break;
            }
        }
        if (!lo.empty())
            lower_arms.push_back(ands(lo));
        if (!hi.empty())
            upper_arms.push_back(ands(hi));
        if (!next_lower && !next_upper)
            break;
    }
    if (!lower_arms.empty())
        out.push_back(ors(lower_arms));
    if (!upper_arms.empty())
        out.push_back(ors(upper_arms));
    if (out.empty() && for_default)
        out = nulltests;
    return out;
}

}   // namespace

std::optional<std::string> partition_constraint_def(const catalog_view& cat, const relation_desc& rel)
{
    if (!rel.partition_of)
        return std::nullopt;
    // generate_partition_qual: the parent's quals first, its own after, one implicit AND.
    std::vector<std::vector<std::string>> levels;
    for (const relation_desc* at = &rel; at->partition_of;)
    {
        const relation_desc* up = cat.relation(at->partition_of);
        if (!up || !up->partitioning)
            break;
        levels.push_back(own_quals(cat, *up, at->bound, at->id));
        at = up;
    }
    std::vector<std::string> all;
    for (size_t k = levels.size(); k-- > 0;)
        all.insert(all.end(), levels[k].begin(), levels[k].end());
    if (all.empty())
        return std::nullopt;
    if (all.size() == 1)
        return all[0];
    std::string s;
    for (size_t i = 0; i < all.size(); ++i)
        s += (i ? " AND " : "(") + all[i];
    return s + ")";
}

std::string collate_clause(uint32_t coll)
{
    const collator* c = coll ? collator_of(coll) : nullptr;
    return c ? " COLLATE " + quote_identifier(c->name) : std::string();
}

std::string bound_condition(const catalog_view& cat, const relation_desc& parent, const partition_bound& b, oid self)
{
    using K = partition_bound::kind;
    const std::vector<type_ref> ts = key_types(parent), own = own_types(parent);
    const std::vector<std::string> cols = key_sql(parent);
    // A key in a collation of its own compares in it: the literal's explicit COLLATE wins over the column's.
    const auto lit = [&](size_t i, const std::string& v) {
        std::string q = "CAST('";
        for (const char ch : v)
            q += ch == '\'' ? std::string("''") : std::string(1, ch);
        return q + "' AS " + format_type(ts[i].oid, ts[i].typmod) + ")" +
               (ts[i].coll != own[i].coll ? collate_clause(ts[i].coll) : std::string());
    };
    const auto not_null = [&] {
        std::string s;
        for (size_t i = 0; i < cols.size(); ++i)
            s += (i ? " AND " : "") + cols[i] + " IS NOT NULL";
        return s;
    };
    // (c0, c1, ...) against the bound's first n values, lexicographically: `strict` before the last part, `last` on it.
    const auto lex = [&](const std::vector<partition_bound::value>& v, size_t n, const char* strict, const char* last) {
        std::string s;
        for (size_t i = 0; i < n; ++i)
        {
            std::string t;
            for (size_t j = 0; j < i; ++j)
                t += cols[j] + " = " + lit(j, *v[j].text) + " AND ";
            t += cols[i] + (i + 1 == n ? last : strict) + lit(i, *v[i].text);
            s += (i ? " OR (" : "(") + t + ")";
        }
        return "(" + s + ")";
    };
    switch (b.k)
    {
    case K::range:
    {
        std::string s = not_null();
        size_t lo = 0, hi = 0;
        while (lo < b.from.size() && !b.from[lo].inf)
            ++lo;
        while (hi < b.to.size() && !b.to[hi].inf)
            ++hi;
        // Values up to the first MINVALUE or MAXVALUE; what follows it says whether the prefix itself is in.
        if (lo > 0)
            s += " AND " + lex(b.from, lo, " > ", lo == b.from.size() || b.from[lo].inf < 0 ? " >= " : " > ");
        if (hi > 0)
            s += " AND " + lex(b.to, hi, " < ", hi < b.to.size() && b.to[hi].inf > 0 ? " <= " : " < ");
        return "(" + s + ")";
    }
    case K::list:
    {
        std::string in;
        bool null = false;
        for (const partition_bound::value& v : b.in)
        {
            if (!v.text)
                null = true;
            else
                in += (in.empty() ? "" : ", ") + lit(0, *v.text);
        }
        if (in.empty())
            return "(" + cols[0] + " IS NULL)";
        return "(" + cols[0] + (null ? " IS NULL OR " : " IS NOT NULL AND ") + cols[0] + " IN (" + in + "))";
    }
    case K::hash:
    {
        std::string s = "satisfies_hash_partition(" + std::to_string(parent.id) + "::oid, " + std::to_string(b.modulus) +
                        ", " + std::to_string(b.remainder);
        for (const std::string& c : cols)
            s += ", " + c;
        return s + ")";
    }
    case K::default_:
    {
        std::string s;
        for (const relation_desc* p : cat.partitions(parent.id))
            if (p->id != self && p->bound.k != K::default_)
                s += (s.empty() ? "" : " OR ") + bound_condition(cat, parent, p->bound, p->id);
        return s.empty() ? "true" : "NOT (" + s + ")";
    }
    case K::none: break;
    }
    return "true";
}

bool satisfies_hash(const relation_desc& parent, uint32_t modulus, uint32_t remainder,
                    std::span<const std::optional<std::string>> values, const zone* tz, bool& out, db_error& err)
{
    const std::vector<type_ref> ts = key_types(parent);
    if (values.size() != ts.size())
    {
        err = {"22023", "number of partitioning columns (" + std::to_string(ts.size()) +
                            ") does not match number of partition keys provided (" + std::to_string(values.size()) + ")"};
        return false;
    }
    arena a;
    uint64_t h = 0;
    for (size_t i = 0; i < ts.size(); ++i)
    {
        if (!values[i])
            continue;
        datum d;
        uint64_t c = 0;
        if (!from_text(ts[i], *values[i], a, d, err, tz))
            return false;
        if (!partition_hash(ts[i], d, c))
        {
            err = {"0A000", "a partition key of this type does not hash here"};
            return false;
        }
        h = socketley::sql::pg::hash_combine64(h, c);
    }
    out = modulus && h % modulus == remainder;
    return true;
}

bool bound_fits(const catalog_view& cat, const relation_desc& parent, const partition_bound& b, oid self,
                const std::string& me, const zone* tz, std::string& code, std::string& message, std::string& detail)
{
    using K = partition_bound::kind;
    const std::vector<type_ref> ts = key_types(parent);
    code = "42P17";
    const auto overlap = [&](const relation_desc& other, const std::string& me) {
        message = "partition \"" + me + "\" would overlap partition \"" + other.name + "\"";
        return false;
    };
    if (b.k == K::default_)
    {
        for (const relation_desc* p : cat.partitions(parent.id))
            if (p->id != self && p->bound.k == K::default_)
            {
                message = "partition \"" + me + "\" conflicts with existing default partition \"" + p->name + "\"";
                return false;
            }
        return true;
    }
    if (b.k == K::range)
    {
        const std::string lo = range_key(ts, b.from, tz), hi = range_key(ts, b.to, tz);
        if (lo >= hi)
        {
            message = "empty range bound specified for partition \"" + me + "\"";
            std::string l, h;
            for (size_t i = 0; i < b.from.size(); ++i)
                l += (i ? ", " : "") + value_text(ts[i], b.from[i]);
            for (size_t i = 0; i < b.to.size(); ++i)
                h += (i ? ", " : "") + value_text(ts[i], b.to[i]);
            detail = "Specified lower bound (" + l + ") is greater than or equal to upper bound (" + h + ").";
            return false;
        }
        for (const relation_desc* p : cat.partitions(parent.id))
            if (p->id != self && p->bound.k == K::range)
            {
                const std::string plo = range_key(ts, p->bound.from, tz), phi = range_key(ts, p->bound.to, tz);
                if (lo < phi && plo < hi)
                    return overlap(*p, me);
            }
        return true;
    }
    if (b.k == K::list)
    {
        for (const relation_desc* p : cat.partitions(parent.id))
            if (p->id != self && p->bound.k == K::list)
                for (const partition_bound::value& v : b.in)
                    for (const partition_bound::value& w : p->bound.in)
                        if ((!v.text && !w.text) ||
                            (v.text && w.text && list_key(ts[0], v, tz) == list_key(ts[0], w, tz)))
                            return overlap(*p, me);
        return true;
    }
    if (b.k == K::hash)
    {
        // Postgres: each modulus a factor of the next larger one, and no two partitions taking the same rows.
        for (const relation_desc* p : cat.partitions(parent.id))
            if (p->id != self && p->bound.k == K::hash)
            {
                const uint32_t m1 = std::min(b.modulus, p->bound.modulus), m2 = std::max(b.modulus, p->bound.modulus);
                if (m2 % m1)
                {
                    code = "42P16";
                    message = "every hash partition modulus must be a factor of the next larger modulus";
                    detail = "The new modulus " + std::to_string(b.modulus) +
                             " is not a factor of " + std::to_string(p->bound.modulus) +
                             ", the modulus of existing partition \"" + p->name + "\".";
                    if (b.modulus > p->bound.modulus)
                        detail = "The new modulus " + std::to_string(b.modulus) + " is not divisible by " +
                                 std::to_string(p->bound.modulus) + ", the modulus of existing partition \"" +
                                 p->name + "\".";
                    return false;
                }
                if (b.remainder % m1 == p->bound.remainder % m1)
                    return overlap(*p, me);
            }
        return true;
    }
    return true;
}

namespace
{

// The level of `rel` (partitioned) with its key as `top`'s column indexes; leaves appended to `leaves`.
std::unique_ptr<partition_router::level> make_level(const catalog_view& cat, const relation_desc& rel,
                                                    const relation_desc& top,
                                                    std::vector<partition_router::leaf>& leaves,
                                                    std::vector<partition_router::key_expression>& exprs, const zone* tz)
{
    auto lv = std::make_unique<partition_router::level>();
    lv->rel = &rel;
    lv->strategy = rel.partitioning->strategy;
    const std::vector<type_ref> types = key_types(rel);
    size_t e = 0;
    for (size_t k = 0; k < rel.partitioning->columns.size(); ++k)
    {
        const int16_t a = rel.partitioning->columns[k];
        lv->key_types.push_back(types[k]);
        if (!a)
        {
            // An expression's value goes after the row's columns, where the caller puts what it computed.
            lv->key.push_back(static_cast<uint16_t>(top.columns.size() + exprs.size()));
            exprs.push_back({rel.partitioning->exprs[e++], types[k]});
            continue;
        }
        const column_desc* c = column_at(rel, a);
        uint16_t at = 0;
        for (size_t i = 0; c && i < top.columns.size(); ++i)
            if (!top.columns[i].dropped && top.columns[i].name == c->name)
                at = static_cast<uint16_t>(i);
        lv->key.push_back(at);
    }
    for (const int16_t a : rel.partitioning->expr_columns)
        if (const column_desc* c = column_at(rel, a))
            for (size_t i = 0; i < top.columns.size(); ++i)
                if (!top.columns[i].dropped && top.columns[i].name == c->name)
                    lv->reads.push_back(static_cast<uint16_t>(i));
    for (const relation_desc* p : cat.partitions(rel.id))
    {
        partition_router::level::part pt;
        pt.rel = p;
        pt.bound = p->bound;
        if (p->bound.k == partition_bound::kind::range)
        {
            pt.lower = range_key(lv->key_types, p->bound.from, tz);
            pt.upper = range_key(lv->key_types, p->bound.to, tz);
            if (!p->bound.from.empty() && !p->bound.to.empty())
            {
                pt.lower1 = range_part_key(lv->key_types[0], p->bound.from[0], tz);
                pt.upper1 = range_part_key(lv->key_types[0], p->bound.to[0], tz);
                for (size_t i = 1; i < p->bound.to.size(); ++i)
                    if (p->bound.to[i].inf >= 0)
                        pt.upper1_open = false;
            }
        }
        if (p->k == relation_desc::kind::partitioned && p->partitioning)
            pt.sub = make_level(cat, *p, top, leaves, exprs, tz);
        else
        {
            partition_router::leaf l;
            for (const auto& sp : cat.relations())
                if (sp.get() == p)
                    l.rel = sp;
            for (size_t i = 0; i < top.columns.size(); ++i)
            {
                int16_t at = -1;
                if (!top.columns[i].dropped)
                    for (size_t j = 0; j < p->columns.size(); ++j)
                        if (!p->columns[j].dropped && p->columns[j].name == top.columns[i].name)
                            at = static_cast<int16_t>(j);
                l.from_parent.push_back(at);
            }
            pt.leaf = static_cast<int>(leaves.size());
            leaves.push_back(std::move(l));
        }
        lv->parts.push_back(std::move(pt));
    }
    if (lv->strategy == 'r')
        std::sort(lv->parts.begin(), lv->parts.end(), [](const auto& a, const auto& b) {
            // The default partition (no bound) last; it is found by its index, not by search.
            const bool ad = a.bound.k != partition_bound::kind::range, bd = b.bound.k != partition_bound::kind::range;
            return ad != bd ? bd : a.lower < b.lower;
        });
    else if (lv->strategy == 'l')
    {
        // Postgres' PartitionDesc order: by the least value each takes, one that takes NULL alone after, the default last.
        std::vector<std::pair<int, std::string>> least(lv->parts.size(), {2, std::string()});
        for (size_t i = 0; i < lv->parts.size(); ++i)
            if (lv->parts[i].bound.k == partition_bound::kind::list)
            {
                least[i].first = 1;
                for (const partition_bound::value& v : lv->parts[i].bound.in)
                    if (v.text)
                    {
                        std::string k = list_key(lv->key_types[0], v, tz);
                        if (least[i].first == 1 || k < least[i].second)
                            least[i] = {0, std::move(k)};
                    }
            }
        std::vector<size_t> order(lv->parts.size());
        for (size_t i = 0; i < order.size(); ++i)
            order[i] = i;
        std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) { return least[a] < least[b]; });
        std::vector<partition_router::level::part> sorted;
        sorted.reserve(order.size());
        for (const size_t i : order)
            sorted.push_back(std::move(lv->parts[i]));
        lv->parts = std::move(sorted);
    }
    else if (lv->strategy == 'h')
        std::stable_sort(lv->parts.begin(), lv->parts.end(), [](const auto& a, const auto& b) {
            return std::pair(a.bound.modulus, a.bound.remainder) < std::pair(b.bound.modulus, b.bound.remainder);
        });
    for (size_t i = 0; i < lv->parts.size(); ++i)
    {
        const auto& pt = lv->parts[i];
        const int n = static_cast<int>(i);
        if (pt.bound.k == partition_bound::kind::default_)
            lv->default_part = n;
        else if (pt.bound.k == partition_bound::kind::list)
            for (const partition_bound::value& v : pt.bound.in)
            {
                if (!v.text)
                    lv->null_part = n;
                else
                    lv->list[list_key(lv->key_types[0], v, tz)] = n;
            }
        else if (pt.bound.k == partition_bound::kind::hash)
            lv->hash[pt.bound.modulus][pt.bound.remainder] = n;
    }
    return lv;
}

int route_level(const partition_router::level& lv, std::span<const datum> row, std::span<const bool> nulls,
                std::string& scratch, const partition_router::level*& failed)
{
    failed = &lv;
    int part = -1;
    if (lv.strategy == 'r')
    {
        // A row with a NULL in its key goes only to the default partition, as Postgres routes it.
        scratch.clear();
        bool null = false;
        for (size_t i = 0; i < lv.key.size(); ++i)
        {
            if (nulls[lv.key[i]])
            {
                null = true;
                break;
            }
            row_part_key(lv.key_types[i], row[lv.key[i]], scratch);
        }
        if (!null)
        {
            const auto end = std::partition_point(lv.parts.begin(), lv.parts.end(), [](const auto& p) {
                return p.bound.k == partition_bound::kind::range;
            });
            auto it = std::upper_bound(lv.parts.begin(), end, scratch,
                                       [](const std::string& k, const auto& p) { return k < p.lower; });
            if (it != lv.parts.begin())
            {
                --it;
                if (scratch < it->upper)
                    part = static_cast<int>(it - lv.parts.begin());
            }
        }
    }
    else if (lv.strategy == 'l')
    {
        if (nulls[lv.key[0]])
            part = lv.null_part;
        else
        {
            scratch.clear();
            const bool no = false;
            encode_key(std::span<const type_ref>(&lv.key_types[0], 1), std::span<const datum>(&row[lv.key[0]], 1),
                       std::span<const bool>(&no, 1), {}, scratch);
            if (const auto it = lv.list.find(scratch); it != lv.list.end())
                part = it->second;
        }
    }
    else
    {
        uint64_t h = 0;
        for (size_t i = 0; i < lv.key.size(); ++i)
        {
            if (nulls[lv.key[i]])
                continue;
            uint64_t c = 0;
            if (!partition_hash(lv.key_types[i], row[lv.key[i]], c))
                return -1;
            h = socketley::sql::pg::hash_combine64(h, c);
        }
        for (const auto& [m, rs] : lv.hash)
            if (const auto it = rs.find(h % m); it != rs.end())
            {
                part = it->second;
                break;
            }
    }
    if (part < 0)
        part = lv.default_part;
    if (part < 0)
        return -1;
    const auto& pt = lv.parts[static_cast<size_t>(part)];
    return pt.sub ? route_level(*pt.sub, row, nulls, scratch, failed) : pt.leaf;
}

// Whether the range partitions of a one-column key hold every value from `lo` to `hi` (empty for unbounded), so the
// default partition holds none of them.
bool range_covered(const partition_router::level& lv, const std::string& lo, bool lo_incl, const std::string& hi,
                   bool hi_incl)
{
    std::vector<std::pair<const std::string*, const std::string*>> spans;
    for (const auto& pt : lv.parts)
        if (pt.bound.k == partition_bound::kind::range && !pt.lower1.empty() && !pt.upper1.empty())
            spans.emplace_back(&pt.lower1, &pt.upper1);
    std::sort(spans.begin(), spans.end(), [](const auto& a, const auto& b) { return *a.first < *b.first; });
    // `at` is the least value still to be covered, itself included unless `at_open`.
    std::string at = lo.empty() ? std::string(1, tag_min) : lo;
    bool at_open = !lo.empty() && !lo_incl;
    const std::string top(1, tag_max);
    for (const auto& [lower, upper] : spans)
    {
        if (hi.empty() ? at == top : (at > hi || (at == hi && (at_open || !hi_incl))))
            return true;
        if (*upper <= at)
            continue;
        if (*lower > at)
            return false;
        at = *upper;   // the upper bound is outside the partition
        at_open = false;
    }
    return hi.empty() ? at == top : (at > hi || (at == hi && (at_open || !hi_incl)));
}

void prune_level(const partition_router::level& lv, const partition_router::limits& l, std::vector<bool>& keep)
{
    std::vector<bool> parts(lv.parts.size(), true);
    const uint16_t k0 = lv.key.empty() ? 0 : lv.key[0];
    // A key over an expression prunes nothing here: the conditions speak of columns.
    const bool columns = std::all_of(lv.key.begin(), lv.key.end(), [&](uint16_t c) { return c < l.eq_known.size(); });
    if (columns && lv.strategy == 'l' && l.eq_known[k0])
    {
        std::string k;
        const bool no = false;
        encode_key(std::span<const type_ref>(&lv.key_types[0], 1), std::span<const datum>(&l.eq[k0], 1),
                   std::span<const bool>(&no, 1), {}, k);
        const auto it = lv.list.find(k);
        const int only = it != lv.list.end() ? it->second : lv.default_part;
        for (size_t i = 0; i < parts.size(); ++i)
            parts[i] = static_cast<int>(i) == only;
    }
    else if (columns && lv.strategy == 'h')
    {
        bool all = true;
        for (const uint16_t c : lv.key)
            all = all && l.eq_known[c];
        if (all)
        {
            uint64_t h = 0;
            bool hashed = true;
            for (size_t i = 0; i < lv.key.size(); ++i)
            {
                uint64_t c = 0;
                hashed = hashed && partition_hash(lv.key_types[i], l.eq[lv.key[i]], c);
                h = socketley::sql::pg::hash_combine64(h, c);
            }
            if (hashed)
            {
                int only = -1;
                for (const auto& [m, rs] : lv.hash)
                    if (const auto it = rs.find(h % m); it != rs.end())
                        only = it->second;
                for (size_t i = 0; i < parts.size(); ++i)
                    parts[i] = static_cast<int>(i) == only;
            }
        }
    }
    else if (columns && lv.strategy == 'r')
    {
        std::string lo = l.lo[k0], hi = l.hi[k0];
        bool lo_incl = l.lo_incl[k0], hi_incl = l.hi_incl[k0];
        if (l.eq_known[k0])
        {
            lo.clear();
            row_part_key(lv.key_types[0], l.eq[k0], lo);
            hi = lo;
            lo_incl = hi_incl = true;
        }
        if (!lo.empty() || !hi.empty())
        {
            for (size_t i = 0; i < parts.size(); ++i)
            {
                const auto& pt = lv.parts[i];
                if (pt.bound.k != partition_bound::kind::range)
                    continue;   // the default partition stays
                if (!hi.empty() && (hi < pt.lower1 || (hi == pt.lower1 && !hi_incl)))
                    parts[i] = false;
                if (!lo.empty() && (lo > pt.upper1 || (lo == pt.upper1 && (pt.upper1_open || !lo_incl))))
                    parts[i] = false;
            }
            if (lv.default_part >= 0 && lv.key.size() == 1 && range_covered(lv, lo, lo_incl, hi, hi_incl))
                parts[static_cast<size_t>(lv.default_part)] = false;
        }
    }
    for (size_t i = 0; i < parts.size(); ++i)
        if (parts[i])
        {
            const auto& pt = lv.parts[i];
            if (pt.sub)
                prune_level(*pt.sub, l, keep);
            else
                keep[static_cast<size_t>(pt.leaf)] = true;
        }
}

}   // namespace

bool partition_router::prunes_in(size_t column, uint32_t coll) const
{
    const auto same = [](uint32_t a, uint32_t b) {
        return (a == collations::default_ ? 0u : a) == (b == collations::default_ ? 0u : b);
    };
    std::vector<const level*> todo{m_top.get()};
    while (!todo.empty())
    {
        const level* l = todo.back();
        todo.pop_back();
        for (size_t i = 0; i < l->key.size(); ++i)
            if (l->key[i] == column && collatable(l->key_types[i].oid) && !same(l->key_types[i].coll, coll))
                return false;
        for (const level::part& p : l->parts)
            if (p.sub)
                todo.push_back(p.sub.get());
    }
    return true;
}

std::vector<bool> partition_router::prune(const limits& l) const
{
    std::vector<bool> keep(m_leaves.size(), false);
    prune_level(*m_top, l, keep);
    return keep;
}

std::shared_ptr<const partition_router> partition_router::build(const catalog_view& cat, const relation_desc& parent,
                                                                const zone* tz)
{
    auto r = std::make_shared<partition_router>();
    for (const auto& sp : cat.relations())
        if (sp.get() == &parent)
            r->m_parent = sp;
    if (!r->m_parent)
        r->m_parent = std::make_shared<relation_desc>(parent);
    r->m_top = std::shared_ptr<level>(make_level(cat, parent, parent, r->m_leaves, r->m_exprs, tz).release());
    // The leaves in the order of their partitions' bounds, depth first, as Postgres' Append lists them.
    std::vector<leaf> ordered;
    ordered.reserve(r->m_leaves.size());
    const std::function<void(level&)> walk = [&](level& lv) {
        for (level::part& pt : lv.parts)
            if (pt.sub)
                walk(*pt.sub);
            else if (pt.leaf >= 0)
            {
                ordered.push_back(std::move(r->m_leaves[static_cast<size_t>(pt.leaf)]));
                pt.leaf = static_cast<int>(ordered.size() - 1);
            }
    };
    walk(*r->m_top);
    r->m_leaves = std::move(ordered);
    return r;
}

int partition_router::route(std::span<const datum> row, std::span<const bool> nulls, const level** failed) const
{
    thread_local std::string scratch;
    const level* at = nullptr;
    const int leaf = route_level(*m_top, row, nulls, scratch, at);
    if (failed)
        *failed = at;
    return leaf;
}

}   // namespace socketley::sql::db
