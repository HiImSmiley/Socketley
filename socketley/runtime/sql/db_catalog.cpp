#include "db_catalog.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <thread>

#include "../../shared/util/unicode.h"
#include "db_collation.h"
#include "db_range.h"
#include "db_keys.h"
#include "db_txn.h"
#include "../../shared/util/byte_codec.h"

namespace socketley::sql::db
{

const func_info* routine_info(const function_desc& f)
{
    struct kept
    {
        function_desc desc;
        func_info info{};
    };
    static std::mutex m;
    static std::deque<kept> all;
    static std::unordered_map<oid, std::vector<const kept*>> by_id;
    const auto same = [&](const function_desc& d) {
        if (d.body != f.body || d.result != f.result || d.returns_set != f.returns_set || d.strict != f.strict ||
            d.volatility != f.volatility ||
            d.name != f.name || d.language != f.language || d.args.size() != f.args.size())
            return false;
        for (size_t i = 0; i < d.args.size(); ++i)
            if (d.args[i].name != f.args[i].name || d.args[i].type != f.args[i].type || d.args[i].mode != f.args[i].mode)
                return false;
        return true;
    };
    std::lock_guard lock(m);
    std::vector<const kept*>& v = by_id[f.id];
    for (const kept* k : v)
        if (same(k->desc))
            return &k->info;
    kept& k = all.emplace_back();
    k.desc = f;
    k.info.oid = f.id;
    k.info.name = k.desc.name;
    k.info.args = f.signature();
    k.info.result = f.result.oid;
    k.info.strict = f.strict;
    k.info.vol = f.volatility == 'i' ? volatility::immutable : f.volatility == 's' ? volatility::stable
                                                                                   : volatility::volatile_;
    k.info.routine = &k.desc;
    k.info.set_returning = f.returns_set;
    // Its OUT and RETURNS TABLE arguments are its columns, as FROM names them.
    size_t outs = 0;
    for (const function_desc::arg& a : k.desc.args)
        outs += a.mode == 'o' || a.mode == 'b' || a.mode == 't';
    for (const function_desc::arg& a : k.desc.args)
        if (a.mode == 'o' || a.mode == 'b' || a.mode == 't')
        {
            if (outs > 1)
                k.info.out_columns.emplace_back(a.name, a.type.oid);
            else
                k.info.out_name = a.name;
        }
    v.push_back(&k);
    return &k.info;
}

bool polymorphic_any(type_oid t)
{
    return t == types::anyelement || t == types::anyarray || t == types::anynonarray || t == types::anyenum;
}

bool polymorphic_compatible(type_oid t)
{
    return t == types::anycompatible || t == types::anycompatiblearray || t == types::anycompatiblenonarray;
}

type_oid polymorphic_type(type_oid t, std::span<const type_oid> params, std::span<const type_oid> actual)
{
    const bool any = polymorphic_any(t);
    if (!any && !polymorphic_compatible(t))
        return t;
    // The element type the family's parameters were bound to.
    type_oid elem = 0;
    for (size_t i = 0; i < params.size() && i < actual.size() && !elem; ++i)
    {
        if (any ? !polymorphic_any(params[i]) : !polymorphic_compatible(params[i]))
            continue;
        const bool array = params[i] == types::anyarray || params[i] == types::anycompatiblearray;
        const type_info* ti = type_of(actual[i]);
        elem = array ? (ti ? ti->element : 0) : actual[i];
    }
    if (!elem)
        return 0;
    if (t == types::anyarray || t == types::anycompatiblearray)
    {
        const type_info* ei = type_of(elem);
        return ei ? ei->array : 0;
    }
    return elem;
}

std::shared_ptr<const missing_values> missing_values_of(const relation_desc& r)
{
    if (std::none_of(r.columns.begin(), r.columns.end(), [](const column_desc& c) { return c.missing_text.has_value(); }))
        return nullptr;
    auto m = std::make_shared<missing_values>();
    m->has.assign(r.columns.size(), false);
    m->v.assign(r.columns.size(), datum{});
    for (size_t i = 0; i < r.columns.size(); ++i)
        if (const column_desc& c = r.columns[i]; c.missing_text && !c.dropped)
        {
            db_error e;
            m->has[i] = from_text(c.type, *c.missing_text, m->a, m->v[i], e, nullptr);
        }
    return m;
}

namespace
{

// What a catalog row is, its key's first column; db_storage's root rows begin 0x00 and never meet these.
// 7 is the roles', 8 socketley_global's databases.
enum class row_kind : uint8_t
{
    schema = 1, relation = 2, enum_type = 3, comment = 4, privilege = 5, statistic = 6, role = 7, database = 8,
    extension = 9, domain = 10, function = 11, publication = 12, collation = 13, refs = 14, range_type = 15,
    operator_ = 16, cast = 17, base_type = 18, opclass = 19
};

std::string key_of(row_kind k, oid id, int64_t sub = 0, std::string_view name = {})
{
    std::string out;
    keys::put_int(out, static_cast<int64_t>(k));
    keys::put_int(out, id);
    if (k == row_kind::comment)
        keys::put_int(out, sub);
    if (k == row_kind::privilege)
        keys::put_bytes(out, name);
    return out;
}

// ── a small writer and reader for the descriptors' rows ─────────────────────

struct writer
{
    std::string out;
    void u(uint64_t v) { socketley::bytes::append_uvarint(out, v); }
    void i(int64_t v) { u((static_cast<uint64_t>(v) << 1) ^ static_cast<uint64_t>(v >> 63)); }
    void b(bool v) { out.push_back(v ? 1 : 0); }
    void s(std::string_view v)
    {
        u(v.size());
        out.append(v);
    }
    void os(const std::optional<std::string>& v)
    {
        b(v.has_value());
        if (v)
            s(*v);
    }
    void t(const type_ref& r)
    {
        u(r.oid);
        i(r.typmod);
    }
    template <class T>
    void list(const std::vector<T>& v, auto each)
    {
        u(v.size());
        for (const T& x : v)
            each(x);
    }
};

struct reader
{
    std::string_view in;
    size_t at{0};
    bool ok{true};
    uint64_t u()
    {
        uint64_t v = 0;
        if (!socketley::bytes::load_uvarint(in.data(), in.size(), at, v))
            ok = false;
        return v;
    }
    int64_t i()
    {
        const uint64_t z = u();
        return static_cast<int64_t>((z >> 1) ^ (~(z & 1) + 1));
    }
    bool b()
    {
        if (at >= in.size())
            return ok = false;
        return in[at++] != 0;
    }
    std::string s()
    {
        const uint64_t n = u();
        if (n > in.size() - std::min(at, in.size()))
        {
            ok = false;
            return {};
        }
        std::string v(in.substr(at, n));
        at += n;
        return v;
    }
    std::optional<std::string> os()
    {
        if (!b())
            return std::nullopt;
        return s();
    }
    type_ref t()
    {
        type_ref r;
        r.oid = static_cast<type_oid>(u());
        r.typmod = static_cast<int32_t>(i());
        return r;
    }
    // A count that cannot be more than the bytes left, so a damaged row allocates nothing large.
    size_t count()
    {
        const uint64_t n = u();
        if (n > in.size())
            ok = false;
        return ok ? static_cast<size_t>(n) : 0;
    }
};

std::string encode(const relation_desc& d)
{
    writer w;
    // The row format's version: 2 adds the indexes' collations, 3 triggers_disabled, 4 the columns' domains, the
    // indexes' NULLS order and options, the foreign keys' SET columns, 5 a view's CHECK OPTION, 6 the constraints'
    // enforcement, 7 the indexes' access method, 8 the row type's OID, 9 whether a materialized view is populated,
    // 10 the triggers, 11 the replica identity, 12 row security and the policies, 13 the columns' compression, 14
    // their ON UPDATE, 15 the replica identity's index, 16 the clustered index, 17 the partitioning and a partition's
    // bound, 18 the indexes' parent index and the constraints' parent constraint.
    w.u(21);
    w.u(d.id);
    w.u(d.schema);
    w.s(d.name);
    w.u(static_cast<uint8_t>(d.k));
    w.s(d.owner);
    w.u(d.tree);
    w.b(d.hidden_key);
    w.u(d.rowid_state);
    w.list(d.columns, [&](const column_desc& c) {
        w.s(c.name);
        w.i(c.attnum);
        w.t(c.type);
        w.b(c.not_null);
        w.b(c.dropped);
        w.os(c.default_sql);
        w.u(static_cast<uint8_t>(c.ident));
        w.os(c.generated_sql);
        w.u(c.collation);
        w.os(c.missing_text);
    });
    w.list(d.indexes, [&](const index_desc& x) {
        w.u(x.id);
        w.s(x.name);
        w.u(x.tree);
        w.list(x.columns, [&](int16_t c) { w.i(c); });
        w.list(x.exprs, [&](const std::string& e) { w.s(e); });
        w.u(x.desc.size());
        for (const bool v : x.desc)
            w.b(v);
        w.list(x.opclass, [&](const std::string& o) { w.s(o); });
        w.list(x.include, [&](int16_t c) { w.i(c); });
        w.b(x.unique);
        w.b(x.primary);
        w.b(x.nulls_not_distinct);
        w.os(x.where_sql);
        w.b(x.valid);
        w.list(x.collation, [&](const std::string& c) { w.s(c); });
    });
    w.list(d.constraints, [&](const constraint_desc& c) {
        w.u(c.id);
        w.s(c.name);
        w.u(static_cast<uint8_t>(c.k));
        w.list(c.columns, [&](int16_t x) { w.i(x); });
        w.u(c.index);
        w.os(c.check_sql);
        w.u(c.ref_relation);
        w.list(c.ref_columns, [&](int16_t x) { w.i(x); });
        w.u(static_cast<uint8_t>(c.on_delete));
        w.u(static_cast<uint8_t>(c.on_update));
        w.b(c.match_full);
        w.b(c.deferrable);
        w.b(c.initially_deferred);
        w.b(c.validated);
    });
    w.b(d.sequence.has_value());
    if (d.sequence)
    {
        const sequence_desc& q = *d.sequence;
        w.i(q.start);
        w.i(q.increment);
        w.i(q.min);
        w.i(q.max);
        w.i(q.cache);
        w.b(q.cycle);
        w.t(q.type);
        w.u(q.owned_by_relation);
        w.i(q.owned_by_column);
        w.u(q.state);
    }
    w.s(d.view_sql);
    w.b(d.temporary);
    // rows as its bits, so -1 (never analyzed) survives
    uint64_t rows_bits;
    std::memcpy(&rows_bits, &d.rows, 8);
    w.u(rows_bits);
    w.u(d.pages);
    w.b(d.triggers_disabled);
    w.list(d.columns, [&](const column_desc& c) { w.u(c.domain); });
    w.list(d.indexes, [&](const index_desc& x) {
        w.u(x.nulls_first.size());
        for (const bool v : x.nulls_first)
            w.b(v);
        w.list(x.options, [&](const std::string& o) { w.s(o); });
    });
    w.list(d.constraints, [&](const constraint_desc& c) { w.list(c.set_columns, [&](int16_t x) { w.i(x); }); });
    w.u(static_cast<uint8_t>(d.check_option));
    w.list(d.constraints, [&](const constraint_desc& c) { w.b(c.enforced); });
    w.list(d.indexes, [&](const index_desc& x) { w.s(x.method); });
    w.u(d.row_type);
    w.b(d.populated);
    w.list(d.triggers, [&](const trigger_desc& t) {
        w.u(t.id);
        w.s(t.name);
        w.u(t.function);
        w.u(t.type);
        w.list(t.columns, [&](int16_t c) { w.i(c); });
        w.os(t.when_sql);
        w.list(t.args, [&](const std::string& a) { w.s(a); });
        w.u(static_cast<uint8_t>(t.enabled));
    });
    w.u(static_cast<uint8_t>(d.replica_identity));
    w.b(d.row_security);
    w.b(d.force_row_security);
    w.list(d.policies, [&](const policy_desc& p) {
        w.u(p.id);
        w.s(p.name);
        w.u(static_cast<uint8_t>(p.command));
        w.b(p.permissive);
        w.list(p.roles, [&](const std::string& r) { w.s(r); });
        w.os(p.using_sql);
        w.os(p.check_sql);
    });
    w.list(d.columns, [&](const column_desc& c) { w.u(static_cast<uint8_t>(c.compression)); });
    w.list(d.columns, [&](const column_desc& c) { w.os(c.on_update_sql); });
    w.u(d.replica_index);
    w.u(d.cluster_index);
    w.b(d.partitioning.has_value());
    if (d.partitioning)
    {
        w.u(static_cast<uint8_t>(d.partitioning->strategy));
        w.list(d.partitioning->columns, [&](int16_t c) { w.i(c); });
        w.list(d.partitioning->exprs, [&](const std::string& x) { w.s(x); });
        w.list(d.partitioning->expr_types, [&](const type_ref& t) {
            w.u(t.oid);
            w.i(t.typmod);
            w.u(t.coll);
        });
        w.list(d.partitioning->expr_columns, [&](int16_t c) { w.i(c); });
        w.list(d.partitioning->collations, [&](uint32_t c) { w.u(c); });
    }
    w.u(d.partition_of);
    const auto values = [&](const std::vector<partition_bound::value>& v) {
        w.list(v, [&](const partition_bound::value& x) {
            w.os(x.text);
            w.i(x.inf);
        });
    };
    w.u(static_cast<uint8_t>(d.bound.k));
    values(d.bound.in);
    values(d.bound.from);
    values(d.bound.to);
    w.u(d.bound.modulus);
    w.u(d.bound.remainder);
    w.list(d.indexes, [&](const index_desc& x) { w.u(x.parent); });
    w.list(d.constraints, [&](const constraint_desc& c) { w.u(c.parent); });
    w.u(d.place);
    w.list(d.constraints, [&](const constraint_desc& c) {
        w.list(c.exclude_ops, [&](oid o) { w.u(o); });
        w.list(c.exclude_names, [&](const std::string& n) { w.s(n); });
    });
    w.list(d.indexes, [&](const index_desc& x) { w.s(x.am); });
    return w.out;
}

bool decode(std::string_view row, relation_desc& d)
{
    reader r{row};
    const uint64_t version = r.u();
    if (version < 1 || version > 21)
        return false;
    d.id = static_cast<oid>(r.u());
    d.schema = static_cast<oid>(r.u());
    d.name = r.s();
    d.k = static_cast<relation_desc::kind>(r.u());
    d.owner = r.s();
    d.tree = static_cast<tree_id>(r.u());
    d.hidden_key = r.b();
    d.rowid_state = static_cast<tree_id>(r.u());
    d.columns.resize(r.count());
    for (column_desc& c : d.columns)
    {
        c.name = r.s();
        c.attnum = static_cast<int16_t>(r.i());
        c.type = r.t();
        c.not_null = r.b();
        c.dropped = r.b();
        c.default_sql = r.os();
        c.ident = static_cast<column_desc::identity>(r.u());
        c.generated_sql = r.os();
        c.collation = static_cast<oid>(r.u());
        // The collation travels with the column's type into its comparisons, sort keys and index keys.
        c.type.coll = collatable(c.type.oid) ? c.collation : 0;
        c.missing_text = r.os();
    }
    d.indexes.resize(r.count());
    for (index_desc& x : d.indexes)
    {
        x.id = static_cast<oid>(r.u());
        x.name = r.s();
        x.tree = static_cast<tree_id>(r.u());
        x.columns.resize(r.count());
        for (int16_t& c : x.columns)
            c = static_cast<int16_t>(r.i());
        x.exprs.resize(r.count());
        for (std::string& e : x.exprs)
            e = r.s();
        x.desc.resize(r.count());
        for (size_t k = 0; k < x.desc.size(); ++k)
            x.desc[k] = r.b();
        x.opclass.resize(r.count());
        for (std::string& o : x.opclass)
            o = r.s();
        x.include.resize(r.count());
        for (int16_t& c : x.include)
            c = static_cast<int16_t>(r.i());
        x.unique = r.b();
        x.primary = r.b();
        x.nulls_not_distinct = r.b();
        x.where_sql = r.os();
        x.valid = r.b();
        if (version >= 2)
        {
            x.collation.resize(r.count());
            for (std::string& c : x.collation)
                c = r.s();
        }
    }
    d.constraints.resize(r.count());
    for (constraint_desc& c : d.constraints)
    {
        c.id = static_cast<oid>(r.u());
        c.name = r.s();
        c.k = static_cast<constraint_desc::kind>(r.u());
        c.columns.resize(r.count());
        for (int16_t& x : c.columns)
            x = static_cast<int16_t>(r.i());
        c.index = static_cast<oid>(r.u());
        c.check_sql = r.os();
        c.ref_relation = static_cast<oid>(r.u());
        c.ref_columns.resize(r.count());
        for (int16_t& x : c.ref_columns)
            x = static_cast<int16_t>(r.i());
        c.on_delete = static_cast<fk_action>(r.u());
        c.on_update = static_cast<fk_action>(r.u());
        c.match_full = r.b();
        c.deferrable = r.b();
        c.initially_deferred = r.b();
        c.validated = r.b();
    }
    if (r.b())
    {
        sequence_desc q;
        q.start = r.i();
        q.increment = r.i();
        q.min = r.i();
        q.max = r.i();
        q.cache = r.i();
        q.cycle = r.b();
        q.type = r.t();
        q.owned_by_relation = static_cast<oid>(r.u());
        q.owned_by_column = static_cast<int16_t>(r.i());
        q.state = static_cast<tree_id>(r.u());
        d.sequence = q;
    }
    d.view_sql = r.s();
    d.temporary = r.b();
    const uint64_t rows_bits = r.u();
    std::memcpy(&d.rows, &rows_bits, 8);
    d.pages = r.u();
    if (version >= 3)
        d.triggers_disabled = r.b();
    if (version >= 4)
    {
        const size_t n = r.count();
        for (size_t i = 0; i < n; ++i)
        {
            const auto dom = static_cast<oid>(r.u());
            if (i < d.columns.size())
                d.columns[i].domain = dom;
        }
        if (r.count() != d.indexes.size())
            return false;
        for (index_desc& x : d.indexes)
        {
            x.nulls_first.resize(r.count());
            for (size_t i = 0; i < x.nulls_first.size(); ++i)
                x.nulls_first[i] = r.b();
            x.options.resize(r.count());
            for (std::string& o : x.options)
                o = r.s();
        }
        if (r.count() != d.constraints.size())
            return false;
        for (constraint_desc& c : d.constraints)
        {
            c.set_columns.resize(r.count());
            for (int16_t& x : c.set_columns)
                x = static_cast<int16_t>(r.i());
        }
    }
    if (version >= 5)
    {
        const uint64_t c = r.u();
        if (c > 2)
            return false;
        d.check_option = static_cast<relation_desc::check>(c);
    }
    if (version >= 6)
    {
        if (r.count() != d.constraints.size())
            return false;
        for (constraint_desc& c : d.constraints)
            c.enforced = r.b();
    }
    if (version >= 7)
    {
        if (r.count() != d.indexes.size())
            return false;
        for (index_desc& x : d.indexes)
            x.method = r.s();
    }
    if (version >= 8)
        d.row_type = static_cast<oid>(r.u());
    if (version >= 9)
        d.populated = r.b();
    if (version >= 10)
    {
        d.triggers.resize(r.count());
        for (trigger_desc& t : d.triggers)
        {
            t.id = static_cast<oid>(r.u());
            t.name = r.s();
            t.function = static_cast<oid>(r.u());
            t.type = static_cast<uint16_t>(r.u());
            t.columns.resize(r.count());
            for (int16_t& c : t.columns)
                c = static_cast<int16_t>(r.i());
            t.when_sql = r.os();
            t.args.resize(r.count());
            for (std::string& a : t.args)
                a = r.s();
            t.enabled = static_cast<char>(r.u());
        }
    }
    if (version >= 11)
    {
        const uint64_t ri = r.u();
        if (ri != 'd' && ri != 'f' && ri != 'n' && ri != 'i')
            return false;
        d.replica_identity = static_cast<char>(ri);
    }
    if (version >= 12)
    {
        d.row_security = r.b();
        d.force_row_security = r.b();
        d.policies.resize(r.count());
        for (policy_desc& p : d.policies)
        {
            p.id = static_cast<oid>(r.u());
            p.name = r.s();
            p.command = static_cast<char>(r.u());
            p.permissive = r.b();
            p.roles.resize(r.count());
            for (std::string& x : p.roles)
                x = r.s();
            p.using_sql = r.os();
            p.check_sql = r.os();
        }
    }
    if (version >= 13)
    {
        if (r.count() != d.columns.size())
            return false;
        for (column_desc& c : d.columns)
            c.compression = static_cast<char>(r.u());
    }
    if (version >= 14)
    {
        if (r.count() != d.columns.size())
            return false;
        for (column_desc& c : d.columns)
            c.on_update_sql = r.os();
    }
    if (version >= 15)
        d.replica_index = static_cast<oid>(r.u());
    if (version >= 16)
        d.cluster_index = static_cast<oid>(r.u());
    if (version >= 17)
    {
        if (r.b())
        {
            partition_key k;
            k.strategy = static_cast<char>(r.u());
            k.columns.resize(r.count());
            for (int16_t& c : k.columns)
                c = static_cast<int16_t>(r.i());
            k.exprs.resize(r.count());
            for (std::string& x : k.exprs)
                x = r.s();
            k.expr_types.resize(r.count());
            for (type_ref& t : k.expr_types)
            {
                t.oid = static_cast<type_oid>(r.u());
                t.typmod = static_cast<int32_t>(r.i());
                t.coll = static_cast<uint32_t>(r.u());
            }
            k.expr_columns.resize(r.count());
            for (int16_t& c : k.expr_columns)
                c = static_cast<int16_t>(r.i());
            k.collations.resize(r.count());
            for (uint32_t& c : k.collations)
                c = static_cast<uint32_t>(r.u());
            if (k.exprs.size() != k.expr_types.size() || k.collations.size() != k.columns.size() ||
                static_cast<size_t>(std::count(k.columns.begin(), k.columns.end(), 0)) != k.exprs.size())
                return false;
            d.partitioning = std::move(k);
        }
        d.partition_of = static_cast<oid>(r.u());
        const auto values = [&](std::vector<partition_bound::value>& v) {
            v.resize(r.count());
            for (partition_bound::value& x : v)
            {
                x.text = r.os();
                x.inf = static_cast<int8_t>(r.i());
            }
        };
        d.bound.k = static_cast<partition_bound::kind>(r.u());
        values(d.bound.in);
        values(d.bound.from);
        values(d.bound.to);
        d.bound.modulus = static_cast<uint32_t>(r.u());
        d.bound.remainder = static_cast<uint32_t>(r.u());
    }
    if (version >= 18)
    {
        if (r.count() != d.indexes.size())
            return false;
        for (index_desc& x : d.indexes)
            x.parent = static_cast<oid>(r.u());
        if (r.count() != d.constraints.size())
            return false;
        for (constraint_desc& c : d.constraints)
            c.parent = static_cast<oid>(r.u());
    }
    if (version >= 19)
        d.place = static_cast<uint32_t>(r.u());
    if (version >= 20)
    {
        if (r.count() != d.constraints.size())
            return false;
        for (constraint_desc& c : d.constraints)
        {
            c.exclude_ops.resize(r.count());
            for (oid& o : c.exclude_ops)
                o = static_cast<oid>(r.u());
            c.exclude_names.resize(r.count());
            for (std::string& n : c.exclude_names)
                n = r.s();
        }
    }
    if (version >= 21)
    {
        if (r.count() != d.indexes.size())
            return false;
        for (index_desc& x : d.indexes)
            x.am = r.s();
    }
    return r.ok && r.at == row.size();
}

// The kind and object a catalog key names.
bool key_parts(std::string_view key, row_kind& k, oid& id, int64_t& sub, std::string& name)
{
    keys::reader r(key);
    int64_t kind = 0, o = 0;
    // The newest kind bounds what a key may name.
    if (!r.take_int(kind) || !r.take_int(o) || kind < 1 || kind > static_cast<int64_t>(row_kind::opclass) || o < 0 ||
        o > UINT32_MAX)
        return false;
    k = static_cast<row_kind>(kind);
    id = static_cast<oid>(o);
    sub = 0;
    name.clear();
    if (k == row_kind::comment && !r.take_int(sub))
        return false;
    if (k == row_kind::privilege && !r.take_bytes(name))
        return false;
    return r.at_end();
}

}   // namespace

// ── the descriptors' lookups ────────────────────────────────────────────────

const column_desc* relation_desc::column(std::string_view n) const
{
    for (const column_desc& c : columns)
        if (!c.dropped && c.name == n)
            return &c;
    return nullptr;
}

const column_desc* relation_desc::column(std::string_view n, bool fold) const
{
    if (const column_desc* c = column(n); c || !fold)
        return c;
    for (const column_desc& c : columns)
        if (!c.dropped && fold_equal(c.name, n))
            return &c;
    return nullptr;
}

bool fold_equal(std::string_view a, std::string_view b)
{
    size_t i = 0, j = 0;
    while (i < a.size() && j < b.size())
        if (unicode::fold(unicode::decode(a, i)) != unicode::fold(unicode::decode(b, j)))
            return false;
    return i == a.size() && j == b.size();
}

const index_desc* relation_desc::primary() const
{
    for (const index_desc& x : indexes)
        if (x.primary)
            return &x;
    return nullptr;
}

const index_desc* relation_desc::identity_index() const
{
    if (replica_identity == 'n' || (replica_identity != 'i' && hidden_key))
        return nullptr;
    for (const index_desc& x : indexes)
        if (replica_identity == 'i' ? x.id == replica_index : x.primary)
            return &x;
    return nullptr;
}

const schema_desc* catalog_view::schema(std::string_view name) const
{
    for (const schema_desc& s : m_schemas)
        if (s.name == name)
            return &s;
    return nullptr;
}

const database_desc* catalog_view::database(std::string_view name) const
{
    for (const database_desc& d : m_databases)
        if (d.name == name)
            return &d;
    return nullptr;
}

const catalog_view::role_refs* catalog_view::refs_of(oid database) const
{
    const auto it = m_refs.find(database);
    return it == m_refs.end() ? nullptr : &it->second;
}

const schema_desc* catalog_view::schema(oid id) const
{
    for (const schema_desc& s : m_schemas)
        if (s.id == id)
            return &s;
    return nullptr;
}

const relation_desc* catalog_view::relation(oid id) const
{
    const auto it = m_by_oid.find(id);
    return it == m_by_oid.end() ? nullptr : m_relations[it->second].get();
}

const relation_desc* catalog_view::relation(oid schema_id, std::string_view name) const
{
    for (const auto& r : m_relations)
        if (r->schema == schema_id && r->name == name)
            return r.get();
    return nullptr;
}

const relation_desc* catalog_view::resolve(std::string_view name, const std::vector<std::string>& search_path) const
{
    // pg_catalog is searched first unless the path names it somewhere (Postgres' rule).
    bool names_catalog = false;
    for (const std::string& s : search_path)
        names_catalog |= s == "pg_catalog";
    if (!names_catalog)
        if (const relation_desc* r = relation(pg_catalog_namespace, name))
            return r;
    for (const std::string& s : search_path)
        if (const schema_desc* sd = schema(s))
            if (const relation_desc* r = relation(sd->id, name))
                return r;
    return nullptr;
}

const relation_desc* catalog_view::by_tree(tree_id t) const
{
    const auto it = m_by_tree.find(t);
    return it == m_by_tree.end() ? nullptr : m_relations[it->second].get();
}

const relation_desc* catalog_view::by_row_type(oid t) const
{
    if (t < 0x80000000u)
        return nullptr;
    const auto it = m_by_row_type.find(t & ~1u);
    return it == m_by_row_type.end() ? nullptr : m_relations[it->second].get();
}

const enum_desc* catalog_view::enum_type(oid id) const
{
    for (const enum_desc& e : m_enums)
        if (e.id == id)
            return &e;
    return nullptr;
}

const domain_desc* catalog_view::domain(oid id) const
{
    for (const domain_desc& d : m_domains)
        if (d.id == id)
            return &d;
    return nullptr;
}

const domain_desc* catalog_view::domain(oid schema_id, std::string_view name) const
{
    for (const domain_desc& d : m_domains)
        if (d.schema == schema_id && d.name == name)
            return &d;
    return nullptr;
}

const range_desc* catalog_view::range_type(oid id) const
{
    for (const range_desc& r : m_ranges)
        if (r.id == id || r.array_id == id || r.multi_id == id || r.multi_array_id == id)
            return &r;
    return nullptr;
}

const base_type_desc* catalog_view::base_type(oid id) const
{
    for (const base_type_desc& b : m_base_types)
        if (b.id == id || (b.array_id && b.array_id == id))
            return &b;
    return nullptr;
}

const base_type_desc* catalog_view::base_type(oid schema_id, std::string_view name) const
{
    for (const base_type_desc& b : m_base_types)
        if (b.schema == schema_id && b.name == name)
            return &b;
    return nullptr;
}

const opclass_desc* catalog_view::opclass(oid id) const
{
    for (const opclass_desc& c : m_opclasses)
        if (c.id == id)
            return &c;
    return nullptr;
}

const opclass_desc* catalog_view::opclass(oid schema_id, std::string_view name, std::string_view method) const
{
    for (const opclass_desc& c : m_opclasses)
        if (c.schema == schema_id && c.name == name && c.method == method)
            return &c;
    return nullptr;
}

const opclass_desc* catalog_view::default_opclass(type_oid type, std::string_view method) const
{
    for (const opclass_desc& c : m_opclasses)
        if (c.is_default && c.type == type && c.method == method)
            return &c;
    return nullptr;
}

const operator_desc* catalog_view::operator_(oid id) const
{
    for (const operator_desc& o : m_operators)
        if (o.id == id)
            return &o;
    return nullptr;
}

const operator_desc* catalog_view::operator_(oid schema_id, std::string_view name, type_oid left, type_oid right) const
{
    for (const operator_desc& o : m_operators)
        if (o.schema == schema_id && o.name == name && o.left == left && o.right == right)
            return &o;
    return nullptr;
}

bool catalog_view::has_operator(std::string_view name) const
{
    for (const operator_desc& o : m_operators)
        if (o.name == name)
            return true;
    return false;
}

const cast_desc* catalog_view::cast(type_oid source, type_oid target) const
{
    for (const cast_desc& c : m_casts)
        if (c.source == source && c.target == target)
            return &c;
    return nullptr;
}

const range_desc* catalog_view::range_type(oid schema_id, std::string_view name) const
{
    for (const range_desc& r : m_ranges)
        if (r.schema == schema_id && (r.name == name || r.multi_name == name))
            return &r;
    return nullptr;
}

const enum_desc* catalog_view::enum_type(oid schema_id, std::string_view name) const
{
    for (const enum_desc& e : m_enums)
        if (e.schema == schema_id && e.name == name)
            return &e;
    return nullptr;
}

std::vector<const relation_desc*> catalog_view::partitions(oid parent) const
{
    std::vector<const relation_desc*> out;
    if (const auto it = m_partitions.find(parent); it != m_partitions.end())
        for (const size_t i : it->second)
            out.push_back(m_relations[i].get());
    return out;
}

std::vector<const relation_desc*> catalog_view::referencing(oid id) const
{
    std::vector<const relation_desc*> out;
    for (const auto& r : m_relations)
        for (const constraint_desc& c : r->constraints)
            if (c.k == constraint_desc::kind::foreign && c.ref_relation == id)
            {
                out.push_back(r.get());
                break;
            }
    return out;
}

std::vector<const comment_desc*> catalog_view::comments(oid object) const
{
    std::vector<const comment_desc*> out;
    for (const comment_desc& c : m_comments)
        if (c.object == object)
            out.push_back(&c);
    return out;
}

std::vector<const privilege_desc*> catalog_view::privileges(oid object) const
{
    // Sorted by object in reindex, so an object with none costs one search.
    std::vector<const privilege_desc*> out;
    auto it = std::lower_bound(m_privileges.begin(), m_privileges.end(), object,
                               [](const privilege_desc& p, oid o) { return p.object < o; });
    for (; it != m_privileges.end() && it->object == object; ++it)
        out.push_back(&*it);
    return out;
}

const publication_desc* catalog_view::publication(std::string_view name) const
{
    for (const publication_desc& p : m_publications)
        if (p.name == name)
            return &p;
    return nullptr;
}

const extension_desc* catalog_view::extension(std::string_view name) const
{
    for (const extension_desc& x : m_extensions)
        if (x.name == name)
            return &x;
    return nullptr;
}

const role_desc* catalog_view::role(std::string_view name) const
{
    for (const role_desc& r : m_roles)
        if (r.name == name)
            return &r;
    return nullptr;
}

const role_desc* catalog_view::role(oid id) const
{
    for (const role_desc& r : m_roles)
        if (r.id == id)
            return &r;
    return nullptr;
}

const table_stats* catalog_view::statistics(oid relation) const
{
    const auto it = m_stats.find(relation);
    return it == m_stats.end() ? nullptr : &it->second;
}

// ── rows ────────────────────────────────────────────────────────────────────

void catalog::put_database(const database_desc& d, std::vector<catalog_change>& out)
{
    writer w;
    w.u(d.part_of ? 3 : 2);
    w.s(d.name);
    w.s(d.owner);
    w.i(d.encoding);
    w.s(d.collate);
    w.s(d.ctype);
    w.b(d.is_template);
    w.b(d.allow_connections);
    w.i(d.connection_limit);
    w.u(d.shard);
    if (d.part_of)
        w.u(d.part_of);
    out.push_back({key_of(row_kind::database, d.id), w.out});
}

void catalog::drop_database(oid id, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::database, id), std::nullopt});
    out.push_back({key_of(row_kind::refs, id), std::nullopt});
}

void catalog::put_refs(oid db, const catalog_view::role_refs& refs, std::vector<catalog_change>& out)
{
    if (refs.empty())
        return out.push_back({key_of(row_kind::refs, db), std::nullopt});
    writer w;
    w.u(1);
    w.u(refs.size());
    for (const auto& [role, n] : refs)
    {
        w.s(role);
        w.u(n);
    }
    out.push_back({key_of(row_kind::refs, db), w.out});
}

void catalog::put_schema(const schema_desc& d, std::vector<catalog_change>& out)
{
    writer w;
    w.u(1);
    w.s(d.name);
    w.s(d.owner);
    out.push_back({key_of(row_kind::schema, d.id), w.out});
}

void catalog::put_relation(const relation_desc& d, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::relation, d.id), encode(d)});
}

void catalog::drop_relation(const relation_desc& d, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::relation, d.id), std::nullopt});
    out.push_back({key_of(row_kind::statistic, d.id), std::nullopt});
}

void catalog::put_statistics(oid relation, const table_stats& d, std::vector<catalog_change>& out)
{
    if (d.rows < 0)
    {
        out.push_back({key_of(row_kind::statistic, relation), std::nullopt});
        return;
    }
    // Doubles as their bits, so a figure reads back exactly.
    const auto f = [](writer& w, double v) {
        uint64_t bits;
        std::memcpy(&bits, &v, sizeof bits);
        w.u(bits);
    };
    writer w;
    w.u(1);
    f(w, d.rows);
    f(w, d.pages);
    w.list(d.columns, [&](const table_stats::column& c) {
        f(w, c.null_frac);
        f(w, c.distinct);
        w.list(c.common, [&](const std::string& x) { w.s(x); });
        w.list(c.common_freq, [&](double x) { f(w, x); });
        w.list(c.bounds, [&](const std::string& x) { w.s(x); });
    });
    out.push_back({key_of(row_kind::statistic, relation), w.out});
}

void catalog::put_enum(const enum_desc& d, std::vector<catalog_change>& out)
{
    writer w;
    w.u(3);
    w.u(d.array_id);
    w.u(d.schema);
    w.s(d.name);
    w.s(d.owner);
    w.list(d.labels, [&](const std::string& l) { w.s(l); });
    // A descriptor made without positions takes those CREATE TYPE gives.
    std::vector<int32_t> pos = d.positions;
    for (size_t k = pos.size(); k < d.labels.size(); ++k)
        pos.push_back(enum_position(k));
    pos.resize(d.labels.size());
    w.list(pos, [&](int32_t p) { w.i(p); });
    out.push_back({key_of(row_kind::enum_type, d.id), w.out});
}

void catalog::drop_enum(oid id, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::enum_type, id), std::nullopt});
}

void catalog::put_range(const range_desc& d, std::vector<catalog_change>& out)
{
    writer w;
    w.u(1);
    w.u(d.array_id);
    w.u(d.multi_id);
    w.u(d.multi_array_id);
    w.u(d.schema);
    w.s(d.name);
    w.s(d.multi_name);
    w.u(d.subtype.oid);
    w.i(d.subtype.typmod);
    w.u(d.collation);
    w.u(d.canonical);
    w.u(d.subtype_diff);
    w.s(d.owner);
    out.push_back({key_of(row_kind::range_type, d.id), w.out});
}

void catalog::drop_range(oid id, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::range_type, id), std::nullopt});
}

void catalog::put_operator(const operator_desc& d, std::vector<catalog_change>& out)
{
    writer w;
    w.u(1);
    w.u(d.schema);
    w.s(d.name);
    w.u(d.left);
    w.u(d.right);
    w.u(d.result);
    w.u(d.function);
    w.u(d.commutator);
    w.u(d.negator);
    w.s(d.restrict_);
    w.s(d.join);
    w.u((d.hashes ? 1u : 0u) | (d.merges ? 2u : 0u));
    w.s(d.owner);
    out.push_back({key_of(row_kind::operator_, d.id), w.out});
}

void catalog::drop_operator(oid id, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::operator_, id), std::nullopt});
}

void catalog::put_cast(const cast_desc& d, std::vector<catalog_change>& out)
{
    writer w;
    w.u(1);
    w.u(d.source);
    w.u(d.target);
    w.u(d.function);
    w.u(static_cast<uint8_t>(d.method));
    w.u(static_cast<uint8_t>(d.context));
    out.push_back({key_of(row_kind::cast, d.id), w.out});
}

void catalog::drop_cast(oid id, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::cast, id), std::nullopt});
}

void catalog::put_base_type(const base_type_desc& d, std::vector<catalog_change>& out)
{
    writer w;
    w.u(1);
    w.u(d.array_id);
    w.u(d.schema);
    w.s(d.name);
    w.s(d.owner);
    for (const oid f : {d.input, d.output, d.receive, d.send, d.typmod_in, d.typmod_out, d.analyze})
        w.u(f);
    w.i(d.length);
    for (const char c : {d.category, d.align, d.storage, d.delimiter})
        w.u(static_cast<uint8_t>(c));
    w.u((d.preferred ? 1u : 0u) | (d.by_value ? 2u : 0u) | (d.collatable ? 4u : 0u));
    w.u(d.element);
    w.os(d.default_);
    out.push_back({key_of(row_kind::base_type, d.id), w.out});
}

void catalog::drop_base_type(oid id, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::base_type, id), std::nullopt});
}

void catalog::put_opclass(const opclass_desc& d, std::vector<catalog_change>& out)
{
    writer w;
    w.u(d.ordering.empty() ? 1 : 2);
    w.u(d.schema);
    w.s(d.name);
    w.s(d.family);
    w.s(d.method);
    w.s(d.owner);
    w.u(d.type);
    w.b(d.is_default);
    for (const auto* v : {&d.operators, &d.functions})
        w.list(*v, [&](const std::pair<int16_t, oid>& x) {
            w.i(x.first);
            w.u(x.second);
        });
    if (!d.ordering.empty())
        w.list(d.ordering, [&](int16_t n) { w.i(n); });
    out.push_back({key_of(row_kind::opclass, d.id), w.out});
}

void catalog::drop_opclass(oid id, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::opclass, id), std::nullopt});
}

void catalog::put_domain(const domain_desc& d, std::vector<catalog_change>& out)
{
    writer w;
    w.u(d.base_domain ? 2 : 1);
    w.u(d.array_id);
    w.u(d.schema);
    w.s(d.name);
    w.s(d.owner);
    w.t(d.base);
    w.u(d.collation);
    w.b(d.not_null);
    w.u(d.not_null_id);
    w.s(d.not_null_name);
    w.os(d.default_sql);
    w.list(d.checks, [&](const domain_desc::check& c) {
        w.u(c.id);
        w.s(c.name);
        w.s(c.sql);
        w.b(c.validated);
    });
    if (d.base_domain)
        w.u(d.base_domain);
    out.push_back({key_of(row_kind::domain, d.id), w.out});
}

void catalog::put_collation(const collation_desc& d, std::vector<catalog_change>& out)
{
    writer w;
    w.u(1);
    w.u(d.schema);
    w.s(d.name);
    w.s(d.owner);
    w.u(static_cast<uint8_t>(d.provider));
    w.b(d.deterministic);
    w.s(d.locale);
    w.s(d.rules);
    w.s(d.version);
    out.push_back({key_of(row_kind::collation, d.id), w.out});
}

void catalog::drop_collation(oid id, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::collation, id), std::nullopt});
}

const collation_desc* catalog_view::collation(oid id) const
{
    for (const collation_desc& c : m_collations)
        if (c.id == id)
            return &c;
    return nullptr;
}

const collation_desc* catalog_view::collation(oid schema_id, std::string_view name) const
{
    for (const collation_desc& c : m_collations)
        if (c.schema == schema_id && c.name == name)
            return &c;
    return nullptr;
}

bool register_collation(const collation_desc& d, std::string& why)
{
    collator c;
    // A libc or builtin collation (C, POSIX, C.UTF-8, PG_UNICODE_FAST) orders by code point: the bytes.
    if (d.provider == 'i' && !make_icu_collator(d.locale, d.rules, d.deterministic, c, why))
        return false;
    c.locale = d.locale;
    c.id = d.id;
    c.name = d.name;
    c.provider = d.provider;
    register_collator(std::move(c));
    return true;
}

void catalog::put_function(const function_desc& d, std::vector<catalog_change>& out)
{
    writer w;
    w.u(1);
    w.u(d.schema);
    w.s(d.name);
    w.s(d.owner);
    w.list(d.args, [&](const function_desc::arg& a) {
        w.s(a.name);
        w.t(a.type);
        w.u(static_cast<uint8_t>(a.mode));
        w.os(a.default_sql);
    });
    w.t(d.result);
    w.b(d.returns_set);
    w.b(d.procedure);
    w.s(d.language);
    w.s(d.body);
    w.u(static_cast<uint8_t>(d.volatility));
    w.b(d.strict);
    w.b(d.security_definer);
    w.b(d.leakproof);
    w.u(static_cast<uint8_t>(d.parallel));
    uint64_t bits;
    std::memcpy(&bits, &d.cost, 8);
    w.u(bits);
    std::memcpy(&bits, &d.rows, 8);
    w.u(bits);
    w.list(d.config, [&](const std::string& c) { w.s(c); });
    out.push_back({key_of(row_kind::function, d.id), w.out});
}

void catalog::drop_function(oid id, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::function, id), std::nullopt});
}

const function_desc* catalog_view::function(oid id) const
{
    for (const function_desc& f : m_functions)
        if (f.id == id)
            return &f;
    return nullptr;
}

void catalog::drop_domain(oid id, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::domain, id), std::nullopt});
}

std::shared_ptr<const relation_desc> domain_value_relation(const domain_desc& d)
{
    auto r = std::make_shared<relation_desc>();
    r->name = d.name;
    r->schema = d.schema;
    column_desc c;
    c.name = "value";
    c.attnum = 1;
    c.type = d.base;
    c.collation = d.collation;
    r->columns.push_back(std::move(c));
    return r;
}

std::string domain_check_text(std::string_view sql)
{
    // One pair of parentheses around the whole goes, as ruleutils prints a CHECK's condition.
    if (sql.size() > 2 && sql.front() == '(' && sql.back() == ')')
    {
        int depth = 0;
        size_t close = 0;
        for (size_t i = 0; i < sql.size(); ++i)
            if (sql[i] == '(')
                ++depth;
            else if (sql[i] == ')' && --depth == 0)
            {
                close = i;
                break;
            }
        if (close == sql.size() - 1)
            sql = sql.substr(1, sql.size() - 2);
    }
    std::string out;
    const auto word = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '$'; };
    for (size_t i = 0; i < sql.size();)
    {
        const char c = sql[i];
        if (c == '\'' || c == '"')
        {
            // A literal or a quoted name, its doubled quotes inside it, as it is.
            size_t j = i + 1;
            for (; j < sql.size(); ++j)
                if (sql[j] == c)
                {
                    if (j + 1 < sql.size() && sql[j + 1] == c)
                        ++j;
                    else
                        break;
                }
            out.append(sql.substr(i, j + 1 - i));
            i = j + 1;
            continue;
        }
        if (word(c))
        {
            size_t j = i;
            while (j < sql.size() && word(sql[j]))
                ++j;
            const std::string_view w = sql.substr(i, j - i);
            out += w == "value" ? std::string("VALUE") : std::string(w);
            i = j;
            continue;
        }
        out += c;
        ++i;
    }
    return out;
}

void register_domain(const domain_desc& d)
{
    unregister_base_type(d.id);
    const type_info* b = type_of(d.base.oid);
    if (!b)
        return;
    type_info t = *b;
    t.oid = d.id;
    t.name = d.name;
    if (t.cat == category::enumeration)
        t.cat = category::user;   // labels are the base enum's alone
    t.preferred = false;
    t.element = 0;
    t.array = d.array_id;
    register_type(t);
    type_info a{};
    a.oid = d.array_id;
    const std::string array_name = "_" + d.name;
    a.name = array_name;
    a.cat = category::array;
    a.preferred = false;
    a.rep = phys::bytes;
    a.element = d.id;
    a.array = 0;
    a.length = -1;
    register_type(a);
}

oid row_type_of(const relation_desc& r) { return r.row_type ? r.row_type : 0x80000000u + 2 * r.id; }

void catalog::own_row_types(const catalog_view& v, oid db, std::vector<catalog_change>& out)
{
    std::map<oid, oid> moved;   // a legacy row type and its array to the new ones
    std::set<oid> taken;
    uint32_t slot = 1;
    for (const auto& r : v.relations())
    {
        if (r->row_type || !has_row_type(*r))
            continue;
        while (slot <= 65535 && (v.by_row_type(row_type_in(db, slot)) || taken.count(row_type_in(db, slot))))
            ++slot;
        if (slot > 65535)
            return;
        const oid now = row_type_in(db, slot);
        taken.insert(now);
        moved[row_type_of(*r)] = now;
        moved[row_array_of(*r)] = now + 1;
    }
    if (moved.empty())
        return;
    const auto move = [&](type_ref& t) {
        const auto it = moved.find(t.oid);
        if (it == moved.end())
            return false;
        t.oid = it->second;
        return true;
    };
    for (const auto& r : v.relations())
    {
        relation_desc d = *r;
        bool changed = false;
        if (!d.row_type && has_row_type(d))
        {
            d.row_type = moved[row_type_of(d)];
            changed = true;
        }
        for (column_desc& c : d.columns)
            changed |= move(c.type);
        if (changed)
            put_relation(d, out);
    }
    for (const domain_desc& dd : v.domains())
    {
        domain_desc d = dd;
        if (move(d.base))
            put_domain(d, out);
    }
}

bool has_row_type(const relation_desc& r)
{
    return r.k == relation_desc::kind::table || r.k == relation_desc::kind::partitioned || r.k == relation_desc::kind::view ||
           r.k == relation_desc::kind::materialized_view || r.k == relation_desc::kind::composite;
}

void register_row_type(const relation_desc& r)
{
    if (!has_row_type(r))
        return;
    auto sh = std::make_shared<composite_shape>();
    sh->oid = row_type_of(r);
    sh->name = r.name;
    for (const column_desc& c : r.columns)
        if (!c.dropped)
        {
            sh->names.push_back(c.name);
            sh->types.push_back(c.type);
            sh->domains.push_back(c.domain);
            sh->attnums.push_back(c.attnum);
        }
    register_composite(std::move(sh), row_array_of(r));
}

void register_range_type(const range_desc& r)
{
    auto s = std::make_shared<range_shape>();
    s->oid = r.id;
    s->subtype = r.subtype.oid;
    s->multirange = r.multi_id;
    s->array = r.array_id;
    s->multirange_array = r.multi_array_id;
    s->name = r.name;
    s->multirange_name = r.multi_name;
    s->collation = r.collation;
    s->canonical = r.canonical;
    s->subtype_diff = r.subtype_diff;
    // The hook register_base_types put on it stays while CANONICAL names the same function.
    if (const range_shape* old = range_of(r.id); old && old->oid == r.id && old->canonical == r.canonical)
    {
        s->canon = old->canon;
        s->canon_fn = old->canon_fn;
    }
    register_range(std::move(s));
}

namespace
{

routine_runner* type_routines = nullptr;
std::thread::id type_thread;

// A base type's function as the runner keeps it, its result read as `result`: one per version, for the process.
const function_desc* type_fn(const function_desc& f, type_ref result)
{
    function_desc g = f;
    g.result = result;
    return routine_info(g)->routine;
}

// One call of a base type's function (type_fn's) over `args` of `types`, its result into `a`.
bool type_call(const function_desc& f, std::span<const type_oid> types, std::span<const datum> args, arena& a,
               datum& out, db_error& err)
{
    if (!type_routines || std::this_thread::get_id() != type_thread)
    {
        err = db_error{"0A000", "function " + f.name + " runs only on the runtime's loop"};
        return false;
    }
    eval_context cx{};
    cx.out = &a;
    cx.types = types;
    // A type's support functions take at most four arguments (GiST's consistent).
    static constexpr bool nulls[4] = {false, false, false, false};
    if (args.size() > std::size(nulls))
    {
        err = db_error{"XX000", "function " + f.name + " takes more arguments than a type's support function"};
        return false;
    }
    bool out_null = false;
    if (!type_routines->call(f, cx, args, std::span<const bool>(nulls, args.size()), out, out_null, err))
        return false;
    if (out_null)
    {
        err = db_error{"XX000", "function " + f.name + " returned NULL"};
        return false;
    }
    return true;
}

}   // namespace

void set_type_routines(routine_runner* r)
{
    type_routines = r;
    type_thread = std::this_thread::get_id();
}

void register_base_types(const catalog_view& v)
{
    // CANONICAL's function in Lua over each range that names one: the made range in, the range it returns kept.
    for (const range_desc& r : v.ranges())
    {
        if (!r.canonical)
            continue;
        // Made in this catalog change, its shape not registered yet.
        if (!range_of(r.id))
            register_range_type(r);
        const range_shape* now = range_of(r.id);
        const function_desc* f = v.function(r.canonical);
        const function_desc* fn = f ? type_fn(*f, {r.id, -1}) : nullptr;
        if (!now || now->oid != r.id || !fn || now->canon_fn == fn)
            continue;
        auto s = std::make_shared<range_shape>(*now);
        s->canon_fn = fn;
        s->canon = [fn, id = r.id, sub = r.subtype.oid](range_value& x, arena& a, db_error& err) {
            datum arg{};
            arg.s = range_write(sub, x, a);
            const type_oid ts[1] = {id};
            datum out{};
            if (!type_call(*fn, ts, std::span<const datum>(&arg, 1), a, out, err))
                return false;
            if (!range_read(sub, out.s, a, x))
            {
                err = db_error{"XX000", "range canonical function " + fn->name + " returned no range"};
                return false;
            }
            return true;
        };
        register_range(std::move(s));
    }
    for (const base_type_desc& b : v.base_types())
    {
        type_info t{};
        t.oid = b.id;
        t.name = b.name;
        t.cat = b.shell() ? category::pseudo : static_cast<category>(b.category);
        t.preferred = b.preferred;
        t.rep = phys::bytes;
        t.element = 0;
        t.array = b.array_id;
        t.length = b.length;
        register_type(t);
        if (b.array_id)
        {
            type_info a{};
            a.oid = b.array_id;
            const std::string array_name = "_" + b.name;
            a.name = array_name;
            a.cat = category::array;
            a.preferred = false;
            a.rep = phys::bytes;
            a.element = b.id;
            a.array = 0;
            a.length = -1;
            register_type(a);
        }
        auto h = std::make_shared<base_type_hooks>();
        h->oid = b.id;
        h->shell = b.shell();
        const function_desc* in = v.function(b.input);
        const function_desc* out = v.function(b.output);
        const type_oid self = b.id;
        if (in && out)
        {
            h->in = [f = type_fn(*in, {self, -1})](std::string_view text, arena& a, datum& d, db_error& err) {
                const type_oid ts[1] = {types::cstring};
                datum arg{};
                arg.s = bytes_view{text.data(), static_cast<uint32_t>(text.size())};
                return type_call(*f, ts, std::span<const datum>(&arg, 1), a, d, err);
            };
            h->out = [f = type_fn(*out, {types::cstring, -1}), self](const datum& d, std::string& text, db_error& err) {
                const type_oid ts[1] = {self};
                arena a;
                datum r{};
                if (!type_call(*f, ts, std::span<const datum>(&d, 1), a, r, err))
                    return false;
                text.append(r.s.view());
                return true;
            };
        }
        if (const opclass_desc* c = v.default_opclass(b.id, "btree"))
        {
            if (const function_desc* f1 = v.function(c->function_of(1)))
                h->cmp = [f = type_fn(*f1, {types::int4, -1}), self](const datum& x, const datum& y, int& order, db_error& err) {
                    const type_oid ts[2] = {self, self};
                    const datum args[2] = {x, y};
                    arena a;
                    datum r{};
                    if (!type_call(*f, ts, args, a, r, err))
                        return false;
                    order = r.i32;
                    return true;
                };
            // The key is read as the type's own bytes are, so a Lua string is taken as it is, not as bytea's text.
            if (const function_desc* f99 = v.function(c->function_of(99)))
                h->sortkey = [f = type_fn(*f99, {self, -1}), self](const datum& d, std::string& k, db_error& err) {
                    const type_oid ts[1] = {self};
                    arena a;
                    datum r{};
                    if (!type_call(*f, ts, std::span<const datum>(&d, 1), a, r, err))
                        return false;
                    k.assign(r.s.view());
                    return true;
                };
        }
        if (const opclass_desc* c = v.default_opclass(b.id, "gist"))
        {
            auto g = std::make_shared<base_type_hooks::gist_class>();
            g->id = c->id;
            g->name = c->name;
            const auto fn = [&](int16_t n, type_ref result) -> const function_desc* {
                const function_desc* f = v.function(c->function_of(n));
                return f ? type_fn(*f, result) : nullptr;
            };
            if (const function_desc* f = fn(1, {types::bool_, -1}))
                g->consistent = [f, self](const datum& key, const datum& q, int16_t strategy, bool leaf, bool& out,
                                          db_error& err) {
                    const type_oid ts[4] = {self, self, types::int2, types::bool_};
                    datum args[4] = {key, q, datum{}, datum{}};
                    args[2].i16 = strategy;
                    args[3].b = leaf;
                    arena a;
                    datum r{};
                    if (!type_call(*f, ts, args, a, r, err))
                        return false;
                    out = r.b;
                    return true;
                };
            if (const function_desc* f = fn(2, {self, -1}))
                g->union_ = [f, self](const datum& x, const datum& y, arena& a, datum& out, db_error& err) {
                    const type_oid ts[2] = {self, self};
                    const datum args[2] = {x, y};
                    return type_call(*f, ts, args, a, out, err);
                };
            const auto distance_like = [&](int16_t n) -> std::function<bool(const datum&, const datum&, double&, db_error&)> {
                const function_desc* f = fn(n, {types::float8, -1});
                if (!f)
                    return {};
                return [f, self](const datum& x, const datum& y, double& out, db_error& err) {
                    const type_oid ts[2] = {self, self};
                    const datum args[2] = {x, y};
                    arena a;
                    datum r{};
                    if (!type_call(*f, ts, args, a, r, err))
                        return false;
                    out = r.f64;
                    return true;
                };
            };
            g->penalty = distance_like(5);
            g->distance = distance_like(8);
            if (const function_desc* f = fn(7, {types::bool_, -1}))
                g->same = [f, self](const datum& x, const datum& y, bool& out, db_error& err) {
                    const type_oid ts[2] = {self, self};
                    const datum args[2] = {x, y};
                    arena a;
                    datum r{};
                    if (!type_call(*f, ts, args, a, r, err))
                        return false;
                    out = r.b;
                    return true;
                };
            if (const function_desc* f = fn(6, {types::int4_array, -1}))
                g->picksplit = [f, array = b.array_id, self](std::span<const datum> keys, std::vector<bool>& right,
                                                             db_error& err) {
                    arena a;
                    array_value in;
                    in.elem = self;
                    in.dims = {static_cast<int32_t>(keys.size())};
                    in.lbounds = {1};
                    in.items.assign(keys.begin(), keys.end());
                    in.nulls.assign(keys.size(), false);
                    datum arg{};
                    arg.s = array_write(in, a);
                    const type_oid ts[1] = {array};
                    datum r{};
                    if (!type_call(*f, ts, std::span<const datum>(&arg, 1), a, r, err))
                        return false;
                    array_value out;
                    if (!array_read(r.s, a, out) || out.items.size() != keys.size())
                    {
                        err = db_error{"22023", "picksplit function " + f->name + " returned " +
                                                    std::to_string(out.items.size()) + " sides for " +
                                                    std::to_string(keys.size()) + " keys"};
                        return false;
                    }
                    right.resize(keys.size());
                    for (size_t i = 0; i < keys.size(); ++i)
                        right[i] = !out.nulls[i] && out.items[i].i32 != 0;
                    return true;
                };
            for (const auto& [n, o] : c->operators)
                if (const operator_desc* od = v.operator_(o))
                {
                    g->operators.emplace_back(n, od->name);
                    const function_desc* of = od->result == types::bool_ ? v.function(od->function) : nullptr;
                    if (const function_desc* f = of ? type_fn(*of, {types::bool_, -1}) : nullptr)
                        g->calls.emplace_back(od->name, [f, self](const datum& x, const datum& y, bool& out, db_error& err) {
                            const type_oid ts[2] = {self, self};
                            const datum args[2] = {x, y};
                            arena a;
                            datum r{};
                            if (!type_call(*f, ts, args, a, r, err))
                                return false;
                            out = r.b;
                            return true;
                        });
                }
            g->ordering = c->ordering;
            h->gist = std::move(g);
        }
        register_base_type(std::move(h));
    }
}

bool base_type_hooks::gist_class::holds(std::string_view op, const datum& a, const datum& b, bool& out,
                                        db_error& err) const
{
    for (const auto& [n, f] : calls)
        if (n == op)
            return f(a, b, out, err);
    err = db_error{"XX000", "operator " + std::string(op) + " of GiST class " + name + " has no function"};
    return false;
}

void register_enum(const enum_desc& e)
{
    unregister_base_type(e.id);
    type_info t{};
    t.oid = e.id;
    t.name = e.name;
    t.cat = category::enumeration;
    t.preferred = false;
    t.rep = phys::int32;
    t.element = 0;
    t.array = e.array_id;
    t.length = 4;
    register_type(t, e.labels, e.positions);
    type_info a{};
    a.oid = e.array_id;
    const std::string array_name = "_" + e.name;
    a.name = array_name;
    a.cat = category::array;
    a.preferred = false;
    a.rep = phys::bytes;
    a.element = e.id;
    a.array = 0;
    a.length = -1;
    register_type(a);
}

bool changes_enums(std::span<const catalog_change> changes)
{
    for (const catalog_change& c : changes)
    {
        row_kind k;
        oid id = 0;
        int64_t sub = 0;
        std::string name;
        if (key_parts(c.key, k, id, sub, name) &&
            (k == row_kind::enum_type || k == row_kind::base_type || k == row_kind::opclass || k == row_kind::function))
            return true;
    }
    return false;
}

void catalog::put_extension(const extension_desc& d, std::vector<catalog_change>& out)
{
    writer w;
    w.u(1);
    w.s(d.name);
    w.s(d.owner);
    w.s(d.version);
    w.u(d.schema);
    out.push_back({key_of(row_kind::extension, d.id), w.out});
}

void catalog::drop_extension(oid id, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::extension, id), std::nullopt});
}

void catalog::put_publication(const publication_desc& d, std::vector<catalog_change>& out)
{
    writer w;
    w.u(1);
    w.s(d.name);
    w.s(d.owner);
    w.u((d.all_tables ? 1u : 0u) | (d.insert ? 2u : 0u) | (d.update ? 4u : 0u) | (d.remove ? 8u : 0u) |
        (d.truncate ? 16u : 0u) | (d.via_root ? 32u : 0u) | (d.all_sequences ? 64u : 0u));
    w.u(static_cast<uint8_t>(d.generated));
    w.u(d.tables.size());
    for (const auto& t : d.tables)
    {
        w.u(t.id);
        w.u(t.relation);
        w.u(t.columns.size());
        for (const int16_t c : t.columns)
            w.u(static_cast<uint16_t>(c));
        w.u(t.where ? 1 : 0);
        if (t.where)
            w.s(*t.where);
    }
    w.u(d.schemas.size());
    for (const auto& [id, nsp] : d.schemas)
    {
        w.u(id);
        w.u(nsp);
    }
    out.push_back({key_of(row_kind::publication, d.id), w.out});
}

void catalog::drop_publication(oid id, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::publication, id), std::nullopt});
}

void catalog::put_comment(const comment_desc& d, std::vector<catalog_change>& out)
{
    // An empty comment is COMMENT ... IS NULL: the row goes.
    if (d.text.empty())
        out.push_back({key_of(row_kind::comment, d.object, d.sub), std::nullopt});
    else
    {
        writer w;
        w.u(1);
        w.s(d.text);
        out.push_back({key_of(row_kind::comment, d.object, d.sub), w.out});
    }
}

// A privilege row's key names its grantee and, past a NUL no role name holds, its grantor: one row per grantor.
static std::string privilege_name(const privilege_desc& d)
{
    return d.by_grantee_key ? d.grantee : d.grantee + '\0' + d.grantor;
}

void catalog::drop_privilege(const privilege_desc& d, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::privilege, d.object, 0, privilege_name(d)), std::nullopt});
}

void catalog::put_privilege(const privilege_desc& d, std::vector<catalog_change>& out)
{
    writer w;
    w.u(1);
    w.u(d.rights);
    w.u(d.grant_options);
    w.s(d.grantor);
    w.u(d.order);
    privilege_desc keyed = d;
    keyed.by_grantee_key = false;
    out.push_back({key_of(row_kind::privilege, d.object, 0, privilege_name(keyed)), w.out});
}

void catalog::put_role(const role_desc& d, std::vector<catalog_change>& out)
{
    writer w;
    w.u(1);
    w.s(d.name);
    w.u((d.superuser ? 1u : 0u) | (d.inherit ? 2u : 0u) | (d.createrole ? 4u : 0u) | (d.createdb ? 8u : 0u) |
        (d.login ? 16u : 0u) | (d.replication ? 32u : 0u) | (d.bypassrls ? 64u : 0u));
    w.i(d.connection_limit);
    w.s(d.password);
    w.os(d.valid_until);
    w.u(d.config.size());
    for (const std::string& c : d.config)
        w.s(c);
    w.u(d.members.size());
    for (const role_desc::member& m : d.members)
    {
        w.s(m.name);
        w.s(m.grantor);
        w.u((m.admin ? 1u : 0u) | (m.inherit ? 2u : 0u) | (m.set ? 4u : 0u));
    }
    out.push_back({key_of(row_kind::role, d.id), w.out});
}

void catalog::drop_role(const role_desc& d, std::vector<catalog_change>& out)
{
    out.push_back({key_of(row_kind::role, d.id), std::nullopt});
}

void catalog::initial(std::vector<catalog_change>& out)
{
    put_schema({pg_catalog_namespace, "pg_catalog", "socketley"}, out);
    put_schema({public_namespace, "public", "socketley"}, out);
    put_schema({13000, "information_schema", "socketley"}, out);
}

bool catalog::apply_row(catalog_view& v, std::string_view key, const std::string* row)
{
    row_kind k;
    oid id = 0;
    int64_t sub = 0;
    std::string name;
    if (!key_parts(key, k, id, sub, name))
        return false;
    switch (k)
    {
    case row_kind::schema:
    {
        std::erase_if(v.m_schemas, [&](const schema_desc& s) { return s.id == id; });
        if (!row)
            return true;
        reader r{*row};
        schema_desc d;
        d.id = id;
        if (r.u() != 1)
            return false;
        d.name = r.s();
        d.owner = r.s();
        if (!r.ok)
            return false;
        v.m_schemas.push_back(std::move(d));
        return true;
    }
    case row_kind::relation:
    {
        std::erase_if(v.m_relations, [&](const std::shared_ptr<const relation_desc>& x) { return x->id == id; });
        if (!row)
            return true;
        auto d = std::make_shared<relation_desc>();
        if (!decode(*row, *d) || d->id != id)
            return false;
        register_row_type(*d);
        v.m_relations.push_back(std::move(d));
        return true;
    }
    case row_kind::enum_type:
    {
        std::erase_if(v.m_enums, [&](const enum_desc& e) { return e.id == id; });
        if (!row)
            return true;
        reader r{*row};
        enum_desc d;
        d.id = id;
        const uint64_t version = r.u();
        if (version < 1 || version > 3)
            return false;
        d.array_id = static_cast<oid>(r.u());
        d.schema = static_cast<oid>(r.u());
        d.name = r.s();
        if (version == 3)
            d.owner = r.s();
        d.labels.resize(r.count());
        for (std::string& l : d.labels)
            l = r.s();
        // Version 1 kept no positions: its labels sit where CREATE TYPE puts them.
        d.positions.resize(version >= 2 ? r.count() : d.labels.size());
        for (size_t k = 0; k < d.positions.size(); ++k)
            d.positions[k] = version >= 2 ? static_cast<int32_t>(r.i()) : enum_position(k);
        if (!r.ok || d.positions.size() != d.labels.size())
            return false;
        register_enum(d);
        v.m_enums.push_back(std::move(d));
        return true;
    }
    case row_kind::range_type:
    {
        std::erase_if(v.m_ranges, [&](const range_desc& x) { return x.id == id; });
        if (!row)
            return true;
        reader r{*row};
        range_desc d;
        d.id = id;
        if (r.u() != 1)
            return false;
        d.array_id = static_cast<oid>(r.u());
        d.multi_id = static_cast<oid>(r.u());
        d.multi_array_id = static_cast<oid>(r.u());
        d.schema = static_cast<oid>(r.u());
        d.name = r.s();
        d.multi_name = r.s();
        d.subtype.oid = static_cast<type_oid>(r.u());
        d.subtype.typmod = static_cast<int32_t>(r.i());
        d.collation = static_cast<oid>(r.u());
        d.canonical = static_cast<oid>(r.u());
        d.subtype_diff = static_cast<oid>(r.u());
        d.owner = r.s();
        if (!r.ok)
            return false;
        register_range_type(d);
        v.m_ranges.push_back(std::move(d));
        return true;
    }
    case row_kind::operator_:
    {
        std::erase_if(v.m_operators, [&](const operator_desc& x) { return x.id == id; });
        if (!row)
            return true;
        reader r{*row};
        operator_desc d;
        d.id = id;
        if (r.u() != 1)
            return false;
        d.schema = static_cast<oid>(r.u());
        d.name = r.s();
        d.left = static_cast<type_oid>(r.u());
        d.right = static_cast<type_oid>(r.u());
        d.result = static_cast<type_oid>(r.u());
        d.function = static_cast<oid>(r.u());
        d.commutator = static_cast<oid>(r.u());
        d.negator = static_cast<oid>(r.u());
        d.restrict_ = r.s();
        d.join = r.s();
        const uint64_t flags = r.u();
        d.hashes = flags & 1;
        d.merges = flags & 2;
        d.owner = r.s();
        if (!r.ok)
            return false;
        v.m_operators.push_back(std::move(d));
        return true;
    }
    case row_kind::base_type:
    {
        std::erase_if(v.m_base_types, [&](const base_type_desc& x) { return x.id == id; });
        if (!row)
            return true;
        reader r{*row};
        base_type_desc d;
        d.id = id;
        if (r.u() != 1)
            return false;
        d.array_id = static_cast<oid>(r.u());
        d.schema = static_cast<oid>(r.u());
        d.name = r.s();
        d.owner = r.s();
        for (oid* f : {&d.input, &d.output, &d.receive, &d.send, &d.typmod_in, &d.typmod_out, &d.analyze})
            *f = static_cast<oid>(r.u());
        d.length = static_cast<int16_t>(r.i());
        for (char* c : {&d.category, &d.align, &d.storage, &d.delimiter})
            *c = static_cast<char>(r.u());
        const uint64_t flags = r.u();
        d.preferred = flags & 1;
        d.by_value = flags & 2;
        d.collatable = flags & 4;
        d.element = static_cast<oid>(r.u());
        d.default_ = r.os();
        if (!r.ok)
            return false;
        v.m_base_types.push_back(std::move(d));
        return true;
    }
    case row_kind::opclass:
    {
        std::erase_if(v.m_opclasses, [&](const opclass_desc& x) { return x.id == id; });
        if (!row)
            return true;
        reader r{*row};
        opclass_desc d;
        d.id = id;
        const uint64_t version = r.u();
        if (version < 1 || version > 2)
            return false;
        d.schema = static_cast<oid>(r.u());
        d.name = r.s();
        d.family = r.s();
        d.method = r.s();
        d.owner = r.s();
        d.type = static_cast<type_oid>(r.u());
        d.is_default = r.b();
        for (auto* l : {&d.operators, &d.functions})
        {
            l->resize(r.count());
            for (auto& [k, f] : *l)
            {
                k = static_cast<int16_t>(r.i());
                f = static_cast<oid>(r.u());
            }
        }
        if (version >= 2)
        {
            d.ordering.resize(r.count());
            for (int16_t& n : d.ordering)
                n = static_cast<int16_t>(r.i());
        }
        if (!r.ok)
            return false;
        v.m_opclasses.push_back(std::move(d));
        return true;
    }
    case row_kind::cast:
    {
        std::erase_if(v.m_casts, [&](const cast_desc& x) { return x.id == id; });
        if (!row)
            return true;
        reader r{*row};
        cast_desc d;
        d.id = id;
        if (r.u() != 1)
            return false;
        d.source = static_cast<type_oid>(r.u());
        d.target = static_cast<type_oid>(r.u());
        d.function = static_cast<oid>(r.u());
        d.method = static_cast<char>(r.u());
        d.context = static_cast<char>(r.u());
        if (!r.ok)
            return false;
        v.m_casts.push_back(std::move(d));
        return true;
    }
    case row_kind::domain:
    {
        std::erase_if(v.m_domains, [&](const domain_desc& x) { return x.id == id; });
        if (!row)
            return true;
        reader r{*row};
        domain_desc d;
        d.id = id;
        const uint64_t version = r.u();
        if (version != 1 && version != 2)
            return false;
        d.array_id = static_cast<oid>(r.u());
        d.schema = static_cast<oid>(r.u());
        d.name = r.s();
        d.owner = r.s();
        d.base = r.t();
        d.collation = static_cast<oid>(r.u());
        d.not_null = r.b();
        d.not_null_id = static_cast<oid>(r.u());
        d.not_null_name = r.s();
        d.default_sql = r.os();
        d.checks.resize(r.count());
        for (domain_desc::check& c : d.checks)
        {
            c.id = static_cast<oid>(r.u());
            c.name = r.s();
            c.sql = r.s();
            c.validated = r.b();
        }
        if (version >= 2)
            d.base_domain = static_cast<oid>(r.u());
        if (!r.ok)
            return false;
        register_domain(d);
        v.m_domains.push_back(std::move(d));
        return true;
    }
    case row_kind::collation:
    {
        std::erase_if(v.m_collations, [&](const collation_desc& x) { return x.id == id; });
        if (!row)
            return true;
        reader r{*row};
        collation_desc d;
        d.id = id;
        if (r.u() != 1)
            return false;
        d.schema = static_cast<oid>(r.u());
        d.name = r.s();
        d.owner = r.s();
        d.provider = static_cast<char>(r.u());
        d.deterministic = r.b();
        d.locale = r.s();
        d.rules = r.s();
        d.version = r.s();
        if (!r.ok)
            return false;
        // A build without ICU keeps the row and orders by the bytes, as a collation it cannot open.
        std::string why;
        register_collation(d, why);
        v.m_collations.push_back(std::move(d));
        return true;
    }
    case row_kind::function:
    {
        std::erase_if(v.m_functions, [&](const function_desc& x) { return x.id == id; });
        if (!row)
            return true;
        reader r{*row};
        function_desc d;
        d.id = id;
        if (r.u() != 1)
            return false;
        d.schema = static_cast<oid>(r.u());
        d.name = r.s();
        d.owner = r.s();
        d.args.resize(r.count());
        for (function_desc::arg& a : d.args)
        {
            a.name = r.s();
            a.type = r.t();
            a.mode = static_cast<char>(r.u());
            a.default_sql = r.os();
        }
        d.result = r.t();
        d.returns_set = r.b();
        d.procedure = r.b();
        d.language = r.s();
        d.body = r.s();
        d.volatility = static_cast<char>(r.u());
        d.strict = r.b();
        d.security_definer = r.b();
        d.leakproof = r.b();
        d.parallel = static_cast<char>(r.u());
        uint64_t bits = r.u();
        std::memcpy(&d.cost, &bits, 8);
        bits = r.u();
        std::memcpy(&d.rows, &bits, 8);
        d.config.resize(r.count());
        for (std::string& c : d.config)
            c = r.s();
        if (!r.ok)
            return false;
        v.m_functions.push_back(std::move(d));
        return true;
    }
    case row_kind::publication:
    {
        std::erase_if(v.m_publications, [&](const publication_desc& x) { return x.id == id; });
        if (!row)
            return true;
        reader r{*row};
        publication_desc d;
        d.id = id;
        if (r.u() != 1)
            return false;
        d.name = r.s();
        d.owner = r.s();
        const uint64_t f = r.u();
        d.all_tables = f & 1;
        d.insert = f & 2;
        d.update = f & 4;
        d.remove = f & 8;
        d.truncate = f & 16;
        d.via_root = f & 32;
        d.all_sequences = f & 64;
        d.generated = static_cast<char>(r.u());
        d.tables.resize(r.count());
        for (auto& t : d.tables)
        {
            t.id = static_cast<oid>(r.u());
            t.relation = static_cast<oid>(r.u());
            t.columns.resize(r.count());
            for (int16_t& c : t.columns)
                c = static_cast<int16_t>(r.u());
            if (r.u())
                t.where = r.s();
        }
        d.schemas.resize(r.count());
        for (auto& [sid, nsp] : d.schemas)
        {
            sid = static_cast<oid>(r.u());
            nsp = static_cast<oid>(r.u());
        }
        if (!r.ok)
            return false;
        v.m_publications.push_back(std::move(d));
        return true;
    }
    case row_kind::extension:
    {
        std::erase_if(v.m_extensions, [&](const extension_desc& x) { return x.id == id; });
        if (!row)
            return true;
        reader r{*row};
        extension_desc d;
        d.id = id;
        if (r.u() != 1)
            return false;
        d.name = r.s();
        d.owner = r.s();
        d.version = r.s();
        d.schema = static_cast<oid>(r.u());
        if (!r.ok)
            return false;
        v.m_extensions.push_back(std::move(d));
        return true;
    }
    case row_kind::comment:
    {
        std::erase_if(v.m_comments, [&](const comment_desc& c) { return c.object == id && c.sub == sub; });
        if (!row)
            return true;
        reader r{*row};
        if (r.u() != 1)
            return false;
        comment_desc d{id, static_cast<int16_t>(sub), r.s()};
        if (!r.ok)
            return false;
        v.m_comments.push_back(std::move(d));
        return true;
    }
    case row_kind::refs:
    {
        v.m_refs.erase(id);
        if (!row)
            return true;
        reader r{*row};
        if (r.u() != 1)
            return false;
        catalog_view::role_refs refs(r.count());
        for (auto& [role, n] : refs)
        {
            role = r.s();
            n = static_cast<uint32_t>(r.u());
        }
        if (!r.ok)
            return false;
        v.m_refs.emplace(id, std::move(refs));
        return true;
    }
    case row_kind::database:
    {
        std::erase_if(v.m_databases, [&](const database_desc& d) { return d.id == id; });
        if (!row)
            return true;
        reader r{*row};
        // Version 2 adds the owning shard (a row of version 1 is shard 0's), 3 the database a participant serves.
        const uint64_t version = r.u();
        if (version < 1 || version > 3)
            return false;
        database_desc d;
        d.id = id;
        d.name = r.s();
        d.owner = r.s();
        d.encoding = static_cast<int32_t>(r.i());
        d.collate = r.s();
        d.ctype = r.s();
        d.is_template = r.b();
        d.allow_connections = r.b();
        d.connection_limit = static_cast<int32_t>(r.i());
        if (version >= 2)
            d.shard = static_cast<uint32_t>(r.u());
        if (version >= 3)
            d.part_of = static_cast<oid>(r.u());
        if (!r.ok)
            return false;
        v.m_databases.push_back(std::move(d));
        return true;
    }
    case row_kind::statistic:
    {
        v.m_stats.erase(id);
        if (!row)
            return true;
        reader r{*row};
        if (r.u() != 1)
            return false;
        const auto f = [&r] {
            const uint64_t bits = r.u();
            double v;
            std::memcpy(&v, &bits, sizeof v);
            return v;
        };
        table_stats d;
        d.rows = f();
        d.pages = f();
        d.columns.resize(r.count());
        for (table_stats::column& c : d.columns)
        {
            c.null_frac = f();
            c.distinct = f();
            c.common.resize(r.count());
            for (std::string& x : c.common)
                x = r.s();
            c.common_freq.resize(r.count());
            for (double& x : c.common_freq)
                x = f();
            c.bounds.resize(r.count());
            for (std::string& x : c.bounds)
                x = r.s();
        }
        if (!r.ok)
            return false;
        v.m_stats[id] = std::move(d);
        return true;
    }
    case row_kind::privilege:
    {
        const size_t nul = name.find('\0');
        const bool old = nul == std::string::npos;
        const std::string grantee = name.substr(0, nul), grantor = old ? std::string() : name.substr(nul + 1);
        std::erase_if(v.m_privileges, [&](const privilege_desc& p) {
            return p.object == id && p.grantee == grantee && p.by_grantee_key == old && (old || p.grantor == grantor);
        });
        if (!row)
            return true;
        reader r{*row};
        if (r.u() != 1)
            return false;
        privilege_desc d;
        d.object = id;
        d.grantee = grantee;
        d.by_grantee_key = old;
        d.rights = static_cast<uint32_t>(r.u());
        d.grant_options = static_cast<uint32_t>(r.u());
        d.grantor = r.s();
        d.order = static_cast<uint32_t>(r.u());
        if (!r.ok)
            return false;
        v.m_privileges.push_back(std::move(d));
        return true;
    }
    case row_kind::role:
    {
        std::erase_if(v.m_roles, [&](const role_desc& d) { return d.id == id; });
        if (!row)
            return true;
        reader r{*row};
        if (r.u() != 1)
            return false;
        role_desc d;
        d.id = id;
        d.name = r.s();
        const uint64_t f = r.u();
        d.superuser = f & 1;
        d.inherit = f & 2;
        d.createrole = f & 4;
        d.createdb = f & 8;
        d.login = f & 16;
        d.replication = f & 32;
        d.bypassrls = f & 64;
        d.connection_limit = static_cast<int32_t>(r.i());
        d.password = r.s();
        d.valid_until = r.os();
        for (uint64_t n = r.u(); r.ok && n > 0; --n)
            d.config.push_back(r.s());
        for (uint64_t n = r.u(); r.ok && n > 0; --n)
        {
            role_desc::member m;
            m.name = r.s();
            m.grantor = r.s();
            const uint64_t mf = r.u();
            m.admin = mf & 1;
            m.inherit = mf & 2;
            m.set = mf & 4;
            d.members.push_back(std::move(m));
        }
        if (!r.ok)
            return false;
        v.m_roles.push_back(std::move(d));
        return true;
    }
    }
    return false;
}

void catalog::reindex(catalog_view& v)
{
    std::sort(v.m_privileges.begin(), v.m_privileges.end(), [](const privilege_desc& a, const privilege_desc& b) {
        return a.object != b.object ? a.object < b.object : a.grantee < b.grantee;
    });
    for (const role_desc& r : v.m_roles)
        v.m_next_oid = std::max<oid>(v.m_next_oid, r.id + 1);
    std::sort(v.m_relations.begin(), v.m_relations.end(),
              [](const auto& a, const auto& b) { return a->id < b->id; });
    if (!v.m_base_types.empty() ||
        std::any_of(v.m_ranges.begin(), v.m_ranges.end(), [](const range_desc& r) { return r.canonical != 0; }))
        register_base_types(v);
    v.m_by_oid.clear();
    v.m_by_tree.clear();
    v.m_by_row_type.clear();
    v.m_partitions.clear();
    for (size_t i = 0; i < v.m_relations.size(); ++i)
    {
        const relation_desc& r = *v.m_relations[i];
        v.m_by_oid[r.id] = i;
        if (r.partition_of)
            v.m_partitions[r.partition_of].push_back(i);
        if (has_row_type(r))
            v.m_by_row_type[row_type_of(r)] = i;
        if (r.tree)
            v.m_by_tree[r.tree] = i;
        v.m_next_oid = std::max<oid>(v.m_next_oid, r.id + 1);
        for (const index_desc& x : r.indexes)
            v.m_next_oid = std::max<oid>(v.m_next_oid, x.id + 1);
    }
}

step catalog::view_at(const snapshot& s, std::shared_ptr<const catalog_view>& out, std::function<void()> ready)
{
    const uint64_t ts = s.at().commit_ts;
    if (m_cached && m_cached->m_commit_ts == ts)
    {
        out = m_cached;
        return step::row;
    }
    // A view of another state being read is started again for this one.
    if (!m_building || m_building_ts != ts)
    {
        m_building = std::make_shared<catalog_view>();
        m_building->m_commit_ts = ts;
        m_building_ts = ts;
        std::string from;
        keys::put_int(from, static_cast<int64_t>(row_kind::schema));
        m_reading = m_store.scan(s, catalog_tree, from, false);
    }
    std::string_view key;
    row_view row;
    for (;;)
    {
        const step st = m_reading->next(key, row);
        if (st == step::end)
            break;
        if (st == step::wait)
        {
            m_reading->when_ready(std::move(ready));
            return step::wait;
        }
        if (st == step::error)
        {
            m_error = "the catalog tree does not read";
            m_building.reset();
            m_reading.reset();
            return step::error;
        }
        const std::string bytes(row.bytes);
        if (!apply_row(*m_building, key, &bytes))
        {
            row_kind k{};
            oid id = 0;
            int64_t sub = 0;
            std::string name;
            m_error = key_parts(key, k, id, sub, name)
                          ? "a catalog row of kind " + std::to_string(static_cast<int>(k)) + " for OID " +
                                std::to_string(id) + " does not decode (" + std::to_string(bytes.size()) + " bytes)"
                          : std::string("a catalog key does not decode");
            m_building.reset();
            m_reading.reset();
            return step::error;
        }
    }
    reindex(*m_building);
    m_cached = std::move(m_building);
    m_reading.reset();
    out = m_cached;
    return step::row;
}

std::vector<catalog_change> catalog::global_rows(const catalog_view& v)
{
    std::vector<catalog_change> out;
    for (const database_desc& d : v.m_databases)
        put_database(d, out);
    for (const role_desc& r : v.m_roles)
        put_role(r, out);
    for (const privilege_desc& p : v.m_privileges)
        put_privilege(p, out);
    for (const comment_desc& c : v.m_comments)
        put_comment(c, out);
    for (const auto& [db, refs] : v.m_refs)
        put_refs(db, refs, out);
    return out;
}

std::shared_ptr<const catalog_view> catalog::with(const catalog_view& base, const std::vector<catalog_change>& changes)
{
    auto v = std::make_shared<catalog_view>(base);
    for (const catalog_change& c : changes)
        if (!apply_row(*v, c.key, c.row ? &*c.row : nullptr))
            return nullptr;
    reindex(*v);
    return v;
}


// ── the system catalogs ─────────────────────────────────────────────────────

namespace
{

struct system_table
{
    oid id;
    oid schema;
    const char* name;
    std::vector<std::pair<const char*, type_oid>> columns;
};

const std::vector<system_table>& system_tables()
{
    constexpr type_oid O = types::oid, N = types::name, C = types::char_, B = types::bool_, I2 = types::int2,
                       I4 = types::int4, I8 = types::int8, F4 = types::float4, T = types::text, I2A = types::int2_array,
                       OA = types::oid_array, TA = types::text_array,
                       ACL = types::aclitem_array;
    constexpr oid pc = pg_catalog_namespace, is = information_schema_namespace;
    static const std::vector<system_table> t{
        {2615, pc, "pg_namespace", {{"oid", O}, {"nspname", N}, {"nspowner", O}, {"nspacl", ACL}}},
        {1259, pc, "pg_class",
         {{"oid", O}, {"relname", N}, {"relnamespace", O}, {"reltype", O}, {"reloftype", O}, {"relowner", O},
          {"relam", O}, {"relfilenode", O}, {"reltablespace", O}, {"relpages", I4}, {"reltuples", F4},
          {"relallvisible", I4}, {"relallfrozen", I4}, {"reltoastrelid", O}, {"relhasindex", B}, {"relisshared", B}, {"relpersistence", C},
          {"relkind", C}, {"relnatts", I2}, {"relchecks", I2}, {"relhasrules", B}, {"relhastriggers", B},
          {"relhassubclass", B}, {"relrowsecurity", B}, {"relforcerowsecurity", B}, {"relispopulated", B},
          {"relreplident", C}, {"relispartition", B}, {"relrewrite", O}, {"relfrozenxid", O}, {"relminmxid", O},
          {"relacl", ACL}, {"reloptions", TA}, {"relpartbound", T}}},
        {1249, pc, "pg_attribute",
         {{"attrelid", O}, {"attname", N}, {"atttypid", O}, {"attlen", I2}, {"attnum", I2}, {"atttypmod", I4},
          {"attndims", I2}, {"attbyval", B}, {"attalign", C}, {"attstorage", C}, {"attcompression", C},
          {"attnotnull", B}, {"atthasdef", B}, {"atthasmissing", B}, {"attidentity", C}, {"attgenerated", C},
          {"attisdropped", B}, {"attislocal", B}, {"attinhcount", I2}, {"attcollation", O}, {"attstattarget", I2},
          {"attacl", ACL}, {"attoptions", TA}, {"attfdwoptions", TA}, {"attmissingval", T}}},
        {1247, pc, "pg_type",
         {{"oid", O}, {"typname", N}, {"typnamespace", O}, {"typowner", O}, {"typlen", I2}, {"typbyval", B},
          {"typtype", C}, {"typcategory", C}, {"typispreferred", B}, {"typisdefined", B}, {"typdelim", C},
          {"typrelid", O}, {"typsubscript", O}, {"typelem", O}, {"typarray", O}, {"typinput", types::regproc},
          {"typoutput", types::regproc}, {"typreceive", types::regproc}, {"typsend", types::regproc}, {"typmodin", O},
          {"typmodout", O}, {"typanalyze", O}, {"typalign", C},
          {"typstorage", C}, {"typnotnull", B}, {"typbasetype", O}, {"typtypmod", I4}, {"typndims", I4},
          {"typcollation", O}, {"typdefaultbin", T}, {"typdefault", T}, {"typacl", ACL}}},
        {2610, pc, "pg_index",
         {{"indexrelid", O}, {"indrelid", O}, {"indnatts", I2}, {"indnkeyatts", I2}, {"indisunique", B},
          {"indnullsnotdistinct", B}, {"indisprimary", B}, {"indisexclusion", B}, {"indimmediate", B},
          {"indisclustered", B}, {"indisvalid", B}, {"indcheckxmin", B}, {"indisready", B}, {"indislive", B},
          {"indisreplident", B}, {"indkey", types::int2vector}, {"indcollation", types::oidvector},
          {"indclass", types::oidvector}, {"indoption", types::int2vector},
          {"indexprs", T}, {"indpred", T}}},
        {2606, pc, "pg_constraint",
         {{"oid", O}, {"conname", N}, {"connamespace", O}, {"contype", C}, {"condeferrable", B}, {"condeferred", B},
          {"conenforced", B}, {"convalidated", B}, {"conrelid", O}, {"contypid", O}, {"conindid", O},
          {"conparentid", O}, {"confrelid", O}, {"confupdtype", C}, {"confdeltype", C}, {"confmatchtype", C},
          {"conislocal", B}, {"coninhcount", I2}, {"connoinherit", B}, {"conperiod", B}, {"conkey", I2A},
          {"confkey", I2A}, {"conpfeqop", OA}, {"conppeqop", OA}, {"conffeqop", OA}, {"confdelsetcols", I2A},
          {"conexclop", OA}, {"conbin", T}}},
        {2604, pc, "pg_attrdef", {{"oid", O}, {"adrelid", O}, {"adnum", I2}, {"adbin", T}}},
        {2609, pc, "pg_description", {{"objoid", O}, {"classoid", O}, {"objsubid", I4}, {"description", T}}},
        {3079, pc, "pg_extension",
         {{"oid", O}, {"extname", N}, {"extowner", O}, {"extnamespace", O}, {"extrelocatable", B},
          {"extversion", T}, {"extconfig", OA}, {"extcondition", TA}}},
        {3501, pc, "pg_enum", {{"oid", O}, {"enumtypid", O}, {"enumsortorder", F4}, {"enumlabel", N}}},
        // Extended statistics, publications and triggers: none here, but psql's \d reads their catalogs.
        {3381, pc, "pg_statistic_ext",
         {{"oid", O}, {"stxrelid", O}, {"stxname", N}, {"stxnamespace", O}, {"stxowner", O}, {"stxkeys", I2A},
          {"stxstattarget", I2}, {"stxkind", TA}, {"stxexprs", T}}},
        {6104, pc, "pg_publication",
         {{"oid", O}, {"pubname", N}, {"pubowner", O}, {"puballtables", B}, {"puballsequences", B}, {"pubinsert", B}, {"pubupdate", B},
          {"pubdelete", B}, {"pubtruncate", B}, {"pubviaroot", B}, {"pubgencols", C}}},
        {6237, pc, "pg_publication_namespace", {{"oid", O}, {"pnpubid", O}, {"pnnspid", O}}},
        {6106, pc, "pg_publication_rel", {{"oid", O}, {"prpubid", O}, {"prrelid", O}, {"prexcept", B}, {"prqual", T}, {"prattrs", types::int2vector}}},
        {2620, pc, "pg_trigger",
         {{"oid", O}, {"tgrelid", O}, {"tgparentid", O}, {"tgname", N}, {"tgfoid", O}, {"tgtype", I2},
          {"tgenabled", C}, {"tgisinternal", B}, {"tgconstrrelid", O}, {"tgconstrindid", O}, {"tgconstraint", O},
          {"tgdeferrable", B}, {"tginitdeferred", B}, {"tgnargs", I2}, {"tgattr", I2A}, {"tgargs", T}, {"tgqual", T},
          {"tgoldtable", N}, {"tgnewtable", N}}},
        {2611, pc, "pg_inherits", {{"inhrelid", O}, {"inhparent", O}, {"inhseqno", I4}, {"inhdetachpending", B}}},
        {3350, pc, "pg_partitioned_table",
         {{"partrelid", O}, {"partstrat", C}, {"partnatts", I2}, {"partdefid", O}, {"partattrs", types::int2vector},
          {"partclass", types::oidvector}, {"partcollation", types::oidvector}, {"partexprs", T}}},
        {2601, pc, "pg_am", {{"oid", O}, {"amname", N}, {"amhandler", O}, {"amtype", C}}},
        // What pg_dump and psql read of objects this database has none of a user's (operators, casts, text search,
        // foreign servers, rules, subscriptions, large objects ...): empty, or the built-in rows where they matter.
        {3394, pc, "pg_init_privs", {{"objoid", O}, {"classoid", O}, {"objsubid", I4}, {"privtype", C}, {"initprivs", ACL}}},
        {2612, pc, "pg_language",
         {{"oid", O}, {"lanname", N}, {"lanowner", O}, {"lanispl", B}, {"lanpltrusted", B}, {"lanplcallfoid", O},
          {"laninline", O}, {"lanvalidator", O}, {"lanacl", ACL}}},
        {2617, pc, "pg_operator",
         {{"oid", O}, {"oprname", N}, {"oprnamespace", O}, {"oprowner", O}, {"oprkind", C}, {"oprcanmerge", B},
          {"oprcanhash", B}, {"oprleft", O}, {"oprright", O}, {"oprresult", O}, {"oprcom", O}, {"oprnegate", O},
          {"oprcode", types::regproc}, {"oprrest", types::regproc}, {"oprjoin", types::regproc}}},
        {2753, pc, "pg_opfamily", {{"oid", O}, {"opfmethod", O}, {"opfname", N}, {"opfnamespace", O}, {"opfowner", O}}},
        {2602, pc, "pg_amop",
         {{"oid", O}, {"amopfamily", O}, {"amoplefttype", O}, {"amoprighttype", O}, {"amopstrategy", I2},
          {"amoppurpose", C}, {"amopopr", O}, {"amopmethod", O}, {"amopsortfamily", O}}},
        {2603, pc, "pg_amproc",
         {{"oid", O}, {"amprocfamily", O}, {"amproclefttype", O}, {"amprocrighttype", O}, {"amprocnum", I2},
          {"amproc", types::regproc}}},
        {3601, pc, "pg_ts_parser",
         {{"oid", O}, {"prsname", N}, {"prsnamespace", O}, {"prsstart", types::regproc}, {"prstoken", types::regproc},
          {"prsend", types::regproc}, {"prsheadline", types::regproc}, {"prslextype", types::regproc}}},
        {3764, pc, "pg_ts_template",
         {{"oid", O}, {"tmplname", N}, {"tmplnamespace", O}, {"tmplinit", types::regproc}, {"tmpllexize", types::regproc}}},
        {3600, pc, "pg_ts_dict",
         {{"oid", O}, {"dictname", N}, {"dictnamespace", O}, {"dictowner", O}, {"dicttemplate", O}, {"dictinitoption", T}}},
        {3602, pc, "pg_ts_config", {{"oid", O}, {"cfgname", N}, {"cfgnamespace", O}, {"cfgowner", O}, {"cfgparser", O}}},
        {2328, pc, "pg_foreign_data_wrapper",
         {{"oid", O}, {"fdwname", N}, {"fdwowner", O}, {"fdwhandler", O}, {"fdwvalidator", O}, {"fdwconnection", O}, {"fdwacl", ACL},
          {"fdwoptions", TA}}},
        {1417, pc, "pg_foreign_server",
         {{"oid", O}, {"srvname", N}, {"srvowner", O}, {"srvfdw", O}, {"srvtype", T}, {"srvversion", T}, {"srvacl", ACL},
          {"srvoptions", TA}}},
        {3118, pc, "pg_foreign_table", {{"ftrelid", O}, {"ftserver", O}, {"ftoptions", TA}}},
        {1418, pc, "pg_user_mapping", {{"oid", O}, {"umuser", O}, {"umserver", O}, {"umoptions", TA}}},
        {826, pc, "pg_default_acl",
         {{"oid", O}, {"defaclrole", O}, {"defaclnamespace", O}, {"defaclobjtype", C}, {"defaclacl", ACL}}},
        {2607, pc, "pg_conversion",
         {{"oid", O}, {"conname", N}, {"connamespace", O}, {"conowner", O}, {"conforencoding", I4},
          {"contoencoding", I4}, {"conproc", types::regproc}, {"condefault", B}}},
        {2605, pc, "pg_cast",
         {{"oid", O}, {"castsource", O}, {"casttarget", O}, {"castfunc", O}, {"castcontext", C}, {"castmethod", C}}},
        {3576, pc, "pg_transform",
         {{"oid", O}, {"trftype", O}, {"trflang", O}, {"trffromsql", types::regproc}, {"trftosql", types::regproc}}},
        {3466, pc, "pg_event_trigger",
         {{"oid", O}, {"evtname", N}, {"evtevent", N}, {"evtowner", O}, {"evtfoid", O}, {"evtenabled", C},
          {"evttags", TA}}},
        {2618, pc, "pg_rewrite",
         {{"oid", O}, {"rulename", N}, {"ev_class", O}, {"ev_type", C}, {"ev_enabled", C}, {"is_instead", B},
          {"ev_qual", T}, {"ev_action", T}}},
        {6100, pc, "pg_subscription",
         {{"oid", O}, {"subdbid", O}, {"subskiplsn", T}, {"subname", N}, {"subowner", O}, {"subenabled", B},
          {"subbinary", B}, {"substream", C}, {"subtwophasestate", C}, {"subdisableonerr", B},
          {"subpasswordrequired", B}, {"subrunasowner", B}, {"subfailover", B}, {"subretaindeadtuples", B},
          {"submaxretention", I4}, {"subretentionactive", B}, {"subserver", O}, {"subconninfo", T}, {"subslotname", N},
          {"subsynccommit", T}, {"subwalrcvtimeout", T}, {"subpublications", TA}, {"suborigin", T}}},
        {3592, pc, "pg_shseclabel", {{"objoid", O}, {"classoid", O}, {"provider", T}, {"label", T}}},
        {2396, pc, "pg_shdescription", {{"objoid", O}, {"classoid", O}, {"description", T}}},
        {2964, pc, "pg_db_role_setting", {{"setdatabase", O}, {"setrole", O}, {"setconfig", TA}}},
        {2995, pc, "pg_largeobject_metadata", {{"oid", O}, {"lomowner", O}, {"lomacl", ACL}}},
        {3596, pc, "pg_seclabel",
         {{"objoid", O}, {"classoid", O}, {"objsubid", I4}, {"provider", T}, {"label", T}}},
        {12010, pc, "pg_seclabels",
         {{"objoid", O}, {"classoid", O}, {"objsubid", I4}, {"objtype", T}, {"objnamespace", O}, {"objname", T},
          {"provider", T}, {"label", T}}},
        // The dependencies pg_dump and ORMs ask after: a sequence's owning column, 'i' for identity, 'a' for serial.
        {2608, pc, "pg_depend",
         {{"classid", O}, {"objid", O}, {"objsubid", I4}, {"refclassid", O}, {"refobjid", O}, {"refobjsubid", I4},
          {"deptype", C}}},
        {2616, pc, "pg_opclass",
         {{"oid", O}, {"opcmethod", O}, {"opcname", N}, {"opcnamespace", O}, {"opcowner", O}, {"opcfamily", O},
          {"opcintype", O}, {"opcdefault", B}, {"opckeytype", O}}},
        {1213, pc, "pg_tablespace", {{"oid", O}, {"spcname", N}, {"spcowner", O}, {"spcacl", ACL}, {"spcoptions", TA}}},
        {3541, pc, "pg_range",
         {{"rngtypid", O}, {"rngsubtype", O}, {"rngmultitypid", O}, {"rngcollation", O}, {"rngsubopc", O},
          {"rngconstruct2", types::regproc}, {"rngconstruct3", types::regproc}, {"rngmltconstruct0", types::regproc},
          {"rngmltconstruct1", types::regproc}, {"rngmltconstruct2", types::regproc}, {"rngcanonical", O}, {"rngsubdiff", O}}},
        {3456, pc, "pg_collation",
         {{"oid", O}, {"collname", N}, {"collnamespace", O}, {"collowner", O}, {"collprovider", C},
          {"collisdeterministic", B}, {"collencoding", I4}, {"collcollate", T}, {"collctype", T}, {"colllocale", T},
          {"collicurules", T}, {"collversion", T}}},
        {2224, pc, "pg_sequence",
         {{"seqrelid", O}, {"seqtypid", O}, {"seqstart", I8}, {"seqincrement", I8}, {"seqmax", I8}, {"seqmin", I8},
          {"seqcache", I8}, {"seqcycle", B}}},
        {1262, pc, "pg_database",
         {{"oid", O}, {"datname", N}, {"datdba", O}, {"encoding", I4}, {"datlocprovider", C}, {"datistemplate", B},
          {"datallowconn", B}, {"dathasloginevt", B}, {"datconnlimit", I4}, {"datfrozenxid", O}, {"datminmxid", O}, {"dattablespace", O},
          {"datcollate", T}, {"datctype", T}, {"datlocale", T}, {"daticurules", T}, {"datcollversion", T},
          {"datacl", ACL}}},
        {1255, pc, "pg_proc",
         {{"oid", O}, {"proname", N}, {"pronamespace", O}, {"proowner", O}, {"prolang", O}, {"procost", F4},
          {"prorows", F4}, {"provariadic", O}, {"prosupport", types::regproc}, {"prokind", C}, {"prosecdef", B},
          {"proleakproof", B}, {"proisstrict", B}, {"proretset", B}, {"provolatile", C}, {"proparallel", C},
          {"pronargs", I2}, {"pronargdefaults", I2}, {"prorettype", O}, {"proargtypes", types::oidvector}, {"proallargtypes", OA},
          {"proargmodes", T}, {"proargnames", TA}, {"proargdefaults", T}, {"protrftypes", OA}, {"prosrc", T},
          {"probin", T}, {"prosqlbody", T}, {"proconfig", TA}, {"proacl", ACL}}},
        {12001, pc, "pg_roles",
         {{"rolname", N}, {"rolsuper", B}, {"rolinherit", B}, {"rolcreaterole", B}, {"rolcreatedb", B},
          {"rolcanlogin", B}, {"rolreplication", B}, {"rolconnlimit", I4}, {"rolpassword", T}, {"rolvaliduntil", T},
          {"rolbypassrls", B}, {"rolconfig", TA}, {"oid", O}}},
        {3256, pc, "pg_policy",
         {{"oid", O}, {"polname", N}, {"polrelid", O}, {"polcmd", C}, {"polpermissive", B}, {"polroles", OA},
          {"polqual", T}, {"polwithcheck", T}}},
        {1260, pc, "pg_authid",
         {{"oid", O}, {"rolname", N}, {"rolsuper", B}, {"rolinherit", B}, {"rolcreaterole", B}, {"rolcreatedb", B},
          {"rolcanlogin", B}, {"rolreplication", B}, {"rolbypassrls", B}, {"rolconnlimit", I4}, {"rolpassword", T},
          {"rolvaliduntil", T}}},
        {1261, pc, "pg_auth_members",
         {{"oid", O}, {"roleid", O}, {"member", O}, {"grantor", O}, {"admin_option", B}, {"inherit_option", B},
          {"set_option", B}}},
        // backend_xid and backend_xmin are xid in Postgres; text here, always NULL.
        {12009, pc, "pg_sequences",
         {{"schemaname", N}, {"sequencename", N}, {"sequenceowner", N}, {"data_type", types::regtype},
          {"start_value", I8}, {"min_value", I8}, {"max_value", I8}, {"increment_by", I8}, {"cycle", B},
          {"cache_size", I8}, {"last_value", I8}}},
        // transaction is xid in Postgres; text here, as backend_xid.
        {12389, pc, "pg_prepared_xacts",
         {{"transaction", T}, {"gid", T}, {"prepared", types::timestamptz}, {"owner", N}, {"database", N}}},
        {12008, pc, "pg_cursors",
         {{"name", T}, {"statement", T}, {"is_holdable", B}, {"is_binary", B}, {"is_scrollable", B},
          {"creation_time", types::timestamptz}}},
        {12015, pc, "pg_publication_tables",
         {{"pubname", N}, {"schemaname", N}, {"tablename", N}, {"attnames", types::name_array}, {"rowfilter", T}}},
        // backend_xmin is xid in Postgres; text here, always NULL.
        {12252, pc, "pg_stat_replication",
         {{"pid", I4}, {"usesysid", O}, {"usename", N}, {"application_name", T}, {"client_addr", types::inet},
          {"client_hostname", T}, {"client_port", I4}, {"backend_start", types::timestamptz}, {"backend_xmin", T},
          {"state", T}, {"sent_lsn", types::pg_lsn}, {"write_lsn", types::pg_lsn}, {"flush_lsn", types::pg_lsn},
          {"replay_lsn", types::pg_lsn}, {"write_lag", types::interval}, {"flush_lag", types::interval},
          {"replay_lag", types::interval}, {"sync_priority", I4}, {"sync_state", T}, {"reply_time", types::timestamptz}}},
        {12295, pc, "pg_stat_replication_slots",
         {{"slot_name", T}, {"spill_txns", I8}, {"spill_count", I8}, {"spill_bytes", I8}, {"stream_txns", I8},
          {"stream_count", I8}, {"stream_bytes", I8}, {"mem_exceeded_count", I8}, {"total_txns", I8}, {"total_bytes", I8},
          {"slotsync_skip_count", I8}, {"slotsync_last_skip", types::timestamptz}, {"stats_reset", types::timestamptz}}},
        // Postgres 19's, which its subscriber reads: the sequences of the FOR ALL SEQUENCES publications.
        {12073, pc, "pg_publication_sequences", {{"pubname", N}, {"schemaname", N}, {"sequencename", N}}},
        {12014, pc, "pg_replication_slots",
         {{"slot_name", N}, {"plugin", N}, {"slot_type", T}, {"datoid", O}, {"database", N}, {"temporary", B},
          {"active", B}, {"active_pid", I4}, {"xmin", T}, {"catalog_xmin", T},
          {"restart_lsn", types::pg_lsn}, {"confirmed_flush_lsn", types::pg_lsn}, {"wal_status", T},
          {"safe_wal_size", I8}, {"two_phase", B}, {"two_phase_at", types::pg_lsn},
          {"inactive_since", types::timestamptz}, {"conflicting", B}, {"invalidation_reason", T}, {"failover", B},
          {"synced", B}, {"slotsync_skip_reason", T}}},
        {12007, pc, "pg_stat_activity",
         {{"datid", O}, {"datname", N}, {"pid", I4}, {"leader_pid", I4}, {"usesysid", O}, {"usename", N},
          {"application_name", T}, {"client_addr", types::inet}, {"client_hostname", T}, {"client_port", I4},
          {"backend_start", types::timestamptz}, {"xact_start", types::timestamptz},
          {"query_start", types::timestamptz}, {"state_change", types::timestamptz}, {"wait_event_type", T},
          {"wait_event", T}, {"state", T}, {"backend_xid", T}, {"backend_xmin", T}, {"query_id", I8}, {"query", T},
          {"backend_type", T}}},
        {12002, pc, "pg_settings",
         {{"name", T}, {"setting", T}, {"unit", T}, {"category", T}, {"short_desc", T}, {"extra_desc", T},
          {"context", T}, {"vartype", T}, {"source", T}, {"min_val", T}, {"max_val", T}, {"enumvals", TA},
          {"boot_val", T}, {"reset_val", T}, {"sourcefile", T}, {"sourceline", I4}, {"pending_restart", B}}},
        {12003, pc, "pg_tables",
         {{"schemaname", N}, {"tablename", N}, {"tableowner", N}, {"tablespace", N}, {"hasindexes", B},
          {"hasrules", B}, {"hastriggers", B}, {"rowsecurity", B}}},
        {12004, pc, "pg_indexes",
         {{"schemaname", N}, {"tablename", N}, {"indexname", N}, {"tablespace", N}, {"indexdef", T}}},
        {12005, pc, "pg_views", {{"schemaname", N}, {"viewname", N}, {"viewowner", N}, {"definition", T}}},
        {12081, pc, "pg_available_extensions",
         {{"name", N}, {"default_version", T}, {"installed_version", T}, {"location", T}, {"comment", T}}},
        // The cumulative statistics (db_relstats.h): user and sys split the tables and indexes as Postgres' views do.
        {12156, pc, "pg_stat_all_tables",
         {{"relid", O}, {"schemaname", N}, {"relname", N}, {"seq_scan", I8}, {"last_seq_scan", types::timestamptz},
          {"seq_tup_read", I8}, {"idx_scan", I8}, {"last_idx_scan", types::timestamptz}, {"idx_tup_fetch", I8},
          {"n_tup_ins", I8}, {"n_tup_upd", I8}, {"n_tup_del", I8}, {"n_tup_hot_upd", I8}, {"n_tup_newpage_upd", I8},
          {"n_live_tup", I8}, {"n_dead_tup", I8}, {"n_mod_since_analyze", I8}, {"n_ins_since_vacuum", I8},
          {"last_vacuum", types::timestamptz}, {"last_autovacuum", types::timestamptz},
          {"last_analyze", types::timestamptz}, {"last_autoanalyze", types::timestamptz}, {"vacuum_count", I8},
          {"autovacuum_count", I8}, {"analyze_count", I8}, {"autoanalyze_count", I8},
          {"total_vacuum_time", types::float8}, {"total_autovacuum_time", types::float8},
          {"total_analyze_time", types::float8}, {"total_autoanalyze_time", types::float8},
          {"stats_reset", types::timestamptz}}},
        {12166, pc, "pg_stat_sys_tables",
         {{"relid", O}, {"schemaname", N}, {"relname", N}, {"seq_scan", I8}, {"last_seq_scan", types::timestamptz},
          {"seq_tup_read", I8}, {"idx_scan", I8}, {"last_idx_scan", types::timestamptz}, {"idx_tup_fetch", I8},
          {"n_tup_ins", I8}, {"n_tup_upd", I8}, {"n_tup_del", I8}, {"n_tup_hot_upd", I8}, {"n_tup_newpage_upd", I8},
          {"n_live_tup", I8}, {"n_dead_tup", I8}, {"n_mod_since_analyze", I8}, {"n_ins_since_vacuum", I8},
          {"last_vacuum", types::timestamptz}, {"last_autovacuum", types::timestamptz},
          {"last_analyze", types::timestamptz}, {"last_autoanalyze", types::timestamptz}, {"vacuum_count", I8},
          {"autovacuum_count", I8}, {"analyze_count", I8}, {"autoanalyze_count", I8},
          {"total_vacuum_time", types::float8}, {"total_autovacuum_time", types::float8},
          {"total_analyze_time", types::float8}, {"total_autoanalyze_time", types::float8},
          {"stats_reset", types::timestamptz}}},
        {12176, pc, "pg_stat_user_tables",
         {{"relid", O}, {"schemaname", N}, {"relname", N}, {"seq_scan", I8}, {"last_seq_scan", types::timestamptz},
          {"seq_tup_read", I8}, {"idx_scan", I8}, {"last_idx_scan", types::timestamptz}, {"idx_tup_fetch", I8},
          {"n_tup_ins", I8}, {"n_tup_upd", I8}, {"n_tup_del", I8}, {"n_tup_hot_upd", I8}, {"n_tup_newpage_upd", I8},
          {"n_live_tup", I8}, {"n_dead_tup", I8}, {"n_mod_since_analyze", I8}, {"n_ins_since_vacuum", I8},
          {"last_vacuum", types::timestamptz}, {"last_autovacuum", types::timestamptz},
          {"last_analyze", types::timestamptz}, {"last_autoanalyze", types::timestamptz}, {"vacuum_count", I8},
          {"autovacuum_count", I8}, {"analyze_count", I8}, {"autoanalyze_count", I8},
          {"total_vacuum_time", types::float8}, {"total_autovacuum_time", types::float8},
          {"total_analyze_time", types::float8}, {"total_autoanalyze_time", types::float8},
          {"stats_reset", types::timestamptz}}},
        {12206, pc, "pg_stat_all_indexes",
         {{"relid", O}, {"indexrelid", O}, {"schemaname", N}, {"relname", N}, {"indexrelname", N}, {"idx_scan", I8},
          {"last_idx_scan", types::timestamptz}, {"idx_tup_read", I8}, {"idx_tup_fetch", I8},
          {"stats_reset", types::timestamptz}}},
        {12211, pc, "pg_stat_sys_indexes",
         {{"relid", O}, {"indexrelid", O}, {"schemaname", N}, {"relname", N}, {"indexrelname", N}, {"idx_scan", I8},
          {"last_idx_scan", types::timestamptz}, {"idx_tup_read", I8}, {"idx_tup_fetch", I8},
          {"stats_reset", types::timestamptz}}},
        {12216, pc, "pg_stat_user_indexes",
         {{"relid", O}, {"indexrelid", O}, {"schemaname", N}, {"relname", N}, {"indexrelname", N}, {"idx_scan", I8},
          {"last_idx_scan", types::timestamptz}, {"idx_tup_read", I8}, {"idx_tup_fetch", I8},
          {"stats_reset", types::timestamptz}}},
        {12300, pc, "pg_stat_database",
         {{"datid", O}, {"datname", N}, {"numbackends", I4}, {"xact_commit", I8}, {"xact_rollback", I8},
          {"blks_read", I8}, {"blks_hit", I8}, {"tup_returned", I8}, {"tup_fetched", I8}, {"tup_inserted", I8},
          {"tup_updated", I8}, {"tup_deleted", I8}, {"conflicts", I8}, {"temp_files", I8}, {"temp_bytes", I8},
          {"deadlocks", I8}, {"checksum_failures", I8}, {"checksum_last_failure", types::timestamptz},
          {"blk_read_time", types::float8}, {"blk_write_time", types::float8}, {"session_time", types::float8},
          {"active_time", types::float8}, {"idle_in_transaction_time", types::float8}, {"sessions", I8},
          {"sessions_abandoned", I8}, {"sessions_fatal", I8}, {"sessions_killed", I8},
          {"parallel_workers_to_launch", I8}, {"parallel_workers_launched", I8}, {"stats_reset", types::timestamptz}}},
        {12078, pc, "pg_locks",
         {{"locktype", T}, {"database", O}, {"relation", O}, {"page", I4}, {"tuple", I2}, {"virtualxid", T},
          {"transactionid", T}, {"classid", O}, {"objid", O}, {"objsubid", I2}, {"virtualtransaction", T}, {"pid", I4},
          {"mode", T}, {"granted", B}, {"fastpath", B}, {"waitstart", types::timestamptz}}},
        {12319, pc, "pg_stat_archiver",
         {{"archived_count", I8}, {"last_archived_wal", T}, {"last_archived_time", types::timestamptz},
          {"failed_count", I8}, {"last_failed_wal", T}, {"last_failed_time", types::timestamptz},
          {"stats_reset", types::timestamptz}}},
        {12323, pc, "pg_stat_bgwriter",
         {{"buffers_clean", I8}, {"maxwritten_clean", I8}, {"buffers_alloc", I8}, {"stats_reset", types::timestamptz}}},
        {12327, pc, "pg_stat_checkpointer",
         {{"num_timed", I8}, {"num_requested", I8}, {"num_done", I8}, {"restartpoints_timed", I8},
          {"restartpoints_req", I8}, {"restartpoints_done", I8}, {"write_time", types::float8},
          {"sync_time", types::float8}, {"buffers_written", I8}, {"slru_written", I8},
          {"stats_reset", types::timestamptz}}},
        {12191, pc, "pg_statio_all_tables",
         {{"relid", O}, {"schemaname", N}, {"relname", N}, {"heap_blks_read", I8}, {"heap_blks_hit", I8},
          {"idx_blks_read", I8}, {"idx_blks_hit", I8}, {"toast_blks_read", I8}, {"toast_blks_hit", I8},
          {"tidx_blks_read", I8}, {"tidx_blks_hit", I8}, {"stats_reset", types::timestamptz}}},
        {12196, pc, "pg_statio_sys_tables",
         {{"relid", O}, {"schemaname", N}, {"relname", N}, {"heap_blks_read", I8}, {"heap_blks_hit", I8},
          {"idx_blks_read", I8}, {"idx_blks_hit", I8}, {"toast_blks_read", I8}, {"toast_blks_hit", I8},
          {"tidx_blks_read", I8}, {"tidx_blks_hit", I8}, {"stats_reset", types::timestamptz}}},
        {12201, pc, "pg_statio_user_tables",
         {{"relid", O}, {"schemaname", N}, {"relname", N}, {"heap_blks_read", I8}, {"heap_blks_hit", I8},
          {"idx_blks_read", I8}, {"idx_blks_hit", I8}, {"toast_blks_read", I8}, {"toast_blks_hit", I8},
          {"tidx_blks_read", I8}, {"tidx_blks_hit", I8}, {"stats_reset", types::timestamptz}}},
        // VACUUM runs within its statement and is never seen part way: no rows.
        {12344, pc, "pg_stat_progress_vacuum",
         {{"pid", I4}, {"datid", O}, {"datname", N}, {"relid", O}, {"phase", T}, {"heap_blks_total", I8},
          {"heap_blks_scanned", I8}, {"heap_blks_vacuumed", I8}, {"index_vacuum_count", I8},
          {"max_dead_tuple_bytes", I8}, {"dead_tuple_bytes", I8}, {"num_dead_item_ids", I8}, {"indexes_total", I8},
          {"indexes_processed", I8}, {"delay_time", types::float8}, {"mode", T}, {"started_by", T}}},
        {12305, pc, "pg_stat_database_conflicts",
         {{"datid", O}, {"datname", N}, {"confl_tablespace", I8}, {"confl_lock", I8}, {"confl_snapshot", I8},
          {"confl_bufferpin", I8}, {"confl_deadlock", I8}, {"confl_active_logicalslot", I8},
          {"stats_reset", types::timestamptz}}},
        // track_functions is none and no function is counted, as Postgres' view is then.
        {12309, pc, "pg_stat_user_functions",
         {{"funcid", O}, {"schemaname", N}, {"funcname", N}, {"calls", I8}, {"total_time", types::float8},
          {"self_time", types::float8}, {"stats_reset", types::timestamptz}}},
        // No subscriptions, so no rows.
        {12383, pc, "pg_stat_subscription_stats",
         {{"subid", O}, {"subname", N}, {"apply_error_count", I8}, {"sync_seq_error_count", I8},
          {"sync_table_error_count", I8}, {"confl_insert_exists", I8}, {"confl_update_origin_differs", I8},
          {"confl_update_exists", I8}, {"confl_update_deleted", I8}, {"confl_update_missing", I8},
          {"confl_delete_origin_differs", I8}, {"confl_delete_missing", I8}, {"confl_multiple_unique_conflicts", I8},
          {"stats_reset", types::timestamptz}}},
        {12388, pc, "pg_wait_events", {{"type", T}, {"name", T}, {"description", T}}},
        // No foreign servers, so no user mappings.
        {12261, pc, "pg_stat_lock",
         {{"locktype", T}, {"waits", I8}, {"wait_time", types::float8}, {"fastpath_exceeded", I8},
          {"stats_reset", types::timestamptz}}},
        {12269, pc, "pg_stat_recovery",
         {{"promote_triggered", B}, {"last_replayed_read_lsn", types::pg_lsn}, {"last_replayed_end_lsn", types::pg_lsn},
          {"last_replayed_tli", I4}, {"replay_end_lsn", types::pg_lsn}, {"replay_end_tli", I4},
          {"recovery_last_xact_time", types::timestamptz}, {"current_chunk_start_time", types::timestamptz},
          {"pause_state", T}}},
        // A rewrite here holds its table's lock to the end and reports no phases, so both are always empty.
        {12349, pc, "pg_stat_progress_repack",
         {{"pid", I4}, {"datid", O}, {"datname", N}, {"relid", O}, {"command", T}, {"phase", T},
          {"repack_index_relid", O}, {"heap_tuples_scanned", I8}, {"heap_tuples_inserted", I8},
          {"heap_tuples_updated", I8}, {"heap_tuples_deleted", I8}, {"heap_blks_total", I8},
          {"heap_blks_scanned", I8}, {"index_rebuild_count", I8}}},
        {12354, pc, "pg_stat_progress_cluster",
         {{"pid", I4}, {"datid", O}, {"datname", N}, {"relid", O}, {"command", T}, {"phase", T},
          {"cluster_index_relid", O}, {"heap_tuples_scanned", I8}, {"heap_tuples_written", I8},
          {"heap_blks_total", I8}, {"heap_blks_scanned", I8}, {"index_rebuild_count", I8}}},
        {12338, pc, "pg_user_mappings",
         {{"umid", O}, {"srvid", O}, {"srvname", N}, {"umuser", O}, {"usename", N}, {"umoptions", TA}}},
        {12013, pc, "pg_policies",
         {{"schemaname", N}, {"tablename", N}, {"policyname", N}, {"permissive", T}, {"roles", types::name_array},
          {"cmd", T}, {"qual", T}, {"with_check", T}}},
        {12012, pc, "pg_matviews",
         {{"schemaname", N}, {"matviewname", N}, {"matviewowner", N}, {"tablespace", N}, {"hasindexes", B},
          {"ispopulated", B}, {"definition", T}}},
        // anyarray's columns as text[], as their values' text forms are.
        {12011, pc, "pg_stats",
         {{"schemaname", N}, {"tablename", N}, {"tableid", O}, {"attname", N}, {"attnum", I2}, {"inherited", B},
          {"null_frac", F4}, {"avg_width", I4},
          {"n_distinct", F4}, {"most_common_vals", TA}, {"most_common_freqs", types::float4_array},
          {"histogram_bounds", TA}, {"correlation", F4}, {"most_common_elems", TA},
          {"most_common_elem_freqs", types::float4_array}, {"elem_count_histogram", types::float4_array},
          {"range_length_histogram", TA}, {"range_empty_frac", F4}, {"range_bounds_histogram", TA}}},
        {12006, pc, "pg_user",
         {{"usename", N}, {"usesysid", O}, {"usecreatedb", B}, {"usesuper", B}, {"userepl", B}, {"usebypassrls", B},
          {"passwd", T}, {"valuntil", T}, {"useconfig", TA}}},
        {13101, is, "schemata",
         {{"catalog_name", N}, {"schema_name", N}, {"schema_owner", N}, {"default_character_set_catalog", N},
          {"default_character_set_schema", N}, {"default_character_set_name", N}, {"sql_path", T}}},
        {13102, is, "tables",
         {{"table_catalog", N}, {"table_schema", N}, {"table_name", N}, {"table_type", T},
          {"self_referencing_column_name", N}, {"reference_generation", T}, {"user_defined_type_catalog", N},
          {"user_defined_type_schema", N}, {"user_defined_type_name", N}, {"is_insertable_into", T},
          {"is_typed", T}, {"commit_action", T}}},
        {13103, is, "columns",
         {{"table_catalog", N}, {"table_schema", N}, {"table_name", N}, {"column_name", N}, {"ordinal_position", I4},
          {"column_default", T}, {"is_nullable", T}, {"data_type", T}, {"character_maximum_length", I4},
          {"character_octet_length", I4}, {"numeric_precision", I4}, {"numeric_precision_radix", I4},
          {"numeric_scale", I4}, {"datetime_precision", I4}, {"interval_type", T}, {"interval_precision", I4},
          {"udt_catalog", N}, {"udt_schema", N}, {"udt_name", N}, {"is_identity", T}, {"identity_generation", T},
          {"is_generated", T}, {"generation_expression", T}, {"is_updatable", T}}},
        {13104, is, "table_constraints",
         {{"constraint_catalog", N}, {"constraint_schema", N}, {"constraint_name", N}, {"table_catalog", N},
          {"table_schema", N}, {"table_name", N}, {"constraint_type", T}, {"is_deferrable", T},
          {"initially_deferred", T}, {"enforced", T}, {"nulls_distinct", T}}},
        {13105, is, "key_column_usage",
         {{"constraint_catalog", N}, {"constraint_schema", N}, {"constraint_name", N}, {"table_catalog", N},
          {"table_schema", N}, {"table_name", N}, {"column_name", N}, {"ordinal_position", I4},
          {"position_in_unique_constraint", I4}}},
        {13106, is, "views",
         {{"table_catalog", N}, {"table_schema", N}, {"table_name", N}, {"view_definition", T}, {"check_option", T},
          {"is_updatable", T}, {"is_insertable_into", T}, {"is_trigger_updatable", T},
          {"is_trigger_deletable", T}, {"is_trigger_insertable_into", T}}},
        {13107, is, "sequences",
         {{"sequence_catalog", N}, {"sequence_schema", N}, {"sequence_name", N}, {"data_type", T},
          {"numeric_precision", I4}, {"numeric_precision_radix", I4}, {"numeric_scale", I4}, {"start_value", T},
          {"minimum_value", T}, {"maximum_value", T}, {"increment", T}, {"cycle_option", T}}},
        {13108, is, "table_privileges",
         {{"grantor", N}, {"grantee", N}, {"table_catalog", N}, {"table_schema", N}, {"table_name", N},
          {"privilege_type", T}, {"is_grantable", T}, {"with_hierarchy", T}}},
        // MySQL's InnoDB compression tables, for MySQL sessions alone (mysqld_exporter reads them): nothing compressed.
        {13109, is, "innodb_cmp",
         {{"page_size", I4}, {"compress_ops", I4}, {"compress_ops_ok", I4}, {"compress_time", I4},
          {"uncompress_ops", I4}, {"uncompress_time", I4}}},
        {13110, is, "innodb_cmpmem",
         {{"page_size", I4}, {"buffer_pool_instance", I4}, {"pages_used", I4}, {"pages_free", I4},
          {"relocation_ops", I8}, {"relocation_time", I4}}},
    };
    return t;
}

const std::vector<std::shared_ptr<const relation_desc>>& system_descs()
{
    static const std::vector<std::shared_ptr<const relation_desc>> d = [] {
        std::vector<std::shared_ptr<const relation_desc>> out;
        for (const system_table& t : system_tables())
        {
            auto r = std::make_shared<relation_desc>();
            r->id = t.id;
            r->schema = t.schema;
            r->name = t.name;
            r->k = relation_desc::kind::system;
            r->owner = "socketley";
            int16_t at = 1;
            for (const auto& [n, ty] : t.columns)
            {
                column_desc c;
                c.name = n;
                c.attnum = at++;
                c.type = {ty, -1};
                r->columns.push_back(std::move(c));
            }
            out.push_back(std::move(r));
        }
        return out;
    }();
    return d;
}

}   // namespace

std::shared_ptr<const relation_desc> system_relation(oid schema, std::string_view name)
{
    for (const auto& r : system_descs())
        if (r->schema == schema && r->name == name)
            return r;
    return nullptr;
}

std::shared_ptr<const relation_desc> system_relation(oid id)
{
    for (const auto& r : system_descs())
        if (r->id == id)
            return r;
    return nullptr;
}

std::string part_decision_key(std::string_view gid)
{
    std::string k;
    keys::put_int(k, -1);
    return k.append(gid);
}

bool is_part_decision_key(std::string_view key)
{
    static const std::string p = part_decision_key({});
    return key.starts_with(p);
}

}   // namespace socketley::sql::db
