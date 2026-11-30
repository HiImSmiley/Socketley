#include "db_catalog.h"

#include <algorithm>
#include <cstring>

#include "db_keys.h"
#include "../../shared/util/byte_codec.h"

namespace socketley::sql::db
{

namespace
{

// What a catalog row is, its key's first column; db_storage's root rows begin 0x00 and never meet these.
enum class row_kind : uint8_t { schema = 1, relation = 2, enum_type = 3, comment = 4, privilege = 5, statistic = 6 };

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
    w.u(1);   // the row format's version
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
    return w.out;
}

bool decode(std::string_view row, relation_desc& d)
{
    reader r{row};
    if (r.u() != 1)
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
    return r.ok && r.at == row.size();
}

// The kind and object a catalog key names.
bool key_parts(std::string_view key, row_kind& k, oid& id, int64_t& sub, std::string& name)
{
    keys::reader r(key);
    int64_t kind = 0, o = 0;
    if (!r.take_int(kind) || !r.take_int(o) || kind < 1 || kind > 6 || o < 0 || o > UINT32_MAX)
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

const index_desc* relation_desc::primary() const
{
    for (const index_desc& x : indexes)
        if (x.primary)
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

const enum_desc* catalog_view::enum_type(oid id) const
{
    for (const enum_desc& e : m_enums)
        if (e.id == id)
            return &e;
    return nullptr;
}

const enum_desc* catalog_view::enum_type(oid schema_id, std::string_view name) const
{
    for (const enum_desc& e : m_enums)
        if (e.schema == schema_id && e.name == name)
            return &e;
    return nullptr;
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
    std::vector<const privilege_desc*> out;
    for (const privilege_desc& p : m_privileges)
        if (p.object == object)
            out.push_back(&p);
    return out;
}

const table_stats* catalog_view::statistics(oid relation) const
{
    const auto it = m_stats.find(relation);
    return it == m_stats.end() ? nullptr : &it->second;
}

// ── rows ────────────────────────────────────────────────────────────────────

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
    w.u(1);
    w.u(d.array_id);
    w.u(d.schema);
    w.s(d.name);
    w.list(d.labels, [&](const std::string& l) { w.s(l); });
    out.push_back({key_of(row_kind::enum_type, d.id), w.out});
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

void catalog::put_privilege(const privilege_desc& d, std::vector<catalog_change>& out)
{
    if (d.rights == 0)
        out.push_back({key_of(row_kind::privilege, d.object, 0, d.grantee), std::nullopt});
    else
    {
        writer w;
        w.u(1);
        w.u(d.rights);
        w.b(d.grant_option);
        out.push_back({key_of(row_kind::privilege, d.object, 0, d.grantee), w.out});
    }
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
        if (r.u() != 1)
            return false;
        d.array_id = static_cast<oid>(r.u());
        d.schema = static_cast<oid>(r.u());
        d.name = r.s();
        d.labels.resize(r.count());
        for (std::string& l : d.labels)
            l = r.s();
        if (!r.ok)
            return false;
        v.m_enums.push_back(std::move(d));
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
        std::erase_if(v.m_privileges, [&](const privilege_desc& p) { return p.object == id && p.grantee == name; });
        if (!row)
            return true;
        reader r{*row};
        if (r.u() != 1)
            return false;
        privilege_desc d;
        d.object = id;
        d.grantee = name;
        d.rights = static_cast<uint32_t>(r.u());
        d.grant_option = r.b();
        if (!r.ok)
            return false;
        v.m_privileges.push_back(std::move(d));
        return true;
    }
    }
    return false;
}

void catalog::reindex(catalog_view& v)
{
    std::sort(v.m_relations.begin(), v.m_relations.end(),
              [](const auto& a, const auto& b) { return a->id < b->id; });
    v.m_by_oid.clear();
    v.m_by_tree.clear();
    for (size_t i = 0; i < v.m_relations.size(); ++i)
    {
        const relation_desc& r = *v.m_relations[i];
        v.m_by_oid[r.id] = i;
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
            return step::error;
        const std::string bytes(row.bytes);
        if (!apply_row(*m_building, key, &bytes))
        {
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

std::shared_ptr<const catalog_view> catalog::with(const catalog_view& base, const std::vector<catalog_change>& changes)
{
    auto v = std::make_shared<catalog_view>(base);
    for (const catalog_change& c : changes)
        if (!apply_row(*v, c.key, c.row ? &*c.row : nullptr))
            return nullptr;
    reindex(*v);
    return v;
}

}   // namespace socketley::sql::db
