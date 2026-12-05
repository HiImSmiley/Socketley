#include "change_event.h"

#include <algorithm>
#include <charconv>

#include "pg_types.h"

namespace socketley::sql
{

namespace
{

void str(std::string& out, std::string_view s) { socketley::json::quote_bytes_into(out, s); }

// The values of `vals` whose column passes `keep`, as an object; TOASTed ones left out (they are in "unchanged").
template <class Keep>
void object(std::string& out, const change_relation& rel, std::span<const change_value> vals, Keep keep)
{
    out += '{';
    bool first = true;
    for (size_t i = 0; i < vals.size() && i < rel.columns.size(); ++i)
    {
        const auto& col = rel.columns[i];
        if (!keep(col) || vals[i].k == change_value::kind::unchanged)
            continue;
        if (!first)
            out += ',';
        first = false;
        str(out, col.name);
        out += ':';
        if (vals[i].k == change_value::kind::null)
            out += "null";
        else if (vals[i].k == change_value::kind::json)
            out += vals[i].text;
        else
            pg::to_json(col.type_oid, vals[i].text, out);
    }
    out += '}';
}

bool key_only(const change_relation& rel, std::span<const change_value> vals)
{
    for (size_t i = 0; i < vals.size() && i < rel.columns.size(); ++i)
        if (!rel.columns[i].key && vals[i].k != change_value::kind::null)
            return false;
    return true;
}

}   // namespace

void write_json(const change& c, std::string& out)
{
    out += "{\"op\":\"";
    out += static_cast<char>(c.o);
    out += "\",\"pos\":";
    str(out, c.pos);
    out += ",\"xid\":" + std::to_string(c.xid) + ",\"ts\":" + std::to_string(c.ts_us);
    if (!c.rel)
    {
        out += '}';
        return;
    }
    const auto& rel = *c.rel;
    out += ",\"db\":";
    str(out, rel.db);
    out += ",\"schema\":";
    str(out, rel.schema);
    out += ",\"table\":";
    str(out, rel.table);
    if (c.o != change::op::truncate)
    {
        const auto any = [](const change_column&) { return true; };
        const auto keys = [](const change_column& col) { return col.key; };
        const auto& src = c.after.empty() ? c.before : c.after;
        out += ",\"key\":";
        object(out, rel, src, keys);
        if (!c.before.empty())
        {
            out += ",\"before\":";
            // A before of the key alone (REPLICA IDENTITY DEFAULT) carries only the key's columns.
            if (key_only(rel, c.before))
                object(out, rel, c.before, keys);
            else
                object(out, rel, c.before, any);
        }
        if (!c.after.empty())
        {
            out += ",\"after\":";
            object(out, rel, c.after, any);
            bool any_unchanged = false;
            for (size_t i = 0; i < c.after.size() && i < rel.columns.size(); ++i)
            {
                if (c.after[i].k != change_value::kind::unchanged)
                    continue;
                out += any_unchanged ? "," : ",\"unchanged\":[";
                any_unchanged = true;
                str(out, rel.columns[i].name);
            }
            if (any_unchanged)
                out += ']';
        }
    }
    if (c.with_columns)
    {
        out += ",\"columns\":[";
        for (size_t i = 0; i < rel.columns.size(); ++i)
        {
            const auto& col = rel.columns[i];
            out += i ? ",{\"name\":" : "{\"name\":";
            str(out, col.name);
            out += ",\"type\":";
            str(out, col.type_name.empty() ? pg::type_name(col.type_oid) : col.type_name);
            out += ",\"oid\":" + std::to_string(col.type_oid);
            if (col.typmod >= 0)
                out += ",\"typmod\":" + std::to_string(col.typmod);
            if (col.key)
                out += ",\"key\":true";
            if (col.not_null)
                out += ",\"not_null\":true";
            if (!col.default_json.empty())
                out += ",\"default\":" + col.default_json;
            else if (col.default_expr)
                out += ",\"default_expr\":true";
            out += '}';
        }
        out += ']';
    }
    out += '}';
}

namespace
{

bool fail(std::string& why, std::string_view what)
{
    why = what;
    return false;
}

bool unsigned_of(const socketley::json::jvalue* v, uint64_t& out)
{
    if (!v || v->k != socketley::json::jvalue::kind::number)
        return false;
    const auto r = std::from_chars(v->s.data(), v->s.data() + v->s.size(), out);
    return r.ec == std::errc{} && r.ptr == v->s.data() + v->s.size();
}

}   // namespace

bool read_json(std::string_view line, change_record& out, std::string& why)
{
    socketley::json::jvalue doc;
    socketley::json::json_reader rd(line, {.max_depth = socketley::json::document_depth});
    if (!rd.document(doc))
    {
        out = change_record{};
        return fail(why, "not a JSON object");
    }
    return read_json(doc, out, why);
}

bool read_json(const socketley::json::jvalue& doc, change_record& out, std::string& why)
{
    using socketley::json::jvalue;
    out = change_record{};
    if (doc.k != jvalue::kind::object)
        return fail(why, "not a JSON object");
    const auto op = socketley::json::string_of(doc, "op");
    if (op.size() != 1 || std::string_view("cudtrBC").find(op[0]) == std::string_view::npos)
        return fail(why, "an op that is none of c, u, d, t, r, B, C");
    out.o = static_cast<change::op>(op[0]);
    const jvalue* pos = socketley::json::member(doc, "pos");
    if (!pos || pos->k != jvalue::kind::string)
        return fail(why, "no pos");
    out.pos = pos->s;
    uint64_t xid = 0;
    if (!unsigned_of(socketley::json::member(doc, "xid"), xid))
        return fail(why, "an xid that is no unsigned integer");
    out.xid = xid;
    const jvalue* tsv = socketley::json::member(doc, "ts");
    int64_t tsn = 0;
    if (!tsv || tsv->k != jvalue::kind::number)
        return fail(why, "a ts that is no integer");
    const auto tr = std::from_chars(tsv->s.data(), tsv->s.data() + tsv->s.size(), tsn);
    if (tr.ec != std::errc{} || tr.ptr != tsv->s.data() + tsv->s.size())
        return fail(why, "a ts that is no integer");
    out.ts_us = tsn;
    const bool row = out.o != change::op::begin && out.o != change::op::commit;
    if (!row)
        return true;
    out.db = std::string(socketley::json::string_of(doc, "db"));
    out.schema = std::string(socketley::json::string_of(doc, "schema"));
    out.table = std::string(socketley::json::string_of(doc, "table"));
    // As with a column, a table named with the empty string is a name; only a missing one is refused.
    const auto* table = socketley::json::member(doc, "table");
    if (!table || table->k != socketley::json::jvalue::kind::string)
        return fail(why, "a change of a row without its table");
    for (auto [name, into] : {std::pair{"key", &out.key}, std::pair{"before", &out.before}, std::pair{"after", &out.after}})
    {
        const jvalue* v = socketley::json::member(doc, name);
        if (!v)
            continue;
        if (v->k != jvalue::kind::object)
            return fail(why, std::string(name) + " is no object");
        *into = *v;
    }
    if (const jvalue* u = socketley::json::member(doc, "unchanged"))
    {
        if (u->k != jvalue::kind::array)
            return fail(why, "unchanged is no array");
        for (const auto& n : u->items)
        {
            if (n.k != jvalue::kind::string)
                return fail(why, "unchanged holds a non-string");
            out.unchanged.push_back(n.s);
        }
    }
    if (const jvalue* cols = socketley::json::member(doc, "columns"))
    {
        if (cols->k != jvalue::kind::array)
            return fail(why, "columns is no array");
        for (const auto& c : cols->items)
        {
            change_column col;
            const auto* name = socketley::json::member(c, "name");
            col.name = std::string(socketley::json::string_of(c, "name"));
            col.type_name = std::string(socketley::json::string_of(c, "type"));
            uint64_t o = 0;
            // A source may name a column with the empty string, so only a missing name is refused.
            if (!name || name->k != socketley::json::jvalue::kind::string || !unsigned_of(socketley::json::member(c, "oid"), o) || o > UINT32_MAX)
                return fail(why, "a column without its name or oid");
            col.type_oid = static_cast<uint32_t>(o);
            const jvalue* k = socketley::json::member(c, "key");
            col.key = k && k->k == jvalue::kind::boolean && k->b;
            const jvalue* nn = socketley::json::member(c, "not_null");
            col.not_null = nn && nn->k == jvalue::kind::boolean && nn->b;
            if (const jvalue* d = socketley::json::member(c, "default"))
                socketley::json::write_into(col.default_json, *d);
            const jvalue* de = socketley::json::member(c, "default_expr");
            col.default_expr = de && de->k == jvalue::kind::boolean && de->b;
            if (const jvalue* tm = socketley::json::member(c, "typmod"); tm && tm->k == jvalue::kind::number)
                std::from_chars(tm->s.data(), tm->s.data() + tm->s.size(), col.typmod);
            out.columns.push_back(std::move(col));
        }
    }
    return true;
}

change_relation relation_of(const pg::relation_info& r, std::string_view db)
{
    change_relation out{std::string(db), r.schema, r.table, {}, r.replica_identity == 'f' ? 'f' : 'd'};
    out.columns.reserve(r.columns.size());
    for (const auto& c : r.columns)
        out.columns.push_back({c.name, c.type_oid, pg::type_name(c.type_oid), c.key, c.typmod, false, {}, false});
    return out;
}

void values_of(const pg::tuple_view& t, std::vector<change_value>& out)
{
    out.clear();
    out.reserve(t.values.size());
    for (const auto& v : t.values)
    {
        using k = pg::tuple_value::kind;
        if (v.k == k::null)
            out.push_back({change_value::kind::null, {}});
        else if (v.k == k::unchanged)
            out.push_back({change_value::kind::unchanged, {}});
        else
            out.push_back({change_value::kind::text, v.bytes});
    }
}

bool feed_tables_of(std::string_view list, std::vector<std::pair<std::string, std::string>>& out, std::string& why)
{
    out.clear();
    for (size_t at = 0; at <= list.size();)
    {
        const size_t comma = std::min(list.find(',', at), list.size());
        const std::string_view item = list.substr(at, comma - at);
        at = comma + 1;
        if (item.empty())
        {
            if (comma == list.size())
                break;
            why = "an empty table name";
            return false;
        }
        const size_t dot = item.find('.');
        std::string schema = dot == std::string_view::npos ? std::string("public") : std::string(item.substr(0, dot));
        std::string table(dot == std::string_view::npos ? item : item.substr(dot + 1));
        if (schema.empty() || table.empty() || table.find('.') != std::string::npos)
        {
            why = "a table is schema.table or a name in public: " + std::string(item);
            return false;
        }
        out.emplace_back(std::move(schema), std::move(table));
    }
    return true;
}

}   // namespace socketley::sql
