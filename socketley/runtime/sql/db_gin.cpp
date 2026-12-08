#include "db_gin.h"
#include "db_gist.h"

#include <algorithm>

#include "../../shared/util/xxhash.h"
#include "db_json.h"
#include "db_jsonpath.h"
#include "db_keys.h"

namespace socketley::sql::db::gin
{

namespace
{

// The category byte after the part's: an item, or the mark of an array without elements (which <@ and = '{}' find).
constexpr char item_key = 0x01;
constexpr char empty_key = 0x02;

std::string prefix(uint8_t part, char category)
{
    std::string k;
    k += static_cast<char>(part);
    k += category;
    return k;
}

bool is_array(type_oid t)
{
    const type_info* ti = type_of(t);
    return ti && ti->cat == category::array;
}

// An array element's key: its column encoding, equal for equal values (12.5 and 12.50, -0 and 0).
void element_key(type_oid elem, const datum& v, std::string& out)
{
    const type_ref ty{elem, -1};
    const bool no = false;
    encode_key(std::span<const type_ref>(&ty, 1), std::span<const datum>(&v, 1), std::span<const bool>(&no, 1),
               std::span<const bool>(&no, 1), out);
}

using jv = json::jvalue;
using jkind = json::jvalue::kind;

// A jsonb scalar's flagged text as jsonb_ops keeps it: a key (an object's member name or a string element of an array,
// which ? finds), or a value of its kind; numbers by their numeric key, which 1 and 1.0 share.
void scalar_text(const jv& v, bool as_key, std::string& out)
{
    switch (v.k)
    {
    case jkind::null: out = "z"; return;
    case jkind::boolean: out = v.b ? "bt" : "bf"; return;
    case jkind::number:
        out = "n";
        if (!keys::put_numeric(out, v.s))
            out.append(v.s);
        return;
    case jkind::string:
        out = as_key ? "K" : "s";
        out.append(v.s);
        return;
    default: out.clear(); return;
    }
}

void jsonb_ops_items(const jv& v, bool in_array, uint8_t part, std::vector<std::string>& out)
{
    switch (v.k)
    {
    case jkind::object:
        for (const auto& [name, m] : v.members)
        {
            std::string k = prefix(part, item_key);
            keys::put_bytes(k, "K" + name);
            out.push_back(std::move(k));
            jsonb_ops_items(m, false, part, out);
        }
        return;
    case jkind::array:
        for (const jv& x : v.items)
            jsonb_ops_items(x, true, part, out);
        return;
    default:
    {
        std::string t;
        scalar_text(v, in_array, t);
        std::string k = prefix(part, item_key);
        keys::put_bytes(k, t);
        out.push_back(std::move(k));
        return;
    }
    }
}

// jsonb_path_ops: per scalar, the hash of the member names on its way and of the scalar itself.
void jsonb_path_items(const jv& v, uint64_t path, uint8_t part, std::vector<std::string>& out)
{
    switch (v.k)
    {
    case jkind::object:
        for (const auto& [name, m] : v.members)
            jsonb_path_items(m, xxhash::xxh64(name.data(), name.size(), path ^ 0x6b), part, out);
        return;
    case jkind::array:
        for (const jv& x : v.items)
            jsonb_path_items(x, path, part, out);
        return;
    default:
    {
        std::string t;
        scalar_text(v, false, t);
        std::string k = prefix(part, item_key);
        keys::put_int(k, static_cast<int64_t>(xxhash::xxh64(t.data(), t.size(), path)));
        out.push_back(std::move(k));
        return;
    }
    }
}

void sort_unique(std::vector<std::string>& v)
{
    std::sort(v.begin(), v.end());
    v.erase(std::unique(v.begin(), v.end()), v.end());
}

}   // namespace

bool class_for(const std::string& named, type_oid t, const std::string& tname, opclass& out, std::string& sqlstate,
               std::string& message)
{
    const bool jsonb = t == types::jsonb, array = is_array(t);
    if (named.empty())
    {
        if (!jsonb && !array)
        {
            sqlstate = "42704";
            message = "data type " + tname + " has no default operator class for access method \"gin\"";
            return false;
        }
        out = jsonb ? opclass::jsonb_ops : opclass::array_ops;
        return true;
    }
    if (named == "array_ops" || named == "jsonb_ops" || named == "jsonb_path_ops")
    {
        out = named == "array_ops" ? opclass::array_ops : named == "jsonb_ops" ? opclass::jsonb_ops : opclass::jsonb_path_ops;
        if ((out == opclass::array_ops) == array && (out != opclass::array_ops) == jsonb)
            return true;
        sqlstate = "42804";
        message = "operator class \"" + named + "\" does not accept data type " + tname;
        return false;
    }
    sqlstate = "42704";
    message = "operator class \"" + named + "\" does not exist for access method \"gin\"";
    return false;
}

uint32_t class_oid(opclass c)
{
    return c == opclass::array_ops ? 10064 : c == opclass::jsonb_ops ? 10090 : 10091;
}

const char* class_name(opclass c)
{
    return c == opclass::array_ops ? "array_ops" : c == opclass::jsonb_ops ? "jsonb_ops" : "jsonb_path_ops";
}

bool class_default(opclass c) { return c != opclass::jsonb_path_ops; }

void value_items(opclass c, uint8_t part, type_oid t, const datum& v, std::vector<std::string>& out)
{
    if (gist::is_gist(c))
        return gist::value_items(c, part, t, v, out);
    if (c == opclass::array_ops)
    {
        arena a;
        array_value av;
        if (!array_read(v.s, a, av))
            return;
        if (av.items.empty())
        {
            out.push_back(prefix(part, empty_key));
            return;
        }
        const type_oid elem = av.elem ? av.elem : (type_of(t) ? type_of(t)->element : 0);
        for (size_t i = 0; i < av.items.size(); ++i)
            if (!av.nulls[i])
            {
                std::string k = prefix(part, item_key);
                element_key(elem, av.items[i], k);
                out.push_back(std::move(k));
            }
        return;
    }
    jv j;
    if (!jsonb::read(v.s.view(), j))
        return;
    if (c == opclass::jsonb_ops)
        jsonb_ops_items(j, j.k != jkind::object && j.k != jkind::array, part, out);
    else
        jsonb_path_items(j, 0, part, out);
}

bool operator_serves(opclass c, std::string_view op)
{
    if (gist::is_gist(c))
        return gist::operator_serves(c, op);
    if (c == opclass::array_ops)
        return op == "@>" || op == "<@" || op == "&&" || op == "=";
    if (c == opclass::jsonb_ops)
        return op == "@>" || op == "?" || op == "?|" || op == "?&" || op == "@?" || op == "@@";
    return op == "@>" || op == "@?" || op == "@@";
}

namespace
{

// A jsonpath's search: its leaves' items, the tree over them, collapsed to all_of or any_of where it is flat.
void jsonpath_query(opclass c, uint8_t part, bool exists, std::string_view path, search& out)
{
    std::vector<jsonpath::gin_node> g;
    const int root = jsonpath::gin_query(path, exists, c == opclass::jsonb_path_ops, g);
    if (root < 0)
    {
        out.k = search::kind::everything;
        return;
    }
    std::vector<std::string> item(g.size());
    for (size_t i = 0; i < g.size(); ++i)
    {
        const jsonpath::gin_node& n = g[i];
        if (n.k == jsonpath::gin_node::kind::and_ || n.k == jsonpath::gin_node::kind::or_)
            continue;
        item[i] = prefix(part, item_key);
        if (n.k == jsonpath::gin_node::kind::key)
        {
            keys::put_bytes(item[i], "K" + n.s);
            continue;
        }
        jv v;
        using sk = jsonpath::gin_node::scalar_kind;
        v.k = n.sk == sk::null ? jkind::null : n.sk == sk::boolean ? jkind::boolean
            : n.sk == sk::number ? jkind::number : jkind::string;
        v.b = n.b;
        v.s = n.s;
        std::string t;
        scalar_text(v, n.as_key, t);
        if (c == opclass::jsonb_ops)
        {
            keys::put_bytes(item[i], t);
            continue;
        }
        uint64_t h = 0;
        for (const std::string& name : n.path)
            h = xxhash::xxh64(name.data(), name.size(), h ^ 0x6b);
        keys::put_int(item[i], static_cast<int64_t>(xxhash::xxh64(t.data(), t.size(), h)));
    }
    std::vector<std::string> all;
    for (size_t i = 0; i < g.size(); ++i)
        if (!item[i].empty())
            all.push_back(item[i]);
    sort_unique(all);
    out.keys = std::move(all);
    const auto place = [&](size_t i) {
        return static_cast<int>(std::lower_bound(out.keys.begin(), out.keys.end(), item[i]) - out.keys.begin());
    };
    const jsonpath::gin_node& top = g[static_cast<size_t>(root)];
    const bool flat = std::all_of(top.args.begin(), top.args.end(), [&](int a) { return !item[static_cast<size_t>(a)].empty(); });
    if (!item[static_cast<size_t>(root)].empty() || (flat && top.k == jsonpath::gin_node::kind::and_))
    {
        out.k = search::kind::all_of;
        return;
    }
    if (flat)
    {
        out.k = search::kind::any_of;
        return;
    }
    out.k = search::kind::tree;
    out.nodes.resize(g.size());
    for (size_t i = 0; i < g.size(); ++i)
    {
        search::node& n = out.nodes[i];
        if (!item[i].empty())
            n.key = place(i);
        n.or_ = g[i].k == jsonpath::gin_node::kind::or_;
        n.args = g[i].args;
    }
    out.root = root;
}

}   // namespace

void query(opclass c, uint8_t part, std::string_view op, type_oid t, const datum& value, search& out)
{
    out = search{};
    if (gist::is_gist(c))
        return gist::query(c, part, op, t, value, out);
    if (op == "@?" || op == "@@")
        return jsonpath_query(c, part, op == "@?", value.s.view(), out);
    if (c == opclass::array_ops)
    {
        arena a;
        array_value av;
        if (!array_read(value.s, a, av))
        {
            out.k = search::kind::everything;
            return;
        }
        const bool has_null = std::find(av.nulls.begin(), av.nulls.end(), true) != av.nulls.end();
        const type_oid elem = av.elem ? av.elem : (type_of(t) ? type_of(t)->element : 0);
        for (size_t i = 0; i < av.items.size(); ++i)
            if (!av.nulls[i])
            {
                std::string k = prefix(part, item_key);
                element_key(elem, av.items[i], k);
                out.keys.push_back(std::move(k));
            }
        sort_unique(out.keys);
        if (op == "@>")
        {
            // A NULL element is in no array; no elements are in every one.
            out.k = has_null ? search::kind::nothing : out.keys.empty() ? search::kind::everything : search::kind::all_of;
            if (has_null)
                out.keys.clear();
        }
        else if (op == "&&")
            out.k = out.keys.empty() ? search::kind::nothing : search::kind::any_of;
        else if (op == "<@")
        {
            // An array of no elements is in every array.
            out.k = search::kind::any_of;
            out.keys.push_back(prefix(part, empty_key));
            sort_unique(out.keys);
        }
        else if (has_null)
            out.k = search::kind::everything, out.keys.clear();   // = with NULL elements: equal arrays hold NULLs too
        else if (out.keys.empty())
            out.k = search::kind::all_of, out.keys.push_back(prefix(part, empty_key));
        else
            out.k = search::kind::all_of;
        return;
    }
    if (op == "?")
    {
        std::string k = prefix(part, item_key);
        keys::put_bytes(k, "K" + std::string(value.s.view()));
        out.keys.push_back(std::move(k));
        out.k = search::kind::all_of;
        return;
    }
    if (op == "?|" || op == "?&")
    {
        arena a;
        array_value av;
        if (!array_read(value.s, a, av))
        {
            out.k = search::kind::everything;
            return;
        }
        for (size_t i = 0; i < av.items.size(); ++i)
            if (!av.nulls[i])
            {
                std::string k = prefix(part, item_key);
                keys::put_bytes(k, "K" + std::string(av.items[i].s.view()));
                out.keys.push_back(std::move(k));
            }
        sort_unique(out.keys);
        if (op == "?|")
            out.k = out.keys.empty() ? search::kind::nothing : search::kind::any_of;
        else
            out.k = out.keys.empty() ? search::kind::everything : search::kind::all_of;
        return;
    }
    // @>: every item of the value is one of the row's.
    value_items(c, part, t, value, out.keys);
    sort_unique(out.keys);
    out.k = out.keys.empty() ? search::kind::everything : search::kind::all_of;
}

}   // namespace socketley::sql::db::gin
