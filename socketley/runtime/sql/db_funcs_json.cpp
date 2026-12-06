// json's and jsonb's operators, functions and aggregates (plan sqldb_P61 6.3), as Postgres' jsonfuncs.c, jsonb.c and
// json.c answer them.
#include <algorithm>
#include <cctype>
#include <charconv>
#include <climits>
#include <optional>
#include <set>
#include <tuple>

#include "../../shared/json/json_escape.h"
#include "db_funcs_registry.h"
#include "db_json.h"
#include "db_jsonpath.h"
#include "db_pages.h"

namespace socketley::sql::db::fn
{

namespace
{

using jv = json::jvalue;
using jkind = json::jvalue::kind;

bool read_arg(const datum& d, jv& v) { return jsonb::read(d.s.view(), v); }

datum jsonb_out(eval_context& cx, const jv& v)
{
    std::string s;
    jsonb::write(v, s);
    return bytes_out(cx, std::move(s));
}

// The text ->> and #>> give: a string's characters, NULL for a JSON null, any other value's jsonb text.
bool text_of(eval_context& cx, const jv& v, datum& o, bool& on)
{
    if (v.k == jkind::null)
        return on = true, true;
    if (v.k == jkind::string)
    {
        o = bytes_out(cx, v.s);
        return true;
    }
    std::string s;
    jsonb::write(v, s);
    o = bytes_out(cx, std::move(s));
    return true;
}

const jv* member_of(const jv& v, std::string_view key)
{
    if (v.k != jkind::object)
        return nullptr;
    // The last of a duplicate wins, as jsonb kept it.
    const jv* found = nullptr;
    for (const auto& [k, x] : v.members)
        if (k == key)
            found = &x;
    return found;
}

const jv* element(const jv& v, int64_t i)
{
    // A top-level scalar is kept as an array of one, so -> 0 and -> -1 give it.
    if (v.k != jkind::array && v.k != jkind::object)
        return i == 0 || i == -1 ? &v : nullptr;
    if (v.k != jkind::array)
        return nullptr;
    const auto n = static_cast<int64_t>(v.items.size());
    if (i < 0)
        i += n;
    return i >= 0 && i < n ? &v.items[static_cast<size_t>(i)] : nullptr;
}

// A path element as an array index, as Postgres reads it with strtoint: an optional sign and digits, nothing else.
bool index_of(std::string_view s, int64_t& out)
{
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())))
        s.remove_prefix(1);
    if (s.empty())
        return false;
    const char* b = s.data();
    if (*b == '+')
        ++b;
    const auto r = std::from_chars(b, s.data() + s.size(), out);
    return r.ec == std::errc() && r.ptr == s.data() + s.size() && out >= INT32_MIN && out <= INT32_MAX;
}

// A text[] argument's elements, NULLs as absent strings.
std::vector<std::optional<std::string>> text_items(const datum& d)
{
    arena a;
    array_value v;
    std::vector<std::optional<std::string>> out;
    if (!array_read(d.s, a, v))
        return out;
    for (size_t i = 0; i < v.items.size(); ++i)
        out.push_back(v.nulls[i] ? std::nullopt : std::optional<std::string>(std::string(v.items[i].s.view())));
    return out;
}

const jv* walk(const jv& root, const std::vector<std::optional<std::string>>& path)
{
    const jv* at = &root;
    for (const auto& p : path)
    {
        if (!p)
            return nullptr;
        if (at->k == jkind::object)
            at = member_of(*at, *p);
        else if (at->k == jkind::array)
        {
            int64_t i = 0;
            at = index_of(*p, i) ? element(*at, i) : nullptr;
        }
        else
            return nullptr;
        if (!at)
            return nullptr;
    }
    return at;
}

void set_member(jv& obj, const std::string& key, jv v)
{
    for (auto& [k, x] : obj.members)
        if (k == key)
        {
            x = std::move(v);
            return;
        }
    obj.members.emplace_back(key, std::move(v));
}

void erase_member(jv& obj, std::string_view key)
{
    std::erase_if(obj.members, [&](const auto& m) { return m.first == key; });
}

// ── json (not jsonb): spans of the text as written ──────────────────────────

void skip_ws(std::string_view s, size_t& i)
{
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r'))
        ++i;
}

// The end of the value starting at i (after blanks); valid JSON is assumed, as json's input checked it.
size_t value_end(std::string_view s, size_t i)
{
    if (i >= s.size())
        return i;
    if (s[i] == '"')
    {
        for (++i; i < s.size() && s[i] != '"'; ++i)
            if (s[i] == '\\')
                ++i;
        return i + 1;
    }
    if (s[i] == '{' || s[i] == '[')
    {
        int depth = 0;
        for (; i < s.size(); ++i)
        {
            const char c = s[i];
            if (c == '"')
            {
                i = value_end(s, i) - 1;
                continue;
            }
            if (c == '{' || c == '[')
                ++depth;
            else if ((c == '}' || c == ']') && --depth == 0)
                return i + 1;
        }
        return i;
    }
    while (i < s.size() && s[i] != ',' && s[i] != '}' && s[i] != ']' && s[i] != ' ' && s[i] != '\t' && s[i] != '\n' &&
           s[i] != '\r')
        ++i;
    return i;
}

std::string unescape(std::string_view quoted)
{
    jv v;
    if (jsonb::read(quoted, v) && v.k == jkind::string)
        return v.s;
    return std::string(quoted);
}

}   // namespace

std::optional<std::string_view> json_step(std::string_view s, const std::string* key, int64_t index)
{
    size_t i = 0;
    skip_ws(s, i);
    if (i >= s.size())
        return std::nullopt;
    if (key && s[i] == '{')
    {
        std::optional<std::string_view> found;
        ++i;
        for (;;)
        {
            skip_ws(s, i);
            if (i >= s.size() || s[i] == '}')
                break;
            const size_t ke = value_end(s, i);
            const std::string k = unescape(s.substr(i, ke - i));
            i = ke;
            skip_ws(s, i);
            ++i;   // the colon
            skip_ws(s, i);
            const size_t ve = value_end(s, i);
            if (k == *key)
                found = s.substr(i, ve - i);
            i = ve;
            skip_ws(s, i);
            if (i < s.size() && s[i] == ',')
                ++i;
        }
        return found;
    }
    if (!key && s[i] == '[')
    {
        std::vector<std::string_view> items;
        ++i;
        for (;;)
        {
            skip_ws(s, i);
            if (i >= s.size() || s[i] == ']')
                break;
            const size_t ve = value_end(s, i);
            items.push_back(s.substr(i, ve - i));
            i = ve;
            skip_ws(s, i);
            if (i < s.size() && s[i] == ',')
                ++i;
        }
        const auto n = static_cast<int64_t>(items.size());
        if (index < 0)
            index += n;
        if (index < 0 || index >= n)
            return std::nullopt;
        return items[static_cast<size_t>(index)];
    }
    return std::nullopt;
}

namespace
{

bool json_text_of(eval_context& cx, std::string_view v, datum& o, bool& on)
{
    if (v == "null")
        return on = true, true;
    o = bytes_out(cx, v.starts_with('"') ? unescape(v) : std::string(v));
    return true;
}

// ── operators ───────────────────────────────────────────────────────────────

template <bool TEXT, bool INDEX>
ROW_FN(arrow)
{
    UNUSED_ROW;
    jv v;
    if (!read_arg(a[0], v))
        return on = true, true;
    const jv* r = INDEX ? element(v, a[1].i32) : member_of(v, sv(a[1]));
    if (!r)
        return on = true, true;
    if (TEXT)
        return text_of(cx, *r, o, on);
    o = jsonb_out(cx, *r);
    return true;
}

template <bool TEXT>
ROW_FN(path_arrow)
{
    UNUSED_ROW;
    jv v;
    if (!read_arg(a[0], v))
        return on = true, true;
    const jv* r = walk(v, text_items(a[1]));
    if (!r)
        return on = true, true;
    if (TEXT)
        return text_of(cx, *r, o, on);
    o = jsonb_out(cx, *r);
    return true;
}

template <bool TEXT, bool INDEX>
ROW_FN(json_arrow)
{
    UNUSED_ROW;
    const std::string key = INDEX ? std::string() : std::string(sv(a[1]));
    const auto r = json_step(sv(a[0]), INDEX ? nullptr : &key, INDEX ? a[1].i32 : 0);
    if (!r)
        return on = true, true;
    if (TEXT)
        return json_text_of(cx, *r, o, on);
    o = bytes_out(cx, std::string(*r));
    return true;
}

template <bool TEXT>
ROW_FN(json_path_arrow)
{
    UNUSED_ROW;
    std::string_view at = sv(a[0]);
    std::string keep;
    for (const auto& p : text_items(a[1]))
    {
        if (!p)
            return on = true, true;
        size_t i = 0;
        skip_ws(at, i);
        std::optional<std::string_view> r;
        if (i < at.size() && at[i] == '[')
        {
            int64_t k = 0;
            if (!index_of(*p, k))
                return on = true, true;
            r = json_step(at, nullptr, k);
        }
        else
            r = json_step(at, &*p, 0);
        if (!r)
            return on = true, true;
        keep.assign(*r);
        at = keep;
    }
    if (TEXT)
        return json_text_of(cx, at, o, on);
    o = bytes_out(cx, std::string(at));
    return true;
}

template <bool LEFT>
ROW_FN(contains_fn)
{
    UNUSED_ROW;
    jv x, y;
    read_arg(a[0], x);
    read_arg(a[1], y);
    o.b = LEFT ? jsonb::contains(x, y) : jsonb::contains(y, x);
    return true;
}

bool has_key(const jv& v, std::string_view k)
{
    if (v.k == jkind::object)
        return member_of(v, k) != nullptr;
    if (v.k == jkind::array)
        return std::any_of(v.items.begin(), v.items.end(), [&](const jv& x) { return x.k == jkind::string && x.s == k; });
    return v.k == jkind::string && v.s == k;
}

ROW_FN(exists_fn)
{
    UNUSED_ROW;
    jv v;
    read_arg(a[0], v);
    o.b = has_key(v, sv(a[1]));
    return true;
}

template <bool ALL>
ROW_FN(exists_many_fn)
{
    UNUSED_ROW;
    jv v;
    read_arg(a[0], v);
    bool r = ALL;
    for (const auto& k : text_items(a[1]))
    {
        if (!k)
            continue;
        const bool h = has_key(v, *k);
        if (ALL && !h)
            r = false;
        if (!ALL && h)
            r = true;
    }
    o.b = r;
    return true;
}

ROW_FN(concat_fn)
{
    UNUSED_ROW;
    jv x, y;
    read_arg(a[0], x);
    read_arg(a[1], y);
    jv r;
    if (x.k == jkind::object && y.k == jkind::object)
    {
        r = x;
        for (const auto& [k, v] : y.members)
            set_member(r, k, v);
    }
    else
    {
        // Anything that is not an array is taken as an array of itself.
        r.k = jkind::array;
        for (const jv* p : {&x, &y})
        {
            if (p->k == jkind::array)
                r.items.insert(r.items.end(), p->items.begin(), p->items.end());
            else
                r.items.push_back(*p);
        }
    }
    o = jsonb_out(cx, r);
    return true;
}

ROW_FN(delete_key_fn)
{
    UNUSED_ROW;
    jv v;
    read_arg(a[0], v);
    if (v.k == jkind::object)
        erase_member(v, sv(a[1]));
    else if (v.k == jkind::array)
        std::erase_if(v.items, [&](const jv& x) { return x.k == jkind::string && x.s == sv(a[1]); });
    else
    {
        e = err("22023", "cannot delete from scalar");
        return false;
    }
    o = jsonb_out(cx, v);
    return true;
}

ROW_FN(delete_index_fn)
{
    UNUSED_ROW;
    jv v;
    read_arg(a[0], v);
    if (v.k == jkind::object)
    {
        e = err("22023", "cannot delete from object using integer index");
        return false;
    }
    if (v.k != jkind::array)
    {
        e = err("22023", "cannot delete from scalar");
        return false;
    }
    int64_t i = a[1].i32;
    const auto count = static_cast<int64_t>(v.items.size());
    if (i < 0)
        i += count;
    if (i >= 0 && i < count)
        v.items.erase(v.items.begin() + i);
    o = jsonb_out(cx, v);
    return true;
}

ROW_FN(delete_keys_fn)
{
    UNUSED_ROW;
    jv v;
    read_arg(a[0], v);
    const auto keys = text_items(a[1]);
    if (v.k != jkind::object && v.k != jkind::array)
    {
        e = err("22023", "cannot delete from scalar");
        return false;
    }
    if (keys.empty())
    {
        o = a[0];
        return true;
    }
    for (const auto& k : keys)
    {
        if (!k)
            continue;
        if (v.k == jkind::object)
            erase_member(v, *k);
        else
            std::erase_if(v.items, [&](const jv& x) { return x.k == jkind::string && x.s == *k; });
    }
    o = jsonb_out(cx, v);
    return true;
}

bool path_index(const std::string& p, size_t level, int64_t& i, db_error& e)
{
    if (!index_of(p, i))
    {
        e = err("22P02", "path element at position " + std::to_string(level + 1) + " is not an integer: \"" + p + "\"");
        return false;
    }
    return true;
}

bool delete_path(jv& v, const std::vector<std::optional<std::string>>& path, size_t level, db_error& e)
{
    if (!path[level])
    {
        e = err("22004", "path element at position " + std::to_string(level + 1) + " is null");
        return false;
    }
    const std::string& p = *path[level];
    const bool last = level + 1 == path.size();
    if (v.k == jkind::object)
    {
        if (last)
        {
            erase_member(v, p);
            return true;
        }
        for (auto& [k, x] : v.members)
            if (k == p && (x.k == jkind::object || x.k == jkind::array))
                return delete_path(x, path, level + 1, e);
        return true;
    }
    if (v.k == jkind::array)
    {
        int64_t i = 0;
        if (!path_index(p, level, i, e))
            return false;
        const auto n = static_cast<int64_t>(v.items.size());
        if (i < 0)
            i += n;
        if (i < 0 || i >= n)
            return true;
        if (last)
            v.items.erase(v.items.begin() + i);
        else if (v.items[static_cast<size_t>(i)].k == jkind::object || v.items[static_cast<size_t>(i)].k == jkind::array)
            return delete_path(v.items[static_cast<size_t>(i)], path, level + 1, e);
    }
    return true;
}

ROW_FN(delete_path_fn)
{
    UNUSED_ROW;
    jv v;
    read_arg(a[0], v);
    const auto path = text_items(a[1]);
    if (v.k != jkind::object && v.k != jkind::array)
    {
        e = err("22023", "cannot delete path in scalar");
        return false;
    }
    const bool empty = v.k == jkind::object ? v.members.empty() : v.items.empty();
    if (!path.empty() && !empty && !delete_path(v, path, 0, e))
        return false;
    o = jsonb_out(cx, v);
    return true;
}

// Postgres' setPath for jsonb_set (replace, create when asked) and jsonb_insert (before or after).
enum class set_op { replace, create, insert_before, insert_after };

bool set_path(jv& v, const std::vector<std::optional<std::string>>& path, size_t level, const jv& nv, set_op op,
              db_error& e)
{
    if (!path[level])
    {
        e = err("22004", "path element at position " + std::to_string(level + 1) + " is null");
        return false;
    }
    const std::string& p = *path[level];
    const bool last = level + 1 == path.size();
    if (v.k == jkind::object)
    {
        for (auto& [k, x] : v.members)
            if (k == p)
            {
                if (!last)
                    return (x.k == jkind::object || x.k == jkind::array) ? set_path(x, path, level + 1, nv, op, e) : true;
                if (op == set_op::insert_before || op == set_op::insert_after)
                {
                    e = err("22023", "cannot replace existing key");
                    e.hint = "Try using the function jsonb_set to replace key value.";
                    return false;
                }
                x = nv;
                return true;
            }
        if (last && op != set_op::replace)
            v.members.emplace_back(p, nv);
        return true;
    }
    if (v.k == jkind::array)
    {
        int64_t i = 0;
        if (!path_index(p, level, i, e))
            return false;
        const auto n = static_cast<int64_t>(v.items.size());
        bool before_all = false;
        if (i < 0)
        {
            if (-i > n)
                before_all = true;
            else
                i += n;
        }
        if (last)
        {
            if (before_all)
            {
                if (op != set_op::replace)
                    v.items.insert(v.items.begin(), nv);
                return true;
            }
            if (i >= n)
            {
                if (op != set_op::replace)
                    v.items.push_back(nv);
                return true;
            }
            const auto at = v.items.begin() + i;
            if (op == set_op::replace || op == set_op::create)
                *at = nv;
            else
                v.items.insert(op == set_op::insert_after ? at + 1 : at, nv);
            return true;
        }
        if (before_all || i >= n)
            return true;
        jv& x = v.items[static_cast<size_t>(i)];
        return (x.k == jkind::object || x.k == jkind::array) ? set_path(x, path, level + 1, nv, op, e) : true;
    }
    return true;
}

template <bool INSERT>
ROW_FN(set_fn)
{
    UNUSED_ROW;
    // Strict in its first three arguments; the flag defaults when it is NULL or absent.
    if (n[0] || n[1] || n[2])
        return on = true, true;
    jv v, nv;
    read_arg(a[0], v);
    read_arg(a[2], nv);
    const auto path = text_items(a[1]);
    if (v.k != jkind::object && v.k != jkind::array)
    {
        e = err("22023", "cannot set path in scalar");
        return false;
    }
    const bool flag = a.size() > 3 && !n[3] ? a[3].b : !INSERT;
    if (a.size() > 3 && n[3])
        return on = true, true;
    const set_op op = INSERT ? (flag ? set_op::insert_after : set_op::insert_before) : (flag ? set_op::create : set_op::replace);
    // Every path element is checked before the walk, as Postgres refuses a NULL one wherever it stands.
    for (size_t i = 0; i < path.size(); ++i)
        if (!path[i])
        {
            e = err("22004", "path element at position " + std::to_string(i + 1) + " is null");
            return false;
        }
    if (!path.empty() && !set_path(v, path, 0, nv, op, e))
        return false;
    o = jsonb_out(cx, v);
    return true;
}

// A jsonb subscript assignment's walk (Postgres' setPath with FILL_GAPS and CREATE): a missing key or element is
// made, an array is filled with nulls up to the index, and a container is made for each missing level below.
bool assign_path(jv& v, const std::vector<std::optional<std::string>>& path, size_t level, const jv& nv, db_error& e)
{
    const std::string& p = *path[level];
    const bool last = level + 1 == path.size();
    // A missing level's container: an array when the next subscript reads as an integer, else an object.
    const auto fresh = [&] {
        jv c;
        int64_t i = 0;
        c.k = !last && index_of(*path[level + 1], i) ? jkind::array : jkind::object;
        return c;
    };
    const auto into = [&](jv& x) {
        if (last)
            return x = nv, true;
        if (x.k != jkind::object && x.k != jkind::array)
        {
            e = err("22023", "cannot replace existing key");
            e.detail = "The path assumes key is a composite object, but it is a scalar value.";
            return false;
        }
        return assign_path(x, path, level + 1, nv, e);
    };
    if (v.k == jkind::object)
    {
        for (auto& [k, x] : v.members)
            if (k == p)
                return into(x);
        v.members.emplace_back(p, last ? nv : fresh());
        return last || assign_path(v.members.back().second, path, level + 1, nv, e);
    }
    if (v.k != jkind::array)
    {
        e = err("22023", "cannot replace existing key");
        e.detail = "The path assumes key is a composite object, but it is a scalar value.";
        return false;
    }
    int64_t i = 0;
    if (!path_index(p, level, i, e))
        return false;
    const auto n = static_cast<int64_t>(v.items.size());
    if (i < 0)
    {
        if (-i > n)
        {
            e = err("22023", "path element at position " + std::to_string(level + 1) + " is out of range: " +
                                 std::to_string(i));
            return false;
        }
        i += n;
    }
    if (i < n)
        return into(v.items[static_cast<size_t>(i)]);
    v.items.resize(static_cast<size_t>(i));
    v.items.push_back(last ? nv : fresh());
    return last || assign_path(v.items.back(), path, level + 1, nv, e);
}

// jsonb_subscript_assign(source, value, int_root, path...): `source[path...] = value`; a NULL source starts as an
// array when the first subscript is an integer, else as an object, and a NULL value is JSON null.
ROW_FN(subscript_assign_fn)
{
    UNUSED_ROW;
    std::vector<std::optional<std::string>> path;
    for (size_t i = 3; i < a.size(); ++i)
    {
        if (n[i])
        {
            e = err("22004", "jsonb subscript in assignment must not be null");
            return false;
        }
        path.emplace_back(std::string(sv(a[i])));
    }
    jv v, nv;
    if (n[0])
        v.k = !n[2] && a[2].b ? jkind::array : jkind::object;
    else
        read_arg(a[0], v);
    if (!n[1])
        read_arg(a[1], nv);
    if (!path.empty() && !assign_path(v, path, 0, nv, e))
        return false;
    o = jsonb_out(cx, v);
    return true;
}

// An object's null members gone, with `in_arrays` an array's null elements too (PG 18's strip_in_arrays).
void strip_nulls(jv& v, bool in_arrays)
{
    if (v.k == jkind::object)
    {
        std::erase_if(v.members, [](const auto& m) { return m.second.k == jkind::null; });
        for (auto& [k, x] : v.members)
            strip_nulls(x, in_arrays);
    }
    else if (v.k == jkind::array)
    {
        if (in_arrays)
            std::erase_if(v.items, [](const jv& x) { return x.k == jkind::null; });
        for (jv& x : v.items)
            strip_nulls(x, in_arrays);
    }
}

// jsonb_strip_nulls and json_strip_nulls (json written again without blanks, its members as they stand).
template <bool JSON>
ROW_FN(strip_nulls_fn)
{
    UNUSED_ROW;
    jv v;
    read_arg(a[0], v);
    const bool in_arrays = a.size() > 1 && a[1].b;
    // A top-level null stays: it is no member and no element.
    if (v.k == jkind::object || v.k == jkind::array)
        strip_nulls(v, in_arrays);
    if (!JSON)
    {
        o = jsonb_out(cx, v);
        return true;
    }
    std::string s;
    jsonb::write_json(v, s);
    o = bytes_out(cx, std::move(s));
    return true;
}

void pretty(const jv& v, int depth, std::string& out)
{
    const std::string pad(static_cast<size_t>(depth + 1) * 4, ' '), end(static_cast<size_t>(depth) * 4, ' ');
    if (v.k == jkind::array)
    {
        if (v.items.empty())
            return void(out += "[\n" + end + "]");
        out += "[\n";
        for (size_t i = 0; i < v.items.size(); ++i)
        {
            out += pad;
            pretty(v.items[i], depth + 1, out);
            out += i + 1 < v.items.size() ? ",\n" : "\n";
        }
        out += end + "]";
        return;
    }
    if (v.k == jkind::object)
    {
        // jsonb's own member order: written canonical first, then read back.
        std::string canon;
        jsonb::write(v, canon);
        jv c;
        jsonb::read(canon, c);
        if (c.members.empty())
            return void(out += "{\n" + end + "}");
        out += "{\n";
        for (size_t i = 0; i < c.members.size(); ++i)
        {
            out += pad + '"';
            json::escape_into(out, c.members[i].first);
            out += "\": ";
            pretty(c.members[i].second, depth + 1, out);
            out += i + 1 < c.members.size() ? ",\n" : "\n";
        }
        out += end + "}";
        return;
    }
    jsonb::write(v, out);
}

ROW_FN(pretty_fn)
{
    UNUSED_ROW;
    jv v;
    read_arg(a[0], v);
    std::string s;
    pretty(v, 0, s);
    o = bytes_out(cx, std::move(s));
    return true;
}

const char* typeof_name(const jv& v)
{
    switch (v.k)
    {
    case jkind::null: return "null";
    case jkind::boolean: return "boolean";
    case jkind::number: return "number";
    case jkind::string: return "string";
    case jkind::array: return "array";
    case jkind::object: return "object";
    }
    return "null";
}

// IS JSON [VALUE | SCALAR | ARRAY | OBJECT] [WITH UNIQUE KEYS], `what` the kind 0 to 3 plus 4 for unique keys: text
// and bytea checked whole, json only for its first token or its keys, jsonb by its root.
template <type_oid T>
ROW_FN(is_json_fn)
{
    UNUSED_ROW;
    std::string_view s = sv(a[0]);
    const int what = a[1].i32 & 3;
    const bool unique = (a[1].i32 & 4) != 0;
    if constexpr (T == types::bytea)
        if (!utf8_valid(s, e))
            return false;
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r'))
        ++i;
    const char c = i < s.size() ? s[i] : '\0';
    const int kind = c == '{' ? 3 : c == '[' ? 2 : 1;
    bool ok = what == 0 || what == kind;
    if constexpr (T == types::jsonb)
    {
        o.b = ok;
        return true;
    }
    if (ok && (unique || T != types::json))
    {
        std::string detail, context;
        ok = jsonb::check(s, false, detail, context) == jsonb::json_check::valid;
        if (ok && unique)
        {
            json::json_policy p;
            p.object_root = false;
            p.unique_names = true;
            p.max_depth = jsonb::max_json_depth;
            json::json_reader r(s, p);
            json::jvalue v;
            ok = r.document(v);
        }
    }
    o.b = ok;
    return true;
}

ROW_FN(typeof_fn)
{
    UNUSED_ROW;
    jv v;
    read_arg(a[0], v);
    o = bytes_out(cx, typeof_name(v));
    return true;
}

ROW_FN(array_length_fn)
{
    UNUSED_ROW;
    jv v;
    read_arg(a[0], v);
    if (v.k != jkind::array)
    {
        e = err("22023", v.k == jkind::object ? "cannot get array length of a non-array" : "cannot get array length of a scalar");
        return false;
    }
    o.i32 = static_cast<int32_t>(v.items.size());
    return true;
}

// jsonb_extract_path(v, VARIADIC path) and its kin: the path as separate text arguments.
template <bool TEXT, bool JSON>
ROW_FN(extract_path_fn)
{
    UNUSED_ROW;
    if (n[0])
        return on = true, true;
    std::vector<std::optional<std::string>> path;
    for (size_t i = 1; i < a.size(); ++i)
        path.push_back(n[i] ? std::nullopt : std::optional<std::string>(std::string(sv(a[i]))));
    if (JSON)
    {
        std::string keep(sv(a[0]));
        for (const auto& p : path)
        {
            if (!p)
                return on = true, true;
            size_t i = 0;
            skip_ws(keep, i);
            std::optional<std::string_view> r;
            int64_t k = 0;
            if (i < keep.size() && keep[i] == '[')
                r = index_of(*p, k) ? json_step(keep, nullptr, k) : std::nullopt;
            else
                r = json_step(keep, &*p, 0);
            if (!r)
                return on = true, true;
            keep = std::string(*r);
        }
        if (TEXT)
            return json_text_of(cx, keep, o, on);
        o = bytes_out(cx, std::move(keep));
        return true;
    }
    jv v;
    read_arg(a[0], v);
    const jv* r = walk(v, path);
    if (!r)
        return on = true, true;
    if (TEXT)
        return text_of(cx, *r, o, on);
    o = jsonb_out(cx, *r);
    return true;
}

// ── builders ────────────────────────────────────────────────────────────────

type_oid arg_type(eval_context& cx, size_t i) { return i < cx.types.size() ? cx.types[i] : types::text; }

// A SQL value's JSON as to_json writes it (`json` true) or as to_jsonb keeps it.
std::string json_text(eval_context& cx, size_t i, const datum& d, bool null, bool as_json)
{
    if (null)
        return "null";
    const type_oid t = arg_type(cx, i);
    // json keeps its text; jsonb inside json is its own output.
    if (as_json && (t == types::json || t == types::jsonb))
        return std::string(d.s.view());
    jv v;
    // A reg type by its name, as the session's out functions write it.
    const jsonb::reg_namer names = [&cx](type_oid rt, const datum& rd, std::string& out) {
        if (!cx.host)
            return false;
        std::string id;
        to_text(type_ref{rt, -1}, rd, id);
        const std::optional<std::string> args[1] = {id};
        std::optional<std::string> name;
        db_error ignored;
        if (!cx.host->catalog_call(reg_out_function(rt), args, name, ignored) || !name)
            return false;
        out = *name;
        return true;
    };
    jsonb::from_datum(t, d, &session_zone(cx), v, as_json, &names);
    std::string s;
    if (as_json)
        jsonb::write_json(v, s);
    else
        jsonb::write(v, s);
    return s;
}

// A builder's key: the value's text; NULL, arrays, json and composites refused as Postgres does.
bool key_text(eval_context& cx, size_t i, const datum& d, bool null, std::string& out, db_error& e)
{
    const type_oid t = arg_type(cx, i);
    const type_info* info = type_of(t);
    if ((info && info->cat == category::array) || t == types::json || t == types::jsonb || is_row_type(t))
    {
        e = err("22023", "key value must be scalar, not array, composite, or json");
        return false;
    }
    if (null)
    {
        e = err("22023", "argument " + std::to_string(i + 1) + ": key must not be null");
        return false;
    }
    out.clear();
    to_text(type_ref{t, -1}, d, out, &session_zone(cx));
    return true;
}

// ABSENT: a pair whose value is NULL is left out (JSON_OBJECT ... ABSENT ON NULL); UNIQUE: a key twice is 22030.
template <bool JSON, bool ABSENT = false, bool UNIQUE = false>
ROW_FN(build_object_fn)
{
    UNUSED_ROW;
    if (a.size() % 2)
    {
        e = err("22023", "argument list must have even number of elements");
        e.hint = std::string("The arguments of ") + (JSON ? "json" : "jsonb") +
                 "_build_object() must consist of alternating keys and values.";
        return false;
    }
    std::set<std::string> seen;
    const auto twice = [&](const std::string& k) {
        if (!UNIQUE || seen.insert(k).second)
            return false;
        e = err("22030", "duplicate JSON object key value: \"" + k + "\"");
        return true;
    };
    if (JSON)
    {
        std::string s = "{";
        for (size_t i = 0; i < a.size(); i += 2)
        {
            std::string k;
            // json_build_object's own words for a NULL key; jsonb's name the argument.
            if (n[i])
            {
                e = err("22004", "null value not allowed for object key");
                return false;
            }
            if (!key_text(cx, i, a[i], n[i], k, e))
                return false;
            if (ABSENT && n[i + 1])
                continue;
            if (twice(k))
                return false;
            if (s.size() > 1)
                s += ", ";
            s += '"';
            json::escape_into(s, k);
            s += "\" : " + json_text(cx, i + 1, a[i + 1], n[i + 1], true);
        }
        o = bytes_out(cx, s + "}");
        return true;
    }
    jv r;
    r.k = jkind::object;
    for (size_t i = 0; i < a.size(); i += 2)
    {
        std::string k;
        if (!key_text(cx, i, a[i], n[i], k, e))
            return false;
        if (ABSENT && n[i + 1])
            continue;
        if (twice(k))
            return false;
        jv v;
        if (!n[i + 1])
            jsonb::from_datum(arg_type(cx, i + 1), a[i + 1], &session_zone(cx), v);
        r.members.emplace_back(std::move(k), std::move(v));
    }
    o = jsonb_out(cx, r);
    return true;
}

// ABSENT: NULL elements are left out (JSON_ARRAY's default, ABSENT ON NULL).
template <bool JSON, bool ABSENT = false>
ROW_FN(build_array_fn)
{
    UNUSED_ROW;
    std::string s = "[";
    for (size_t i = 0; i < a.size(); ++i)
    {
        if (ABSENT && n[i])
            continue;
        if (s.size() > 1)
            s += ", ";
        s += json_text(cx, i, a[i], n[i], JSON);
    }
    o = bytes_out(cx, s + "]");
    return true;
}

template <bool JSON>
ROW_FN(to_json_fn)
{
    UNUSED_ROW;
    o = bytes_out(cx, json_text(cx, 0, a[0], false, JSON));
    return true;
}

// row_to_json(record, pretty): with pretty, each field after the first on a line of its own.
ROW_FN(row_to_json_pretty_fn)
{
    UNUSED_ROW;
    if (!a[1].b)
    {
        o = bytes_out(cx, json_text(cx, 0, a[0], false, true));
        return true;
    }
    jv v;
    jsonb::from_datum(types::record, a[0], &session_zone(cx), v, true);
    std::string s = "{";
    for (size_t i = 0; i < v.members.size(); ++i)
    {
        jv one;
        one.k = json::jvalue::kind::object;
        one.members.push_back(std::move(v.members[i]));
        std::string m;
        jsonb::write_json(one, m);
        s += (i ? ",\n " : "") + m.substr(1, m.size() - 2);
    }
    o = bytes_out(cx, s + "}");
    return true;
}

// ── aggregates: the state is the text so far, the final step closes it ─────

// json_agg: "[" a ", " b ... ; arrays and composites after the first on a line of their own.
template <bool JSON>
ROW_FN(agg_step)
{
    UNUSED_ROW;
    std::string scratch;
    std::string& s = agg_target(cx, a[0], n[0], "[", scratch);
    if (s.size() > 1)
    {
        s += ", ";
        const type_info* info = type_of(arg_type(cx, 0));
        if (JSON && !n[1] && info && (info->cat == category::array || is_row_type(arg_type(cx, 0))))
            s += "\n ";
    }
    s += json_text(cx, 0, a[1], n[1], JSON);
    o = agg_out(cx, s, scratch);
    return true;
}

ROW_FN(agg_final)
{
    UNUSED_ROW;
    o = bytes_out(cx, std::string(sv(a[0])) + "]");
    return true;
}

// STRICT: a NULL value leaves its pair out (*_object_agg_strict); UNIQUE: a key twice is 22030 (*_object_agg_unique).
template <bool JSON, bool STRICT = false, bool UNIQUE = false>
ROW_FN(object_agg_step)
{
    UNUSED_ROW;
    std::string k;
    if (n[1])
    {
        e = JSON ? err("22004", "null value not allowed for object key") : err("22023", "field name must not be null");
        return false;
    }
    if (!key_text(cx, 0, a[1], false, k, e))
        return false;
    std::string scratch;
    std::string& s = agg_target(cx, a[0], n[0], JSON ? "{ " : "{", scratch);
    if (STRICT && n[2])
    {
        o = agg_out(cx, s, scratch);
        return true;
    }
    if (UNIQUE && s.size() > (JSON ? 2u : 1u))
    {
        jv so_far;
        jsonb::read(s + "}", so_far);
        for (const auto& [key, x] : so_far.members)
            if (key == k)
            {
                std::string q = "\"";
                json::escape_into(q, k);
                e = err("22030", "duplicate JSON object key value: " + q + "\"");
                return false;
            }
    }
    if (s.size() > (JSON ? 2u : 1u))
        s += ", ";
    s += '"';
    json::escape_into(s, k);
    s += JSON ? "\" : " : "\": ";
    s += json_text(cx, 1, a[2], n[2], JSON);
    o = agg_out(cx, s, scratch);
    return true;
}

template <bool JSON>
ROW_FN(object_agg_final)
{
    UNUSED_ROW;
    if (JSON)
    {
        o = bytes_out(cx, std::string(sv(a[0])) + " }");
        return true;
    }
    // jsonb's member order and duplicates by the canonical text.
    jv v;
    jsonb::read(std::string(sv(a[0])) + "}", v);
    o = jsonb_out(cx, v);
    return true;
}

// json_object(text[]) and json_object(keys, values), as Postgres' json_object and jsonb_object: a flat array of
// pairs or a two-column one, every value a string or null.
template <bool JSON>
ROW_FN(object_from_arrays_fn)
{
    UNUSED_ROW;
    arena ar;
    array_value k, v;
    array_read(a[0].s, ar, k);
    std::vector<std::pair<std::optional<std::string>, std::optional<std::string>>> pairs;
    const auto str = [](const array_value& x, size_t i) {
        return x.nulls[i] ? std::nullopt : std::optional<std::string>(std::string(x.items[i].s.view()));
    };
    const auto fail = [&](const char* m) {
        e = err("2202E", m);
        return false;
    };
    if (a.size() == 1)
    {
        if (k.dims.size() == 1)
        {
            if (k.items.size() % 2)
                return fail("array must have even number of elements");
        }
        else if (k.dims.size() == 2)
        {
            if (k.dims[1] != 2)
                return fail("array must have two columns");
        }
        else if (!k.dims.empty())
            return fail("wrong number of array subscripts");
        for (size_t i = 0; i + 1 < k.items.size(); i += 2)
            pairs.emplace_back(str(k, i), str(k, i + 1));
    }
    else
    {
        array_read(a[1].s, ar, v);
        if (k.dims.size() > 1 || v.dims.size() > 1)
            return fail("wrong number of array subscripts");
        if (k.items.size() != v.items.size())
            return fail("mismatched array dimensions");
        for (size_t i = 0; i < k.items.size(); ++i)
            pairs.emplace_back(str(k, i), str(v, i));
    }
    jv obj;
    obj.k = jkind::object;
    std::string s = "{";
    for (const auto& [key, val] : pairs)
    {
        if (!key)
        {
            e = err("22004", "null value not allowed for object key");
            return false;
        }
        if (JSON)
        {
            s += s.size() > 1 ? ", \"" : "\"";
            json::escape_into(s, *key);
            s += "\" : ";
            if (val)
            {
                s += '"';
                json::escape_into(s, *val);
                s += '"';
            }
            else
                s += "null";
            continue;
        }
        jv x;
        if (val)
        {
            x.k = jkind::string;
            x.s = *val;
        }
        set_member(obj, *key, x);
    }
    if (JSON)
    {
        o = bytes_out(cx, s + "}");
        return true;
    }
    o = jsonb_out(cx, obj);
    return true;
}

// jsonb_set_lax: jsonb_set, but a NULL replacement does what null_value_treatment says.
ROW_FN(set_lax_fn)
{
    UNUSED_ROW;
    if (n[0] || n[1])
        return on = true, true;
    const auto bad = [&] {
        e = err("22023", "null_value_treatment must be \"delete_key\", \"return_target\", \"use_json_null\", or \"raise_exception\"");
        return false;
    };
    if (a.size() > 4 && n[4])
        return bad();
    if (!n[2])
        return set_fn<false>(cx, a.first(std::min<size_t>(a.size(), 4)), n.first(std::min<size_t>(n.size(), 4)), o, on, e);
    const std::string how = a.size() > 4 ? std::string(sv(a[4])) : "use_json_null";
    if (how == "raise_exception")
    {
        e = err("22023", "JSON value must not be null");
        e.detail = "Exception was raised because null_value_treatment is \"raise_exception\".";
        e.hint = "To avoid, either change the null_value_treatment argument or ensure that an SQL NULL is not passed.";
        return false;
    }
    if (how == "use_json_null")
    {
        std::string nul;
        jsonb::write(jv{}, nul);
        std::vector<datum> args(a.begin(), a.end());
        std::vector<bool> nulls(n.begin(), n.end());
        args[2] = bytes_out(cx, std::move(nul));
        nulls[2] = false;
        const size_t k = std::min<size_t>(args.size(), 4);
        const std::unique_ptr<bool[]> nb(new bool[k]);
        for (size_t i = 0; i < k; ++i)
            nb[i] = nulls[i];
        return set_fn<false>(cx, std::span<const datum>(args.data(), k), std::span<const bool>(nb.get(), k), o, on, e);
    }
    if (how == "delete_key")
        return delete_path_fn(cx, a.first(2), n.first(2), o, on, e);
    if (how == "return_target")
    {
        o = a[0];
        return true;
    }
    return bad();
}

// jsonb::bool, ::numeric and the integer and float types: a JSON null is NULL, a value of another kind refused.
template <type_oid T>
ROW_FN(jsonb_to_scalar)
{
    UNUSED_ROW;
    jv v;
    read_arg(a[0], v);
    // A top-level scalar is kept as one.
    if (v.k == jkind::null)
        return on = true, true;
    const char* what = v.k == jkind::object ? "object" : v.k == jkind::array ? "array" : v.k == jkind::string ? "string"
                       : v.k == jkind::boolean ? "boolean" : "numeric";
    const bool fits = T == types::bool_ ? v.k == jkind::boolean : v.k == jkind::number;
    if (!fits)
    {
        const char* type = T == types::bool_ ? "boolean" : T == types::int2 ? "smallint" : T == types::int4 ? "integer"
                           : T == types::int8 ? "bigint" : T == types::float4 ? "real" : T == types::float8 ? "double precision"
                           : "numeric";
        e = err("22023", std::string("cannot cast jsonb ") + what + " to type " + type);
        return false;
    }
    if (T == types::bool_)
    {
        o.b = v.b;
        return true;
    }
    numeric x;
    numeric::parse(v.s, x);
    if (T == types::numeric)
    {
        o.num = cx.out->own(std::move(x));
        return true;
    }
    datum d{};
    d.num = cx.out->own(std::move(x));
    const cast_info* c = find_cast(types::numeric, T);
    const datum args[1] = {d};
    const bool nulls[1] = {false};
    return c && c->fn && c->fn(cx, std::span<const datum>(args, 1), std::span<const bool>(nulls, 1), o, on, e);
}

// pg_column_size: the bytes a value takes, its type's length or its stored bytes with a varlena header.
ROW_FN(column_size_fn)
{
    UNUSED_ROW;
    const type_info* info = type_of(arg_type(cx, 0));
    if (info && info->length > 0)
        o.i32 = info->length;
    else
    {
        std::string s;
        if (info && info->rep == phys::bytes)
            s.assign(a[0].s.view());
        else
            to_text({arg_type(cx, 0), -1}, a[0], s, &session_zone(cx));
        o.i32 = static_cast<int32_t>(s.size() + (s.size() < 127 ? 1 : 4));
    }
    return true;
}

// pg_column_compression: lz4 for a stored value past a leaf's inline bytes that LZ4 shortens, as its row is packed;
// NULL otherwise, and for any value not read from a column (the binder answers those).
ROW_FN(column_compression_fn)
{
    UNUSED_ROW;
    const type_info* info = type_of(arg_type(cx, 0));
    if (!info || info->length > 0)
        return on = true, true;
    std::string s, packed;
    if (info->rep == phys::bytes)
        s.assign(a[0].s.view());
    else
        to_text({arg_type(cx, 0), -1}, a[0], s, &session_zone(cx));
    if (s.size() <= inline_max || !pack_row(s, packed))
        return on = true, true;
    o = bytes_out(cx, "lz4");
    return true;
}

// array_to_json(a, pretty): with pretty, the outer dimension's elements each on a line of their own.
ROW_FN(array_to_json_pretty_fn)
{
    UNUSED_ROW;
    std::string s = json_text(cx, 0, a[0], false, true);
    if (!a[1].b)
    {
        o = bytes_out(cx, std::move(s));
        return true;
    }
    jv v;
    jsonb::read(s, v);
    std::string r = "[";
    for (size_t i = 0; i < v.items.size(); ++i)
    {
        r += i ? ",\n " : "";
        jsonb::write_json(v.items[i], r);
    }
    o = bytes_out(cx, r + "]");
    return true;
}

}   // namespace

namespace
{

const char* json_kind_words(const jv& x)
{
    return x.k == jkind::object ? "an object" : x.k == jkind::array ? "an array" : "a scalar";
}

// A JSON value's text as a scalar's input reads it: a string's characters, a number's digits, any other its JSON.
std::string scalar_text(const jv& x, std::optional<std::string_view> raw, bool jsonb_src)
{
    if (x.k == jkind::string || x.k == jkind::number)
        return x.s;
    if (x.k == jkind::boolean)
        return x.b ? "true" : "false";
    if (raw)
        return std::string(*raw);
    std::string t;
    if (jsonb_src)
        jsonb::write(x, t);
    else
        jsonb::write_json(x, t);
    return t;
}

struct array_walk
{
    type_ref elem;
    const std::string& key;
    const populate_context& pc;
    int ndims{0};
    std::vector<int32_t> dims;
    std::vector<datum> items;
    std::vector<bool> nulls;

    bool expected(const std::string& path, db_error& e) const
    {
        e = db_error{"22023", "expected JSON array"};
        e.hint = "See the array element " + path + " of key \"" + key + "\".";
        return false;
    }
    bool malformed(db_error& e) const
    {
        e = db_error{"22P02", "malformed JSON array"};
        e.detail = "Multidimensional arrays must have sub-arrays with matching dimensions.";
        return false;
    }
    // populate_array_json: the first value that is no array fixes the dimensions; every level's length alike.
    bool walk(const jv& x, std::optional<std::string_view> raw, int depth, const std::string& path, db_error& e)
    {
        for (size_t i = 0; i < x.items.size(); ++i)
        {
            const jv& el = x.items[i];
            const std::string at = path + "[" + std::to_string(i) + "]";
            const std::optional<std::string_view> el_raw =
                raw ? json_step(*raw, nullptr, static_cast<int64_t>(i)) : std::nullopt;
            if (el.k == jkind::array && (ndims == 0 || depth < ndims))
            {
                if (!walk(el, el_raw, depth + 1, at, e))
                    return false;
                continue;
            }
            if (ndims == 0)
                ndims = depth;
            else if (depth < ndims)
                return expected(at, e);
            datum d{};
            bool null = el.k == jkind::null;
            if (!json_populate(el, el_raw, elem, 0, key, pc, d, null, e))
                return false;
            items.push_back(d);
            nulls.push_back(null);
        }
        // An array closed before any value fixed the dimensions holds them at its depth.
        if (ndims == 0)
            ndims = depth;
        if (depth <= ndims)
        {
            if (dims.size() < static_cast<size_t>(depth))
                dims.resize(static_cast<size_t>(depth), -1);
            int32_t& want = dims[static_cast<size_t>(depth - 1)];
            if (want < 0)
                want = static_cast<int32_t>(x.items.size());
            else if (want != static_cast<int32_t>(x.items.size()))
                return malformed(e);
        }
        return true;
    }
};

}   // namespace

namespace
{

bool populate_value(const jv& x, std::optional<std::string_view> raw, type_ref t, const std::string& key,
                    const populate_context& pc, datum& d, bool& null, db_error& e, const datum* base)
{
    const bool jsonb_src = pc.jsonb_src;
    arena& a = pc.a;
    null = false;
    if (x.k == jkind::null)
        return null = true, true;
    if (t.oid == types::json || t.oid == types::jsonb)
    {
        std::string text;
        if (t.oid == types::jsonb)
            jsonb::write(x, text);
        else if (raw)
            text.assign(*raw);
        else if (jsonb_src)
            jsonb::write(x, text);
        else
            jsonb::write_json(x, text);
        d.s = a.own(std::move(text));
        return true;
    }
    const type_info* ti = type_of(t.oid);
    if (ti && ti->cat == category::array && x.k != jkind::string)
    {
        if (x.k != jkind::array)
        {
            e = db_error{"22023", "expected JSON array"};
            e.hint = "See the value of key \"" + key + "\".";
            return false;
        }
        array_walk w{{ti->element, t.typmod}, key, pc, 0, {}, {}, {}};
        if (!w.walk(x, raw, 1, "", e))
            return false;
        array_value v;
        v.elem = ti->element;
        const bool empty = std::any_of(w.dims.begin(), w.dims.end(), [](int32_t n) { return n <= 0; });
        if (!empty)
        {
            v.dims = w.dims;
            v.lbounds.assign(w.dims.size(), 1);
            v.items = std::move(w.items);
            v.nulls = std::move(w.nulls);
        }
        d.s = array_write(v, a);
        return true;
    }
    if (ti && ti->cat == category::composite && x.k != jkind::string)
    {
        if (x.k != jkind::object)
        {
            e = db_error{"22023", std::string("cannot call populate_composite on ") + json_kind_words(x)};
            return false;
        }
        const std::shared_ptr<const composite_shape> sh = composite_of(t.oid);
        if (!sh)
        {
            e = db_error{"42704", "type with OID " + std::to_string(t.oid) + " does not exist"};
            return false;
        }
        record_value r, b;
        const bool has_base = base && record_read(base->s, a, b);
        if (!json_populate_fields(x, raw, sh->names, sh->types, sh->domains, has_base ? &b : nullptr, pc, r, e))
            return false;
        d.s = record_write(r, a);
        return true;
    }
    return from_text(t, scalar_text(x, raw, jsonb_src), a, d, e, pc.tz);
}

}   // namespace

bool json_populate(const jv& x, std::optional<std::string_view> raw, type_ref t, type_oid domain, const std::string& key,
                   const populate_context& pc, datum& d, bool& null, db_error& e, const datum* base)
{
    if (!populate_value(x, raw, t, key, pc, d, null, e, base))
        return false;
    return !domain || !pc.domains || pc.domains->check(domain, t, d, null, e);
}

bool json_populate_fields(const jv& obj, std::optional<std::string_view> raw, const std::vector<std::string>& names,
                          const std::vector<type_ref>& types, std::span<const type_oid> domains, const record_value* base,
                          const populate_context& pc, record_value& out, db_error& e)
{
    out = record_value{};
    out.names = names;
    out.types = types;
    for (size_t c = 0; c < names.size(); ++c)
    {
        const jv* x = member_of(obj, names[c]);
        datum d{};
        bool null = true;
        const type_oid domain = c < domains.size() ? domains[c] : 0;
        if (!x && base)
        {
            // A field the object does not name keeps the base record's value, which its domain held already.
            if (c < base->values.size() && !base->nulls[c])
            {
                d = base->values[c];
                null = false;
            }
        }
        else if (!x)
        {
            if (domain && pc.domains && !pc.domains->check(domain, types[c], d, true, e))
                return false;
        }
        else
        {
            const std::optional<std::string_view> x_raw = raw ? json_step(*raw, &names[c], 0) : std::nullopt;
            const bool has = base && c < base->values.size() && !base->nulls[c];
            if (!json_populate(*x, x_raw, types[c], domain, names[c], pc, d, null, e, has ? &base->values[c] : nullptr))
                return false;
        }
        out.values.push_back(d);
        out.nulls.push_back(null);
    }
    return true;
}

namespace
{

// json_populate_record: the base's type gives the fields, its value the ones the object leaves out.
template <bool VALID>
ROW_FN(populate_record_fn)
{
    const type_oid t = arg_type(cx, 0);
    record_value base;
    const bool has_base = !n[0] && record_read(a[0].s, *cx.out, base);
    std::vector<std::string> names;
    std::vector<type_ref> types;
    std::vector<type_oid> domains;
    if (const std::shared_ptr<const composite_shape> sh = composite_of(t))
    {
        names = sh->names;
        types = sh->types;
        domains = sh->domains;
    }
    else if (has_base)
    {
        names = base.names;
        types = base.types;
    }
    else
    {
        e = db_error{"42804", "could not determine row type for result of " +
                                  std::string(arg_type(cx, 1) == types::json ? "json_populate_record"
                                                                             : "jsonb_populate_record")};
        e.hint = "Provide a non-null record argument, or call the function in the FROM clause using a column definition "
                 "list.";
        return false;
    }
    if (n[1])
    {
        if (VALID)
            return o.b = true, true;
        on = !has_base;
        if (has_base)
            o = a[0];
        return true;
    }
    jv v;
    read_arg(a[1], v);
    db_error pe;
    record_value r;
    const bool json_src = arg_type(cx, 1) == types::json;
    bool ok = true;
    if (v.k != jkind::object)
    {
        pe = db_error{"22023", std::string("cannot call populate_composite on ") +
                                   (v.k == jkind::array ? "an array" : "a scalar")};
        ok = false;
    }
    else
    {
        const populate_context pc{!json_src, &session_zone(cx), cx.domains, *cx.out};
        ok = fn::json_populate_fields(v, json_src ? std::optional<std::string_view>(a[1].s.view()) : std::nullopt,
                                      names, types, domains, has_base ? &base : nullptr, pc, r, pe);
    }
    if (ok)
    {
        o.s = record_write(r, *cx.out);
        // The record as a whole is held to the domain the base was declared as.
        if (cx.domains && cx.domains->result)
            ok = cx.domains->check(cx.domains->result, type_ref{}, o, false, pe);
    }
    if (VALID)
        return o.b = ok, true;
    if (!ok)
        return e = pe, false;
    return true;
}

// jsonb_path_exists, _match, _query_array and _query_first (jsonpath_exec.c), with their _tz twins and the @? and @@
// operators, which pass no vars and run silent.
enum class path_fn : uint8_t { exists, match, array, first };

template <path_fn F, bool TZ, bool OPR>
ROW_FN(path_row_fn)
{
    UNUSED_ROW;
    jsonpath::run_options opt;
    opt.throw_errors = OPR ? false : !(a.size() > 3 && a[3].b);
    opt.use_tz = TZ;
    opt.tz = &session_zone(cx);
    opt.now_us = cx.xact_ts;
    opt.deadline_us = cx.deadline_us;
    opt.clock = cx.now_us;
    if (cx.host)
    {
        session_host* h = cx.host;
        opt.notice = [h](const db_error& w) { h->notice(w); };
    }
    const std::string_view vars = a.size() > 2 ? a[2].s.view() : std::string_view("{}");
    std::vector<std::string> found;
    db_error pe;
    const jsonpath::outcome r =
        jsonpath::run(a[1].s.view(), a[0].s.view(), &vars, opt, F == path_fn::exists ? nullptr : &found, pe);
    if (pe)
        return e = std::move(pe), false;
    if constexpr (F == path_fn::exists)
    {
        if (r == jsonpath::outcome::error)
            return on = true, true;
        return o.b = r == jsonpath::outcome::ok, true;
    }
    else if constexpr (F == path_fn::match)
    {
        if (found.size() == 1 && (found[0] == "true" || found[0] == "false"))
            return o.b = found[0] == "true", true;
        if (found.size() == 1 && found[0] == "null")
            return on = true, true;
        if (opt.throw_errors)
            return e = db_error{"22038", "single boolean result is expected"}, false;
        return on = true, true;
    }
    else if constexpr (F == path_fn::array)
    {
        std::string s = "[";
        for (size_t i = 0; i < found.size(); ++i)
            s.append(i ? ", " : "").append(found[i]);
        s += ']';
        o = bytes_out(cx, std::move(s));
        return true;
    }
    else
    {
        if (found.empty())
            return on = true, true;
        o = bytes_out(cx, std::move(found[0]));
        return true;
    }
}

}   // namespace

void register_json(registry& g)
{
    using namespace types;
    // The type, not the namespace of jsonb's helpers.
    constexpr type_oid jsonb = types::jsonb;
    add_op(g, "->", jsonb, text, jsonb, arrow<false, false>);
    add_op(g, "->", jsonb, int4, jsonb, arrow<false, true>);
    add_op(g, "->>", jsonb, text, text, arrow<true, false>);
    add_op(g, "->>", jsonb, int4, text, arrow<true, true>);
    add_op(g, "#>", jsonb, text_array, jsonb, path_arrow<false>);
    add_op(g, "#>>", jsonb, text_array, text, path_arrow<true>);
    add_op(g, "->", json, text, json, json_arrow<false, false>);
    add_op(g, "->", json, int4, json, json_arrow<false, true>);
    add_op(g, "->>", json, text, text, json_arrow<true, false>);
    add_op(g, "->>", json, int4, text, json_arrow<true, true>);
    add_op(g, "#>", json, text_array, json, json_path_arrow<false>);
    add_op(g, "#>>", json, text_array, text, json_path_arrow<true>);
    add_op(g, "@>", jsonb, jsonb, bool_, contains_fn<true>, "<@");
    add_op(g, "<@", jsonb, jsonb, bool_, contains_fn<false>, "@>");
    add_op(g, "?", jsonb, text, bool_, exists_fn);
    add_op(g, "?|", jsonb, text_array, bool_, exists_many_fn<false>);
    add_op(g, "?&", jsonb, text_array, bool_, exists_many_fn<true>);
    add_op(g, "||", jsonb, jsonb, jsonb, concat_fn);
    add_op(g, "-", jsonb, text, jsonb, delete_key_fn);
    add_op(g, "-", jsonb, int4, jsonb, delete_index_fn);
    add_op(g, "-", jsonb, text_array, jsonb, delete_keys_fn);
    add_op(g, "#-", jsonb, text_array, jsonb, delete_path_fn);
    set_jsonpath_input(&jsonpath::parse);
    add_op(g, "@?", jsonb, types::jsonpath, bool_, path_row_fn<path_fn::exists, false, true>);
    add_op(g, "@@", jsonb, types::jsonpath, bool_, path_row_fn<path_fn::match, false, true>);
    add_fn(g, "jsonb_path_exists_opr", {jsonb, types::jsonpath}, bool_, path_row_fn<path_fn::exists, false, true>);
    add_fn(g, "jsonb_path_match_opr", {jsonb, types::jsonpath}, bool_, path_row_fn<path_fn::match, false, true>);
    {
        using rf = row_fn;
        // The names are literals: the registry keeps a view of them.
        struct entry { const char* name; type_oid ret; rf fn; volatility v; };
        const entry list[] = {
            {"jsonb_path_exists", bool_, path_row_fn<path_fn::exists, false, false>, volatility::immutable},
            {"jsonb_path_exists_tz", bool_, path_row_fn<path_fn::exists, true, false>, volatility::stable},
            {"jsonb_path_match", bool_, path_row_fn<path_fn::match, false, false>, volatility::immutable},
            {"jsonb_path_match_tz", bool_, path_row_fn<path_fn::match, true, false>, volatility::stable},
            {"jsonb_path_query_array", jsonb, path_row_fn<path_fn::array, false, false>, volatility::immutable},
            {"jsonb_path_query_array_tz", jsonb, path_row_fn<path_fn::array, true, false>, volatility::stable},
            {"jsonb_path_query_first", jsonb, path_row_fn<path_fn::first, false, false>, volatility::immutable},
            {"jsonb_path_query_first_tz", jsonb, path_row_fn<path_fn::first, true, false>, volatility::stable},
        };
        for (const entry& x : list)
        {
            add_fn(g, x.name, {jsonb, types::jsonpath}, x.ret, x.fn, true, x.v);
            add_fn(g, x.name, {jsonb, types::jsonpath, jsonb}, x.ret, x.fn, true, x.v);
            add_fn(g, x.name, {jsonb, types::jsonpath, jsonb, bool_}, x.ret, x.fn, true, x.v);
        }
        for (const char* name : {"jsonb_path_query", "jsonb_path_query_tz"})
        {
            add_srf(g, name, {jsonb, types::jsonpath}, jsonb);
            add_srf(g, name, {jsonb, types::jsonpath, jsonb}, jsonb);
            add_srf(g, name, {jsonb, types::jsonpath, jsonb, bool_}, jsonb);
            if (std::string_view(name).ends_with("_tz"))
                for (const func_info* f : g.by_name[name])
                    const_cast<func_info*>(f)->vol = volatility::stable;
        }
    }
    add_fn(g, "jsonb_extract_path", {jsonb, text}, jsonb, extract_path_fn<false, false>, false, volatility::immutable, true);
    add_fn(g, "jsonb_extract_path_text", {jsonb, text}, text, extract_path_fn<true, false>, false, volatility::immutable, true);
    add_fn(g, "json_extract_path", {json, text}, json, extract_path_fn<false, true>, false, volatility::immutable, true);
    add_fn(g, "json_extract_path_text", {json, text}, text, extract_path_fn<true, true>, false, volatility::immutable, true);
    add_fn(g, "jsonb_set", {jsonb, text_array, jsonb}, jsonb, set_fn<false>, false);
    add_fn(g, "jsonb_set", {jsonb, text_array, jsonb, bool_}, jsonb, set_fn<false>, false);
    add_fn(g, "jsonb_insert", {jsonb, text_array, jsonb}, jsonb, set_fn<true>, false);
    add_fn(g, "jsonb_insert", {jsonb, text_array, jsonb, bool_}, jsonb, set_fn<true>, false);
    // What an UPDATE's SET j['a'][0] = v is bound to.
    add_fn(g, "jsonb_subscript_assign", {jsonb, jsonb, bool_, text}, jsonb, subscript_assign_fn, false,
           volatility::immutable, true);
    add_fn(g, "jsonb_strip_nulls", {jsonb}, jsonb, strip_nulls_fn<false>);
    add_fn(g, "jsonb_strip_nulls", {jsonb, bool_}, jsonb, strip_nulls_fn<false>);
    add_fn(g, "json_strip_nulls", {json}, json, strip_nulls_fn<true>);
    add_fn(g, "json_strip_nulls", {json, bool_}, json, strip_nulls_fn<true>);
    add_fn(g, "json_object", {text_array}, json, object_from_arrays_fn<true>);
    add_fn(g, "json_object", {text_array, text_array}, json, object_from_arrays_fn<true>);
    add_fn(g, "jsonb_object", {text_array}, jsonb, object_from_arrays_fn<false>);
    add_fn(g, "jsonb_object", {text_array, text_array}, jsonb, object_from_arrays_fn<false>);
    add_fn(g, "jsonb_set_lax", {jsonb, text_array, jsonb}, jsonb, set_lax_fn, false);
    add_fn(g, "jsonb_set_lax", {jsonb, text_array, jsonb, bool_}, jsonb, set_lax_fn, false);
    add_fn(g, "jsonb_set_lax", {jsonb, text_array, jsonb, bool_, text}, jsonb, set_lax_fn, false);
    // The operators' functions by their pg_proc names.
    add_fn(g, "jsonb_contains", {jsonb, jsonb}, bool_, contains_fn<true>);
    add_fn(g, "jsonb_contained", {jsonb, jsonb}, bool_, contains_fn<false>);
    add_fn(g, "jsonb_exists", {jsonb, text}, bool_, exists_fn);
    add_fn(g, "jsonb_exists_any", {jsonb, text_array}, bool_, exists_many_fn<false>);
    add_fn(g, "jsonb_exists_all", {jsonb, text_array}, bool_, exists_many_fn<true>);
    add_fn(g, "jsonb_concat", {jsonb, jsonb}, jsonb, concat_fn);
    add_fn(g, "jsonb_delete", {jsonb, text}, jsonb, delete_key_fn);
    add_fn(g, "jsonb_delete", {jsonb, int4}, jsonb, delete_index_fn);
    add_fn(g, "jsonb_delete", {jsonb, text_array}, jsonb, delete_keys_fn);
    add_fn(g, "jsonb_delete_path", {jsonb, text_array}, jsonb, delete_path_fn);
    add_fn(g, "pg_column_size", {any}, int4, column_size_fn, true, volatility::stable);
    add_fn(g, "pg_column_compression", {any}, text, column_compression_fn, true, volatility::stable);
    add_cast(g, jsonb, bool_, cast_context::explicit_, jsonb_to_scalar<bool_>);
    add_cast(g, jsonb, int2, cast_context::explicit_, jsonb_to_scalar<int2>);
    add_cast(g, jsonb, int4, cast_context::explicit_, jsonb_to_scalar<int4>);
    add_cast(g, jsonb, int8, cast_context::explicit_, jsonb_to_scalar<int8>);
    add_cast(g, jsonb, float4, cast_context::explicit_, jsonb_to_scalar<float4>);
    add_cast(g, jsonb, float8, cast_context::explicit_, jsonb_to_scalar<float8>);
    add_cast(g, jsonb, types::numeric, cast_context::explicit_, jsonb_to_scalar<types::numeric>);
    add_fn(g, "jsonb_pretty", {jsonb}, text, pretty_fn);
    add_fn(g, "jsonb_typeof", {jsonb}, text, typeof_fn);
    add_fn(g, "socketley_is_json", {text, int4}, bool_, is_json_fn<text>);
    add_fn(g, "socketley_is_json", {json, int4}, bool_, is_json_fn<json>);
    add_fn(g, "socketley_is_json", {jsonb, int4}, bool_, is_json_fn<jsonb>);
    add_fn(g, "socketley_is_json", {bytea, int4}, bool_, is_json_fn<bytea>);
    add_fn(g, "json_typeof", {json}, text, typeof_fn);
    add_fn(g, "jsonb_array_length", {jsonb}, int4, array_length_fn);
    add_fn(g, "json_array_length", {json}, int4, array_length_fn);
    add_fn(g, "jsonb_build_object", {}, jsonb, build_object_fn<false>, false);
    add_fn(g, "jsonb_build_object", {any}, jsonb, build_object_fn<false>, false, volatility::stable, true);
    add_fn(g, "json_build_object", {}, json, build_object_fn<true>, false);
    add_fn(g, "json_build_object", {any}, json, build_object_fn<true>, false, volatility::stable, true);
    add_fn(g, "jsonb_build_array", {}, jsonb, build_array_fn<false>, false);
    add_fn(g, "jsonb_build_array", {any}, jsonb, build_array_fn<false>, false, volatility::stable, true);
    add_fn(g, "json_build_array", {}, json, build_array_fn<true>, false);
    add_fn(g, "json_build_array", {any}, json, build_array_fn<true>, false, volatility::stable, true);
    // What JSON_OBJECT and JSON_ARRAY are parsed into for ABSENT ON NULL and WITH UNIQUE KEYS.
    add_fn(g, "json_build_object_absent", {any}, json, build_object_fn<true, true>, false, volatility::stable, true);
    add_fn(g, "jsonb_build_object_absent", {any}, jsonb, build_object_fn<false, true>, false, volatility::stable, true);
    add_fn(g, "json_build_object_unique", {any}, json, build_object_fn<true, false, true>, false, volatility::stable, true);
    add_fn(g, "jsonb_build_object_unique", {any}, jsonb, build_object_fn<false, false, true>, false, volatility::stable, true);
    add_fn(g, "json_build_object_absent_unique", {any}, json, build_object_fn<true, true, true>, false, volatility::stable,
           true);
    add_fn(g, "jsonb_build_object_absent_unique", {any}, jsonb, build_object_fn<false, true, true>, false,
           volatility::stable, true);
    add_fn(g, "json_build_array_absent", {any}, json, build_array_fn<true, true>, false, volatility::stable, true);
    add_fn(g, "jsonb_build_array_absent", {any}, jsonb, build_array_fn<false, true>, false, volatility::stable, true);
    add_fn(g, "to_jsonb", {anyelement}, jsonb, to_json_fn<false>, true, volatility::stable);
    add_fn(g, "to_json", {anyelement}, json, to_json_fn<true>, true, volatility::stable);
    add_fn(g, "array_to_json", {anyarray}, json, to_json_fn<true>, true, volatility::stable);
    add_fn(g, "array_to_json", {anyarray, bool_}, json, array_to_json_pretty_fn, true, volatility::stable);
    add_fn(g, "row_to_json", {types::record}, json, to_json_fn<true>, true, volatility::stable);
    add_fn(g, "row_to_json", {types::record, types::bool_}, json, row_to_json_pretty_fn, true, volatility::stable);
    add_agg(g, "jsonb_agg", {anyelement}, jsonb, type_ref{text, -1}, agg_step<false>, agg_final, true, false);
    add_agg(g, "json_agg", {anyelement}, json, type_ref{text, -1}, agg_step<true>, agg_final, true, false);
    add_agg(g, "jsonb_agg_strict", {anyelement}, jsonb, type_ref{text, -1}, agg_step<false>, agg_final, true, true);
    add_agg(g, "json_agg_strict", {anyelement}, json, type_ref{text, -1}, agg_step<true>, agg_final, true, true);
    add_agg(g, "jsonb_object_agg", {any, any}, jsonb, type_ref{text, -1}, object_agg_step<false>, object_agg_final<false>,
            true, false);
    add_agg(g, "json_object_agg", {any, any}, json, type_ref{text, -1}, object_agg_step<true>, object_agg_final<true>,
            true, false);
    add_agg(g, "json_object_agg_strict", {any, any}, json, type_ref{text, -1}, object_agg_step<true, true>,
            object_agg_final<true>, true, false);
    add_agg(g, "jsonb_object_agg_strict", {any, any}, jsonb, type_ref{text, -1}, object_agg_step<false, true>,
            object_agg_final<false>, true, false);
    add_agg(g, "json_object_agg_unique", {any, any}, json, type_ref{text, -1}, object_agg_step<true, false, true>,
            object_agg_final<true>, true, false);
    add_agg(g, "jsonb_object_agg_unique", {any, any}, jsonb, type_ref{text, -1}, object_agg_step<false, false, true>,
            object_agg_final<false>, true, false);
    add_agg(g, "json_object_agg_unique_strict", {any, any}, json, type_ref{text, -1}, object_agg_step<true, true, true>,
            object_agg_final<true>, true, false);
    add_agg(g, "jsonb_object_agg_unique_strict", {any, any}, jsonb, type_ref{text, -1},
            object_agg_step<false, true, true>, object_agg_final<false>, true, false);
    for (const char* f : {"jsonb_object_keys", "json_object_keys"})
        add_srf(g, f, {std::string_view(f).starts_with("jsonb") ? jsonb : json}, text);
    add_fn(g, "json_populate_record", {anyelement, json}, anyelement, populate_record_fn<false>, false,
           volatility::stable);
    add_fn(g, "json_populate_record", {anyelement, json, bool_}, anyelement, populate_record_fn<false>, false,
           volatility::stable);
    add_fn(g, "jsonb_populate_record", {anyelement, jsonb}, anyelement, populate_record_fn<false>, false,
           volatility::stable);
    add_fn(g, "jsonb_populate_record_valid", {anyelement, jsonb}, bool_, populate_record_fn<true>, false,
           volatility::stable);
    // The base may be NULL, of the type alone.
    for (const auto& [name, src, with_bool] : {std::tuple{"json_populate_recordset", json, false},
                                               std::tuple{"json_populate_recordset", json, true},
                                               std::tuple{"jsonb_populate_recordset", jsonb, false}})
    {
        add_srf(g, name, with_bool ? std::vector<type_oid>{anyelement, src, bool_} : std::vector<type_oid>{anyelement, src},
                anyelement);
        const_cast<func_info&>(*g.by_name[name].back()).strict = false;
    }
    for (const char* f : {"json_to_record", "json_to_recordset", "jsonb_to_record", "jsonb_to_recordset"})
        add_srf(g, f, {std::string_view(f).starts_with("jsonb") ? jsonb : json}, record);
    // The record ones name their columns as Postgres' pg_proc does (proargnames of their OUT arguments).
    for (const type_oid j : {jsonb, json})
    {
        const bool b = j == jsonb;
        for (const char* name : {b ? "jsonb_array_elements" : "json_array_elements",
                                 b ? "jsonb_array_elements_text" : "json_array_elements_text"})
        {
            add_srf(g, name, {j}, std::string_view(name).ends_with("_text") ? text : j);
            const_cast<func_info&>(*g.by_name[name].back()).out_name = "value";
        }
        for (const bool as_text : {false, true})
        {
            const char* name = b ? (as_text ? "jsonb_each_text" : "jsonb_each") : (as_text ? "json_each_text" : "json_each");
            add_srf(g, name, {j}, record);
            auto& f = const_cast<func_info&>(*g.by_name[name].back());
            f.out_columns = {{"key", text}, {"value", as_text ? text : j}};
        }
    }
}

}   // namespace socketley::sql::db::fn
