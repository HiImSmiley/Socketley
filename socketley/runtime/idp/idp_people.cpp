#include "idp_people.h"

#include <algorithm>
#include <set>

#include "../../shared/json/json_escape.h"
#include "../../shared/search/search.h"
#include "../../shared/search/segment.h"

namespace socketley::idp
{

namespace
{

json::jvalue text(std::string_view s)
{
    json::jvalue v;
    v.k = json::jvalue::kind::string;
    v.s = std::string(s);
    return v;
}

json::jvalue flag(bool b)
{
    json::jvalue v;
    v.k = json::jvalue::kind::boolean;
    v.b = b;
    return v;
}

json::jvalue count(uint32_t n)
{
    json::jvalue v;
    v.k = json::jvalue::kind::number;
    v.s = std::to_string(n);
    return v;
}

// An index in memory alone (it is made again from the accounts at each start), searching `searchable`, filtering on
// `facets`.
std::unique_ptr<search::index> new_index(std::vector<std::string> searchable, std::vector<std::string> facets,
                                         std::string& why)
{
    search::index::options o;
    auto ix = search::index::create(o, std::string("id"), why);
    if (!ix)
        return nullptr;
    auto s = std::make_shared<search::index_settings>();
    s->searchable = std::move(searchable);
    s->displayed = {"*"};
    s->roles.facets = std::move(facets);
    ix->adopt_settings(s);
    return ix;
}

bool apply(search::index& ix, std::vector<search::write_op>& ops, std::string& why)
{
    if (ops.empty())
        return true;
    search::staged_batch staged = ix.stage(ops, std::string("id"));
    if (!staged.error.empty())
    {
        why = staged.error;
        return false;
    }
    search::built_batch built = ix.build(staged);
    if (!built.ok)
    {
        why = built.error;
        return false;
    }
    ix.publish(staged, built);
    if (auto merge = ix.plan_merge(); merge && merge->ok)
        ix.publish_merge(*merge);
    return true;
}

// A group's key in its index: its name in hex, since a name may hold what a document id may not.
std::string group_key(std::string_view name)
{
    static constexpr char hex[] = "0123456789abcdef";
    std::string k;
    k.reserve(name.size() * 2);
    for (const unsigned char ch : name)
    {
        k += hex[ch >> 4];
        k += hex[ch & 15];
    }
    return k;
}

// Each group of `a`'s comma-separated groups once, without the spaces around it.
template <typename F> void each_group(const account& a, F&& f)
{
    std::string_view g = a.field("groups");
    std::set<std::string_view> seen;
    while (!g.empty())
    {
        const size_t comma = g.find(',');
        std::string_view one = g.substr(0, comma);
        g = comma == std::string_view::npos ? std::string_view() : g.substr(comma + 1);
        while (!one.empty() && one.front() == ' ')
            one.remove_prefix(1);
        while (!one.empty() && one.back() == ' ')
            one.remove_suffix(1);
        if (!one.empty() && seen.insert(one).second)
            f(one);
    }
}

// The hits of `res` as a JSON array's members, `id` written as `rename` (or left out where that is empty) and empty
// strings left out but for `keep`.
void write_hits(std::string& out, const search::search_result& res, std::string_view rename, std::string_view keep)
{
    for (size_t i = 0; i < res.hits.size(); ++i)
    {
        json::jvalue h;
        if (!json::json_reader(res.hits[i].json, json::json_policy{8, true, false, false}).document(h))
            continue;
        std::string one = "{";
        for (const auto& [k, v] : h.members)
        {
            if (v.k == json::jvalue::kind::string && v.s.empty() && k != keep)
                continue;
            if (k == "id" && rename.empty())
                continue;
            one += (one.size() > 1 ? "," : "") + json::quote(k == "id" ? rename : std::string_view(k)) + ":";
            search::write_json(one, v);
        }
        out += (out.back() == '[' ? "" : ",") + one + "}";
    }
}

}   // namespace

json::jvalue people_directory::doc_of(const account& a)
{
    json::jvalue d;
    d.k = json::jvalue::kind::object;
    d.members.emplace_back("id", text(a.id));
    d.members.emplace_back("username", text(a.username()));
    d.members.emplace_back("name", text(a.field("name")));
    d.members.emplace_back("email", text(a.field("email")));
    d.members.emplace_back("picture", text(a.field("picture")));
    d.members.emplace_back("hidden", flag(a.field("people_hidden") == "1"));
    d.members.emplace_back("disabled", flag(a.disabled()));
    return d;
}

bool people_directory::catch_up(std::string& why)
{
    if (!m_ix || m_all)
    {
        // The words of the names and nothing else: facets of the two flags the filter reads.
        m_ix = new_index({"username", "name", "email"}, {"hidden", "disabled"}, why);
        if (!m_ix)
            return false;
        m_dirty.clear();
        for (const account* a : m_store.all())
            m_dirty.insert(a->id);
        m_all = false;
        m_groups_stale = true;
    }
    if (m_dirty.empty())
        return true;
    std::vector<search::write_op> ops;
    for (const std::string& id : m_dirty)
    {
        search::write_op op;
        if (const account* a = m_store.by_id(id))
        {
            op.k = search::write_op::kind::replace;
            op.doc = doc_of(*a);
        }
        else
        {
            op.k = search::write_op::kind::remove;
            op.key = id;
        }
        ops.push_back(std::move(op));
    }
    m_dirty.clear();
    m_groups_stale = true;
    const size_t n = ops.size();
    if (!apply(*m_ix, ops, why))
        return false;
    m_indexed += n;
    return true;
}

bool people_directory::catch_up_groups(std::string& why)
{
    if (!catch_up(why))
        return false;
    if (m_gix && !m_groups_stale)
        return true;
    if (!m_gix)
    {
        m_gix = new_index({"name"}, {"shown"}, why);
        if (!m_gix)
            return false;
        m_groups.clear();
    }
    // Counted again from every account: a change to one account's groups or flags moves the counts of several groups,
    // and the store is in memory, so a count is cheaper than keeping which groups each account was in.
    std::map<std::string, std::pair<uint32_t, uint32_t>, std::less<>> now;
    for (const account* a : m_store.all())
    {
        const bool shown = !a->disabled() && a->field("people_hidden") != "1";
        each_group(*a, [&](std::string_view g) {
            auto it = now.find(g);
            if (it == now.end())
                it = now.emplace(std::string(g), std::pair<uint32_t, uint32_t>{0, 0}).first;
            ++it->second.first;
            it->second.second += shown;
        });
    }
    std::vector<search::write_op> ops;
    for (const auto& [name, n] : now)
    {
        if (auto was = m_groups.find(name); was != m_groups.end() && was->second == n)
            continue;
        search::write_op op;
        op.k = search::write_op::kind::replace;
        op.doc.k = json::jvalue::kind::object;
        op.doc.members.emplace_back("id", text(group_key(name)));
        op.doc.members.emplace_back("name", text(name));
        op.doc.members.emplace_back("members", count(n.first));
        op.doc.members.emplace_back("shown", flag(n.second > 0));
        ops.push_back(std::move(op));
    }
    for (const auto& [name, n] : m_groups)
        if (!now.contains(name))
        {
            search::write_op op;
            op.k = search::write_op::kind::remove;
            op.key = group_key(name);
            ops.push_back(std::move(op));
        }
    if (!apply(*m_gix, ops, why))
    {
        m_gix.reset();   // made whole again at the next search, not left half a step behind the counts
        return false;
    }
    m_groups = std::move(now);
    m_groups_stale = false;
    return true;
}

bool people_directory::may_search(const std::string& sub, int64_t now_ms)
{
    auto& [start, n] = m_budget[sub];
    if (now_ms - start >= 60'000)
    {
        start = now_ms;
        n = 0;
    }
    if (m_budget.size() > 100'000)
        std::erase_if(m_budget, [&](const auto& kv) { return now_ms - kv.second.first >= 60'000; });
    return ++n <= 60;
}

bool people_directory::find(std::string_view q, size_t limit, bool admin, std::string& out, std::string& why)
{
    if (!catch_up(why))
        return false;
    ++m_searches;
    search::search_request r;
    r.q = std::string(q);
    r.limit = std::clamp<size_t>(limit, 1, 50);
    if (admin)
        r.retrieve = {"id", "username", "name", "picture", "email", "hidden", "disabled"};
    else
    {
        // Another's e-mail is no one's to search by or see but an admin's, nor an account that hides itself.
        r.retrieve = {"id", "username", "name", "picture"};
        r.search_on = {"username", "name"};
        search::filter_node f;
        search::filter_error fe;
        if (search::parse_filter("hidden = false AND disabled = false", f, fe))
            r.filters.push_back(std::move(f));
    }
    search::search_result res;
    search::search_error se;
    if (!search::run_search(*m_ix->current(), r, res, se, "people"))
    {
        why = se.message;
        return false;
    }
    out = "{\"users\":[";
    write_hits(out, res, "sub", "username");
    out += "]}";
    return true;
}

bool people_directory::find_groups(std::string_view q, size_t limit, bool admin, std::string& out, std::string& why)
{
    if (!catch_up_groups(why))
        return false;
    ++m_searches;
    search::search_request r;
    r.q = std::string(q);
    r.limit = std::clamp<size_t>(limit, 1, 50);
    if (admin)
        r.retrieve = {"name", "members"};
    else
    {
        // A group only hidden or disabled accounts are in names no one a user could find, so a user does not find it;
        // nor how many are in a group, which would count the hidden ones.
        r.retrieve = {"name"};
        search::filter_node f;
        search::filter_error fe;
        if (search::parse_filter("shown = true", f, fe))
            r.filters.push_back(std::move(f));
    }
    search::search_result res;
    search::search_error se;
    if (!search::run_search(*m_gix->current(), r, res, se, "groups"))
    {
        why = se.message;
        return false;
    }
    out = "{\"groups\":[";
    write_hits(out, res, {}, "name");
    out += "]}";
    return true;
}

}   // namespace socketley::idp
