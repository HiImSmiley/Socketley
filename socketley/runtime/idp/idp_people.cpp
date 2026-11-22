#include "idp_people.h"

#include <algorithm>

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
        search::index::options o;   // in memory alone: it is made again from the accounts at each start
        m_ix = search::index::create(o, std::string("id"), why);
        if (!m_ix)
            return false;
        auto s = std::make_shared<search::index_settings>();
        s->searchable = {"username", "name", "email"};
        s->displayed = {"*"};
        // The words of the names and nothing else: facets of the two flags the filter reads.
        s->roles.facets = std::vector<std::string>{"hidden", "disabled"};
        m_ix->adopt_settings(s);
        m_dirty.clear();
        for (const account* a : m_store.all())
            m_dirty.insert(a->id);
        m_all = false;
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
    search::staged_batch staged = m_ix->stage(ops, std::string("id"));
    if (!staged.error.empty())
    {
        why = staged.error;
        return false;
    }
    search::built_batch built = m_ix->build(staged);
    if (!built.ok)
    {
        why = built.error;
        return false;
    }
    m_ix->publish(staged, built);
    m_indexed += ops.size();
    if (auto merge = m_ix->plan_merge(); merge && merge->ok)
        m_ix->publish_merge(*merge);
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
    for (size_t i = 0; i < res.hits.size(); ++i)
    {
        json::jvalue h;
        if (!json::json_reader(res.hits[i].json, json::json_policy{8, true, false, false}).document(h))
            continue;
        std::string one = "{";
        for (const auto& [k, v] : h.members)
        {
            if (v.k == json::jvalue::kind::string && v.s.empty() && k != "username")
                continue;
            one += (one.size() > 1 ? "," : "") + json::quote(k == "id" ? std::string_view("sub") : std::string_view(k)) + ":";
            search::write_json(one, v);
        }
        out += (i ? "," : "") + one + "}";
    }
    out += "]}";
    return true;
}

}   // namespace socketley::idp
