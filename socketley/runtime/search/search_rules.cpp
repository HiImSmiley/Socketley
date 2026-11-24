// Meilisearch's dynamic search rules (the experimental dynamicSearchRules, /dynamic-search-rules): each rule's
// description, precedence, whether it is active, its conditions (a time window, the query empty or holding words, a
// filter) and its actions (documents pinned at a position, documents' scores scaled), kept in <dir>/rules.json.  A
// change is a task of no index, dsrUpdate or dsrClear, as Meilisearch enqueues it; the list is searched by the words
// of each rule's description and conditions, as Meilisearch searches it.
#include "search_run.h"

#include <algorithm>
#include <cctype>
#include <charconv>

#include "search_instance.h"
#include "search_json.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/search/dates.h"

namespace socketley::search
{

namespace
{

constexpr std::string_view reserved_rule_uid = "__meilisearch_metadata";

// The words of `s` in lower case, letters and digits.
std::vector<std::string> words_of(std::string_view s)
{
    std::vector<std::string> out;
    std::string cur;
    for (const char c : s)
    {
        const auto u = static_cast<unsigned char>(c);
        if (std::isalnum(u) || u >= 0x80)
            cur += static_cast<char>(std::tolower(u));
        else if (!cur.empty())
        {
            out.push_back(std::move(cur));
            cur.clear();
        }
    }
    if (!cur.empty())
        out.push_back(std::move(cur));
    return out;
}

}   // namespace

std::string search_run::rule_json(const jvalue& rule) const
{
    // In Meilisearch's order: uid, description, lastUpdatedAt, precedence, active, conditions, actions; the pin and
    // scale lists left out where empty.
    std::string out = "{";
    const auto put = [&](std::string_view name, const jvalue& v) {
        if (out.size() > 1)
            out += ',';
        json::quote_into(out, name);
        out += ':';
        write_json(out, v);
    };
    for (const char* name : {"uid", "description", "lastUpdatedAt", "precedence", "active", "conditions"})
        if (const jvalue* v = value_at(rule, name))
            put(name, *v);
    jvalue actions;
    actions.k = jvalue::kind::object;
    if (const jvalue* a = value_at(rule, "actions"); a && a->k == jvalue::kind::object)
        for (const char* list : {"pin", "scale"})
            if (const jvalue* l = value_at(*a, list); l && l->k == jvalue::kind::array && !l->items.empty())
                actions.members.emplace_back(list, *l);
    put("actions", actions);
    return out + "}";
}

void search_run::load_rules()
{
    std::string text;
    jvalue all;
    if (!socketley::read_file(m_dir + "/rules.json", text) || !json::json_reader(text).document(all) ||
        all.k != jvalue::kind::object)
        return;
    for (auto& [uid, rule] : all.members)
        m_rules[uid] = std::move(rule);
}

void search_run::save_rules()
{
    std::string out = "{";
    for (const auto& [uid, rule] : m_rules)
    {
        if (out.size() > 1)
            out += ',';
        json::quote_into(out, uid);
        out += ':';
        write_json(out, rule);
    }
    out += '}';
    const std::string path = m_dir + "/rules.json";
    const bool sync = m_owner.fsync_mode() != socketley::persist::sync_mode::never;
    m_lane.submit(0, [path, out, sync] { replace_file(path, out, sync ? durability::data_and_dir : durability::none); },
                  [] {});
}

search_run::response search_run::r_rules(request& r, who& w)
{
    response out;
    const auto fail = [&](const api_error& e) {
        out.status = e.status;
        out.body = e.json();
        return out;
    };
    const auto& p = r.parts;
    const std::string& m = r.method;
    const bool one = p.size() == 2;
    const std::string action = !one ? (m == "POST" ? "dynamicSearchRules.get" : "dynamicSearchRules.delete")
                               : m == "GET"   ? "dynamicSearchRules.get"
                               : m == "PATCH" ? "dynamicSearchRules.update"
                                              : "dynamicSearchRules.delete";
    if (p.size() > 2 || (!one && m != "POST" && m != "DELETE") || (one && m != "GET" && m != "PATCH" && m != "DELETE"))
    {
        out.status = 405;
        out.extra = std::string("Allow: ") + (one ? "GET, PATCH, DELETE" : "POST, DELETE") + "\r\n";
        return out;
    }
    if (auto e = authenticate(r, action, w))
        return fail(*e);
    // The feature as Meilisearch names what was asked of it: the reads by their route, the writes all alike.
    if (!m_features["dynamicSearchRules"])
    {
        const std::string what = !one && m == "POST" ? "Calling the `POST /dynamic-search-rules` route"
                               : one && m == "GET"    ? "Calling the `GET /dynamic-search-rules/{:ruleUid}` route"
                                                      : "Using the `/dynamic-search-rules` routes";
        return fail(api_fail("feature_not_enabled", what + " requires enabling the `dynamic search rules` experimental "
                                                           "feature. See https://github.com/orgs/meilisearch/discussions/884"));
    }
    jvalue body;
    if (!r.body.empty() && !json::json_reader(r.body, json::json_policy{32, false, false, true}).document(body))
        return fail(api_fail("malformed_payload", "The json payload provided is malformed."));
    if (!one && m == "POST")
    {
        // The list: offset, limit (20), and a filter of the rules active or not and of words they hold.
        size_t offset = 0, limit = 20;
        if (const jvalue* x = value_at(body, "offset"))
            std::from_chars(x->s.data(), x->s.data() + x->s.size(), offset);
        if (const jvalue* x = value_at(body, "limit"))
            std::from_chars(x->s.data(), x->s.data() + x->s.size(), limit);
        std::optional<bool> active;
        std::vector<std::string> query;
        if (const jvalue* f = value_at(body, "filter"); f && f->k == jvalue::kind::object)
        {
            if (const jvalue* a = value_at(*f, "active"); a && a->k == jvalue::kind::boolean)
                active = a->b;
            if (const jvalue* q = value_at(*f, "query"); q && q->k == jvalue::kind::string)
                query = words_of(q->s);
        }
        std::vector<const jvalue*> found;
        for (const auto& [uid, rule] : m_rules)
        {
            const jvalue* a = value_at(rule, "active");
            if (active && (!a || a->b) != *active)
                continue;
            if (!query.empty())
            {
                // Each word of the query begins a word of the rule's uid, description or conditions' words.
                std::string text = uid;
                if (const jvalue* d = value_at(rule, "description"); d && d->k == jvalue::kind::string)
                    text += ' ' + d->s;
                if (const jvalue* c = value_at(rule, "conditions"))
                    if (const jvalue* qc = value_at(*c, "query"))
                        if (const jvalue* ws = value_at(*qc, "words"); ws && ws->k == jvalue::kind::string)
                            text += ' ' + ws->s;
                const std::vector<std::string> have = words_of(text);
                const bool all = std::all_of(query.begin(), query.end(), [&](const std::string& q) {
                    return std::any_of(have.begin(), have.end(), [&](const std::string& h) { return h.starts_with(q); });
                });
                if (!all)
                    continue;
            }
            found.push_back(&rule);
        }
        // The latest changed first, as Meilisearch sorts its list.
        const auto updated = [](const jvalue* rule) {
            const jvalue* u = value_at(*rule, "lastUpdatedAt");
            return u && u->k == jvalue::kind::string ? u->s : std::string();
        };
        std::stable_sort(found.begin(), found.end(), [&](const jvalue* a, const jvalue* b) { return updated(a) > updated(b); });
        std::string results;
        for (size_t i = offset; i < found.size() && i < offset + limit; ++i)
            results += (results.empty() ? "" : ",") + rule_json(*found[i]);
        out.body = "{\"results\":[" + results + "],\"offset\":" + std::to_string(offset) + ",\"limit\":" +
                   std::to_string(limit) + ",\"total\":" + std::to_string(found.size()) + "}";
        return out;
    }
    if (!one)
    {
        task t;
        t.type = "dsrClear";
        t.details = "{\"deletedDocuments\":null}";
        return enqueue(std::move(t));
    }
    const std::string uid = url_decode(p[1]);
    if (m == "GET")
    {
        const auto it = m_rules.find(uid);
        if (it == m_rules.end())
            return fail(api_fail("dynamic_search_rule_not_found", "Dynamic search rule `" + uid + "` not found."));
        out.body = rule_json(it->second);
        return out;
    }
    if (uid == reserved_rule_uid)
        return fail(api_fail("invalid_dynamic_search_rule_uid",
                             "`" + uid + "` is reserved and cannot be used as a rule uid. Use a different uid."));
    if (!index_uid_valid(uid))
        return fail(api_fail("invalid_dynamic_search_rule_uid",
                             "`" + uid + "` is not a valid rule uid. Rule uid can be an integer or a string containing "
                                         "only alphanumeric characters, hyphens (-) and underscores (_), and can not be "
                                         "more than 512 bytes."));
    if (m == "DELETE")
    {
        task t;
        t.type = "dsrUpdate";
        t.body = "delete\n" + uid;
        t.details = "{\"updatedRules\":1}";
        return enqueue(std::move(t));
    }
    // An update: each field given set, null taking it back, one not given kept.
    if (body.k != jvalue::kind::object)
        return fail(api_fail("bad_request", "Invalid value type: expected an object, but found " + found(body)));
    const auto bad = [&](const char* code, const std::string& field, const char* want, const jvalue& v) {
        return fail(api_fail(code, "Invalid value type at `." + field + "`: expected " + want + ", but found " + found(v)));
    };
    for (const auto& [name, v] : body.members)
    {
        if (v.k == jvalue::kind::null)
            continue;
        if (name == "description" && v.k != jvalue::kind::string)
            return bad("invalid_dynamic_search_rule_description", name, "a string", v);
        if (name == "precedence" && (v.k != jvalue::kind::number || v.s.find_first_not_of("0123456789") != std::string::npos))
            return bad("invalid_dynamic_search_rule_precedence", name, "a positive integer", v);
        if (name == "active" && v.k != jvalue::kind::boolean)
            return bad("invalid_dynamic_search_rule_active", name, "a boolean", v);
        if (name == "conditions" && v.k != jvalue::kind::object)
            return bad("invalid_dynamic_search_rule_conditions", name, "an object", v);
        if (name == "conditions")
        {
            const jvalue* q = value_at(v, "query");
            if (q && q->k == jvalue::kind::object)
                if (const jvalue* e = value_at(*q, "isEmpty"); e && e->k == jvalue::kind::boolean && e->b && value_at(*q, "words") &&
                                                               value_at(*q, "words")->k != jvalue::kind::null)
                    return fail(api_fail("invalid_dynamic_search_rule_conditions",
                                         "Invalid value at `.conditions.query`: either `isEmpty` or `words` can be used, not "
                                         "both at once"));
            if (const jvalue* t = value_at(v, "time"); t && t->k == jvalue::kind::object)
            {
                int64_t start = 0, end = 0;
                for (const char* edge : {"start", "end"})
                    if (const jvalue* x = value_at(*t, edge); x && x->k != jvalue::kind::null)
                        if (x->k != jvalue::kind::string || !parse_iso_date(x->s, std::string_view(edge) == "start" ? start : end))
                            return fail(api_fail("invalid_dynamic_search_rule_conditions",
                                                 "Invalid value at `.conditions.time." + std::string(edge) + "`: `" +
                                                     (x->k == jvalue::kind::string ? x->s : found(*x)) +
                                                     "` is not a valid RFC 3339 date time"));
                const jvalue* st = value_at(*t, "start");
                const jvalue* en = value_at(*t, "end");
                if (st && en && st->k == jvalue::kind::string && en->k == jvalue::kind::string && start > end)
                    return fail(api_fail("invalid_dynamic_search_rule_conditions",
                                         "Invalid value at `.conditions.time`: `end` (`" + en->s +
                                             "`) should be later than `start` (`" + st->s + "`)"));
            }
        }
        if (name == "actions")
        {
            if (v.k != jvalue::kind::object)
                return bad("invalid_dynamic_search_rule_actions", name, "an object", v);
            for (const auto& [list, items] : v.members)
            {
                if ((list != "pin" && list != "scale") || items.k != jvalue::kind::array)
                    return fail(api_fail("invalid_dynamic_search_rule_actions",
                                         "Unknown field `" + list + "` inside `.actions`: expected one of `pin`, `scale`"));
                for (const jvalue& one_action : items.items)
                    if (one_action.k != jvalue::kind::object ||
                        (list == "pin" && (!value_at(one_action, "id") || !value_at(one_action, "position"))))
                        return fail(api_fail("invalid_dynamic_search_rule_actions",
                                             "Missing field `" + std::string(list == "pin" ? "id` or `position" : "ids") +
                                                 "` inside `.actions." + list + "`"));
            }
        }
        if (name != "description" && name != "precedence" && name != "active" && name != "conditions" &&
            name != "actions")
            return fail(api_fail("bad_request", "Unknown field `" + name + "`: expected one of `description`, "
                                                "`precedence`, `active`, `conditions`, `actions`"));
    }
    task t;
    t.type = "dsrUpdate";
    std::string request;
    write_json(request, body);
    t.body = "update\n" + uid + "\n" + request;
    t.details = "{\"rule\":" + request + ",\"updatedRules\":1}";
    return enqueue(std::move(t));
}

std::string search_run::apply_rules_task(const task& t)
{
    if (t.type == "dsrClear")
    {
        const size_t n = m_rules.size();
        m_rules.clear();
        save_rules();
        return "{\"deletedDocuments\":" + std::to_string(n) + "}";
    }
    const size_t nl = t.body.find('\n');
    const std::string verb = t.body.substr(0, nl);
    const size_t nl2 = t.body.find('\n', nl + 1);
    const std::string uid = t.body.substr(nl + 1, nl2 == std::string::npos ? std::string::npos : nl2 - nl - 1);
    if (verb == "delete")
    {
        m_rules.erase(uid);
        save_rules();
        return "{\"updatedRules\":1}";
    }
    jvalue change;
    if (nl2 != std::string::npos)
        json::json_reader(std::string_view(t.body).substr(nl2 + 1), json::json_policy{32, false, false, true}).document(change);
    jvalue& rule = m_rules[uid];
    if (rule.k != jvalue::kind::object)
    {
        rule = jvalue{};
        rule.k = jvalue::kind::object;
        jvalue u;
        u.k = jvalue::kind::string;
        u.s = uid;
        rule.members.emplace_back("uid", std::move(u));
    }
    const auto set = [&](const std::string& name, const jvalue* v) {
        std::erase_if(rule.members, [&](const auto& kv) { return kv.first == name; });
        if (v)
            rule.members.emplace_back(name, *v);
    };
    for (const auto& [name, v] : change.members)
        set(name, v.k == jvalue::kind::null ? nullptr : &v);
    jvalue when;
    when.k = jvalue::kind::string;
    when.s = rfc3339(now_ns());
    set("lastUpdatedAt", &when);
    // The defaults Meilisearch fills a rule with: active, no conditions, no actions.
    if (!value_at(rule, "active"))
    {
        jvalue a;
        a.k = jvalue::kind::boolean;
        a.b = true;
        set("active", &a);
    }
    for (const char* name : {"conditions", "actions"})
        if (!value_at(rule, name))
        {
            jvalue e;
            e.k = jvalue::kind::object;
            set(name, &e);
        }
    save_rules();
    std::string details = t.details;
    return details;
}

void search_run::load_features()
{
    std::string text;
    jvalue all;
    if (!socketley::read_file(m_dir + "/features.json", text) || !json::json_reader(text).document(all))
        return;
    for (const auto& [name, v] : all.members)
        if (m_features.count(name) && v.k == jvalue::kind::boolean)
            m_features[name] = v.b;
}

void search_run::save_features()
{
    std::string out = "{";
    for (const auto& [name, on] : m_features)
        out += std::string(out.size() > 1 ? "," : "") + jstr(name) + ":" + (on ? "true" : "false");
    out += '}';
    const std::string path = m_dir + "/features.json";
    const bool sync = m_owner.fsync_mode() != socketley::persist::sync_mode::never;
    m_lane.submit(0, [path, out, sync] { replace_file(path, out, sync ? durability::data_and_dir : durability::none); },
                  [] {});
}

}   // namespace socketley::search
