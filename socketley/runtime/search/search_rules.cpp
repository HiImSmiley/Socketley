// Meilisearch's dynamic search rules (the experimental dynamicSearchRules, /dynamic-search-rules): each rule's
// description, precedence, whether it is active, its conditions (a time window, the query empty or holding words, a
// filter) and its actions (documents pinned at a position, documents' scores scaled), kept in <dir>/rules.json.  A
// change is a task of no index, dsrUpdate or dsrClear, as Meilisearch enqueues it; the list is searched by the words
// of each rule's description and conditions, as Meilisearch searches it.  A search applies the rules whose conditions
// it meets, and a query's inlineRule beside them, as Meilisearch Enterprise does: their pinned documents placed at
// their positions, the scaled ones ranked by their weighted scores, those of weight 0 hidden.
#include "search_run.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <functional>
#include <numeric>

#include "search_instance.h"
#include "search_json.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/search/dates.h"
#include "../../shared/search/segment.h"
#include "../../shared/search/text.h"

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

// ── The rules applied to a search ──────────────────────────────────────────

// What a search examines of the rules, at Meilisearch's defaults (its DSR fuel): the query's words counted, the
// active rules read, the pins and scales taken, the combinations of scales searched.
constexpr size_t max_counted_words = 10, max_active_rules = 1000, max_pin_actions = 100, max_scale_actions = 10,
                 scale_combinations = 10;

std::string f64_text(double d)
{
    char buf[64];
    if (d == std::floor(d) && std::fabs(d) < 1e16)
    {
        const auto r = std::to_chars(buf, buf + sizeof buf, d, std::chars_format::fixed, 1);
        return std::string(buf, r.ptr);
    }
    const auto r = std::to_chars(buf, buf + sizeof buf, d);
    return std::string(buf, r.ptr);
}

// One constraint of the search's filter on a field, as Meilisearch's FilterConstraints holds it: a comparison and
// whether it must hold (false under a NOT); `value` picks the value of an IN it stands for.
struct constraint
{
    const filter_node* n{nullptr};
    bool polarity{true};
    int value{-1};
};
// The filter as alternatives (OR groups), each the constraints on each field that must all hold together.
using constraint_group = std::map<std::string, std::vector<constraint>>;

struct dnf_fuel
{
    int ors{100}, ands{100}, depth{25};
};

void dnf(const filter_node& f, bool polarity, std::vector<constraint_group>& out, dnf_fuel& fuel);

std::vector<constraint_group> dnf_and(const std::vector<const filter_node*>& kids, bool polarity, dnf_fuel& fuel)
{
    std::vector<constraint_group> conj;
    for (const filter_node* k : kids)
    {
        std::vector<constraint_group> local;
        dnf(*k, polarity, local, fuel);
        if (conj.empty())
        {
            conj = std::move(local);
            continue;
        }
        std::vector<constraint_group> next;
        for (const auto& l : conj)
            for (const auto& r : local)
            {
                if (fuel.ands <= 0)
                    break;
                --fuel.ands;
                constraint_group g = l;
                for (const auto& [field, cs] : r)
                {
                    auto& d = g[field];
                    d.insert(d.end(), cs.begin(), cs.end());
                }
                next.push_back(std::move(g));
            }
        conj = std::move(next);
    }
    return conj;
}

void dnf(const filter_node& f, bool polarity, std::vector<constraint_group>& out, dnf_fuel& fuel)
{
    if (fuel.depth <= 0)
        return;
    --fuel.depth;
    using K = filter_node::kind;
    std::vector<const filter_node*> kids;
    for (const auto& k : f.kids)
        kids.push_back(&k);
    switch (f.k)
    {
        case K::negate:
            if (!f.kids.empty())
                dnf(f.kids[0], !polarity, out, fuel);
            break;
        case K::in:
            // An OR of equalities: each its own group, or under a NOT all of them not equal in one.
            if (polarity)
                for (size_t i = 0; i < f.values.size() && fuel.ors > 0; ++i, --fuel.ors)
                    out.push_back({{f.field, {{&f, true, static_cast<int>(i)}}}});
            else if (!f.values.empty())
            {
                constraint_group g;
                for (size_t i = 0; i < f.values.size(); ++i)
                    g[f.field].push_back({&f, false, static_cast<int>(i)});
                out.push_back(std::move(g));
            }
            break;
        case K::any_of:
        case K::all_of:
            if ((f.k == K::any_of) == polarity)
                for (const filter_node* k : kids)
                {
                    if (fuel.ors <= 0)
                        break;
                    --fuel.ors;
                    dnf(*k, polarity, out, fuel);
                }
            else
            {
                auto c = dnf_and(kids, polarity, fuel);
                out.insert(out.end(), std::make_move_iterator(c.begin()), std::make_move_iterator(c.end()));
            }
            break;
        case K::geo_radius:
        case K::geo_box:
        case K::geo_polygon:
            out.push_back({{"_geo", {{&f, polarity}}}});
            break;
        default:
            out.push_back({{f.field, {{&f, polarity}}}});
    }
    ++fuel.depth;
}

// A value a rule's filter condition permits on a field: a normalized string (booleans as their text) or a number.
struct rule_value
{
    bool number{false};
    std::string s;
    double d{0};
};

void field_values(std::string& name, const jvalue& v, std::map<std::string, std::vector<rule_value>>& out)
{
    switch (v.k)
    {
        case jvalue::kind::boolean:
            out[name].push_back({false, v.b ? "true" : "false", 0});
            break;
        case jvalue::kind::number:
            out[name].push_back({true, {}, std::strtod(v.s.c_str(), nullptr)});
            break;
        case jvalue::kind::string:
            out[name].push_back({false, facet_norm(v.s), 0});
            break;
        case jvalue::kind::array:
            for (const auto& x : v.items)
                field_values(name, x, out);
            break;
        case jvalue::kind::object:
            for (const auto& [k, x] : v.members)
            {
                const size_t was = name.size();
                name += '.';
                name += k;
                field_values(name, x, out);
                name.resize(was);
            }
            break;
        default:
            break;
    }
}

bool number_of(const std::string& t, double& d)
{
    if (t.empty())
        return false;
    char* end = nullptr;
    d = std::strtod(t.c_str(), &end);
    return end && *end == 0;
}

// Whether the value meets every constraint on its field, as Meilisearch Enterprise resolves them: CONTAINS, STARTS
// WITH and the geo rules never, IS NULL and IS EMPTY never, EXISTS always.
bool holds(const std::vector<constraint>& cs, const rule_value& v)
{
    using K = filter_node::kind;
    for (const constraint& c : cs)
    {
        const filter_node& n = *c.n;
        bool polarity = c.polarity, met = false;
        const auto equal = [&](const std::string& t) {
            double d = 0;
            return v.number ? number_of(t, d) && v.d == d : v.s == facet_norm(t);
        };
        // A bound: strings compared as their normalized text, numbers where the filter's value is one.
        const auto within = [&](const std::string* lo, bool lo_in, const std::string* hi, bool hi_in) {
            if (!v.number)
            {
                const auto cmp = [&](const std::string& t) { return v.s.compare(facet_norm(t)); };
                return (!lo || (lo_in ? cmp(*lo) >= 0 : cmp(*lo) > 0)) && (!hi || (hi_in ? cmp(*hi) <= 0 : cmp(*hi) < 0));
            }
            double a = 0, b = 0;
            if ((lo && !number_of(*lo, a)) || (hi && !number_of(*hi, b)))
                return false;
            return (!lo || (lo_in ? v.d >= a : v.d > a)) && (!hi || (hi_in ? v.d <= b : v.d < b));
        };
        const std::string* first = n.values.empty() ? nullptr : &n.values[0];
        switch (n.k)
        {
            case K::equal:
                met = first && equal(*first);
                break;
            case K::not_equal:
                polarity = !polarity;
                met = first && equal(*first);
                break;
            case K::in:
                met = c.value >= 0 && static_cast<size_t>(c.value) < n.values.size() && equal(n.values[c.value]);
                break;
            case K::greater:
                met = first && within(first, false, nullptr, false);
                break;
            case K::greater_eq:
                met = first && within(first, true, nullptr, false);
                break;
            case K::less:
                met = first && within(nullptr, false, first, false);
                break;
            case K::less_eq:
                met = first && within(nullptr, false, first, true);
                break;
            case K::range:
                met = n.values.size() == 2 && within(&n.values[0], true, &n.values[1], true);
                break;
            case K::exists:
                met = true;
                break;
            case K::is_null:
            case K::is_empty:
                met = false;
                break;
            default:
                return false;
        }
        if (polarity != met)
            return false;
    }
    return true;
}

// Whether `rule` applies to a search of these query words (sorted, unique) and filter groups at `now_ms`; where
// `outcomes` is given, each condition's outcome as Meilisearch Enterprise words inlineRuleConditionOutcomes.
bool rule_applies(const jvalue& rule, const std::vector<std::string>& terms, const std::vector<constraint_group>& groups,
                  int64_t now_ms, std::string* outcomes)
{
    const jvalue* a = value_at(rule, "active");
    bool ok = !a || a->k != jvalue::kind::boolean || a->b;
    std::string o = std::string("{\"satisfiesActiveCondition\":") + (ok ? "true" : "false");
    const jvalue* c = value_at(rule, "conditions");
    if (c && c->k != jvalue::kind::object)
        c = nullptr;
    if (const jvalue* t = c ? value_at(*c, "time") : nullptr; t && t->k == jvalue::kind::object)
    {
        const char* out = "satisfied";
        int64_t ms = 0;
        if (const jvalue* st = value_at(*t, "start"); st && st->k == jvalue::kind::string && parse_iso_date(st->s, ms) && now_ms < ms)
            out = "tooEarly";
        else if (const jvalue* en = value_at(*t, "end"); en && en->k == jvalue::kind::string && parse_iso_date(en->s, ms) && now_ms > ms)
            out = "tooLate";
        o += std::string(",\"satisfiesTimeCondition\":\"") + out + "\"";
        ok = ok && std::string_view(out) == "satisfied";
    }
    if (const jvalue* q = c ? value_at(*c, "query") : nullptr; q && q->k == jvalue::kind::object)
    {
        if (const jvalue* e = value_at(*q, "isEmpty"); e && e->k == jvalue::kind::boolean)
        {
            const char* out = e->b && !terms.empty() ? "queryNotEmpty" : !e->b && terms.empty() ? "queryEmpty" : "satisfied";
            o += std::string(",\"satisfiesQueryEmptyCondition\":\"") + out + "\"";
            ok = ok && std::string_view(out) == "satisfied";
        }
        if (const jvalue* ws = value_at(*q, "words"); ws && ws->k == jvalue::kind::string)
        {
            // Each word of the condition, cut as an index with no settings cuts it, among the query's words.
            static const text_cutter plain;
            std::optional<std::string> missing;
            plain.cut(ws->s, [&](const piece& p) {
                if (missing || p.kind != piece_kind::word || p.lemma.empty())
                    return;
                if (!std::binary_search(terms.begin(), terms.end(), p.lemma))
                    missing = p.lemma;
            });
            o += ",\"satisfiesQueryWordsCondition\":" +
                 (missing ? "{\"missingWord\":{\"word\":" + jstr(*missing) + "}}" : std::string("\"satisfied\""));
            ok = ok && !missing;
        }
    }
    if (const jvalue* f = c ? value_at(*c, "filter") : nullptr; f && f->k == jvalue::kind::object)
    {
        std::map<std::string, std::vector<rule_value>> fields;
        size_t count = 0;
        if (const jvalue* vs = value_at(*f, "values"); vs && vs->k == jvalue::kind::object)
        {
            count = vs->members.size();
            for (const auto& [name, v] : vs->members)
            {
                std::string n = name;
                field_values(n, v, fields);
            }
        }
        size_t most = 0;
        for (const auto& g : groups)
            most = std::max(most, g.size());
        std::string out = "\"satisfied\"";
        if (count > most)
            out = "{\"notEnoughFields\":{\"fieldCountInFilter\":" + std::to_string(most) + ",\"fieldCountInCondition\":" +
                  std::to_string(count) + "}}";
        else
            // An OR group where every field of the condition is constrained and one of its values meets them.
            for (const auto& g : groups)
            {
                bool all = true;
                for (const auto& [field, values] : fields)
                {
                    const auto it = g.find(field);
                    if (it == g.end())
                    {
                        out = "{\"missingConstraintOnField\":{\"field\":" + jstr(field) + "}}";
                        all = false;
                        break;
                    }
                    if (std::none_of(values.begin(), values.end(), [&](const rule_value& v) { return holds(it->second, v); }))
                    {
                        out = "{\"unmetConstraintOnField\":{\"field\":" + jstr(field) + "}}";
                        all = false;
                        break;
                    }
                }
                if (all)
                {
                    out = "\"satisfied\"";
                    break;
                }
            }
        o += ",\"satisfiesFilterCondition\":" + out;
        ok = ok && out == "\"satisfied\"";
    }
    if (outcomes)
        *outcomes = o + "}";
    return ok;
}

std::optional<uint64_t> precedence_of(const jvalue& rule)
{
    const jvalue* p = value_at(rule, "precedence");
    if (!p || p->k != jvalue::kind::number)
        return std::nullopt;
    return std::strtoull(p->s.c_str(), nullptr, 10);
}

// `base` finding only the documents `docs` names (o * n + k over n partitions, o where there is one).
search_request narrowed_to(const search_request& base, const bitmap& docs, size_t n)
{
    search_request r = base;
    r.universe_parts.assign(n, bitmap{});
    if (n == 1)
        r.universe_parts[0] = docs;
    else
    {
        std::vector<std::vector<uint32_t>> per(n);
        docs.each([&](uint32_t c) {
            per[c % n].push_back(static_cast<uint32_t>(c / n));
            return true;
        });
        for (size_t k = 0; k < n; ++k)
            r.universe_parts[k] = bitmap::from_sorted(per[k]);
    }
    return r;
}

// A hit's JSON with `change` made to it.
std::string rewritten(const std::string& json, const std::function<void(jvalue&)>& change)
{
    jvalue v;
    if (!json::json_reader(json, json::json_policy{128, true, false, false}).document(v) || v.k != jvalue::kind::object)
        return json;
    change(v);
    std::string out;
    write_json(out, v);
    return out;
}

jvalue number_value(std::string text)
{
    jvalue v;
    v.k = jvalue::kind::number;
    v.s = std::move(text);
    return v;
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
    meta_changed();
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

bool search_run::resolve_rules(const jvalue& q, const std::string& uid, search_job& job, api_error& err)
{
    const jvalue* inline_rule = value_at(q, "inlineRule");
    if (inline_rule && inline_rule->k == jvalue::kind::null)
        inline_rule = nullptr;
    const bool on = m_features["dynamicSearchRules"];
    if (inline_rule && !on)
    {
        err = api_fail("feature_not_enabled", "using `inlineRules` requires enabling the `dynamic search rules` "
                                              "experimental feature. See https://github.com/orgs/meilisearch/discussions/884");
        return false;
    }
    if (!on || (m_rules.empty() && !inline_rule))
        return true;
    const jvalue* inline_uid = inline_rule && inline_rule->k == jvalue::kind::object ? value_at(*inline_rule, "uid") : nullptr;
    if (inline_rule && (!inline_uid || inline_uid->k != jvalue::kind::string))
    {
        err = api_fail("bad_request", "Missing field `uid` inside `.inlineRule`");
        return false;
    }
    // The query's words as the index cuts them, sorted and each once, a word negated with `-` left out; the saved
    // rules are matched on the first ten of them, as Meilisearch counts at most ten.
    std::vector<std::string> all_terms;
    if (job.req.q)
    {
        const std::string& text = *job.req.q;
        job.v->cutter->cut(text, [&](const piece& p) {
            if (p.kind != piece_kind::word || p.lemma.empty())
                return;
            if (p.start > 0 && text[p.start - 1] == '-' && (p.start == 1 || text[p.start - 2] == ' '))
                return;
            all_terms.push_back(p.lemma);
        });
    }
    std::sort(all_terms.begin(), all_terms.end());
    all_terms.erase(std::unique(all_terms.begin(), all_terms.end()), all_terms.end());
    std::vector<std::string> terms(all_terms.begin(), all_terms.begin() + std::min(all_terms.size(), max_counted_words));
    std::vector<const filter_node*> filters;
    for (const auto& f : job.req.filters)
        filters.push_back(&f);
    dnf_fuel fuel;
    const std::vector<constraint_group> groups = dnf_and(filters, true, fuel);
    const int64_t now_ms = now_ns() / 1000000;
    struct chosen
    {
        const jvalue* rule;
        std::optional<uint64_t> precedence;
        std::string uid;
    };
    std::vector<chosen> rules;
    // The inlineRule takes the place of a saved rule of its uid.
    if (inline_rule)
    {
        if (rule_applies(*inline_rule, all_terms, groups, now_ms, &job.rule_outcomes))
            rules.push_back({inline_rule, precedence_of(*inline_rule), inline_uid->s});
    }
    for (const auto& [ruid, rule] : m_rules)
        if (!(inline_uid && ruid == inline_uid->s) && rule_applies(rule, terms, groups, now_ms, nullptr))
            rules.push_back({&rule, precedence_of(rule), ruid});
    // Lower precedence first, a rule without one last.
    std::stable_sort(rules.begin(), rules.end(), [](const chosen& a, const chosen& b) {
        if (a.precedence.has_value() != b.precedence.has_value())
            return a.precedence.has_value();
        return a.precedence && *a.precedence < *b.precedence;
    });
    if (rules.size() > max_active_rules)
        rules.resize(max_active_rules);
    const auto for_this_index = [&](const jvalue& action) {
        const jvalue* iu = value_at(action, "indexUid");
        return !iu || iu->k != jvalue::kind::string || iu->s == uid;
    };
    for (const chosen& c : rules)
    {
        const jvalue* actions = value_at(*c.rule, "actions");
        if (!actions || actions->k != jvalue::kind::object)
            continue;
        if (const jvalue* pins = value_at(*actions, "pin"); pins && pins->k == jvalue::kind::array)
            for (const jvalue& p : pins->items)
            {
                const jvalue* id = value_at(p, "id");
                const jvalue* at = value_at(p, "position");
                if (!id || !at || at->k != jvalue::kind::number || !for_this_index(p))
                    continue;
                job.pins.push_back({key_text(*id), static_cast<uint32_t>(std::strtoul(at->s.c_str(), nullptr, 10)),
                                    c.precedence, c.uid});
            }
        if (const jvalue* scales = value_at(*actions, "scale"); scales && scales->k == jvalue::kind::array)
            for (const jvalue& sc : scales->items)
            {
                const jvalue* weight = value_at(sc, "weight");
                if (!weight || weight->k != jvalue::kind::number || !for_this_index(sc))
                    continue;
                search_job::rule_scale rs;
                rs.weight = std::strtod(weight->s.c_str(), nullptr);
                rs.rule = c.uid;
                if (const jvalue* ids = value_at(sc, "ids"); ids && ids->k == jvalue::kind::array)
                {
                    rs.ids.emplace();
                    for (const jvalue& i : ids->items)
                        rs.ids->push_back(key_text(i));
                }
                if (const jvalue* f = value_at(sc, "filter"); f && f->k != jvalue::kind::null)
                {
                    // A filter that does not parse scales nothing, as Meilisearch passes over it.
                    std::vector<filter_node> nodes;
                    api_error ignored;
                    if (!read_filter(*f, nodes, ignored, "invalid_search_filter"))
                        continue;
                    if (nodes.size() == 1)
                        rs.filter = std::move(nodes[0]);
                    else
                    {
                        filter_node all;
                        all.k = filter_node::kind::all_of;
                        all.kids = std::move(nodes);
                        rs.filter = std::move(all);
                    }
                }
                if (rs.ids || rs.filter)
                    job.scales.push_back(std::move(rs));
            }
    }
    return true;
}

bool search_run::run_job(search_job& job)
{
    if (job.pins.empty() && job.scales.empty())
    {
        const bool ok = run_search(job.views, job.req, job.res, job.se, job.uid);
        job.res.rule_outcomes = job.rule_outcomes;
        return ok;
    }
    // As Meilisearch's merge_partial_results: the pinned documents and those of each combination of scales taken out
    // of what the search finds, each combination searched on its own and its hits weighted by the product of its
    // weights, the lists merged by weighted score, the pins placed at their positions in the merged list.
    const size_t n = job.views.size();
    const auto id_of = [n](size_t k, ordinal o) { return static_cast<uint32_t>(n == 1 ? o : o * n + k); };
    const search_request& r = job.req;
    const bool page_mode = r.page || r.hits_per_page;
    const size_t hpp = r.hits_per_page.value_or(20), page = r.page.value_or(1);
    const size_t offset = page_mode ? (page == 0 ? 0 : (page - 1) * hpp) : r.offset;
    const size_t limit = page_mode ? (page == 0 ? 0 : hpp) : r.limit;
    search_request each = r;
    each.page.reset();
    each.hits_per_page.reset();
    each.offset = 0;
    each.limit = offset + limit;
    // What the search may find before the rules: the documents its filters and the asker's rights leave.
    search_request bare = each;
    bare.q.reset();
    bare.vector.clear();
    bare.limit = 0;
    bare.facets.clear();
    bare.disjunctive.clear();
    bare.count_facets = false;
    bare.sort.clear();
    bare.distinct.reset();
    bare.staged = false;
    bare.score_threshold.reset();
    search_result found;
    if (!run_search(job.views, bare, found, job.se, job.uid))
        return false;
    bitmap universe = std::move(found.candidates);
    // Pins: a document of this index the search may find, the first rule pinning it the one that places it.
    struct placed
    {
        search_job::rule_pin pin;
        uint32_t doc;
    };
    std::vector<placed> pins;
    const auto find = [&](const std::string& key, uint32_t& doc) {
        for (size_t k = 0; k < n; ++k)
            if (const auto o = job.views[k]->find_key(key))
            {
                doc = id_of(k, *o);
                return true;
            }
        return false;
    };
    for (const auto& p : job.pins)
    {
        if (pins.size() >= max_pin_actions)
            break;
        uint32_t d = 0;
        if (find(p.id, d) && universe.contains(d))
        {
            universe.remove(d);
            pins.push_back({p, d});
        }
    }
    std::stable_sort(pins.begin(), pins.end(), [](const placed& a, const placed& b) {
        if (a.pin.position != b.pin.position)
            return a.pin.position < b.pin.position;
        if (a.pin.precedence.has_value() != b.pin.precedence.has_value())
            return a.pin.precedence.has_value();
        return a.pin.precedence && *a.pin.precedence < *b.pin.precedence;
    });
    // Scales: the documents of their ids, their filter or both; a weight of 0 hides them.
    struct scaled
    {
        bitmap docs;
        double weight;
        std::string rule;
    };
    std::vector<scaled> scales;
    for (const auto& s : job.scales)
    {
        if (scales.size() >= max_scale_actions)
            break;
        bitmap docs;
        if (s.ids)
        {
            std::vector<uint32_t> v;
            for (const auto& key : *s.ids)
                if (uint32_t d = 0; find(key, d))
                    v.push_back(d);
            std::sort(v.begin(), v.end());
            v.erase(std::unique(v.begin(), v.end()), v.end());
            docs = bitmap::from_sorted(v);
            if (docs.empty())
                continue;
        }
        if (s.filter)
        {
            search_request fr = bare;
            fr.filters = {*s.filter};
            search_result fres;
            search_error fe;
            if (!run_search(job.views, fr, fres, fe, job.uid))
                continue;
            docs = s.ids ? docs & fres.candidates : std::move(fres.candidates);
            if (docs.empty())
                continue;
        }
        scales.push_back({std::move(docs), s.weight, s.rule});
    }
    for (const auto& s : scales)
        if (s.weight == 0.0)
            universe -= s.docs;
    std::erase_if(scales, [](const scaled& s) { return s.weight == 0.0; });
    const bitmap pool = universe;
    struct list
    {
        std::vector<hit> hits;
        double weight{1};
        std::string actions;   // the scale actions as Meilisearch shows them, a JSON array; empty for none
    };
    std::vector<list> lists;
    search_result& out = job.res;
    out = search_result{};
    out.total = pins.size();
    bitmap cands;
    const auto took = [&](search_result& part, double weight, std::string actions) {
        out.total += part.total;
        out.cut = out.cut || part.cut;
        out.lower_bound = out.lower_bound || part.lower_bound;
        if (part.semantic_hits)
            out.semantic_hits = out.semantic_hits.value_or(0) + *part.semantic_hits;
        cands |= part.candidates;
        lists.push_back({std::move(part.hits), weight, std::move(actions)});
    };
    const auto run_on = [&](const bitmap& docs, bool facets, search_result& got) {
        search_request x = narrowed_to(each, docs, n);
        if (!facets)
        {
            x.facets.clear();
            x.disjunctive.clear();
            x.count_facets = false;
        }
        return run_search(job.views, x, got, job.se, job.uid);
    };
    // Every combination of the scales, the largest first and in itertools' order within a size, on the documents all
    // its scales hold that no earlier one took, at most scale_combinations of them.
    size_t fuel = scale_combinations;
    const size_t m = scales.size();
    for (size_t k = m; k >= 1 && fuel > 0 && !universe.empty(); --k)
    {
        std::vector<size_t> idx(k);
        std::iota(idx.begin(), idx.end(), 0);
        while (fuel > 0 && !universe.empty())
        {
            bitmap docs = universe;
            double weight = 1;
            std::string actions = "[";
            for (const size_t i : idx)
            {
                docs &= scales[i].docs;
                weight *= scales[i].weight;
                actions += (actions.size() > 1 ? ",{\"ruleUid\":" : "{\"ruleUid\":") + jstr(scales[i].rule) +
                           ",\"weight\":" + f64_text(scales[i].weight) + "}";
            }
            if (!docs.empty())
            {
                search_result part;
                if (!run_on(docs, false, part))
                    return false;
                universe -= docs;
                took(part, weight, actions + "]");
            }
            --fuel;
            size_t i = k;
            while (i > 0 && idx[i - 1] == m - k + i - 1)
                --i;
            if (i == 0)
                break;
            ++idx[i - 1];
            for (size_t j = i; j < k; ++j)
                idx[j] = idx[j - 1] + 1;
        }
    }
    const bool grouped = !lists.empty();
    const bool want_facets = !r.facets.empty() || !r.disjunctive.empty();
    search_result rest;
    bool rest_ran = false;
    if (!universe.empty())
    {
        if (!run_on(universe, !grouped, rest))
            return false;
        rest_ran = true;
    }
    // The facets over everything the search finds, the rules' groups with the rest.
    if (want_facets && (grouped || !rest_ran))
    {
        search_request x = narrowed_to(each, pool, n);
        x.limit = 0;
        search_result counted;
        if (!run_search(job.views, x, counted, job.se, job.uid))
            return false;
        out.distribution = std::move(counted.distribution);
        out.stats = std::move(counted.stats);
        out.has_facets = counted.has_facets;
        out.facet_candidates = std::move(counted.facet_candidates);
    }
    else if (rest_ran)
    {
        out.distribution = std::move(rest.distribution);
        out.stats = std::move(rest.stats);
        out.has_facets = rest.has_facets;
        out.facet_candidates = std::move(rest.facet_candidates);
    }
    if (rest_ran)
        took(rest, 1.0, "");
    // The lists merged: the head of greatest weighted score next, a tie to the earlier list.
    std::vector<std::vector<std::vector<merge_value>>> values(lists.size());
    for (size_t l = 0; l < lists.size(); ++l)
        for (const hit& h : lists[l].hits)
        {
            // A hit without rules' ranks (a semantic one) is compared by its weighted score.
            if (!h.parts.empty())
            {
                values[l].push_back(merge_values(h, lists[l].weight));
                continue;
            }
            merge_value one;
            one.weighted = true;
            one.score = h.score * lists[l].weight;
            values[l].emplace_back(1, one);
        }
    const auto pin_hit = [&](const placed& p) -> std::optional<hit> {
        // The pinned document as a hit of this search, its words marked where it holds them; as a placeholder's
        // hit where it holds none.
        search_request x = narrowed_to(each, bitmap::from_sorted(std::vector<uint32_t>{p.doc}), n);
        x.limit = 1;
        x.facets.clear();
        x.disjunctive.clear();
        x.count_facets = false;
        x.score_threshold.reset();
        search_result got;
        search_error e;
        if (!run_search(job.views, x, got, e, job.uid) || got.hits.empty())
        {
            x.q.reset();
            x.vector.clear();
            x.staged = false;
            if (!run_search(job.views, x, got, e, job.uid) || got.hits.empty())
                return std::nullopt;
        }
        hit h = std::move(got.hits[0]);
        h.score = 1.0;
        h.parts.clear();
        h.json = rewritten(h.json, [&](jvalue& v) {
            for (auto& [name, x2] : v.members)
                if (name == "_rankingScore")
                    x2 = number_value("1.0");
                else if (name == "_rankingScoreDetails")
                {
                    jvalue pin;
                    pin.k = jvalue::kind::object;
                    pin.members.emplace_back("order", number_value("0"));
                    pin.members.emplace_back("position", number_value(std::to_string(p.pin.position)));
                    jvalue prec;
                    if (p.pin.precedence)
                        prec = number_value(std::to_string(*p.pin.precedence));
                    pin.members.emplace_back("precedence", prec);
                    jvalue ruid;
                    ruid.k = jvalue::kind::string;
                    ruid.s = p.pin.rule;
                    pin.members.emplace_back("ruleUid", ruid);
                    x2 = jvalue{};
                    x2.k = jvalue::kind::object;
                    x2.members.emplace_back("pin", std::move(pin));
                }
        });
        return h;
    };
    std::vector<size_t> at(lists.size(), 0);
    size_t next_pin = 0;
    const size_t want = offset + limit;
    for (size_t rank = 0; rank < want; ++rank)
    {
        size_t best = SIZE_MAX;
        for (size_t l = 0; l < lists.size(); ++l)
            if (at[l] < lists[l].hits.size() &&
                (best == SIZE_MAX || compare_merge_values(values[l][at[l]], lists[l].hits[at[l]].score * lists[l].weight,
                                                          values[best][at[best]],
                                                          lists[best].hits[at[best]].score * lists[best].weight) > 0))
                best = l;
        const bool pin_now = next_pin < pins.size() && (pins[next_pin].pin.position <= rank || best == SIZE_MAX);
        if (!pin_now && best == SIZE_MAX)
            break;
        if (pin_now)
        {
            if (rank >= offset)
                if (auto h = pin_hit(pins[next_pin]))
                    out.hits.push_back(std::move(*h));
            ++next_pin;
            continue;
        }
        hit& h = lists[best].hits[at[best]++];
        if (rank < offset)
            continue;
        // A scaled hit's details begin with its scale, the rules' orders after it.
        if (!lists[best].actions.empty())
        {
            const std::string actions = lists[best].actions;
            const double weight = lists[best].weight;
            h.json = rewritten(h.json, [&](jvalue& v) {
                for (auto& [name, x2] : v.members)
                    if (name == "_rankingScoreDetails" && x2.k == jvalue::kind::object)
                    {
                        jvalue scale;
                        scale.k = jvalue::kind::object;
                        scale.members.emplace_back("order", number_value("0"));
                        jvalue acts;
                        // A list: read with a policy that takes a document that is not an object.
                        json::json_policy list_policy;
                        list_policy.max_depth = 8;
                        list_policy.object_root = false;
                        json::json_reader(actions, list_policy).document(acts);
                        scale.members.emplace_back("actions", std::move(acts));
                        scale.members.emplace_back("totalWeight", number_value(f64_text(weight)));
                        for (auto& [rule, d] : x2.members)
                            if (jvalue* o = const_cast<jvalue*>(value_at(d, "order")); o && o->k == jvalue::kind::number)
                                o->s = std::to_string(std::strtoull(o->s.c_str(), nullptr, 10) + 1);
                        x2.members.insert(x2.members.begin(), {"scale", std::move(scale)});
                    }
            });
        }
        out.hits.push_back(std::move(h));
    }
    for (const placed& p : pins)
        cands.add(p.doc);
    out.candidates = std::move(cands);
    out.rule_outcomes = job.rule_outcomes;
    return true;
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
    meta_changed();
}

}   // namespace socketley::search
