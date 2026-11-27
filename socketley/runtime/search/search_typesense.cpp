// The Typesense API (plan 7.3) as a thin translation: a collection is an index keyed by `id` with its schema kept in
// the setting x-socketley-typesense; a search's q, query_by, filter_by, sort_by, facet_by and paging become a
// Meilisearch query run as one (keys, tenant tokens and rights alike), and its answer is written as Typesense's.
// Curation (overrides), synonyms, aliases, keys with Typesense's scoped keys, import and export are its own.
#include "search_run.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <set>
#include <tuple>

#include "../../shared/crypto/mac.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/wall_clock.h"
#include "search_es.h"
#include "search_instance.h"
#include "search_json.h"
#include "ts_filter.h"

namespace socketley::search
{

namespace
{

using json::jvalue;

const jvalue* ts_at(const jvalue& o, std::string_view k)
{
    if (o.k != jvalue::kind::object)
        return nullptr;
    for (const auto& [n, v] : o.members)
        if (n == k)
            return &v;
    return nullptr;
}

std::string q(std::string_view s)
{
    std::string out;
    json::quote_into(out, s);
    return out;
}

std::string text_of(const jvalue& v)
{
    if (v.k == jvalue::kind::string || v.k == jvalue::kind::number)
        return v.s;
    if (v.k == jvalue::kind::boolean)
        return v.b ? "true" : "false";
    return {};
}

std::vector<std::string> split(std::string_view s, char c)
{
    std::vector<std::string> out;
    size_t at = 0;
    while (at <= s.size())
    {
        const size_t e = std::min(s.find(c, at), s.size());
        std::string one(s.substr(at, e - at));
        while (!one.empty() && one.front() == ' ')
            one.erase(0, 1);
        while (!one.empty() && one.back() == ' ')
            one.pop_back();
        if (!one.empty())
            out.push_back(std::move(one));
        if (e >= s.size())
            break;
        at = e + 1;
    }
    return out;
}

std::map<std::string, std::string> params_of(std::string_view query)
{
    std::map<std::string, std::string> out;
    for (size_t at = 0; at < query.size();)
    {
        const size_t amp = std::min(query.find('&', at), query.size());
        const std::string_view pair = query.substr(at, amp - at);
        at = amp + 1;
        const size_t eq = pair.find('=');
        out[url_decode(pair.substr(0, eq))] = eq == std::string_view::npos ? std::string() : url_decode(pair.substr(eq + 1));
    }
    return out;
}

// The <mark>ed words of a snippet.
std::vector<std::string> marked_tokens(std::string_view s)
{
    std::vector<std::string> out;
    for (size_t at = s.find("<mark>"); at != std::string_view::npos; at = s.find("<mark>", at))
    {
        const size_t e = s.find("</mark>", at);
        if (e == std::string_view::npos)
            break;
        out.emplace_back(s.substr(at + 6, e - at - 6));
        at = e + 7;
    }
    return out;
}

// A highlighted field as Typesense snippets it: whole up to `threshold` words, else from `affix` words before the first
// <mark>ed word to `affix` after the last one that follows within 2 * affix words of the one before.
std::string snippet_of(std::string_view s, size_t threshold, size_t affix)
{
    std::vector<std::pair<size_t, size_t>> words;
    for (size_t i = 0; i < s.size();)
    {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\n' || s[i] == '\t' || s[i] == '\r'))
            ++i;
        const size_t b = i;
        while (i < s.size() && s[i] != ' ' && s[i] != '\n' && s[i] != '\t' && s[i] != '\r')
            ++i;
        if (i > b)
            words.push_back({b, i});
    }
    if (words.size() <= threshold)
        return std::string(s);
    const auto marked = [&](size_t k) {
        return s.substr(words[k].first, words[k].second - words[k].first).find("<mark>") != std::string_view::npos;
    };
    size_t first = 0;
    while (first < words.size() && !marked(first))
        ++first;
    if (first == words.size())
        first = 0;
    size_t last = first;
    for (size_t k = first + 1; k < words.size() && k <= last + 2 * affix; ++k)
        if (marked(k))
            last = k;
    const size_t from = first > affix ? first - affix : 0, to = std::min(words.size() - 1, last + affix);
    return std::string(s.substr(words[from].first, words[to].second - words[from].first));
}

}   // namespace

std::string search_run::ts_schema(const api_index& ix) const
{
    jvalue s;
    json::json_reader(ix.settings_json, json::json_policy{64, true, false, false}).document(s);
    std::string schema = "{\"name\":" + q(ix.uid) + ",\"fields\":[]}";
    if (const jvalue* t = value_at(s, "x-socketley-typesense"); t && t->k == jvalue::kind::object)
    {
        jvalue copy = *t;
        std::erase_if(copy.members, [](const auto& m) { return m.first == "x-overrides" || m.first == "x-synonyms"; });
        schema.clear();
        write_json(schema, copy);
    }
    schema.pop_back();
    return schema + ",\"num_documents\":" + std::to_string(ix.documents()) + ",\"created_at\":" +
           std::to_string(ix.created_ns / 1'000'000'000) + "}";
}

jvalue search_run::ts_meta(const api_index& ix) const
{
    jvalue s;
    json::json_reader(ix.settings_json, json::json_policy{64, true, false, false}).document(s);
    if (const jvalue* t = value_at(s, "x-socketley-typesense"); t && t->k == jvalue::kind::object)
        return *t;
    jvalue empty;
    empty.k = jvalue::kind::object;
    return empty;
}

uint64_t search_run::ts_settings(const std::string& uid, const jvalue& meta)
{
    // The schema's string fields searched in order, every field filterable and sortable (Typesense filters and sorts
    // on any indexed field), its separators, its synonyms as the index's.
    jvalue patch;
    patch.k = jvalue::kind::object;
    jvalue searchable;
    searchable.k = jvalue::kind::array;
    if (const jvalue* fields = ts_at(meta, "fields"); fields && fields->k == jvalue::kind::array)
        for (const jvalue& f : fields->items)
        {
            const std::string type = ts_at(f, "type") ? text_of(*ts_at(f, "type")) : "";
            const jvalue* index = ts_at(f, "index");
            if ((type.starts_with("string") || type == "auto") && !(index && index->k == jvalue::kind::boolean && !index->b))
            {
                jvalue n;
                n.k = jvalue::kind::string;
                n.s = text_of(*ts_at(f, "name"));
                searchable.items.push_back(n);
            }
        }
    if (searchable.items.empty())
    {
        jvalue all;
        all.k = jvalue::kind::string;
        all.s = "*";
        searchable.items.push_back(all);
    }
    patch.members.emplace_back("searchableAttributes", searchable);
    jvalue star;
    star.k = jvalue::kind::array;
    jvalue st;
    st.k = jvalue::kind::string;
    st.s = "*";
    star.items.push_back(st);
    patch.members.emplace_back("filterableAttributes", star);
    patch.members.emplace_back("sortableAttributes", star);
    // Typesense's text match: words, typos, proximity, the field's place in query_by, a field that is the query whole
    // first (its prioritize_exact_match) -- no word position, no start of a field -- and only then the sort.
    jvalue rules;
    rules.k = jvalue::kind::array;
    for (const char* r : {"words", "typo", "proximity", "attributeRank", "x-socketley-exactField", "sort"})
    {
        jvalue x;
        x.k = jvalue::kind::string;
        x.s = r;
        rules.items.push_back(x);
    }
    patch.members.emplace_back("rankingRules", rules);
    for (const auto& [ts_name, meili] : {std::pair<const char*, const char*>{"token_separators", "separatorTokens"},
                                         {"symbols_to_index", "nonSeparatorTokens"}})
        if (const jvalue* x = ts_at(meta, ts_name); x && x->k == jvalue::kind::array)
            patch.members.emplace_back(meili, *x);
    jvalue syn;
    syn.k = jvalue::kind::object;
    // The collection's own definitions (the API before 30) and the items of each synonym set it names.
    std::vector<const jvalue*> synonym_defs;
    if (const jvalue* defs = ts_at(meta, "x-synonyms"); defs && defs->k == jvalue::kind::object)
        for (const auto& [id, d] : defs->members)
            synonym_defs.push_back(&d);
    if (const jvalue* sets = ts_at(meta, "synonym_sets"); sets && sets->k == jvalue::kind::array)
        for (const jvalue& name : sets->items)
            if (const auto it = m_ts_synonym_sets.find(text_of(name)); it != m_ts_synonym_sets.end())
                for (const jvalue& item : it->second.items)
                    synonym_defs.push_back(&item);
    for (const jvalue* dp : synonym_defs)
        {
            const jvalue& d = *dp;
            const jvalue* words = ts_at(d, "synonyms");
            if (!words || words->k != jvalue::kind::array)
                continue;
            const auto add = [&](const std::string& from, const std::string& to) {
                if (from == to)
                    return;
                jvalue* list = nullptr;
                for (auto& [k, v] : syn.members)
                    if (k == from)
                        list = &v;
                if (!list)
                {
                    jvalue a;
                    a.k = jvalue::kind::array;
                    syn.members.emplace_back(from, a);
                    list = &syn.members.back().second;
                }
                jvalue t;
                t.k = jvalue::kind::string;
                t.s = to;
                list->items.push_back(t);
            };
            if (const jvalue* root = ts_at(d, "root"); root && !text_of(*root).empty())
                for (const jvalue& w : words->items)
                    add(text_of(*root), text_of(w));
            else
                for (const jvalue& a : words->items)
                    for (const jvalue& b : words->items)
                        add(text_of(a), text_of(b));
        }
    patch.members.emplace_back("synonyms", syn);
    patch.members.emplace_back("x-socketley-typesense", meta);
    task t;
    t.type = "settingsUpdate";
    t.index_uid = uid;
    t.body = "\n";
    write_json(t.body, patch);
    t.details = "{}";
    enqueue(std::move(t));
    return m_next_task - 1;
}

std::string search_run::ts_collection(std::string_view name) const
{
    if (const auto it = m_ts_aliases.find(std::string(name)); it != m_ts_aliases.end())
        return it->second;
    return std::string(name);
}

void search_run::load_ts_meta()
{
    std::string text;
    if (!read_whole_file(m_dir + "/ts.json", text))
        return;
    jvalue d;
    if (!json::json_reader(text, json::json_policy{16, true, false, false}).document(d))
        return;
    if (const jvalue* a = ts_at(d, "aliases"))
        for (const auto& [k, v] : a->members)
            m_ts_aliases[k] = text_of(v);
    for (auto [slot, sets] : {std::pair{"synonym_sets", &m_ts_synonym_sets}, {"curation_sets", &m_ts_curation_sets}})
        if (const jvalue* a = ts_at(d, slot); a && a->k == jvalue::kind::object)
            for (const auto& [k, v] : a->members)
                (*sets)[k] = v;
    if (const jvalue* ks = ts_at(d, "keys"))
        for (const auto& [uid, id] : ks->members)
        {
            const uint64_t n = static_cast<uint64_t>(std::atoll(text_of(id).c_str()));
            m_ts_key_ids[uid] = n;
            m_ts_next_key = std::max(m_ts_next_key, n + 1);
        }
}

void search_run::save_ts_meta()
{
    std::string out = "{\"aliases\":{";
    bool first = true;
    for (const auto& [k, v] : m_ts_aliases)
    {
        out += (first ? "" : ",") + q(k) + ":" + q(v);
        first = false;
    }
    out += "},\"keys\":{";
    first = true;
    for (const auto& [uid, id] : m_ts_key_ids)
    {
        out += (first ? "" : ",") + q(uid) + ":" + std::to_string(id);
        first = false;
    }
    out += "}";
    for (auto [slot, sets] : {std::pair{"synonym_sets", &m_ts_synonym_sets}, {"curation_sets", &m_ts_curation_sets}})
    {
        out += std::string(",\"") + slot + "\":{";
        first = true;
        for (const auto& [name, items] : *sets)
        {
            std::string one;
            write_json(one, items);
            out += (first ? "" : ",") + q(name) + ":" + one;
            first = false;
        }
        out += "}";
    }
    out += "}";
    const std::string path = m_dir + "/ts.json";
    m_lane.submit(0, [path, out] { replace_file(path, out, durability::data_and_dir); }, [] {});
    meta_changed();
}

bool search_run::ts_document(const jvalue& meta, jvalue& doc, bool whole, std::string& why) const
{
    // The schema's fields checked as Typesense checks them: a field not optional is there, each typed as declared.
    const jvalue* fields = ts_at(meta, "fields");
    if (!fields || fields->k != jvalue::kind::array)
        return true;
    for (const jvalue& f : fields->items)
    {
        const std::string name = ts_at(f, "name") ? text_of(*ts_at(f, "name")) : "";
        const std::string type = ts_at(f, "type") ? text_of(*ts_at(f, "type")) : "";
        if (name.empty() || name.find('*') != std::string::npos || type == "auto" || name == "id")
            continue;
        const jvalue* v = ts_at(doc, name);
        const jvalue* opt = ts_at(f, "optional");
        const bool optional = opt && opt->k == jvalue::kind::boolean && opt->b;
        if (!v || v->k == jvalue::kind::null)
        {
            if (!optional && whole)
            {
                why = "Field `" + name + "` has been declared in the schema, but is not found in the document.";
                return false;
            }
            continue;
        }
        const auto one = [&](const jvalue& x, std::string_view t) {
            if (t == "string")
                return x.k == jvalue::kind::string;
            if (t == "int32" || t == "int64")
                return x.k == jvalue::kind::number && x.s.find_first_of(".eE") == std::string::npos;
            if (t == "float")
                return x.k == jvalue::kind::number;
            if (t == "bool")
                return x.k == jvalue::kind::boolean;
            if (t == "object")
                return x.k == jvalue::kind::object;
            if (t == "geopoint")
                return x.k == jvalue::kind::array && x.items.size() == 2;
            return true;
        };
        bool good = true;
        if (type.ends_with("[]"))
        {
            good = v->k == jvalue::kind::array;
            const std::string_view inner = std::string_view(type).substr(0, type.size() - 2);
            for (const jvalue& x : v->items)
                good = good && one(x, inner);
        }
        else
            good = one(*v, type);
        if (!good)
        {
            why = "Field `" + name + "` must be " +
                  (type == "string" ? std::string("a string")
                   : type.ends_with("[]") ? "an array of " + type.substr(0, type.size() - 2)
                   : type.starts_with("int") || type.starts_with("o") ? "an " + type
                                                                       : "a " + type) +
                  ".";
            return false;
        }
    }
    return true;
}

std::string search_run::ts_secret(const request& r, std::string_view header_key)
{
    if (!header_key.empty())
        return std::string(header_key);
    const auto params = params_of(r.query);
    const auto it = params.find("x-typesense-api-key");
    return it == params.end() ? std::string() : it->second;
}

search_run::response search_run::route_typesense(request& r, std::string_view header_key)
{
    const auto& p = r.parts;
    const std::string& m = r.method;
    const auto params = params_of(r.query);
    const auto out = [&](int status, std::string body) {
        response x;
        x.status = status;
        x.body = std::move(body);
        return x;
    };
    const auto fail = [&](int status, const std::string& message) { return out(status, "{\"message\":" + q(message) + "}"); };
    // The key from its header or the query string, as Typesense takes it; a scoped key is its parent's, with the search
    // parameters it embeds.
    const std::string key = ts_secret(r, header_key);
    request authed = r;
    authed.authorization = "Bearer " + key;
    jvalue embedded;
    who w;
    const auto auth = [&](const std::string& action, const std::string& uid = {}) -> std::optional<response> {
        auto e = authenticate(authed, action, w);
        if (e && !key.empty() && embedded.k == jvalue::kind::null)
        {
            // A scoped key: base64 of the HMAC-SHA256 of its parameters under the parent key, the parent's first four
            // characters, and the parameters.
            std::string raw;
            if (socketley::base64::decode(key, raw) && raw.size() > 48)
            {
                const std::string digest = raw.substr(0, 44), prefix = raw.substr(44, 4), embedded_text = raw.substr(48);
                for (const api_key& k : m_api_keys)
                {
                    const std::string parent = key_of(k);
                    if (!parent.starts_with(prefix) ||
                        !socketley::crypto::secure_equal(
                            socketley::base64::encode(socketley::crypto::hmac_sha256(parent, embedded_text)), digest))
                        continue;
                    // As Typesense: a scoped key searches and does nothing else, its parent may do nothing but search,
                    // and it ends at its expires_at.
                    const bool search_only = !k.actions.empty() && std::all_of(k.actions.begin(), k.actions.end(), [](const std::string& a) {
                        return a == "search" || a == "documents:search";
                    });
                    jvalue params_of;
                    if (action == "search" && search_only &&
                        json::json_reader(embedded_text, json::json_policy{16, true, false, false}).document(params_of))
                    {
                        const jvalue* until = value_at(params_of, "expires_at");
                        int64_t end = 0;
                        if (!until || (std::from_chars(until->s.data(), until->s.data() + until->s.size(), end).ec ==
                                           std::errc{} &&
                                       end > wall::now_sec()))
                        {
                            embedded = std::move(params_of);
                            std::erase_if(embedded.members, [](const auto& m) { return m.first == "expires_at"; });
                            authed.authorization = "Bearer " + parent;
                            e = authenticate(authed, action, w);
                        }
                    }
                    break;
                }
            }
        }
        if (e)
            return fail(401, "Forbidden - a valid `x-typesense-api-key` header must be sent.");
        if (!uid.empty())
            if (auto ie = may_index(w, uid, action == "search"))
                return fail(401, "Forbidden - a valid `x-typesense-api-key` header must be sent.");
        return std::nullopt;
    };
    const auto read_body = [&](jvalue& b) {
        return json::json_reader(r.body.empty() ? std::string_view("{}") : std::string_view(r.body),
                                 json::json_policy{64, true, false, true})
            .document(b);
    };
    const std::string first = p.empty() ? std::string() : p[0];

    if (first == "health")
        return out(200, "{\"ok\":true}");
    if (first == "stats.json" || first == "metrics.json")
    {
        if (auto e = auth("stats.get"))
            return *e;
        return out(200, first == "stats.json" ? "{\"latency_ms\":{},\"requests_per_second\":{},\"pending_write_batches\":0}"
                                              : "{\"system_memory_used_bytes\":\"0\",\"typesense_memory_active_bytes\":\"0\"}");
    }

    // ---- synonym and curation sets (Typesense 30): named lists of items that collections take by name ----
    if (first == "synonym_sets" || first == "curation_sets")
    {
        const bool synonyms = first == "synonym_sets";
        auto& sets = synonyms ? m_ts_synonym_sets : m_ts_curation_sets;
        const std::string kind = synonyms ? "Synonym set" : "Curation set";
        const auto set_json = [&](const std::string& name, const jvalue& items) {
            std::string list;
            write_json(list, items);
            return "{\"items\":" + list + ",\"name\":" + q(name) + "}";
        };
        // An item as Typesense keeps it: its id, and a synonym's root (empty for every word alike).
        const auto shaped = [&](jvalue item, const std::string& id, std::string& why) {
            std::erase_if(item.members, [](const auto& kv) { return kv.first == "id"; });
            if (synonyms)
            {
                const jvalue* words = ts_at(item, "synonyms");
                if (!words || words->k != jvalue::kind::array)
                    why = "Could not find an array of `synonyms`";
                if (!ts_at(item, "root"))
                {
                    jvalue root;
                    root.k = jvalue::kind::string;
                    item.members.emplace_back("root", root);
                }
            }
            else if (!ts_at(item, "rule"))
                why = "Parameter `rule` is required.";
            jvalue idv;
            idv.k = jvalue::kind::string;
            idv.s = id;
            item.members.insert(item.members.begin(), {"id", idv});
            return item;
        };
        // Every collection naming the set takes its synonyms again; curation sets are read as a search starts.
        const auto refresh = [&](const std::string& name) {
            std::vector<uint64_t> waits;
            if (!synonyms)
                return waits;
            for (const auto& [uid, ix] : m_indexes)
            {
                const jvalue meta = ts_meta(*ix);
                if (const jvalue* named = ts_at(meta, "synonym_sets"); named && named->k == jvalue::kind::array)
                    for (const jvalue& n : named->items)
                        if (text_of(n) == name)
                        {
                            waits.push_back(ts_settings(uid, meta));
                            break;
                        }
            }
            return waits;
        };
        const auto reply = [&](std::vector<uint64_t> waits, std::string body) {
            return es_wait(r, std::move(waits), [body] {
                response x;
                x.body = body;
                return x;
            });
        };
        if (p.size() == 1)
        {
            if (m != "GET")
                return fail(405, "Method Not Allowed");
            if (auto e = auth("settings.get"))
                return *e;
            std::string list;
            for (const auto& [name, items] : sets)
                list += (list.empty() ? "" : ",") + set_json(name, items);
            return out(200, "[" + list + "]");
        }
        const std::string name = p[1];
        const auto it = sets.find(name);
        if (auto e = auth(m == "GET" ? "settings.get" : "settings.update"))
            return *e;
        if (p.size() == 2)
        {
            if (m == "GET")
                return it == sets.end() ? fail(404, kind + " `" + name + "` not found.") : out(200, set_json(name, it->second));
            if (m == "DELETE")
            {
                if (it == sets.end())
                    return fail(404, kind + " `" + name + "` not found.");
                sets.erase(it);
                save_ts_meta();
                return reply(refresh(name), "{\"name\":" + q(name) + "}");
            }
            if (m != "PUT")
                return fail(405, "Method Not Allowed");
            jvalue b;
            if (!read_body(b) || !ts_at(b, "items") || ts_at(b, "items")->k != jvalue::kind::array)
                return fail(400, "Parameter `items` is required.");
            jvalue items;
            items.k = jvalue::kind::array;
            for (const jvalue& x : ts_at(b, "items")->items)
            {
                std::string why;
                const std::string id = ts_at(x, "id") ? text_of(*ts_at(x, "id")) : std::to_string(items.items.size());
                items.items.push_back(shaped(x, id, why));
                if (!why.empty())
                    return fail(400, why);
            }
            sets[name] = items;
            save_ts_meta();
            return reply(refresh(name), set_json(name, items));
        }
        if (it == sets.end())
            return fail(404, kind + " `" + name + "` not found.");
        if (p.size() < 3 || p[2] != "items" || p.size() > 4)
            return fail(404, "Not Found");
        jvalue& items = it->second;
        if (p.size() == 3)
        {
            if (m != "GET")
                return fail(405, "Method Not Allowed");
            std::string list;
            write_json(list, items);
            return out(200, list);
        }
        const std::string id = p[3];
        const auto at = std::find_if(items.items.begin(), items.items.end(),
                                     [&](const jvalue& x) { return ts_at(x, "id") && text_of(*ts_at(x, "id")) == id; });
        const auto item_json = [](const jvalue& x) {
            std::string one;
            write_json(one, x);
            return one;
        };
        if (m == "GET")
            return at == items.items.end() ? fail(404, "Could not find that `id`.") : out(200, item_json(*at));
        if (m == "DELETE")
        {
            if (at == items.items.end())
                return fail(404, "Could not find that `id`.");
            items.items.erase(at);
            save_ts_meta();
            return reply(refresh(name), "{\"id\":" + q(id) + "}");
        }
        if (m != "PUT")
            return fail(405, "Method Not Allowed");
        jvalue b;
        if (!read_body(b) || b.k != jvalue::kind::object)
            return fail(400, "Bad JSON.");
        std::string why;
        jvalue item = shaped(b, id, why);
        if (!why.empty())
            return fail(400, why);
        if (at != items.items.end())
            *at = item;
        else
            items.items.push_back(item);
        save_ts_meta();
        return reply(refresh(name), item_json(item));
    }

    // ---- aliases ----
    if (first == "aliases")
    {
        if (p.size() == 1 && m == "GET")
        {
            if (auto e = auth("indexes.get"))
                return *e;
            std::string list;
            for (const auto& [a, c] : m_ts_aliases)
                list += (list.empty() ? "" : ",") + std::string("{\"name\":") + q(a) + ",\"collection_name\":" + q(c) + "}";
            return out(200, "{\"aliases\":[" + list + "]}");
        }
        if (p.size() != 2)
            return fail(404, "Not Found");
        const std::string& a = p[1];
        if (m == "PUT")
        {
            if (auto e = auth("indexes.update"))
                return *e;
            jvalue b;
            if (!read_body(b) || !ts_at(b, "collection_name"))
                return fail(400, "Parameter `collection_name` is required.");
            m_ts_aliases[a] = text_of(*ts_at(b, "collection_name"));
            save_ts_meta();
            return out(200, "{\"name\":" + q(a) + ",\"collection_name\":" + q(m_ts_aliases[a]) + "}");
        }
        const auto it = m_ts_aliases.find(a);
        if (it == m_ts_aliases.end())
            return fail(404, "Could not find that alias.");
        if (auto e = auth(m == "DELETE" ? "indexes.update" : "indexes.get"))
            return *e;
        const std::string body = "{\"name\":" + q(a) + ",\"collection_name\":" + q(it->second) + "}";
        if (m == "DELETE")
        {
            m_ts_aliases.erase(it);
            save_ts_meta();
        }
        return out(200, body);
    }

    // ---- keys ----
    if (first == "keys")
    {
        if (auto e = auth("keys.get"))
            return *e;
        const auto ts_key = [&](const api_key& k, bool with_value) {
            auto [it, fresh] = m_ts_key_ids.try_emplace(k.uid, m_ts_next_key);
            if (fresh)
            {
                ++m_ts_next_key;
                save_ts_meta();
            }
            std::string actions, cols;
            for (const std::string& a : k.actions)
            {
                std::string t = a;
                if (t.starts_with("indexes"))
                    t = "collections" + t.substr(7);
                std::replace(t.begin(), t.end(), '.', ':');
                actions += (actions.empty() ? "" : ",") + q(t);
            }
            for (const std::string& c : k.indexes)
                cols += (cols.empty() ? "" : ",") + q(c);
            const std::string value = key_of(k);
            return "{\"id\":" + std::to_string(it->second) + ",\"description\":" + q(k.description) + ",\"actions\":[" +
                   actions + "],\"collections\":[" + cols + "],\"expires_at\":" + std::to_string(k.expires_s ? k.expires_s : 64723363199) +
                   (with_value ? ",\"value\":" + q(value) : ",\"value_prefix\":" + q(value.substr(0, 4))) + "}";
        };
        const auto by_id = [&](const std::string& id) -> const api_key* {
            for (const auto& [uid, n] : m_ts_key_ids)
                if (std::to_string(n) == id)
                    for (const api_key& k : m_api_keys)
                        if (k.uid == uid)
                            return &k;
            return nullptr;
        };
        if (p.size() == 1 && m == "GET")
        {
            std::string list;
            for (const api_key& k : m_api_keys)
                list += (list.empty() ? "" : ",") + ts_key(k, false);
            return out(200, "{\"keys\":[" + list + "]}");
        }
        if (p.size() == 1 && m == "POST")
        {
            jvalue b;
            if (!read_body(b))
                return fail(400, "Bad JSON.");
            // Made as the Meilisearch API makes a key: its actions in that API's words.
            std::string actions, indexes;
            if (const jvalue* a = ts_at(b, "actions"); a && a->k == jvalue::kind::array)
                for (const jvalue& x : a->items)
                {
                    std::string t = text_of(x);
                    std::replace(t.begin(), t.end(), ':', '.');
                    if (t.starts_with("collections"))
                        t = "indexes" + t.substr(11);
                    if (t == "documents.search")
                        t = "search";
                    actions += (actions.empty() ? "" : ",") + q(t);
                }
            if (const jvalue* c = ts_at(b, "collections"); c && c->k == jvalue::kind::array)
                for (const jvalue& x : c->items)
                    indexes += (indexes.empty() ? "" : ",") + q(text_of(x));
            request mk;
            mk.method = "POST";
            mk.path = "/keys";
            mk.parts = {"keys"};
            mk.content_type = "application/json";
            mk.authorization = authed.authorization;
            mk.body = "{\"description\":" + q(ts_at(b, "description") ? text_of(*ts_at(b, "description")) : std::string()) +
                      ",\"actions\":[" + actions + "],\"indexes\":[" + indexes + "],\"expiresAt\":null}";
            const response made = route(mk);
            if (made.status >= 300)
                return out(made.status == 403 || made.status == 401 ? 401 : 400, made.body);
            jvalue mj;
            json::json_reader(made.body, json::json_policy{16, true, false, false}).document(mj);
            const std::string uid = ts_at(mj, "uid") ? text_of(*ts_at(mj, "uid")) : std::string();
            for (const api_key& k : m_api_keys)
                if (k.uid == uid)
                    return out(201, ts_key(k, true));
            return fail(500, "The key could not be made.");
        }
        if (p.size() == 2)
        {
            const api_key* k = by_id(p[1]);
            if (!k)
                return fail(404, "Could not find that key.");
            if (m == "GET")
                return out(200, ts_key(*k, false));
            if (m == "DELETE")
            {
                const std::string id = p[1], uid = k->uid;
                request del;
                del.method = "DELETE";
                del.path = "/keys/" + uid;
                del.parts = {"keys", uid};
                del.authorization = authed.authorization;
                route(del);
                m_ts_key_ids.erase(uid);
                save_ts_meta();
                return out(200, "{\"id\":" + id + "}");
            }
        }
        return fail(404, "Not Found");
    }

    // ---- multi_search ----
    if (first == "multi_search" && m == "POST")
    {
        jvalue b;
        if (!read_body(b))
            return fail(400, "Bad JSON.");
        const jvalue* searches = ts_at(b, "searches");
        if (!searches || searches->k != jvalue::kind::array)
            return fail(400, "Missing `searches` array.");
        if (searches->items.size() > ts_max_multi_searches)
            return fail(400, "Number of multi searches exceeds `limit_multi_searches` parameter.");
        const jvalue* union_flag = ts_at(b, "union");
        const bool as_union = union_flag && union_flag->k == jvalue::kind::boolean && union_flag->b;
        std::string results;
        std::vector<std::pair<double, std::string>> union_hits;
        uint64_t union_found = 0;
        for (const jvalue& s : searches->items)
        {
            std::map<std::string, std::string> sp = params;
            for (const auto& [k, v] : s.members)
                sp[k] = text_of(v);
            const std::string coll = ts_collection(sp.count("collection") ? sp["collection"] : std::string());
            if (auto e = auth("search", coll))
            {
                results += (results.empty() ? "" : ",") + std::string("{\"code\":401,\"error\":\"Forbidden\"}");
                continue;
            }
            int status = 200;
            std::string one = ts_search(coll, sp, w, embedded, status, as_union ? &union_hits : nullptr, &union_found);
            if (status != 200)
                one = "{\"code\":" + std::to_string(status) + ",\"error\":" + one + "}";
            results += (results.empty() ? "" : ",") + one;
        }
        if (as_union)
        {
            std::stable_sort(union_hits.begin(), union_hits.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
            const size_t per_page = params.count("per_page") ? static_cast<size_t>(std::atol(params.at("per_page").c_str())) : 10;
            std::string hits;
            for (size_t i = 0; i < union_hits.size() && i < per_page; ++i)
                hits += (i ? "," : "") + union_hits[i].second;
            return out(200, "{\"found\":" + std::to_string(union_found) + ",\"hits\":[" + hits + "],\"page\":1}");
        }
        return out(200, "{\"results\":[" + results + "]}");
    }

    // ---- collections ----
    if (first != "collections")
        return fail(404, "Not Found");
    if (p.size() == 1)
    {
        if (m == "GET")
        {
            if (auto e = auth("indexes.get"))
                return *e;
            std::string list;
            for (const auto& [uid, ix] : m_indexes)
                if (ts_meta(*ix).members.size() || true)
                    list += (list.empty() ? "" : ",") + ts_schema(*ix);
            return out(200, "[" + list + "]");
        }
        if (m != "POST")
            return fail(405, "Method Not Allowed");
        if (auto e = auth("indexes.create"))
            return *e;
        jvalue b;
        if (!read_body(b) || !ts_at(b, "name") || !ts_at(b, "fields"))
            return fail(400, "Parameter `name` and `fields` are required.");
        const std::string name = text_of(*ts_at(b, "name"));
        if (!index_uid_valid(name))
            return fail(400, "Collection name `" + name + "` is not valid.");
        if (find_index(name))
            return fail(409, "A collection with name `" + name + "` already exists.");
        for (auto [slot, sets, kind] : {std::tuple{"synonym_sets", &m_ts_synonym_sets, "Synonym set"},
                                        {"curation_sets", &m_ts_curation_sets, "Curation set"}})
            if (const jvalue* named = ts_at(b, slot); named && named->k == jvalue::kind::array)
                for (const jvalue& n : named->items)
                    if (!sets->count(text_of(n)))
                        return fail(404, std::string(kind) + " `" + text_of(n) + "` not found.");
        task t;
        t.type = "indexCreation";
        t.index_uid = name;
        t.primary_key = "id";
        t.details = "{\"primaryKey\":\"id\"}";
        enqueue(std::move(t));
        std::vector<uint64_t> waits{m_next_task - 1};
        waits.push_back(ts_settings(name, b));
        std::string schema;
        write_json(schema, b);
        schema.pop_back();
        schema += ",\"num_documents\":0,\"created_at\":" + std::to_string(now_ns() / 1'000'000'000) + "}";
        return es_wait(r, waits, [schema] {
            response x;
            x.status = 201;
            x.body = schema;
            return x;
        });
    }
    const std::string uid = ts_collection(p[1]);
    api_index* ix = find_index(uid);
    if (!ix)
        return fail(404, "Collection not found");
    if (p.size() == 2)
    {
        if (m == "GET")
        {
            if (auto e = auth("indexes.get", uid))
                return *e;
            return out(200, ts_schema(*ix));
        }
        if (m == "DELETE")
        {
            if (auto e = auth("indexes.delete", uid))
                return *e;
            const std::string schema = ts_schema(*ix);
            task t;
            t.type = "indexDeletion";
            t.index_uid = uid;
            t.details = "{\"deletedDocuments\":null}";
            enqueue(std::move(t));
            return es_wait(r, {m_next_task - 1}, [schema] {
                response x;
                x.body = schema;
                return x;
            });
        }
        if (m == "PATCH")
        {
            if (auto e = auth("settings.update", uid))
                return *e;
            jvalue b, meta = ts_meta(*ix);
            if (!read_body(b) || (!ts_at(b, "fields") && !ts_at(b, "synonym_sets") && !ts_at(b, "curation_sets")))
                return fail(400, "Parameter `fields` is required.");
            // The sets a collection takes, each one that is there, in place of those it took.
            for (auto [slot, sets, kind] : {std::tuple{"synonym_sets", &m_ts_synonym_sets, "Synonym set"},
                                            {"curation_sets", &m_ts_curation_sets, "Curation set"}})
                if (const jvalue* named = ts_at(b, slot); named && named->k == jvalue::kind::array)
                {
                    for (const jvalue& n : named->items)
                        if (!sets->count(text_of(n)))
                            return fail(404, std::string(kind) + " `" + text_of(n) + "` not found.");
                    std::erase_if(meta.members, [&](const auto& kv) { return kv.first == slot; });
                    meta.members.emplace_back(slot, *named);
                }
            jvalue* fields = nullptr;
            for (auto& [k, v] : meta.members)
                if (k == "fields")
                    fields = &v;
            if (!fields)
            {
                jvalue a;
                a.k = jvalue::kind::array;
                meta.members.emplace_back("fields", a);
                fields = &meta.members.back().second;
            }
            for (const jvalue& f : ts_at(b, "fields") ? ts_at(b, "fields")->items : std::vector<jvalue>{})
            {
                const std::string name = ts_at(f, "name") ? text_of(*ts_at(f, "name")) : "";
                std::erase_if(fields->items, [&](const jvalue& x) { return ts_at(x, "name") && text_of(*ts_at(x, "name")) == name; });
                const jvalue* drop = ts_at(f, "drop");
                if (!(drop && drop->k == jvalue::kind::boolean && drop->b))
                    fields->items.push_back(f);
            }
            const std::string answer = [&] {
                std::string s;
                write_json(s, b);
                return s;
            }();
            return es_wait(r, {ts_settings(uid, meta)}, [answer] {
                response x;
                x.body = answer;
                return x;
            });
        }
        return fail(405, "Method Not Allowed");
    }
    const std::string& what = p[2];

    // ---- synonyms and overrides ----
    if (what == "synonyms" || what == "overrides")
    {
        const std::string slot = what == "synonyms" ? "x-synonyms" : "x-overrides";
        jvalue meta = ts_meta(*ix);
        jvalue* defs = nullptr;
        for (auto& [k, v] : meta.members)
            if (k == slot)
                defs = &v;
        if (!defs)
        {
            jvalue o;
            o.k = jvalue::kind::object;
            meta.members.emplace_back(slot, o);
            defs = &meta.members.back().second;
        }
        const auto show = [&](const std::string& id, const jvalue& d) {
            std::string s;
            write_json(s, d);
            s.pop_back();
            return s + (s.size() > 1 ? "," : "") + "\"id\":" + q(id) + "}";
        };
        if (p.size() == 3 && m == "GET")
        {
            if (auto e = auth("settings.get", uid))
                return *e;
            std::string list;
            for (const auto& [id, d] : defs->members)
                list += (list.empty() ? "" : ",") + show(id, d);
            return out(200, "{\"" + what + "\":[" + list + "]}");
        }
        if (p.size() != 4)
            return fail(404, "Not Found");
        const std::string& id = p[3];
        const jvalue* had = nullptr;
        for (const auto& [k, v] : defs->members)
            if (k == id)
                had = &v;
        if (m == "GET")
        {
            if (auto e = auth("settings.get", uid))
                return *e;
            return had ? out(200, show(id, *had)) : fail(404, "Could not find that `id`.");
        }
        if (auto e = auth("settings.update", uid))
            return *e;
        if (m == "DELETE")
        {
            if (!had)
                return fail(404, "Could not find that `id`.");
            std::erase_if(defs->members, [&](const auto& kv) { return kv.first == id; });
            const std::string body = "{\"id\":" + q(id) + "}";
            return es_wait(r, {ts_settings(uid, meta)}, [body] {
                response x;
                x.body = body;
                return x;
            });
        }
        if (m != "PUT")
            return fail(405, "Method Not Allowed");
        jvalue b;
        if (!read_body(b))
            return fail(400, "Bad JSON.");
        if (what == "synonyms" && (!ts_at(b, "synonyms") || ts_at(b, "synonyms")->k != jvalue::kind::array))
            return fail(400, "Could not find an array of `synonyms`");
        if (what == "overrides" && !ts_at(b, "rule"))
            return fail(400, "Parameter `rule` is required.");
        std::erase_if(defs->members, [&](const auto& kv) { return kv.first == id; });
        defs->members.emplace_back(id, b);
        const std::string body = show(id, b);
        return es_wait(r, {ts_settings(uid, meta)}, [body] {
            response x;
            x.body = body;
            return x;
        });
    }

    // ---- documents ----
    if (what != "documents")
        return fail(404, "Not Found");
    const jvalue meta = ts_meta(*ix);
    if (p.size() == 4 && p[3] == "search" && m == "GET")
    {
        if (auto e = auth("search", uid))
            return *e;
        int status = 200;
        const std::string body = ts_search(uid, params, w, embedded, status, nullptr, nullptr);
        return status == 200 ? out(200, body) : out(status, "{\"message\":" + body + "}");
    }
    const std::string action = params.count("action") ? params.at("action") : "create";
    const auto write_docs = [&](std::vector<jvalue> docs, bool update) {
        std::string list = "[";
        for (size_t i = 0; i < docs.size(); ++i)
        {
            if (i)
                list += ',';
            write_json(list, docs[i]);
        }
        task t;
        t.index_uid = uid;
        t.type = "documentAdditionOrUpdate";
        t.primary_key = "id";
        t.received = docs.size();
        t.body = std::string("json , ") + (update ? "update" : "replace") + (w.master ? " acl" : "") + "\n" + list + "]";
        t.details = "{\"receivedDocuments\":" + std::to_string(docs.size()) + ",\"indexedDocuments\":null}";
        ++m_owner.m_stat_writes;
        enqueue(std::move(t));
        return m_next_task - 1;
    };
    // A document as written: its id given, else made; the key the index keeps it by.
    const auto keyed = [&](jvalue& d) {
        std::string id;
        if (const jvalue* x = ts_at(d, "id"))
            id = text_of(*x);
        if (id.empty())
        {
            id = std::to_string(m_ts_next_doc++);
            jvalue v;
            v.k = jvalue::kind::string;
            v.s = id;
            d.members.emplace_back("id", v);
        }
        for (auto& [k, v] : d.members)
            if (k == "id")
            {
                v.k = jvalue::kind::string;
                v.s = es_key(id);
            }
        return id;
    };
    const auto shown = [&](std::string_view stored) {
        jvalue d;
        if (!json::json_reader(stored, json::json_policy{json::document_depth, true, false, false}).document(d))
            return std::string(stored);
        for (auto& [k, v] : d.members)
            if (k == "id")
                v.s = es_id(v.s);
        std::erase_if(d.members, [](const auto& kv) { return kv.first == "_vectors"; });
        std::string s;
        write_json(s, d);
        return s;
    };
    // A stored document as a reader gets it: its displayedAttributes only, as the Meilisearch API shows it.
    const auto shown_of = [&](const view& v, std::string_view stored) {
        const std::vector<std::string>& d = v.settings->displayed;
        return shown(std::find(d.begin(), d.end(), "*") == d.end() ? retrieved(v, stored, {"*"}) : std::string(stored));
    };
    if (p.size() == 3)
    {
        if (m == "POST")
        {
            if (auto e = auth("documents.add", uid))
                return *e;
            jvalue d;
            if (!read_body(d) || d.k != jvalue::kind::object)
                return fail(400, "Bad JSON.");
            const std::string id = keyed(d);
            const bool had = es_exists(uid, es_key(id));
            if (action == "create" && had)
                return fail(409, "A document with id " + id + " already exists.");
            if (action == "update" && !had)
                return fail(404, "Could not find a document with id: " + id);
            std::string why;
            if (!ts_document(meta, d, action != "update" && action != "emplace", why))
                return fail(400, why);
            const uint64_t t = write_docs({d}, action == "update" || action == "emplace");
            const std::string body = shown([&] {
                std::string s;
                write_json(s, d);
                return s;
            }());
            return es_wait(r, {t}, [body] {
                response x;
                x.status = 201;
                x.body = body;
                return x;
            });
        }
        if (m == "DELETE")
        {
            if (auto e = auth("documents.delete", uid))
                return *e;
            const auto f = params.find("filter_by");
            if (f == params.end())
                return fail(400, "Parameter `filter_by` must be provided.");
            std::string filter, why;
            if (!ts_filter(f->second, filter, why))
                return fail(400, why);
            uint64_t n = 0;
            filter_node fn;
            filter_error fe;
            if (!parse_filter(filter, fn, fe))
                return fail(400, "Could not parse the filter query.");
            for (const auto& v : ix->views())
                n += (v->filtered(fn) & v->live).size();
            task t;
            t.type = "documentDeletion";
            t.index_uid = uid;
            t.body = "filter\n";
            write_json(t.body, [&] {
                jvalue s;
                s.k = jvalue::kind::string;
                s.s = filter;
                return s;
            }());
            t.details = "{\"providedIds\":0,\"deletedDocuments\":null,\"originalFilter\":" + q(filter) + "}";
            enqueue(std::move(t));
            return es_wait(r, {m_next_task - 1}, [n] {
                response x;
                x.body = "{\"num_deleted\":" + std::to_string(n) + "}";
                return x;
            });
        }
        return fail(405, "Method Not Allowed");
    }
    if (p[3] == "import" && m == "POST")
    {
        if (auto e = auth("documents.add", uid))
            return *e;
        std::vector<jvalue> good;
        // The ids this import takes, which a later line of it finds there as Typesense does.
        std::set<std::string> taken;
        std::string lines;
        const bool return_id = params.count("return_id") && params.at("return_id") == "true";
        std::string_view rest = r.body;
        while (!rest.empty())
        {
            const size_t nl = rest.find('\n');
            const std::string_view line = rest.substr(0, nl);
            rest = nl == std::string_view::npos ? std::string_view() : rest.substr(nl + 1);
            if (line.find_first_not_of(" \t\r") == std::string_view::npos)
                continue;
            jvalue d;
            std::string why;
            if (!json::json_reader(line, json::json_policy{json::document_depth, true, false, true}).document(d))
                why = "Bad JSON.";
            std::string id;
            if (why.empty())
            {
                id = keyed(d);
                const bool had = taken.count(id) || es_exists(uid, es_key(id));
                if (action == "create" && had)
                    why = "A document with id " + id + " already exists.";
                else if (action == "update" && !had)
                    why = "Could not find a document with id: " + id;
                else
                    ts_document(meta, d, action != "update" && action != "emplace", why);
            }
            lines += lines.empty() ? "" : "\n";
            if (why.empty())
            {
                lines += "{\"success\":true" + (return_id ? ",\"id\":" + q(id) : std::string()) + "}";
                taken.insert(id);
                good.push_back(std::move(d));
            }
            else
                lines += "{\"success\":false,\"error\":" + q(why) + ",\"document\":" + q(line) + "}";
        }
        std::vector<uint64_t> waits;
        if (!good.empty())
            waits.push_back(write_docs(std::move(good), action == "update" || action == "emplace"));
        return es_wait(r, waits, [lines] {
            response x;
            x.body = lines;
            x.extra = "Content-Type: text/plain; charset=utf-8\r\n";
            return x;
        });
    }
    if (p[3] == "export" && m == "GET")
    {
        if (auto e = auth("documents.get", uid))
            return *e;
        std::string all;
        // Only the documents the asker's `_acl` tokens open, as a search finds them.
        for (const auto& v : ix->views())
            (w.master ? v->live : acl_visible(*v, acl_tokens_of(w))).each([&](uint32_t o) {
                all += (all.empty() ? "" : "\n") + shown_of(*v, v->doc(o).text);
                return true;
            });
        response x;
        x.body = all;
        x.extra = "Content-Type: application/octet-stream\r\n";
        return x;
    }
    // One document by its id.
    const std::string id = p[3];
    const std::string dk = es_key(id);
    const auto v = ix->view_of_key(dk);
    auto o = v->find_key(dk);
    if (m == "GET")
    {
        if (auto e = auth("documents.get", uid))
            return *e;
        // A document the asker's `_acl` tokens do not open is not there for it.
        return o && sees(w, *v, *o) ? out(200, shown_of(*v, v->doc(*o).text))
                                    : fail(404, "Could not find a document with id: " + id);
    }
    if (!o)
        return fail(404, "Could not find a document with id: " + id);
    if (m == "DELETE")
    {
        if (auto e = auth("documents.delete", uid))
            return *e;
        const std::string body = shown_of(*v, v->doc(*o).text);
        return es_wait(r, {es_delete(uid, {dk})}, [body] {
            response x;
            x.body = body;
            return x;
        });
    }
    if (m == "PATCH")
    {
        if (auto e = auth("documents.add", uid))
            return *e;
        jvalue d;
        if (!read_body(d) || d.k != jvalue::kind::object)
            return fail(400, "Bad JSON.");
        std::erase_if(d.members, [](const auto& kv) { return kv.first == "id"; });
        jvalue idv;
        idv.k = jvalue::kind::string;
        idv.s = dk;
        d.members.emplace_back("id", idv);
        std::string why;
        if (!ts_document(meta, d, false, why))
            return fail(400, why);
        std::string body = shown([&] {
            std::string s;
            write_json(s, d);
            return s;
        }());
        return es_wait(r, {write_docs({d}, true)}, [body] {
            response x;
            x.body = body;
            return x;
        });
    }
    return fail(405, "Method Not Allowed");
}

std::string search_run::ts_search(const std::string& uid, std::map<std::string, std::string> sp, const who& w,
                                  const jvalue& embedded, int& status,
                                  std::vector<std::pair<double, std::string>>* union_hits, uint64_t* union_found)
{
    status = 200;
    // Each filter_by apart -- the query's, a scoped key's, an override's -- each read whole and then joined, so no
    // one of them can close another's parenthesis.
    std::vector<std::string> filters;
    if (const auto f = sp.find("filter_by"); f != sp.end() && !f->second.empty())
        filters.push_back(f->second);
    // A scoped key's parameters: its filter_by joins the query's, the rest stand in for the query's.
    for (const auto& [k, v] : embedded.members)
    {
        const std::string val = text_of(v);
        if (k == "filter_by")
        {
            if (!val.empty())
                filters.push_back(val);
        }
        else
            sp[k] = val;
    }
    api_index* ix = find_index(uid);
    if (!ix)
    {
        status = 404;
        return q("Collection not found");
    }
    const int64_t t0 = mono_ns();
    const jvalue meta = ts_meta(*ix);
    std::string text = sp.count("q") ? sp["q"] : std::string();
    if (text == "*")
        text.clear();
    // Curation: the overrides whose rule the query meets pin and hide documents, filter, or take the matched words out.
    std::vector<std::pair<std::string, size_t>> pinned;
    std::vector<std::string> hidden;
    std::vector<const jvalue*> curations;
    if (const jvalue* defs = ts_at(meta, "x-overrides"); defs && defs->k == jvalue::kind::object)
        for (const auto& [id, d] : defs->members)
            curations.push_back(&d);
    if (const jvalue* sets = ts_at(meta, "curation_sets"); sets && sets->k == jvalue::kind::array)
        for (const jvalue& name : sets->items)
            if (const auto it = m_ts_curation_sets.find(text_of(name)); it != m_ts_curation_sets.end())
                for (const jvalue& item : it->second.items)
                    curations.push_back(&item);
    {
        const int64_t now_s = now_ns() / 1'000'000'000;
        for (const jvalue* dp : curations)
        {
            const jvalue& d = *dp;
            const jvalue* rule = ts_at(d, "rule");
            if (!rule)
                continue;
            const std::string rq = ts_at(*rule, "query") ? text_of(*ts_at(*rule, "query")) : std::string();
            const std::string match = ts_at(*rule, "match") ? text_of(*ts_at(*rule, "match")) : "exact";
            std::string lower_q = text, lower_r = rq;
            for (auto* s : {&lower_q, &lower_r})
                for (char& c : *s)
                    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            bool hit = rq.empty() ? false : match == "contains" ? lower_q.find(lower_r) != std::string::npos : lower_q == lower_r;
            if (const jvalue* from = ts_at(d, "effective_from_ts"); from && now_s < std::atoll(text_of(*from).c_str()))
                hit = false;
            if (const jvalue* to = ts_at(d, "effective_to_ts"); to && now_s > std::atoll(text_of(*to).c_str()))
                hit = false;
            if (!hit)
                continue;
            if (const jvalue* inc = ts_at(d, "includes"); inc && inc->k == jvalue::kind::array)
                for (const jvalue& x : inc->items)
                    if (const jvalue* idv = ts_at(x, "id"))
                        pinned.push_back({text_of(*idv), ts_at(x, "position") ? static_cast<size_t>(std::atol(text_of(*ts_at(x, "position")).c_str())) : 1});
            if (const jvalue* exc = ts_at(d, "excludes"); exc && exc->k == jvalue::kind::array)
                for (const jvalue& x : exc->items)
                    if (const jvalue* idv = ts_at(x, "id"))
                        hidden.push_back(text_of(*idv));
            if (const jvalue* f = ts_at(d, "filter_by"); f && !text_of(*f).empty())
                filters.push_back(text_of(*f));
            if (const jvalue* rm = ts_at(d, "remove_matched_tokens"); rm && rm->k == jvalue::kind::boolean && rm->b)
            {
                const size_t at = lower_q.find(lower_r);
                if (at != std::string::npos)
                    text.erase(at, rq.size());
            }
            // The first rule met ends the curation unless it says to go on (stop_processing, true by default).
            if (const jvalue* stop = ts_at(d, "stop_processing"); !stop || stop->k != jvalue::kind::boolean || stop->b)
                break;
        }
    }
    // The Meilisearch query it is.
    jvalue mq;
    mq.k = jvalue::kind::object;
    const auto str = [](std::string s) {
        jvalue v;
        v.k = jvalue::kind::string;
        v.s = std::move(s);
        return v;
    };
    const auto num = [](uint64_t n) {
        jvalue v;
        v.k = jvalue::kind::number;
        v.s = std::to_string(n);
        return v;
    };
    const auto list = [&](const std::vector<std::string>& xs) {
        jvalue a;
        a.k = jvalue::kind::array;
        for (const auto& x : xs)
            a.items.push_back(str(x));
        return a;
    };
    mq.members.emplace_back("q", str(text));
    const std::vector<std::string> query_by = sp.count("query_by") ? split(sp["query_by"], ',') : std::vector<std::string>{};
    if (!query_by.empty())
    {
        mq.members.emplace_back("attributesToSearchOn", list(query_by));
        mq.members.emplace_back("attributesToHighlight", list(query_by));
        mq.members.emplace_back("highlightPreTag", str("<mark>"));
        mq.members.emplace_back("highlightPostTag", str("</mark>"));
    }
    std::string meili_filter, why;
    for (const std::string& f : filters)
    {
        std::string one;
        if (!ts_filter(f, one, why))
        {
            status = 400;
            return q(why);
        }
        meili_filter += (meili_filter.empty() ? "(" : " AND (") + one + ")";
    }
    for (const std::string& h : hidden)
        meili_filter += (meili_filter.empty() ? "" : " AND ") + std::string("id != \"") + es_key(h) + "\"";
    if (!meili_filter.empty())
        mq.members.emplace_back("filter", str(meili_filter));
    std::vector<std::string> sorts;
    for (const std::string& s : split(sp.count("sort_by") ? sp["sort_by"] : std::string(), ','))
        if (!s.starts_with("_text_match"))
            sorts.push_back(s);
    // No sort_by: Typesense's own, the text match and then default_sorting_field descending.
    if (sorts.empty() && !sp.count("sort_by"))
        if (const jvalue* dsf = ts_at(meta, "default_sorting_field"); dsf && !text_of(*dsf).empty())
            sorts.push_back(text_of(*dsf) + ":desc");
    if (!sorts.empty())
        mq.members.emplace_back("sort", list(sorts));
    const std::vector<std::string> facet_by = sp.count("facet_by") ? split(sp["facet_by"], ',') : std::vector<std::string>{};
    if (!facet_by.empty())
        mq.members.emplace_back("facets", list(facet_by));
    const uint64_t page = std::max<uint64_t>(1, sp.count("page") ? std::strtoull(sp["page"].c_str(), nullptr, 10) : 1);
    const uint64_t per_page = std::min<uint64_t>(250, sp.count("per_page") ? std::strtoull(sp["per_page"].c_str(), nullptr, 10) : 10);
    const std::string group_by = sp.count("group_by") ? sp["group_by"] : std::string();
    const uint64_t group_limit = sp.count("group_limit") ? std::strtoull(sp["group_limit"].c_str(), nullptr, 10) : 3;
    if (group_by.empty())
    {
        mq.members.emplace_back("page", num(page));
        mq.members.emplace_back("hitsPerPage", num(per_page));
    }
    else
    {
        mq.members.emplace_back("offset", num(0));
        mq.members.emplace_back("limit", num(std::min<uint64_t>(1000, page * per_page * group_limit * 4)));
    }
    mq.members.emplace_back("showRankingScore", [] {
        jvalue b;
        b.k = jvalue::kind::boolean;
        b.b = true;
        return b;
    }());
    if (sp.count("include_fields"))
        mq.members.emplace_back("attributesToRetrieve", list(split(sp["include_fields"], ',')));
    // Typesense's stages, run as one search: every word without typos; typos only while fewer than
    // typo_tokens_threshold are found; words dropped (from the right, or the left for left_to_right) only while fewer
    // than drop_tokens_threshold.
    const auto param = [&](const char* k, uint64_t dflt) {
        return sp.count(k) && !sp[k].empty() ? std::strtoull(sp[k].c_str(), nullptr, 10) : dflt;
    };
    if (!text.empty())
    {
        uint64_t num_typos = 0;
        for (const std::string& t : split(sp.count("num_typos") ? sp["num_typos"] : std::string("2"), ','))
            num_typos = std::max<uint64_t>(num_typos, std::strtoull(t.c_str(), nullptr, 10));
        jvalue typos, stages;
        typos.k = stages.k = jvalue::kind::object;
        typos.members.emplace_back("max", num(std::min<uint64_t>(num_typos, 2)));
        typos.members.emplace_back("oneTypo", num(param("min_len_1typo", 4)));
        typos.members.emplace_back("twoTypos", num(param("min_len_2typo", 7)));
        stages.members.emplace_back("typos", num(param("typo_tokens_threshold", 1)));
        stages.members.emplace_back("drops", num(param("drop_tokens_threshold", 1)));
        mq.members.emplace_back("x-socketley-typos", std::move(typos));
        mq.members.emplace_back("x-socketley-stages", std::move(stages));
        if (sp.count("drop_tokens_mode") && sp["drop_tokens_mode"] == "left_to_right")
            mq.members.emplace_back("x-socketley-dropFirst", [] {
                jvalue b;
                b.k = jvalue::kind::boolean;
                b.b = true;
                return b;
            }());
    }
    std::string body;
    search_result res;
    api_error err;
    if (!one_search(mq, w, uid, false, body, res, err))
    {
        status = err.status;
        return q(err.message);
    }
    jvalue mr;
    json::json_reader(body + "}", json::json_policy{64, true, false, false}).document(mr);
    const std::vector<std::string> exclude = sp.count("exclude_fields") ? split(sp["exclude_fields"], ',') : std::vector<std::string>{};
    const size_t snippet_threshold = param("snippet_threshold", 30), affix = param("highlight_affix_num_tokens", 4);
    // Each Meilisearch hit as Typesense's: the document, its highlights, its text_match.
    const auto ts_hit = [&](const jvalue& h) {
        jvalue doc;
        doc.k = jvalue::kind::object;
        const jvalue* formatted = ts_at(h, "_formatted");
        double score = 0;
        for (const auto& [k, v] : h.members)
        {
            if (k == "_formatted" || k == "_rankingScore" || k == "_vectors")
            {
                if (k == "_rankingScore")
                    score = std::strtod(v.s.c_str(), nullptr);
                continue;
            }
            if (std::find(exclude.begin(), exclude.end(), k) != exclude.end())
                continue;
            jvalue x = v;
            if (k == "id")
                x.s = es_id(x.s);
            doc.members.emplace_back(k, x);
        }
        std::string hl = "{", hls = "[";
        if (formatted)
            for (const std::string& f : query_by)
                if (const jvalue* fv = ts_at(*formatted, f); fv && fv->k == jvalue::kind::string)
                {
                    const auto tokens = marked_tokens(fv->s);
                    if (tokens.empty())
                        continue;
                    std::string mt = "[";
                    for (size_t i = 0; i < tokens.size(); ++i)
                        mt += (i ? "," : "") + q(tokens[i]);
                    mt += "]";
                    const std::string snip = snippet_of(fv->s, snippet_threshold, affix);
                    hl += (hl.size() > 1 ? "," : "") + q(f) + ":{\"matched_tokens\":" + mt + ",\"snippet\":" + q(snip) + "}";
                    hls += (hls.size() > 1 ? "," : "") + std::string("{\"field\":") + q(f) + ",\"matched_tokens\":" + mt +
                           ",\"snippet\":" + q(snip) + "}";
                }
        std::string d;
        write_json(d, doc);
        const uint64_t tm = static_cast<uint64_t>(score * 1e18);
        return std::make_pair(score, "{\"document\":" + d + ",\"highlight\":" + hl + "},\"highlights\":" + hls +
                                         "],\"text_match\":" + std::to_string(tm) + ",\"text_match_info\":{\"score\":" +
                                         q(std::to_string(tm)) + "}}");
    };
    std::vector<std::pair<double, std::string>> hits;
    std::vector<std::string> hit_ids;
    if (const jvalue* hs = ts_at(mr, "hits"); hs && hs->k == jvalue::kind::array)
        for (const jvalue& h : hs->items)
        {
            hits.push_back(ts_hit(h));
            hit_ids.push_back(ts_at(h, "id") ? es_id(text_of(*ts_at(h, "id"))) : std::string());
        }
    // Pinned documents at their places on the first page, each once.
    if (page == 1 && !pinned.empty())
    {
        std::sort(pinned.begin(), pinned.end(), [](const auto& a, const auto& b) { return a.second < b.second; });
        for (const auto& [id, pos] : pinned)
        {
            const std::string dk = es_key(id);
            const auto v = ix->view_of_key(dk);
            const auto o = v->find_key(dk);
            if (!o)
                continue;
            if (const auto had = std::find(hit_ids.begin(), hit_ids.end(), id); had != hit_ids.end())
            {
                hits.erase(hits.begin() + (had - hit_ids.begin()));
                hit_ids.erase(had);
            }
            jvalue d;
            json::json_reader(v->doc(*o).text, json::json_policy{json::document_depth, true, false, false}).document(d);
            const size_t at = std::min(hits.size(), pos ? pos - 1 : 0);
            hits.insert(hits.begin() + static_cast<ptrdiff_t>(at), ts_hit(d));
            hit_ids.insert(hit_ids.begin() + static_cast<ptrdiff_t>(at), id);
        }
        if (group_by.empty() && hits.size() > per_page)
            hits.resize(per_page);
    }
    uint64_t found = 0;
    for (const char* k : {"totalHits", "estimatedTotalHits"})
        if (const jvalue* x = ts_at(mr, k))
            found = std::strtoull(x->s.c_str(), nullptr, 10);
    found += pinned.size();
    std::string facets;
    if (const jvalue* fd = ts_at(mr, "facetDistribution"); fd && fd->k == jvalue::kind::object)
        for (const auto& [field, counts] : fd->members)
        {
            std::string c;
            for (const auto& [value, n] : counts.members)
                c += (c.empty() ? "" : ",") + std::string("{\"count\":") + n.s + ",\"highlighted\":" + q(value) + ",\"value\":" + q(value) + "}";
            std::string stats = "{}";
            if (const jvalue* fs = ts_at(mr, "facetStats"))
                if (const jvalue* one = ts_at(*fs, field))
                    stats = "{\"min\":" + (ts_at(*one, "min") ? ts_at(*one, "min")->s : "0") + ",\"max\":" +
                            (ts_at(*one, "max") ? ts_at(*one, "max")->s : "0") + "}";
            facets += (facets.empty() ? "" : ",") + std::string("{\"field_name\":") + q(field) + ",\"counts\":[" + c +
                      "],\"sampled\":false,\"stats\":" + stats + "}";
        }
    const uint64_t took = static_cast<uint64_t>((mono_ns() - t0) / 1'000'000);
    std::string head = "{\"facet_counts\":[" + facets + "],\"out_of\":" + std::to_string(ix->documents()) +
                       ",\"page\":" + std::to_string(page) + ",\"request_params\":{\"collection_name\":" + q(uid) +
                       ",\"per_page\":" + std::to_string(per_page) + ",\"q\":" + q(sp.count("q") ? sp["q"] : "") +
                       "},\"search_cutoff\":false,\"search_time_ms\":" + std::to_string(took);
    if (union_hits)
    {
        for (auto& h : hits)
            union_hits->push_back(std::move(h));
        if (union_found)
            *union_found += found;
    }
    if (!group_by.empty())
    {
        // Grouped: the hits by the value of the field, group_limit each, the groups paged.
        std::vector<std::pair<std::string, std::vector<std::string>>> groups;
        if (const jvalue* hs = ts_at(mr, "hits"); hs && hs->k == jvalue::kind::array)
            for (size_t i = 0; i < hs->items.size() && i < hits.size(); ++i)
            {
                const jvalue* g = ts_at(hs->items[i], group_by);
                const std::string key = g ? (g->k == jvalue::kind::string ? q(g->s) : g->s) : "null";
                auto it = std::find_if(groups.begin(), groups.end(), [&](const auto& x) { return x.first == key; });
                if (it == groups.end())
                {
                    groups.push_back({key, {}});
                    it = groups.end() - 1;
                }
                if (it->second.size() < group_limit)
                    it->second.push_back(hits[i].second);
            }
        std::string gs;
        for (size_t i = (page - 1) * per_page; i < groups.size() && i < page * per_page; ++i)
        {
            std::string hs;
            for (size_t k = 0; k < groups[i].second.size(); ++k)
                hs += (k ? "," : "") + groups[i].second[k];
            gs += (gs.empty() ? "" : ",") + std::string("{\"found\":") + std::to_string(groups[i].second.size()) +
                  ",\"group_key\":[" + groups[i].first + "],\"hits\":[" + hs + "]}";
        }
        return head + ",\"found\":" + std::to_string(groups.size()) + ",\"found_docs\":" + std::to_string(found) +
               ",\"grouped_hits\":[" + gs + "],\"hits\":[]}";
    }
    std::string hs;
    for (size_t i = 0; i < hits.size(); ++i)
        hs += (i ? "," : "") + hits[i].second;
    return head + ",\"found\":" + std::to_string(found) + ",\"hits\":[" + hs + "]}";
}

}   // namespace socketley::search
