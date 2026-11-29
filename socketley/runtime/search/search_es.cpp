// The Elasticsearch subset (plan 7.2) on the runtime's port: a client of ES 7, 8 or 9 finds a cluster of one node,
// indexes, documents, bulk writes, searches with the Query DSL and aggregations, counts, msearch, scroll and point in
// time.  An ES index is one of the runtime's, its documents keyed by `_id`; writes are tasks, and `refresh` waits for
// them.
#include "search_run.h"

#include <sys/resource.h>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <functional>
#include <set>
#include <tuple>

#include "../../shared/crypto/enrollment.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/net/peer_address.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/search/dates.h"
#include "../../shared/search/geo.h"
#include "../../shared/search/stem.h"
#include "../../shared/util/version.h"
#include "search_es.h"
#include "search_instance.h"
#include "search_json.h"

namespace socketley::search
{

namespace
{

using json::jvalue;

const jvalue* es_at(const jvalue& o, std::string_view k)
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

int64_t wall_ms()
{
    return now_ns() / 1'000'000;
}

// A query string's parameters, decoded.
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

std::string shards_json(size_t n = 1)
{
    return "{\"total\":" + std::to_string(n) + ",\"successful\":" + std::to_string(n) + ",\"skipped\":0,\"failed\":0}";
}

std::string base64_decode(std::string_view in)
{
    static constexpr std::string_view chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    uint32_t acc = 0;
    int bits = 0;
    for (const char c : in)
    {
        if (c == '=')
            break;
        const size_t v = chars.find(c == '-' ? '+' : c == '_' ? '/' : c);
        if (v == std::string_view::npos)
            continue;
        acc = acc << 6 | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            out += static_cast<char>((acc >> bits) & 0xff);
        }
    }
    return out;
}

// `_source` as asked: false, a pattern or list of them, or includes and excludes.
struct source_filter
{
    bool none{false};
    std::vector<std::string> includes, excludes;
};

void read_source_filter(const jvalue* v, const std::map<std::string, std::string>& params, source_filter& f)
{
    const auto split = [](const std::string& s, std::vector<std::string>& into) {
        size_t at = 0;
        while (at <= s.size())
        {
            const size_t c = s.find(',', at);
            const std::string x = s.substr(at, c == std::string::npos ? std::string::npos : c - at);
            if (!x.empty())
                into.push_back(x);
            if (c == std::string::npos)
                break;
            at = c + 1;
        }
    };
    if (const auto it = params.find("_source"); it != params.end())
    {
        if (it->second == "false")
            f.none = true;
        else if (it->second != "true")
            split(it->second, f.includes);
    }
    if (const auto it = params.find("_source_includes"); it != params.end())
        split(it->second, f.includes);
    if (const auto it = params.find("_source_excludes"); it != params.end())
        split(it->second, f.excludes);
    if (!v)
        return;
    if (v->k == jvalue::kind::boolean)
        f.none = !v->b;
    else if (v->k == jvalue::kind::string)
        f.includes.push_back(v->s);
    else if (v->k == jvalue::kind::array)
        for (const jvalue& x : v->items)
            f.includes.push_back(text_of(x));
    else if (v->k == jvalue::kind::object)
    {
        for (const char* side : {"includes", "include", "excludes", "exclude"})
            if (const jvalue* l = es_at(*v, side))
            {
                auto& into = std::string_view(side).starts_with("in") ? f.includes : f.excludes;
                if (l->k == jvalue::kind::array)
                    for (const jvalue& x : l->items)
                        into.push_back(text_of(x));
                else
                    into.push_back(text_of(*l));
            }
    }
}

bool matches_any(const std::vector<std::string>& pats, const std::string& path)
{
    for (const std::string& p : pats)
        if (pattern_matches(p, path))
            return true;
    return false;
}

void filter_object(jvalue& o, const std::string& at, const source_filter& f)
{
    std::vector<std::pair<std::string, jvalue>> kept;
    for (auto& [name, v] : o.members)
    {
        const std::string path = at.empty() ? name : at + "." + name;
        if (matches_any(f.excludes, path))
            continue;
        if (f.includes.empty() || matches_any(f.includes, path))
        {
            if (v.k == jvalue::kind::object && !f.excludes.empty())
            {
                source_filter only_ex;
                only_ex.excludes = f.excludes;
                filter_object(v, path, only_ex);
            }
            kept.emplace_back(name, std::move(v));
            continue;
        }
        if (v.k == jvalue::kind::object)
        {
            bool deeper = false;
            for (const std::string& p : f.includes)
                deeper = deeper || p.starts_with(path + ".");
            if (deeper)
            {
                filter_object(v, path, f);
                if (!v.members.empty())
                    kept.emplace_back(name, std::move(v));
            }
        }
    }
    o.members = std::move(kept);
}

// A stored document as an ES client gets its source: its displayedAttributes only, as the Meilisearch API shows it,
// less the runtime's own fields and `_id`, then `_source` filtering; `id` is its `_id`, or its primary key where it
// was written without.
std::string source_of(const view& v, std::string_view stored, const source_filter& f, std::string* id)
{
    jvalue d;
    const std::vector<std::string>& shown = v.settings->displayed;
    const std::string cut = std::find(shown.begin(), shown.end(), "*") == shown.end() ? retrieved(v, stored, {"*"}) : std::string();
    if (!json::json_reader(cut.empty() ? stored : std::string_view(cut), json::json_policy{json::document_depth, true, false, false}).document(d))
        return std::string(stored);
    if (id && v.primary_key)
        if (const jvalue* k = value_at(d, *v.primary_key))
            *id = es_id(text_of(*k));
    std::erase_if(d.members, [&](const auto& m) {
        if (m.first == "_es_v" || m.first == "_es_s")
            return true;
        if (m.first != "_id")
            return false;
        if (id)
            *id = es_id(text_of(m.second));
        return true;
    });
    if (!f.includes.empty() || !f.excludes.empty())
        filter_object(d, "", f);
    std::string out;
    write_json(out, d);
    return out;
}

// The ES type of each field of a mapping, multi-fields as `field.sub`.
void flatten_mapping(const jvalue& props, const std::string& at, std::map<std::string, std::string>& out)
{
    if (props.k != jvalue::kind::object)
        return;
    for (const auto& [name, spec] : props.members)
    {
        const std::string path = at.empty() ? name : at + "." + name;
        if (const jvalue* t = es_at(spec, "type"))
            out[path] = text_of(*t);
        else if (es_at(spec, "properties"))
            out[path] = "object";
        if (const jvalue* sub = es_at(spec, "properties"))
            flatten_mapping(*sub, path, out);
        if (const jvalue* fields = es_at(spec, "fields"); fields && fields->k == jvalue::kind::object)
            for (const auto& [sname, sspec] : fields->members)
                if (const jvalue* t = es_at(sspec, "type"))
                    out[path + "." + sname] = text_of(*t);
    }
}

// A mapping as ES writes one back for fields the index learnt by itself: strings as text with a keyword beside, whole
// numbers long, others float, booleans, ISO dates date, objects their properties.
void dynamic_mapping(const jvalue& doc, jvalue& props)
{
    props.k = jvalue::kind::object;
    for (const auto& [name, v] : doc.members)
    {
        if (name == "_id" || name == "_vectors" || name == "_es_v" || name == "_es_s")
            continue;
        bool known = false;
        for (const auto& m : props.members)
            known = known || m.first == name;
        if (known)
            continue;
        jvalue spec;
        spec.k = jvalue::kind::object;
        const auto type = [&](std::string_view t) {
            jvalue s;
            s.k = jvalue::kind::string;
            s.s = std::string(t);
            spec.members.emplace_back("type", s);
        };
        int64_t ms = 0;
        const jvalue* x = &v;
        if (x->k == jvalue::kind::array && !x->items.empty())
            x = &x->items.front();
        switch (x->k)
        {
        case jvalue::kind::string:
            if (x->s.size() >= 10 && x->s[4] == '-' && parse_iso_date(x->s, ms))
                type("date");
            else
            {
                type("text");
                jvalue kw;
                kw.k = jvalue::kind::object;
                jvalue t;
                t.k = jvalue::kind::string;
                t.s = "keyword";
                kw.members.emplace_back("type", t);
                jvalue above;
                above.k = jvalue::kind::number;
                above.s = "256";
                kw.members.emplace_back("ignore_above", above);
                jvalue fields;
                fields.k = jvalue::kind::object;
                fields.members.emplace_back("keyword", kw);
                spec.members.emplace_back("fields", fields);
            }
            break;
        case jvalue::kind::number:
            type(x->s.find_first_of(".eE") == std::string::npos ? "long" : "float");
            break;
        case jvalue::kind::boolean: type("boolean"); break;
        case jvalue::kind::object:
        {
            jvalue sub;
            dynamic_mapping(*x, sub);
            spec.members.emplace_back("properties", sub);
            break;
        }
        default: continue;
        }
        props.members.emplace_back(name, spec);
    }
}

std::string number_value(double d)
{
    if (std::floor(d) == d && std::fabs(d) < 9e15)
        return std::to_string(static_cast<int64_t>(d));
    return java_double(d);
}

}   // namespace

// ---- the ES side of the runtime ----

std::map<std::string, std::string> search_run::es_types(const api_index& ix) const
{
    std::map<std::string, std::string> out;
    jvalue s;
    if (!json::json_reader(ix.settings_json, json::json_policy{64, true, false, false}).document(s))
        return out;
    if (const jvalue* m = value_at(s, "x-socketley-mapping"))
        if (const jvalue* props = es_at(*m, "properties"))
            flatten_mapping(*props, "", out);
    return out;
}

std::string search_run::es_mapping(const api_index& ix) const
{
    jvalue s;
    if (json::json_reader(ix.settings_json, json::json_policy{64, true, false, false}).document(s))
        if (const jvalue* m = value_at(s, "x-socketley-mapping"); m && m->k == jvalue::kind::object)
        {
            std::string out;
            write_json(out, *m);
            return out;
        }
    // No mapping given: the fields the documents hold, as ES's dynamic mapping would type them.
    jvalue props;
    props.k = jvalue::kind::object;
    size_t seen = 0;
    for (const auto& v : ix.views())
        v->live.each([&](uint32_t o) {
            jvalue d;
            if (json::json_reader(v->doc(o).text, json::json_policy{json::document_depth, true, false, false}).document(d))
                dynamic_mapping(d, props);
            return ++seen < 200;
        });
    std::string out = "{\"properties\":";
    write_json(out, props);
    return out + "}";
}

std::vector<api_index*> search_run::es_targets(std::string_view names, es_error& err, bool must_exist)
{
    std::vector<api_index*> out;
    const auto add = [&](api_index* ix) {
        if (std::find(out.begin(), out.end(), ix) == out.end())
            out.push_back(ix);
    };
    size_t at = 0;
    while (at <= names.size())
    {
        const size_t comma = std::min(names.find(',', at), names.size());
        std::string one(names.substr(at, comma - at));
        at = comma + 1;
        if (one.empty())
        {
            if (comma >= names.size())
                break;
            continue;
        }
        bool exclude = false;
        if (one.starts_with('-'))
        {
            exclude = true;
            one.erase(0, 1);
        }
        if (one == "_all" || one == "*")
            one = "*";
        std::vector<api_index*> found;
        if (one.find('*') != std::string::npos)
        {
            for (auto& [uid, ix] : m_indexes)
                if (pattern_matches(one, uid))
                    found.push_back(ix.get());
        }
        else if (api_index* ix = find_index(one))
            found.push_back(ix);
        else if (const auto al = m_es_aliases.find(one); al != m_es_aliases.end())
        {
            for (const std::string& name : al->second)
                if (api_index* ix = find_index(name))
                    found.push_back(ix);
        }
        else if (must_exist)
        {
            err.status = 404;
            err.type = "index_not_found_exception";
            err.reason = "no such index [" + one + "]";
            return {};
        }
        for (api_index* ix : found)
        {
            if (exclude)
                std::erase(out, ix);
            else
                add(ix);
        }
        if (comma >= names.size())
            break;
    }
    return out;
}

search_run::response search_run::es_out(const request& r, int status, std::string body) const
{
    response out;
    out.status = status;
    out.body = r.method == "HEAD" ? std::string() : std::move(body);
    out.extra = "X-Elastic-Product: Elasticsearch\r\n";
    // A client that asked for a compatible media type is answered in it.
    const std::string_view a = r.accept;
    if (a.find("application/vnd.elasticsearch+json") != std::string_view::npos)
    {
        size_t at = a.find("compatible-with=");
        std::string version = at == std::string_view::npos ? "8" : std::string(a.substr(at + 16, 1));
        out.extra += "Content-Type: application/vnd.elasticsearch+json;compatible-with=" + version + "\r\n";
    }
    return out;
}

search_run::response search_run::es_fail(const request& r, const es_error& e) const
{
    return es_out(r, e.status, e.json());
}

search_run::response search_run::es_wait(const request& r, std::vector<uint64_t> tasks, std::function<response()> make)
{
    std::erase_if(tasks, [&](uint64_t u) {
        const auto it = m_task_by_uid.find(u);
        return it == m_task_by_uid.end() || it->second->status == "succeeded" || it->second->status == "failed" ||
               it->second->status == "canceled";
    });
    if (tasks.empty() || !m_serving)
        return make();
    auto c = m_serving;
    auto left = std::make_shared<size_t>(tasks.size());
    const std::string origin = r.origin;
    request counted;
    counted.method = r.method;
    counted.parts = r.parts;
    const int64_t started = mono_ns();
    for (const uint64_t u : tasks)
        m_task_hooks[u].push_back([this, c, left, make, origin, counted, started](const task&) {
            if (--*left)
                return;
            c->waiting = false;
            if (c->dead)
                return;
            const response out = make();
            count_request(counted, "elasticsearch", out.status, started);
            answer(c, out, origin);
            m_http.resume(c);
        });
    response out;
    out.deferred = true;
    return out;
}

bool search_run::es_ended(const std::vector<uint64_t>& tasks) const
{
    return std::all_of(tasks.begin(), tasks.end(), [&](uint64_t u) {
        const auto it = m_task_by_uid.find(u);
        return it == m_task_by_uid.end() || it->second->status == "succeeded" || it->second->status == "failed" ||
               it->second->status == "canceled";
    });
}

search_run::response search_run::es_settle(const request& r, std::vector<uint64_t> waits, bool merge,
                                           const std::map<std::string, std::string>& params)
{
    if (const auto it = params.find("wait_for_completion"); merge && it != params.end() && it->second == "false")
    {
        // The task is kept until it is asked for once done, at most 1,000 of them.
        if (m_es_merges.size() >= 1000)
            m_es_merges.erase(m_es_merges.begin());
        const uint64_t id = m_es_merge_next++;
        m_es_merges[id] = std::move(waits);
        return es_out(r, 200, "{\"task\":" + q(m_es_cluster_uuid.substr(0, 22) + ":" + std::to_string(id)) + "}");
    }
    return es_wait(r, waits, [this, r] { return es_out(r, 200, "{\"_shards\":" + shards_json() + "}"); });
}

std::vector<uint64_t> search_run::es_pending(const std::string& uid) const
{
    std::vector<uint64_t> out;
    for (size_t at = m_tasks.size(); at > open_from(); --at)
        if (const task& t = *m_tasks[at - 1]; t.index_uid == uid && (t.status == "enqueued" || t.status == "processing"))
        {
            out.push_back(t.uid);
            break;
        }
    return out;
}

uint64_t search_run::es_write(const std::string& uid, std::string docs_json, size_t count, bool update, const who& w)
{
    task t;
    t.index_uid = uid;
    t.type = "documentAdditionOrUpdate";
    t.primary_key = "_id";
    t.received = count;
    t.body = std::string("json , ") + (update ? "update" : "replace") + (w.master ? " acl" : "") + "\n" + docs_json;
    t.details = "{\"receivedDocuments\":" + std::to_string(count) + ",\"indexedDocuments\":null}";
    ++m_owner.m_stat_writes;
    enqueue(std::move(t));
    return m_next_task - 1;
}

uint64_t search_run::es_delete(const std::string& uid, const std::vector<std::string>& keys)
{
    task t;
    t.index_uid = uid;
    t.type = "documentDeletion";
    std::string ids = "[";
    for (size_t i = 0; i < keys.size(); ++i)
        ids += (i ? "," : "") + q(keys[i]);
    t.body = "ids\n" + ids + "]";
    t.received = keys.size();
    t.details = "{\"providedIds\":" + std::to_string(keys.size()) + ",\"deletedDocuments\":null,\"originalFilter\":null}";
    enqueue(std::move(t));
    return m_next_task - 1;
}

void search_run::es_note(const std::string& uid, const std::string& key, const es_doc_state& st, uint64_t task)
{
    m_es_unpublished[uid][key] = es_unpublished{st, task};
    m_es_task_keys[task].emplace_back(uid, key);
}

void search_run::es_published(uint64_t task)
{
    const auto it = m_es_task_keys.find(task);
    if (it == m_es_task_keys.end())
        return;
    for (const auto& [uid, key] : it->second)
        if (const auto ix = m_es_unpublished.find(uid); ix != m_es_unpublished.end())
        {
            // A later write of the key keeps its own note.
            if (const auto k = ix->second.find(key); k != ix->second.end() && k->second.task == task)
                ix->second.erase(k);
            if (ix->second.empty())
                m_es_unpublished.erase(ix);
        }
    m_es_task_keys.erase(it);
}

namespace
{

// The version and sequence number es_stamp() put last into a document, read off the end of its text as the index wrote
// it (...,"_es_v":3,"_es_s":41}) without reading the document; false for a text that does not end so.
bool es_stamp_of(std::string_view text, int64_t& version, int64_t& seq)
{
    static constexpr std::string_view seq_key = ",\"_es_s\":", version_key = "\"_es_v\":";
    const auto digits_before = [&](size_t end) {
        size_t at = end;
        while (at > 0 && text[at - 1] >= '0' && text[at - 1] <= '9')
            --at;
        return at;
    };
    if (text.size() < 2 || text.back() != '}')
        return false;
    const size_t seq_end = text.size() - 1, seq_at = digits_before(seq_end);
    if (seq_at == seq_end || seq_at < seq_key.size() || text.substr(seq_at - seq_key.size(), seq_key.size()) != seq_key)
        return false;
    const size_t version_end = seq_at - seq_key.size(), version_at = digits_before(version_end);
    if (version_at == version_end || version_at <= version_key.size() ||
        text.substr(version_at - version_key.size(), version_key.size()) != version_key)
        return false;
    const char before = text[version_at - version_key.size() - 1];
    if (before != ',' && before != '{')
        return false;
    return std::from_chars(text.data() + version_at, text.data() + version_end, version).ec == std::errc{} &&
           std::from_chars(text.data() + seq_at, text.data() + seq_end, seq).ec == std::errc{};
}

}   // namespace

search_run::es_doc_state search_run::es_state(const std::string& uid, const std::string& key) const
{
    if (const auto ix = m_es_unpublished.find(uid); ix != m_es_unpublished.end())
        if (const auto k = ix->second.find(key); k != ix->second.end())
            return k->second.st;
    es_doc_state st;
    const api_index* ix = find_index(uid);
    if (!ix)
        return st;
    const auto v = ix->view_of_key(key);
    const auto o = v ? v->find_key(key) : std::nullopt;
    if (!o)
        return st;
    st.exists = true;
    // A document the ES API wrote ends in its stamp: a bulk of updates reads that, not each document's tree.
    const doc_text held = v->doc(*o);
    if (es_stamp_of(held.text, st.version, st.seq))
        return st;
    jvalue d;
    if (json::json_reader(held.text, json::json_policy{json::document_depth, true, false, false}).document(d))
    {
        if (const jvalue* x = es_at(d, "_es_v"))
            st.version = std::atoll(text_of(*x).c_str());
        if (const jvalue* x = es_at(d, "_es_s"))
            st.seq = std::atoll(text_of(*x).c_str());
    }
    return st;
}

void search_run::es_stamp(json::jvalue& doc, const std::string& key, int64_t version, int64_t seq)
{
    std::erase_if(doc.members, [](const auto& kv) { return kv.first == "_id" || kv.first == "_es_v" || kv.first == "_es_s"; });
    jvalue idv;
    idv.k = jvalue::kind::string;
    idv.s = key;
    doc.members.emplace_back("_id", idv);
    jvalue v;
    v.k = jvalue::kind::number;
    v.s = std::to_string(version);
    doc.members.emplace_back("_es_v", v);
    jvalue sq;
    sq.k = jvalue::kind::number;
    sq.s = std::to_string(seq);
    doc.members.emplace_back("_es_s", sq);
}

int64_t search_run::es_next_seq()
{
    // Rising across restarts too: a sequence number is never below the clock's microseconds.
    m_es_seq = std::max<int64_t>(m_es_seq + 1, wall_ms() * 1000);
    return m_es_seq;
}

std::optional<std::string> search_run::es_conflict(const es_doc_state& st, const std::string& id,
                                                   const std::map<std::string, std::string>& params,
                                                   const json::jvalue* meta, int64_t& version) const
{
    // if_seq_no and if_primary_term name the write the client read; version and version_type=external one it keeps.
    const auto param = [&](const char* k) -> std::optional<std::string> {
        if (meta)
            if (const jvalue* x = es_at(*meta, k))
                return text_of(*x);
        if (const auto it = params.find(k); it != params.end())
            return it->second;
        return std::nullopt;
    };
    if (const auto s = param("if_seq_no"))
    {
        const int64_t want = std::atoll(s->c_str());
        if (!st.exists || st.seq != want)
            return "[" + id + "]: version conflict, required seqNo [" + *s + "], primary term [1]. " +
                   (st.exists ? "current document has seqNo [" + std::to_string(st.seq) + "] and primary term [1]"
                              : std::string("but no document was found"));
    }
    version = st.exists ? st.version + 1 : 1;
    const auto type = param("version_type");
    if (const auto v = param("version"); v && type && (*type == "external" || *type == "external_gte"))
    {
        const int64_t given = std::atoll(v->c_str());
        if (st.exists && (*type == "external" ? given <= st.version : given < st.version))
            return "[" + id + "]: version conflict, current version [" + std::to_string(st.version) +
                   "] is higher or equal to the one provided [" + *v + "]";
        version = given;
    }
    return std::nullopt;
}

bool search_run::es_exists(const std::string& uid, const std::string& key) const
{
    const api_index* ix = find_index(uid);
    if (!ix)
        return false;
    const auto v = ix->view_of_key(key);
    return v && v->find_key(key).has_value();
}

// The dictionary an index's analysis asks for by its tokenizer or analyzer: kuromoji (Japanese), nori (Korean) or
// smartcn (Chinese), a file of that name in the dictionaries directory; empty for none.
static std::string es_segmentation(const jvalue* settings)
{
    const jvalue* idx = settings ? es_at(*settings, "index") : nullptr;
    const jvalue* analysis = settings ? es_at(idx ? *idx : *settings, "analysis") : nullptr;
    if (!analysis)
        return {};
    for (const char* group : {"analyzer", "tokenizer"})
        if (const jvalue* g = es_at(*analysis, group); g && g->k == jvalue::kind::object)
            for (const auto& [name, spec] : g->members)
                for (const char* key : {"type", "tokenizer"})
                    if (const jvalue* t = es_at(spec, key))
                        for (const char* family : {"kuromoji", "nori", "smartcn"})
                            if (const std::string v = text_of(*t); v == family || v == std::string(family) + "_tokenizer")
                                return family;
    return {};
}

std::vector<uint64_t> search_run::es_create_index(const std::string& uid, const jvalue* mappings, const jvalue* settings)
{
    std::vector<uint64_t> tasks;
    task t;
    t.type = "indexCreation";
    t.index_uid = uid;
    t.primary_key = "_id";
    t.details = "{\"primaryKey\":\"_id\"}";
    enqueue(std::move(t));
    tasks.push_back(m_next_task - 1);
    // The mapping kept with the settings, its date fields given numbers, its dense vectors their embedders.
    jvalue patch;
    patch.k = jvalue::kind::object;
    jvalue dates;
    dates.k = jvalue::kind::array;
    jvalue mapping;
    mapping.k = jvalue::kind::object;
    if (mappings && mappings->k == jvalue::kind::object)
    {
        mapping = *mappings;
        std::map<std::string, std::string> types;
        if (const jvalue* props = es_at(*mappings, "properties"))
            flatten_mapping(*props, "", types);
        for (const auto& [f, type] : types)
            if (type == "date" || type == "date_nanos")
            {
                jvalue x;
                x.k = jvalue::kind::string;
                x.s = f;
                dates.items.push_back(x);
            }
    }
    // A dynamic index takes ISO strings anywhere as dates, as ES's date_detection does.
    if (!mappings || !es_at(*mappings, "properties"))
    {
        jvalue all;
        all.k = jvalue::kind::string;
        all.s = "*";
        dates.items.push_back(all);
    }
    if (!dates.items.empty())
        patch.members.emplace_back("x-socketley-dates", dates);
    if (const std::string family = es_segmentation(settings); !family.empty())
    {
        jvalue sg;
        sg.k = jvalue::kind::string;
        sg.s = family;
        patch.members.emplace_back("x-socketley-segmentation", sg);
    }
    // The analysis on the index's own switches; a chain that cannot be was refused before the index was made.
    es_cutting cut;
    if (es_check_analysis(settings, mappings, &cut).empty())
    {
        const auto str = [](std::string s) {
            jvalue v;
            v.k = jvalue::kind::string;
            v.s = std::move(s);
            return v;
        };
        const auto list = [&](const std::vector<std::string>& xs) {
            jvalue v;
            v.k = jvalue::kind::array;
            for (const std::string& x : xs)
                v.items.push_back(str(x));
            return v;
        };
        if (!cut.stop_words.empty())
            patch.members.emplace_back("stopWords", list(cut.stop_words));
        if (!cut.synonyms.empty())
        {
            jvalue syn;
            syn.k = jvalue::kind::object;
            for (auto [word, others] : cut.synonyms)
            {
                std::sort(others.begin(), others.end());
                others.erase(std::unique(others.begin(), others.end()), others.end());
                syn.members.emplace_back(word, list(others));
            }
            patch.members.emplace_back("synonyms", syn);
        }
        if (!cut.stem.empty())
            patch.members.emplace_back("x-socketley-stemming", str(cut.stem));
        jvalue yes;
        yes.k = jvalue::kind::boolean;
        yes.b = true;
        if (cut.decompound && cut.decompound_words.empty())
            patch.members.emplace_back("x-socketley-decompound", yes);
        else if (cut.decompound)
        {
            jvalue dc;
            dc.k = jvalue::kind::object;
            dc.members.emplace_back("words", list(cut.decompound_words));
            for (const auto& [k, v] : cut.decompound_bounds)
            {
                jvalue x;
                x.k = k == "only_longest_match" ? jvalue::kind::boolean : jvalue::kind::number;
                x.b = v == "true";
                x.s = v;
                dc.members.emplace_back(k, x);
            }
            patch.members.emplace_back("x-socketley-decompound", dc);
        }
        if (cut.german_normalization)
            patch.members.emplace_back("x-socketley-german-normalization", yes);
        if (cut.edge_max || cut.gram_max)
        {
            const auto pair = [](uint32_t a, uint32_t b) {
                jvalue v;
                v.k = jvalue::kind::array;
                for (const uint32_t x : {a, b})
                {
                    jvalue n;
                    n.k = jvalue::kind::number;
                    n.s = std::to_string(x);
                    v.items.push_back(n);
                }
                return v;
            };
            jvalue grams;
            grams.k = jvalue::kind::object;
            if (cut.edge_max)
                grams.members.emplace_back("edge", pair(cut.edge_min, cut.edge_max));
            if (cut.gram_max)
                grams.members.emplace_back("all", pair(cut.gram_min, cut.gram_max));
            patch.members.emplace_back("x-socketley-grams", grams);
        }
    }
    if (!mapping.members.empty())
        patch.members.emplace_back("x-socketley-mapping", mapping);
    if (!patch.members.empty())
    {
        task s;
        s.type = "settingsUpdate";
        s.index_uid = uid;
        s.body = "\n";
        write_json(s.body, patch);
        s.details = "{}";
        enqueue(std::move(s));
        tasks.push_back(m_next_task - 1);
    }
    return tasks;
}

void search_run::es_auto_create(const std::string& uid, std::vector<uint64_t>& tasks)
{
    if (find_index(uid) || m_es_creating.count(uid))
        return;
    // An index template whose pattern matches gives the new index its mapping.
    const jvalue* mappings = nullptr;
    const jvalue* settings = nullptr;
    int best = -1;
    for (const auto& [name, tpl] : m_es_templates)
    {
        const jvalue* pats = es_at(tpl, "index_patterns");
        bool hit = false;
        if (pats && pats->k == jvalue::kind::array)
            for (const jvalue& p : pats->items)
                hit = hit || pattern_matches(text_of(p), uid);
        else if (pats)
            hit = pattern_matches(text_of(*pats), uid);
        const int prio = es_at(tpl, "priority") ? std::atoi(text_of(*es_at(tpl, "priority")).c_str()) : 0;
        if (hit && prio > best)
            if (const jvalue* t = es_at(tpl, "template"))
            {
                mappings = es_at(*t, "mappings");
                settings = es_at(*t, "settings");
                best = prio;
            }
    }
    for (const uint64_t u : es_create_index(uid, mappings, settings))
        tasks.push_back(u);
    m_es_creating.insert(uid);
}

// ---- search ----

std::vector<search_run::es_target> search_run::es_snapshot(
    const std::vector<api_index*>& targets,
    const std::vector<std::pair<api_index*, std::vector<std::shared_ptr<const view>>>>* pit, const who* asker) const
{
    std::vector<es_target> out;
    for (api_index* ix : targets)
    {
        es_target t;
        t.uid = ix->uid;
        t.views = ix->views();
        if (pit)
            for (const auto& [pix, pviews] : *pit)
                if (pix == ix)
                    t.views = pviews;
        t.types = es_types(*ix);
        if (asker && !asker->master)
        {
            t.tokens = acl_tokens_of(*asker);
            api_error e;
            if (!asker_filters(*asker, *ix, t.filters, e))
                t.refusal = e.message;
        }
        for (const auto& v : t.views)
            for (const auto& sg : v->segs)
                t.on_disk = t.on_disk || sg->file != nullptr;
        out.push_back(std::move(t));
    }
    return out;
}

bitmap search_run::es_seen(const es_target& t, const view& v)
{
    bitmap seen = t.tokens ? acl_visible(v, *t.tokens) : v.live;
    for (const filter_node& f : t.filters)
        seen &= v.filtered(f);
    return seen;
}

void search_run::es_warm(const es_result& res) const
{
    // The documents of the page answered, read here so the loop finds their blocks in the cache.
    for (size_t i = res.from; i < res.hits.size() && i < res.from + res.size; ++i)
        if (res.hits[i].v)
            (void)res.hits[i].v->doc(res.hits[i].o);
}

bool search_run::es_search(const std::vector<es_target>& targets, const jvalue& body,
                           const std::map<std::string, std::string>& params, es_result& out, es_error& err) const
{
    // An index the asker's filters cannot be held to is searched by nobody, rather than without them.
    for (const es_target& t : targets)
        if (!t.refusal.empty())
        {
            err = es_error{403, "security_exception", "action [indices:data/read/search] is unauthorized: " + t.refusal};
            return false;
        }
    // A retriever (ES 8.14): standard and knn are a query and a knn search; rrf fuses the ranked lists of the ones it
    // holds by reciprocal rank, each hit scored the sum of 1 / (rank_constant + its rank) over the lists it is in.
    if (const jvalue* ret = es_at(body, "retriever"))
    {
        if (ret->k != jvalue::kind::object || ret->members.size() != 1)
        {
            err = es_error{400, "parsing_exception", "[retriever] takes one of standard, knn and rrf"};
            return false;
        }
        const auto& [kind, spec] = ret->members[0];
        jvalue next;
        next.k = jvalue::kind::object;
        for (const auto& [k, v] : body.members)
            if (k != "retriever" && k != "query" && k != "knn")
                next.members.emplace_back(k, v);
        if (kind == "standard")
        {
            const jvalue* q = es_at(spec, "query");
            const jvalue* f = es_at(spec, "filter");
            if (q && f)
            {
                jvalue b;
                b.k = jvalue::kind::object;
                b.members.emplace_back("must", *q);
                b.members.emplace_back("filter", *f);
                jvalue wrap;
                wrap.k = jvalue::kind::object;
                wrap.members.emplace_back("bool", b);
                next.members.emplace_back("query", wrap);
            }
            else if (q || f)
                next.members.emplace_back("query", *(q ? q : f));
            return es_search(targets, next, params, out, err);
        }
        if (kind == "knn")
        {
            next.members.emplace_back("knn", spec);
            return es_search(targets, next, params, out, err);
        }
        if (kind != "rrf")
        {
            err = es_error{400, "parsing_exception", "unknown retriever [" + kind + "]"};
            return false;
        }
        const jvalue* subs = es_at(spec, "retrievers");
        if (!subs || subs->k != jvalue::kind::array || subs->items.empty())
        {
            err = es_error{400, "parsing_exception", "[rrf] requires [retrievers]"};
            return false;
        }
        const size_t window = es_at(spec, "rank_window_size")
                                  ? static_cast<size_t>(std::atol(text_of(*es_at(spec, "rank_window_size")).c_str()))
                                  : 10;
        const double k = es_at(spec, "rank_constant") ? std::atof(text_of(*es_at(spec, "rank_constant")).c_str()) : 60.0;
        std::map<std::tuple<std::string, const view*, ordinal>, std::pair<double, es_hit>> fused;
        for (const jvalue& sub : subs->items)
        {
            jvalue one;
            one.k = jvalue::kind::object;
            one.members.emplace_back("retriever", sub);
            jvalue size;
            size.k = jvalue::kind::number;
            size.s = std::to_string(std::max<size_t>(window, 1));
            one.members.emplace_back("size", size);
            es_result r;
            if (!es_search(targets, one, params, r, err))
                return false;
            for (size_t rank = 0; rank < r.hits.size(); ++rank)
            {
                es_hit& h = r.hits[rank];
                auto& slot = fused[{h.index, h.v.get(), h.o}];
                slot.first += 1.0 / (k + static_cast<double>(rank + 1));
                if (!slot.second.v)
                    slot.second = std::move(h);
            }
        }
        out.hits.clear();
        for (auto& [key, sh] : fused)
        {
            es_hit h = std::move(sh.second);
            h.score = sh.first;
            h.keys.assign(1, es_sort_value{true, true, h.score, {}});
            out.hits.push_back(std::move(h));
        }
        std::stable_sort(out.hits.begin(), out.hits.end(), [](const es_hit& a, const es_hit& b) {
            if (a.score != b.score)
                return a.score > b.score;
            return a.index != b.index ? a.index < b.index : a.o < b.o;
        });
        out.total = out.hits.size();
        out.from = es_at(body, "from") ? static_cast<size_t>(std::atol(text_of(*es_at(body, "from")).c_str())) : 0;
        out.size = es_at(body, "size") ? static_cast<size_t>(std::atol(text_of(*es_at(body, "size")).c_str())) : 10;
        out.sorted_by_score = true;
        out.sorts = {es_sort{"_score", true, false, {}}};
        out.max_score = out.hits.empty() ? 0 : out.hits.front().score;
        return true;
    }
    const int64_t now = wall_ms();
    const jvalue* query = es_at(body, "query");
    const jvalue* post = es_at(body, "post_filter");
    const jvalue* aggs = es_at(body, "aggs") ? es_at(body, "aggs") : es_at(body, "aggregations");
    std::vector<es_sort> sorts;
    if (const jvalue* s = es_at(body, "sort"))
    {
        if (!es_sorts(*s, sorts, err))
            return false;
    }
    else if (const auto it = params.find("sort"); it != params.end())
    {
        jvalue arr;
        arr.k = jvalue::kind::array;
        size_t at = 0;
        while (at <= it->second.size())
        {
            const size_t comma = it->second.find(',', at);
            std::string one = it->second.substr(at, comma == std::string::npos ? std::string::npos : comma - at);
            jvalue o;
            const size_t colon = one.find(':');
            if (colon == std::string::npos)
            {
                o.k = jvalue::kind::string;
                o.s = one;
            }
            else
            {
                o.k = jvalue::kind::object;
                jvalue d;
                d.k = jvalue::kind::string;
                d.s = one.substr(colon + 1);
                o.members.emplace_back(one.substr(0, colon), d);
            }
            arr.items.push_back(o);
            if (comma == std::string::npos)
                break;
            at = comma + 1;
        }
        if (!es_sorts(arr, sorts, err))
            return false;
    }
    if (sorts.empty())
        sorts.push_back({"_score", true, false, {}});
    const double min_score = es_at(body, "min_score") ? std::strtod(text_of(*es_at(body, "min_score")).c_str(), nullptr) : -1e300;
    // `q=` in the URL is query_string over every field.
    jvalue from_url;
    if (!query)
        if (const auto it = params.find("q"); it != params.end())
        {
            from_url.k = jvalue::kind::object;
            jvalue qs;
            qs.k = jvalue::kind::object;
            jvalue t;
            t.k = jvalue::kind::string;
            t.s = it->second;
            qs.members.emplace_back("query", t);
            if (const auto df = params.find("df"); df != params.end())
            {
                jvalue d;
                d.k = jvalue::kind::string;
                d.s = df->second;
                qs.members.emplace_back("default_field", d);
            }
            from_url.members.emplace_back("query_string", qs);
            query = &from_url;
        }
    // A knn search option beside the query: the two found as one, their scores summed, as ES 8 does.
    jvalue with_knn;
    if (const jvalue* knn = es_at(body, "knn"))
    {
        jvalue should;
        should.k = jvalue::kind::array;
        if (query)
            should.items.push_back(*query);
        const auto add = [&](const jvalue& spec) {
            jvalue one;
            one.k = jvalue::kind::object;
            one.members.emplace_back("knn", spec);
            should.items.push_back(std::move(one));
        };
        if (knn->k == jvalue::kind::array)
            for (const jvalue& x : knn->items)
                add(x);
        else
            add(*knn);
        jvalue b;
        b.k = jvalue::kind::object;
        b.members.emplace_back("should", should);
        with_knn.k = jvalue::kind::object;
        with_knn.members.emplace_back("bool", b);
        query = &with_knn;
    }
    std::vector<agg_part> agg_parts, agg_all;
    std::vector<agg_request> agg_reqs;
    // No hit, no score bound, no aggregation and no scroll (a _count, a size of 0): the documents alone, scored by
    // none.
    const bool scores = !(es_at(body, "size") && std::atol(text_of(*es_at(body, "size")).c_str()) == 0 &&
                          !es_at(body, "min_score") && !aggs && !out.keep_all);
    // Where only the best by score are shown and nothing else reads every match, each view is asked for its
    // from + size best alone (block-max WAND), and how many matched beside them.
    size_t want_top = 0;
    uint64_t beyond = 0;
    {
        const auto number = [&](const char* name, size_t fallback) -> std::optional<size_t> {
            const std::string text = es_at(body, name) ? text_of(*es_at(body, name)) : params.count(name) ? params.at(name) : "";
            if (text.empty())
                return fallback;
            if (text.find_first_not_of("0123456789") != std::string::npos || text.size() > 6)
                return std::nullopt;
            return static_cast<size_t>(std::atol(text.c_str()));
        };
        const auto from = number("from", 0), size = number("size", 10);
        const bool by_score = sorts.size() == 1 && sorts[0].field == "_score" && sorts[0].desc;
        if (from && size && *size > 0 && *from + *size <= 10000 && by_score && !aggs && !post && !out.keep_all &&
            !es_at(body, "collapse") && !es_at(body, "search_after") && !es_at(body, "min_score") && !es_at(body, "rescore"))
            want_top = *from + *size;
    }
    for (const es_target& t : targets)
    {
        const std::vector<std::shared_ptr<const view>>& views = t.views;
        es_context c;
        c.types = t.types;
        c.now_ms = now;
        // BM25's statistics over the whole index, summed over its partitions.
        field_stats stats;
        std::vector<query_node> per_view;
        for (const auto& v : views)
        {
            c.v = v.get();
            query_node qn;
            if (query)
            {
                if (!es_query(*query, c, qn, err))
                    return false;
            }
            else
                qn.k = query_node::kind::all;
            std::vector<std::string> fields;
            query_fields(qn, fields);
            stats.add(collect_field_stats(*v, fields));
            per_view.push_back(std::move(qn));
        }
        for (size_t vi = 0; vi < views.size(); ++vi)
        {
            const auto& v = views[vi];
            c.v = v.get();
            scored_docs hits = want_top && !t.tokens ? run_query_top(*v, per_view[vi], stats, want_top)
                                                     : run_query(*v, per_view[vi], stats, scores);
            if (hits.matched > hits.docs.size())
                beyond += hits.matched - hits.docs.size();
            // An asker that is not the master key finds, counts and aggregates only what its `_acl` tokens open, and
            // an idp or tenant token only what its filters let through.
            const bitmap seen = es_seen(t, *v);
            if (t.tokens)
                hits.docs &= seen;
            if (aggs)
            {
                if (agg_reqs.empty() && !es_aggs(*aggs, c, agg_reqs, err))
                    return false;
                agg_parts.push_back({v.get(), hits.docs});
                agg_all.push_back({v.get(), seen});
            }
            if (post)
            {
                query_node pf;
                if (!es_query(*post, c, pf, err))
                    return false;
                field_stats none;
                hits.docs &= run_query(*v, pf, none).docs;
            }
            // Sort keys per field for this view: each document's least and greatest number, or its first string.
            struct keyed
            {
                std::unordered_map<ordinal, std::pair<double, double>> numbers;
                std::unordered_map<ordinal, std::string> strings;
            };
            std::vector<keyed> keys(sorts.size());
            for (size_t si = 0; si < sorts.size(); ++si)
            {
                const std::string& f = sorts[si].field;
                if (f == "_score" || f == "_doc")
                    continue;
                // A hit's distance from the sort's point, from the geo point its newest segment keeps.
                if (sorts[si].geo)
                {
                    hits.docs.each([&](uint32_t o) {
                        size_t s = 0, l = 0;
                        if (!v->locate(o, s, l))
                            return true;
                        const auto gp = v->segs[s]->geo_points();
                        const segment::geo_set& gs = *gp;
                        const auto at = std::lower_bound(gs.geo_doc.begin(), gs.geo_doc.end(), o);
                        if (at != gs.geo_doc.end() && *at == o)
                        {
                            const size_t g = static_cast<size_t>(at - gs.geo_doc.begin());
                            const double d = geo::haversine_m(sorts[si].lat, sorts[si].lng, gs.geo_lat[g], gs.geo_lng[g]) /
                                             sorts[si].unit_m;
                            keys[si].numbers.emplace(o, std::make_pair(d, d));
                        }
                        return true;
                    });
                    continue;
                }
                const std::string field = f == "_id" ? std::string("_id") : es_field(c, f);
                const view::field_values fv = v->values_of(field, false);
                for (size_t i = 0; i < fv.numbers.size(); ++i)
                    (fv.number_docs[i] & hits.docs).each([&](uint32_t o) {
                        auto [it, fresh] = keys[si].numbers.emplace(o, std::make_pair(fv.numbers[i], fv.numbers[i]));
                        if (!fresh)
                        {
                            it->second.first = std::min(it->second.first, fv.numbers[i]);
                            it->second.second = std::max(it->second.second, fv.numbers[i]);
                        }
                        return true;
                    });
                for (size_t i = 0; i < fv.strings.size(); ++i)
                    (fv.string_docs[i] & hits.docs).each([&](uint32_t o) {
                        keys[si].strings.emplace(o, fv.originals[i]);
                        return true;
                    });
            }
            hits.docs.each([&](uint32_t o) {
                es_hit h;
                h.index = t.uid;
                h.v = v;
                h.o = o;
                const auto it = hits.score.find(o);
                h.score = it == hits.score.end() ? 0.0 : it->second;
                if (h.score < min_score)
                    return true;
                for (size_t si = 0; si < sorts.size(); ++si)
                {
                    es_sort_value k;
                    const std::string& f = sorts[si].field;
                    if (f == "_score")
                    {
                        k.has = true;
                        k.number = h.score;
                        k.is_number = true;
                    }
                    else if (f == "_doc")
                    {
                        k.has = true;
                        k.number = static_cast<double>(o);
                        k.is_number = true;
                    }
                    else if (const auto n = keys[si].numbers.find(o); n != keys[si].numbers.end())
                    {
                        k.has = true;
                        k.is_number = true;
                        const bool use_max = sorts[si].mode == "max" || (sorts[si].mode.empty() && sorts[si].desc);
                        k.number = use_max ? n->second.second : n->second.first;
                    }
                    else if (const auto s = keys[si].strings.find(o); s != keys[si].strings.end())
                    {
                        k.has = true;
                        k.text = s->second;
                    }
                    h.keys.push_back(std::move(k));
                }
                out.hits.push_back(std::move(h));
                return true;
            });
        }
    }
    const auto before = [&](const es_hit& a, const es_hit& b) {
        for (size_t i = 0; i < sorts.size(); ++i)
        {
            const es_sort_value& x = a.keys[i];
            const es_sort_value& y = b.keys[i];
            if (x.has != y.has)
                return sorts[i].missing_first ? !x.has : x.has;
            if (!x.has)
                continue;
            int c = 0;
            if (x.is_number && y.is_number)
                c = x.number < y.number ? -1 : x.number > y.number ? 1 : 0;
            else
                c = x.text < y.text ? -1 : x.text > y.text ? 1 : 0;
            if (c)
                return sorts[i].desc ? c > 0 : c < 0;
        }
        if (a.index != b.index)
            return a.index < b.index;
        return a.o < b.o;
    };
    // search_after: only the hits after the given sort values.
    if (const jvalue* after = es_at(body, "search_after"); after && after->k == jvalue::kind::array)
    {
        std::vector<es_sort_value> pivot;
        for (const jvalue& x : after->items)
        {
            es_sort_value k;
            k.has = x.k != jvalue::kind::null;
            if (x.k == jvalue::kind::number)
            {
                k.is_number = true;
                k.number = std::strtod(x.s.c_str(), nullptr);
            }
            else
                k.text = text_of(x);
            pivot.push_back(std::move(k));
        }
        std::erase_if(out.hits, [&](const es_hit& h) {
            for (size_t i = 0; i < sorts.size() && i < pivot.size(); ++i)
            {
                const es_sort_value& x = h.keys[i];
                const es_sort_value& y = pivot[i];
                if (!x.has || !y.has)
                    continue;
                int c = 0;
                if (x.is_number && y.is_number)
                    c = x.number < y.number ? -1 : x.number > y.number ? 1 : 0;
                else
                    c = x.text < y.text ? -1 : x.text > y.text ? 1 : 0;
                if (c)
                    return sorts[i].desc ? c > 0 : c < 0;
            }
            return true;
        });
    }
    out.total = out.hits.size() + beyond;
    const size_t from = es_at(body, "from") ? static_cast<size_t>(std::atol(text_of(*es_at(body, "from")).c_str()))
                        : params.count("from") ? static_cast<size_t>(std::atol(params.at("from").c_str()))
                                               : 0;
    const size_t size = es_at(body, "size") ? static_cast<size_t>(std::atol(text_of(*es_at(body, "size")).c_str()))
                        : params.count("size") ? static_cast<size_t>(std::atol(params.at("size").c_str()))
                                               : 10;
    // ES's result window: neither negative, together at most 10,000.
    for (const auto& [name, at] : {std::pair<const char*, const char*>{"from", "from"}, {"size", "size"}})
    {
        const std::string text = es_at(body, at) ? text_of(*es_at(body, at)) : params.count(at) ? params.at(at) : "";
        if (!text.empty() && text[0] == '-')
        {
            err = es_error{400, "illegal_argument_exception", std::string("[") + name + "] parameter cannot be negative, found [" + text + "]"};
            return false;
        }
    }
    if (from > 10000 || size > 10000 || from + size > 10000)
    {
        err = es_error{400, "illegal_argument_exception",
                       "Result window is too large, from + size must be less than or equal to: [10000] but was [" +
                           std::to_string(from + size) + "]."};
        return false;
    }
    out.from = from;
    out.size = size;
    // fields and docvalue_fields: each a name or a pattern, as a string or {"field": name}.
    for (const char* k : {"fields", "docvalue_fields"})
        if (const jvalue* fl = es_at(body, k); fl && fl->k == jvalue::kind::array)
            for (const jvalue& x : fl->items)
                if (const jvalue* name = x.k == jvalue::kind::object ? es_at(x, "field") : &x; name && !text_of(*name).empty())
                    out.fields_asked.push_back(text_of(*name));
    // collapse: the hits in order, the first of each value of the field kept (one group for those without it).
    if (const jvalue* col = es_at(body, "collapse"); col && es_at(*col, "field"))
    {
        out.collapse_field = text_of(*es_at(*col, "field"));
        std::map<const view*, std::unordered_map<ordinal, std::string>> values;
        for (es_hit& h : out.hits)
        {
            auto [it, fresh] = values.try_emplace(h.v.get());
            if (fresh)
            {
                es_context c;
                c.v = h.v.get();
                const view::field_values fv = h.v->values_of(es_field(c, out.collapse_field), false);
                for (size_t i = 0; i < fv.strings.size(); ++i)
                    fv.string_docs[i].each([&](uint32_t o) {
                        it->second.emplace(o, fv.originals[i]);
                        return true;
                    });
                for (size_t i = 0; i < fv.numbers.size(); ++i)
                    fv.number_docs[i].each([&](uint32_t o) {
                        it->second.emplace(o, number_value(fv.numbers[i]));
                        return true;
                    });
            }
            if (const auto v = it->second.find(h.o); v != it->second.end())
                h.group = v->second;
        }
        std::stable_sort(out.hits.begin(), out.hits.end(), before);
        std::set<std::string> seen;
        bool none_seen = false;
        std::erase_if(out.hits, [&](const es_hit& h) {
            if (!h.group)
                return std::exchange(none_seen, true);
            return !seen.insert(*h.group).second;
        });
        if (!out.keep_all && out.hits.size() > from + size)
            out.hits.resize(from + size);
    }
    else if (out.keep_all)
        std::stable_sort(out.hits.begin(), out.hits.end(), before);
    else
    {
        const size_t keep = std::min(out.hits.size(), from + size);
        std::partial_sort(out.hits.begin(), out.hits.begin() + static_cast<ptrdiff_t>(keep), out.hits.end(), before);
        out.hits.resize(keep);
    }
    for (const es_hit& h : out.hits)
        out.max_score = std::max(out.max_score, h.score);
    // suggest (term): for each word of the text, the words of the field within two edits that live documents hold,
    // nearest first, then the most frequent: only what a search could find is offered.
    if (const jvalue* sg = es_at(body, "suggest"); sg && sg->k == jvalue::kind::object && !targets.empty())
    {
        const jvalue* global_text = es_at(*sg, "text");
        for (const auto& [name, spec] : sg->members)
        {
            if (name == "text")
                continue;
            const jvalue* term = es_at(spec, "term");
            const jvalue* t = es_at(spec, "text") ? es_at(spec, "text") : global_text;
            if (!term || !t)
                continue;
            const std::string field = es_at(*term, "field") ? text_of(*es_at(*term, "field")) : std::string();
            const size_t want = es_at(*term, "size") ? static_cast<size_t>(std::atol(text_of(*es_at(*term, "size")).c_str())) : 5;
            const std::string mode = es_at(*term, "suggest_mode") ? text_of(*es_at(*term, "suggest_mode")) : "missing";
            const std::string text = text_of(*t);
            std::vector<piece> pieces;
            targets.front().views.front()->cutter->cut_into(text, pieces);
            std::string entries;
            // What the asker's tokens open per view, made once for the words of the text.
            std::map<const view*, bitmap> opened;
            for (const piece& pc : pieces)
            {
                if (pc.kind != piece_kind::word)
                    continue;
                // How many live documents hold a word in the field, over every index searched.
                const auto freq = [&](const std::string& w) {
                    uint64_t n = 0;
                    for (const es_target& t : targets)
                        for (const auto& v : t.views)
                        {
                            // Only what the asker's tokens open is counted, so no word is offered from another's.
                            const bitmap* seen = nullptr;
                            if (t.tokens)
                            {
                                auto it = opened.find(v.get());
                                if (it == opened.end())
                                    it = opened.emplace(v.get(), es_seen(t, *v)).first;
                                seen = &it->second;
                            }
                            const int fid = field.empty() ? -1 : v->fields->find(field);
                            for (size_t si = 0; si < v->segs.size(); ++si)
                            {
                                const segment& sgm = *v->segs[si];
                                const size_t wi = sgm.first_word_at_or_after(w);
                                if (wi >= sgm.words.size() || sgm.words[wi] != w)
                                    continue;
                                const segment::posting pv = sgm.posting_of(wi);
                                for (size_t e = 0; e < pv.docs.size(); ++e)
                                {
                                    const ordinal o = pv.docs[e];
                                    if (!v->live.contains(o) || v->deleted[si]->contains(o) || (seen && !seen->contains(o)))
                                        continue;
                                    bool in_field = fid < 0;
                                    for (const uint32_t* p = pv.pos_begin(e); !in_field && p != pv.pos_end(e); ++p)
                                        in_field = pos_fid(*p) == static_cast<uint16_t>(fid);
                                    n += in_field;
                                }
                            }
                        }
                    return n;
                };
                std::map<std::string, std::pair<double, uint64_t>> opts;
                if (mode == "always" || freq(pc.lemma) == 0)
                    for (const auto& v : targets.front().views)
                        for (const auto& [w, weight] : fuzzy_words(*v, pc.lemma, 2, 1, 20))
                            if (w != pc.lemma && !opts.count(w))
                                if (const uint64_t f = freq(w))
                                    opts.emplace(w, std::make_pair(weight, f));
                std::vector<std::pair<std::string, std::pair<double, uint64_t>>> sorted(opts.begin(), opts.end());
                std::stable_sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
                    return a.second.first != b.second.first ? a.second.first > b.second.first
                                                            : a.second.second > b.second.second;
                });
                if (sorted.size() > want)
                    sorted.resize(want);
                std::string options;
                for (const auto& [w, sf] : sorted)
                    options += (options.empty() ? "" : ",") + std::string("{\"text\":") + q(w) + ",\"score\":" +
                               java_double(sf.first) + ",\"freq\":" + std::to_string(sf.second) + "}";
                entries += (entries.empty() ? "" : ",") + std::string("{\"text\":") + q(text.substr(pc.start, pc.len)) +
                           ",\"offset\":" + std::to_string(pc.start) + ",\"length\":" + std::to_string(pc.len) +
                           ",\"options\":[" + options + "]}";
            }
            out.suggest += (out.suggest.empty() ? "" : ",") + q(name) + ":[" + entries + "]";
        }
    }
    out.sorted_by_score = sorts.size() == 1 && sorts[0].field == "_score";
    out.sorts = sorts;
    if (aggs)
    {
        const top_hits_fn tops = [&](const std::vector<agg_part>& parts, const agg_request& r) {
            std::vector<std::pair<double, std::pair<const view*, ordinal>>> all;
            uint64_t total = 0;
            for (const agg_part& p : parts)
                p.docs.each([&](uint32_t o) {
                    ++total;
                    all.push_back({0.0, {p.v, o}});
                    return true;
                });
            std::string hits = "[";
            for (size_t i = r.top_from; i < all.size() && i < r.top_from + r.top_size; ++i)
            {
                std::string id;
                const std::string src = source_of(*all[i].second.first, all[i].second.first->doc(all[i].second.second).text, {}, &id);
                const es_target* owner = nullptr;
                for (const es_target& t : targets)
                    for (const auto& v : t.views)
                        if (v.get() == all[i].second.first)
                            owner = &t;
                hits += std::string(i > r.top_from ? "," : "") + "{\"_index\":" + q(owner ? owner->uid : "") +
                        ",\"_id\":" + q(id) + ",\"_score\":1.0,\"_source\":" + src + "}";
            }
            return "{\"hits\":{\"total\":{\"value\":" + std::to_string(total) +
                   ",\"relation\":\"eq\"},\"max_score\":1.0,\"hits\":" + hits + "]}}";
        };
        size_t too_many = 0;
        out.aggregations = run_aggs(agg_parts, agg_all, agg_reqs, tops, &too_many);
        if (too_many)
        {
            err = es_error{400, "too_many_buckets_exception",
                           "Trying to create too many buckets. Must be less than or equal to: [65536] but was [" +
                               std::to_string(too_many) + "]. This limit can be set by changing the [search.max_buckets] "
                               "cluster level setting."};
            return false;
        }
        out.has_aggs = true;
    }
    return true;
}

std::string search_run::es_hit_json(const es_hit& h, const source_filter_spec& sf, const es_result& res,
                                    const jvalue* highlight, const std::vector<std::string>& words) const
{
    source_filter f;
    f.none = sf.none;
    f.includes = sf.includes;
    f.excludes = sf.excludes;
    std::string id;
    const doc_text stored = h.v->doc(h.o);
    const std::string src = source_of(*h.v, stored.text, f, &id);
    std::string out = "{\"_index\":" + q(h.index) + ",\"_id\":" + q(id) + ",\"_score\":" +
                      (res.sorted_by_score ? java_double(h.score) : std::string("null"));
    // An index that stores no field (_source off) shows none, as Elasticsearch leaves _source out.
    const bool kept_none = h.v->settings && h.v->settings->roles.stored && h.v->settings->roles.stored->empty();
    if (!f.none && !kept_none)
        out += ",\"_source\":" + src;
    // fields: each asked field's values from the document, an array as Elasticsearch shows them, the collapse
    // field's group beside them.
    std::string fields;
    if (!res.fields_asked.empty())
    {
        jvalue d;
        const std::string whole = source_of(*h.v, stored.text, {}, nullptr);
        if (json::json_reader(whole, json::json_policy{json::document_depth, true, false, false}).document(d))
        {
            std::map<std::string, std::string> found;
            const std::function<void(const jvalue&, const std::string&)> walk = [&](const jvalue& x, const std::string& at) {
                if (x.k == jvalue::kind::object)
                {
                    for (const auto& [k, v] : x.members)
                        walk(v, at.empty() ? k : at + "." + k);
                    return;
                }
                if (!std::any_of(res.fields_asked.begin(), res.fields_asked.end(),
                                 [&](const std::string& pat) { return pat == at || (pat.find('*') != std::string::npos && pattern_matches(pat, at)); }))
                    return;
                std::string& vals = found[at];
                const auto add = [&](const jvalue& one) {
                    if (one.k == jvalue::kind::object || one.k == jvalue::kind::null)
                        return;
                    vals += vals.empty() ? "" : ",";
                    write_json(vals, one);
                };
                if (x.k == jvalue::kind::array)
                    for (const jvalue& one : x.items)
                        add(one);
                else
                    add(x);
                if (vals.empty())
                    found.erase(at);
            };
            walk(d, "");
            for (const auto& [name, vals] : found)
                fields += (fields.empty() ? "" : ",") + q(name) + ":[" + vals + "]";
        }
    }
    if (h.group && !res.collapse_field.empty() && !fields.contains(q(res.collapse_field) + ":"))
        fields += (fields.empty() ? "" : ",") + q(res.collapse_field) + ":[" + q(*h.group) + "]";
    if (!fields.empty())
        out += ",\"fields\":{" + fields + "}";
    if (!res.sorted_by_score)
    {
        out += ",\"sort\":[";
        for (size_t i = 0; i < h.keys.size(); ++i)
        {
            const es_sort_value& k = h.keys[i];
            out += i ? "," : "";
            if (!k.has)
                out += res.sorts[i].desc ? "-9223372036854775808" : "9223372036854775807";
            else if (k.is_number)
                out += res.sorts[i].field == "_score" ? java_double(k.number) : number_value(k.number);
            else
                out += q(k.text);
        }
        out += "]";
    }
    if (highlight && !words.empty())
    {
        const jvalue* fields = es_at(*highlight, "fields");
        std::string pre = "<em>", post = "</em>";
        if (const jvalue* p = es_at(*highlight, "pre_tags"); p && p->k == jvalue::kind::array && !p->items.empty())
            pre = text_of(p->items[0]);
        if (const jvalue* p = es_at(*highlight, "post_tags"); p && p->k == jvalue::kind::array && !p->items.empty())
            post = text_of(p->items[0]);
        jvalue d;
        json::json_reader(stored.text, json::json_policy{json::document_depth, true, false, false}).document(d);
        std::string hl;
        const auto one_field = [&](const std::string& name, const jvalue& spec) {
            const jvalue* v = value_at(d, name);
            if (!v)
                return;
            std::vector<std::string> texts;
            if (v->k == jvalue::kind::string)
                texts.push_back(v->s);
            else if (v->k == jvalue::kind::array)
                for (const jvalue& x : v->items)
                    if (x.k == jvalue::kind::string)
                        texts.push_back(x.s);
            size_t frag = 100, count = 5;
            if (const jvalue* fs = es_at(spec, "fragment_size"))
                frag = static_cast<size_t>(std::atol(text_of(*fs).c_str()));
            if (const jvalue* nf = es_at(spec, "number_of_fragments"))
                count = static_cast<size_t>(std::atol(text_of(*nf).c_str()));
            std::vector<std::string> frags;
            for (const std::string& t : texts)
            {
                std::vector<piece> ps;
                h.v->cutter->cut_into(t, ps);
                std::vector<std::pair<size_t, size_t>> marks;
                for (const piece& p : ps)
                    if (p.kind == piece_kind::word && std::find(words.begin(), words.end(), p.lemma) != words.end())
                        marks.push_back({p.start, p.start + p.len});
                if (marks.empty())
                    continue;
                const auto mark = [&](size_t lo, size_t hi) {
                    std::string s;
                    size_t at = lo;
                    for (const auto& [a, b] : marks)
                        if (a >= lo && b <= hi)
                        {
                            s += t.substr(at, a - at) + pre + t.substr(a, b - a) + post;
                            at = b;
                        }
                    return s + t.substr(at, hi - at);
                };
                if (count == 0 || t.size() <= frag)
                {
                    frags.push_back(mark(0, t.size()));
                    continue;
                }
                size_t last_end = 0;
                for (const auto& [a, b] : marks)
                {
                    if (frags.size() >= count || a < last_end)
                        continue;
                    size_t lo = a > frag / 3 ? a - frag / 3 : 0;
                    while (lo > 0 && t[lo - 1] != ' ')
                        --lo;
                    lo = std::max(lo, last_end);
                    size_t hi = std::min(t.size(), lo + frag);
                    while (hi < t.size() && t[hi] != ' ' && hi - lo < frag + 20)
                        ++hi;
                    while (hi < t.size() && (static_cast<unsigned char>(t[hi]) & 0xC0) == 0x80)
                        ++hi;
                    frags.push_back(mark(lo, hi));
                    last_end = hi;
                }
            }
            if (frags.empty())
                return;
            hl += std::string(hl.empty() ? "" : ",") + q(name) + ":[";
            for (size_t i = 0; i < frags.size(); ++i)
                hl += (i ? "," : "") + q(frags[i]);
            hl += "]";
        };
        if (fields && fields->k == jvalue::kind::object)
            for (const auto& [name, spec] : fields->members)
            {
                if (name.find('*') != std::string::npos)
                {
                    for (const auto& [f, x] : d.members)
                        if (f != "_id" && pattern_matches(name, f))
                            one_field(f, spec);
                }
                else
                    one_field(name, spec);
            }
        else if (fields && fields->k == jvalue::kind::array)
            for (const jvalue& o : fields->items)
                for (const auto& [name, spec] : o.members)
                    one_field(name, spec);
        if (!hl.empty())
            out += ",\"highlight\":{" + hl + "}";
    }
    return out + "}";
}

std::string search_run::es_result_json(const es_result& res, const jvalue& body,
                                       const std::map<std::string, std::string>& params, int64_t took_ms,
                                       const std::string& extra_head)
{
    source_filter f;
    read_source_filter(es_at(body, "_source"), params, f);
    source_filter_spec sf{f.none, f.includes, f.excludes};
    // The words of the query, for highlighting.
    std::vector<std::string> words;
    const jvalue* highlight = es_at(body, "highlight");
    if (highlight && !res.hits.empty())
    {
        es_context c;
        c.v = res.hits.front().v.get();
        if (const api_index* ix = find_index(res.hits.front().index))
            c.types = es_types(*ix);
        c.now_ms = wall_ms();
        query_node qn;
        es_error ignored;
        if (const jvalue* query = es_at(body, "query"); query && es_query(*query, c, qn, ignored))
        {
            std::vector<const query_node*> stack{&qn};
            while (!stack.empty())
            {
                const query_node* n = stack.back();
                stack.pop_back();
                for (const auto& t : n->terms)
                    for (const auto& [w, weight] : t.words)
                        words.push_back(w);
                for (const auto* list : {&n->must, &n->should, &n->filters})
                    for (const query_node& k : *list)
                        stack.push_back(&k);
            }
        }
    }
    // track_total_hits: 10,000 counted by default, every hit with true, none with false.
    std::string total;
    uint64_t cap = 10000;
    bool counted = true;
    const jvalue* tth = es_at(body, "track_total_hits");
    std::string tth_text = tth ? text_of(*tth) : (params.count("track_total_hits") ? params.at("track_total_hits") : "");
    if (tth_text == "true")
        cap = UINT64_MAX;
    else if (tth_text == "false")
        counted = false;
    else if (!tth_text.empty())
        cap = static_cast<uint64_t>(std::atoll(tth_text.c_str()));
    if (counted)
        total = "\"total\":{\"value\":" + std::to_string(std::min<uint64_t>(res.total, cap)) + ",\"relation\":\"" +
                (res.total > cap ? "gte" : "eq") + "\"},";
    const bool rest_total_int = params.count("rest_total_hits_as_int") && params.at("rest_total_hits_as_int") == "true";
    if (rest_total_int && counted)
        total = "\"total\":" + std::to_string(res.total) + ",";
    std::string hits;
    for (size_t i = res.from; i < res.hits.size() && i < res.from + res.size; ++i)
        hits += (hits.empty() ? "" : ",") + es_hit_json(res.hits[i], sf, res, highlight, words);
    std::string out = "{" + extra_head + "\"took\":" + std::to_string(took_ms) +
                      ",\"timed_out\":false,\"_shards\":" + shards_json() + ",\"hits\":{" + total + "\"max_score\":" +
                      (res.sorted_by_score && !res.hits.empty() ? java_double(res.max_score) : std::string("null")) +
                      ",\"hits\":[" + hits + "]}";
    if (res.has_aggs)
        out += ",\"aggregations\":{" + res.aggregations + "}";
    if (!res.suggest.empty())
        out += ",\"suggest\":{" + res.suggest + "}";
    return out + "}";
}

// ---- the routes ----

std::string search_run::es_bearer(std::string_view authorization)
{
    if (authorization.starts_with("Basic "))
    {
        const std::string userpass = base64_decode(authorization.substr(6));
        return "Bearer " + userpass.substr(userpass.find(':') == std::string::npos ? 0 : userpass.find(':') + 1);
    }
    if (authorization.starts_with("ApiKey "))
    {
        const std::string raw(authorization.substr(7));
        const std::string decoded = base64_decode(raw);
        const size_t colon = decoded.find(':');
        return "Bearer " + (colon == std::string::npos ? raw : decoded.substr(colon + 1));
    }
    return std::string(authorization);
}

search_run::response search_run::route_es(request& r)
{
    const auto& p = r.parts;
    const std::string& m = r.method;
    const auto params = params_of(r.query);
    const auto fail = [&](int status, std::string type, std::string reason) {
        es_error e;
        e.status = status;
        e.type = std::move(type);
        e.reason = std::move(reason);
        return es_fail(r, e);
    };
    const auto ok = [&](std::string body, int status = 200) { return es_out(r, status, std::move(body)); };
    // Basic (a --keys name and its secret), ApiKey (base64 of id:key) and Bearer all name one of the runtime's keys.
    request authed = r;
    if (r.authorization.starts_with("Basic ") && !r.local)
        return fail(401, "security_exception",
                    "Basic authentication sends a password readable on the wire: use it over TLS (the entrance) or "
                    "from this machine, or send `Authorization: ApiKey` or `Bearer`.");
    authed.authorization = es_bearer(r.authorization);
    who w;
    const auto auth = [&](const std::string& action, const std::string& uid = {}) -> std::optional<response> {
        if (auto e = authenticate(authed, action, w))
            return fail(e->status == 403 || e->status == 401 ? 401 : e->status, "security_exception",
                        "unable to authenticate: " + e->message);
        if (!uid.empty())
            if (auto e = may_index(w, uid, action == "search"))
                return fail(403, "security_exception", "action [" + action + "] is unauthorized: " + e->message);
        return std::nullopt;
    };
    const auto read_body = [&](jvalue& out) {
        if (r.body.find_first_not_of(" \t\r\n") == std::string::npos)
        {
            out = jvalue{};
            out.k = jvalue::kind::object;
            return true;
        }
        return json::json_reader(r.body, json::json_policy{json::document_depth, true, false, true}).document(out);
    };
    const std::string first = p.empty() ? std::string() : p[0];

    // ---- the node ----
    if (p.empty())
    {
        if (m != "GET" && m != "HEAD")
            return fail(405, "method_not_allowed", "Incorrect HTTP method for uri [/] and method [" + m + "]");
        // The runtime's name and build are told to a key, as /version of the Meilisearch API tells them.
        if (auto e = auth("version"))
            return *e;
        std::string version = "8.19.0";
        if (r.accept.find("compatible-with=9") != std::string::npos)
            version = "9.1.0";
        else if (r.accept.find("compatible-with=7") != std::string::npos)
            version = "7.17.0";
        return ok("{\"name\":" + q(std::string(m_owner.get_name())) + ",\"cluster_name\":\"socketley\",\"cluster_uuid\":" +
                  q(m_es_cluster_uuid) + ",\"version\":{\"number\":" + q(version) +
                  ",\"build_flavor\":\"default\",\"build_type\":\"socketley\",\"build_hash\":\"socketley-" SOCKETLEY_VERSION
                  "\",\"build_date\":\"2026-11-01T00:00:00.000Z\",\"build_snapshot\":false,\"lucene_version\":\"9.12.0\","
                  "\"minimum_wire_compatibility_version\":\"7.17.0\",\"minimum_index_compatibility_version\":\"7.0.0\"},"
                  "\"tagline\":\"You Know, for Search\"}");
    }
    if (first == "_cluster" && p.size() >= 2 && p[1] == "health")
    {
        if (auto e = auth("stats.get"))
            return *e;
        size_t pending = 0;
        for (size_t at = open_from(); at < m_tasks.size(); ++at)
            pending += m_tasks[at]->status == "enqueued" || m_tasks[at]->status == "processing";
        if (p.size() == 3)
        {
            es_error err;
            if (es_targets(p[2], err, true).empty() && err.status == 404)
                return es_fail(r, err);
        }
        const size_t n = m_indexes.size();
        return ok("{\"cluster_name\":\"socketley\",\"status\":\"green\",\"timed_out\":false,\"number_of_nodes\":1,"
                  "\"number_of_data_nodes\":1,\"active_primary_shards\":" + std::to_string(n) +
                  ",\"active_shards\":" + std::to_string(n) +
                  ",\"relocating_shards\":0,\"initializing_shards\":0,\"unassigned_shards\":0,"
                  "\"unassigned_primary_shards\":0,\"delayed_unassigned_shards\":0,\"number_of_pending_tasks\":" +
                  std::to_string(pending) + ",\"number_of_in_flight_fetch\":0,\"task_max_waiting_in_queue_millis\":0,"
                  "\"active_shards_percent_as_number\":100.0}");
    }
    if (first == "_cluster" && p.size() >= 2 && p[1] == "state")
    {
        if (auto e = auth("stats.get"))
            return *e;
        std::string idx;
        for (const auto& [uid, ix] : m_indexes)
            idx += (idx.empty() ? "" : ",") + q(uid) + ":{\"state\":\"open\",\"mappings\":{\"_doc\":" + es_mapping(*ix) + "}}";
        return ok("{\"cluster_name\":\"socketley\",\"cluster_uuid\":" + q(m_es_cluster_uuid) +
                  ",\"metadata\":{\"cluster_uuid\":" + q(m_es_cluster_uuid) + ",\"indices\":{" + idx + "}}}");
    }
    if (first == "_cluster" && p.size() == 2 && p[1] == "settings")
        return ok("{\"persistent\":{},\"transient\":{}}");
    if (first == "_nodes")
    {
        if (auto e = auth("stats.get"))
            return *e;
        // _nodes/stats as the monitoring clients read it (Rally's JVM summary, Metricbeat): the process's own figures
        // where there is one, and the JVM's collectors and pools at zero, as no garbage is collected here.
        std::string stats;
        if (std::find(p.begin(), p.end(), "stats") != p.end())
        {
            struct rusage ru{};
            ::getrusage(RUSAGE_SELF, &ru);
            const uint64_t rss = static_cast<uint64_t>(ru.ru_maxrss) * 1024;
            const uint64_t cpu_ms = static_cast<uint64_t>(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1000 +
                                    static_cast<uint64_t>(ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1000;
            const std::string zero = "{\"collection_count\":0,\"collection_time_in_millis\":0}";
            const std::string pool = "{\"used_in_bytes\":0,\"max_in_bytes\":0,\"peak_used_in_bytes\":0,\"peak_max_in_bytes\":0}";
            stats = ",\"timestamp\":" + std::to_string(wall_ms()) + ",\"host\":\"127.0.0.1\",\"jvm\":{\"mem\":{\"heap_used_in_bytes\":" +
                    std::to_string(rss) + ",\"heap_max_in_bytes\":" + std::to_string(rss) + ",\"pools\":{\"young\":" + pool +
                    ",\"survivor\":" + pool + ",\"old\":" + pool + "}},\"gc\":{\"collectors\":{\"young\":" + zero +
                    ",\"old\":" + zero + "}}},\"process\":{\"cpu\":{\"total_in_millis\":" + std::to_string(cpu_ms) +
                    "},\"mem\":{\"total_virtual_in_bytes\":" + std::to_string(rss) + "}},\"ingest\":{\"total\":{\"count\":0,"
                    "\"time_in_millis\":0,\"current\":0,\"failed\":0},\"pipelines\":{}}";
        }
        return ok("{\"_nodes\":{\"total\":1,\"successful\":1,\"failed\":0},\"cluster_name\":\"socketley\",\"nodes\":{" +
                  q(m_es_cluster_uuid.substr(0, 22)) + ":{\"name\":" + q(std::string(m_owner.get_name())) +
                  ",\"version\":\"8.19.0\",\"roles\":[\"data\",\"ingest\",\"master\"],\"http\":{\"publish_address\":\"127.0.0.1:" +
                  std::to_string(m_owner.effective_port()) + "\"}" + stats + "}}}");
    }
    if (first == "_license" || first == "_xpack")
        return ok(first == "_license"
                      ? "{\"license\":{\"status\":\"active\",\"uid\":" + q(m_es_cluster_uuid) +
                            ",\"type\":\"basic\",\"issue_date\":\"2026-01-01T00:00:00.000Z\",\"issue_date_in_millis\":"
                            "1767225600000,\"max_nodes\":1000,\"issued_to\":\"socketley\",\"issuer\":\"elasticsearch\","
                            "\"start_date_in_millis\":-1}}"
                      : "{\"build\":{},\"license\":{\"uid\":" + q(m_es_cluster_uuid) +
                            ",\"type\":\"basic\",\"mode\":\"basic\",\"status\":\"active\"},\"features\":{}}");
    if (first == "_security" && p.size() == 2 && p[1] == "_authenticate")
    {
        if (auto e = auth("version"))
            return *e;
        const std::string name = w.key ? (w.key->name.empty() ? w.key->uid : w.key->name) : std::string("elastic");
        return ok("{\"username\":" + q(name) + ",\"roles\":[" + (w.master ? "\"superuser\"" : "") +
                  "],\"full_name\":null,\"email\":null,\"metadata\":{},\"enabled\":true,\"authentication_realm\":"
                  "{\"name\":\"socketley\",\"type\":\"file\"},\"lookup_realm\":{\"name\":\"socketley\",\"type\":\"file\"},"
                  "\"authentication_type\":\"realm\"}");
    }
    if (first == "_cat")
    {
        if (auto e = auth("stats.get"))
            return *e;
        const bool as_json = params.count("format") && params.at("format") == "json";
        if (p.size() >= 2 && p[1] == "health")
        {
            if (as_json)
                return ok("[{\"epoch\":\"" + std::to_string(wall_ms() / 1000) +
                          "\",\"cluster\":\"socketley\",\"status\":\"green\",\"node.total\":\"1\",\"node.data\":\"1\"}]");
            response t = ok(std::to_string(wall_ms() / 1000) + " socketley green 1 1\n");
            t.extra += "Content-Type: text/plain; charset=UTF-8\r\n";
            return t;
        }
        if (p.size() >= 2 && p[1] == "indices")
        {
            es_error err;
            const auto list = es_targets(p.size() >= 3 ? p[2] : std::string("*"), err, false);
            std::string body = as_json ? "[" : "";
            for (size_t i = 0; i < list.size(); ++i)
            {
                const api_index* ix = list[i];
                const auto d = m_fig.disk.find(ix->uid);
                const uint64_t bytes = d == m_fig.disk.end() ? 0 : d->second;
                if (as_json)
                    body += std::string(i ? "," : "") + "{\"health\":\"green\",\"status\":\"open\",\"index\":" + q(ix->uid) +
                            ",\"uuid\":" + q(ix->uid) + ",\"pri\":\"1\",\"rep\":\"0\",\"docs.count\":\"" +
                            std::to_string(ix->documents()) + "\",\"docs.deleted\":\"0\",\"store.size\":\"" +
                            std::to_string(bytes) + "b\",\"pri.store.size\":\"" + std::to_string(bytes) + "b\"}";
                else
                    body += "green open " + ix->uid + " " + ix->uid + " 1 0 " + std::to_string(ix->documents()) + " 0 " +
                            std::to_string(bytes) + "b " + std::to_string(bytes) + "b\n";
            }
            if (as_json)
                return ok(body + "]");
            response t = ok(body);
            t.extra += "Content-Type: text/plain; charset=UTF-8\r\n";
            return t;
        }
        return fail(404, "illegal_argument_exception", "this _cat API is not served by socketley");
    }

    // ---- aliases and templates ----
    if (first == "_aliases" && m == "POST")
    {
        if (auto e = auth("indexes.update"))
            return *e;
        jvalue body;
        if (!read_body(body))
            return fail(400, "parse_exception", "request body is required");
        // Every index and alias an action names is checked against the key before any action is applied, as ES applies
        // them all or none: an alias needs indexes.update on it and its index, a removal indexes.delete.
        for (int apply = 0; apply < 2; ++apply)
        if (const jvalue* acts = es_at(body, "actions"); acts && acts->k == jvalue::kind::array)
            for (const jvalue& a : acts->items)
                for (const auto& [verb, spec] : a.members)
                {
                    std::vector<std::string> idx, als;
                    for (const char* k : {"index", "indices"})
                        if (const jvalue* x = es_at(spec, k))
                        {
                            if (x->k == jvalue::kind::array)
                                for (const jvalue& y : x->items)
                                    idx.push_back(text_of(y));
                            else
                                idx.push_back(text_of(*x));
                        }
                    for (const char* k : {"alias", "aliases"})
                        if (const jvalue* x = es_at(spec, k))
                        {
                            if (x->k == jvalue::kind::array)
                                for (const jvalue& y : x->items)
                                    als.push_back(text_of(y));
                            else
                                als.push_back(text_of(*x));
                        }
                    if (!apply)
                    {
                        for (const std::string& ix : idx)
                            if (auto e = auth(verb == "remove_index" ? "indexes.delete" : "indexes.update", ix))
                                return *e;
                        for (const std::string& al : als)
                            if (auto e = auth("indexes.update", al))
                                return *e;
                        continue;
                    }
                    for (const std::string& al : als)
                        for (const std::string& ix : idx)
                        {
                            if (verb == "add")
                                m_es_aliases[al].insert(ix);
                            else if (verb == "remove")
                                m_es_aliases[al].erase(ix);
                        }
                    if (verb == "remove_index")
                        for (const std::string& ix : idx)
                            if (find_index(ix))
                                es_delete_index(ix);
                }
        std::erase_if(m_es_aliases, [](const auto& kv) { return kv.second.empty(); });
        save_es_meta();
        return ok("{\"acknowledged\":true,\"errors\":false}");
    }
    if (first == "_alias" || (p.size() >= 2 && p[1] == "_alias"))
    {
        if (auto e = auth("indexes.get"))
            return *e;
        const std::string want = first == "_alias" ? (p.size() > 1 ? p[1] : "*") : (p.size() > 2 ? p[2] : "*");
        std::map<std::string, std::vector<std::string>> by_index;
        for (const auto& [al, set] : m_es_aliases)
            if (pattern_matches(want, al))
                for (const std::string& ix : set)
                    if (first == "_alias" || pattern_matches(first, ix))
                        by_index[ix].push_back(al);
        if (by_index.empty() && want != "*")
            return fail(404, "aliases_not_found_exception", "aliases [" + want + "] missing");
        std::string body = "{";
        for (const auto& [ix, als] : by_index)
        {
            body += (body.size() > 1 ? "," : "") + q(ix) + ":{\"aliases\":{";
            for (size_t i = 0; i < als.size(); ++i)
                body += (i ? "," : "") + q(als[i]) + ":{}";
            body += "}}";
        }
        return ok(body + "}");
    }
    if (first == "_index_template" || first == "_template")
    {
        const std::string name = p.size() > 1 ? p[1] : std::string();
        if (m == "PUT" || m == "POST")
        {
            if (auto e = auth("indexes.create"))
                return *e;
            jvalue body;
            if (!read_body(body) || name.empty())
                return fail(400, "parse_exception", "an index template needs a name and a body");
            // The legacy form (_template) keeps its mappings at the top; the composable one under `template`.
            if (first == "_template" && !es_at(body, "template"))
            {
                jvalue t;
                t.k = jvalue::kind::object;
                for (const char* k : {"mappings", "settings"})
                    if (const jvalue* x = es_at(body, k))
                        t.members.emplace_back(k, *x);
                std::erase_if(body.members, [](const auto& kv) { return kv.first == "mappings" || kv.first == "settings"; });
                body.members.emplace_back("template", t);
            }
            // A template's analysis is read now, so an index it makes later is not refused part-way through a bulk.
            if (const jvalue* t = es_at(body, "template"))
                if (const std::string bad = es_check_analysis(es_at(*t, "settings"), es_at(*t, "mappings")); !bad.empty())
                    return fail(400, "illegal_argument_exception", bad);
            m_es_templates[name] = body;
            save_es_meta();
            return ok("{\"acknowledged\":true}");
        }
        if (m == "DELETE")
        {
            if (auto e = auth("indexes.delete"))
                return *e;
            if (!m_es_templates.erase(name))
                return fail(404, "resource_not_found_exception", "index_template [" + name + "] missing");
            save_es_meta();
            return ok("{\"acknowledged\":true}");
        }
        if (auto e = auth("indexes.get"))
            return *e;
        std::string body = first == "_template" ? "{" : "{\"index_templates\":[";
        bool any = false;
        for (const auto& [n, t] : m_es_templates)
            if (name.empty() || pattern_matches(name, n))
            {
                std::string text;
                write_json(text, t);
                body += std::string(any ? "," : "") + (first == "_template" ? q(n) + ":" + text
                                                                             : "{\"name\":" + q(n) + ",\"index_template\":" + text + "}");
                any = true;
            }
        if (!any && !name.empty())
            return fail(404, "resource_not_found_exception", "index template matching [" + name + "] not found");
        return ok(body + (first == "_template" ? "}" : "]}"));
    }

    // ---- documents across indexes ----
    if (first == "_bulk" || (p.size() == 2 && p[1] == "_bulk"))
        return es_bulk(r, w, authed, p.size() == 2 ? p[0] : std::string(), params);
    if (first == "_mget" || (p.size() == 2 && p[1] == "_mget"))
    {
        jvalue body;
        if (!read_body(body))
            return fail(400, "parse_exception", "request body is required");
        const std::string default_index = p.size() == 2 ? p[0] : std::string();
        std::string docs;
        const auto one = [&](const std::string& uid, const std::string& id, const jvalue* src) {
            if (auto e = auth("documents.get", uid))
                return false;
            source_filter f;
            read_source_filter(src, params, f);
            const api_index* ix = find_index(uid);
            const std::string key = es_key(id);
            const auto v = ix ? ix->view_of_key(key) : nullptr;
            // A document the asker's `_acl` tokens do not open is not found, as a search does not find it.
            std::optional<ordinal> o;
            if (v)
                if (const auto found = v->find_key(key); found && sees(w, *v, *found))
                    o = *found;
            docs += (docs.empty() ? "" : ",");
            if (!ix)
                docs += "{\"_index\":" + q(uid) + ",\"_id\":" + q(id) +
                        ",\"error\":{\"root_cause\":[{\"type\":\"index_not_found_exception\",\"reason\":\"no such index [" +
                        uid + "]\"}],\"type\":\"index_not_found_exception\",\"reason\":\"no such index [" + uid + "]\"}}";
            else if (!o)
                docs += "{\"_index\":" + q(uid) + ",\"_id\":" + q(id) + ",\"found\":false}";
            else
                docs += "{\"_index\":" + q(uid) + ",\"_id\":" + q(id) + ",\"_version\":" +
                        std::to_string(es_state(uid, key).version) + ",\"_seq_no\":" +
                        std::to_string(es_state(uid, key).seq) + ",\"_primary_term\":1,\"found\":true" +
                        (f.none ? std::string() : ",\"_source\":" + source_of(*v, v->doc(*o).text, f, nullptr)) + "}";
            return true;
        };
        if (const jvalue* list = es_at(body, "docs"); list && list->k == jvalue::kind::array)
            for (const jvalue& d : list->items)
            {
                const jvalue* ix = es_at(d, "_index");
                const jvalue* id = es_at(d, "_id");
                if (!one(ix ? text_of(*ix) : default_index, id ? text_of(*id) : std::string(), es_at(d, "_source")))
                    return fail(403, "security_exception", "action [indices:data/read/mget] is unauthorized");
            }
        else if (const jvalue* ids = es_at(body, "ids"); ids && ids->k == jvalue::kind::array)
            for (const jvalue& id : ids->items)
                if (!one(default_index, text_of(id), nullptr))
                    return fail(403, "security_exception", "action [indices:data/read/mget] is unauthorized");
        return ok("{\"docs\":[" + docs + "]}");
    }

    // ---- search across indexes ----
    const bool search_path = (first == "_search" || first == "_count" || first == "_msearch") ||
                             (p.size() >= 2 && (p[1] == "_search" || p[1] == "_count" || p[1] == "_msearch"));
    // What a search keeps open belongs to the credential that opened it: no other reads it on, or frees it.
    const std::string owner = socketley::crypto::enrollment::hash_secret(authed.authorization);
    if (first == "_search" && p.size() >= 2 && p[1] == "scroll")
    {
        if (auto e = auth("search"))
            return *e;
        return es_scroll(r, params, owner);
    }
    if (first == "_pit" && m == "DELETE")
    {
        if (auto e = auth("search"))
            return *e;
        jvalue body;
        read_body(body);
        const jvalue* id = es_at(body, "id");
        const auto it = id ? m_es_pits.find(text_of(*id)) : m_es_pits.end();
        const bool gone = it != m_es_pits.end() && it->second.owner == owner;
        if (gone)
            m_es_pits.erase(it);
        return ok(std::string("{\"succeeded\":") + (gone ? "true" : "false") + ",\"num_freed\":" + (gone ? "1" : "0") + "}");
    }
    if (p.size() == 2 && p[1] == "_pit" && m == "POST")
    {
        es_error err;
        const auto targets = es_targets(p[0], err, true);
        if (targets.empty())
            return err.status == 404 ? es_fail(r, err) : fail(404, "index_not_found_exception", "no such index [" + p[0] + "]");
        for (api_index* ix : targets)
            if (auto e = auth("search", ix->uid))
                return *e;
        int64_t keep = 60'000;
        if (const auto it = params.find("keep_alive"); it != params.end())
            if (!es_keep_alive(it->second, keep, err))
                return es_fail(r, err);
        es_expire();
        if (m_es_pits.size() >= es_max_contexts)
            return fail(429, "es_rejected_execution_exception", "Trying to create too many point in time contexts. Must be "
                                                                "less than or equal to: [" + std::to_string(es_max_contexts) + "].");
        es_pit pit;
        for (api_index* ix : targets)
            pit.views.push_back({ix->uid, ix->views()});
        pit.until_ms = wall_ms() + keep;
        pit.owner = owner;
        const std::string id = uuid_v7();
        m_es_pits[id] = std::move(pit);
        return ok("{\"id\":" + q(id) + ",\"_shards\":" + shards_json() + "}");
    }
    if (search_path)
    {
        const bool msearch = first == "_msearch" || (p.size() >= 2 && p[1] == "_msearch");
        const bool count = first == "_count" || (p.size() >= 2 && p[1] == "_count");
        const std::string names = first.starts_with('_') ? std::string("*") : p[0];
        if (msearch)
            return es_msearch(r, w, authed, names, params);
        jvalue body;
        if (!read_body(body))
            return fail(400, "parse_exception", "request body is not JSON");
        // A scroll's keep_alive and count are bounded as ES bounds them, before anything is searched.
        if (const auto it = params.find("scroll"); it != params.end() && !count)
        {
            int64_t keep = 0;
            es_error err;
            if (!es_keep_alive(it->second, keep, err))
                return es_fail(r, err);
            es_expire();
            if (m_es_scrolls.size() >= es_max_contexts)
                return fail(429, "es_rejected_execution_exception", "Trying to create too many scroll contexts. Must be "
                                                                    "less than or equal to: [" + std::to_string(es_max_contexts) + "].");
        }
        // A point in time names its own indexes and their views as they were.
        std::vector<std::pair<api_index*, std::vector<std::shared_ptr<const view>>>> pit_views;
        std::vector<api_index*> targets;
        if (const jvalue* pit = es_at(body, "pit"))
        {
            const jvalue* id = es_at(*pit, "id");
            const auto it = id ? m_es_pits.find(text_of(*id)) : m_es_pits.end();
            if (it == m_es_pits.end() || it->second.owner != owner)
                return fail(404, "search_context_missing_exception", "No search context found for id [" +
                                                                         (id ? text_of(*id) : std::string()) + "]");
            for (const auto& [uid, views] : it->second.views)
                if (api_index* ix = find_index(uid))
                {
                    targets.push_back(ix);
                    pit_views.push_back({ix, views});
                }
            if (const jvalue* ka = es_at(*pit, "keep_alive"))
            {
                int64_t keep = 0;
                if (parse_fixed_interval(text_of(*ka), keep))
                    it->second.until_ms = wall_ms() + keep;
            }
        }
        else
        {
            es_error err;
            targets = es_targets(names, err, names != "*");
            if (targets.empty() && err.status == 404)
                return es_fail(r, err);
        }
        for (api_index* ix : targets)
            if (auto e = auth("search", ix->uid))
                return *e;
        const int64_t t0 = mono_ns();
        struct es_job
        {
            std::vector<es_target> targets;
            jvalue body;
            es_result res;
            es_error err;
            bool ok{false};
        };
        auto job = std::make_shared<es_job>();
        job->targets = es_snapshot(targets, pit_views.empty() ? nullptr : &pit_views, &w);
        job->res.keep_all = params.count("scroll") != 0;
        if (count)
        {
            // _count: the query alone, no hits.
            job->body.k = jvalue::kind::object;
            if (const jvalue* qq = es_at(body, "query"))
                job->body.members.emplace_back("query", *qq);
            jvalue zero;
            zero.k = jvalue::kind::number;
            zero.s = "0";
            job->body.members.emplace_back("size", zero);
        }
        else
            job->body = body;
        // The answer, made on the loop: the count, or the page with a scroll kept for the next ones.
        const auto finish = [this, rq = r, body, params, count, t0, job, owner]() -> response {
            es_result& res = job->res;
            if (!job->ok)
                return es_fail(rq, job->err);
            if (count)
                return es_out(rq, 200, "{\"count\":" + std::to_string(res.total) + ",\"_shards\":" + shards_json() + "}");
            std::string head;
            if (const auto it = params.find("scroll"); it != params.end())
            {
                // A scroll keeps every hit in order; each call of _search/scroll hands out the next page.
                size_t held = 0;
                for (const auto& [sid, s] : m_es_scrolls)
                    held += s.hits.size();
                if (held + res.hits.size() > es_max_scroll_hits)
                {
                    es_error full{429, "es_rejected_execution_exception",
                                  "The open scrolls hold " + std::to_string(held) + " hits and this one " +
                                      std::to_string(res.hits.size()) + ", past " + std::to_string(es_max_scroll_hits) +
                                      "; clear scrolls or page with search_after."};
                    return es_fail(rq, full);
                }
                es_scroll_state st;
                st.owner = owner;
                st.hits = std::move(res.hits);
                st.at = res.size;
                st.size = res.size;
                st.body = body;
                st.params = params;
                st.total = res.total;
                st.sorted_by_score = res.sorted_by_score;
                st.sorts = res.sorts;
                int64_t keep = 60'000;
                es_error unused;
                if (!es_keep_alive(it->second, keep, unused)) {}
                st.until_ms = wall_ms() + keep;
                const std::string id = uuid_v7();
                es_result first_page;
                first_page.hits.assign(st.hits.begin(),
                                       st.hits.begin() + static_cast<ptrdiff_t>(std::min(st.hits.size(), st.size)));
                first_page.total = st.total;
                first_page.size = st.size;
                first_page.sorted_by_score = st.sorted_by_score;
                first_page.sorts = st.sorts;
                for (const es_hit& h : first_page.hits)
                    first_page.max_score = std::max(first_page.max_score, h.score);
                first_page.aggregations = res.aggregations;
                first_page.has_aggs = res.has_aggs;
                m_es_scrolls[id] = std::move(st);
                head = "\"_scroll_id\":" + q(id) + ",";
                return es_out(rq, 200, es_result_json(first_page, body, params, (mono_ns() - t0) / 1'000'000, head));
            }
            if (const jvalue* pit = es_at(body, "pit"))
                if (const jvalue* id = es_at(*pit, "id"))
                    head = "\"pit_id\":" + q(text_of(*id)) + ",";
            return es_out(rq, 200, es_result_json(res, body, params, (mono_ns() - t0) / 1'000'000, head));
        };
        const auto run = [this, job, params] {
            job->ok = es_search(job->targets, job->body, params, job->res, job->err);
            if (job->ok)
                es_warm(job->res);
        };
        // An index read from its files is searched on the query pool (8.3.6), the loop going on meanwhile.
        const bool disk = std::any_of(job->targets.begin(), job->targets.end(), [](const es_target& t) { return t.on_disk; });
        if (disk && off_loop(r, "elasticsearch", run, finish))
        {
            response later;
            later.deferred = true;
            return later;
        }
        job->ok = es_search(job->targets, job->body, params, job->res, job->err);
        return finish();
    }

    if (first == "_reindex" && m == "POST")
    {
        jvalue body;
        if (!read_body(body))
            return fail(400, "parse_exception", "request body is required");
        const jvalue* src = es_at(body, "source");
        const jvalue* dst = es_at(body, "dest");
        if (!src || !dst || !es_at(*src, "index") || !es_at(*dst, "index"))
            return fail(400, "action_request_validation_exception", "Validation Failed: 1: source and dest indexes are required;");
        if (es_at(body, "script"))
            return fail(400, "illegal_argument_exception", "[script] is not supported: socketley runs no scripts");
        const jvalue* si = es_at(*src, "index");
        std::string names;
        if (si->k == jvalue::kind::array)
            for (const jvalue& x : si->items)
                names += (names.empty() ? "" : ",") + text_of(x);
        else
            names = text_of(*si);
        const std::string dest = text_of(*es_at(*dst, "index"));
        std::string why;
        if (!es_index_name(dest, why))
            return fail(400, "invalid_index_name_exception", "Invalid index name [" + dest + "], " + why);
        es_error err;
        const auto targets = es_targets(names, err, true);
        if (targets.empty())
            return es_fail(r, err.status == 404 ? err : es_error{404, "index_not_found_exception", "no such index [" + names + "]"});
        for (api_index* ix : targets)
            if (auto e = auth("search", ix->uid))
                return *e;
        if (auto e = auth("documents.add", dest))
            return *e;
        const int64_t t0 = mono_ns();
        es_result res;
        res.keep_all = true;
        jvalue only;
        only.k = jvalue::kind::object;
        if (const jvalue* qq = es_at(*src, "query"))
            only.members.emplace_back("query", *qq);
        if (!es_search(es_snapshot(targets, nullptr, &w), only, params, res, err))
            return es_fail(r, err);
        std::vector<uint64_t> waits;
        es_auto_create(dest, waits);
        // The documents as they are, `_id` kept, written to the destination in batches of 10,000.
        std::string batch;
        size_t n = 0, total = 0;
        for (const es_hit& h : res.hits)
        {
            batch += (batch.empty() ? "" : ",") + std::string(h.v->doc(h.o).text);
            ++n;
            ++total;
            if (n == 10000)
            {
                waits.push_back(es_write(dest, "[" + batch + "]", n, false, w));
                batch.clear();
                n = 0;
            }
        }
        if (n)
            waits.push_back(es_write(dest, "[" + batch + "]", n, false, w));
        const std::string done = "{\"took\":" + std::to_string((mono_ns() - t0) / 1'000'000) +
                                 ",\"timed_out\":false,\"total\":" + std::to_string(total) + ",\"updated\":0,\"created\":" +
                                 std::to_string(total) +
                                 ",\"deleted\":0,\"batches\":1,\"version_conflicts\":0,\"noops\":0,\"retries\":"
                                 "{\"bulk\":0,\"search\":0},\"throttled_millis\":0,\"requests_per_second\":-1.0,"
                                 "\"throttled_until_millis\":0,\"failures\":[]}";
        return es_wait(r, waits, [this, r, done] { return es_out(r, 200, done); });
    }
    if (first == "_analyze" || (p.size() == 2 && p[1] == "_analyze"))
    {
        jvalue body;
        if (!read_body(body))
            return fail(400, "parse_exception", "request body is not JSON");
        const jvalue* text = es_at(body, "text");
        if (!text)
            return fail(400, "action_request_validation_exception", "Validation Failed: 1: text is missing;");
        // The index's own cutting where one is named, the default rules otherwise.
        std::shared_ptr<const text_cutter> cutter;
        if (p.size() == 2)
        {
            const api_index* ix = find_index(p[0]);
            if (!ix)
                return fail(404, "index_not_found_exception", "no such index [" + p[0] + "]");
            if (auto e = auth("indexes.get", p[0]))
                return *e;
            cutter = ix->current()->cutter;
        }
        else if (auto e = auth("version"))
            return *e;
        if (!cutter)
            cutter = std::make_shared<text_cutter>();
        std::vector<std::string> texts;
        if (text->k == jvalue::kind::array)
            for (const jvalue& x : text->items)
                texts.push_back(text_of(x));
        else
            texts.push_back(text_of(*text));
        std::string tokens;
        uint32_t position = 0;
        size_t base = 0;
        for (const std::string& t : texts)
        {
            std::vector<piece> ps;
            cutter->cut_into(t, ps);
            for (const piece& pc : ps)
            {
                if (pc.kind != piece_kind::word)
                    continue;
                tokens += (tokens.empty() ? "{" : ",{") + std::string("\"token\":") + q(pc.lemma) +
                          ",\"start_offset\":" + std::to_string(base + pc.start) + ",\"end_offset\":" +
                          std::to_string(base + pc.start + pc.len) + ",\"type\":\"<ALPHANUM>\",\"position\":" +
                          std::to_string(position++) + "}";
            }
            base += t.size() + 1;
            position += 100;
        }
        return ok("{\"tokens\":[" + tokens + "]}");
    }
    if (first == "_refresh" || first == "_flush" || first == "_forcemerge")
    {
        if (auto e = auth("indexes.get"))
            return *e;
        std::vector<uint64_t> waits;
        for (const auto& [uid, ix] : m_indexes)
            for (const uint64_t u : es_pending(uid))
                waits.push_back(u);
        return es_settle(r, std::move(waits), first == "_forcemerge", params);
    }
    // The tasks of force-merges told not to wait, as a client polls them (VectorDBBench, Rally's merges' wait).
    if (first == "_tasks" && m == "GET")
    {
        if (auto e = auth("indexes.get"))
            return *e;
        const std::string node = m_es_cluster_uuid.substr(0, 22);
        const auto task_json = [&](uint64_t id) {
            return "{\"node\":" + q(node) + ",\"id\":" + std::to_string(id) +
                   ",\"type\":\"transport\",\"action\":\"indices:admin/forcemerge\",\"description\":\"Force-merge indices\","
                   "\"start_time_in_millis\":0,\"running_time_in_nanos\":0,\"cancellable\":false}";
        };
        if (p.size() >= 2)
        {
            const size_t colon = p[1].rfind(':');
            const uint64_t id = colon == std::string::npos ? 0 : std::strtoull(p[1].c_str() + colon + 1, nullptr, 10);
            const auto it = m_es_merges.find(id);
            if (it == m_es_merges.end())
                return fail(404, "resource_not_found_exception",
                            "task [" + p[1] + "] isn't running and hasn't stored its results");
            const bool done = es_ended(it->second);
            const std::string body = "{\"completed\":" + std::string(done ? "true" : "false") + ",\"task\":" +
                                     task_json(id) +
                                     (done ? ",\"response\":{\"_shards\":" + shards_json() + "}}" : std::string("}"));
            if (done)
                m_es_merges.erase(it);
            return ok(body);
        }
        // The running ones, all of them force-merges; another action asked for lists none.
        const auto act = params.find("actions");
        const bool merges = act == params.end() || pattern_matches(act->second, "indices:admin/forcemerge") ||
                            act->second.find("forcemerge") != std::string::npos;
        std::string tasks;
        if (merges)
            for (const auto& [id, waits] : m_es_merges)
                if (!es_ended(waits))
                    tasks += (tasks.empty() ? "" : ",") + q(node + ":" + std::to_string(id)) + ":" + task_json(id);
        return ok(tasks.empty() ? std::string("{\"nodes\":{}}")
                                : "{\"nodes\":{" + q(node) + ":{\"name\":" + q(std::string(m_owner.get_name())) +
                                      ",\"tasks\":{" + tasks + "}}}}");
    }
    // _all is the index expression of every index before an action, never an index of its own.
    if (first.starts_with('_') && !(first == "_all" && p.size() >= 2))
        return fail(400, "illegal_argument_exception", "request [" + m + " " + r.path + "] is not served by socketley");

    // ---- one index ----
    const std::string uid = p[0];
    if (p.size() == 1)
    {
        if (m == "HEAD")
        {
            es_error err;
            const auto targets = es_targets(uid, err, false);
            for (api_index* ix : targets)
                if (auto e = auth("indexes.get", ix->uid))
                    return *e;
            if (targets.empty())
                if (auto e = auth("indexes.get"))
                    return *e;
            return ok({}, targets.empty() ? 404 : 200);
        }
        if (m == "PUT")
        {
            if (auto e = auth("indexes.create"))
                return *e;
            std::string why;
            if (!es_index_name(uid, why))
                return fail(400, "invalid_index_name_exception", "Invalid index name [" + uid + "], " + why);
            if (find_index(uid) || m_es_creating.count(uid))
                return fail(400, "resource_already_exists_exception", "index [" + uid + "/" + uid + "] already exists");
            jvalue body;
            if (!read_body(body))
                return fail(400, "parse_exception", "request body is not JSON");
            if (const std::string bad = es_check_analysis(es_at(body, "settings"), es_at(body, "mappings")); !bad.empty())
                return fail(400, "illegal_argument_exception", bad);
            const auto tasks = es_create_index(uid, es_at(body, "mappings"), es_at(body, "settings"));
            m_es_creating.insert(uid);
            if (const jvalue* als = es_at(body, "aliases"); als && als->k == jvalue::kind::object)
            {
                for (const auto& [al, spec] : als->members)
                    m_es_aliases[al].insert(uid);
                save_es_meta();
            }
            return es_wait(r, tasks, [this, r, uid, tasks] {
                m_es_creating.erase(uid);
                for (const uint64_t u : tasks)
                    if (const auto it = m_task_by_uid.find(u); it != m_task_by_uid.end() && it->second->status == "failed")
                    {
                        es_error e;
                        e.type = "illegal_argument_exception";
                        e.reason = "the index [" + uid + "] could not be made: " + it->second->error;
                        return es_fail(r, e);
                    }
                return es_out(r, 200, "{\"acknowledged\":true,\"shards_acknowledged\":true,\"index\":" + q(uid) + "}");
            });
        }
        if (m == "DELETE")
        {
            es_error err;
            const auto targets = es_targets(uid, err, true);
            if (targets.empty())
                return es_fail(r, err.status == 404 ? err : es_error{404, "index_not_found_exception", "no such index [" + uid + "]"});
            std::vector<uint64_t> waits;
            for (api_index* ix : targets)
            {
                if (auto e = auth("indexes.delete", ix->uid))
                    return *e;
                waits.push_back(es_delete_index(ix->uid));
            }
            return es_wait(r, waits, [this, r] { return es_out(r, 200, "{\"acknowledged\":true}"); });
        }
        if (m == "GET")
        {
            es_error err;
            const auto targets = es_targets(uid, err, true);
            if (targets.empty())
                return es_fail(r, err.status == 404 ? err : es_error{404, "index_not_found_exception", "no such index [" + uid + "]"});
            std::string body = "{";
            for (size_t i = 0; i < targets.size(); ++i)
            {
                if (auto e = auth("indexes.get", targets[i]->uid))
                    return *e;
                std::string aliases;
                for (const auto& [al, set] : m_es_aliases)
                    if (set.count(targets[i]->uid))
                        aliases += (aliases.empty() ? "" : ",") + q(al) + ":{}";
                body += (i ? "," : "") + q(targets[i]->uid) + ":{\"aliases\":{" + aliases + "},\"mappings\":" +
                        es_mapping(*targets[i]) + ",\"settings\":" + es_settings(*targets[i]) + "}";
            }
            return ok(body + "}");
        }
        return fail(405, "method_not_allowed", "Incorrect HTTP method for uri [/" + uid + "] and method [" + m + "]");
    }
    const std::string& action = p[1];
    if (action == "_mapping" || action == "_mappings")
    {
        es_error err;
        const auto targets = es_targets(uid, err, true);
        if (targets.empty())
            return es_fail(r, err.status == 404 ? err : es_error{404, "index_not_found_exception", "no such index [" + uid + "]"});
        // Each index the expression resolves to is checked, never the expression: pub*,secret is two indexes.
        for (api_index* ix : targets)
            if (auto e = auth(m == "PUT" || m == "POST" ? "settings.update" : "settings.get", ix->uid))
                return *e;
        if (m == "PUT" || m == "POST")
        {
            jvalue body;
            if (!read_body(body))
                return fail(400, "parse_exception", "request body is not JSON");
            // New fields are added to the mapping kept, as ES merges a mapping update.
            jvalue s;
            json::json_reader(targets[0]->settings_json, json::json_policy{64, true, false, false}).document(s);
            jvalue mapping;
            mapping.k = jvalue::kind::object;
            if (const jvalue* had = value_at(s, "x-socketley-mapping"); had && had->k == jvalue::kind::object)
                mapping = *had;
            jvalue* props = nullptr;
            for (auto& [k, v] : mapping.members)
                if (k == "properties")
                    props = &v;
            if (!props)
            {
                jvalue empty;
                empty.k = jvalue::kind::object;
                mapping.members.emplace_back("properties", empty);
                props = &mapping.members.back().second;
            }
            // The analyzers the text fields are cut with ("" for the index's default), which a new field must keep to.
            std::function<void(const jvalue&, std::set<std::string>&)> analyzers = [&](const jvalue& p,
                                                                                       std::set<std::string>& out) {
                for (const auto& [f, spec] : p.members)
                {
                    const jvalue* t = es_at(spec, "type");
                    if (t && (text_of(*t) == "text" || text_of(*t) == "match_only_text"))
                        for (const char* k : {"analyzer", "search_analyzer"})
                            out.insert(es_at(spec, k) ? text_of(*es_at(spec, k)) : std::string());
                    for (const char* k : {"properties", "fields"})
                        if (const jvalue* sub = es_at(spec, k); sub && sub->k == jvalue::kind::object)
                            analyzers(*sub, out);
                }
            };
            if (const jvalue* np = es_at(body, "properties"); np && np->k == jvalue::kind::object)
            {
                std::set<std::string> had, want;
                analyzers(*props, had);
                analyzers(*np, want);
                for (const std::string& a : want)
                    if (!had.empty() && !had.count(a))
                        return fail(400, "illegal_argument_exception",
                                    "analyzer [" + (a.empty() ? std::string("default") : a) +
                                        "] is not one the index's fields are cut with: socketley cuts every field "
                                        "of an index alike, its analysis set when the index is made");
            }
            if (const jvalue* np = es_at(body, "properties"); np && np->k == jvalue::kind::object)
                for (const auto& [f, spec] : np->members)
                {
                    std::erase_if(props->members, [&](const auto& kv) { return kv.first == f; });
                    props->members.emplace_back(f, spec);
                }
            std::map<std::string, std::string> types;
            flatten_mapping(*props, "", types);
            jvalue patch;
            patch.k = jvalue::kind::object;
            patch.members.emplace_back("x-socketley-mapping", mapping);
            jvalue dates;
            dates.k = jvalue::kind::array;
            for (const auto& [f, type] : types)
                if (type == "date" || type == "date_nanos")
                {
                    jvalue x;
                    x.k = jvalue::kind::string;
                    x.s = f;
                    dates.items.push_back(x);
                }
            if (!dates.items.empty())
                patch.members.emplace_back("x-socketley-dates", dates);
            task t;
            t.type = "settingsUpdate";
            t.index_uid = targets[0]->uid;
            t.body = "\n";
            write_json(t.body, patch);
            t.details = "{}";
            enqueue(std::move(t));
            return es_wait(r, {m_next_task - 1}, [this, r] { return es_out(r, 200, "{\"acknowledged\":true}"); });
        }
        std::string body = "{";
        for (size_t i = 0; i < targets.size(); ++i)
            body += (i ? "," : "") + q(targets[i]->uid) + ":{\"mappings\":" + es_mapping(*targets[i]) + "}";
        return ok(body + "}");
    }
    if (action == "_settings")
    {
        es_error err;
        const auto targets = es_targets(uid, err, true);
        if (targets.empty())
            return es_fail(r, err.status == 404 ? err : es_error{404, "index_not_found_exception", "no such index [" + uid + "]"});
        for (api_index* ix : targets)
            if (auto e = auth(m == "PUT" ? "settings.update" : "settings.get", ix->uid))
                return *e;
        if (m == "PUT")
        {
            jvalue body;
            if (!read_body(body))
                return fail(400, "parse_exception", "request body is not JSON");
            // Analysis is set when an index is made, as Elasticsearch takes it on a closed index alone.
            const jvalue* idx = es_at(body, "index");
            if (es_at(body, "analysis") || (idx && es_at(*idx, "analysis")))
                return fail(400, "illegal_argument_exception",
                            "Can't update non dynamic settings [[index.analysis]] for open indices [[" + uid + "]]");
            return ok("{\"acknowledged\":true}");
        }
        std::string body = "{";
        for (size_t i = 0; i < targets.size(); ++i)
            body += (i ? "," : "") + q(targets[i]->uid) + ":{\"settings\":" + es_settings(*targets[i]) + "}";
        return ok(body + "}");
    }
    if (action == "_refresh" || action == "_flush" || action == "_forcemerge")
    {
        // The target is an index expression as Elasticsearch reads it: _all, a pattern, a comma list or an alias.
        es_error err;
        const auto targets = es_targets(uid, err, true);
        if (err.status == 404)
            return es_fail(r, err);
        std::vector<uint64_t> waits;
        for (api_index* ix : targets)
        {
            if (auto e = auth("indexes.get", ix->uid))
                return *e;
            for (const uint64_t u : es_pending(ix->uid))
                waits.push_back(u);
        }
        if (targets.empty())
            if (auto e = auth("indexes.get"))
                return *e;
        return es_settle(r, std::move(waits), action == "_forcemerge", params);
    }
    if (action == "_doc" || action == "_create" || action == "_source" || action == "_update")
        return es_document(r, w, authed, uid, params);
    if (action == "_delete_by_query" || action == "_update_by_query")
    {
        const std::string act = action == "_delete_by_query" ? "documents.delete" : "documents.add";
        if (auto e = auth(act))
            return *e;
        jvalue body;
        if (!read_body(body))
            return fail(400, "parse_exception", "request body is not JSON");
        if (es_at(body, "script"))
            return fail(400, "illegal_argument_exception", "[script] is not supported: socketley runs no scripts");
        es_error err;
        const auto targets = es_targets(uid, err, true);
        if (targets.empty())
            return es_fail(r, err);
        for (api_index* ix : targets)
            if (auto e = auth(act, ix->uid))
                return *e;
        const int64_t t0 = mono_ns();
        es_result res;
        res.keep_all = true;
        jvalue only;
        only.k = jvalue::kind::object;
        if (const jvalue* qq = es_at(body, "query"))
            only.members.emplace_back("query", *qq);
        if (!es_search(es_snapshot(targets, nullptr, &w), only, params, res, err))
            return es_fail(r, err);
        std::vector<uint64_t> waits;
        std::map<std::string, std::vector<std::string>> keys;
        std::map<std::string, std::string> docs;
        for (const es_hit& h : res.hits)
        {
            const doc_text d = h.v->doc(h.o);
            if (action == "_delete_by_query")
            {
                // The document's key is its index's primary key, `_id` only for what the ES API wrote.
                jvalue j;
                json::json_reader(d.text, json::json_policy{json::document_depth, true, false, false}).document(j);
                if (const jvalue* k = h.v->primary_key ? value_at(j, *h.v->primary_key) : es_at(j, "_id"))
                    keys[h.index].push_back(text_of(*k));
            }
            else
                docs[h.index] += (docs[h.index].empty() ? "" : ",") + std::string(d.text);
        }
        for (const auto& [ix, ks] : keys)
            waits.push_back(es_delete(ix, ks));
        for (const auto& [ix, ds] : docs)
            waits.push_back(es_write(ix, "[" + ds + "]", res.hits.size(), false, w));
        const bool wait = params.count("refresh") && params.at("refresh") != "false";
        const std::string done = std::string("{\"took\":") + std::to_string((mono_ns() - t0) / 1'000'000) +
                                 ",\"timed_out\":false,\"total\":" + std::to_string(res.total) +
                                 (action == "_delete_by_query" ? ",\"deleted\":" : ",\"updated\":") +
                                 std::to_string(res.total) +
                                 ",\"batches\":1,\"version_conflicts\":0,\"noops\":0,\"retries\":{\"bulk\":0,\"search\":0},"
                                 "\"throttled_millis\":0,\"requests_per_second\":-1.0,\"throttled_until_millis\":0,\"failures\":[]}";
        if (!wait)
            return ok(done);
        return es_wait(r, waits, [this, r, done] { return es_out(r, 200, done); });
    }
    return fail(400, "illegal_argument_exception", "request [" + m + " " + r.path + "] is not served by socketley");
}

std::string search_run::es_settings(const api_index& ix) const
{
    return "{\"index\":{\"number_of_shards\":\"" + std::to_string(std::max<size_t>(1, ix.parts.size())) +
           "\",\"number_of_replicas\":\"0\",\"provided_name\":" + q(ix.uid) + ",\"uuid\":" + q(ix.uid) +
           ",\"creation_date\":\"" + std::to_string(ix.created_ns / 1'000'000) +
           "\",\"version\":{\"created\":\"8190099\"}}}";
}

namespace
{

// Lucene's stop words of English (EnglishAnalyzer) and German (GermanAnalyzer, Snowball's list), Elasticsearch's
// _english_ and _german_.
constexpr std::string_view english_stop[] = {
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "for", "if", "in", "into", "is", "it", "no", "not", "of",
    "on", "or", "such", "that", "the", "their", "then", "there", "these", "they", "this", "to", "was", "will", "with"};
constexpr std::string_view german_stop[] = {
    "aber", "alle", "allem", "allen", "aller", "alles", "als", "also", "am", "an", "ander", "andere", "anderem",
    "anderen", "anderer", "anderes", "anderm", "andern", "anderr", "anders", "auch", "auf", "aus", "bei", "bin", "bis",
    "bist", "da", "damit", "dann", "der", "den", "des", "dem", "die", "das", "daß", "dass", "derselbe", "derselben",
    "denselben", "desselben", "demselben", "dieselbe", "dieselben", "dasselbe", "dazu", "dein", "deine", "deinem",
    "deinen", "deiner", "deines", "denn", "derer", "dessen", "dich", "dir", "du", "dies", "diese", "diesem", "diesen",
    "dieser", "dieses", "doch", "dort", "durch", "ein", "eine", "einem", "einen", "einer", "eines", "einig", "einige",
    "einigem", "einigen", "einiger", "einiges", "einmal", "er", "ihn", "ihm", "es", "etwas", "euer", "eure", "eurem",
    "euren", "eurer", "eures", "für", "gegen", "gewesen", "hab", "habe", "haben", "hat", "hatte", "hatten", "hier",
    "hin", "hinter", "ich", "mich", "mir", "ihr", "ihre", "ihrem", "ihren", "ihrer", "ihres", "euch", "im", "in",
    "indem", "ins", "ist", "jede", "jedem", "jeden", "jeder", "jedes", "jene", "jenem", "jenen", "jener", "jenes",
    "jetzt", "kann", "kein", "keine", "keinem", "keinen", "keiner", "keines", "können", "könnte", "machen", "man",
    "manche", "manchem", "manchen", "mancher", "manches", "mein", "meine", "meinem", "meinen", "meiner", "meines",
    "mit", "muss", "musste", "nach", "nicht", "nichts", "noch", "nun", "nur", "ob", "oder", "ohne", "sehr", "sein",
    "seine", "seinem", "seinen", "seiner", "seines", "selbst", "sich", "sie", "ihnen", "sind", "so", "solche",
    "solchem", "solchen", "solcher", "solches", "soll", "sollte", "sondern", "sonst", "über", "um", "und", "uns",
    "unsere", "unserem", "unseren", "unser", "unseres", "unter", "viel", "vom", "von", "vor", "während", "war",
    "waren", "warst", "was", "weg", "weil", "weiter", "welche", "welchem", "welchen", "welcher", "welches", "wenn",
    "werde", "werden", "wie", "wieder", "will", "wir", "wird", "wirst", "wo", "wollen", "wollte", "würde", "würden",
    "zu", "zum", "zur", "zwar", "zwischen"};

std::string lower_ascii(std::string s)
{
    for (char& c : s)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    return s;
}

std::string trimmed(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t'))
        s.remove_suffix(1);
    return std::string(s);
}

std::vector<std::string> comma_list(std::string_view s)
{
    std::vector<std::string> out;
    for (size_t at = 0; at <= s.size();)
    {
        const size_t comma = std::min(s.find(',', at), s.size());
        if (std::string w = trimmed(s.substr(at, comma - at)); !w.empty())
            out.push_back(lower_ascii(std::move(w)));
        at = comma + 1;
    }
    return out;
}

// A stop list as Elasticsearch names one: _english_, _german_, _none_, or the words themselves.
std::string stop_words_of(const jvalue* v, const std::string& filter, std::vector<std::string>& out)
{
    out.clear();
    // A stop filter without a list takes English's.
    const std::string name = v && v->k == jvalue::kind::string ? v->s : std::string(v ? "" : "_english_");
    if (v && v->k == jvalue::kind::array)
    {
        for (const jvalue& w : v->items)
            out.push_back(lower_ascii(text_of(w)));
        return {};
    }
    if (name == "_english_")
        out.assign(std::begin(english_stop), std::end(english_stop));
    else if (name == "_german_")
        out.assign(std::begin(german_stop), std::end(german_stop));
    else if (name != "_none_")
        return "stop words [" + name + "] of filter [" + filter + "] are not served by socketley: _english_, _german_, "
               "_none_ or a list";
    return {};
}

// The stemming role an Elasticsearch stemmer language names, empty where it names none socketley has.
std::string stem_role_of(std::string language)
{
    language = lower_ascii(std::move(language));
    static const std::pair<std::string_view, std::string_view> named[] = {
        {"english", "en"}, {"porter", "en"}, {"porter2", "en"}, {"light_english", "light:en"},
        {"minimal_english", "minimal:en"}, {"possessive_english", "possessive:en"}, {"kstem", "minimal:en"},
        {"german", "de"}, {"german2", "de"}, {"light_german", "light:de"}};
    for (const auto& [k, v] : named)
        if (language == k)
            return std::string(v);
    if (language.starts_with("light_"))
    {
        const char* sb = stemmer::snowball_name(language.substr(6));
        if (!sb)
            return {};
        // The light stemmer by the language's two letters, as stemmer takes them.
        for (const std::string_view iso : {"de", "es", "it", "sv", "en"})
            if (stemmer::snowball_name(iso) && std::string_view(stemmer::snowball_name(iso)) == sb)
                return "light:" + std::string(iso);
        return {};
    }
    return stemmer::snowball_name(language) ? language : std::string();
}

// One filter of a chain applied to the switches it comes to.
std::string apply_filter(const jvalue* analysis, const std::string& name, const std::string& analyzer, es_cutting& c)
{
    const jvalue* defs = analysis ? es_at(*analysis, "filter") : nullptr;
    const jvalue* spec = defs ? es_at(*defs, name) : nullptr;
    const jvalue* t = spec ? es_at(*spec, "type") : nullptr;
    const std::string type = t ? text_of(*t) : name;
    const auto param = [&](const char* k) { return spec ? es_at(*spec, k) : nullptr; };
    const auto refuse = [&](const std::string& why) {
        return "filter [" + name + "]" + (analyzer.empty() ? std::string() : " of analyzer [" + analyzer + "]") + " " + why;
    };
    const auto set_stem = [&](const std::string& role) -> std::string {
        if (role.empty())
            return refuse("names a stemmer socketley does not have");
        // English's possessive filter comes before its stemmer, which removes a trailing 's as well.
        if (c.stem.empty() || c.stem == "possessive:en")
            c.stem = role;
        else if (role != "possessive:en" && role != c.stem)
            return refuse("is a second stemmer after [" + c.stem + "]: socketley stems each word once");
        return {};
    };
    if (type == "lowercase" || type == "asciifolding" || type == "icu_folding" || type == "trim" || type == "unique" ||
        type == "elision" || type == "cjk_width")
        return {};
    if (type == "stop")
    {
        if (param("stopwords_path"))
            return refuse("reads its stop words from a file, which socketley does not: give them inline");
        std::vector<std::string> words;
        if (std::string bad = stop_words_of(param("stopwords"), name, words); !bad.empty())
            return bad;
        for (std::string& w : words)
            if (std::find(c.stop_words.begin(), c.stop_words.end(), w) == c.stop_words.end())
                c.stop_words.push_back(std::move(w));
        return {};
    }
    if (type == "stemmer")
    {
        const jvalue* l = param("language");
        if (!l)
            l = param("name");
        return set_stem(stem_role_of(l ? text_of(*l) : std::string("english")));
    }
    if (type == "snowball")
    {
        const jvalue* l = param("language");
        const std::string lang = lower_ascii(l ? text_of(*l) : std::string("english"));
        return set_stem(stemmer::snowball_name(lang) ? lang : std::string());
    }
    if (type == "porter_stem")
        return set_stem("en");
    if (type == "kstem")
        return set_stem("minimal:en");
    if (type == "german_stem")
        return set_stem("de");
    if (type == "german_normalization")
    {
        c.german_normalization = true;
        return {};
    }
    if (type == "dictionary_decompounder" || type == "hyphenation_decompounder")
    {
        // Compounds split by the word list's words where it gives one, else by the index's own; hyphenation patterns
        // are not read.
        if (param("word_list_path") || param("hyphenation_patterns_path"))
            if (!param("word_list"))
                return refuse("reads its words from a file, which socketley does not: give word_list inline");
        c.decompound = true;
        if (const jvalue* wl = param("word_list"); wl && wl->k == jvalue::kind::array)
            for (const jvalue& w : wl->items)
                c.decompound_words.push_back(text_of(w));
        for (const char* k : {"min_subword_size", "max_subword_size", "min_word_size", "only_longest_match"})
            if (const jvalue* x = param(k))
            {
                const std::string v = text_of(*x);
                const long n = std::atol(v.c_str());
                const bool flag = std::string_view(k) == "only_longest_match";
                if (flag ? (v != "true" && v != "false") : (n < 1 || n > 64 || std::to_string(n) != v))
                    return refuse("has " + std::string(k) + " [" + v + "]: socketley takes " +
                                  (flag ? std::string("true or false") : std::string("1 to 64")));
                c.decompound_bounds[k] = v;
            }
        return {};
    }
    if (type == "synonym" || type == "synonym_graph")
    {
        if (param("synonyms_path") || param("synonyms_set"))
            return refuse("reads its synonyms from a file or a set, which socketley does not: give them inline");
        const jvalue* rules = param("synonyms");
        if (!rules || rules->k != jvalue::kind::array)
            return refuse("has no inline synonyms");
        // Solr's rules: `a, b, c` each the others, `a, b => c` a and b found as c.
        for (const jvalue& r : rules->items)
        {
            const std::string rule = text_of(r);
            if (const size_t arrow = rule.find("=>"); arrow != std::string::npos)
            {
                const auto from = comma_list(std::string_view(rule).substr(0, arrow));
                const auto to = comma_list(std::string_view(rule).substr(arrow + 2));
                for (const std::string& f : from)
                    for (const std::string& x : to)
                        if (x != f)
                            c.synonyms[f].push_back(x);
                continue;
            }
            const auto all = comma_list(rule);
            for (const std::string& f : all)
                for (const std::string& x : all)
                    if (x != f)
                        c.synonyms[f].push_back(x);
        }
        return {};
    }
    if (type == "edge_ngram" || type == "edgeNGram" || type == "ngram" || type == "nGram")
    {
        const jvalue* lo = param("min_gram");
        const jvalue* hi = param("max_gram");
        const long a = lo ? std::atol(text_of(*lo).c_str()) : 1, b = hi ? std::atol(text_of(*hi).c_str()) : 2;
        if (a < 1 || b < a || b > 20)
            return refuse("has grams of " + std::to_string(a) + " to " + std::to_string(b) +
                          " code points: socketley takes 1 <= min_gram <= max_gram <= 20");
        const bool edge = type == "edge_ngram" || type == "edgeNGram";
        (edge ? c.edge_min : c.gram_min) = static_cast<uint32_t>(a);
        (edge ? c.edge_max : c.gram_max) = static_cast<uint32_t>(b);
        return {};
    }
    return refuse("is not served by socketley");
}

}   // namespace

std::string search_run::es_check_analysis(const jvalue* settings, const jvalue* mappings, es_cutting* out) const
{
    // Analysis is read as the index's own cutting does it, which cuts every field alike: a chain naming what that
    // cannot be is refused by name, never quietly replaced (plan 7.2).
    const jvalue* idx = settings ? es_at(*settings, "index") : nullptr;
    const jvalue* analysis = settings ? es_at(idx ? *idx : *settings, "analysis") : nullptr;
    static constexpr std::string_view tokenizers[] = {"standard", "whitespace", "letter", "lowercase", "classic",
                                                       "uax_url_email", "icu_tokenizer", "keyword",
                                                       "kuromoji_tokenizer", "nori_tokenizer", "smartcn_tokenizer"};
    const jvalue* defined = analysis ? es_at(*analysis, "analyzer") : nullptr;
    if (analysis)
        for (const char* group : {"tokenizer", "char_filter", "normalizer"})
            if (const jvalue* g = es_at(*analysis, group); g && g->k == jvalue::kind::object)
                for (const auto& [name, spec] : g->members)
                {
                    const jvalue* t = es_at(spec, "type");
                    const std::string type = t ? text_of(*t) : std::string();
                    if (std::string_view(group) != "tokenizer")
                        return std::string(group) + " [" + name + "] is not served by socketley";
                    if (std::find(std::begin(tokenizers), std::end(tokenizers), type) == std::end(tokenizers))
                        return "tokenizer [" + name + "] of type [" + type + "] is not served by socketley";
                }
    // One analyzer, built in or defined, as the switches it comes to.
    const auto read = [&](const std::string& name, es_cutting& c) -> std::string {
        const jvalue* spec = defined ? es_at(*defined, name) : nullptr;
        const jvalue* t = spec ? es_at(*spec, "type") : nullptr;
        const std::string type = spec ? (t ? text_of(*t) : std::string("custom")) : name;
        const auto stop_param = [&](const char* fallback) -> std::string {
            std::vector<std::string> words;
            const jvalue* sw = spec ? es_at(*spec, "stopwords") : nullptr;
            if (spec && es_at(*spec, "stopwords_path"))
                return "analyzer [" + name + "] reads its stop words from a file, which socketley does not";
            jvalue dflt;
            dflt.k = jvalue::kind::string;
            dflt.s = fallback;
            if (std::string bad = stop_words_of(sw ? sw : &dflt, name, words); !bad.empty())
                return bad;
            c.stop_words = std::move(words);
            return {};
        };
        if (type == "standard" || type == "simple" || type == "whitespace" || type == "keyword" ||
            type == "kuromoji" || type == "nori" || type == "smartcn")
            return type == "standard" ? stop_param("_none_") : std::string();
        if (type == "stop")
            return stop_param("_english_");
        if (type == "english")
        {
            c.stem = "en";
            return stop_param("_english_");
        }
        if (type == "german")
        {
            c.stem = "light:de";
            c.german_normalization = true;
            return stop_param("_german_");
        }
        if (type == "custom" && !spec)
            return "analyzer [" + name + "] has not been configured in the index's analysis";
        if (type != "custom")
            return "analyzer [" + name + "] of type [" + type +
                   "] is not served: socketley cuts text as its index does (lower case, marks folded; english, german "
                   "and custom chains of the filters it has)";
        if (const jvalue* cf = es_at(*spec, "char_filter"); cf && !(cf->k == jvalue::kind::array && cf->items.empty()))
            return "char_filter of analyzer [" + name + "] is not served by socketley";
        if (const jvalue* tk = es_at(*spec, "tokenizer"))
            if (std::find(std::begin(tokenizers), std::end(tokenizers), text_of(*tk)) == std::end(tokenizers) &&
                !(es_at(*analysis, "tokenizer") && es_at(*es_at(*analysis, "tokenizer"), text_of(*tk))))
                return "tokenizer [" + text_of(*tk) + "] of analyzer [" + name + "] is not served by socketley";
        if (const jvalue* fl = es_at(*spec, "filter"))
        {
            std::vector<std::string> names;
            if (fl->k == jvalue::kind::array)
                for (const jvalue& f : fl->items)
                    names.push_back(text_of(f));
            else
                names.push_back(text_of(*fl));
            for (const std::string& f : names)
                if (std::string bad = apply_filter(analysis, f, name, c); !bad.empty())
                    return bad;
        }
        return {};
    };
    // Every filter and analyzer defined is read, as Elasticsearch reads each when the index is made.
    if (const jvalue* fs = analysis ? es_at(*analysis, "filter") : nullptr; fs && fs->k == jvalue::kind::object)
        for (const auto& [name, spec] : fs->members)
        {
            es_cutting alone;
            if (std::string bad = apply_filter(analysis, name, {}, alone); !bad.empty())
                return bad;
        }
    std::map<std::string, es_cutting> cuts;
    if (defined && defined->k == jvalue::kind::object)
        for (const auto& [name, spec] : defined->members)
            if (std::string bad = read(name, cuts[name]); !bad.empty())
                return bad;
    const auto cutting_of = [&](const std::string& name, es_cutting& c) -> std::string {
        if (const auto it = cuts.find(name); it != cuts.end())
        {
            c = it->second;
            return {};
        }
        return read(name, c);
    };
    // The analyzer each text field is cut with, and the one its queries are: the field's, else the index's default.
    const std::string fallback = cuts.count("default") ? "default" : "standard";
    const std::string fallback_search = cuts.count("default_search") ? "default_search" : fallback;
    std::vector<std::tuple<std::string, std::string, std::string>> fields;   // field, analyzer, search analyzer
    std::function<void(const jvalue&, const std::string&)> walk = [&](const jvalue& props, const std::string& prefix) {
        if (props.k != jvalue::kind::object)
            return;
        for (const auto& [f, spec] : props.members)
        {
            const std::string path = prefix.empty() ? f : prefix + "." + f;
            const jvalue* t = es_at(spec, "type");
            const std::string type = t ? text_of(*t) : std::string();
            if (type == "text" || type == "match_only_text" || type == "search_as_you_type")
            {
                const jvalue* a = es_at(spec, "analyzer");
                const jvalue* sa = es_at(spec, "search_analyzer");
                const std::string an = a ? text_of(*a) : fallback;
                fields.emplace_back(path, an, sa ? text_of(*sa) : (a ? an : fallback_search));
            }
            if (const jvalue* sub = es_at(spec, "properties"))
                walk(*sub, path);
            if (const jvalue* sub = es_at(spec, "fields"))
                walk(*sub, path);
        }
    };
    const jvalue* props = mappings ? es_at(*mappings, "properties") : nullptr;
    if (props)
        walk(*props, "");
    else
        fields.emplace_back("*", fallback, fallback_search);
    es_cutting whole;
    std::string first_field, first_analyzer;
    for (const auto& [field, an, san] : fields)
    {
        es_cutting c, s;
        if (std::string bad = cutting_of(an, c); !bad.empty())
            return bad;
        if (std::string bad = cutting_of(san, s); !bad.empty())
            return bad;
        // The query is cut as the documents are, their grams aside: socketley grams the documents alone.
        es_cutting c_words = c;
        c_words.edge_min = c_words.edge_max = c_words.gram_min = c_words.gram_max = 0;
        if (s.edge_max || s.gram_max)
            return "search analyzer [" + san + "] of field [" + field + "] grams the query: socketley grams the "
                   "documents alone, so give the field a search_analyzer without the gram filter";
        if (!(s == c) && !(s == c_words))
            return "field [" + field + "] is searched with analyzer [" + san + "] and indexed with [" + an +
                   "]: socketley cuts a field's queries as its documents";
        if (first_field.empty())
        {
            whole = c;
            first_field = field;
            first_analyzer = an;
        }
        else if (!(c == whole))
            return "fields [" + first_field + "] and [" + field + "] are cut by different analyzers [" +
                   first_analyzer + "] and [" + an + "]: socketley cuts every field of an index alike";
    }
    if (out)
        *out = std::move(whole);
    return {};
}

uint64_t search_run::es_delete_index(const std::string& uid)
{
    task t;
    t.type = "indexDeletion";
    t.index_uid = uid;
    t.details = "{\"deletedDocuments\":null}";
    enqueue(std::move(t));
    for (auto& [al, set] : m_es_aliases)
        set.erase(uid);
    std::erase_if(m_es_aliases, [](const auto& kv) { return kv.second.empty(); });
    save_es_meta();
    return m_next_task - 1;
}

search_run::response search_run::es_document(request& r, who& w, const request& authed, const std::string& uid,
                                             const std::map<std::string, std::string>& params)
{
    (void)authed;
    const auto& p = r.parts;
    const std::string& m = r.method;
    const std::string& action = p[1];
    const auto fail = [&](int status, std::string type, std::string reason) {
        es_error e;
        e.status = status;
        e.type = std::move(type);
        e.reason = std::move(reason);
        return es_fail(r, e);
    };
    const auto ok = [&](std::string body, int status = 200) { return es_out(r, status, std::move(body)); };
    const bool reading = m == "GET" || m == "HEAD";
    const std::string act = reading ? "documents.get" : m == "DELETE" ? "documents.delete" : "documents.add";
    if (auto e = authenticate(authed, act, w))
        return fail(401, "security_exception", "unable to authenticate: " + e->message);
    if (auto e = may_index(w, uid, false))
        return fail(403, "security_exception", "action [" + act + "] is unauthorized: " + e->message);
    // A name is checked where it may make an index, as _bulk and PUT /<index> check theirs.
    if (std::string why; !reading && !find_index(uid) && !es_index_name(uid, why))
        return fail(400, "invalid_index_name_exception", "Invalid index name [" + uid + "], " + why);
    std::string id = p.size() > 2 ? p[2] : std::string();
    const bool wait = params.count("refresh") && params.at("refresh") != "false";
    if (reading)
    {
        if (id.empty())
            return fail(400, "action_request_validation_exception", "Validation Failed: 1: id is missing;");
        const api_index* ix = find_index(uid);
        if (!ix)
            return fail(404, "index_not_found_exception", "no such index [" + uid + "]");
        const std::string key = es_key(id);
        // Real time, as ES's GET by id: a write of this key not yet published is waited for, then read.
        if (const auto pu = m_es_unpublished.find(uid); pu != m_es_unpublished.end())
            if (const auto k = pu->second.find(key); k != pu->second.end())
                return es_wait(r, {k->second.task}, [this, rq = r, wc = w, authed, uid, params]() mutable {
                    return es_document(rq, wc, authed, uid, params);
                });
        const auto v = ix->view_of_key(key);
        const auto o = v->find_key(key);
        if (!o || !sees(w, *v, *o))
            return ok("{\"_index\":" + q(uid) + ",\"_id\":" + q(id) + ",\"found\":false}", 404);
        source_filter f;
        read_source_filter(nullptr, params, f);
        const std::string src = source_of(*v, v->doc(*o).text, f, nullptr);
        if (action == "_source")
            return ok(src);
        const es_doc_state st = es_state(uid, key);
        return ok("{\"_index\":" + q(uid) + ",\"_id\":" + q(id) + ",\"_version\":" + std::to_string(st.version) +
                  ",\"_seq_no\":" + std::to_string(st.seq) + ",\"_primary_term\":1,\"found\":true" +
                  (f.none ? std::string() : ",\"_source\":" + src) + "}");
    }
    std::vector<uint64_t> waits;
    es_auto_create(uid, waits);
    if (m == "DELETE")
    {
        const std::string key = es_key(id);
        const es_doc_state st = es_state(uid, key);
        const bool had = st.exists;
        int64_t version = 1;
        if (const auto c = es_conflict(st, id, params, nullptr, version))
            return fail(409, "version_conflict_engine_exception", *c);
        waits.push_back(es_delete(uid, {key}));
        const int64_t seq = es_next_seq();
        es_note(uid, key, es_doc_state{false, version, seq}, waits.back());
        const std::string body = "{\"_index\":" + q(uid) + ",\"_id\":" + q(id) + ",\"_version\":" + std::to_string(version) +
                                 ",\"result\":\"" + (had ? "deleted" : "not_found") +
                                 "\",\"_shards\":{\"total\":1,\"successful\":1,\"failed\":0},"
                                 "\"_seq_no\":" + std::to_string(seq) + ",\"_primary_term\":1}";
        const int status = had ? 200 : 404;
        return wait ? es_wait(r, waits, [this, r, body, status] { return es_out(r, status, body); }) : ok(body, status);
    }
    jvalue body;
    // A document as deep as json::document_depth, alone or as _update's {"doc": ...}, as every reader of it after
    // reads.
    if (!json::json_reader(r.body, json::json_policy{json::document_depth + 1, true, false, true}).document(body) ||
        (action != "_update" && json::nesting_depth(body) > json::document_depth))
        return fail(400, "mapper_parsing_exception", "failed to parse: the document is not a JSON object");
    if (action == "_update")
    {
        if (es_at(body, "script"))
            return fail(400, "illegal_argument_exception", "[script] is not supported: socketley runs no scripts");
        const std::string key = es_key(id);
        const es_doc_state st = es_state(uid, key);
        const bool had = st.exists;
        int64_t version = 1;
        if (const auto c = es_conflict(st, id, params, nullptr, version))
            return fail(409, "version_conflict_engine_exception", *c);
        const jvalue* doc = es_at(body, "doc");
        const jvalue* upsert = es_at(body, "upsert");
        const jvalue* as_upsert = es_at(body, "doc_as_upsert");
        jvalue next;
        bool update = true;
        if (had && doc)
            next = *doc;
        else if (!had && upsert)
        {
            next = *upsert;
            update = false;
        }
        else if (!had && doc && as_upsert && as_upsert->k == jvalue::kind::boolean && as_upsert->b)
            next = *doc;
        else if (!had)
            return fail(404, "document_missing_exception", "[" + id + "]: document missing");
        else
            return fail(400, "action_request_validation_exception", "Validation Failed: 1: script or doc is missing;");
        if (next.k != jvalue::kind::object)
            return fail(400, "mapper_parsing_exception", "failed to parse: [doc] is not an object");
        const int64_t seq = es_next_seq();
        es_stamp(next, key, version, seq);
        std::string text = "[";
        write_json(text, next);
        waits.push_back(es_write(uid, text + "]", 1, update, w));
        es_note(uid, key, es_doc_state{true, version, seq}, waits.back());
        const std::string out = "{\"_index\":" + q(uid) + ",\"_id\":" + q(id) + ",\"_version\":" + std::to_string(version) +
                                ",\"result\":\"" + (had ? "updated" : "created") +
                                "\",\"_shards\":{\"total\":1,\"successful\":1,\"failed\":0},\"_seq_no\":" +
                                std::to_string(seq) + ",\"_primary_term\":1}";
        const int status = had ? 200 : 201;
        return wait ? es_wait(r, waits, [this, r, out, status] { return es_out(r, status, out); }) : ok(out, status);
    }
    // index (_doc) and create (_create)
    if (body.k != jvalue::kind::object)
        return fail(400, "mapper_parsing_exception", "failed to parse: the document is not an object");
    if (es_at(body, "_id"))
        return fail(400, "document_parsing_exception",
                    "[1:1] failed to parse field [_id] of type [_id] in document with id '" + id +
                        "'. Field [_id] is a metadata field and cannot be added inside a document.");
    if (id.empty())
    {
        if (m != "POST" || action != "_doc")
            return fail(400, "action_request_validation_exception", "Validation Failed: 1: an id is required;");
        id = uuid_v7();
        std::erase(id, '-');
    }
    const std::string key = es_key(id);
    const es_doc_state st = es_state(uid, key);
    const bool had = st.exists;
    const bool create = action == "_create" || (params.count("op_type") && params.at("op_type") == "create");
    if (create && had)
        return fail(409, "version_conflict_engine_exception",
                    "[" + id + "]: version conflict, document already exists (current version [" +
                        std::to_string(st.version) + "])");
    int64_t version = 1;
    if (const auto c = es_conflict(st, id, params, nullptr, version))
        return fail(409, "version_conflict_engine_exception", *c);
    const int64_t seq = es_next_seq();
    es_stamp(body, key, version, seq);
    std::string text = "[";
    write_json(text, body);
    waits.push_back(es_write(uid, text + "]", 1, false, w));
    es_note(uid, key, es_doc_state{true, version, seq}, waits.back());
    const std::string out = "{\"_index\":" + q(uid) + ",\"_id\":" + q(id) + ",\"_version\":" + std::to_string(version) +
                            ",\"result\":\"" + (had ? "updated" : "created") +
                            "\",\"_shards\":{\"total\":1,\"successful\":1,\"failed\":0},\"_seq_no\":" +
                            std::to_string(seq) + ",\"_primary_term\":1}";
    const int status = had ? 200 : 201;
    return wait ? es_wait(r, waits, [this, r, out, status] { return es_out(r, status, out); }) : ok(out, status);
}

search_run::response search_run::es_bulk(request& r, who& w, const request& authed, const std::string& default_index,
                                         const std::map<std::string, std::string>& params)
{
    const int64_t t0 = mono_ns();
    if (auto e = authenticate(authed, "documents.add", w))
    {
        es_error err;
        err.status = 401;
        err.type = "security_exception";
        err.reason = "unable to authenticate: " + e->message;
        return es_fail(r, err);
    }
    // The lines in order: each action with its document; runs of one index and kind go as one task.
    struct item
    {
        std::string op, index, id;
        int status{0};
        std::string error_type, error_reason;
        std::string result;
        int64_t version{1}, seq{0};
    };
    std::vector<item> items;
    std::vector<uint64_t> waits;
    struct run
    {
        std::string index;
        int kind{-1};   // 0 replace, 1 update, 2 delete
        std::string docs;
        std::vector<std::string> keys;
        size_t n{0};
        // Each line's key and the state it leaves, noted under the run's task once it has one.
        std::vector<std::pair<std::string, es_doc_state>> notes;
    };
    run cur;
    const auto flush = [&] {
        if (cur.kind < 0 || cur.n == 0)
            return;
        if (cur.kind == 2)
            waits.push_back(es_delete(cur.index, cur.keys));
        else
            waits.push_back(es_write(cur.index, "[" + cur.docs + "]", cur.n, cur.kind == 1, w));
        for (const auto& [key, st] : cur.notes)
            es_note(cur.index, key, st, waits.back());
        cur = run{};
    };
    std::set<std::string> created_here;
    // What earlier lines of this bulk wrote or deleted, which later lines see as ES's would.
    std::map<std::pair<std::string, std::string>, es_doc_state> written;
    const auto state = [&](const std::string& index, const std::string& key) {
        const auto it = written.find({index, key});
        return it != written.end() ? it->second : es_state(index, key);
    };
    std::vector<es_bulk_line> lines;
    {
        es_error err;
        if (!es_bulk_lines(r.body, default_index, lines, err))
            return es_fail(r, err);
    }
    // Each line asks what its document's stamp is, which is in the stored document: the ones in files are read on the
    // pool first and the bulk runs again on what is then in memory, as a request that only reads does (fetched): a
    // round reads what the one before it led to (a segment's key table, its page, the document's block), until none
    // is left or six were made.
    if (r.prefetched < 6 && m_query_pool && m_serving)
    {
        std::vector<std::function<void()>> reads;
        {
            const cache_deferring finding;
            for (const es_bulk_line& line : lines)
                if (!line.id.empty() && !line.index.empty() && !may_index(w, line.index, false))
                    es_state(line.index, es_key(line.id));
            reads = finding.take();
        }
        if (!reads.empty())
        {
            auto todo = std::make_shared<std::vector<std::function<void()>>>(std::move(reads));
            const auto fetch = [todo] {
                const cache_budget budget(cache_budget::query());
                for (const auto& read : *todo)
                    read();
            };
            if (off_loop(r, "elasticsearch", fetch, [this, rq = r]() mutable {
                    ++rq.prefetched;
                    return route_es(rq);
                }))
            {
                response later;
                later.deferred = true;
                return later;
            }
        }
    }
    for (es_bulk_line& line : lines)
    {
        item it;
        it.op = line.op;
        it.index = line.index;
        it.id = line.id;
        const jvalue& meta = line.meta;
        const std::string_view source = line.source;
        std::string why;
        if (it.index.empty() || !es_index_name(it.index, why))
        {
            it.status = 400;
            it.error_type = "invalid_index_name_exception";
            it.error_reason = "Invalid index name [" + it.index + "], " + (why.empty() ? "an index is required" : why);
            items.push_back(std::move(it));
            continue;
        }
        if (auto e = may_index(w, it.index, false))
        {
            it.status = 403;
            it.error_type = "security_exception";
            it.error_reason = e->message;
            items.push_back(std::move(it));
            continue;
        }
        if (!find_index(it.index) && !created_here.count(it.index))
        {
            flush();
            es_auto_create(it.index, waits);
            created_here.insert(it.index);
        }
        if (it.op == "delete")
        {
            const std::string key = es_key(it.id);
            const es_doc_state st = state(it.index, key);
            const bool had = st.exists;
            if (const auto c = es_conflict(st, it.id, params, &meta, it.version))
            {
                it.status = 409;
                it.error_type = "version_conflict_engine_exception";
                it.error_reason = *c;
                items.push_back(std::move(it));
                continue;
            }
            it.seq = es_next_seq();
            written[{it.index, key}] = es_doc_state{};
            it.status = had ? 200 : 404;
            it.result = had ? "deleted" : "not_found";
            if (cur.index != it.index || cur.kind != 2)
                flush();
            cur.index = it.index;
            cur.kind = 2;
            cur.keys.push_back(key);
            cur.notes.emplace_back(key, es_doc_state{false, it.version, it.seq});
            ++cur.n;
            items.push_back(std::move(it));
            continue;
        }
        jvalue doc;
        if (!json::json_reader(source, json::json_policy{json::document_depth, true, false, true}).document(doc))
        {
            it.status = 400;
            it.error_type = "document_parsing_exception";
            it.error_reason = "[1:1] failed to parse: the document is not a JSON object";
            items.push_back(std::move(it));
            continue;
        }
        if (it.id.empty())
        {
            it.id = uuid_v7();
            std::erase(it.id, '-');
        }
        const std::string key = es_key(it.id);
        const es_doc_state st = state(it.index, key);
        const bool had = st.exists;
        int kind = 0;
        if (it.op == "update")
        {
            const jvalue* d = es_at(doc, "doc");
            const jvalue* upsert = es_at(doc, "upsert");
            const jvalue* as_upsert = es_at(doc, "doc_as_upsert");
            if (es_at(doc, "script"))
            {
                it.status = 400;
                it.error_type = "illegal_argument_exception";
                it.error_reason = "[script] is not supported: socketley runs no scripts";
                items.push_back(std::move(it));
                continue;
            }
            if (had && d)
            {
                doc = *d;
                kind = 1;
            }
            else if (!had && upsert)
                doc = *upsert;
            else if (!had && d && as_upsert && as_upsert->k == jvalue::kind::boolean && as_upsert->b)
            {
                doc = *d;
                kind = 1;
            }
            else
            {
                it.status = 404;
                it.error_type = "document_missing_exception";
                it.error_reason = "[" + it.id + "]: document missing";
                items.push_back(std::move(it));
                continue;
            }
        }
        else if (it.op == "create" && had)
        {
            it.status = 409;
            it.error_type = "version_conflict_engine_exception";
            it.error_reason = "[" + it.id + "]: version conflict, document already exists (current version [" +
                              std::to_string(st.version) + "])";
            items.push_back(std::move(it));
            continue;
        }
        if (const auto c = es_conflict(st, it.id, params, &meta, it.version))
        {
            it.status = 409;
            it.error_type = "version_conflict_engine_exception";
            it.error_reason = *c;
            items.push_back(std::move(it));
            continue;
        }
        if (doc.k != jvalue::kind::object)
        {
            it.status = 400;
            it.error_type = "document_parsing_exception";
            it.error_reason = "[1:1] failed to parse: the document is not an object";
            items.push_back(std::move(it));
            continue;
        }
        it.seq = es_next_seq();
        es_stamp(doc, key, it.version, it.seq);
        if (cur.index != it.index || cur.kind != kind)
            flush();
        cur.index = it.index;
        cur.kind = kind;
        if (!cur.docs.empty())
            cur.docs += ',';
        write_json(cur.docs, doc);
        ++cur.n;
        written[{it.index, key}] = es_doc_state{true, it.version, it.seq};
        cur.notes.emplace_back(key, es_doc_state{true, it.version, it.seq});
        it.status = had ? 200 : 201;
        it.result = had ? "updated" : "created";
        items.push_back(std::move(it));
    }
    flush();
    bool errors = false;
    std::string list;
    for (const item& it : items)
    {
        list += list.empty() ? "{" : ",{";
        list += q(it.op) + ":{\"_index\":" + q(it.index) + ",\"_id\":" + q(it.id);
        if (!it.error_type.empty())
        {
            errors = true;
            list += ",\"status\":" + std::to_string(it.status) + ",\"error\":{\"type\":" + q(it.error_type) +
                    ",\"reason\":" + q(it.error_reason) + ",\"index\":" + q(it.index) + "}}}";
            continue;
        }
        list += ",\"_version\":" + std::to_string(it.version) + ",\"result\":" + q(it.result) +
                ",\"_shards\":{\"total\":1,\"successful\":1,\"failed\":0},\"_seq_no\":" + std::to_string(it.seq) +
                ",\"_primary_term\":1,\"status\":" + std::to_string(it.status) + "}}";
    }
    const std::string out = "{\"errors\":" + std::string(errors ? "true" : "false") + ",\"took\":" +
                            std::to_string((mono_ns() - t0) / 1'000'000) + ",\"items\":[" + list + "]}";
    const bool wait = params.count("refresh") && params.at("refresh") != "false";
    return wait ? es_wait(r, waits, [this, r, out] { return es_out(r, 200, out); }) : es_out(r, 200, out);
}

search_run::response search_run::es_msearch(request& r, who& w, const request& authed, const std::string& names,
                                            const std::map<std::string, std::string>& params)
{
    const int64_t t0 = mono_ns();
    // One search of the request: an answer already (refused, no index), or what to run and what it gave.
    struct msearch_item
    {
        std::string answer;
        std::vector<es_target> targets;
        jvalue body;
        es_result res;
        es_error err;
        bool ok{false};
        int64_t took_ms{0};
    };
    struct msearch_job
    {
        std::vector<msearch_item> items;
        bool disk{false};
    };
    auto job = std::make_shared<msearch_job>();
    std::string_view rest = r.body;
    while (!rest.empty())
    {
        const size_t nl = rest.find('\n');
        const std::string_view head_line = rest.substr(0, nl);
        rest = nl == std::string_view::npos ? std::string_view() : rest.substr(nl + 1);
        if (head_line.find_first_not_of(" \t\r") == std::string_view::npos)
            continue;
        if (job->items.size() >= max_multi_searches)
            return es_fail(r, es_error{400, "illegal_argument_exception",
                                       "[_msearch] takes at most " + std::to_string(max_multi_searches) +
                                           " searches a request"});
        const size_t nl2 = rest.find('\n');
        const std::string_view body_line = rest.substr(0, nl2);
        rest = nl2 == std::string_view::npos ? std::string_view() : rest.substr(nl2 + 1);
        jvalue head, body;
        json::json_reader(head_line, json::json_policy{16, true, false, true}).document(head);
        if (!json::json_reader(body_line, json::json_policy{64, true, false, true}).document(body))
        {
            body = jvalue{};
            body.k = jvalue::kind::object;
        }
        std::string target = names;
        if (const jvalue* ix = es_at(head, "index"))
        {
            if (ix->k == jvalue::kind::array)
            {
                target.clear();
                for (const jvalue& x : ix->items)
                    target += (target.empty() ? "" : ",") + text_of(x);
            }
            else
                target = text_of(*ix);
        }
        es_error err;
        const auto targets = es_targets(target, err, target != "*");
        bool allowed = !authenticate(authed, "search", w);
        for (api_index* ix : targets)
            allowed = allowed && !may_index(w, ix->uid, true);
        msearch_item item;
        if (!allowed)
        {
            es_error denied;
            denied.status = 403;
            denied.type = "security_exception";
            denied.reason = "action [indices:data/read/search] is unauthorized";
            item.answer = denied.json();
        }
        else if (targets.empty() && err.status == 404)
            item.answer = err.json();
        else
        {
            item.targets = es_snapshot(targets, nullptr, &w);
            item.body = std::move(body);
            for (const es_target& t : item.targets)
                job->disk = job->disk || t.on_disk;
        }
        job->items.push_back(std::move(item));
    }
    // Every search of the request, then each answer in its turn: on the query pool where an index is read from its
    // files, the answers made on the loop.
    const auto run = [this, job, params] {
        for (msearch_item& it : job->items)
            if (it.answer.empty())
            {
                const int64_t t1 = mono_ns();
                it.ok = es_search(it.targets, it.body, params, it.res, it.err);
                it.took_ms = (mono_ns() - t1) / 1'000'000;
                if (it.ok)
                    es_warm(it.res);
            }
    };
    const auto finish = [this, rq = r, job, params, t0]() -> response {
        std::string responses;
        for (msearch_item& it : job->items)
        {
            responses += responses.empty() ? "" : ",";
            if (!it.answer.empty())
                responses += it.answer;
            else if (!it.ok)
                responses += it.err.json();
            else
            {
                std::string one = es_result_json(it.res, it.body, params, it.took_ms, {});
                one.insert(one.size() - 1, ",\"status\":200");
                responses += one;
            }
        }
        return es_out(rq, 200, "{\"took\":" + std::to_string((mono_ns() - t0) / 1'000'000) + ",\"responses\":[" + responses + "]}");
    };
    if (job->disk && off_loop(r, "elasticsearch", run, finish))
    {
        response later;
        later.deferred = true;
        return later;
    }
    run();
    return finish();
}

bool search_run::es_keep_alive(std::string_view text, int64_t& keep, es_error& err)
{
    if (!parse_fixed_interval(text, keep) || keep <= 0)
    {
        err = es_error{400, "illegal_argument_exception", "failed to parse setting [keep_alive] with value [" +
                                                              std::string(text) + "] as a time value"};
        return false;
    }
    if (keep > es_max_keep_ms)
    {
        err = es_error{400, "illegal_argument_exception",
                       "Keep alive for request (" + std::string(text) + ") is too large. It must be less than (1d). "
                       "This limit can be set by changing the [search.max_keep_alive] cluster level setting."};
        return false;
    }
    return true;
}

search_run::response search_run::es_scroll(request& r, const std::map<std::string, std::string>& params,
                                           const std::string& owner)
{
    jvalue body;
    json::json_reader(r.body.empty() ? std::string_view("{}") : std::string_view(r.body),
                      json::json_policy{16, true, false, true})
        .document(body);
    std::string id = es_at(body, "scroll_id") ? text_of(*es_at(body, "scroll_id"))
                     : params.count("scroll_id")   ? params.at("scroll_id")
                                                   : std::string();
    if (r.method == "DELETE")
    {
        // Only the asker's own: `_all` is every scroll it opened, never another's.
        size_t freed = 0;
        const auto free_one = [&](const std::string& x) {
            const auto f = m_es_scrolls.find(x);
            if (f == m_es_scrolls.end() || f->second.owner != owner)
                return;
            m_es_scrolls.erase(f);
            ++freed;
        };
        if (const jvalue* ids = es_at(body, "scroll_id"); ids && ids->k == jvalue::kind::array)
            for (const jvalue& x : ids->items)
                free_one(text_of(x));
        else if (id == "_all" || (r.parts.size() > 2 && r.parts[2] == "_all"))
            freed = std::erase_if(m_es_scrolls, [&](const auto& kv) { return kv.second.owner == owner; });
        else
            free_one(id);
        return es_out(r, 200, std::string("{\"succeeded\":true,\"num_freed\":") + std::to_string(freed) + "}");
    }
    const auto it = m_es_scrolls.find(id);
    if (it == m_es_scrolls.end() || it->second.until_ms < wall_ms() || it->second.owner != owner)
    {
        // An expired one goes; another credential's stays its owner's.
        if (it != m_es_scrolls.end() && it->second.until_ms < wall_ms())
            m_es_scrolls.erase(it);
        es_error err;
        err.status = 404;
        err.type = "search_context_missing_exception";
        err.reason = "No search context found for id [" + id + "]";
        return es_fail(r, err);
    }
    es_scroll_state& s = it->second;
    int64_t keep = 60'000;
    es_error err;
    if (const jvalue* k = es_at(body, "scroll"); k && !es_keep_alive(text_of(*k), keep, err))
        return es_fail(r, err);
    if (!es_at(body, "scroll") && params.count("scroll") && !es_keep_alive(params.at("scroll"), keep, err))
        return es_fail(r, err);
    s.until_ms = wall_ms() + keep;
    es_result page;
    const size_t from = std::min(s.at, s.hits.size());
    const size_t to = std::min(s.hits.size(), from + s.size);
    page.hits.assign(s.hits.begin() + static_cast<ptrdiff_t>(from), s.hits.begin() + static_cast<ptrdiff_t>(to));
    page.total = s.total;
    page.size = s.size;
    page.sorted_by_score = s.sorted_by_score;
    page.sorts = s.sorts;
    for (const es_hit& h : page.hits)
        page.max_score = std::max(page.max_score, h.score);
    s.at = to;
    // The page's documents read on the pool where they are in files, the answer made here once they are in memory.
    bool disk = false;
    for (const es_hit& h : page.hits)
        for (const auto& sg : h.v->segs)
            disk = disk || sg->stored != nullptr;
    auto held = std::make_shared<es_result>(std::move(page));
    const auto finish = [this, rq = r, held, body = s.body, params = s.params, id]() {
        return es_out(rq, 200, es_result_json(*held, body, params, 0, "\"_scroll_id\":" + q(id) + ","));
    };
    if (disk && off_loop(r, "elasticsearch", [this, held] { es_warm(*held); }, finish))
    {
        response later;
        later.deferred = true;
        return later;
    }
    return finish();
}

void search_run::es_expire()
{
    const int64_t now = wall_ms();
    std::erase_if(m_es_scrolls, [&](const auto& kv) { return kv.second.until_ms < now; });
    std::erase_if(m_es_pits, [&](const auto& kv) { return kv.second.until_ms < now; });
}

void search_run::load_es_meta()
{
    std::string text;
    if (!read_whole_file(m_dir + "/es.json", text))
    {
        m_es_cluster_uuid = uuid_v7();
        return;
    }
    jvalue d;
    if (!json::json_reader(text, json::json_policy{64, true, false, false}).document(d))
        return;
    if (const jvalue* u = es_at(d, "cluster_uuid"))
        m_es_cluster_uuid = text_of(*u);
    if (const jvalue* a = es_at(d, "aliases"))
        for (const auto& [al, list] : a->members)
            for (const jvalue& x : list.items)
                m_es_aliases[al].insert(text_of(x));
    if (const jvalue* t = es_at(d, "templates"))
        for (const auto& [name, tpl] : t->members)
            m_es_templates[name] = tpl;
    if (m_es_cluster_uuid.empty())
        m_es_cluster_uuid = uuid_v7();
}

void search_run::save_es_meta()
{
    std::string out = "{\"cluster_uuid\":" + q(m_es_cluster_uuid) + ",\"aliases\":{";
    bool first = true;
    for (const auto& [al, set] : m_es_aliases)
    {
        out += (first ? "" : ",") + q(al) + ":[";
        first = false;
        bool f2 = true;
        for (const std::string& ix : set)
        {
            out += (f2 ? "" : ",") + q(ix);
            f2 = false;
        }
        out += "]";
    }
    out += "},\"templates\":{";
    first = true;
    for (const auto& [name, tpl] : m_es_templates)
    {
        out += (first ? "" : ",") + q(name) + ":";
        write_json(out, tpl);
        first = false;
    }
    out += "}}";
    const std::string path = m_dir + "/es.json";
    m_lane.submit(0, [path, out] { replace_file(path, out, durability::data_and_dir); }, [] {});
    meta_changed();
}

}   // namespace socketley::search
