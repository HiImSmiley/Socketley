#include "search_run.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <limits>
#include <set>

#include "search_instance.h"
#include "search_json.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/search/block_cache.h"
#include "../../shared/util/version.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::search
{

namespace
{

jvalue parse_json(std::string_view text, bool& ok)
{
    jvalue v;
    ok = json::json_reader(text, json::json_policy{64, false, false, true}).document(v);
    return v;
}

bool json_type(std::string_view ct)
{
    return ct.rfind("application/json", 0) == 0;
}

std::string fmt_f64(double d)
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

const std::vector<std::string>& all_actions()
{
    static const std::vector<std::string> a = {
        "*", "search", "documents.*", "documents.add", "documents.get", "documents.delete", "indexes.*",
        "indexes.create", "indexes.get", "indexes.update", "indexes.delete", "indexes.swap", "tasks.*", "tasks.cancel",
        "tasks.delete", "tasks.get", "settings.*", "settings.get", "settings.update", "stats.*", "stats.get",
        "metrics.*", "metrics.get", "dumps.*", "dumps.create", "snapshots.*", "snapshots.create", "version",
        "keys.create", "keys.get", "keys.update", "keys.delete", "experimental.get", "experimental.update", "export",
        "network.get", "network.update", "chatCompletions", "chats.*", "chats.get", "chats.delete", "chatsSettings.*",
        "chatsSettings.get", "chatsSettings.update", "*.get", "webhooks.get", "webhooks.update", "webhooks.delete",
        "webhooks.create", "webhooks.*", "indexes.compact", "fields.post", "tasks.compact", "dynamicSearchRules.get",
        "dynamicSearchRules.create", "dynamicSearchRules.update", "dynamicSearchRules.delete", "dynamicSearchRules.*"};
    return a;
}


// An index's documents across its partitions, each by o * partitions + k, which is o itself where there is one.
struct across
{
    std::vector<std::shared_ptr<const view>> v;   // by partition; null where it is not open
    uint32_t n{1};

    explicit across(const api_index& ix) : n(std::max<uint32_t>(1, ix.partitions))
    {
        for (const auto& p : ix.parts)
            v.push_back(p ? p->current() : nullptr);
    }
    bitmap lift(const bitmap& b, uint32_t k) const
    {
        if (n == 1)
            return b;
        std::vector<uint32_t> out;
        b.each([&](uint32_t o) {
            out.push_back(o * n + k);
            return true;
        });
        return bitmap::from_sorted(out);
    }
    bitmap live() const
    {
        bitmap all;
        for (uint32_t k = 0; k < v.size(); ++k)
            if (v[k])
                all |= lift(v[k]->live, k);
        return all;
    }
    std::optional<uint32_t> find_key(std::string_view key) const
    {
        const uint32_t k = partition_of(key, n);
        if (k >= v.size() || !v[k])
            return std::nullopt;
        const auto o = v[k]->find_key(key);
        return o ? std::optional<uint32_t>(*o * n + k) : std::nullopt;
    }
    bitmap filtered(const filter_node& f, bool contains) const
    {
        bitmap all;
        for (uint32_t k = 0; k < v.size(); ++k)
            if (v[k])
                all |= lift(v[k]->filtered(f, contains), k);
        return all;
    }
    // The documents an asker holding `tokens` may see, over every partition.
    bitmap visible(const std::vector<std::string>& tokens) const
    {
        bitmap all;
        for (uint32_t k = 0; k < v.size(); ++k)
            if (v[k])
                all |= lift(acl_visible(*v[k], tokens), k);
        return all;
    }
    doc_text doc(uint32_t g) const
    {
        const uint32_t k = g % n;
        return k < v.size() && v[k] ? v[k]->doc(g / n) : doc_text{};
    }
    // A field's values over every partition, a value's documents joined: numbers ascending, strings by their
    // normalized form ascending, the first partition's spelling kept.
    view::field_values values_of(std::string_view field) const
    {
        if (n == 1 && !v.empty() && v[0])
            return v[0]->values_of(field, false);
        std::map<double, bitmap> numbers;
        std::map<std::string, std::pair<std::string, bitmap>> strings;
        for (uint32_t k = 0; k < v.size(); ++k)
        {
            if (!v[k])
                continue;
            const auto vals = v[k]->values_of(field, false);
            for (size_t i = 0; i < vals.numbers.size(); ++i)
                numbers[vals.numbers[i]] |= lift(vals.number_docs[i], k);
            for (size_t i = 0; i < vals.strings.size(); ++i)
            {
                auto [it, made] = strings.try_emplace(vals.strings[i], vals.originals[i], bitmap{});
                it->second.second |= lift(vals.string_docs[i], k);
            }
        }
        view::field_values out;
        for (auto& [x, b] : numbers)
        {
            out.numbers.push_back(x);
            out.number_docs.push_back(std::move(b));
        }
        for (auto& [norm, ob] : strings)
        {
            out.strings.push_back(norm);
            out.originals.push_back(ob.first);
            out.string_docs.push_back(std::move(ob.second));
        }
        return out;
    }
};


// A document or hit as shown: its `_vectors` only where retrieveVectors asks (Meilisearch hides them), and then as
// an object even where it carries none.
std::string with_vectors(std::string json, bool retrieve)
{
    const bool has = json.find("\"_vectors\"") != std::string::npos;
    if (!has)
    {
        if (retrieve)
            json.insert(json.size() - 1, std::string(json.size() > 2 ? "," : "") + "\"_vectors\":{}");
        return json;
    }
    jvalue d;
    if (!json::json_reader(json, json::json_policy{128, true, false, false}).document(d))
        return json;
    if (retrieve)
    {
        // Each embedder's as Meilisearch shows it, {"embeddings": [[...]], "regenerate": bool}, whatever form the
        // document gave; the tag a computed vector carries is the index's own, not shown.
        // Each number as the f32 Meilisearch keeps it and writes it back: 3 as 3.0, 0.80 as 0.8.
        const auto as_f32 = [](jvalue& n) {
            if (n.k != jvalue::kind::number)
                return;
            const float f = std::strtof(n.s.c_str(), nullptr);
            char b[32];
            const auto r = std::to_chars(b, b + sizeof b, f);
            n.s.assign(b, r.ptr);
            if (n.s.find_first_of(".eEn") == std::string::npos)
                n.s += ".0";
        };
        const auto nested = [&](jvalue& v) {
            if (v.k == jvalue::kind::array && !v.items.empty() && v.items[0].k != jvalue::kind::array)
            {
                jvalue outer;
                outer.k = jvalue::kind::array;
                outer.items.push_back(std::move(v));
                v = std::move(outer);
            }
            if (v.k == jvalue::kind::array)
                for (auto& one : v.items)
                    if (one.k == jvalue::kind::array)
                        for (auto& n : one.items)
                            as_f32(n);
        };
        for (auto& [name, all] : d.members)
            if (name == "_vectors")
                for (auto& [e, x] : all.members)
                {
                    if (x.k == jvalue::kind::array)
                    {
                        jvalue emb = std::move(x);
                        nested(emb);
                        jvalue regen;
                        regen.k = jvalue::kind::boolean;
                        regen.b = false;
                        x = jvalue{};
                        x.k = jvalue::kind::object;
                        x.members.emplace_back("embeddings", std::move(emb));
                        x.members.emplace_back("regenerate", std::move(regen));
                        continue;
                    }
                    if (x.k != jvalue::kind::object)
                        continue;
                    std::erase_if(x.members, [](const auto& m) { return m.first == "x-socketley-tag"; });
                    for (auto& [k, v] : x.members)
                        if (k == "embeddings")
                            nested(v);
                }
    }
    else
        std::erase_if(d.members, [](const auto& m) { return m.first == "_vectors"; });
    std::string out;
    write_json(out, d);
    return out;
}

}   // namespace

std::vector<std::string> search_run::acl_tokens_of(const who& w)
{
    std::vector<std::string> tokens{"anyone"};
    if (w.key)
        tokens.push_back("k:" + (w.key->name.empty() ? w.key->uid : w.key->name));
    if (w.idp)
    {
        tokens.push_back("signed-in");
        tokens.push_back("u:" + w.account.sub);
        // An admin of the idp sees what its source shows admins alone (source=idp://'s hidden and disabled accounts).
        if (w.account.admin)
            tokens.push_back("g:admins");
    }
    return tokens;
}

bool search_run::sees(const who& w, const view& v, ordinal o)
{
    return w.master || acl_visible(v, acl_tokens_of(w)).contains(o);
}

std::string search_run::index_json(const api_index& ix) const
{
    const auto v = ix.current();
    return "{\"uid\":" + jstr(ix.uid) + ",\"createdAt\":\"" + rfc3339(ix.created_ns) + "\",\"updatedAt\":\"" +
           rfc3339(ix.updated_ns) + "\",\"primaryKey\":" + (v->primary_key ? jstr(*v->primary_key) : "null") + "}";
}

std::string search_run::who_json(const who& w)
{
    std::string j = "{\"master\":" + std::string(w.master ? "true" : "false") + ",\"key\":";
    if (w.key)
        json::quote_into(j, w.key->name.empty() ? w.key->uid : w.key->name);
    else
        j += "null";
    j += ",\"tenant\":" + std::string(w.tenant ? "true" : "false") +
         ",\"anyone\":" + std::string(w.anyone ? "true" : "false") + ",\"account\":";
    if (w.idp)
    {
        j += "{\"sub\":";
        json::quote_into(j, w.account.sub);
        j += ",\"username\":";
        json::quote_into(j, w.account.username);
        j += ",\"email\":";
        json::quote_into(j, w.account.email);
        j += ",\"admin\":" + std::string(w.account.admin ? "true" : "false") + "}";
    }
    else
        j += "null";
    return j + "}";
}

std::string search_run::summary_json(const task& t) const
{
    std::string out = "{\"taskUid\":" + std::to_string(t.uid) + ",\"indexUid\":" +
                      (t.index_uid.empty() ? "null" : jstr(t.index_uid)) + ",\"status\":" + jstr(t.status) +
                      ",\"type\":" + jstr(t.type) + ",\"enqueuedAt\":\"" + rfc3339(t.enqueued_ns) + "\"";
    if (t.has_metadata)
        out += ",\"customMetadata\":" + jstr(t.custom_metadata);
    return out + "}";
}

std::string search_run::task_json(const task& t) const
{
    std::string out = "{\"uid\":" + std::to_string(t.uid) + ",\"batchUid\":" +
                      (t.batch ? std::to_string(*t.batch) : "null") + ",\"indexUid\":" +
                      (t.index_uid.empty() ? "null" : jstr(t.index_uid)) + ",\"status\":" + jstr(t.status) +
                      ",\"type\":" + jstr(t.type) + ",\"canceledBy\":" +
                      (t.canceled_by ? std::to_string(*t.canceled_by) : "null");
    if (t.type != "snapshotCreation")
        out += ",\"details\":" + (t.details.empty() ? std::string("{}") : t.details);
    out += ",\"error\":" + (t.error.empty() ? std::string("null") : t.error);
    out += ",\"duration\":" + (t.finished_ns ? "\"" + iso_duration(t.finished_ns - t.started_ns) + "\"" : std::string("null"));
    out += ",\"enqueuedAt\":\"" + rfc3339(t.enqueued_ns) + "\"";
    out += ",\"startedAt\":" + (t.started_ns ? "\"" + rfc3339(t.started_ns) + "\"" : std::string("null"));
    out += ",\"finishedAt\":" + (t.finished_ns ? "\"" + rfc3339(t.finished_ns) + "\"" : std::string("null"));
    if (t.has_metadata)
        out += ",\"customMetadata\":" + jstr(t.custom_metadata);
    return out + "}";
}

std::string search_run::key_json(const api_key& k) const
{
    std::string out = "{\"name\":" + (k.has_name ? jstr(k.name) : "null") +
                      ",\"description\":" + (k.has_description ? jstr(k.description) : "null") +
                      ",\"key\":" + jstr(key_of(k)) + ",\"uid\":" + jstr(k.uid) + ",\"actions\":[";
    for (size_t i = 0; i < k.actions.size(); ++i)
        out += (i ? "," : "") + jstr(k.actions[i]);
    out += "],\"indexes\":[";
    for (size_t i = 0; i < k.indexes.size(); ++i)
        out += (i ? "," : "") + jstr(k.indexes[i]);
    out += "],\"expiresAt\":" + (k.expires_at.empty() ? std::string("null") : jstr(k.expires_at)) +
           ",\"createdAt\":\"" + rfc3339(k.created_ns) + "\",\"updatedAt\":\"" + rfc3339(k.updated_ns) + "\"}";
    return out;
}

namespace
{

// A size as Meilisearch's sizeFormat=human writes it: 1024-based units, at most two decimals.
std::string size_text(uint64_t n, bool human)
{
    if (!human)
        return std::to_string(n);
    const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double v = static_cast<double>(n);
    int u = 0;
    while (v >= 1024 && u < 4)
    {
        v /= 1024;
        ++u;
    }
    char b[32];
    if (u == 0)
        std::snprintf(b, sizeof b, "%llu B", static_cast<unsigned long long>(n));
    else
    {
        std::snprintf(b, sizeof b, "%.2f", v);
        std::string t = b;
        while (t.back() == '0')
            t.pop_back();
        if (t.back() == '.')
            t.pop_back();
        return "\"" + t + " " + units[u] + "\"";
    }
    return std::string("\"") + b + "\"";
}

}   // namespace

std::string search_run::stats_json(const api_index& ix, bool internal, bool human) const
{
    const uint64_t docs = ix.documents();
    const uint64_t bytes = docs ? ix.memory() : 0;
    std::string out = "{\"numberOfDocuments\":" + std::to_string(docs) + ",\"indexSize\":" + size_text(bytes, human) +
                      ",\"usedIndexSize\":" + size_text(bytes, human) + ",\"rawDocumentDbSize\":" + size_text(bytes, human) +
                      ",\"avgDocumentSize\":" + size_text(docs ? bytes / docs : 0, human) +
                      ",\"isIndexing\":" + (m_busy ? "true" : "false");
    if (internal)
        out += ",\"internalDatabaseSizes\":{\"documents\":" + size_text(bytes, human) + "}";
    uint64_t vectors = 0, embedded = 0;
    std::map<std::string, uint64_t> pending;
    embedding_counts(ix, vectors, embedded, pending);
    out += ",\"numberOfEmbeddings\":" + std::to_string(vectors) +
           ",\"numberOfEmbeddedDocuments\":" + std::to_string(embedded);
    // The documents an embedder that computes vectors has not given one yet, beside Meilisearch's figures.
    if (!pending.empty())
    {
        out += ",\"x-socketley-pendingEmbeddings\":{";
        bool first_one = true;
        for (const auto& [name, n] : pending)
        {
            out += (first_one ? "" : ",") + jstr(name) + ":" + std::to_string(n);
            first_one = false;
        }
        out += "}";
    }
    out += ",\"fieldDistribution\":{";
    bool first = true;
    // Each field's documents summed over the partitions, in name order as one view gives them.
    std::map<std::string, uint64_t> fields;
    for (const auto& pv : ix.views())
        for (const auto& [name, n] : pv->field_distribution())
            fields[name] += n;
    for (const auto& [name, n] : fields)
    {
        if (!first)
            out += ',';
        first = false;
        out += jstr(name) + ":" + std::to_string(n);
    }
    return out + "}}";
}

api_index* search_run::find_index(const std::string& uid)
{
    const auto it = m_indexes.find(uid);
    return it == m_indexes.end() ? nullptr : it->second.get();
}

search_run::response search_run::enqueue(task t, int status)
{
    t.uid = m_next_task++;
    t.enqueued_ns = now_ns();
    if (t.details.empty())
        t.details = "{}";
    auto owned = std::make_unique<task>(std::move(t));
    task& ref = *owned;
    m_task_by_uid[ref.uid] = &ref;
    m_tasks.push_back(std::move(owned));
    persist_task(ref);
    // In a cluster the leader's task waits for a majority to hold it; a node that does not lead takes no write.
    if (m_cluster && !m_cluster_local && !cluster_propose(ref))
        finish(ref, {}, api_fail("internal", "This node does not lead the cluster; write to " +
                                                 (cluster_leader_url().empty() ? std::string("its leader") : cluster_leader_url()) + ".")
                            .json());
    response r;
    r.status = status;
    r.body = summary_json(ref);
    schedule();
    return r;
}


namespace
{

// A date of the task filters: YYYY-MM-DD or RFC 3339, as nanoseconds.
bool parse_date_ns(std::string_view s, int64_t& out)
{
    struct tm t{};
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, se = 0;
    if (s.size() < 10 || std::sscanf(std::string(s.substr(0, 10)).c_str(), "%d-%d-%d", &y, &mo, &d) != 3)
        return false;
    int64_t frac = 0;
    int offset = 0;
    if (s.size() > 10)
    {
        if ((s[10] != 'T' && s[10] != ' ') || s.size() < 19 ||
            std::sscanf(std::string(s.substr(11, 8)).c_str(), "%d:%d:%d", &h, &mi, &se) != 3)
            return false;
        size_t at = 19;
        if (at < s.size() && s[at] == '.')
        {
            ++at;
            int digits = 0;
            while (at < s.size() && s[at] >= '0' && s[at] <= '9')
            {
                if (digits < 9)
                {
                    frac = frac * 10 + (s[at] - '0');
                    ++digits;
                }
                ++at;
            }
            while (digits++ < 9)
                frac *= 10;
        }
        if (at < s.size())
        {
            if (s[at] == 'Z')
                ++at;
            else if (s[at] == '+' || s[at] == '-')
            {
                int oh = 0, om = 0;
                if (std::sscanf(std::string(s.substr(at + 1)).c_str(), "%d:%d", &oh, &om) < 1)
                    return false;
                offset = (s[at] == '-' ? -1 : 1) * (oh * 3600 + om * 60);
                at = s.size();
            }
            if (at != s.size())
                return false;
        }
    }
    t.tm_year = y - 1900;
    t.tm_mon = mo - 1;
    t.tm_mday = d;
    t.tm_hour = h;
    t.tm_min = mi;
    t.tm_sec = se;
    if (mo < 1 || mo > 12 || d < 1 || d > 31)
        return false;
    out = (static_cast<int64_t>(timegm(&t)) - offset) * 1000000000 + frac;
    return true;
}

std::vector<std::string> split_list(const std::string& s)
{
    std::vector<std::string> out;
    size_t at = 0;
    while (at <= s.size())
    {
        const size_t c = s.find(',', at);
        out.push_back(s.substr(at, c == std::string::npos ? std::string::npos : c - at));
        if (c == std::string::npos)
            break;
        at = c + 1;
    }
    return out;
}

struct task_filter
{
    std::set<uint64_t> uids, batch_uids, canceled_by;
    std::set<std::string> statuses, types, index_uids;
    int64_t before_enq{0}, after_enq{0}, before_start{0}, after_start{0}, before_fin{0}, after_fin{0};
    size_t limit{20};
    std::optional<uint64_t> from;
    bool reverse{false};
    bool any{false};
};

const std::vector<std::string> task_types = {
    "documentAdditionOrUpdate", "documentEdition", "documentDeletion", "settingsUpdate", "indexCreation",
    "indexDeletion", "indexUpdate", "indexSwap", "taskCancelation", "taskDeletion", "dumpCreation",
    "snapshotCreation", "export", "upgradeDatabase", "indexCompaction", "networkTopologyChange", "dsrUpdate", "dsrClear"};

bool read_task_filter(const jvalue& q, bool paging, task_filter& f, api_error& err, bool batches)
{
    std::vector<std::string> known = {"batchUids", "uids", "canceledBy", "types", "statuses", "indexUids",
                                      "afterEnqueuedAt", "beforeEnqueuedAt", "afterStartedAt", "beforeStartedAt",
                                      "afterFinishedAt", "beforeFinishedAt"};
    if (paging)
        known.insert(known.begin(), {"limit", "from", "reverse"});
    const std::string prefix = batches ? "invalid_batch_" : "invalid_task_";
    for (const auto& [name, v] : q.members)
    {
        if (std::find(known.begin(), known.end(), name) == known.end())
        {
            std::string list;
            for (const auto& k : known)
                list += (list.empty() ? "`" : ", `") + k + "`";
            err = api_fail("bad_request", "Unknown parameter `" + name + "`: expected one of " + list);
            return false;
        }
        if (name != "limit" && name != "from" && name != "reverse")
            f.any = true;
        const auto numbers = [&](std::set<uint64_t>& out, const char* code, const char* what) {
            for (const auto& x : split_list(v.s))
            {
                if (x == "*")
                    continue;
                uint64_t n = 0;
                if (x.empty() || std::from_chars(x.data(), x.data() + x.size(), n).ptr != x.data() + x.size())
                {
                    err = api_fail(code, "Invalid value in parameter `" + name + "`: " + what + " `" + x +
                                             "` is invalid. It should only contain numeric characters.");
                    return false;
                }
                out.insert(n);
            }
            return true;
        };
        if (name == "uids" && !numbers(f.uids, (prefix + "uids").c_str(), batches ? "Batch uid" : "Task uid"))
            return false;
        if (name == "batchUids" && !numbers(f.batch_uids, "invalid_batch_uids", "Batch uid"))
            return false;
        if (name == "canceledBy" && !numbers(f.canceled_by, "invalid_task_canceled_by", "Task uid"))
            return false;
        if (name == "statuses")
            for (const auto& x : split_list(v.s))
            {
                if (x == "*")
                    continue;
                if (x != "enqueued" && x != "processing" && x != "succeeded" && x != "failed" && x != "canceled")
                {
                    err = api_fail(prefix + "statuses", "Invalid value in parameter `statuses`: `" + x +
                                                            "` is not a valid task status. Available statuses are "
                                                            "`enqueued`, `processing`, `succeeded`, `failed`, `canceled`.");
                    return false;
                }
                f.statuses.insert(x);
            }
        if (name == "types")
            for (const auto& x : split_list(v.s))
            {
                if (x == "*")
                    continue;
                if (std::find(task_types.begin(), task_types.end(), x) == task_types.end())
                {
                    std::string list;
                    for (const auto& t : task_types)
                        list += (list.empty() ? "`" : ", `") + t + "`";
                    err = api_fail(prefix + "types", "Invalid value in parameter `types`: `" + x +
                                                         "` is not a valid task type. Available types are " + list + ".");
                    return false;
                }
                f.types.insert(x);
            }
        if (name == "indexUids")
            for (const auto& x : split_list(v.s))
            {
                if (x == "*")
                    continue;
                if (!index_uid_valid(x))
                {
                    err = api_fail("invalid_index_uid", "Invalid value in parameter `indexUids`: `" + x +
                                                            "` is not a valid index uid. Index uid can be an integer or "
                                                            "a string containing only alphanumeric characters, hyphens "
                                                            "(-) and underscores (_), and can not be more than 512 bytes.");
                    return false;
                }
                f.index_uids.insert(x);
            }
        int64_t* date = name == "beforeEnqueuedAt" ? &f.before_enq : name == "afterEnqueuedAt" ? &f.after_enq
                      : name == "beforeStartedAt" ? &f.before_start : name == "afterStartedAt" ? &f.after_start
                      : name == "beforeFinishedAt" ? &f.before_fin : name == "afterFinishedAt" ? &f.after_fin : nullptr;
        if (date && v.s != "*" && !parse_date_ns(v.s, *date))
        {
            std::string code = prefix;
            for (const char c : name)
                code += c >= 'A' && c <= 'Z' ? std::string("_") + static_cast<char>(c + 32) : std::string(1, c);
            err = api_fail(code, "Invalid value in parameter `" + name + "`: `" + v.s +
                                     "` is an invalid date-time. It should follow the YYYY-MM-DD or RFC 3339 date-time "
                                     "format.");
            return false;
        }
        if (name == "limit" || name == "from")
        {
            uint64_t n = 0;
            if (v.s.empty() || std::from_chars(v.s.data(), v.s.data() + v.s.size(), n).ptr != v.s.data() + v.s.size())
            {
                err = api_fail(prefix + name, "Invalid value in parameter `" + name + "`: could not parse `" + v.s +
                                                  "` as a positive integer");
                return false;
            }
            if (name == "limit")
                f.limit = n;
            else
                f.from = n;
        }
        if (name == "reverse")
        {
            if (v.s != "true" && v.s != "false")
            {
                err = api_fail(prefix + "reverse", "Invalid value in parameter `reverse`: could not parse `" + v.s +
                                                       "` as a boolean, expected either `true` or `false`");
                return false;
            }
            f.reverse = v.s == "true";
        }
    }
    return true;
}

bool task_matches(const task& t, const task_filter& f)
{
    if (!f.uids.empty() && !f.uids.count(t.uid))
        return false;
    if (!f.batch_uids.empty() && (!t.batch || !f.batch_uids.count(*t.batch)))
        return false;
    if (!f.canceled_by.empty() && (!t.canceled_by || !f.canceled_by.count(*t.canceled_by)))
        return false;
    if (!f.statuses.empty() && !f.statuses.count(t.status))
        return false;
    if (!f.types.empty() && !f.types.count(t.type))
        return false;
    if (!f.index_uids.empty() && !f.index_uids.count(t.index_uid))
        return false;
    if ((f.before_enq && t.enqueued_ns >= f.before_enq) || (f.after_enq && t.enqueued_ns <= f.after_enq))
        return false;
    if ((f.before_start && (!t.started_ns || t.started_ns >= f.before_start)) ||
        (f.after_start && (!t.started_ns || t.started_ns <= f.after_start)))
        return false;
    if ((f.before_fin && (!t.finished_ns || t.finished_ns >= f.before_fin)) ||
        (f.after_fin && (!t.finished_ns || t.finished_ns <= f.after_fin)))
        return false;
    return true;
}

// The documents of a payload, as Meilisearch reads its three formats; false with `err`.
bool read_documents(std::string_view kind, char delim, std::string_view body, std::vector<jvalue>& out, api_error& err)
{
    if (body.empty() || body.find_first_not_of(" \t\r\n") == std::string_view::npos)
    {
        err = api_fail("missing_payload", "A " + std::string(kind) + " payload is missing.");
        return false;
    }
    const json::json_policy policy{256, false, false, true};
    if (kind == "json")
    {
        jvalue v;
        if (!json::json_reader(body, policy).document(v))
        {
            err = api_fail("malformed_payload", "The `json` payload provided is malformed. `Couldn't serialize document "
                                                "value: the payload is not valid JSON`.");
            return false;
        }
        if (v.k == jvalue::kind::object)
            out.push_back(std::move(v));
        else if (v.k == jvalue::kind::array)
        {
            for (auto& e : v.items)
            {
                if (e.k != jvalue::kind::object)
                {
                    err = api_fail("malformed_payload", "The `json` payload provided is malformed. `Couldn't serialize "
                                                        "document value: data are neither an object nor a list of objects`.");
                    return false;
                }
                out.push_back(std::move(e));
            }
        }
        else
        {
            err = api_fail("malformed_payload", "The `json` payload provided is malformed. `Couldn't serialize document "
                                                "value: data are neither an object nor a list of objects`.");
            return false;
        }
        return true;
    }
    if (kind == "ndjson")
    {
        // A stream of objects, as Meilisearch reads it: apart by lines or by nothing at all (meilisearch-rust's
        // `{...}{...}`).  Each object's end found by its braces, strings and their escapes stepped over.
        size_t at = 0;
        while (at < body.size())
        {
            at = body.find_first_not_of(" \t\r\n", at);
            if (at == std::string_view::npos)
                break;
            size_t end = at;
            if (body[at] == '{')
            {
                int depth = 0;
                bool in_string = false;
                for (; end < body.size(); ++end)
                {
                    const char c = body[end];
                    if (in_string)
                    {
                        if (c == '\\')
                            ++end;
                        else if (c == '"')
                            in_string = false;
                    }
                    else if (c == '"')
                        in_string = true;
                    else if (c == '{')
                        ++depth;
                    else if (c == '}' && --depth == 0)
                    {
                        ++end;
                        break;
                    }
                }
            }
            else
                end = std::min(body.find('\n', at), body.size());
            const std::string_view line = body.substr(at, std::min(end, body.size()) - at);
            at = end;
            jvalue v;
            if (!json::json_reader(line, policy).document(v) || v.k != jvalue::kind::object)
            {
                err = api_fail("malformed_payload", "The `ndjson` payload provided is malformed. `Couldn't serialize "
                                                    "document value: a line is not a JSON object`.");
                return false;
            }
            out.push_back(std::move(v));
        }
        return true;
    }
    // CSV: a header of `name[:string|number|boolean]`, RFC 4180 quoting.
    std::vector<std::vector<std::string>> rows;
    std::vector<std::string> row;
    std::string cell;
    bool quoted_cell = false, in_quotes = false;
    for (size_t i = 0; i <= body.size(); ++i)
    {
        const char c = i < body.size() ? body[i] : '\n';
        if (in_quotes)
        {
            if (c == '"' && i + 1 < body.size() && body[i + 1] == '"')
            {
                cell += '"';
                ++i;
            }
            else if (c == '"')
                in_quotes = false;
            else
                cell += c;
            continue;
        }
        if (c == '"' && cell.empty())
        {
            in_quotes = quoted_cell = true;
            continue;
        }
        if (c == delim)
        {
            row.push_back(cell);
            cell.clear();
            continue;
        }
        if (c == '\r')
            continue;
        if (c == '\n')
        {
            if (!row.empty() || !cell.empty() || quoted_cell)
            {
                row.push_back(cell);
                rows.push_back(row);
            }
            row.clear();
            cell.clear();
            quoted_cell = false;
            continue;
        }
        cell += c;
    }
    if (rows.empty())
    {
        err = api_fail("missing_payload", "A csv payload is missing.");
        return false;
    }
    std::vector<std::pair<std::string, std::string>> head;
    for (const auto& h : rows[0])
    {
        const size_t colon = h.rfind(':');
        std::string type = colon == std::string::npos ? "string" : h.substr(colon + 1);
        if (type != "string" && type != "number" && type != "boolean")
            type = "string";
        head.push_back({colon == std::string::npos || h.substr(colon + 1) != type ? h : h.substr(0, colon), type});
    }
    for (size_t r = 1; r < rows.size(); ++r)
    {
        jvalue doc;
        doc.k = jvalue::kind::object;
        for (size_t c = 0; c < head.size(); ++c)
        {
            const std::string value = c < rows[r].size() ? rows[r][c] : std::string();
            jvalue v;
            if (value.empty())
                v.k = jvalue::kind::null;
            else if (head[c].second == "number")
            {
                double d = 0;
                if (std::from_chars(value.data(), value.data() + value.size(), d).ptr != value.data() + value.size())
                {
                    err = api_fail("malformed_payload", "The `csv` payload provided is malformed: `Error parsing number \"" +
                                                            value + "\" at line " + std::to_string(r) + ": invalid float literal`.");
                    return false;
                }
                v.k = jvalue::kind::number;
                v.s = value;
            }
            else if (head[c].second == "boolean")
            {
                if (value != "true" && value != "false")
                {
                    err = api_fail("malformed_payload", "The `csv` payload provided is malformed: `Error parsing boolean \"" +
                                                            value + "\" at line " + std::to_string(r) + "`.");
                    return false;
                }
                v.k = jvalue::kind::boolean;
                v.b = value == "true";
            }
            else
            {
                v.k = jvalue::kind::string;
                v.s = value;
            }
            doc.members.emplace_back(head[c].first, std::move(v));
        }
        out.push_back(std::move(doc));
    }
    return true;
}

}   // namespace

// What a stored task body says the documents are: a first line of kind, delimiter and method, then the bytes.
bool task_documents(const task& t, std::vector<jvalue>& docs, bool& update, bool& skip, api_error& err)
{
    const size_t nl = t.body.find('\n');
    const std::string head = t.body.substr(0, nl);
    update = head.find(" update") != std::string::npos;
    skip = head.find(" skip") != std::string::npos;
    const std::string kind = head.substr(0, head.find(' '));
    const char delim = head.size() > kind.size() + 1 ? head[kind.size() + 1] : ',';
    return read_documents(kind, delim, std::string_view(t.body).substr(nl == std::string::npos ? t.body.size() : nl + 1),
                          docs, err);
}

search_run::response search_run::route(request& r)
{
    const auto& p = r.parts;
    const std::string& m = r.method;
    const auto fail = [](const api_error& e) {
        response x;
        x.status = e.status;
        x.body = e.json();
        return x;
    };
    const auto ok = [](std::string body, int status = 200) {
        response x;
        x.status = status;
        x.body = std::move(body);
        return x;
    };
    const auto none = [](int status) {
        response x;
        x.status = status;
        return x;
    };
    const auto method_not = [](const char* allow) {
        response x;
        x.status = 405;
        x.extra = std::string("Allow: ") + allow + "\r\n";
        return x;
    };
    who w;
    const auto auth = [&](const std::string& action) { return authenticate(r, action, w); };
    if (p.empty())
        return none(404);
    if (p[0] == "health" && p.size() == 1)
        return m == "GET" ? ok("{\"status\":\"available\"}") : method_not("GET");
    if (p[0] == "version" && p.size() == 1)
    {
        if (m != "GET")
            return method_not("GET");
        if (auto e = auth("version"))
            return fail(*e);
        return ok(std::string("{\"commitSha\":\"socketley-") + SOCKETLEY_VERSION +
                  "\",\"commitDate\":\"2026-11-09T10:36:54.000000000Z\",\"pkgVersion\":\"1.56.2\"}");
    }
    if (p[0] == "stats" && p.size() == 1)
    {
        if (m != "GET")
            return method_not("GET");
        if (auto e = auth("stats.get"))
            return fail(*e);
        return r_stats(r, w, nullptr);
    }
    if (p[0] == "experimental-features" && p.size() == 1)
    {
        if (m != "GET" && m != "PATCH")
            return method_not("GET, PATCH");
        if (auto e = auth(m == "GET" ? "experimental.get" : "experimental.update"))
            return fail(*e);
        if (m == "PATCH")
        {
            bool good = false;
            const jvalue body = parse_json(r.body, good);
            if (!good || body.k != jvalue::kind::object)
                return fail(api_fail("bad_request", "Invalid value type: expected an object"));
            for (const auto& [name, v] : body.members)
            {
                if (!m_features.count(name))
                {
                    std::string list;
                    for (const auto& [n, b] : m_features)
                        list += (list.empty() ? "`" : ", `") + n + "`";
                    return fail(api_fail("bad_request", "Unknown field `" + name + "`: expected one of " + list));
                }
                if (v.k == jvalue::kind::boolean)
                    m_features[name] = v.b;
                else if (v.k != jvalue::kind::null)
                    return fail(api_fail("bad_request", "Invalid value type at `." + name + "`: expected a boolean, but found " + found(v)));
            }
            save_features();
        }
        std::string out = "{";
        for (const char* f : {"metrics", "logsRoute", "tasksStreamingRoute", "editDocumentsByFunction", "containsFilter",
                              "dynamicSearchRules", "network", "getTaskDocumentsRoute", "taskQueueCompactionRoute",
                              "compositeEmbedders", "chatCompletions", "multimodal", "foreignKeys",
                              "disableDocumentsFetchQueue", "legacySearch", "renderRoute", "mcpRoute"})
            out += std::string(out.size() > 1 ? "," : "") + "\"" + f + "\":" + (m_features[f] ? "true" : "false");
        return ok(out + "}");
    }
    if (p[0] == "chats")
        return r_chats(r, w);
    if (p[0] == "dynamic-search-rules")
        return r_rules(r, w);
    if (p[0] == "render-template" && p.size() == 1)
        return r_render(r, w);
    // Meilisearch's network of remotes is not built: socketley's clusters are --nodes and --shards.  /network answers
    // as Meilisearch answers with the feature off, and says so with it on.
    if (p[0] == "network")
    {
        response out;
        if (auto e = authenticate(r, r.method == "GET" ? "network.get" : "network.update", w))
        {
            out.status = e->status;
            out.body = e->json();
            return out;
        }
        const std::string route = p.size() > 1 && p[1] == "control" ? "/network/control" : "/network";
        const api_error e = api_fail(
            "feature_not_enabled",
            "Using the " + route + " route requires enabling the `network` experimental feature. See "
            "https://github.com/orgs/meilisearch/discussions/805" +
                (m_features["network"] ? std::string(". socketley builds no network of remotes: its clusters are "
                                                     "--nodes and --shards, socketley(1) under CLUSTERS.")
                                       : std::string()));
        out.status = e.status;
        out.body = e.json();
        return out;
    }
    if (p[0] == "webhooks")
    {
        if (auto e = auth(m == "GET" ? "webhooks.get" : m == "POST" ? "webhooks.create" : m == "PATCH" ? "webhooks.update" : "webhooks.delete"))
            return fail(*e);
        const auto hook_json = [](const std::string& id, const std::pair<std::string, std::string>& h) {
            return "{\"uuid\":" + jstr(id) + ",\"isEditable\":true,\"url\":" + jstr(h.first) + ",\"headers\":" + h.second + "}";
        };
        // The authorization header of a webhook is shown cut short, as Meilisearch shows it.
        const auto headers_of = [](const jvalue* h, std::string before) {
            jvalue all;
            bool good = json::json_reader(before, json::json_policy{4, true, false, true}).document(all);
            // `headers: null` clears them all, as a header set to null clears that one.
            if (!good || (h && h->k == jvalue::kind::null))
            {
                all = jvalue{};
                all.k = jvalue::kind::object;
            }
            if (h && h->k == jvalue::kind::object)
                for (const auto& [n, v] : h->members)
                {
                    all.members.erase(std::remove_if(all.members.begin(), all.members.end(), [&](const auto& x) { return x.first == n; }),
                                      all.members.end());
                    if (v.k == jvalue::kind::string)
                    {
                        jvalue shown = v;
                        if (n == "authorization" || n == "Authorization")
                        {
                            // A bearer's scheme stays; a secret of more than 8 characters shows its first two.
                            const bool bearer = shown.s.rfind("Bearer ", 0) == 0;
                            const std::string secret = bearer ? shown.s.substr(7) : shown.s;
                            shown.s = std::string(bearer ? "Bearer " : "") +
                                      (secret.size() > 8 ? secret.substr(0, 2) + "XXXX..." : std::string("XXX..."));
                        }
                        all.members.emplace_back(n, shown);
                    }
                }
            std::string out;
            write_json(out, all);
            return out;
        };
        if (p.size() == 1 && m == "GET")
        {
            std::string body = "{\"results\":[";
            bool first = true;
            for (const auto& [id, h] : m_webhooks)
            {
                body += (first ? "" : ",") + hook_json(id, h);
                first = false;
            }
            return ok(body + "]}");
        }
        if (p.size() == 1 && m == "POST")
        {
            bool good = false;
            const jvalue body = parse_json(r.body, good);
            const jvalue* url = good ? value_at(body, "url") : nullptr;
            const std::string id = uuid_v4();
            if (!url || url->k != jvalue::kind::string)
                return fail(api_fail("invalid_webhook_url", "The URL for the webhook `" + id + "` is missing."));
            m_webhooks[id] = {url->s, headers_of(value_at(body, "headers"), "{}")};
            return ok(hook_json(id, m_webhooks[id]), 201);
        }
        if (p.size() == 2)
        {
            const auto it = m_webhooks.find(p[1]);
            if (it == m_webhooks.end())
                return fail(api_fail("webhook_not_found", "Webhook `" + p[1] + "` not found."));
            if (m == "GET")
                return ok(hook_json(it->first, it->second));
            if (m == "DELETE")
            {
                m_webhooks.erase(it);
                return none(204);
            }
            if (m == "PATCH")
            {
                bool good = false;
                const jvalue body = parse_json(r.body, good);
                if (const jvalue* url = good ? value_at(body, "url") : nullptr; url && url->k == jvalue::kind::string)
                    it->second.first = url->s;
                it->second.second = headers_of(good ? value_at(body, "headers") : nullptr, it->second.second);
                return ok(hook_json(it->first, it->second));
            }
        }
        return method_not("GET, POST, PATCH, DELETE");
    }
    if (p[0] == "metrics" && p.size() == 1)
    {
        if (auto e = auth("metrics.get"))
            return fail(*e);
        if (!m_features["metrics"])
            return fail(api_fail("feature_not_enabled", "Getting metrics requires enabling the `metrics` experimental "
                                                        "feature. See https://github.com/meilisearch/product/discussions/625"));
        std::string out = "# TYPE meilisearch_index_count gauge\nmeilisearch_index_count " +
                          std::to_string(m_indexes.size()) + "\n# TYPE meilisearch_index_docs_count gauge\n";
        for (const auto& [uid, ix] : m_indexes)
            out += "meilisearch_index_docs_count{index=" + jstr(uid) + "} " + std::to_string(ix->documents()) + "\n";
        response x;
        x.body = out;
        x.extra = "Content-Type: text/plain; version=0.0.4\r\n";
        return x;
    }
    if ((p[0] == "dumps" || p[0] == "snapshots") && p.size() == 1)
    {
        if (m != "POST")
            return method_not("POST");
        if (auto e = auth(p[0] == "dumps" ? "dumps.create" : "snapshots.create"))
            return fail(*e);
        task t;
        t.type = p[0] == "dumps" ? "dumpCreation" : "snapshotCreation";
        t.details = p[0] == "dumps" ? "{\"dumpUid\":null}" : "";
        return enqueue(std::move(t));
    }
    if (p[0] == "export" && p.size() == 1)
    {
        if (m != "POST")
            return method_not("POST");
        if (auto e = auth("export"))
            return fail(*e);
        return r_export(r);
    }
    if (p[0] == "multi-search" && p.size() == 1)
    {
        if (m != "POST")
            return method_not("POST");
        if (auto e = auth("search"))
            return fail(*e);
        // Each pass asks who the request is from: the keys may have been read again meanwhile.
        return pooled(r, "meilisearch", [this, rq = r]() mutable {
            who wc;
            if (auto e = authenticate(rq, "search", wc))
                return refused(*e);
            return r_multi_search(rq, wc);
        });
    }
    if (p[0] == "swap-indexes" && p.size() == 1)
    {
        if (m != "POST")
            return method_not("POST");
        if (auto e = auth("indexes.swap"))
            return fail(*e);
        bool good = false;
        const jvalue body = parse_json(r.body, good);
        if (!good || body.k != jvalue::kind::array)
            return fail(api_fail("bad_request", "Invalid value type: expected an array, but found " + (good ? found(body) : std::string("nothing"))));
        std::set<std::string> seen;
        std::string details = "{\"swaps\":[";
        for (size_t i = 0; i < body.items.size(); ++i)
        {
            const jvalue* names = value_at(body.items[i], "indexes");
            if (!names || names->k != jvalue::kind::array || names->items.size() != 2)
            {
                std::string list;
                if (names)
                    write_json(list, *names);
                return fail(api_fail("invalid_swap_indexes", "Two indexes must be given for each swap. The list `" + list +
                                                                 "` contains " + std::to_string(names ? names->items.size() : 0) + " indexes."));
            }
            for (const auto& n : names->items)
            {
                if (!seen.insert(n.s).second)
                    return fail(api_fail("invalid_swap_duplicate_index_found",
                                         "Indexes must be declared only once during a swap. `" + n.s + "` was specified several times."));
                if (auto e = may_index(w, n.s, false))
                    return fail(*e);
            }
            const jvalue* rename = value_at(body.items[i], "rename");
            details += std::string(i ? "," : "") + "{\"indexes\":[" + jstr(names->items[0].s) + "," +
                       jstr(names->items[1].s) + "],\"rename\":" + (rename && rename->b ? "true" : "false") + "}";
        }
        task t;
        t.type = "indexSwap";
        t.body = r.body;
        t.details = details + "]}";
        return enqueue(std::move(t));
    }
    if (p[0] == "tasks")
    {
        if (p.size() == 1 && m == "GET")
        {
            if (auto e = auth("tasks.get"))
                return fail(*e);
            return r_tasks(r, w);
        }
        if ((p.size() == 1 && m == "DELETE") || (p.size() == 2 && p[1] == "cancel" && m == "POST"))
        {
            const bool del = m == "DELETE";
            if (auto e = auth(del ? "tasks.delete" : "tasks.cancel"))
                return fail(*e);
            task_filter f;
            api_error err;
            if (!read_task_filter(query_object(r.query), false, f, err, false))
                return fail(err);
            if (!f.any)
                return fail(api_fail("missing_task_filters",
                                     std::string("Query parameters to filter the tasks to ") + (del ? "delete" : "cancel") +
                                         " are missing. Available query parameters are: `uids`, `indexUids`, `statuses`, "
                                         "`types`, `canceledBy`, `beforeEnqueuedAt`, `afterEnqueuedAt`, "
                                         "`beforeStartedAt`, `afterStartedAt`, `beforeFinishedAt`, `afterFinishedAt`."));
            uint64_t matched = 0;
            for (const auto& t : m_tasks)
                matched += task_matches(*t, f);
            task t;
            t.type = del ? "taskDeletion" : "taskCancelation";
            t.body = r.query;
            t.details = "{\"matchedTasks\":" + std::to_string(matched) + (del ? ",\"deletedTasks\":null" : ",\"canceledTasks\":null") +
                        ",\"originalFilter\":" + jstr("?" + r.query) + "}";
            return enqueue(std::move(t), 200);
        }
        if (p.size() == 3 && p[2] == "documents" && m == "GET")
        {
            if (auto e = auth("tasks.get"))
                return fail(*e);
            if (!m_features["getTaskDocumentsRoute"])
                return fail(api_fail("feature_not_enabled", "Getting the documents of an enqueued task requires enabling "
                                                            "the `get task documents route` experimental feature. See "
                                                            "https://github.com/orgs/meilisearch/discussions/808"));
            uint64_t uid = 0;
            std::from_chars(p[1].data(), p[1].data() + p[1].size(), uid);
            const auto it = m_task_by_uid.find(uid);
            if (it == m_task_by_uid.end())
                return fail(api_fail("task_not_found", "Task `" + p[1] + "` not found."));
            std::vector<jvalue> docs;
            bool update = false, skip = false;
            api_error err;
            std::string nd;
            if (it->second->type == "documentAdditionOrUpdate" && task_documents(*it->second, docs, update, skip, err))
                for (const auto& d : docs)
                {
                    write_json(nd, d);
                    nd += '\n';
                }
            response x;
            x.body = nd;
            x.extra = "Content-Type: application/x-ndjson\r\n";
            return x;
        }
        if (p.size() == 2 && m == "GET")
        {
            if (auto e = auth("tasks.get"))
                return fail(*e);
            uint64_t uid = 0;
            if (std::from_chars(p[1].data(), p[1].data() + p[1].size(), uid).ptr != p[1].data() + p[1].size() || p[1].empty())
                return fail(api_fail("invalid_task_uids", "Task uid `" + p[1] + "` is invalid. It should only contain numeric characters."));
            const auto it = m_task_by_uid.find(uid);
            if (it == m_task_by_uid.end() || (w.key && !w.master && !it->second->index_uid.empty() &&
                                              may_index(w, it->second->index_uid, false)))
                return fail(api_fail("task_not_found", "Task `" + p[1] + "` not found."));
            return ok(task_json(*it->second));
        }
        return p.size() <= 2 ? method_not("GET") : none(404);
    }
    if (p[0] == "batches")
    {
        if (m != "GET")
            return method_not("GET");
        if (auto e = auth("tasks.get"))
            return fail(*e);
        return r_batches(r, w);
    }
    if (p[0] == "keys")
    {
        const std::string action = m == "GET" ? "keys.get" : m == "POST" ? "keys.create" : m == "PATCH" ? "keys.update" : "keys.delete";
        if (auto e = auth(action))
            return fail(*e);
        return r_keys(r, w);
    }
    if (p[0] != "indexes")
        return none(404);
    if (p.size() == 1)
        return r_indexes(r, w);
    const std::string uid = p[1];
    if (p.size() == 2)
        return r_index(r, w, uid);
    const std::string& what = p[2];
    if (what == "documents")
    {
        std::string action = m == "GET" ? "documents.get" : (m == "POST" || m == "PUT") ? "documents.add" : "documents.delete";
        if (p.size() == 4 && p[3] == "fetch")
            action = "documents.get";
        else if (p.size() == 4 && (p[3] == "delete-batch" || p[3] == "delete"))
            action = "documents.delete";
        else if (p.size() == 4 && p[3] == "edit")
            action = "documents.*";
        if (auto e = auth(action))
            return fail(*e);
        if (auto e = may_index(w, uid, false))
            return fail(*e);
        if (!index_uid_valid(uid))
            return fail(api_fail("invalid_index_uid", "`" + uid + "` is not a valid index uid. Index uid can be an integer or a "
                                                                  "string containing only alphanumeric characters, hyphens (-) "
                                                                  "and underscores (_), and can not be more than 512 bytes."));
        return r_documents(r, w, find_index(uid), uid);
    }
    if (what == "search" && p.size() == 3)
    {
        if (m != "GET" && m != "POST")
            return method_not("GET, POST");
        if (auto e = auth("search"))
            return fail(*e);
        if (auto e = may_index(w, uid, true))
            return fail(*e);
        return r_search(r, w, uid);
    }
    // socketley's own: live fields' values set (x-socketley-live), documents by their primary key, at once and
    // without a task or a new view: [{"<pk>": .., "<field>": value or null}, ...], on shard 0 as every write and from
    // there on every shard's copies.
    if (what == "x-socketley-live" && p.size() == 3)
    {
        if (m != "PATCH" && m != "POST")
            return method_not("PATCH, POST");
        if (auto e = auth("documents.add"))
            return fail(*e);
        if (auto e = may_index(w, uid, false))
            return fail(*e);
        api_index* ix = find_index(uid);
        if (!ix)
            return fail(api_fail("index_not_found", "Index `" + uid + "` not found."));
        const auto v = ix->current();
        const std::vector<std::string>& live = v->settings->roles.live;
        if (live.empty())
            return fail(api_fail("bad_request", "The index `" + uid + "` has no `x-socketley-live` fields."));
        bool good = false;
        const jvalue body = parse_json(r.body.empty() ? std::string_view("[]") : std::string_view(r.body), good);
        if (!good || body.k != jvalue::kind::array)
            return fail(api_fail("malformed_payload", "Live values are an array of objects, each with its primary key."));
        const std::string pk = v->primary_key.value_or("id");
        std::vector<live_change> changes;
        for (const jvalue& d : body.items)
        {
            // By the primary key, or by `_id` whatever the key is named (a script's socketley.search.live).
            const jvalue* id = d.k == jvalue::kind::object ? value_at(d, pk) : nullptr;
            if (!id && d.k == jvalue::kind::object)
                id = value_at(d, "_id");
            if (!id || !key_valid(*id))
                return fail(api_fail("missing_document_id", "Each object names its document by `" + pk + "` or `_id`."));
            const std::string key = key_text(*id);
            for (const auto& [name, value] : d.members)
            {
                if (name == pk || name == "_id")
                    continue;
                if (std::find(live.begin(), live.end(), name) == live.end())
                    return fail(api_fail("bad_request", "`" + name + "` is no live field of `" + uid + "`."));
                live_change c{key, name, std::nullopt};
                if (value.k == jvalue::kind::string)
                    c.value = value.s;
                else if (value.k == jvalue::kind::boolean)
                    c.value = value.b ? "true" : "false";
                else if (value.k != jvalue::kind::null)
                    return fail(api_fail("bad_request", "A live value is a string, a boolean or null."));
                changes.push_back(std::move(c));
            }
        }
        // Every shard searches its own copies of the partitions: shard 0, which every write reaches, tells each.
        const size_t applied = live_everywhere(uid, changes);
        response out;
        out.body = "{\"applied\":" + std::to_string(applied) + "}";
        return out;
    }
    // socketley's own: the index made again in another number of partitions, as a task.
    if (what == "x-socketley-repartition" && p.size() == 3)
    {
        if (m != "POST")
            return method_not("POST");
        if (auto e = auth("indexes.update"))
            return fail(*e);
        if (auto e = may_index(w, uid, false))
            return fail(*e);
        if (!find_index(uid))
            return fail(api_fail("index_not_found", "Index `" + uid + "` not found."));
        bool good = false;
        const jvalue body = parse_json(r.body.empty() ? std::string_view("{}") : std::string_view(r.body), good);
        const jvalue* n = good ? value_at(body, "partitions") : nullptr;
        uint32_t parts = 0;
        if (!n || n->k != jvalue::kind::number ||
            std::from_chars(n->s.data(), n->s.data() + n->s.size(), parts).ec != std::errc{} || parts < 1 || parts > 64)
            return fail(api_fail("bad_request", "`partitions` takes a count from 1 to 64."));
        task t;
        t.type = "indexRepartition";
        t.index_uid = uid;
        t.body = std::to_string(parts);
        t.details = "{\"partitions\":" + std::to_string(parts) + "}";
        return enqueue(std::move(t));
    }
    // The documents nearest to one, by its own vector in an embedder's space, itself left out.
    if (what == "similar" && p.size() == 3)
    {
        if (m != "GET" && m != "POST")
            return method_not("GET, POST");
        if (auto e = auth("search"))
            return fail(*e);
        if (auto e = may_index(w, uid, true))
            return fail(*e);
        return pooled(r, "meilisearch", [this, rq = r, uid]() mutable {
            who wc;
            if (auto e = authenticate(rq, "search", wc))
                return refused(*e);
            return r_similar(rq, wc, uid);
        });
    }
    if (what == "facet-search" && p.size() == 3)
    {
        if (m != "POST")
            return method_not("POST");
        if (auto e = auth("search"))
            return fail(*e);
        if (auto e = may_index(w, uid, true))
            return fail(*e);
        return pooled(r, "meilisearch", [this, rq = r, uid]() mutable {
            who wc;
            if (auto e = authenticate(rq, "search", wc))
                return refused(*e);
            return r_facet_search(rq, wc, uid);
        });
    }
    if (what == "settings")
    {
        if (auto e = auth(m == "GET" ? "settings.get" : "settings.update"))
            return fail(*e);
        if (auto e = may_index(w, uid, false))
            return fail(*e);
        return r_settings(r, w, uid);
    }
    if (what == "stats" && p.size() == 3)
    {
        if (m != "GET")
            return method_not("GET");
        if (auto e = auth("stats.get"))
            return fail(*e);
        if (auto e = may_index(w, uid, false))
            return fail(*e);
        return r_stats(r, w, &uid);
    }
    if (what == "compact" && p.size() == 3)
    {
        if (m != "POST")
            return method_not("POST");
        if (auto e = auth("indexes.compact"))
            return fail(*e);
        task t;
        t.type = "indexCompaction";
        t.index_uid = uid;
        t.details = "{\"preCompactionSize\":null,\"postCompactionSize\":null}";
        return enqueue(std::move(t));
    }
    if (what == "fields" && p.size() == 3)
    {
        if (m != "POST")
            return method_not("POST");
        if (auto e = auth("fields.post"))
            return fail(*e);
        api_index* ix = find_index(uid);
        if (!ix)
            return fail(api_fail("index_not_found", "Index `" + uid + "` not found."));
        const auto v = ix->current();
        const index_settings& s = *v->settings;
        bool good = false;
        const jvalue body = parse_json(r.body.empty() ? std::string_view("{}") : std::string_view(r.body), good);
        size_t offset = 0, limit = 20;
        if (const jvalue* o = good ? value_at(body, "offset") : nullptr)
            std::from_chars(o->s.data(), o->s.data() + o->s.size(), offset);
        if (const jvalue* l = good ? value_at(body, "limit") : nullptr)
            std::from_chars(l->s.data(), l->s.data() + l->s.size(), limit);
        std::vector<std::string> patterns;
        if (const jvalue* f = good ? value_at(body, "filter.attributePatterns") : nullptr)
            for (const auto& x : f->items)
                patterns.push_back(x.s);
        const auto any_of = [&](const std::vector<std::string>& ps, const std::string& n) {
            for (const auto& x : ps)
                if (pattern_matches(x, n))
                    return true;
            return false;
        };
        const auto filterable_of = [&](const std::string& n) {
            for (const auto& f : s.filterable)
                if (pattern_matches(f.pattern, n))
                    return true;
            return false;
        };
        // The filter's switches: a field kept only where each one given is as asked.
        const auto wants = [&](const char* name, bool has) {
            const jvalue* x = good ? value_at(body, std::string("filter.") + name) : nullptr;
            return !x || x->k != jvalue::kind::boolean || x->b == has;
        };
        // The fields any partition's documents use, in the order each first met them.
        std::vector<std::string> every;
        for (const auto& pv : ix->views())
            for (const auto& n : pv->fields->names())
                if (std::find(every.begin(), every.end(), n) == every.end())
                    every.push_back(n);
        std::vector<std::string> names;
        for (const auto& n : every)
        {
            bool keep = patterns.empty();
            for (const auto& pat : patterns)
                keep = keep || pattern_matches(pat, n);
            keep = keep && wants("searchable", any_of(s.searchable, n)) && wants("displayed", any_of(s.displayed, n)) &&
                   wants("sortable", any_of(s.sortable, n)) && wants("filterable", filterable_of(n)) &&
                   wants("distinct", s.distinct && *s.distinct == n) && wants("rankingRule", false);
            if (keep)
                names.push_back(n);
        }
        std::sort(names.begin(), names.end());
        const size_t total_names = names.size();
        names.erase(names.begin(), names.begin() + static_cast<ptrdiff_t>(std::min(offset, names.size())));
        if (names.size() > limit)
            names.resize(limit);
        std::string out = "{\"results\":[";
        bool first = true;
        for (const auto& n : names)
        {
            const auto any = [&](const std::vector<std::string>& ps) {
                for (const auto& x : ps)
                    if (pattern_matches(x, n))
                        return true;
                return false;
            };
            bool filterable = false;
            for (const auto& f : s.filterable)
                filterable = filterable || pattern_matches(f.pattern, n);
            out += std::string(first ? "" : ",") + "{\"name\":" + jstr(n) + ",\"displayed\":{\"enabled\":" +
                   (any(s.displayed) ? "true" : "false") + "},\"searchable\":{\"enabled\":" +
                   (any(s.searchable) ? "true" : "false") + "},\"sortable\":{\"enabled\":" +
                   (any(s.sortable) ? "true" : "false") + "},\"distinct\":{\"enabled\":" +
                   (s.distinct && *s.distinct == n ? "true" : "false") + "},\"rankingRule\":{\"enabled\":false},\"filterable\":{\"enabled\":" +
                   (filterable ? "true" : "false") + ",\"sortBy\":\"alpha\",\"facetSearch\":" + (filterable ? "true" : "false") +
                   ",\"equality\":" + (filterable ? "true" : "false") + ",\"comparison\":" + (filterable ? "true" : "false") +
                   "},\"localized\":{\"locales\":[]}}";
            first = false;
        }
        return ok(out + "],\"offset\":" + std::to_string(offset) + ",\"limit\":" + std::to_string(limit) + ",\"total\":" +
                  std::to_string(total_names) + "}");
    }
    return none(404);
}

search_run::response search_run::r_stats(request& r, who& w, const std::string* uid)
{
    response out;
    const jvalue q = query_object(r.query);
    const jvalue* internal_q = value_at(q, "showInternalDatabaseSizes");
    const jvalue* format_q = value_at(q, "sizeFormat");
    const bool internal = internal_q && internal_q->s == "true";
    const bool human = format_q && format_q->s == "human";
    if (uid)
    {
        api_index* ix = find_index(*uid);
        if (!ix)
        {
            const api_error e = api_fail("index_not_found", "Index `" + *uid + "` not found.");
            out.status = e.status;
            out.body = e.json();
            return out;
        }
        out.body = stats_json(*ix, internal, human);
        return out;
    }
    uint64_t total = 0;
    std::string idx = "{";
    for (const auto& [name, ix] : m_indexes)
    {
        if (may_index(w, name, false))
            continue;
        total += ix->memory();
        idx += std::string(idx.size() > 1 ? "," : "") + jstr(name) + ":" + stats_json(*ix, internal, human);
    }
    out.body = "{\"databaseSize\":" + size_text(total, human) + ",\"usedDatabaseSize\":" + size_text(total, human) +
               ",\"lastUpdate\":" + (m_last_update_ns ? "\"" + rfc3339(m_last_update_ns) + "\"" : std::string("null")) +
               ",\"indexes\":" + idx + "}}";
    return out;
}

search_run::response search_run::r_indexes(request& r, who& w)
{
    response out;
    const auto fail = [&](const api_error& e) {
        out.status = e.status;
        out.body = e.json();
        return out;
    };
    if (r.method == "GET")
    {
        if (auto e = authenticate(r, "indexes.get", w))
            return fail(*e);
        const jvalue q = query_object(r.query);
        size_t offset = 0, limit = 20;
        for (const auto& [name, v] : q.members)
        {
            if (name != "offset" && name != "limit")
                return fail(api_fail("bad_request", "Unknown parameter `" + name + "`: expected one of `offset`, `limit`"));
            size_t n = 0;
            if (v.s.empty() || std::from_chars(v.s.data(), v.s.data() + v.s.size(), n).ptr != v.s.data() + v.s.size())
                return fail(api_fail("invalid_index_" + name, "Invalid value in parameter `" + name + "`: could not parse `" +
                                                                  v.s + "` as a positive integer"));
            (name == "offset" ? offset : limit) = n;
        }
        std::vector<const api_index*> list;
        for (const auto& [name, ix] : m_indexes)
            if (!may_index(w, name, false))
                list.push_back(ix.get());
        std::string body = "{\"results\":[";
        for (size_t i = offset; i < list.size() && i < offset + limit; ++i)
            body += std::string(i > offset ? "," : "") + index_json(*list[i]);
        out.body = body + "],\"offset\":" + std::to_string(offset) + ",\"limit\":" + std::to_string(limit) +
                   ",\"total\":" + std::to_string(list.size()) + "}";
        return out;
    }
    if (r.method != "POST")
    {
        out.status = 405;
        out.extra = "Allow: GET, POST\r\n";
        return out;
    }
    if (auto e = authenticate(r, "indexes.create", w))
        return fail(*e);
    if (!r.body.empty() && !json_type(r.content_type))
        return fail(api_fail("invalid_content_type", "The Content-Type `" + r.content_type +
                                                         "` is invalid. Accepted values for the Content-Type header are: `application/json`"));
    bool good = false;
    const jvalue body = parse_json(r.body, good);
    if (r.body.empty())
        return fail(api_fail("missing_payload", "A json payload is missing."));
    if (!good)
        return fail(api_fail("malformed_payload", "The json payload provided is malformed. `expected value`."));
    if (body.k != jvalue::kind::object)
        return fail(api_fail("bad_request", "Invalid value type: expected an object, but found " + found(body)));
    for (const auto& [name, v] : body.members)
        if (name != "uid" && name != "primaryKey")
            return fail(api_fail("bad_request", "Unknown field `" + name + "`: expected one of `uid`, `primaryKey`"));
    const jvalue* uid = value_at(body, "uid");
    if (!uid)
        return fail(api_fail("missing_index_uid", "Missing field `uid`"));
    if (uid->k != jvalue::kind::string)
        return fail(api_fail("invalid_index_uid", "Invalid value type at `.uid`: expected a string, but found " + found(*uid)));
    if (!index_uid_valid(uid->s))
        return fail(api_fail("invalid_index_uid", "Invalid value at `.uid`: `" + uid->s + "` is not a valid index uid. Index uid "
                                                  "can be an integer or a string containing only alphanumeric characters, "
                                                  "hyphens (-) and underscores (_), and can not be more than 512 bytes."));
    if (auto e = may_index(w, uid->s, false))
        return fail(*e);
    const jvalue* pk = value_at(body, "primaryKey");
    if (pk && pk->k != jvalue::kind::string && pk->k != jvalue::kind::null)
        return fail(api_fail("invalid_index_primary_key", "Invalid value type at `.primaryKey`: expected a string, but found " + found(*pk)));
    task t;
    t.type = "indexCreation";
    t.index_uid = uid->s;
    if (pk && pk->k == jvalue::kind::string)
        t.primary_key = pk->s;
    t.details = "{\"primaryKey\":" + (t.primary_key ? jstr(*t.primary_key) : std::string("null")) + "}";
    return enqueue(std::move(t));
}

search_run::response search_run::r_index(request& r, who& w, const std::string& uid)
{
    response out;
    const auto fail = [&](const api_error& e) {
        out.status = e.status;
        out.body = e.json();
        return out;
    };
    const std::string& m = r.method;
    if (m != "GET" && m != "PATCH" && m != "DELETE")
    {
        out.status = 405;
        out.extra = "Allow: GET, PATCH, DELETE\r\n";
        return out;
    }
    if (auto e = authenticate(r, m == "GET" ? "indexes.get" : m == "PATCH" ? "indexes.update" : "indexes.delete", w))
        return fail(*e);
    if (auto e = may_index(w, uid, false))
        return fail(*e);
    if (!index_uid_valid(uid))
        return fail(api_fail("invalid_index_uid", "`" + uid + "` is not a valid index uid. Index uid can be an integer or a string "
                                                              "containing only alphanumeric characters, hyphens (-) and "
                                                              "underscores (_), and can not be more than 512 bytes."));
    if (m == "GET")
    {
        api_index* ix = find_index(uid);
        if (!ix)
            return fail(api_fail("index_not_found", "Index `" + uid + "` not found."));
        out.body = index_json(*ix);
        return out;
    }
    task t;
    t.index_uid = uid;
    if (m == "DELETE")
    {
        t.type = "indexDeletion";
        t.details = "{\"deletedDocuments\":null}";
        return enqueue(std::move(t));
    }
    bool good = false;
    const jvalue body = parse_json(r.body, good);
    if (!good || body.k != jvalue::kind::object)
        return fail(api_fail("bad_request", "Invalid value type: expected an object"));
    for (const auto& [name, v] : body.members)
        if (name != "uid" && name != "primaryKey")
            return fail(api_fail("bad_request", "Unknown field `" + name + "`: expected one of `primaryKey`, `uid`"));
    const jvalue* pk = value_at(body, "primaryKey");
    const jvalue* rename = value_at(body, "uid");
    if (rename && (rename->k != jvalue::kind::string || !index_uid_valid(rename->s)))
        return fail(api_fail("invalid_index_uid", "`" + (rename->k == jvalue::kind::string ? rename->s : std::string("?")) +
                                                      "` is not a valid index uid. Index uid can be an integer or a string "
                                                      "containing only alphanumeric characters, hyphens (-) and "
                                                      "underscores (_), and can not be more than 512 bytes."));
    t.type = "indexUpdate";
    t.body = r.body;
    if (pk && pk->k == jvalue::kind::string)
        t.primary_key = pk->s;
    t.details = "{\"primaryKey\":" + (t.primary_key ? jstr(*t.primary_key) : std::string("null"));
    if (rename)
        t.details += ",\"oldIndexUid\":" + jstr(uid) + ",\"newIndexUid\":" + jstr(rename->s);
    t.details += "}";
    return enqueue(std::move(t));
}

search_run::response search_run::r_documents(request& r, who& w, api_index* ix, const std::string& uid)
{
    (void)w;
    response out;
    const auto fail = [&](const api_error& e) {
        out.status = e.status;
        out.body = e.json();
        return out;
    };
    const auto& p = r.parts;
    const std::string& m = r.method;
    const jvalue q = query_object(r.query);
    const auto meta = [&](task& t) {
        if (const jvalue* cm = value_at(q, "customMetadata"))
        {
            t.custom_metadata = cm->s;
            t.has_metadata = true;
        }
    };
    // Reads.
    if (m == "GET" || (p.size() == 4 && p[3] == "fetch"))
    {
        if (p.size() == 4 && p[3] != "fetch")
        {
            if (!ix)
                return fail(api_fail("index_not_found", "Index `" + uid + "` not found."));
            const auto v = ix->view_of_key(p[3]);
            const auto o = v->find_key(p[3]);
            // A document whose `_acl` the asker holds no token of is not there for it, as a search does not find it.
            if (!o || !sees(w, *v, *o))
                return fail(api_fail("document_not_found", "Document `" + p[3] + "` not found."));
            std::vector<std::string> fields{"*"};
            if (const jvalue* f = value_at(q, "fields"))
                fields = split_list(f->s);
            const jvalue* rv = value_at(q, "retrieveVectors");
            out.body = with_vectors(retrieved(*v, v->doc(*o), fields),
                                    rv && ((rv->k == jvalue::kind::boolean && rv->b) || rv->s == "true"));
            return out;
        }
        jvalue params;
        if (m == "GET")
        {
            params.k = jvalue::kind::object;
            static const std::vector<std::string> known = {"offset", "limit", "fields", "retrieveVectors", "ids", "filter", "sort", "useNetwork"};
            for (const auto& [name, v] : q.members)
            {
                if (std::find(known.begin(), known.end(), name) == known.end())
                {
                    std::string list;
                    for (const auto& k : known)
                        list += (list.empty() ? "`" : ", `") + k + "`";
                    return fail(api_fail("bad_request", "Unknown parameter `" + name + "`: expected one of " + list));
                }
                jvalue x;
                if (name == "offset" || name == "limit")
                {
                    size_t n = 0;
                    if (v.s.empty() || std::from_chars(v.s.data(), v.s.data() + v.s.size(), n).ptr != v.s.data() + v.s.size())
                        return fail(api_fail("invalid_document_" + name, "Invalid value in parameter `" + name +
                                                                             "`: could not parse `" + v.s + "` as a positive integer"));
                    x.k = jvalue::kind::number;
                    x.s = v.s;
                }
                else if (name == "fields" || name == "ids" || name == "sort")
                {
                    x.k = jvalue::kind::array;
                    for (const auto& part : split_list(v.s))
                    {
                        jvalue e;
                        e.k = jvalue::kind::string;
                        e.s = part;
                        x.items.push_back(e);
                    }
                }
                else
                {
                    x.k = jvalue::kind::string;
                    x.s = v.s;
                }
                params.members.emplace_back(name, x);
            }
        }
        else
        {
            bool good = false;
            params = parse_json(r.body.empty() ? std::string_view("{}") : std::string_view(r.body), good);
            if (!good || params.k != jvalue::kind::object)
                return fail(api_fail("bad_request", "Invalid value type: expected an object"));
        }
        if (!ix)
            return fail(api_fail("index_not_found", "Index `" + uid + "` not found."));
        const auto v = ix->current();
        const across all(*ix);
        size_t offset = 0, limit = 20;
        std::vector<std::string> fields{"*"};
        bitmap docs = all.live();
        bool retrieve_vectors = false;
        for (const auto& [name, x] : params.members)
        {
            if (name == "offset" || name == "limit")
            {
                size_t n = 0;
                if (x.k != jvalue::kind::number || std::from_chars(x.s.data(), x.s.data() + x.s.size(), n).ec != std::errc{})
                    return fail(api_fail("invalid_document_" + name, "Invalid value type at `." + name + "`: expected a positive integer, but found " + found(x)));
                (name == "offset" ? offset : limit) = n;
            }
            else if (name == "fields" && x.k == jvalue::kind::array)
            {
                fields.clear();
                for (const auto& f : x.items)
                    fields.push_back(f.s);
            }
            else if (name == "retrieveVectors")
                retrieve_vectors = (x.k == jvalue::kind::boolean && x.b) || (x.k == jvalue::kind::string && x.s == "true");
            else if (name == "ids" && x.k == jvalue::kind::array)
            {
                bitmap want;
                for (const auto& id : x.items)
                    if (const auto o = all.find_key(id.s))
                        want.add(*o);
                docs &= want;
            }
            else if (name == "filter")
            {
                std::vector<filter_node> fs;
                api_error err;
                if (!read_filter(x, fs, err, "invalid_document_filter"))
                    return fail(err);
                for (const auto& f : fs)
                {
                    std::vector<const filter_node*> leaves;
                    filter_fields(f, leaves);
                    for (const filter_node* l : leaves)
                    {
                        bool filterable = false;
                        for (const auto& rule : v->settings->filterable)
                            filterable = filterable || pattern_matches(rule.pattern, l->field);
                        if (!filterable)
                            return fail(api_fail("invalid_document_filter",
                                                 "Attribute `" + l->field + "` is not filterable. " +
                                                     (v->settings->filterable.empty()
                                                          ? std::string("This index does not have configured filterable attributes.")
                                                          : std::string("Available filterable attribute patterns are: ") + [&] {
                                                                std::string list;
                                                                for (const auto& rule : v->settings->filterable)
                                                                    list += (list.empty() ? "`" : ", `") + rule.pattern + "`";
                                                                return list;
                                                            }() + ".")));
                    }
                    docs &= all.filtered(f, m_features["containsFilter"]);
                }
            }
        }
        if (!w.master)
            docs &= all.visible(acl_tokens_of(w));
        // The order: by the sort fields, numbers before strings before none, then as added.
        std::vector<ordinal> order = docs.to_vector();
        if (const jvalue* srt = value_at(params, "sort"); srt && srt->k == jvalue::kind::array && !srt->items.empty())
        {
            struct key
            {
                int group;
                double number;
                std::string text;
            };
            std::vector<std::pair<std::unordered_map<ordinal, key>, bool>> keys;
            for (const auto& item : srt->items)
            {
                const size_t colon = item.s.rfind(':');
                const std::string field = item.s.substr(0, colon);
                const std::string dir = colon == std::string::npos ? "" : item.s.substr(colon + 1);
                bool sortable = false;
                for (const auto& a : v->settings->sortable)
                    sortable = sortable || pattern_matches(a, field);
                if (colon == std::string::npos || (dir != "asc" && dir != "desc"))
                    return fail(api_fail("invalid_document_sort", "Invalid syntax for the sort parameter: expected "
                                                                  "expression ending by `:asc` or `:desc`, found `" + item.s + "`."));
                if (!sortable)
                {
                    std::string list;
                    for (const auto& a : v->settings->sortable)
                        list += (list.empty() ? "`" : ", `") + a + "`";
                    return fail(api_fail("invalid_document_sort", "Attribute `" + field + "` is not sortable. " +
                                                                      (list.empty() ? std::string("This index does not have configured sortable attributes.")
                                                                                    : "Available sortable attributes are: " + list + ".")));
                }
                const bool asc = dir == "asc";
                std::unordered_map<ordinal, key> m;
                const auto vals = all.values_of(field);
                for (size_t k = 0; k < vals.numbers.size(); ++k)
                    vals.number_docs[k].each([&](uint32_t o) {
                        auto [it, made] = m.try_emplace(o, key{0, vals.numbers[k], {}});
                        if (!made && !asc)
                            it->second.number = vals.numbers[k];
                        return true;
                    });
                for (size_t k = 0; k < vals.strings.size(); ++k)
                    vals.string_docs[k].each([&](uint32_t o) {
                        auto [it, made] = m.try_emplace(o, key{1, 0, vals.strings[k]});
                        if (!made && it->second.group == 1 && !asc)
                            it->second.text = vals.strings[k];
                        return true;
                    });
                keys.push_back({std::move(m), asc});
            }
            std::stable_sort(order.begin(), order.end(), [&](ordinal a, ordinal b) {
                for (const auto& [m, asc] : keys)
                {
                    const auto ia = m.find(a), ib = m.find(b);
                    const key ka = ia == m.end() ? key{2, 0, {}} : ia->second;
                    const key kb = ib == m.end() ? key{2, 0, {}} : ib->second;
                    if (ka.group != kb.group)
                        return ka.group < kb.group;
                    if (ka.group == 0 && ka.number != kb.number)
                        return asc ? ka.number < kb.number : ka.number > kb.number;
                    if (ka.group == 1 && ka.text != kb.text)
                        return asc ? ka.text < kb.text : ka.text > kb.text;
                }
                return false;
            });
        }
        std::string body = "{\"results\":[";
        bool first = true;
        for (size_t i = offset; i < order.size() && i < offset + limit; ++i)
        {
            std::string d = with_vectors(retrieved(*v, all.doc(order[i]), fields), retrieve_vectors);
            body += (first ? "" : ",") + d;
            first = false;
        }
        out.body = body + "],\"offset\":" + std::to_string(offset) + ",\"limit\":" + std::to_string(limit) +
                   ",\"total\":" + std::to_string(docs.size()) + "}";
        return out;
    }
    task t;
    t.index_uid = uid;
    meta(t);
    if ((m == "POST" || m == "PUT") && p.size() == 3)
    {
        std::string kind;
        const std::string ct = r.content_type.substr(0, r.content_type.find(';'));
        if (ct.empty())
            return fail(api_fail("missing_content_type", "A Content-Type header is missing. Accepted values for the "
                                                         "Content-Type header are: `application/json`, "
                                                         "`application/x-ndjson`, `text/csv`"));
        if (ct == "application/json")
            kind = "json";
        else if (ct == "application/x-ndjson")
            kind = "ndjson";
        else if (ct == "text/csv")
            kind = "csv";
        else
            return fail(api_fail("invalid_content_type", "The Content-Type `" + ct + "` is invalid. Accepted values for "
                                                         "the Content-Type header are: `application/json`, "
                                                         "`application/x-ndjson`, `text/csv`"));
        char delim = ',';
        bool skip = false;
        for (const auto& [name, v] : q.members)
        {
            if (name != "primaryKey" && name != "csvDelimiter" && name != "customMetadata" && name != "skipCreation")
                return fail(api_fail("bad_request", "Unknown parameter `" + name + "`: expected one of `primaryKey`, "
                                                    "`csvDelimiter`, `customMetadata`, `skipCreation`"));
            if (name == "primaryKey")
                t.primary_key = v.s;
            if (name == "skipCreation")
                skip = v.s == "true";
            if (name == "csvDelimiter")
            {
                if (kind != "csv")
                    return fail(api_fail("invalid_content_type", "The Content-Type `" + ct + "` does not support the use "
                                                                 "of a csv delimiter. The csv delimiter can only be used "
                                                                 "with the Content-Type `text/csv`."));
                if (v.s.size() != 1)
                    return fail(api_fail("invalid_document_csv_delimiter", "Invalid value in parameter `csvDelimiter`: "
                                                                           "expected a string of one character, but found "
                                                                           "the following string of " + std::to_string(v.s.size()) +
                                                                           " characters: `" + v.s + "`"));
                delim = v.s[0];
            }
        }
        std::vector<jvalue> docs;
        api_error err;
        if (!read_documents(kind, delim, r.body, docs, err))
            return fail(err);
        t.type = "documentAdditionOrUpdate";
        t.received = docs.size();
        // A document's `_acl` is kept only from a writer with the master key (8.4.1); `acl` in the head says so.
        t.body = kind + " " + std::string(1, delim) + (m == "PUT" ? " update" : " replace") + (skip ? " skip" : "") +
                 (w.master ? " acl" : "") + "\n" + r.body;
        t.details = "{\"receivedDocuments\":" + std::to_string(docs.size()) + ",\"indexedDocuments\":null}";
        ++m_owner.m_stat_writes;
        return enqueue(std::move(t));
    }
    t.type = "documentDeletion";
    if (m == "DELETE" && p.size() == 4)
    {
        t.body = "ids\n[" + jstr(p[3]) + "]";
        t.received = 1;
        t.details = "{\"providedIds\":1,\"deletedDocuments\":null,\"originalFilter\":null}";
        return enqueue(std::move(t));
    }
    if (m == "DELETE" && p.size() == 3)
    {
        t.body = "clear\n";
        t.details = "{\"deletedDocuments\":null}";
        return enqueue(std::move(t));
    }
    if (m == "POST" && p.size() == 4 && p[3] == "delete-batch")
    {
        bool good = false;
        const jvalue ids = parse_json(r.body, good);
        if (!good || ids.k != jvalue::kind::array)
            return fail(api_fail("bad_request", "Json deserialize error: invalid type: map, expected a sequence at line 1 column 0"));
        std::string list = "[";
        for (size_t i = 0; i < ids.items.size(); ++i)
            list += (i ? "," : "") + jstr(ids.items[i].s);
        t.body = "ids\n" + list + "]";
        t.received = ids.items.size();
        t.details = "{\"providedIds\":" + std::to_string(ids.items.size()) + ",\"deletedDocuments\":null,\"originalFilter\":null}";
        return enqueue(std::move(t));
    }
    if (m == "POST" && p.size() == 4 && p[3] == "delete")
    {
        bool good = false;
        const jvalue body = parse_json(r.body, good);
        const jvalue* f = good ? value_at(body, "filter") : nullptr;
        if (!f)
            return fail(api_fail("missing_document_filter", "Missing field `filter`"));
        std::vector<filter_node> parsed;
        api_error ferr;
        if ((f->k == jvalue::kind::string && f->s.find_first_not_of(" \t\r\n") == std::string::npos) ||
            (f->k == jvalue::kind::array && f->items.empty()))
            return fail(api_fail("invalid_document_filter", "Sending an empty filter is forbidden."));
        if (!read_filter(*f, parsed, ferr, "invalid_document_filter"))
            return fail(ferr);
        std::string text;
        write_json(text, *f);
        t.body = "filter\n" + text;
        t.details = "{\"providedIds\":0,\"deletedDocuments\":null,\"originalFilter\":" + jstr(text) + "}";
        return enqueue(std::move(t));
    }
    if (m == "POST" && p.size() == 4 && p[3] == "edit")
    {
        // Each document the filter leaves run through a function (search_edit.h), in a task of its own.
        if (!m_features["editDocumentsByFunction"])
            return fail(api_fail("feature_not_enabled", "Using the documents edit route requires enabling the `edit "
                                                        "documents by function` experimental feature. See "
                                                        "https://github.com/orgs/meilisearch/discussions/762"));
        bool good = false;
        const jvalue body = parse_json(r.body, good);
        if (!good || body.k != jvalue::kind::object)
            return fail(api_fail("bad_request", "Invalid value type: expected an object"));
        const jvalue *fn = nullptr, *f = nullptr, *ctx = nullptr;
        for (const auto& [name, v] : body.members)
        {
            if (name == "function")
                fn = &v;
            else if (name == "filter")
                f = &v;
            else if (name == "context")
                ctx = &v;
            else
                return fail(api_fail("bad_request", "Unknown field `" + name + "`: expected one of `filter`, `context`, `function`"));
        }
        if (!fn)
            return fail(api_fail("missing_document_edition_function", "Missing field `function`"));
        if (fn->k != jvalue::kind::string)
            return fail(api_fail("invalid_document_edition_function_filter",
                                 "Invalid value type at `.function`: expected a string, but found " + found(*fn)));
        if (ctx && ctx->k != jvalue::kind::null && ctx->k != jvalue::kind::object)
            return fail(api_fail("invalid_document_edition_context",
                                 "Invalid value type at `.context`: expected an object, but found " + found(*ctx)));
        if (f && f->k == jvalue::kind::null)
            f = nullptr;
        std::string filter_text = "null";
        if (f)
        {
            std::vector<filter_node> parsed;
            api_error ferr;
            if (!read_filter(*f, parsed, ferr, "invalid_document_filter"))
                return fail(ferr);
            filter_text.clear();
            write_json(filter_text, *f);
        }
        std::string context_text = "null";
        if (ctx && ctx->k == jvalue::kind::object)
        {
            context_text.clear();
            write_json(context_text, *ctx);
        }
        t.type = "documentEdition";
        t.body = "edit\n{\"function\":" + jstr(fn->s) + ",\"filter\":" + filter_text + ",\"context\":" + context_text + "}";
        t.details = "{\"editedDocuments\":null,\"deletedDocuments\":null,\"originalFilter\":" +
                    (f ? jstr(filter_text) : std::string("null")) + ",\"context\":" + context_text +
                    ",\"function\":" + jstr(fn->s) + "}";
        return enqueue(std::move(t));
    }
    out.status = 405;
    out.extra = "Allow: GET, POST, PUT, DELETE\r\n";
    return out;
}

bool search_run::prepare_search(const jvalue& q, const who& w, const std::string& uid, bool federated, search_job& job,
                                api_error& err)
{
    search_request& req = job.req;
    // on_search may change the query before it is read; the copy is made only for a script that has one.
    jvalue& changed = job.changed;
    const bool scripted = job.scripted = m_script.wants_search();
    if (scripted)
    {
        changed = q;
        std::string why;
        if (m_script.search(uid, changed, who_json(w), why) == search_lua::verdict::failed)
        {
            err = api_fail("internal", why);
            return false;
        }
    }
    if (!read_search(scripted ? changed : q, req, err))
        return false;
    api_index* ix = find_index(uid);
    if (!ix)
    {
        err = api_fail("index_not_found", "Index `" + uid + "` not found.");
        return false;
    }
    const auto v = ix->current();
    const index_settings& s = *v->settings;
    // A semantic or hybrid search names an embedder of the index; a userProvided one cannot turn the words into a
    // vector, so the query brings its own of the embedder's dimensions.
    if (!req.embedder.empty())
    {
        const embedder_role* role = nullptr;
        for (const embedder_role& e : s.roles.embedders)
            if (e.name == req.embedder)
                role = &e;
        if (!role)
        {
            err = api_fail("invalid_search_embedder", "Cannot find embedder with name `" + req.embedder + "`.");
            return false;
        }
        // An embedder that computes vectors had the query's made before the search began (embed_queries); where
        // that failed or took too long the search is by words alone.
        if (req.vector.empty() && req.semantic_ratio > 0 && role->tmpl)
        {
            req.semantic_ratio = 0;
            job.words_only = true;
        }
        // As Meilisearch decides it: with words to search and a ratio short of 1 a search that gets no vector is by
        // the words alone (its hybrid falls back so), as one with no words is; only a ratio of 1 with words refuses.
        const bool placeholder = !req.q || req.q->find_first_not_of(" \t\r\n") == std::string::npos;
        if (req.vector.empty() && req.semantic_ratio > 0 && (placeholder || req.semantic_ratio < 1.0))
        {
            req.semantic_ratio = 0;
            job.words_only = true;
        }
        if (req.vector.empty() && req.semantic_ratio > 0)
        {
            err = api_fail("vector_embedding_error",
                           "Error while generating embeddings: user error: attempt to embed the following text in a "
                           "configuration with user-provided embeddings: `" + req.q.value_or(std::string()) +
                               "`.\n  - Hint: Use `vector` to pass your own vector.");
            return false;
        }
        // Dimensions not stated are those of the vectors the index holds.
        uint32_t dims = role->dims;
        for (size_t i = 0; !dims && i < v->segs.size(); ++i)
            if (const hnsw* g = v->segs[i]->vectors_of(role->name))
                dims = static_cast<uint32_t>(g->dim());
        if (!req.vector.empty() && dims && req.vector.size() != dims)
        {
            err = api_fail("invalid_vector_dimensions",
                           "Invalid vector dimensions: expected: `" + std::to_string(dims) + "`, found: `" +
                               std::to_string(req.vector.size()) + "`.");
            return false;
        }
    }
    // Rights: a document with `_acl` is found only by an asker holding one of its tokens (8.4.1); the master key sees
    // every one, and one without `_acl` is found as before.
    std::vector<std::string>& tokens = job.tokens;
    if (!w.master)
    {
        tokens = acl_tokens_of(w);
        // The buckets a storage the index follows lets the asker list, on the one way that checks each hit after.
        storage_tokens(uid, tokens);
        req.acl_tokens = &tokens;
    }
    // An idp token's search is held to the index's tenantFilter, which may_index() found set.
    const schema_line* decl = declared(uid);
    const bool whole = decl && (decl->access == index_access::shared || open_to_anyone(decl->access));
    if (w.idp && !(whole && ix->tenant_filter.empty()))
    {
        if (ix->tenant_filter.empty())
        {
            err = api_fail("invalid_api_key", "The index `" + uid + "` has no `" + std::string(tenant_filter_setting) +
                                                  "`, so an idp token cannot search it.");
            return false;
        }
        jvalue f;
        f.k = jvalue::kind::string;
        f.s = idp_filter(*ix, w);
        if (!read_filter(f, req.filters, err, "invalid_search_filter"))
            return false;
    }
    // A tenant token's rule for this index: the exact uid, else the longest pattern.
    if (w.tenant)
    {
        const std::pair<std::string, std::string>* best = nullptr;
        for (const auto& rule : w.rules)
        {
            const bool exact = rule.first == uid;
            const bool covers = exact || rule.first == "*" ||
                                (rule.first.back() == '*' && uid.compare(0, rule.first.size() - 1, rule.first, 0, rule.first.size() - 1) == 0);
            if (covers && (!best || exact || (best->first != uid && rule.first.size() > best->first.size())))
                best = &rule;
        }
        if (best && !best->second.empty())
        {
            bool good = false;
            const jvalue f = parse_json(best->second, good);
            if (good && !read_filter(f, req.filters, err, "invalid_search_filter"))
                return false;
        }
    }
    const auto filterable_list = [&](bool each) {
        std::vector<std::string> names;
        for (const auto& f : s.filterable)
            names.push_back(f.pattern);
        std::sort(names.begin(), names.end());
        std::string list;
        for (size_t i = 0; i < names.size(); ++i)
            list += each ? (i ? ", `" : "`") + names[i] + "`" : (i ? ", " : "") + names[i];
        return list;
    };
    for (const auto& f : req.filters)
    {
        std::vector<const filter_node*> leaves;
        filter_fields(f, leaves);
        for (const filter_node* l : leaves)
        {
            const filterable_rule* rule = nullptr;
            for (const auto& fr : s.filterable)
                if (pattern_matches(fr.pattern, l->field))
                {
                    rule = &fr;
                    break;
                }
            if (!rule || (!rule->equality && !rule->comparison))
            {
                err = api_fail("invalid_search_filter", "Index `" + uid + "`: Attribute `" + l->field + "` is not filterable. " +
                                                            (s.filterable.empty() ? std::string("This index does not have configured filterable attributes.")
                                                                                  : "Available filterable attribute patterns are: " + filterable_list(true) + "."));
                return false;
            }
            using k = filter_node::kind;
            const bool comparison = l->k == k::greater || l->k == k::greater_eq || l->k == k::less || l->k == k::less_eq || l->k == k::range;
            if (comparison && !rule->comparison)
            {
                err = api_fail("invalid_search_filter", "Index `" + uid + "`: Filter operator is not allowed for the attribute `" + l->field + "`.");
                return false;
            }
            if (l->k == k::contains && !m_features["containsFilter"])
            {
                err = api_fail("feature_not_enabled", "Using `CONTAINS` in a filter requires enabling the `contains filter` "
                                                      "experimental feature. See https://github.com/orgs/meilisearch/discussions/763");
                return false;
            }
        }
    }
    for (const auto& f : req.facets)
    {
        bool fine = f == "*";
        for (const auto& fr : s.filterable)
            fine = fine || pattern_matches(fr.pattern, f) || pattern_matches(f, fr.pattern);
        if (!fine)
        {
            err = api_fail("invalid_search_facets", "Invalid facet distribution: Pattern `" + f + "` is not filterable. " +
                                                        (s.filterable.empty() ? std::string("This index does not have configured filterable attributes.")
                                                                              : "Available filterable attributes patterns are: `" + filterable_list(false) + "`."));
            return false;
        }
    }
    if (req.distinct)
    {
        bool fine = false;
        for (const auto& fr : s.filterable)
            fine = fine || pattern_matches(fr.pattern, *req.distinct);
        if (!fine)
        {
            err = api_fail("invalid_search_distinct", "Index `" + uid + "`: Attribute `" + *req.distinct +
                                                          "` is not filterable and thus, cannot be used as distinct attribute. " +
                                                          (s.filterable.empty() ? std::string("This index does not have configured filterable attributes.")
                                                                                : "Available filterable attributes patterns are: `" + filterable_list(false) + "`."));
            return false;
        }
    }
    req.contains_enabled = m_features["containsFilter"];
    if (federated)
    {
        req.offset = 0;
        req.show_score = true;
        req.show_details = req.show_details;
    }
    job.t0 = now_ns();
    // searchCutoffMs (Meilisearch's 1500 ms where unset), never past --query-timeout.
    {
        const uint64_t ms = std::min<uint64_t>(s.search_cutoff_ms.value_or(1500), m_owner.get_query_timeout_ms());
        req.deadline_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                              std::chrono::steady_clock::now().time_since_epoch())
                              .count() +
                          static_cast<int64_t>(ms) * 1000000;
    }
    job.q = q;
    job.uid = uid;
    job.federated = federated;
    job.v = v;
    job.views = ix->views();
    return resolve_rules(scripted ? changed : q, uid, job, err);
}

bool search_run::finish_search(search_job& job, std::string& out, api_error& err)
{
    const jvalue& q = job.q;
    const jvalue& changed = job.changed;
    const bool scripted = job.scripted;
    const std::string& uid = job.uid;
    const bool federated = job.federated;
    search_request& req = job.req;
    search_result& res = job.res;
    const auto v = job.v;
    const int64_t t0 = job.t0;
    api_index* ix = find_index(uid);
    if (!ix)
    {
        err = api_fail("index_not_found", "Index `" + uid + "` not found.");
        return false;
    }
    ++m_owner.m_stat_searches;
    if (res.hits.empty() && res.total == 0)
    {
        if (auto it = m_fig.no_hits.find(uid); it != m_fig.no_hits.end())
            ++it->second;
        else
            m_fig.no_hits.emplace(uid, 1);
    }
    if (federated)
        return true;
    const bool retrieve_vectors = [&] {
        const jvalue* rv = value_at(q, "retrieveVectors");
        return rv && rv->k == jvalue::kind::boolean && rv->b;
    }();
    // A hit of an index following a storage is answered only where the storage said its key may be read.
    // The key is read from the stored document where one view holds the index, else from the hit as answered.
    if (m_storage_check.on)
        std::erase_if(res.hits, [&](const hit& h) {
            return !storage_keeps(uid, v && job.views.size() <= 1 ? v->doc(h.o).text : std::string_view(h.json));
        });
    out = "{\"hits\":[";
    for (size_t i = 0; i < res.hits.size(); ++i)
    {
        std::string h = with_vectors(res.hits[i].json, retrieve_vectors);
        out += (i ? "," : "") + h;
    }
    out += "],\"query\":" + jstr(req.q.value_or("")) + ",\"processingTimeMs\":" +
           std::to_string((now_ns() - t0) / 1000000);
    if (req.page || req.hits_per_page)
    {
        const uint64_t hpp = req.hits_per_page.value_or(20);
        const uint64_t page = req.page.value_or(1);
        out += ",\"hitsPerPage\":" + std::to_string(hpp) + ",\"page\":" + std::to_string(page) + ",\"totalPages\":" +
               std::to_string(hpp ? (res.total + hpp - 1) / hpp : 0) + ",\"totalHits\":" + std::to_string(res.total);
    }
    else
        out += ",\"limit\":" + std::to_string(req.limit) + ",\"offset\":" + std::to_string(req.offset) +
               ",\"estimatedTotalHits\":" + std::to_string(res.total);
    if (res.has_facets)
    {
        out += ",\"facetDistribution\":{";
        for (size_t i = 0; i < res.distribution.size(); ++i)
        {
            out += (i ? "," : "") + jstr(res.distribution[i].first) + ":{";
            for (size_t k = 0; k < res.distribution[i].second.size(); ++k)
                out += (k ? "," : "") + jstr(res.distribution[i].second[k].first) + ":" +
                       std::to_string(res.distribution[i].second[k].second);
            out += "}";
        }
        out += "},\"facetStats\":{";
        for (size_t i = 0; i < res.stats.size(); ++i)
            out += (i ? "," : "") + jstr(res.stats[i].first) + ":{\"min\":" + fmt_f64(res.stats[i].second.first) +
                   ",\"max\":" + fmt_f64(res.stats[i].second.second) + "}";
        out += "}";
    }
    // Hierarchical facets, each path prefix of a field's values counted ("a", "a > b", ...).
    if (const jvalue* hf = value_at(q, "x-socketley-hierarchicalFacets"); hf && hf->k == jvalue::kind::array)
    {
        out += ",\"x-socketley-facetHierarchy\":{";
        for (size_t i = 0; i < hf->items.size(); ++i)
        {
            out += (i ? "," : "") + jstr(hf->items[i].s) + ":{";
            const auto levels = facet_hierarchy(ix->views(), hf->items[i].s, res.candidates);
            for (size_t k = 0; k < levels.size(); ++k)
                out += (k ? "," : "") + jstr(levels[k].first) + ":" + std::to_string(levels[k].second);
            out += "}";
        }
        out += "}";
    }
    // A hybrid search whose query got no vector in time is by words alone, and says so.
    if (job.words_only)
    {
        res.semantic_hits = 0;
        res.words_only = true;
    }
    if (res.semantic_hits)
        out += ",\"semanticHitCount\":" + std::to_string(*res.semantic_hits);
    // The query's vector, as Meilisearch shows it where retrieveVectors asks for vectors.
    if (retrieve_vectors && !req.vector.empty())
    {
        out += ",\"queryVector\":[";
        for (size_t i = 0; i < req.vector.size(); ++i)
            out += (i ? "," : "") + fmt_f64(req.vector[i]);
        out += "]";
    }
    out += ",\"requestUid\":" + jstr(uuid_v7());
    // on_results is handed the answer whole and may give back another; it is kept open at its end, as callers add to it.
    if (m_script.wants_results())
    {
        std::string whole = out + "}", why;
        const auto v = m_script.results(uid, scripted ? changed : q, whole, why);
        if (v == search_lua::verdict::failed)
        {
            err = api_fail("internal", why);
            return false;
        }
        if (v == search_lua::verdict::changed)
        {
            jvalue r;
            if (!json::json_reader(whole, json::json_policy{128, true, false, false}).document(r))
            {
                err = api_fail("internal", "on_results answered a table that is not an object");
                return false;
            }
            // A table with nothing in it is encoded as an object, where the hits are a list.
            if (jvalue* h = const_cast<jvalue*>(value_at(r, "hits")); h && h->k == jvalue::kind::object && h->members.empty())
                h->k = jvalue::kind::array;
            out.clear();
            write_json(out, r);
            out.pop_back();
            if (!value_at(r, "requestUid"))
                out += std::string(out.size() > 1 ? "," : "") + "\"requestUid\":" + jstr(uuid_v7());
        }
    }
    return true;
}

bool search_run::one_search(const jvalue& q, const who& w, const std::string& uid, bool federated, std::string& out,
                            search_result& res, api_error& err, double weight, size_t query_at)
{
    (void)weight;
    (void)query_at;
    // Replayed: the search prepared and run in the first pass, taken in turn while it is the same index's.
    if (m_replay && !m_replay->collecting)
        if (m_replay->next < m_replay->jobs.size() && m_replay->jobs[m_replay->next]->uid == uid &&
            m_replay->jobs[m_replay->next]->federated == federated)
        {
            search_job& job = *m_replay->jobs[m_replay->next++];
            if (!job.ran)
            {
                err = api_fail(job.se.code, job.se.message);
                return false;
            }
            const bool ok = finish_search(job, out, err);
            res = std::move(job.res);
            return ok;
        }
    auto job = std::make_shared<search_job>();
    if (!prepare_search(q, w, uid, federated, *job, err))
        return false;
    if (m_replay && m_replay->collecting)
    {
        // Prepared only, its result given in the second pass; what this one hands back is never answered.
        m_replay->jobs.push_back(std::move(job));
        out = "{\"hits\":[]";
        res = search_result{};
        return true;
    }
    if (!run_job(*job))
    {
        err = api_fail(job->se.code, job->se.message);
        return false;
    }
    const bool ok = finish_search(*job, out, err);
    res = std::move(job->res);
    return ok;
}

bool search_run::off_loop(const request& r, std::string_view api, std::function<void()> work,
                          std::function<response()> done)
{
    if (!m_query_pool || !m_serving)
        return false;
    auto c = m_serving;
    request counted;
    counted.method = r.method;
    counted.parts = r.parts;
    const int64_t t0 = now_ns();
    auto run = std::make_shared<std::function<void()>>(std::move(work));
    m_query_pool->submit(m_query_next++, [run] { (*run)(); },
                         [this, c, counted, origin = r.origin, api = std::string(api), done = std::move(done), t0]() {
                             if (c->dead)
                                 return;
                             // `done` may go off the loop once more for the same client, which answers it then.
                             m_serving = c;
                             const response out = done();
                             m_serving.reset();
                             if (out.deferred)
                                 return;
                             count_request(counted, api, out.status, t0);
                             c->waiting = false;
                             if (c->dead)
                                 return;
                             answer(c, out, origin);
                             m_http.resume(c);
                         });
    return true;
}

search_run::response search_run::refused(const api_error& e)
{
    response out;
    out.status = e.status;
    out.body = e.json();
    return out;
}

search_run::response search_run::fetched(request& r, std::string_view api, const std::function<response()>& handler,
                                         int round)
{
    if (!m_query_pool || !m_serving)
        return handler();
    std::vector<std::function<void()>> reads;
    response first;
    {
        const cache_deferring finding;
        first = handler();
        reads = finding.take();
    }
    if (reads.empty() || first.deferred)
        return first;
    // What it read from the files is read on the pool; the third pass reads what it still lacks there and then.
    auto todo = std::make_shared<std::vector<std::function<void()>>>(std::move(reads));
    const auto fetch = [todo] {
        const cache_budget budget(cache_budget::query());
        for (const auto& read : *todo)
            read();
    };
    const auto again = [this, rq = r, api = std::string(api), handler, round]() mutable {
        return round < 2 ? fetched(rq, api, handler, round + 1) : handler();
    };
    if (!off_loop(r, api, fetch, again))
        return handler();
    response later;
    later.deferred = true;
    return later;
}

search_run::response search_run::pooled(request& r, std::string_view api, const std::function<response()>& handler)
{
    if (!m_query_pool || !m_serving || m_replay)
        return handler();
    auto st = std::make_shared<replay_state>();
    st->collecting = true;
    m_replay = st.get();
    response first = handler();
    m_replay = nullptr;
    if (first.deferred || st->jobs.empty())
        return first;
    bool disk = false;
    for (const auto& j : st->jobs)
        for (const auto& v : j->views)
            for (const auto& sg : v->segs)
                disk = disk || sg->file != nullptr;
    st->collecting = false;
    const auto run_all = [st] {
        for (const auto& j : st->jobs)
            j->ran = run_job(*j);
    };
    const auto again = [this, st, handler]() {
        m_replay = st.get();
        response out = handler();
        m_replay = nullptr;
        return out;
    };
    if (disk && off_loop(r, api, run_all, again))
    {
        response out;
        out.deferred = true;
        return out;
    }
    run_all();
    return again();
}

search_run::response search_run::r_search(request& r, who& w, const std::string& uid)
{
    response out;
    jvalue q;
    api_error err;
    if (r.method == "GET")
    {
        if (!search_from_query(r.query, q, err))
        {
            out.status = err.status;
            out.body = err.json();
            return out;
        }
    }
    else
    {
        if (!r.body.empty() && !json_type(r.content_type))
        {
            err = api_fail("invalid_content_type", "The Content-Type `" + r.content_type +
                                                       "` is invalid. Accepted values for the Content-Type header are: `application/json`");
            out.status = err.status;
            out.body = err.json();
            return out;
        }
        bool good = false;
        q = parse_json(r.body.empty() ? std::string_view("{}") : std::string_view(r.body), good);
        if (!good)
        {
            err = api_fail("malformed_payload", "The json payload provided is malformed. `expected value`.");
            out.status = err.status;
            out.body = err.json();
            return out;
        }
    }
    // An account of --idp searching an index that follows a storage holds the storage's rights: the tokens of the
    // buckets it lists first, and each hit checked as a GET of its key would be before it is answered (8.4.3).
    struct check_scope
    {
        storage_check& c;
        ~check_scope()
        {
            c.on = false;
            c.unchecked.clear();
        }
    } scope{m_storage_check};
    // An index whose source has live fields is searched once the source has sent them after a start, so the first
    // search after it reads none of the values the documents were written with (at most live_wait_ms).
    if (live_wait(r, uid))
    {
        out.deferred = true;
        return out;
    }
    if (const schema_line* sl = w.idp ? storage_line(uid) : nullptr)
    {
        m_storage_check.on = true;
        m_storage_check.storage = sl->source_runtime;
        m_storage_check.username = w.account.username;
        m_storage_check.unchecked.clear();
        if (storage_wait(r, uid, false))
        {
            out.deferred = true;
            return out;
        }
    }
    // A query whose embedder computes vectors gets its vector first, the search answered once it came.
    if (embed_queries(r, {{uid, &q}}))
    {
        out.deferred = true;
        return out;
    }
    search_result res;
    std::string body;
    const int64_t t0 = now_ns();
    // A search of an index with segments on disk runs on the query pool, which reads their pages (8.3.6), as does a
    // large one's; the loop goes on with other clients meanwhile.
    const auto on_disk = [](const api_index& ix) {
        for (const auto& v : ix.views())
            for (const auto& sg : v->segs)
                if (sg->file)
                    return true;
        return false;
    };
    if (const api_index* big = find_index(uid);
        m_query_pool && m_serving && big && !m_storage_check.on && (big->documents() >= 100000 || on_disk(*big)))
    {
        auto job = std::make_shared<search_job>();
        if (!prepare_search(q, w, uid, false, *job, err))
        {
            out.status = err.status;
            out.body = err.json();
            return out;
        }
        auto c = m_serving;
        request counted;
        counted.method = r.method;
        counted.parts = r.parts;
        m_query_pool->submit(m_query_next++, [job] {
            job->ran = run_job(*job);
        }, [this, job, c, counted, origin = r.origin, meta = r.include_metadata, qc = q, uid, t0]() mutable {
            response answer_out;
            api_error e;
            std::string text;
            if (!job->ran)
                e = api_fail(job->se.code, job->se.message);
            if (job->ran && finish_search(*job, text, e))
                answer_out = search_answer(qc, uid, meta, job->res, std::move(text), t0);
            else
            {
                answer_out.status = e.status;
                answer_out.body = e.json();
            }
            count_request(counted, "meilisearch", answer_out.status, t0);
            c->waiting = false;
            if (c->dead)
                return;
            answer(c, answer_out, origin);
            m_http.resume(c);
        });
        out.deferred = true;
        return out;
    }
    if (!one_search(q, w, uid, false, body, res, err))
    {
        out.status = err.status;
        out.body = err.json();
        return out;
    }
    // Hits the storage was not asked about yet were left out: asked now, and the search run again with the answer.
    if (storage_wait(r, uid, true))
    {
        out.deferred = true;
        return out;
    }
    return search_answer(q, uid, r.include_metadata, res, std::move(body), t0);
}

search_run::response search_run::search_answer(const jvalue& q, const std::string& uid, bool include_metadata,
                                               const search_result& res, std::string body, int64_t t0)
{
    response out;
    // A search the cutoff ended early says so beside its answer, which keeps Meilisearch's shape.
    if (res.cut)
        out.extra += "X-Socketley-Cutoff: true\r\n";
    if (res.words_only)
        out.extra += "X-Socketley-Semantic: unavailable\r\n";
    if (include_metadata)
    {
        api_index* ix = find_index(uid);
        const auto pk = ix ? ix->current()->primary_key : std::nullopt;
        body += ",\"metadata\":{\"query\":" + jstr([&] {
            const jvalue* qq = value_at(q, "q");
            return qq && qq->k == jvalue::kind::string ? qq->s : std::string();
        }()) + ",\"queryUid\":" + jstr(uuid_v7()) + ",\"indexUid\":" + jstr(uid) +
                ",\"primaryKey\":" + (pk ? jstr(*pk) : std::string("null")) +
                (res.rule_outcomes.empty() ? std::string() : ",\"inlineRuleConditionOutcomes\":" + res.rule_outcomes) + "}";
    }
    if (const jvalue* pd = value_at(q, "showPerformanceDetails"); pd && ((pd->k == jvalue::kind::boolean && pd->b) || pd->s == "true"))
        body += ",\"performanceDetails\":{\"search\":\"" + std::to_string((now_ns() - t0) / 1000) + "µs\"}";
    out.body = body + "}";
    return out;
}

search_run::response search_run::r_multi_search(request& r, who& w)
{
    response out;
    const int64_t t0 = now_ns();
    // Meili-Include-Metadata: each query's metadata as a single search shows its own.
    const auto metadata_of = [&](const std::string& uid, const jvalue& q, const std::string& outcomes = {}) {
        api_index* ix = find_index(uid);
        const auto pk = ix ? ix->current()->primary_key : std::nullopt;
        const jvalue* qq = value_at(q, "q");
        return "{\"query\":" + jstr(qq && qq->k == jvalue::kind::string ? qq->s : std::string()) + ",\"queryUid\":" +
               jstr(uuid_v7()) + ",\"indexUid\":" + jstr(uid) + ",\"primaryKey\":" + (pk ? jstr(*pk) : std::string("null")) +
               (outcomes.empty() ? std::string() : ",\"inlineRuleConditionOutcomes\":" + outcomes) + "}";
    };
    const auto fail = [&](const api_error& e) {
        out.status = e.status;
        out.body = e.json();
        return out;
    };
    bool good = false;
    jvalue body = parse_json(r.body, good);
    if (!good || body.k != jvalue::kind::object)
        return fail(api_fail("bad_request", "Invalid value type: expected an object"));
    const jvalue* queries = value_at(body, "queries");
    if (!queries || queries->k != jvalue::kind::array)
        return fail(api_fail("missing_multi_search_queries", "Missing field `queries`"));
    // Queries whose embedder computes vectors get them first, the request answered once they came.
    {
        std::vector<std::pair<std::string, jvalue*>> wanting;
        for (auto& [name, x] : body.members)
            if (name == "queries")
                for (jvalue& q : x.items)
                    if (const jvalue* u = value_at(q, "indexUid"); u && u->k == jvalue::kind::string)
                        wanting.emplace_back(u->s, &q);
        if (embed_queries(r, std::move(wanting)))
        {
            out.deferred = true;
            return out;
        }
    }
    const jvalue* federation = value_at(body, "federation");
    const bool federated = federation && federation->k == jvalue::kind::object;
    const std::string request_uid = uuid_v7();
    if (!federated)
    {
        std::string results = "{\"results\":[";
        for (size_t i = 0; i < queries->items.size(); ++i)
        {
            const jvalue& q = queries->items[i];
            const std::string where = "Inside `.queries[" + std::to_string(i) + "]`: ";
            const jvalue* uid = value_at(q, "indexUid");
            if (!uid || uid->k != jvalue::kind::string)
                return fail(api_fail("missing_index_uid", "Missing field `indexUid` inside `.queries[" + std::to_string(i) + "]`"));
            if (value_at(q, "federationOptions"))
                return fail(api_fail("invalid_multi_search_federation_options",
                                     where + "Using `federationOptions` is not allowed in a non-federated search.\n - Hint: "
                                             "remove `federationOptions` from the query or add `federation` to the request."));
            if (auto e = may_index(w, uid->s, true))
                return fail(api_fail(e->code, where + e->message));
            jvalue rest = q;
            rest.members.erase(std::remove_if(rest.members.begin(), rest.members.end(),
                                              [](const auto& m) { return m.first == "indexUid"; }),
                               rest.members.end());
            search_result res;
            std::string one;
            api_error err;
            if (!one_search(rest, w, uid->s, false, one, res, err))
            {
                err.message = where + err.message;
                if (err.code == "index_not_found")
                    err.status = 400;
                return fail(err);
            }
            // The index first, then the result as a single search gives it, with the request's one uid.
            const size_t ru = one.rfind(",\"requestUid\":");
            one = one.substr(0, ru) + ",\"requestUid\":" + jstr(request_uid);
            if (const jvalue* pd = value_at(q, "showPerformanceDetails"); pd && pd->k == jvalue::kind::boolean && pd->b)
                one += ",\"performanceDetails\":{\"search\":\"" + std::to_string((now_ns() - t0) / 1000) + "µs\"}";
            if (r.include_metadata)
                one += ",\"metadata\":" + metadata_of(uid->s, q, res.rule_outcomes);
            results += (i ? "," : "") + std::string("{\"indexUid\":") + jstr(uid->s) + "," + one.substr(1) + "}";
        }
        out.body = results + "]}";
        return out;
    }
    // Federated: one list, merged by weighted score, ties to the earlier query.
    size_t offset = 0, limit = 20;
    if (const jvalue* o = value_at(*federation, "offset"))
        std::from_chars(o->s.data(), o->s.data() + o->s.size(), offset);
    if (const jvalue* l = value_at(*federation, "limit"))
        std::from_chars(l->s.data(), l->s.data() + l->s.size(), limit);
    struct merged
    {
        double score;
        size_t query;
        size_t order;
        std::string json;
        std::vector<merge_value> values;
    };
    const auto values_of = [](const hit& h, double weight) { return merge_values(h, weight); };
    const auto better = [](const merged& a, const merged& b) {
        return compare_merge_values(a.values, a.score, b.values, b.score);
    };
    std::vector<merged> all;
    uint64_t total = 0;
    std::map<std::string, std::set<ordinal>> seen_per_index;
    // The facets each index is asked for, counted over its first query, and what they came to.
    std::map<std::string, std::vector<std::string>> facets_by_index;
    if (const jvalue* fbi = value_at(*federation, "facetsByIndex"); fbi && fbi->k == jvalue::kind::object)
        for (const auto& [name, list] : fbi->members)
        {
            auto& slot = facets_by_index[name];
            for (const auto& f : list.items)
                slot.push_back(f.s);
        }
    std::map<std::string, search_result> facet_results;
    for (size_t i = 0; i < queries->items.size(); ++i)
    {
        const jvalue& q = queries->items[i];
        const std::string where = "Inside `.queries[" + std::to_string(i) + "]`: ";
        const jvalue* uid = value_at(q, "indexUid");
        if (!uid || uid->k != jvalue::kind::string)
            return fail(api_fail("missing_index_uid", "Missing field `indexUid` inside `.queries[" + std::to_string(i) + "]`"));
        for (const char* pf : {"offset", "limit", "page", "hitsPerPage"})
            if (value_at(q, pf))
                return fail(api_fail("invalid_multi_search_query_pagination",
                                     where + "Using pagination options is not allowed in federated queries.\n - Hint: remove `" +
                                         pf + "` from the query or remove `federation` from the request\n - Hint: pass "
                                              "`federation.limit` and `federation.offset` for pagination in federated search"));
        if (const jvalue* f = value_at(q, "facets"); f && f->k == jvalue::kind::array && !f->items.empty())
            return fail(api_fail("invalid_multi_search_query_facets",
                                 where + "Using facet options is not allowed in federated queries.\n - Hint: remove `facets` "
                                         "from the query or remove `federation` from the request\n - Hint: pass "
                                         "`federation.facetsByIndex." + uid->s + ": [\"c\"]` for facets in federated search"));
        if (auto e = may_index(w, uid->s, true))
            return fail(api_fail(e->code, where + e->message));
        double weight = 1.0;
        if (const jvalue* fo = value_at(q, "federationOptions"))
            if (const jvalue* wt = value_at(*fo, "weight"))
            {
                std::from_chars(wt->s.data(), wt->s.data() + wt->s.size(), weight);
                if (weight < 0)
                    return fail(api_fail("invalid_multi_search_weight", where + "Invalid value at `.federationOptions.weight`: the value of `weight` is invalid, expected a positive float (>= 0.0)."));
            }
        jvalue rest = q;
        rest.members.erase(std::remove_if(rest.members.begin(), rest.members.end(), [](const auto& m) {
                               return m.first == "indexUid" || m.first == "federationOptions";
                           }),
                           rest.members.end());
        jvalue lim;
        lim.k = jvalue::kind::number;
        lim.s = std::to_string(offset + limit);
        rest.members.emplace_back("limit", lim);
        const bool facet_here = facets_by_index.count(uid->s) && !facet_results.count(uid->s);
        if (facet_here)
        {
            jvalue fl;
            fl.k = jvalue::kind::array;
            for (const auto& f : facets_by_index[uid->s])
            {
                jvalue x;
                x.k = jvalue::kind::string;
                x.s = f;
                fl.items.push_back(x);
            }
            rest.members.emplace_back("facets", fl);
        }
        search_result res;
        std::string unused;
        api_error err;
        if (!one_search(rest, w, uid->s, true, unused, res, err))
        {
            err.message = where + err.message;
            if (err.code == "index_not_found")
                err.status = 400;
            return fail(err);
        }
        if (facet_here)
            facet_results[uid->s] = res;
        auto& seen = seen_per_index[uid->s];
        total += (res.candidates - [&] {
                     std::vector<uint32_t> v(seen.begin(), seen.end());
                     return bitmap::from_sorted(v);
                 }()).size();
        res.candidates.each([&](uint32_t o) {
            seen.insert(o);
            return true;
        });
        const jvalue* rv = value_at(q, "retrieveVectors");
        const bool vectors = rv && rv->k == jvalue::kind::boolean && rv->b;
        for (size_t k = 0; k < res.hits.size(); ++k)
        {
            // A hit's _vectors only where its query asked for them, as a search of one index shows them.
            std::string h = with_vectors(res.hits[k].json, vectors);
            // The score this hit was asked for is only shown where the query asked for it.
            const jvalue* show = value_at(q, "showRankingScore");
            if (!(show && show->b))
            {
                const size_t at = h.rfind(",\"_rankingScore\":");
                if (at != std::string::npos)
                {
                    size_t end = at + 17;
                    while (end < h.size() && h[end] != ',' && h[end] != '}')
                        ++end;
                    h.erase(at, end - at);
                }
                else if ((h.rfind("{\"_rankingScore\":", 0) == 0))
                {
                    size_t end = 17;
                    while (end < h.size() && h[end] != ',' && h[end] != '}')
                        ++end;
                    h.erase(1, end - 1 + (end < h.size() && h[end] == ',' ? 1 : 0));
                }
            }
            const double ws = res.hits[k].score * weight;
            h.insert(h.size() - 1, std::string(h.size() > 2 ? "," : "") + "\"_federation\":{\"indexUid\":" + jstr(uid->s) +
                                       ",\"queriesPosition\":" + std::to_string(i) + ",\"weightedRankingScore\":" + fmt_f64(ws) + "}");
            all.push_back({ws, i, k, h, values_of(res.hits[k], weight)});
        }
    }
    std::stable_sort(all.begin(), all.end(), [&](const merged& a, const merged& b) {
        const int c = better(a, b);
        if (c != 0)
            return c > 0;
        return a.query < b.query;
    });
    std::string body2 = "{\"hits\":[";
    for (size_t i = offset; i < all.size() && i < offset + limit; ++i)
        body2 += (i > offset ? "," : "") + all[i].json;
    const auto distribution_json = [](const search_result& res) {
        std::string o = "{";
        for (size_t i = 0; i < res.distribution.size(); ++i)
        {
            o += (i ? "," : "") + jstr(res.distribution[i].first) + ":{";
            for (size_t k = 0; k < res.distribution[i].second.size(); ++k)
                o += (k ? "," : "") + jstr(res.distribution[i].second[k].first) + ":" + std::to_string(res.distribution[i].second[k].second);
            o += "}";
        }
        return o + "}";
    };
    const auto stats_of = [](const search_result& res) {
        std::string o = "{";
        for (size_t i = 0; i < res.stats.size(); ++i)
            o += (i ? "," : "") + jstr(res.stats[i].first) + ":{\"min\":" + fmt_f64(res.stats[i].second.first) +
                 ",\"max\":" + fmt_f64(res.stats[i].second.second) + "}";
        return o + "}";
    };
    std::string facets;
    if (!facets_by_index.empty())
    {
        if (const jvalue* merge = value_at(*federation, "mergeFacets"); merge && merge->k == jvalue::kind::object)
        {
            // Counts summed by the value as written, stats the least and greatest of each index's.
            std::map<std::string, std::map<std::string, uint64_t>> dist;
            std::map<std::string, std::pair<double, double>> st;
            for (const auto& [uid, res] : facet_results)
            {
                for (const auto& [field, values] : res.distribution)
                    for (const auto& [value, n] : values)
                        dist[field][value] += n;
                for (const auto& [field, mm] : res.stats)
                {
                    auto [it, made] = st.try_emplace(field, mm);
                    if (!made)
                        it->second = {std::min(it->second.first, mm.first), std::max(it->second.second, mm.second)};
                }
            }
            facets = ",\"facetDistribution\":{";
            bool first = true;
            for (const auto& [field, values] : dist)
            {
                facets += (first ? "" : ",") + jstr(field) + ":{";
                first = false;
                bool f2 = true;
                for (const auto& [value, n] : values)
                {
                    facets += (f2 ? "" : ",") + jstr(value) + ":" + std::to_string(n);
                    f2 = false;
                }
                facets += "}";
            }
            facets += "},\"facetStats\":{";
            first = true;
            for (const auto& [field, mm] : st)
            {
                facets += (first ? "" : ",") + jstr(field) + ":{\"min\":" + fmt_f64(mm.first) + ",\"max\":" + fmt_f64(mm.second) + "}";
                first = false;
            }
            facets += "}";
        }
        else
        {
            facets = ",\"facetsByIndex\":{";
            bool first = true;
            for (const auto& [uid, res] : facet_results)
            {
                facets += (first ? "" : ",") + jstr(uid) + ":{\"distribution\":" + distribution_json(res) +
                          ",\"stats\":" + stats_of(res) + "}";
                first = false;
            }
            facets += "}";
        }
    }
    out.body = body2 + "],\"processingTimeMs\":" + std::to_string((now_ns() - t0) / 1000000) + ",\"limit\":" +
               std::to_string(limit) + ",\"offset\":" + std::to_string(offset) + ",\"estimatedTotalHits\":" +
               std::to_string(total) + facets + ",\"requestUid\":" + jstr(request_uid);
    if (const jvalue* pd = value_at(*federation, "showPerformanceDetails"); pd && pd->k == jvalue::kind::boolean && pd->b)
        out.body += ",\"performanceDetails\":{\"federated search\":\"" + std::to_string((now_ns() - t0) / 1000) + "µs\"}";
    // A federated search's metadata: one per query, in the queries' order.
    if (r.include_metadata && queries && queries->k == jvalue::kind::array)
    {
        out.body += ",\"metadata\":[";
        for (size_t i = 0; i < queries->items.size(); ++i)
        {
            const jvalue* u = value_at(queries->items[i], "indexUid");
            out.body += (i ? "," : "") + metadata_of(u && u->k == jvalue::kind::string ? u->s : std::string(), queries->items[i]);
        }
        out.body += "]";
    }
    out.body += "}";
    return out;
}

search_run::response search_run::r_similar(request& r, who& w, const std::string& uid)
{
    const auto fail = [](const api_error& e) { return refused(e); };
    const auto ok = [](std::string body) {
        response x;
        x.body = std::move(body);
        return x;
    };
    jvalue body;
    if (r.method == "POST")
    {
        bool good = false;
        body = parse_json(r.body.empty() ? std::string_view("{}") : std::string_view(r.body), good);
        if (!good || body.k != jvalue::kind::object)
            return fail(api_fail("bad_request", "Invalid value type: expected an object"));
    }
    else
    {
        // GET: its parameters as strings, numbers where they are.
        body.k = jvalue::kind::object;
        for (size_t at = 0; at < r.query.size();)
        {
            const size_t amp = std::min(r.query.find('&', at), r.query.size());
            const std::string pair = r.query.substr(at, amp - at);
            at = amp + 1;
            const size_t eq = pair.find('=');
            if (eq == std::string::npos)
                continue;
            jvalue x;
            x.s = url_decode(pair.substr(eq + 1));
            const std::string key = url_decode(pair.substr(0, eq));
            const bool digits = !x.s.empty() && x.s.find_first_not_of("0123456789") == std::string::npos;
            x.k = digits && key != "id" ? jvalue::kind::number
                : (x.s == "true" || x.s == "false") ? jvalue::kind::boolean
                                                    : jvalue::kind::string;
            x.b = x.s == "true";
            body.members.emplace_back(key, std::move(x));
        }
    }
    api_index* ix = find_index(uid);
    if (!ix)
        return fail(api_fail("index_not_found", "Index `" + uid + "` not found."));
    const jvalue* id = value_at(body, "id");
    const jvalue* emb = value_at(body, "embedder");
    if (!id || (id->k != jvalue::kind::string && id->k != jvalue::kind::number))
        return fail(api_fail("invalid_similar_id", "Missing field `id`"));
    if (!emb || emb->k != jvalue::kind::string)
        return fail(api_fail("invalid_similar_embedder", "Missing field `embedder`"));
    {
        bool known = false;
        for (const embedder_role& e : ix->current()->settings->roles.embedders)
            known = known || e.name == emb->s;
        if (!known)
            return fail(api_fail("invalid_similar_embedder", "Cannot find embedder with name `" + emb->s + "`."));
    }
    const auto v = ix->view_of_key(id->s);
    const auto o = v->find_key(id->s);
    // A document the asker's `_acl` tokens do not open is not there to be like, as a read does not find it.
    if (!o || !sees(w, *v, *o))
        return fail(api_fail("not_found_similar_id", "Document `" + id->s + "` not found."));
    const std::vector<float> vec = v->vector_of(*o, emb->s);
    if (vec.empty())
        return fail(api_fail("invalid_similar_id", "Document `" + id->s + "` has no vector of the embedder `" +
                                                       emb->s + "`."));
    size_t offset = 0, limit = 20;
    if (const jvalue* x = value_at(body, "offset"))
        std::from_chars(x->s.data(), x->s.data() + x->s.size(), offset);
    if (const jvalue* x = value_at(body, "limit"))
        std::from_chars(x->s.data(), x->s.data() + x->s.size(), limit);
    // The search asked for one more, the document itself dropped from what comes back.
    jvalue q;
    q.k = jvalue::kind::object;
    for (const char* keep : {"filter", "showRankingScore", "showRankingScoreDetails", "retrieveVectors",
                             "attributesToRetrieve", "rankingScoreThreshold"})
        if (const jvalue* x = value_at(body, keep))
            q.members.emplace_back(keep, *x);
    const auto num = [](size_t n) {
        jvalue j;
        j.k = jvalue::kind::number;
        j.s = std::to_string(n);
        return j;
    };
    q.members.emplace_back("offset", num(0));
    // More than the page, so neighbours as near as one another are all there to be put in the documents' order.
    q.members.emplace_back("limit", num(std::max<size_t>(offset + limit + 1, 64)));
    jvalue vj;
    vj.k = jvalue::kind::array;
    for (const float f : vec)
        vj.items.push_back(num(0)), vj.items.back().s = std::to_string(f);
    q.members.emplace_back("vector", vj);
    jvalue hy;
    hy.k = jvalue::kind::object;
    jvalue en;
    en.k = jvalue::kind::string;
    en.s = emb->s;
    hy.members.emplace_back("embedder", en);
    hy.members.emplace_back("semanticRatio", num(1));
    q.members.emplace_back("hybrid", hy);
    search_result res;
    std::string ignored;
    api_error err;
    const int64_t t0 = now_ns();
    if (!one_search(q, w, uid, false, ignored, res, err))
        return fail(err);
    const jvalue* rv = value_at(body, "retrieveVectors");
    const bool vectors = rv && ((rv->k == jvalue::kind::boolean && rv->b) || rv->s == "true");
    // As Meilisearch answers: the nearest first, those as near the first written; none under rankingScoreThreshold.
    std::stable_sort(res.hits.begin(), res.hits.end(), [](const hit& a, const hit& b) {
        return a.score != b.score ? a.score > b.score : a.o < b.o;
    });
    double threshold = -1;
    if (const jvalue* t = value_at(body, "rankingScoreThreshold"); t && t->k == jvalue::kind::number)
        threshold = std::strtod(t->s.c_str(), nullptr);
    std::string hits;
    size_t taken = 0, skipped = 0;
    const auto pk = ix->current()->primary_key;
    for (const auto& h : res.hits)
    {
        if (h.score < threshold)
            continue;
        // The document itself, by its key: an ordinal names a document only within its partition.
        jvalue d;
        if (pk && json::json_reader(h.json, json::json_policy{128, true, false, false}).document(d))
            if (const jvalue* k = value_at(d, *pk); k && key_text(*k) == id->s)
                continue;
        if (skipped < offset)
        {
            ++skipped;
            continue;
        }
        if (taken == limit)
            break;
        hits += (taken++ ? "," : "") + with_vectors(h.json, vectors);
    }
    // showPerformanceDetails: the time the search for neighbours took, as a search shows its own.
    const jvalue* pd = value_at(body, "showPerformanceDetails");
    const std::string perf = pd && ((pd->k == jvalue::kind::boolean && pd->b) || pd->s == "true")
                                 ? ",\"performanceDetails\":{\"similar\":\"" + std::to_string((now_ns() - t0) / 1000) + "µs\"}"
                                 : std::string();
    return ok("{\"hits\":[" + hits + "],\"id\":" + jstr(id->s) + ",\"processingTimeMs\":" +
              std::to_string((now_ns() - t0) / 1000000) + ",\"limit\":" + std::to_string(limit) +
              ",\"offset\":" + std::to_string(offset) + ",\"estimatedTotalHits\":" +
              std::to_string(res.total ? res.total - 1 : 0) + perf + "}");
}

search_run::response search_run::r_facet_search(request& r, who& w, const std::string& uid)
{
    response out;
    const auto fail = [&](const api_error& e) {
        out.status = e.status;
        out.body = e.json();
        return out;
    };
    bool good = false;
    const jvalue body = parse_json(r.body.empty() ? std::string_view("{}") : std::string_view(r.body), good);
    if (!good || body.k != jvalue::kind::object)
        return fail(api_fail("bad_request", "Invalid value type: expected an object"));
    const jvalue* name = value_at(body, "facetName");
    if (!name)
        return fail(api_fail("missing_facet_search_facet_name", "Missing field `facetName`"));
    api_index* ix = find_index(uid);
    if (!ix)
        return fail(api_fail("index_not_found", "Index `" + uid + "` not found."));
    const auto v = ix->current();
    if (!v->settings->facet_search)
        return fail(api_fail("facet_search_disabled", "The facet search is disabled for this index"));
    bool fine = false;
    for (const auto& f : v->settings->filterable)
        fine = fine || (pattern_matches(f.pattern, name->s) && f.facet_search);
    if (!fine)
    {
        std::string list;
        for (const auto& f : v->settings->filterable)
            list += (list.empty() ? "" : ", ") + f.pattern;
        return fail(api_fail("invalid_facet_search_facet_name",
                             "Attribute `" + name->s + "` is not facet-searchable. Available facet-searchable attributes "
                                                       "patterns are: `" + list + "`. To make it facet-searchable add it to "
                                                       "the `filterableAttributes` index settings."));
    }
    jvalue q = body;
    q.members.erase(std::remove_if(q.members.begin(), q.members.end(), [](const auto& m) {
                        return m.first == "facetName" || m.first == "facetQuery" || m.first == "exhaustiveFacetCount";
                    }),
                    q.members.end());
    search_result res;
    std::string unused;
    api_error err;
    const int64_t t0 = now_ns();
    if (!one_search(q, w, uid, true, unused, res, err))
        return fail(err);
    const jvalue* fq = value_at(body, "facetQuery");
    const auto hits = facet_values_matching(ix->views(), name->s, fq && fq->k == jvalue::kind::string ? fq->s : std::string(),
                                            res.candidates, v->settings->max_values_per_facet);
    std::string o = "{\"facetHits\":[";
    for (size_t i = 0; i < hits.size(); ++i)
        o += (i ? "," : "") + std::string("{\"value\":") + jstr(hits[i].first) + ",\"count\":" + std::to_string(hits[i].second) + "}";
    o += "],\"facetQuery\":" + (fq && fq->k == jvalue::kind::string ? jstr(fq->s) : std::string("null")) +
         ",\"processingTimeMs\":" + std::to_string((now_ns() - t0) / 1000000) + "}";
    out.body = o;
    return out;
}

search_run::response search_run::r_settings(request& r, who& w, const std::string& uid)
{
    (void)w;
    response out;
    const auto fail = [&](const api_error& e) {
        out.status = e.status;
        out.body = e.json();
        return out;
    };
    const auto& p = r.parts;
    std::string key;
    if (p.size() == 4 && p[3] == "foreign-keys")
    {
        if (!m_features["foreignKeys"])
            return fail(api_fail("feature_not_enabled", "setting `foreignKeys` in the index settings requires enabling the "
                                                        "`foreign_keys` experimental feature. See "
                                                        "https://github.com/orgs/meilisearch/discussions/873"));
        api_index* ix = find_index(uid);
        if (r.method == "GET")
        {
            if (!ix)
                return fail(api_fail("index_not_found", "Index `" + uid + "` not found."));
            out.body = ix->foreign_keys;
            return out;
        }
        task t;
        t.type = "settingsUpdate";
        t.index_uid = uid;
        const bool reset = r.method == "DELETE" || r.body.find_first_not_of(" \t\r\n") == std::string::npos ||
                           r.body.compare(r.body.find_first_not_of(" \t\r\n"), 4, "null") == 0;
        t.body = "foreignKeys\n" + (reset ? std::string("[]") : r.body);
        t.details = "{\"foreignKeys\":" + (r.method == "DELETE" ? std::string("null") : r.body) + "}";
        return enqueue(std::move(t));
    }
    if (p.size() == 4)
    {
        for (const auto& [name, path] : setting_names())
            if (path == p[3])
                key = name;
        if (key.empty())
        {
            out.status = 404;
            return out;
        }
    }
    else if (p.size() != 3)
    {
        out.status = 404;
        return out;
    }
    const std::string& m = r.method;
    const bool patch_only = key.empty() || setting_takes_patch(key);
    if (m != "GET" && m != "DELETE" && !(m == "PATCH" && patch_only) && !(m == "PUT" && !key.empty() && !patch_only))
    {
        out.status = 405;
        out.extra = std::string("Allow: GET, ") + (patch_only ? "PATCH" : "PUT") + ", DELETE\r\n";
        return out;
    }
    if (!index_uid_valid(uid))
        return fail(api_fail("invalid_index_uid", "`" + uid + "` is not a valid index uid."));
    api_index* ix = find_index(uid);
    if (m == "GET")
    {
        if (!ix)
            return fail(api_fail("index_not_found", "Index `" + uid + "` not found."));
        jvalue s;
        json::json_reader(shown_settings(ix->settings_json), json::json_policy{64, true, false, false}).document(s);
        // A setting the index's kept settings predate stands at its default.
        for (auto& [name, value] : default_settings().members)
            if (!value_at(s, name))
                s.members.emplace_back(name, std::move(value));
        if (key.empty())
        {
            // The chat setting is shown with its experimental feature on, as Meilisearch shows it.
            if (!m_features["chatCompletions"])
                std::erase_if(s.members, [](const auto& x) { return x.first == "chat"; });
            write_json(out.body, s);
            // With its flag on, the experimental foreign keys stand after the sortable attributes, as Meilisearch puts them.
            if (m_features["foreignKeys"])
                if (const size_t at = out.body.find(",\"rankingRules\":"); at != std::string::npos)
                    out.body.insert(at, ",\"foreignKeys\":" + ix->foreign_keys);
            return out;
        }
        write_json(out.body, *value_at(s, key));
        return out;
    }
    // A write is checked now against the defaults, applied by its task.
    jvalue patch;
    if (m == "DELETE")
    {
        if (key.empty())
        {
            patch.k = jvalue::kind::object;
            for (const auto& [name, path] : setting_names())
                patch.members.emplace_back(name, jvalue{});
        }
    }
    else
    {
        if (!json_type(r.content_type))
            return fail(api_fail("invalid_content_type", "The Content-Type `" + r.content_type +
                                                             "` is invalid. Accepted values for the Content-Type header are: `application/json`"));
        bool good = false;
        patch = parse_json(r.body, good);
        if (r.body.empty())
            return fail(api_fail("missing_payload", "A json payload is missing."));
        if (!good)
            return fail(api_fail("malformed_payload", "The json payload provided is malformed. `expected value`."));
    }
    if (m == "PATCH" && !m_features["chatCompletions"] &&
        (key == "chat" || (key.empty() && patch.k == jvalue::kind::object && value_at(patch, "chat"))))
        return fail(api_fail("feature_not_enabled", "setting `chat` in the index settings requires enabling the `chat "
                                                    "completions` experimental feature. See "
                                                    "https://github.com/orgs/meilisearch/discussions/835"));
    // Composite embedders and fragments wait for their experimental features, as Meilisearch's settings route asks.
    if (m == "PATCH" || m == "PUT")
    {
        const jvalue* em = key == "embedders" ? &patch : key.empty() && patch.k == jvalue::kind::object ? value_at(patch, "embedders")
                                                                                                         : nullptr;
        if (em && em->k == jvalue::kind::object)
            for (const auto& [name, e] : em->members)
            {
                if (e.k != jvalue::kind::object)
                    continue;
                const jvalue* src = value_at(e, "source");
                const char* what = nullptr;
                bool multimodal = false;
                if (src && src->k == jvalue::kind::string && src->s == "composite")
                    what = "using `\"composite\"` as source";
                else if (value_at(e, "searchEmbedder"))
                    what = "setting `searchEmbedder`";
                else if (value_at(e, "indexingEmbedder"))
                    what = "setting `indexingEmbedder`";
                else if (value_at(e, "indexingFragments"))
                    what = "setting `indexingFragments`", multimodal = true;
                else if (value_at(e, "searchFragments"))
                    what = "setting `searchFragments`", multimodal = true;
                if (what && !m_features[multimodal ? "multimodal" : "compositeEmbedders"])
                    return fail(api_fail("feature_not_enabled",
                                         std::string(what) + " requires enabling the `" +
                                             (multimodal ? "multimodal" : "composite embedders") +
                                             "` experimental feature. See https://github.com/orgs/meilisearch/discussions/" +
                                             (multimodal ? "846" : "816")));
            }
    }
    if (key.empty() && patch.k == jvalue::kind::object)
        for (auto it = patch.members.begin(); it != patch.members.end(); ++it)
            if (it->first == "foreignKeys")
            {
                if (!m_features["foreignKeys"])
                    return fail(api_fail("feature_not_enabled", "setting `foreignKeys` in the index settings requires "
                                                                "enabling the `foreign_keys` experimental feature. See "
                                                                "https://github.com/orgs/meilisearch/discussions/873"));
                if (ix)
                {
                    ix->foreign_keys.clear();
                    if (it->second.k == jvalue::kind::null)
                        ix->foreign_keys = "[]";
                    else
                        write_json(ix->foreign_keys, it->second);
                }
                patch.members.erase(it);
                break;
            }
    // Checked against the settings the patch will be merged into, so a patch of one embedder's field is checked with
    // the rest of that embedder.
    jvalue check = default_settings();
    if (ix)
    {
        jvalue now;
        if (json::json_reader(ix->settings_json, json::json_policy{64, true, false, false}).document(now))
            check = std::move(now);
    }
    api_error err;
    if (!merge_settings(check, patch, key, err))
        return fail(err);
    task t;
    t.type = "settingsUpdate";
    t.index_uid = uid;
    t.body = key + "\n";
    write_json(t.body, patch);
    // The details: the keys sent, in Meilisearch's order, as sent, an embedder's apiKey redacted.
    jvalue shown = patch;
    if (key == "embedders")
        redact_embedder_keys(shown);
    else
        for (auto& [name, x] : shown.members)
            if (name == "embedders")
                redact_embedder_keys(x);
    std::string d = "{";
    if (key.empty())
    {
        for (const auto& [name, path] : setting_names())
            if (const jvalue* x = value_at(shown, name))
            {
                std::string text;
                if (m == "DELETE" && (name == "displayedAttributes" || name == "searchableAttributes"))
                    text = "[\"*\"]";
                else if (name == "sortableAttributes" && x->k == jvalue::kind::array)
                {
                    std::vector<std::string> v;
                    for (const auto& i : x->items)
                        v.push_back(i.s);
                    std::sort(v.begin(), v.end());
                    text = "[";
                    for (size_t i = 0; i < v.size(); ++i)
                        text += (i ? "," : "") + jstr(v[i]);
                    text += "]";
                }
                else
                    write_json(text, *x);
                d += std::string(d.size() > 1 ? "," : "") + jstr(name) + ":" + text;
            }
    }
    else
    {
        std::string text;
        write_json(text, shown);
        d += jstr(key) + ":" + text;
    }
    t.details = d + "}";
    return enqueue(std::move(t));
}

search_run::response search_run::r_tasks(request& r, who& w)
{
    response out;
    task_filter f;
    api_error err;
    if (!read_task_filter(query_object(r.query), true, f, err, false))
    {
        out.status = err.status;
        out.body = err.json();
        return out;
    }
    std::vector<const task*> list;
    for (const auto& t : m_tasks)
        if (task_matches(*t, f) && (w.master || t->index_uid.empty() || !may_index(w, t->index_uid, false)))
            list.push_back(t.get());
    if (!f.reverse)
        std::reverse(list.begin(), list.end());
    std::vector<const task*> page;
    for (const task* t : list)
    {
        if (f.from && (f.reverse ? t->uid < *f.from : t->uid > *f.from))
            continue;
        page.push_back(t);
    }
    std::string body = "{\"results\":[";
    size_t n = 0;
    for (; n < page.size() && n < f.limit; ++n)
        body += (n ? "," : "") + task_json(*page[n]);
    out.body = body + "],\"total\":" + std::to_string(list.size()) + ",\"limit\":" + std::to_string(f.limit) +
               ",\"from\":" + (n ? std::to_string(page[0]->uid) : std::string("null")) + ",\"next\":" +
               (page.size() > n ? std::to_string(page[n]->uid) : std::string("null")) + "}";
    return out;
}

search_run::response search_run::r_batches(request& r, who& w)
{
    (void)w;
    response out;
    // As Meilisearch's stats of a batch that wrote documents: the write channel's figures and each store's size after,
    // its change beside it ("1.2 MiB (+12 KiB)").
    const auto writing = [](const batch_record& b) -> std::string {
        if (!b.documents)
            return {};
        const auto human = [](uint64_t n) {
            std::string t = size_text(n, true);
            return t.size() >= 2 ? t.substr(1, t.size() - 2) : t;
        };
        const uint64_t diff = b.bytes_after > b.bytes_before ? b.bytes_after - b.bytes_before : b.bytes_before - b.bytes_after;
        std::string sizes;
        if (b.finished_ns && diff)
            sizes = "\"documents\":" + jstr(human(b.bytes_after) + " (" + (b.bytes_after > b.bytes_before ? "+" : "-") +
                                              human(diff) + ")");
        return ",\"writeChannelCongestion\":{\"attempts\":" + std::to_string(b.sent) +
               ",\"blocking_attempts\":0,\"blocking_ratio\":0.0},\"internalDatabaseSizes\":{" + sizes + "}";
    };
    const auto batch_json = [&](const batch_record& b) {
        std::map<std::string, uint64_t> statuses, types, indexes;
        for (const uint64_t t : b.tasks)
            if (const auto it = m_task_by_uid.find(t); it != m_task_by_uid.end())
            {
                ++statuses[it->second->status];
                ++types[it->second->type];
                if (!it->second->index_uid.empty())
                    ++indexes[it->second->index_uid];
            }
        const auto obj = [](const std::map<std::string, uint64_t>& m) {
            std::string s = "{";
            for (const auto& [k, v] : m)
                s += (s.size() > 1 ? "," : "") + jstr(k) + ":" + std::to_string(v);
            return s + "}";
        };
        return "{\"uid\":" + std::to_string(b.uid) + ",\"progress\":null,\"details\":" +
               (b.details.empty() ? std::string("{}") : b.details) + ",\"stats\":{\"totalNbTasks\":" +
               std::to_string(b.tasks.size()) + ",\"status\":" + obj(statuses) + ",\"types\":" + obj(types) +
               ",\"indexUids\":" + obj(indexes) + ",\"progressTrace\":{}" + writing(b) + "},\"duration\":" +
               (b.finished_ns ? "\"" + iso_duration(b.finished_ns - b.started_ns) + "\"" : std::string("null")) +
               ",\"startedAt\":\"" + rfc3339(b.started_ns) + "\",\"finishedAt\":" +
               (b.finished_ns ? "\"" + rfc3339(b.finished_ns) + "\"" : std::string("null")) +
               ",\"batchStrategy\":\"batched all enqueued tasks\"}";
    };
    if (r.parts.size() == 2)
    {
        uint64_t uid = 0;
        std::from_chars(r.parts[1].data(), r.parts[1].data() + r.parts[1].size(), uid);
        const auto it = m_batches.find(uid);
        if (it == m_batches.end())
        {
            const api_error e = api_fail("batch_not_found", "Batch `" + r.parts[1] + "` not found.");
            out.status = e.status;
            out.body = e.json();
            return out;
        }
        out.body = batch_json(it->second);
        return out;
    }
    task_filter f;
    api_error err;
    if (!read_task_filter(query_object(r.query), true, f, err, true))
    {
        out.status = err.status;
        out.body = err.json();
        return out;
    }
    std::vector<const batch_record*> list;
    for (const auto& [uid, b] : m_batches)
    {
        if (!f.uids.empty() && !f.uids.count(uid))
            continue;
        bool any = f.statuses.empty() && f.types.empty() && f.index_uids.empty();
        for (const uint64_t t : b.tasks)
            if (const auto it = m_task_by_uid.find(t); it != m_task_by_uid.end())
                any = any || ((f.statuses.empty() || f.statuses.count(it->second->status)) &&
                              (f.types.empty() || f.types.count(it->second->type)) &&
                              (f.index_uids.empty() || f.index_uids.count(it->second->index_uid)));
        if (any)
            list.push_back(&b);
    }
    if (!f.reverse)
        std::reverse(list.begin(), list.end());
    std::string body = "{\"results\":[";
    size_t n = 0;
    std::vector<const batch_record*> page;
    for (const auto* b : list)
        if (!f.from || (f.reverse ? b->uid >= *f.from : b->uid <= *f.from))
            page.push_back(b);
    for (; n < page.size() && n < f.limit; ++n)
        body += (n ? "," : "") + batch_json(*page[n]);
    out.body = body + "],\"total\":" + std::to_string(list.size()) + ",\"limit\":" + std::to_string(f.limit) +
               ",\"from\":" + (n ? std::to_string(page[0]->uid) : std::string("null")) + ",\"next\":" +
               (page.size() > n ? std::to_string(page[n]->uid) : std::string("null")) + "}";
    return out;
}

search_run::response search_run::r_keys(request& r, who& w)
{
    (void)w;
    response out;
    const auto fail = [&](const api_error& e) {
        out.status = e.status;
        out.body = e.json();
        return out;
    };
    const auto& p = r.parts;
    const std::string& m = r.method;
    const auto lookup = [&](const std::string& id) -> api_key* {
        for (auto& k : m_api_keys)
            if (k.uid == id || key_of(k) == id)
                return &k;
        return nullptr;
    };
    if (p.size() == 1 && m == "GET")
    {
        size_t offset = 0, limit = 20;
        const jvalue q = query_object(r.query);
        for (const auto& [name, v] : q.members)
        {
            if (name != "offset" && name != "limit")
                return fail(api_fail("bad_request", "Unknown parameter `" + name + "`: expected one of `offset`, `limit`"));
            size_t n = 0;
            if (v.s.empty() || std::from_chars(v.s.data(), v.s.data() + v.s.size(), n).ptr != v.s.data() + v.s.size())
                return fail(api_fail("invalid_api_key_" + name, "Invalid value in parameter `" + name + "`: could not parse `" +
                                                                    v.s + "` as a positive integer"));
            (name == "offset" ? offset : limit) = n;
        }
        std::vector<const api_key*> list;
        for (const auto& k : m_api_keys)
            list.push_back(&k);
        std::sort(list.begin(), list.end(), [](const api_key* a, const api_key* b) { return a->created_ns > b->created_ns; });
        std::string body = "{\"results\":[";
        for (size_t i = offset; i < list.size() && i < offset + limit; ++i)
            body += (i > offset ? "," : "") + key_json(*list[i]);
        out.body = body + "],\"offset\":" + std::to_string(offset) + ",\"limit\":" + std::to_string(limit) +
                   ",\"total\":" + std::to_string(list.size()) + "}";
        return out;
    }
    if (p.size() == 1 && m == "POST")
    {
        bool good = false;
        const jvalue body = parse_json(r.body, good);
        if (!good || body.k != jvalue::kind::object)
            return fail(api_fail("bad_request", "Invalid value type: expected an object"));
        api_key k;
        for (const auto& [name, v] : body.members)
            if (name != "description" && name != "name" && name != "uid" && name != "actions" && name != "indexes" &&
                name != "expiresAt")
                return fail(api_fail("bad_request", "Unknown field `" + name + "`: expected one of `description`, `name`, "
                                                    "`uid`, `actions`, `indexes`, `expiresAt`"));
        const jvalue* actions = value_at(body, "actions");
        if (!actions)
            return fail(api_fail("missing_api_key_actions", "Missing field `actions`"));
        if (actions->k != jvalue::kind::array)
            return fail(api_fail("invalid_api_key_actions", "Invalid value type at `.actions`: expected an array, but found " + found(*actions)));
        for (size_t i = 0; i < actions->items.size(); ++i)
        {
            const std::string& a = actions->items[i].s;
            if (std::find(all_actions().begin(), all_actions().end(), a) == all_actions().end())
            {
                std::string list;
                for (const auto& x : all_actions())
                    list += (list.empty() ? "`" : ", `") + x + "`";
                return fail(api_fail("invalid_api_key_actions", "Unknown value `" + a + "` at `.actions[" + std::to_string(i) +
                                                                    "]`: expected one of " + list));
            }
            k.actions.push_back(a);
        }
        const jvalue* indexes = value_at(body, "indexes");
        if (!indexes)
            return fail(api_fail("missing_api_key_indexes", "Missing field `indexes`"));
        if (indexes->k != jvalue::kind::array)
            return fail(api_fail("invalid_api_key_indexes", "Invalid value type at `.indexes`: expected an array, but found " + found(*indexes)));
        for (size_t i = 0; i < indexes->items.size(); ++i)
        {
            const std::string& x = indexes->items[i].s;
            const std::string base = !x.empty() && x.back() == '*' ? x.substr(0, x.size() - 1) : x;
            if (x != "*" && (!base.empty() || x.empty()) && !index_uid_valid(base))
                return fail(api_fail("invalid_api_key_indexes", "Invalid value at `.indexes[" + std::to_string(i) + "]`: `" + x +
                                                                    "` is not a valid index uid pattern. Index uid patterns can "
                                                                    "be an integer or a string containing only alphanumeric "
                                                                    "characters, hyphens (-), underscores (_), and optionally end "
                                                                    "with a star (*)."));
            k.indexes.push_back(x);
        }
        const jvalue* exp = value_at(body, "expiresAt");
        if (!exp)
            return fail(api_fail("missing_api_key_expires_at", "Missing field `expiresAt`"));
        if (exp->k == jvalue::kind::string)
        {
            int64_t ns = 0;
            if (!parse_date_ns(exp->s, ns) || ns / 1000000000 <= wall::now_sec())
                return fail(api_fail("invalid_api_key_expires_at",
                                     "Invalid value at `.expiresAt`: `" + exp->s + "` is not a valid date. It should follow "
                                     "the RFC 3339 format to represents a date or datetime in the future or specified as a "
                                     "null value. e.g. 'YYYY-MM-DD' or 'YYYY-MM-DD HH:MM:SS'.\n"));
            k.expires_s = ns / 1000000000;
            const char last = exp->s.back();
            // UTC is written back in its shortest form; another offset as it was given.
            if (exp->s.size() <= 19 || last == 'Z' || last == 'z' || exp->s.compare(exp->s.size() - 6, 6, "+00:00") == 0)
                k.expires_at = rfc3339(ns);
            else
                k.expires_at = exp->s;
        }
        else if (exp->k != jvalue::kind::null)
            return fail(api_fail("invalid_api_key_expires_at", "Invalid value type at `.expiresAt`: expected a string, but found " + found(*exp)));
        if (const jvalue* u = value_at(body, "uid"))
        {
            const std::string& s = u->s;
            bool valid = s.size() == 36;
            for (size_t i = 0; i < s.size() && valid; ++i)
                valid = (i == 8 || i == 13 || i == 18 || i == 23) ? s[i] == '-' : std::isxdigit(static_cast<unsigned char>(s[i]));
            if (!valid)
                return fail(api_fail("invalid_api_key_uid", "Invalid value at `.uid`: invalid character: found `" +
                                                                s.substr(0, 1) + "` at 0"));
            if (lookup(s))
                return fail(api_fail("api_key_already_exists", "`uid` field value `" + s + "` is already an existing API key."));
            k.uid = s;
            for (char& c : k.uid)
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        else
            k.uid = uuid_v4();
        if (const jvalue* n = value_at(body, "name"); n && n->k == jvalue::kind::string)
        {
            k.name = n->s;
            k.has_name = true;
        }
        if (const jvalue* d = value_at(body, "description"); d && d->k == jvalue::kind::string)
        {
            k.description = d->s;
            k.has_description = true;
        }
        k.created_ns = k.updated_ns = now_ns();
        m_api_keys.push_back(k);
        save_keys();
        out.status = 201;
        out.body = key_json(m_api_keys.back());
        return out;
    }
    if (p.size() == 2)
    {
        api_key* k = lookup(p[1]);
        if (!k)
            return fail(api_fail("api_key_not_found", "API key `" + p[1] + "` not found."));
        if (m == "GET")
        {
            out.body = key_json(*k);
            return out;
        }
        if (m == "DELETE")
        {
            m_api_keys.erase(m_api_keys.begin() + (k - m_api_keys.data()));
            save_keys();
            out.status = 204;
            return out;
        }
        if (m == "PATCH")
        {
            bool good = false;
            const jvalue body = parse_json(r.body, good);
            if (!good || body.k != jvalue::kind::object)
                return fail(api_fail("bad_request", "Invalid value type: expected an object"));
            for (const auto& [name, v] : body.members)
            {
                if (name == "name" || name == "description")
                {
                    std::string& slot = name == "name" ? k->name : k->description;
                    bool& has = name == "name" ? k->has_name : k->has_description;
                    has = v.k == jvalue::kind::string;
                    slot = has ? v.s : std::string();
                    continue;
                }
                static const std::map<std::string, std::string> immutable = {
                    {"uid", "immutable_api_key_uid"}, {"actions", "immutable_api_key_actions"},
                    {"indexes", "immutable_api_key_indexes"}, {"expiresAt", "immutable_api_key_expires_at"},
                    {"createdAt", "immutable_api_key_created_at"}, {"updatedAt", "immutable_api_key_updated_at"},
                    {"key", "immutable_api_key_key"}};
                if (const auto it = immutable.find(name); it != immutable.end())
                    return fail(api_fail(it->second, "Immutable field `" + name + "`: expected one of `description`, `name`"));
                return fail(api_fail("bad_request", "Unknown field `" + name + "`: expected one of `description`, `name`"));
            }
            k->updated_ns = now_ns();
            save_keys();
            out.body = key_json(*k);
            return out;
        }
    }
    out.status = 405;
    out.extra = "Allow: GET, POST, PATCH, DELETE\r\n";
    return out;
}

}   // namespace socketley::search
