// POST /export: the indexes a pattern names sent to a remote Meilisearch as Meilisearch 1.56 sends them -- the index
// made there with its primary key (or the key set with overrideSettings), its settings, then its documents as NDJSON
// in requests of at most payloadSize -- run as a task, one request at a time on the loop, documents read on the lane.
#include "search_run.h"

#include <algorithm>
#include <charconv>
#include <cmath>

#include "search_json.h"
#include "../../shared/http/outbound_http.h"
#include "../../shared/net/peer_address.h"
#include "../../shared/util/logging.h"

namespace socketley::search
{

namespace
{

constexpr uint64_t default_payload = 20ull << 20;
// A request the remote answered 408, 429 or 5xx, or not at all, is sent again at the next ticks, this often at most.
constexpr int export_tries = 5;

// A size as byte_unit reads one: a number of bytes, or a number and a unit (B, KB, KiB, MB, MiB, GB, GiB, TB, TiB).
bool parse_bytes(const jvalue& v, uint64_t& out)
{
    if (v.k == jvalue::kind::number)
    {
        const auto r = std::from_chars(v.s.data(), v.s.data() + v.s.size(), out);
        return r.ec == std::errc{} && r.ptr == v.s.data() + v.s.size();
    }
    if (v.k != jvalue::kind::string)
        return false;
    std::string_view s = v.s;
    double n = 0;
    const auto r = std::from_chars(s.data(), s.data() + s.size(), n);
    if (r.ec != std::errc{} || n < 0)
        return false;
    std::string_view unit = s.substr(static_cast<size_t>(r.ptr - s.data()));
    while (!unit.empty() && unit.front() == ' ')
        unit.remove_prefix(1);
    static const std::pair<std::string_view, double> units[] = {
        {"", 1},       {"B", 1},           {"KB", 1e3},          {"kB", 1e3},          {"KiB", 1024.0},
        {"MB", 1e6},   {"MiB", 1048576.0}, {"GB", 1e9},          {"GiB", 1073741824.0}, {"TB", 1e12},
        {"TiB", 1099511627776.0}};
    for (const auto& [u, f] : units)
        if (unit == u)
        {
            out = static_cast<uint64_t>(std::llround(n * f));
            return true;
        }
    return false;
}

// A size as Meilisearch's details show it: in the largest binary or decimal unit it is a whole number of.
std::string shown_bytes(uint64_t b)
{
    static const std::pair<const char*, uint64_t> units[] = {
        {"TiB", 1ull << 40}, {"TB", 1000000000000ull}, {"GiB", 1ull << 30}, {"GB", 1000000000ull},
        {"MiB", 1ull << 20}, {"MB", 1000000ull},       {"KiB", 1ull << 10}, {"KB", 1000ull}};
    for (const auto& [u, f] : units)
        if (b >= f && b % f == 0)
            return std::to_string(b / f) + " " + u;
    return std::to_string(b) + " B";
}

// A secret as Meilisearch shows it in a task: its first characters by its length, then X's.
std::string hidden_secret(const std::string& s)
{
    if (s.size() < 10)
        return "XXX...";
    if (s.size() < 20)
        return s.substr(0, 2) + "XXXX...";
    if (s.size() < 30)
        return s.substr(0, 3) + "XXXXX...";
    return s.substr(0, 5) + "XXXXXX...";
}

// Whether an index uid pattern is one Meilisearch takes: an index uid, with a '*' at its end allowed.
bool pattern_valid(std::string_view p)
{
    if (p == "*")
        return true;
    if (!p.empty() && p.back() == '*')
        p.remove_suffix(1);
    return index_uid_valid(p);
}

bool pattern_matches(std::string_view p, std::string_view uid)
{
    if (!p.empty() && p.back() == '*')
        return uid.substr(0, p.size() - 1) == p.substr(0, p.size() - 1);
    return p == uid;
}

const jvalue* member(const jvalue& o, std::string_view name)
{
    for (const auto& [k, v] : o.members)
        if (k == name)
            return &v;
    return nullptr;
}

std::string json_of(const jvalue& v)
{
    std::string s;
    write_json(s, v);
    return s;
}

}   // namespace

// One export in progress: what is left to send, and the request the remote has not answered well yet.
struct search_run::export_job
{
    task* t{nullptr};
    std::function<void(std::string, std::string)> done;
    http_target target;
    std::string bearer;
    uint64_t payload{default_payload};
    struct one
    {
        std::string pattern, uid, pk, settings;
        jvalue filter;
        bool override_settings{false};
        std::vector<std::shared_ptr<const view>> views;
        // Each view's documents to send, and where the next request starts.
        std::vector<std::shared_ptr<const std::vector<ordinal>>> docs;
        size_t part{0}, next{0};
        uint64_t matched{0};
    };
    std::vector<one> todo;
    size_t at{0};
    std::unique_ptr<http_peer> peer;
    http_request pending;
    std::function<void(const http_answer&)> then;
    int tries{0};
    bool waiting{false}, flying{false};
};

search_run::response search_run::r_export(request& r)
{
    response out;
    const auto fail = [&](std::string code, std::string message) {
        const api_error e = api_fail(std::move(code), std::move(message));
        out.status = e.status;
        out.body = e.json();
        return out;
    };
    jvalue body;
    if (!json::json_reader(r.body, json::json_policy{64, false, false, true}).document(body))
        return fail("malformed_payload", "The json payload provided is malformed. `expected value`.");
    if (body.k != jvalue::kind::object)
        return fail("bad_request", "Invalid value type: expected an object, but found " + found(body));
    std::string url, api_key;
    bool has_key = false;
    std::optional<uint64_t> payload;
    std::string indexes = "{\"*\":{\"filter\":null,\"overrideSettings\":false}}";
    for (const auto& [k, v] : body.members)
    {
        if (k == "url")
        {
            if (v.k != jvalue::kind::string)
                return fail("invalid_export_url", "Invalid value type at `.url`: expected a string, but found " + found(v));
            url = v.s;
        }
        else if (k == "apiKey")
        {
            if (v.k == jvalue::kind::null)
                continue;
            if (v.k != jvalue::kind::string)
                return fail("invalid_export_api_key", "Invalid value type at `.apiKey`: expected a string, but found " + found(v));
            api_key = v.s;
            has_key = true;
        }
        else if (k == "payloadSize")
        {
            if (v.k == jvalue::kind::null)
                continue;
            uint64_t b = 0;
            if (!parse_bytes(v, b))
                return fail("invalid_export_payload_size",
                            v.k == jvalue::kind::string || v.k == jvalue::kind::number
                                ? "Invalid value at `.payloadSize`: the value `" + v.s + "` is not a size"
                                : "Invalid value type at `.payloadSize`: expected a positive integer or a string, but found " + found(v));
            payload = b;
        }
        else if (k == "indexes")
        {
            if (v.k == jvalue::kind::null)
                continue;
            if (v.k != jvalue::kind::object)
                return fail("invalid_export_indexes_patterns",
                            "Invalid value type at `.indexes`: expected an object, but found " + found(v));
            indexes = "{";
            for (const auto& [p, s] : v.members)
            {
                if (!pattern_valid(p))
                    return fail("invalid_export_indexes_patterns",
                                "Invalid value at `.indexes`: `" + p + "` is not a valid index uid pattern. Index uid "
                                "patterns can be an integer or a string containing only alphanumeric characters, "
                                "hyphens (-), underscores (_), and optionally end with a star (*).");
                if (s.k != jvalue::kind::object)
                    return fail("bad_request", "Invalid value type at `.indexes." + p + "`: expected an object, but found " + found(s));
                std::string filter = "null";
                bool override_settings = false;
                for (const auto& [sk, sv] : s.members)
                    if (sk == "filter")
                    {
                        if (sv.k != jvalue::kind::null && sv.k != jvalue::kind::string && sv.k != jvalue::kind::array)
                            return fail("invalid_export_index_filter", "Invalid value type at `.indexes." + p +
                                                                           ".filter`: expected a string or an array, but found " + found(sv));
                        filter = json_of(sv);
                    }
                    else if (sk == "overrideSettings")
                    {
                        if (sv.k != jvalue::kind::boolean)
                            return fail("invalid_export_index_override_settings",
                                        "Invalid value type at `.indexes." + p + ".overrideSettings`: expected a boolean, but found " + found(sv));
                        override_settings = sv.b;
                    }
                    else
                        return fail("bad_request", "Unknown field `" + sk + "` inside `.indexes." + p +
                                                       "`: expected one of `filter`, `overrideSettings`");
                indexes += (indexes.size() > 1 ? "," : "") + jstr(p) + ":{\"filter\":" + filter +
                           ",\"overrideSettings\":" + (override_settings ? "true" : "false") + "}";
            }
            indexes += "}";
        }
        else
            return fail("bad_request", "Unknown field `" + k + "`: expected one of `url`, `apiKey`, `payloadSize`, `indexes`");
    }
    if (!member(body, "url"))
        return fail("invalid_export_url", "Missing field `url`");
    task t;
    t.type = "export";
    t.body = r.body;
    t.details = "{\"url\":" + jstr(url) + (has_key ? ",\"apiKey\":" + jstr(hidden_secret(api_key)) : std::string()) +
                (payload ? ",\"payloadSize\":" + jstr(shown_bytes(*payload)) : std::string()) + ",\"indexes\":" + indexes + "}";
    // Meilisearch answers an export with 200, not the 202 of its other tasks.
    return enqueue(std::move(t), 200);
}

void search_run::run_export(task& t, std::function<void(std::string details, std::string error)> done)
{
    auto job = std::make_shared<export_job>();
    job->t = &t;
    job->done = std::move(done);
    jvalue body;
    json::json_reader(t.body, json::json_policy{64, false, false, true}).document(body);
    const std::string url = member(body, "url") && member(body, "url")->k == jvalue::kind::string ? member(body, "url")->s : "";
    std::string why;
    if (!parse_http_url(url, job->target, why))
    {
        job->done("", api_fail("invalid_export_url", "Invalid remote url `" + url + "`: " + why).json());
        return;
    }
    if (http_endpoint e; literal_endpoint(job->target.host, job->target.port, e) &&
                         is_metadata_address(reinterpret_cast<const sockaddr*>(&e.addr)))
    {
        job->done("", api_fail("invalid_export_url", "The remote url `" + url + "` names a cloud's metadata address, "
                                                     "which nothing is sent to.").json());
        return;
    }
    while (!job->target.path.empty() && job->target.path.back() == '/')
        job->target.path.pop_back();
    if (const jvalue* k = member(body, "apiKey"); k && k->k == jvalue::kind::string)
        job->bearer = "Authorization: Bearer " + k->s + "\r\n";
    if (const jvalue* p = member(body, "payloadSize"); p && p->k != jvalue::kind::null)
        parse_bytes(*p, job->payload);
    job->payload = std::max<uint64_t>(job->payload, 1);
    jvalue patterns;
    if (const jvalue* ix = member(body, "indexes"); ix && ix->k == jvalue::kind::object)
        patterns = *ix;
    else
    {
        patterns.k = jvalue::kind::object;
        jvalue all;
        all.k = jvalue::kind::object;
        patterns.members.emplace_back("*", all);
    }
    // Each index the first pattern that matches it decides for, as Meilisearch takes them.
    for (const auto& [uid, ix] : m_indexes)
        for (const auto& [p, s] : patterns.members)
        {
            if (!pattern_matches(p, uid))
                continue;
            export_job::one o;
            o.pattern = p;
            o.uid = uid;
            const auto v = ix->current();
            o.pk = v && v->primary_key ? jstr(*v->primary_key) : "null";
            jvalue settings;
            json::json_reader(ix->settings_json, json::json_policy{64, true, false, false}).document(settings);
            std::erase_if(settings.members, [](const auto& m) { return m.first.starts_with("x-socketley"); });
            o.settings = json_of(settings);
            if (const jvalue* f = member(s, "filter"))
                o.filter = *f;
            if (const jvalue* os = member(s, "overrideSettings"); os && os->k == jvalue::kind::boolean)
                o.override_settings = os->b;
            o.views = ix->views();
            job->todo.push_back(std::move(o));
            break;
        }
    job->peer = std::make_unique<http_peer>(m_loop, m_io, m_lane, job->target, std::string(),
                                            "search " + std::string(m_owner.get_name()) + " export");
    job->peer->refuse_addresses([](const http_endpoint& e) {
        return is_metadata_address(reinterpret_cast<const sockaddr*>(&e.addr));
    });
    m_export = job;
    export_index();
}

// The request `method path` with `body` sent to the remote; `then` hears a 2xx answer, a 404 for a GET, or the one
// that ends the export.
void search_run::export_send(std::string method, std::string path, std::string body, std::string type,
                             std::function<void(const http_answer&)> then)
{
    export_job& j = *m_export;
    http_request rq;
    rq.head = method + " " + j.target.path + path + " HTTP/1.1\r\nHost: " + j.target.authority() +
              "\r\nConnection: keep-alive\r\nUser-Agent: socketley\r\n" + j.bearer;
    if (method != "GET")
        rq.head += "Content-Type: " + type + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
    rq.head += "\r\n";
    rq.body = std::move(body);
    rq.answer_secs = 30;
    rq.max_answer = 1u << 20;
    j.pending = std::move(rq);
    j.then = std::move(then);
    j.tries = 0;
    export_flush();
}

void search_run::export_flush()
{
    export_job& j = *m_export;
    j.waiting = false;
    j.flying = true;
    ++j.tries;
    std::weak_ptr<export_job> alive = m_export;
    j.peer->exchange(j.pending, [this, alive](http_answer a) {
        const auto job = alive.lock();
        if (!job || job != m_export || m_stopped)
            return;
        job->flying = false;
        const bool again = a.status == 0 || a.status == 408 || a.status == 429 || a.status >= 500;
        if (again && job->tries < export_tries)
        {
            job->waiting = true;
            return;
        }
        const bool get = job->pending.head.starts_with("GET ");
        if ((a.status >= 200 && a.status < 300) || (get && a.status == 404))
        {
            auto then = job->then;
            then(a);
            return;
        }
        // The remote's error as Meilisearch words it, or what kept it from answering.
        jvalue e;
        std::string message;
        if (a.status && json::json_reader(a.body, json::json_policy{16, true, false, false}).document(e) &&
            member(e, "message") && member(e, "code"))
        {
            const auto text = [&](const char* k) { return member(e, k) && member(e, k)->k == jvalue::kind::string ? member(e, k)->s : std::string(); };
            message = "Failed to export documents to remote server " + text("code") + " (" + text("type") + "): " +
                      text("message") + " <" + text("link") + ">";
        }
        else
            message = a.status ? "Failed to export documents to remote server: it answered " + std::to_string(a.status)
                               : "Failed to export documents to remote server: " + a.failure;
        export_end("", api_fail("internal", message).json());
    });
}

void search_run::export_tick()
{
    m_export_old.reset();
    if (!m_export)
        return;
    m_export->peer->tick(std::chrono::steady_clock::now());
    if (m_export->waiting && !m_export->flying)
        export_flush();
}

void search_run::export_end(std::string details, std::string error)
{
    // The job and its peer are kept to the next tick, as the peer's answer may be what called here.
    m_export_old = std::move(m_export);
    m_export.reset();
    auto done = std::move(m_export_old->done);
    done(std::move(details), std::move(error));
}

void search_run::export_stop()
{
    if (m_export)
        m_export->peer->stop();
}

void search_run::export_index()
{
    export_job& j = *m_export;
    if (j.at == j.todo.size())
    {
        // The details as enqueued, each index named by its uid with the documents it matched.
        jvalue d;
        json::json_reader(j.t->details, json::json_policy{64, true, false, false}).document(d);
        std::string indexes = "{";
        for (const auto& o : j.todo)
            indexes += (indexes.size() > 1 ? "," : "") + jstr(o.uid) + ":{\"filter\":" + json_of(o.filter) +
                       ",\"overrideSettings\":" + (o.override_settings ? "true" : "false") +
                       ",\"matchedDocuments\":" + std::to_string(o.matched) + "}";
        indexes += "}";
        std::string details = "{";
        for (const auto& [k, v] : d.members)
            if (k != "indexes")
                details += (details.size() > 1 ? "," : "") + jstr(k) + ":" + json_of(v);
        details += (details.size() > 1 ? "," : "") + std::string("\"indexes\":") + indexes + "}";
        export_end(details, "");
        return;
    }
    export_job::one& o = j.todo[j.at];
    export_send("GET", "/indexes/" + o.uid, "", "", [this](const http_answer& a) {
        export_job& j = *m_export;
        export_job::one& o = j.todo[j.at];
        if (a.status == 404)
        {
            jvalue e;
            json::json_reader(a.body, json::json_policy{16, true, false, false}).document(e);
            if (!member(e, "code") || member(e, "code")->s != "index_not_found")
            {
                export_end("", api_fail("internal", "Failed to export documents to remote server: it answered 404 to "
                                                    "GET /indexes/" + o.uid).json());
                return;
            }
            export_send("POST", "/indexes", "{\"uid\":" + jstr(o.uid) + ",\"primaryKey\":" + o.pk + "}",
                        "application/json", [this](const http_answer&) { export_settings(); });
            return;
        }
        if (o.override_settings)
            export_send("PATCH", "/indexes/" + o.uid, "{\"primaryKey\":" + o.pk + "}", "application/json",
                        [this](const http_answer&) { export_settings(); });
        else
            export_documents_found();
    });
}

void search_run::export_settings()
{
    export_job::one& o = m_export->todo[m_export->at];
    export_send("PATCH", "/indexes/" + o.uid + "/settings", o.settings, "application/json",
                [this](const http_answer&) { export_documents_found(); });
}

// The documents the index's filter leaves, found on the lane.
void search_run::export_documents_found()
{
    export_job::one& o = m_export->todo[m_export->at];
    search_request req;
    if (o.filter.k != jvalue::kind::null)
    {
        api_error err;
        if (!read_filter(o.filter, req.filters, err, "invalid_document_filter"))
        {
            export_end("", err.json());
            return;
        }
    }
    req.limit = 0;
    req.retrieve.clear();
    auto views = o.views;
    const std::string uid = o.uid;
    auto found_docs = std::make_shared<std::vector<std::shared_ptr<const std::vector<ordinal>>>>(views.size());
    auto fault = std::make_shared<search_error>();
    std::weak_ptr<export_job> alive = m_export;
    m_lane.submit(0, [views, req, uid, found_docs, fault] {
        for (size_t k = 0; k < views.size(); ++k)
        {
            auto list = std::make_shared<std::vector<ordinal>>();
            (*found_docs)[k] = list;
            if (!views[k])
                continue;
            const bitmap* docs = &views[k]->live;
            search_result res;
            if (!req.filters.empty())
            {
                if (!run_search(*views[k], req, res, *fault, uid))
                    return;
                docs = &res.candidates;
            }
            docs->each([&](uint32_t d) {
                list->push_back(d);
                return true;
            });
        }
    }, [this, alive, found_docs, fault] {
        const auto job = alive.lock();
        if (!job || job != m_export || m_stopped)
            return;
        if (!fault->code.empty())
        {
            export_end("", api_fail(fault->code, fault->message).json());
            return;
        }
        export_job::one& o = job->todo[job->at];
        o.docs = std::move(*found_docs);
        for (const auto& d : o.docs)
            o.matched += d ? d->size() : 0;
        export_documents();
    });
}

// The next request of documents, read on the lane up to the payload size; the next index once they are all sent.
void search_run::export_documents()
{
    export_job& j = *m_export;
    export_job::one& o = j.todo[j.at];
    while (o.part < o.docs.size() && (!o.docs[o.part] || o.next >= o.docs[o.part]->size()))
    {
        ++o.part;
        o.next = 0;
    }
    if (o.part == o.docs.size())
    {
        ++j.at;
        export_index();
        return;
    }
    auto v = o.views[o.part];
    std::shared_ptr<const std::vector<ordinal>> list = o.docs[o.part];
    const size_t from = o.next;
    const uint64_t limit = j.payload;
    auto chunk = std::make_shared<std::string>();
    auto upto = std::make_shared<size_t>(from);
    std::weak_ptr<export_job> alive = m_export;
    m_lane.submit(0, [v, list, from, limit, chunk, upto] {
        const std::vector<ordinal>& docs = *list;
        for (size_t i = from; i < docs.size(); ++i)
        {
            const auto d = v->doc(docs[i]);
            if (d.text.empty())
            {
                *upto = i + 1;
                continue;
            }
            if (!chunk->empty() && chunk->size() + d.text.size() + 1 > limit)
                break;
            chunk->append(d.text);
            *chunk += '\n';
            *upto = i + 1;
        }
    }, [this, alive, chunk, upto] {
        const auto job = alive.lock();
        if (!job || job != m_export || m_stopped)
            return;
        export_job::one& o = job->todo[job->at];
        o.next = *upto;
        if (chunk->empty())
        {
            export_documents();
            return;
        }
        export_send("POST", "/indexes/" + o.uid + "/documents", std::move(*chunk), "application/x-ndjson",
                    [this](const http_answer&) { export_documents(); });
    });
}

}   // namespace socketley::search
