#include "search_run.h"

#include "../../shared/ipc/shard_fanout.h"
#include "../../shared/net/peer_address.h"
#include "../../shared/http/sse.h"
#include "../../shared/search/dates.h"

#include <algorithm>
#include <charconv>
#include <dirent.h>
#include <set>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__GLIBC__)
#include <malloc.h>
#endif

#include "search_instance.h"
#include "../../shared/runtime/runtime_manager.h"
#include "search_json.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/http/body_coding.h"
#include "../../shared/http/http_framing.h"
#include "../../shared/http/request_head.h"
#include "../../shared/http/status.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/loop/blocking_write.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::search
{

namespace
{

constexpr size_t max_conns = 4096;
constexpr size_t max_head = 64 * 1024;
constexpr int64_t idle_secs = 300;

// --schema's lines, in the order watched<> hands them.
bool read_schema(socketley::search::schema_lines& out, const std::string& text, std::string& why)
{
    return socketley::search::parse_schema(text, out, why);
}

void make_dirs(const std::string& path)
{
    for (size_t i = 1; i <= path.size(); ++i)
        if (i == path.size() || path[i] == '/')
            ::mkdir(path.substr(0, i).c_str(), 0700);
}

}   // namespace

search_run::search_run(search_instance& owner, event_loop& loop)
    : m_owner(owner), m_loop(loop), m_io(loop, this), m_http(loop, this, owner, *this, max_conns)
{
    for (const char* f : {"metrics", "logsRoute", "tasksStreamingRoute", "editDocumentsByFunction", "containsFilter",
                          "dynamicSearchRules", "network", "getTaskDocumentsRoute", "taskQueueCompactionRoute",
                          "compositeEmbedders", "chatCompletions", "multimodal", "foreignKeys",
                          "disableDocumentsFetchQueue", "legacySearch", "renderRoute", "mcpRoute"})
        m_features[f] = false;
}

search_run::~search_run()
{
    if (m_log_fd >= 0)
        ::close(m_log_fd);
}

std::string search_run::index_dir(const std::string& uid) const
{
    return m_dir + "/indexes/" + uid;
}

std::string search_run::part_dir(const std::string& uid, uint32_t k, uint32_t partitions) const
{
    return partitions <= 1 ? index_dir(uid) : index_dir(uid) + "/p" + std::to_string(k);
}

bool search_run::open_parts(api_index& a, std::optional<std::string> pk, bool create, std::string& why)
{
    if (!index_dir_name_ok(a.uid))
    {
        why = "`" + a.uid + "` cannot name an index's directory";
        return false;
    }
    a.parts.resize(a.partitions);
    a.writes.resize(a.partitions);
    for (uint32_t k = 0; k < a.partitions; ++k)
    {
        a.writes[k] = k % m_nshards == m_shard;
        if (a.parts[k])
            continue;
        index::options o;
        o.dir = part_dir(a.uid, k, a.partitions);
        o.sync = m_owner.fsync_mode() != socketley::persist::sync_mode::never;
        o.reader = !a.writes[k];
        struct stat st{};
        // A partition another shard has not made yet is opened once it has, at the next refresh.
        if (::stat((o.dir + "/MANIFEST").c_str(), &st) == 0)
            a.parts[k] = index::open(o, why);
        else if (create && a.writes[k])
        {
            make_dirs(o.dir);
            a.parts[k] = index::create(o, pk, why);
        }
        if (!a.parts[k] && !why.empty())
            return false;
    }
    return true;
}

void search_run::flush_index(const std::string& uid, bool now, std::function<void()> then)
{
    api_index* ix = find_index(uid);
    if (!ix || !ix->journal || ix->parts.empty() || !ix->parts[0])
    {
        then();
        return;
    }
    index* lib = ix->parts[0].get();
    // Flushed past 100,000 documents or 64 MiB in RAM segments (8.3.3), or when asked.
    if (!now && lib->ram_docs() < 100000 && lib->ram_bytes() < (64u << 20))
    {
        then();
        return;
    }
    std::string why;
    if (!ix->journal->rotate(why))
    {
        LOG_WARN(("search " + std::string(m_owner.get_name()) + ": index " + uid + ": " + why).c_str());
        then();
        return;
    }
    const uint64_t gen = ix->journal->generation();
    auto out = std::make_shared<std::optional<built_batch>>();
    // The task the journal's records named is kept beside the index before the records are let go.
    const std::string applied = ix->applied_task ? index_dir(uid) + "/applied-task" : std::string();
    m_lane.submit(0, [lib, out, gen, applied, task = ix->applied_task] {
        if (!applied.empty())
            replace_file(applied, std::to_string(task) + "\n", durability::data_and_dir);
        *out = lib->flush(gen);
    }, [this, uid, lib, out, gen, then]() {
        api_index* still = find_index(uid);
        if (still && !still->parts.empty() && still->parts[0].get() == lib && still->journal)
        {
            if (*out && (*out)->ok)
                lib->publish_flush(**out);
            else if (*out)
                LOG_WARN(("search " + std::string(m_owner.get_name()) + ": index " + uid + ": " + (*out)->error).c_str());
            // The generations before this one are in a segment file now, or held nothing a segment lacks.
            if (!*out || (*out)->ok)
            {
                still->journal->drop_before(gen);
                still->journal_tasks.erase(still->journal_tasks.begin(), still->journal_tasks.lower_bound(gen));
            }
            lib->collect();
        }
        then();
    });
}

bool search_run::attach_journal(api_index& a, std::string& why)
{
    // Read for an index in partitions too, whose editions name their task here and not in a journal (edition.todo).
    if (std::string kept; read_whole_file(index_dir(a.uid) + "/applied-task", kept))
        std::from_chars(kept.data(), kept.data() + kept.size(), a.applied_task);
    if (m_nshards > 1 || a.partitions != 1 || a.parts.empty() || !a.parts[0] || !a.writes[0])
        return true;
    index* lib = a.parts[0].get();
    a.journal = std::make_unique<index_journal>();
    // Where answers do not wait for the disk, neither does an append's sync.
    a.journal->set_lazy(m_owner.fsync_mode() != socketley::persist::sync_mode::always);
    bool bad = false;
    std::vector<uint64_t> named;
    const bool opened = a.journal->open(index_dir(a.uid), lib->journal_from(), &m_io, &m_loop, [&](journal_batch& b) {
        a.applied_task = std::max(a.applied_task, b.task);
        // A record of tasks: their documents, made again from what each was sent.
        if (!b.tasks.empty())
        {
            uint64_t missing = 0;
            if (!ops_of_tasks(b.tasks, b.ops, missing))
            {
                // The task's line did not reach the disk before the crash, so nobody was told of the task.
                LOG_WARN(("search " + std::string(m_owner.get_name()) + ": index " + a.uid + ": its journal names task " +
                          std::to_string(missing) + ", which tasks.log does not hold; that batch is not made again").c_str());
                return;
            }
            named.insert(named.end(), b.tasks.begin(), b.tasks.end());
        }
        // Each batch made again as it was first made, a filter read from its text into the parts it was then.
        std::vector<write_op> ops;
        for (write_op& op : b.ops)
        {
            if (op.k != write_op::kind::remove_filter)
            {
                ops.push_back(std::move(op));
                continue;
            }
            if (op.filter_text.empty())
                continue;
            jvalue f;
            json::json_reader(op.filter_text, json::json_policy{32, false, false, true}).document(f);
            std::vector<filter_node> fs;
            api_error err;
            if (read_filter(f, fs, err, "invalid_document_filter"))
                for (auto& node : fs)
                {
                    write_op each;
                    each.k = write_op::kind::remove_filter;
                    each.filter = std::move(node);
                    ops.push_back(std::move(each));
                }
        }
        b.ops = std::move(ops);
        staged_batch staged = lib->stage(b.ops, b.pk);
        if (b.force_pk && b.pk)
            staged.primary_key = b.pk;
        if (!staged.error.empty())
            return;
        built_batch built = lib->build(staged, true);
        if (!built.ok)
            bad = true;
        else
            lib->publish(staged, built);
    }, why);
    if (opened && bad)
        why = "a batch of the journal could not be made again";
    if (opened && !named.empty())
        a.journal_tasks[a.journal->generation()] = std::move(named);
    return opened && !bad;
}

bool task_documents(const task& t, std::vector<jvalue>& docs, bool& update, bool& skip, api_error& err);

std::unordered_set<uint64_t> search_run::journal_held() const
{
    std::unordered_set<uint64_t> held;
    for (const auto& [uid, ix] : m_indexes)
        for (const auto& [gen, uids] : ix->journal_tasks)
            held.insert(uids.begin(), uids.end());
    return held;
}

const task* search_run::journal_task(uint64_t uid) const
{
    if (const auto it = m_task_by_uid.find(uid); it != m_task_by_uid.end())
        return it->second;
    const auto it = m_read_tasks.find(uid);
    return it == m_read_tasks.end() ? nullptr : it->second.get();
}

bool search_run::ops_of_tasks(const std::vector<uint64_t>& uids, std::vector<write_op>& ops, uint64_t& missing) const
{
    ops.clear();
    for (const uint64_t u : uids)
    {
        const task* t = journal_task(u);
        std::vector<jvalue> docs;
        bool update = false, skip = false;
        api_error err;
        if (!t || t->type != "documentAdditionOrUpdate" || t->body.empty() || !task_documents(*t, docs, update, skip, err))
        {
            missing = u;
            return false;
        }
        // As run_batch makes them of a task no script reads: `_acl` kept only from a writer that may set it.
        const bool may_acl = std::string_view(t->body).substr(0, t->body.find('\n')).find(" acl") != std::string_view::npos;
        for (jvalue& d : docs)
        {
            if (!may_acl)
                std::erase_if(d.members, [](const auto& m) { return m.first == "_acl"; });
            write_op op;
            op.k = update ? write_op::kind::update : write_op::kind::replace;
            op.only_existing = skip;
            op.doc = std::move(d);
            ops.push_back(std::move(op));
        }
    }
    return true;
}

void search_run::take_settings(api_index& a)
{
    jvalue s = default_settings();
    const auto v = a.current();
    jvalue parsed;
    if (v && !v->settings_text.empty() && json::json_reader(v->settings_text).document(parsed))
        s = parsed;
    std::string text;
    write_json(text, s);
    a.settings_json = text;
    const jvalue* t = value_at(s, "x-socketley-tenantFilter");
    a.tenant_filter = t && t->k == jvalue::kind::string ? t->s : std::string();
    const auto typed = std::make_shared<index_settings>(typed_settings(s, dictionaries_dir()));
    for (auto& p : a.parts)
        if (p)
            p->adopt_settings(typed);
}

std::shared_ptr<const view> api_index::current() const
{
    for (const auto& p : parts)
        if (p)
            return p->current();
    return nullptr;
}

std::vector<std::shared_ptr<const view>> api_index::views() const
{
    std::vector<std::shared_ptr<const view>> out;
    for (const auto& p : parts)
        if (p)
            out.push_back(p->current());
    return out;
}

std::shared_ptr<const view> api_index::view_of_key(std::string_view key) const
{
    const uint32_t k = partition_of(key, partitions);
    return k < parts.size() && parts[k] ? parts[k]->current() : current();
}

uint64_t api_index::documents() const
{
    uint64_t n = 0;
    for (const auto& p : parts)
        if (p)
            n += p->current()->size();
    return n;
}

size_t api_index::memory() const
{
    std::vector<std::shared_ptr<const view>> now;
    std::vector<const view*> of;
    for (const auto& p : parts)
        if (p)
        {
            now.push_back(p->current());
            of.push_back(now.back().get());
        }
    const int64_t t = now_ns();
    if (of == m_memory_of && m_memory_ns && t - m_memory_ns < 10'000'000'000LL)
        return m_memory;
    size_t n = 0;
    for (const auto& v : now)
        n += v->memory();
    m_memory_of = std::move(of);
    m_memory = n;
    m_memory_ns = t;
    return n;
}

bool search_run::load_api_keys()
{
    std::string keys;
    if (!read_whole_file(m_dir + "/keys.json", keys))
        return false;
    take_api_keys(keys);
    struct stat st{};
    m_keys_json_mtime = ::stat((m_dir + "/keys.json").c_str(), &st) == 0 ? st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec : -1;
    return true;
}

void search_run::take_api_keys(std::string_view keys)
{
    m_api_keys.clear();
    {
        jvalue k;
        if (json::json_reader(keys, json::json_policy{8, false, false, true}).document(k))
            for (const jvalue& e : k.items)
            {
                api_key key;
                const auto s = [&](const char* n) {
                    const jvalue* v = value_at(e, n);
                    return v && v->k == jvalue::kind::string ? v->s : std::string();
                };
                key.uid = s("uid");
                key.name = s("name");
                key.has_name = value_at(e, "name") && value_at(e, "name")->k == jvalue::kind::string;
                key.description = s("description");
                key.has_description = value_at(e, "description") && value_at(e, "description")->k == jvalue::kind::string;
                key.expires_at = s("expiresAt");
                for (const char* n : {"actions", "indexes"})
                    if (const jvalue* a = value_at(e, n))
                        for (const auto& i : a->items)
                            (std::string(n) == "actions" ? key.actions : key.indexes).push_back(i.s);
                const auto n = [&](const char* name) {
                    int64_t v = 0;
                    if (const jvalue* x = value_at(e, name))
                        std::from_chars(x->s.data(), x->s.data() + x->s.size(), v);
                    return v;
                };
                key.expires_s = n("expiresS");
                key.created_ns = n("createdNs");
                key.updated_ns = n("updatedNs");
                m_api_keys.push_back(std::move(key));
            }
    }
}

bool search_run::answered_here(const request& r)
{
    const auto& p = r.parts;
    if (p.size() == 1)
        return p[0] == "health" || p[0] == "version" || p[0] == "multi-search";
    // A task stream is held on the shard its client reached, which shard 0 tells of every task's end.
    if (p.size() == 2 && p[0] == "tasks" && p[1] == "events")
        return r.method == "GET";
    if (p.size() == 3 && p[0] == "indexes" && (p[2] == "search" || p[2] == "facet-search"))
        return true;
    // A document read sees what a search here sees, as shard 0 answers a task only once every shard has refreshed.
    return p.size() >= 3 && p.size() <= 4 && p[0] == "indexes" && p[2] == "documents" &&
           (r.method == "GET" || (r.method == "POST" && p.size() == 4 && p[3] == "fetch"));
}

void search_run::forward_to_leader(const std::shared_ptr<socketley::http::server_conn>& c, const request& r,
                                   const std::string& from)
{
    forwarded f;
    f.method = r.method;
    f.path = r.path;
    f.query = r.query;
    f.body = r.body;
    f.content_type = r.content_type;
    f.authorization = r.authorization;
    f.origin = r.origin;
    f.peer = r.forwarded_for;
    f.include_metadata = r.include_metadata;
    f.has_typesense_key = r.typesense_key.has_value();
    f.typesense_key = r.typesense_key.value_or(std::string());
    f.local = r.local;
    f.accept = r.accept;
    const auto give = [this, c, origin = r.origin](const response& out) {
        c->waiting = false;
        if (c->dead)
            return;
        answer(c, out, origin);
        m_http.resume(c);
    };
    if (!m_peers)
    {
        response down;
        down.status = 503;
        down.body = api_fail("internal", "The shards cannot reach each other.").json();
        answer(c, down, r.origin);
        return;
    }
    c->waiting = true;
    const int64_t started = mono_ns();
    request counted;
    counted.method = r.method;
    counted.parts = r.parts;
    const std::string api(api_of(r, r.typesense_key.has_value()));
    m_peers->call(0, encode_forward(f),
                  [this, give, from, counted, started, api, alive = m_alive](bool ok, std::string_view reply) {
        if (!*alive)
            return;
        response out;
        std::string extra, body;
        int status = 0;
        if (!ok || !decode_answer(reply, status, extra, body))
        {
            out.status = 503;
            out.body = api_fail("internal", "Shard 0, which keeps the tasks, did not answer.").json();
        }
        else
        {
            out.status = status;
            out.extra = std::move(extra);
            out.body = std::move(body);
        }
        count_request(counted, api, out.status, started);
        if (out.status == 403 && out.body.find("\"invalid_api_key\"") != std::string::npos)
        {
            m_wrong_keys.missed(from);
            ++m_fig.keys_refused;
        }
        give(out);
    });
}

std::vector<std::string> search_run::path_parts(const std::string& path)
{
    std::vector<std::string> parts;
    size_t at = 0;
    while (at < path.size())
    {
        while (at < path.size() && path[at] == '/')
            ++at;
        const size_t end = path.find('/', at);
        if (at < path.size())
            parts.push_back(url_decode(path.substr(at, end == std::string::npos ? std::string::npos : end - at)));
        at = end == std::string::npos ? path.size() : end;
    }
    return parts;
}

bool search_run::start(std::string& why)
{
    // A client barred for wrong keys is told to the runtime's --shield.
    m_wrong_keys.reports_to(m_owner.shield_link());
    m_dir = m_owner.data_dir();
    cache_mark_loop();
    m_nshards = std::max<uint32_t>(1, m_owner.get_shards());
    m_shard = m_owner.get_shard_index();
    make_dirs(m_dir + "/indexes");
    // Before any index opens: a journal's record may name tasks, whose documents are in tasks.log.
    if (m_shard == 0)
        read_tasks();
#if defined(__GLIBC__)
    // A search's tables of a few MB are kept in the heap and handed back once the runtime is idle (the tick's
    // malloc_trim), as mmap would fault, zero and unmap them under the memory lock all query threads share.
    if (::in_worker_process())
    {
        mallopt(M_MMAP_THRESHOLD, 32 << 20);
        mallopt(M_TRIM_THRESHOLD, 1 << 30);
    }
#endif
    m_origins_text = std::string(m_owner.get_origins());
    m_origins = socketley::http::cors::origins::parse(m_origins_text.empty() ? "*" : m_origins_text);
    m_cors_known = false;
    m_origins_read = true;
    if (!m_owner.get_keys_path().empty() && !reload_keys(why))
        return false;
    m_idp.configure(m_owner.get_idp(), m_owner.get_idp_audience());
    load_rules();
    load_features();
    // A swap the last run did not end is ended first, where it stopped; an index it renamed is opened by its new name.
    std::map<std::string, std::string> renamed;
    if (m_shard == 0)
    {
        std::vector<swap_pair> pairs;
        size_t done = 0;
        uint64_t swap_task = 0;
        if (read_swap_todo(m_dir, swap_task, done, pairs))
        {
            m_swap_done = swap_task;
            if (done < pairs.size())
                swap_directories(m_dir, m_swap_done, pairs, done, true,
                                 m_owner.fsync_mode() != socketley::persist::sync_mode::never);
            for (const swap_pair& p : pairs)
                if (p.rename)
                    renamed[p.a] = p.b;
        }
    }
    // The indexes as the last run left them.
    std::string meta;
    if (read_whole_file(m_dir + "/indexes.json", meta))
    {
        jvalue m;
        if (json::json_reader(meta).document(m))
            for (const auto& [name, info] : m.members)
            {
                // The name the swap gave it, where indexes.json was not written after.
                std::string uid = name;
                if (const auto to = renamed.find(name); to != renamed.end() && !value_at(m, to->second))
                {
                    struct stat was{};
                    if (::stat(index_dir(name).c_str(), &was) != 0)
                    {
                        uid = to->second;
                        m_start_dirty = true;
                    }
                }
                auto a = std::make_unique<api_index>();
                a->uid = uid;
                if (const jvalue* c = value_at(info, "createdAt"))
                    std::from_chars(c->s.data(), c->s.data() + c->s.size(), a->created_ns);
                if (const jvalue* u = value_at(info, "updatedAt"))
                    std::from_chars(u->s.data(), u->s.data() + u->s.size(), a->updated_ns);
                if (const jvalue* p = value_at(info, "partitions"))
                    std::from_chars(p->s.data(), p->s.data() + p->s.size(), a->partitions);
                a->partitions = std::clamp<uint32_t>(a->partitions, 1, 64);
                // A name that is no directory of ours was never an index here, and is let go.
                if (!index_dir_name_ok(uid))
                {
                    LOG_ERROR(("search " + std::string(m_owner.get_name()) + ": indexes.json names `" + uid +
                               "`, which cannot name an index's directory; it is dropped").c_str());
                    continue;
                }
                // An index that does not open is kept in indexes.json and its files left alone, so a fix and a restart
                // find it again; until then it is not served and its name is not made anew.
                const auto unopened = [&](const std::string& err) {
                    LOG_ERROR(("search " + std::string(m_owner.get_name()) + ": index " + uid + ": " + err +
                               "; it is not served until it opens").c_str());
                    std::string kept;
                    write_json(kept, info);
                    m_unopened[uid] = std::move(kept);
                };
                std::string err;
                if (!open_parts(*a, std::nullopt, false, err) || !a->current())
                {
                    unopened(err);
                    continue;
                }
                take_settings(*a);
                if (!attach_journal(*a, err))
                {
                    unopened(err);
                    continue;
                }
                m_indexes[uid] = std::move(a);
            }
    }
    // Shard 0 keeps the keys; the others read what it wrote.
    if (!load_api_keys() && m_shard == 0)
    {
        // Meilisearch's four default keys, made once.
        const int64_t now = now_ns();
        const auto make = [&](const char* name, const char* desc, std::vector<std::string> actions, int64_t at) {
            api_key k;
            k.uid = uuid_v4();
            k.name = name;
            k.has_name = true;
            k.description = desc;
            k.has_description = true;
            k.actions = std::move(actions);
            k.indexes = {"*"};
            k.created_ns = k.updated_ns = at;
            m_api_keys.push_back(std::move(k));
        };
        make("Default Chat API Key", "Use it to chat and search from the frontend", {"chatCompletions", "search"}, now);
        make("Default Read-Only Admin API Key",
             "Use it to read information across the whole database. Caution! Do not expose this key on a public frontend",
             {"*.get", "keys.get"}, now + 1);
        make("Default Admin API Key",
             "Use it for anything that is not a search operation. Caution! Do not expose it on a public frontend", {"*"},
             now + 2);
        make("Default Search API Key", "Use it to search from the frontend", {"search"}, now + 3);
        save_keys();
    }
    if (const std::string path(m_owner.get_notify_targets()); !path.empty())
    {
        std::vector<socketley::notify_target> targets;
        if (!socketley::load_notify_targets(path, targets, why))
            return false;
        for (const auto& t : targets)
            m_notify_names.push_back(t.name);
        m_notify = std::make_unique<socketley::notifier>(m_loop, m_io, this, "search " + std::string(m_owner.get_name()));
        m_notify->set_targets(std::move(targets));
        m_notify->set_runtimes(m_owner.get_runtime_manager(), std::string(m_owner.get_name()));
        if (!m_notify->open(m_dir, ".notify", m_owner.get_shard_index(), [](std::string_view) { return true; }, why))
            return false;
    }
    // Shard 0 keeps the tasks, and alone runs them.
    if (m_shard == 0)
        load_tasks();
    if (!setup_cluster(why))
        return false;
    if (const std::string path(m_owner.get_schema_path()); !path.empty() && m_shard == 0)
    {
        m_schema.set_path(path);
        if (!m_schema.refresh(read_schema, why))
            return false;
    }
    m_log_fd = ::open((m_dir + "/tasks.log").c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (m_log_fd < 0)
    {
        why = "cannot open the task log in " + m_dir;
        return false;
    }
    // What the start found done -- a swap ended, an edition its journal holds -- written down as done.
    for (const uint64_t u : m_start_finished)
        if (const auto it = m_task_by_uid.find(u); it != m_task_by_uid.end())
            persist_task(*it->second);
    m_start_finished.clear();
    if (m_start_dirty)
        save_meta();
    if (m_nshards > 1)
        if (auto* mgr = m_owner.get_runtime_manager())
            m_peers = std::make_unique<socketley::ipc::channel_transport>(&mgr->requests(), std::string(m_owner.get_name()));
    // A batch's documents cut on up to 8 of the helpers' CPUs, as Tantivy and Meilisearch index on several threads.
    m_cut_lanes = std::make_unique<socketley::parallel_batch>(std::clamp(event_loop::helper_cpu_count(), 1u, 8u));
    // As many as the CPUs the shard's helpers may run on, as Meilisearch searches on every core it is given.
    if (const auto n = socketley::settings::number<int64_t>("SOCKETLEY_SEARCH_THREADS")
                           .value_or(static_cast<int64_t>(std::min(64u, event_loop::helper_cpu_count())));
        n > 0)
    {
        m_query_pool = std::make_unique<socketley::hash_pool>(static_cast<unsigned>(n));
        m_query_pool->name("search-query");
        if (!m_query_pool->attach(m_io))
            m_query_pool.reset();
    }
    m_log_lane.name("search-log");
    if (!m_log_lane.attach(m_io))
        m_log_lane.stop();
    m_lane.name("search-write");
    if (!m_lane.attach(m_io))
        m_lane.stop();
    m_merge_lane.name("search-merge");
    if (!m_merge_lane.attach(m_io))
        m_merge_lane.stop();
    load_es_meta();
    load_ts_meta();
    setup_archive();
    m_embed = std::make_unique<embed_service>(m_loop, m_io, this, "search " + std::string(m_owner.get_name()));
    m_embed_due = true;
    // Four bodies of the largest a request may bring are held unfinished at once, where that is more than the default.
    m_http.bound_requests(std::max<size_t>(socketley::http::conn_server::unfinished_default, 4 * m_owner.get_max_packet()));
    if (!m_http.listen_tcp(m_owner.get_bind_address(), m_owner.effective_port(), m_owner.get_shards() > 1, false, why))
        return false;
    m_loop.register_owner(this);
    m_http.start_accepting();
    // The tick waits for a first connection, unless there is work of its own to do without one.
    if (m_owner.get_keep_s() || !m_owner.get_archive().empty() || m_owner.get_scrub_s() || replica())
        arm_tick();
    // Once the log is open and the lane runs, so the tasks --schema adds are kept and done.
    if (m_schema.configured())
        reconcile_schema();
    schedule();
    return true;
}

void search_run::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    *m_alive = false;
    // A stop syncs what --fsync interval or never answered before the disk had it.
    bool synced = true;
    if (m_owner.fsync_mode() != socketley::persist::sync_mode::always)
        for (auto& [uid, ix] : m_indexes)
            if (ix->journal && !ix->journal->sync_now())
            {
                synced = false;
                LOG_WARN(("search " + std::string(m_owner.get_name()) + ": index " + uid +
                          ": its journal could not be synced at the stop").c_str());
            }
    if (synced)
    {
        save_replica_seq_at_stop();
        save_raft_applied_at_stop();
    }
    if (m_peers)
        m_peers->stop();
    m_http.stop();
    if (m_notify)
        m_notify->stop();
    if (m_embed)
        m_embed->stop();
    export_stop();
    if (auto* mgr = m_owner.get_runtime_manager())
        mgr->requests().drop_origin(this);
    stop_replica();
    stop_cluster();
    if (m_bucket)
        m_bucket->stop();
    // The task lines and index writes already answered for are written before the lane goes, not dropped with it.
    // A merge not yet published is dropped: its files are no segment a manifest names.
    m_merge_lane.retire(m_loop);
    m_lane.stop_after_work();
    m_lane.retire(m_loop);
    m_log_lane.stop_after_work();
    m_log_lane.retire(m_loop);
    if (m_query_pool)
        m_query_pool->retire(m_loop);
    if (m_tick_armed)
        m_loop.submit_timeout_remove(&m_tick_req);
}

bool search_run::drained() const
{
    return m_loop.owner_drained(this) && (!m_cluster_wal_token || m_loop.token_inflight(m_cluster_wal_token) == 0);
}

void search_run::on_loop_turn()
{
    // --origins, read again when an edit changed it.
    if (m_origins_text != m_owner.get_origins() || !m_origins_read)
    {
        m_origins_text = std::string(m_owner.get_origins());
        m_origins = socketley::http::cors::origins::parse(m_origins_text.empty() ? "*" : m_origins_text);
        m_cors_known = false;
        m_origins_read = true;
    }
    m_http.on_loop_turn();
    // --replicate, followed from the address an edit gave it.
    if (!m_stopped && m_shard == 0 && m_replica_url != m_owner.get_replicate())
    {
        stop_replica();
        start_replica();
    }
    if (!m_stopped && m_replica.joinable())
        take_replicated();
    if (!m_replica_streams.empty())
        feed_replicas();
    if (m_embed_due && !m_stopped)
    {
        m_embed_due = false;
        pump_embeddings();
    }
    if (!m_stopped && m_shard == 0 && !m_declared.empty() && !replica() && !cluster_follower())
        pump_sources();
}

void search_run::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req)
        return;
    if (m_cluster && req == &m_cluster->tick_req)
    {
        m_cluster->tick_armed = false;
        cluster_tick();
        return;
    }
    if (m_notify && m_notify->owns(req))
    {
        m_notify->on_timer();
        return;
    }
    if (m_embed && m_embed->owns(req))
    {
        m_embed->on_timer();
        return;
    }
    if (req == &m_tick_req)
    {
        m_tick_armed = false;
        if (m_stopped)
            return;
        m_http.sweep(wall::now_sec_coarse(), idle_secs);
        ping_task_streams();
        ping_replicas();
        archive_tick();
        scrub_tick();
        export_tick();
        // --fsync interval: the journals' appends synced once a tick, within 5 s of their answers; a replica's
        // position written behind that sync, never ahead of it.
        if (m_owner.fsync_mode() == socketley::persist::sync_mode::interval)
        {
            save_replica_seq_synced();
            save_raft_applied_synced();
            for (auto& [uid, ix] : m_indexes)
                if (ix->journal)
                    ix->journal->sync_soon();
        }
        for (auto& [uid, ix] : m_indexes)
            for (auto& p : ix->parts)
                if (p)
                    p->collect();
        // An index written to nothing for 30 s has its RAM segments written out, one index a tick.
        if (!m_busy)
            for (auto& [uid, ix] : m_indexes)
                if (ix->journal && ix->parts[0] && ix->parts[0]->ram_docs() > 0 &&
                    now_ns() - ix->last_write_ns > 30'000'000'000LL)
                {
                    m_busy = true;
                    flush_index(uid, true, [this] {
                        m_busy = false;
                        schedule();
                    });
                    break;
                }
#if defined(__GLIBC__)
        // Neither searched nor written to for a tick, and some of either since the last trim: what the searches'
        // tables and the writes' batches left in the heap goes back to the kernel (start() keeps it there meanwhile).
        if (::in_worker_process())
        {
            const uint64_t searches = m_owner.m_stat_searches + m_owner.m_stat_writes;
            if (!m_busy && searches == m_trim_searches_seen && searches != m_trim_searches_done)
            {
                ::malloc_trim(0);
                m_trim_searches_done = searches;
            }
            m_trim_searches_seen = searches;
        }
#endif
        // An embedder left alone after a failure is tried again once its pause is over.
        m_embed_due = true;
        es_expire();
        retire_day_indexes();
        // Each index's bytes on disk, walked here once a tick rather than at each look at the stats.
        m_fig.disk.clear();
        for (const auto& [uid, ix] : m_indexes)
            m_fig.disk[uid] = file_bytes_under(index_dir(uid));
        if (m_schema.configured())
        {
            if (std::string why; !m_schema.refresh(read_schema, why))
                LOG_WARN(("search " + std::string(m_owner.get_name()) + ": --schema " + why).c_str());
            reconcile_schema();
        }
        arm_tick();
        return;
    }
    if (file_io::owns_type(req->type))
    {
        m_io.on_cqe(cqe);
        return;
    }
    m_http.on_cqe(req, cqe);
}

bool search_run::stream_takes(const std::optional<std::vector<std::string>>& patterns, const std::string& json,
                              std::optional<std::string>& index)
{
    if (!patterns)
        return true;
    // The event's index read once, for however many streams are held to patterns.
    if (!index)
    {
        index.emplace();
        jvalue t;
        if (json::json_reader(json, json::json_policy{64, true, false, false}).document(t))
            if (const jvalue* u = value_at(t, "indexUid"); u && u->k == jvalue::kind::string)
                *index = u->s;
    }
    return index->empty() ||
           std::any_of(patterns->begin(), patterns->end(), [&](const std::string& p) { return index_pattern_covers(p, *index); });
}

void search_run::open_task_stream(const std::shared_ptr<socketley::http::server_conn>& c, const request& r, const who& w)
{
    // At most sse::max_per_client streams an address, as the db's feeds are bounded.
    size_t mine = 0;
    std::erase_if(m_task_streams, [](const auto& w) { return w.expired(); });
    const std::string who_from = socketley::http::key_bar::client(c->peer, r.forwarded_for);
    for (const auto& w : m_task_streams)
        if (auto o = w.lock(); o && static_cast<const search_conn&>(*o).stream_from == who_from)
            ++mine;
    if (mine >= socketley::http::sse::max_per_client)
    {
        response busy;
        busy.status = 429;
        busy.body = api_fail("too_many_requests", "Too many task streams from this address.").json();
        answer(c, busy, r.origin);
        return;
    }
    std::string cors;
    if (!r.origin.empty())
        if (const auto a = socketley::http::cors::decide(m_origins, r.origin, false); a.allowed)
            cors = a.headers;
    c->out += socketley::http::sse::head(cors);
    uint64_t since = 0;
    std::string from = r.last_event_id;
    if (from.empty())
        for (const auto& [k, v] : query_object(r.query).members)
            if (k == "since")
                from = v.s;
    const bool resumes = !from.empty() && std::from_chars(from.data(), from.data() + from.size(), since).ec == std::errc{};
    // A stream resuming from before what is kept (or from another run's numbers) is told to read the tasks again.
    if (resumes && (since > m_task_event_seq || (!m_task_events.empty() && since + 1 < m_task_events.front().seq)))
        socketley::http::sse::event(c->out, std::to_string(m_task_event_seq), "reset", "{}");
    auto& held = static_cast<search_conn&>(*c);
    if (w.key && !w.master)
        held.stream_indexes = w.key->indexes;
    if (resumes && !(since > m_task_event_seq || (!m_task_events.empty() && since + 1 < m_task_events.front().seq)))
        for (const task_event& e : m_task_events)
            if (std::optional<std::string> index; e.seq > since && stream_takes(held.stream_indexes, e.json, index))
                socketley::http::sse::event(c->out, std::to_string(e.seq), e.name, e.json);
    c->waiting = true;
    c->keep_alive = true;
    held.stream_from = who_from;
    m_task_streams.push_back(c);
    m_http.flush(c);
}

void search_run::tell_task_streams(const task& t)
{
    const uint64_t seq = ++m_task_event_seq;
    std::string json = task_json(t);
    // Tasks end on shard 0; the streams the other shards hold hear of them from it.
    if (m_nshards > 1 && m_shard == 0 && m_peers)
    {
        const std::string payload = encode_task_event(seq, t.status, json);
        const uint64_t all = m_nshards >= 64 ? ~uint64_t{0} : (uint64_t{1} << m_nshards) - 1;
        socketley::ipc::each_peer(
            *m_peers, m_shard, m_nshards, all, [&payload](uint32_t) { return payload; },
            [](uint32_t, bool, std::string_view) {}, [] {}, m_alive);
    }
    take_task_event(seq, t.status, std::move(json));
}

void search_run::take_task_event(uint64_t seq, std::string name, std::string json)
{
    m_task_event_seq = std::max(m_task_event_seq, seq);
    task_event e{seq, std::move(name), std::move(json)};
    m_task_events.push_back(e);
    if (m_task_events.size() > 10000)
        m_task_events.pop_front();
    std::optional<std::string> index;
    std::erase_if(m_task_streams, [&](const auto& w) {
        auto c = w.lock();
        if (!c || c->dead)
            return true;
        // A reader that takes nothing is let go once a window is owed to it.
        if (c->out.size() > socketley::http::sse::window)
        {
            c->keep_alive = false;
            m_http.flush(c);
            return true;
        }
        if (!stream_takes(static_cast<const search_conn&>(*c).stream_indexes, e.json, index))
            return false;
        socketley::http::sse::event(c->out, std::to_string(e.seq), e.name, e.json);
        m_http.flush(c);
        return false;
    });
}

void search_run::ping_task_streams()
{
    std::erase_if(m_task_streams, [&](const auto& w) {
        auto c = w.lock();
        if (!c || c->dead)
            return true;
        socketley::http::sse::comment(c->out);
        m_http.flush(c);
        return false;
    });
}

void search_run::retire_day_indexes()
{
    // --keep: an index whose name ends in its day (logs-2026.11.22, events_2026-11-22) goes whole once that day is
    // older than the bound, as a time series rolls over without ILM (plan 6.2).
    const int64_t keep = m_owner.get_keep_s();
    if (!keep || m_shard != 0 || m_stopped || replica() || cluster_follower())
        return;
    const int64_t now_ms = now_ns() / 1'000'000;
    // The names first: a deletion can run at once and take its index out of m_indexes.
    std::vector<std::string> names;
    for (const auto& [uid, ix] : m_indexes)
        names.push_back(uid);
    for (const std::string& uid : names)
    {
        if (uid.size() < 11 || !find_index(uid))
            continue;
        const char sep = uid[uid.size() - 11];
        if (sep != '-' && sep != '.' && sep != '_')
            continue;
        std::string day = uid.substr(uid.size() - 10);
        if ((day[4] != '.' && day[4] != '-') || day[7] != day[4])
            continue;
        day[4] = day[7] = '-';
        int64_t start = 0;
        if (!parse_iso_date(day, start) || start + 86'400'000 + keep * 1000 > now_ms)
            continue;
        bool going = false;
        for (size_t at = open_from(); at < m_tasks.size(); ++at)
            going = going || (m_tasks[at]->index_uid == uid && m_tasks[at]->type == "indexDeletion" &&
                              (m_tasks[at]->status == "enqueued" || m_tasks[at]->status == "processing"));
        if (going)
            continue;
        // With --archive the index is kept in the bucket alone, once its copy there is whole; one read back stays a
        // day.
        if (m_bucket && m_nshards == 1)
        {
            if (const auto r = m_restored.find(uid); r != m_restored.end() && now_ns() - r->second < 86'400'000'000'000LL)
                continue;
            if (!freeze(uid))
                continue;
            LOG_INFO(("search " + std::string(m_owner.get_name()) + ": index " + uid +
                      " is past --keep and is kept in the archive alone").c_str());
        }
        else
            LOG_INFO(("search " + std::string(m_owner.get_name()) + ": index " + uid + " is past --keep and goes").c_str());
        es_delete_index(uid);
    }
}

void search_run::arm_tick()
{
    if (m_tick_armed || m_stopped)
        return;
    m_tick_req = io_request{};
    m_tick_req.owner = this;
    m_tick_req.type = op_timeout;
    m_tick_ts = {5, 0};
    m_tick_armed = m_loop.submit_timeout(&m_tick_ts, &m_tick_req);
}

std::shared_ptr<socketley::http::server_conn> search_run::make_conn()
{
    return std::make_shared<search_conn>();
}

void search_run::accepted(const std::shared_ptr<socketley::http::server_conn>&)
{
    arm_tick();
}

std::string search_run::stats() const
{
    uint64_t docs = 0, written = 0;
    for (const auto& [uid, ix] : m_indexes)
    {
        docs += ix->documents();
        for (size_t k = 0; k < ix->writes.size(); ++k)
            written += ix->writes[k];
    }
    size_t pending = 0;
    for (size_t at = open_from(); at < m_tasks.size(); ++at)
        pending += m_tasks[at]->status == "enqueued" || m_tasks[at]->status == "processing";
    std::string out = "indexes:" + std::to_string(m_indexes.size()) + "\ndocuments:" + std::to_string(docs) +
                      "\npartitions_written:" + std::to_string(written) +
                      "\ntasks_pending:" + std::to_string(pending) +
                      "\nsearches:" + std::to_string(m_owner.m_stat_searches) +
                      "\nwrites:" + std::to_string(m_owner.m_stat_writes) +
                      "\ntasks_failed:" + std::to_string(m_owner.m_stat_tasks_failed) +
                      "\nrefused:" + std::to_string(m_owner.m_stat_refused) + "\n";
    const auto line = [&](std::string_view key, std::string_view tail, uint64_t v) {
        out.append(key).append(tail).append(":").append(std::to_string(v)).append("\n");
    };
    // Each index: its documents, segments, bytes on disk as the last tick walked them and in memory.
    for (const auto& [uid, ix] : m_indexes)
    {
        size_t segs = 0;
        for (const auto& v : ix->views())
            segs += v->segs.size();
        line("documents_", uid, ix->documents());
        line("segments_", uid, segs);
        const auto d = m_fig.disk.find(uid);
        line("disk_bytes_", uid, d == m_fig.disk.end() ? 0 : d->second);
        line("memory_bytes_", uid, ix->memory());
    }
    std::map<std::string, uint64_t> by_status;
    for (const auto& t : m_tasks)
        ++by_status[t->status];
    for (const char* s : {"enqueued", "processing", "succeeded", "failed", "canceled"})
        line("task_status_", s, by_status[s]);
    if (replica())
    {
        std::lock_guard lk(m_replica_mu);
        out += "replica_of:" + std::string(m_owner.get_replicate()) + "\nreplica_state:" + m_replica_state + "\n";
        line("replica_task", "", m_replica_seq.load());
        line("replicated", "", m_replicated);
        line("replica_resets", "", m_replica_resets);
        // A fleet's replica of a search serves once it follows its primary: the indexes are loaded before any of this.
        line("cluster_ready", "", m_replica_state == "following" ? 1 : 0);
    }
    line("replica_streams", "", m_replica_streams.size());
    if (m_cluster)
    {
        const auto& n = *m_cluster->node;
        out += "cluster_node:" + m_cluster->self + "\ncluster_role:" +
               (n.current_role() == socketley::raft::role::leader ? "leader" : n.leader() ? "follower" : "candidate") +
               "\ncluster_leader:" + (n.current_role() == socketley::raft::role::leader ? m_cluster->self : cluster_leader_url()) + "\n";
        line("cluster_term", "", n.term());
        line("cluster_commit", "", n.commit_index());
        line("cluster_applied", "", m_cluster->applied);
        // A node of a search cluster serves once it knows a leader and holds every task the cluster has committed.
        line("cluster_ready", "",
             (n.current_role() == socketley::raft::role::leader || n.leader()) && m_cluster->applied >= n.commit_index() ? 1 : 0);
        line("cluster_messages_sent", "", m_cluster->sent);
        line("cluster_messages_received", "", m_cluster->received);
        line("cluster_messages_dropped", "", m_cluster->dropped);
        line("cluster_writes_lost", "", m_cluster->lost);
        line("cluster_members", "", n.voters().size());
        line("cluster_snapshots", "", m_cluster->snapshots);
        line("cluster_restores", "", m_cluster->restores);
        line("cluster_restore_copies", "", m_cluster->restore_copies);
        line("cluster_restore_tasks", "", m_cluster->restore_tasks);
        line("cluster_restoring", "", m_cluster->restoring ? 1 : 0);
    }
    if (m_bucket)
    {
        const auto& b = m_bucket->fig();
        line("archive_files_put", "", b.put);
        line("archive_bytes_put", "", b.put_bytes);
        line("archive_files_got", "", b.got);
        line("archive_failures", "", b.failures);
        line("archive_frozen_indexes", "", m_frozen.size());
        line("archive_frozen", "", m_frozen_count);
        line("archive_restored", "", m_restored_count);
    }
    if (m_owner.get_scrub_s())
    {
        line("scrub_files", "", m_scrubbed);
        line("scrub_errors", "", m_scrub_errors);
        line("scrub_repaired", "", m_scrub_repaired);
    }
    for (size_t i = 0; i < m_fig.ops.size(); ++i)
        if (m_fig.ops[i])
            line("op_", figures::op_names[i], m_fig.ops[i]);
    for (size_t i = 0; i < m_fig.apis.size(); ++i)
        if (m_fig.apis[i])
            line("api_", figures::api_names[i], m_fig.apis[i]);
    for (size_t i = 0; i < m_fig.codes.size(); ++i)
        if (m_fig.codes[i])
            line("code_", std::to_string(i), m_fig.codes[i]);
    for (const auto& [k, v] : m_fig.no_hits)
        line("no_hits_", k, v);
    if (m_embed)
    {
        const auto& e = m_embed->fig();
        line("embed_requests", "", e.requests);
        line("embed_failures", "", e.failures);
        line("embed_retries", "", e.retries);
        line("embed_texts", "", e.texts);
        line("embed_cache_hits", "", e.cache_hits);
        line("embed_cache_misses", "", e.cache_misses);
        line("embed_queries_late", "", e.queries_late);
        line("embed_cache_bytes", "", m_embed->cache_size());
        uint64_t pending = 0;
        for (const auto& [uid, ix] : m_indexes)
        {
            uint64_t vectors = 0, docs = 0;
            std::map<std::string, uint64_t> waiting;
            embedding_counts(*ix, vectors, docs, waiting);
            for (const auto& [name, n] : waiting)
                pending += n;
        }
        line("embed_pending", "", pending);
    }
    for (const auto& [uid, src] : m_sources)
    {
        line("source_changes_", uid, src.changes);
        line("source_applied_", uid, src.applied);
        out += "source_state_" + uid + ":" + src.state + (src.asking ? " (asking)" : "") + "\n";
    }
    line("merges", "", m_fig.merges);
    line("merge_bytes", "", m_fig.merge_bytes);
    line("keys_refused", "", m_fig.keys_refused);
    line("live_changes", "", m_fig.live_changes);
    const auto cache = doc_cache_counts();
    line("cache_hits", "", cache.hits);
    line("cache_misses", "", cache.misses);
    line("cache_bytes", "", doc_cache_held());
    line("fetch_bytes", "", cache.read_bytes);
    line("cache_passed", "", cache.passed);
    line("cache_loop_reads", "", cache.loop_reads);
    m_fig.search_time.put(out, "search_latency");
    m_fig.task_time.put(out, "task_latency");
    return out;
}

// ---- keys ----

bool search_run::reload_keys(std::string& why)
{
    const int64_t now = wall::now_sec_coarse();
    if (now == m_keys_checked)
        return true;
    m_keys_checked = now;
    const std::string path(m_owner.get_keys_path());
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0)
    {
        why = "the keys file " + path + " cannot be read";
        return false;
    }
    // By nanoseconds and size, so a key taken out in the second the file was last read is gone at the next look.
    const int64_t stamp = st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
    if (stamp == m_keys_mtime && st.st_size == m_keys_size)
        return true;
    std::string text;
    if (!read_whole_file(path, text))
    {
        why = "the keys file " + path + " cannot be read";
        return false;
    }
    std::vector<file_key> keys;
    size_t at = 0;
    while (at < text.size())
    {
        size_t nl = text.find('\n', at);
        if (nl == std::string::npos)
            nl = text.size();
        std::string line = text.substr(at, nl - at);
        at = nl + 1;
        if (const size_t hash = line.find('#'); hash != std::string::npos)
            line.resize(hash);
        std::vector<std::string> words;
        size_t w = 0;
        while (w < line.size())
        {
            while (w < line.size() && (line[w] == ' ' || line[w] == '\t' || line[w] == '\r'))
                ++w;
            const size_t start = w;
            while (w < line.size() && line[w] != ' ' && line[w] != '\t' && line[w] != '\r')
                ++w;
            if (w > start)
                words.push_back(line.substr(start, w - start));
        }
        if (words.empty())
            continue;
        if (words.size() < 2 || words.size() > 3 || (words.size() == 3 && words[2] != "admin") || words[1].size() < 16)
        {
            why = "--keys requires lines of `name secret [admin]`, each secret at least 16 characters";
            return false;
        }
        keys.push_back({words[0], words[1], words.size() == 3});
    }
    m_file_keys = std::move(keys);
    m_keys_mtime = stamp;
    m_keys_size = st.st_size;
    return true;
}

const std::string& search_run::master_key() const
{
    static const std::string none;
    for (const auto& k : m_file_keys)
        if (k.admin)
            return k.secret;
    return none;
}

const std::string& search_run::key_of(const api_key& k) const
{
    // Derived once a key and kept while the master key is the one it was derived from: a request compares, no more.
    const std::string& master = master_key();
    if (master != m_derived_from)
    {
        m_derived.clear();
        m_derived_from = master;
    }
    const auto [it, made] = m_derived.try_emplace(k.uid);
    if (made)
    {
        const std::string mac = socketley::crypto::hmac_sha256(master, k.uid);
        static const char* hex = "0123456789abcdef";
        for (const unsigned char c : mac)
        {
            it->second += hex[c >> 4];
            it->second += hex[c & 15];
        }
    }
    return it->second;
}

void search_run::save_keys()
{
    const std::string path = m_dir + "/keys.json";
    m_keys_wait = m_keys_wait || m_nshards > 1;
    // The lane also builds every batch, so a write of the file as it was sixty keys ago is not queued before one.
    bool start = false;
    {
        std::lock_guard lock(m_keys_write->mu);
        m_keys_write->next = keys_json();
        start = !m_keys_write->running;
        m_keys_write->running = true;
    }
    if (start)
        m_lane.submit(0, [path, w = m_keys_write] {
            for (;;)
            {
                std::string out;
                {
                    std::lock_guard lock(w->mu);
                    if (!w->next)
                    {
                        w->running = false;
                        return;
                    }
                    out = std::move(*w->next);
                    w->next.reset();
                }
                replace_file(path, out, durability::data_and_dir);
            }
        }, [] {});
    // In a cluster the leader's change goes to every node through the log.
    if (m_cluster)
        cluster_keys_changed();
}

std::string search_run::keys_json() const
{
    std::string out = "[";
    for (size_t i = 0; i < m_api_keys.size(); ++i)
    {
        const api_key& k = m_api_keys[i];
        if (i)
            out += ',';
        out += "{\"uid\":" + jstr(k.uid) + ",\"name\":" + (k.has_name ? jstr(k.name) : "null") +
               ",\"description\":" + (k.has_description ? jstr(k.description) : "null") + ",\"actions\":[";
        for (size_t a = 0; a < k.actions.size(); ++a)
            out += (a ? "," : "") + jstr(k.actions[a]);
        out += "],\"indexes\":[";
        for (size_t a = 0; a < k.indexes.size(); ++a)
            out += (a ? "," : "") + jstr(k.indexes[a]);
        out += "],\"expiresAt\":" + jstr(k.expires_at) + ",\"expiresS\":\"" + std::to_string(k.expires_s) +
               "\",\"createdNs\":\"" + std::to_string(k.created_ns) + "\",\"updatedNs\":\"" +
               std::to_string(k.updated_ns) + "\"}";
    }
    out += "]";
    return out;
}

void search_run::save_meta()
{
    std::string out = "{";
    bool first = true;
    for (const auto& [uid, ix] : m_indexes)
    {
        if (!first)
            out += ',';
        first = false;
        out += jstr(uid) + ":{\"createdAt\":\"" + std::to_string(ix->created_ns) + "\",\"updatedAt\":\"" +
               std::to_string(ix->updated_ns) + "\",\"partitions\":" + std::to_string(ix->partitions) + "}";
    }
    for (const auto& [uid, kept] : m_unopened)
        if (!m_indexes.count(uid))
        {
            out += std::string(first ? "" : ",") + jstr(uid) + ":" + kept;
            first = false;
        }
    out += "}";
    const std::string path = m_dir + "/indexes.json";
    const bool sync = m_owner.fsync_mode() != socketley::persist::sync_mode::never;
    m_lane.submit(0, [path, out, sync] { replace_file(path, out, sync ? durability::data_and_dir : durability::none); },
                  [] {});
}

// ---- who asks ----

namespace
{

bool action_covers(const std::string& granted, const std::string& wanted)
{
    if (granted == "*" || granted == wanted)
        return true;
    if (granted == "*.get")
        return wanted.size() > 4 && wanted.compare(wanted.size() - 4, 4, ".get") == 0 && wanted != "keys.get";
    if (granted.size() > 2 && granted.compare(granted.size() - 2, 2, ".*") == 0)
        return wanted.compare(0, granted.size() - 1, granted, 0, granted.size() - 1) == 0;
    return false;
}

}   // namespace

std::optional<api_error> search_run::authenticate(const request& r, const std::string& action, who& w)
{
    auto e = authenticate_key(r, action, w);
    // A search that shows no key that holds still reaches an index --schema made public.
    if (e && action == "search" && any_open_index())
    {
        w = who{};
        w.anyone = true;
        w.refusal = *e;
        return std::nullopt;
    }
    return e;
}

const schema_line* search_run::declared(std::string_view uid) const
{
    const auto it = m_declared.find(uid);
    return it == m_declared.end() ? nullptr : &it->second;
}

bool search_run::any_open_index() const
{
    return std::any_of(m_declared.begin(), m_declared.end(),
                       [](const auto& d) { return open_to_anyone(d.second.access); });
}

void search_run::reconcile_schema()
{
    // In force before the tasks below run, which may be at once and read the line (partitions=) as they make an index.
    std::map<std::string, schema_line, std::less<>> next;
    for (const schema_line& l : m_schema.value())
        next.emplace(l.uid, l);
    const auto before = std::exchange(m_declared, std::move(next));
    for (const schema_line& l : m_schema.value())
    {
        const auto was = before.find(l.uid);
        const schema_line* prev = was == before.end() ? nullptr : &was->second;
        // In a cluster the leader makes what a line asks for, whichever node led when the line was read.
        bool changed = !prev || prev->text != l.text;
        if (m_cluster)
        {
            const auto led = m_schema_led.find(l.uid);
            changed = !cluster_follower() && (led == m_schema_led.end() || led->second != l.text);
        }
        if (changed)
        {
            if (m_cluster)
                m_schema_led[l.uid] = l.text;
            api_index* ix = find_index(l.uid);
            bool making = false;
            for (size_t at = open_from(); at < m_tasks.size(); ++at)
                making = making || (m_tasks[at]->type == "indexCreation" && m_tasks[at]->index_uid == l.uid &&
                                    (m_tasks[at]->status == "enqueued" || m_tasks[at]->status == "processing"));
            if (!ix && !making)
            {
                task t;
                t.type = "indexCreation";
                t.index_uid = l.uid;
                if (!l.pk.empty())
                    t.primary_key = l.pk;
                t.details = "{\"primaryKey\":" + (t.primary_key ? jstr(*t.primary_key) : std::string("null")) + "}";
                enqueue(std::move(t));
            }
            // The settings applied only where they change something, so a restart adds no task.
            bool changes = l.settings != "{}";
            if (changes && ix)
            {
                jvalue now, patch;
                json::json_reader(ix->settings_json, json::json_policy{64, true, false, false}).document(now);
                json::json_reader(l.settings, json::json_policy{64, true, false, false}).document(patch);
                api_error err;
                std::string before, after;
                write_json(before, now);
                changes = merge_settings(now, patch, "", err) && (write_json(after, now), after != before);
            }
            if (changes)
            {
                task t;
                t.type = "settingsUpdate";
                t.index_uid = l.uid;
                t.body = "\n" + l.settings;
                t.details = l.settings;
                enqueue(std::move(t));
            }
        }
    }
}

std::optional<api_error> search_run::authenticate_key(const request& r, const std::string& action, who& w)
{
    w = who{};
    if (r.trusted)
    {
        w.master = true;
        return std::nullopt;
    }
    const bool keys_route = action.rfind("keys.", 0) == 0;
    if (m_owner.get_anonymous() || (m_file_keys.empty() && m_owner.get_keys_path().empty() && !m_idp.enabled()))
    {
        if (keys_route)
            return api_fail("missing_master_key", "Meilisearch is running without a master key. To access this API "
                                                  "endpoint, you must have set a master key at launch.");
        w.master = true;
        return std::nullopt;
    }
    std::string why;
    if (!reload_keys(why))
        LOG_WARN(("search " + std::string(m_owner.get_name()) + ": " + why).c_str());
    // A shard other than 0 takes the keys shard 0 wrote through /keys, the file looked at once a second (as --keys
    // is) and once more for a key that matches none, so a key shard 0 just made holds here at once.
    const auto shard_keys = [&](bool now_too) {
        const int64_t now = wall::now_sec_coarse();
        if (m_shard == 0 || (!now_too && now == m_keys_json_checked))
            return false;
        m_keys_json_checked = now;
        struct stat st{};
        const int64_t mt = ::stat((m_dir + "/keys.json").c_str(), &st) == 0
                               ? st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec
                               : -1;
        if (mt == m_keys_json_mtime)
            return false;
        load_api_keys();
        return true;
    };
    shard_keys(false);
    if (r.authorization.rfind("Bearer", 0) != 0)
        return api_fail("missing_authorization_header",
                        "The Authorization header is missing. It must use the bearer authorization method.");
    std::string_view token = std::string_view(r.authorization).substr(6);
    if (!token.empty() && token.front() == ' ')
        token.remove_prefix(1);
    const api_error invalid = api_fail("invalid_api_key", "The provided API key is invalid.");
    if (token.empty())
        return invalid;
    for (const auto& k : m_file_keys)
        if (socketley::crypto::secure_equal(k.secret, token))
        {
            if (k.admin)
            {
                w.master = true;
                return std::nullopt;
            }
            // A key of --keys that is not admin searches every index and reads its own.
            w.search_only = true;
            if (action != "search" && action != "version" && action != "indexes.get" && action != "settings.get" &&
                action != "documents.get" && action != "stats.get")
                return invalid;
            return std::nullopt;
        }
    const int64_t now_s = wall::now_sec();
    // The keys made through /keys are derived from the master key, so none holds without one.
    const bool derived = !master_key().empty();
    const auto made_key = [&]() -> const api_key* {
        for (const auto& k : m_api_keys)
            if (derived && socketley::crypto::secure_equal(key_of(k), token))
                return &k;
        return nullptr;
    };
    const api_key* found = made_key();
    if (!found && shard_keys(true))
        found = made_key();
    if (found)
        {
            const api_key& k = *found;
            if (k.expires_s && now_s >= k.expires_s)
                return invalid;
            bool allowed = false;
            for (const auto& a : k.actions)
                allowed = allowed || action_covers(a, action);
            if (!allowed)
                return invalid;
            w.key = &k;
            return std::nullopt;
        }
    if (action == "search" && std::count(token.begin(), token.end(), '.') == 2)
    {
        // An access token of --idp, which no key signed; one that is neither is a tenant token's error.
        if (m_idp.enabled() && m_idp.check_bearer(token, w.account))
        {
            w.idp = true;
            return std::nullopt;
        }
        if (master_key().empty())
            return invalid;
        return tenant_token(token, w);
    }
    return invalid;
}

bool search_run::credential_known(const std::string& authorization, api_error& why)
{
    who w;
    request probe;
    probe.authorization = authorization;
    const std::string_view secret = !authorization.starts_with("Bearer") ? std::string_view()
                                    : std::string_view(authorization).substr(authorization.size() > 6 && authorization[6] == ' ' ? 7 : 6);
    // Every kind of credential may search, so asking for a search finds each but a key made for other actions alone.
    const auto refused = authenticate_key(probe, "search", w);
    if (!refused)
        return true;
    why = *refused;
    if (secret.empty())
        return false;
    if (m_cluster && socketley::crypto::secure_equal(m_cluster->key, secret))
        return true;
    if (master_key().empty())
        return false;
    // A scoped Typesense key is base64 of an HMAC under its parent, the parent's first four characters and its
    // parameters.
    std::string scoped;
    const bool is_scoped = socketley::base64::decode(secret, scoped) && scoped.size() > 48;
    const int64_t now_s = wall::now_sec();
    for (const api_key& k : m_api_keys)
    {
        const std::string own = key_of(k);
        if (socketley::crypto::secure_equal(own, secret))
            return !(k.expires_s && now_s >= k.expires_s);
        if (is_scoped && own.starts_with(std::string_view(scoped).substr(44, 4)) &&
            socketley::crypto::secure_equal(
                socketley::base64::encode(socketley::crypto::hmac_sha256(own, std::string_view(scoped).substr(48))),
                std::string_view(scoped).substr(0, 44)))
            return true;
    }
    return false;
}

bool search_run::admits_head(const std::shared_ptr<socketley::http::server_conn>& c, request& r, bool typesense_key,
                             std::string_view ts_key)
{
    // A preflight asks no key, and a search of an index --schema made public is anyone's.
    if (r.method == "OPTIONS" || any_open_index())
        return true;
    r.parts = path_parts(r.path);
    const std::string_view api = api_of(r, typesense_key);
    // The credential as the request's API carries it and as that API's route hands it to the keys.
    const std::string shown = api == "typesense"       ? "Bearer " + ts_secret(r, ts_key)
                              : api == "elasticsearch" ? es_bearer(r.authorization)
                                                       : r.authorization;
    static_cast<search_conn&>(*c).coding = {};
    const std::string from = m_owner.get_keys_path().empty() || (r.authorization.empty() && !typesense_key)
                                 ? std::string()
                                 : socketley::http::key_bar::client(c->peer, r.forwarded_for);
    response no;
    api_error why;
    if (const int64_t left = m_wrong_keys.barred_for(from))
    {
        no.status = 429;
        no.body = api_fail("too_many_requests", "Too many wrong API keys from this address.").json();
        no.extra = "Retry-After: " + std::to_string(left) + "\r\n";
    }
    else if (credential_known(shown, why))
        return true;
    else if (api == "typesense")
    {
        no.status = 401;
        no.body = "{\"message\":\"Forbidden - a valid `x-typesense-api-key` header must be sent.\"}";
    }
    else if (api == "elasticsearch")
    {
        es_error e;
        e.status = 401;
        e.type = "security_exception";
        e.reason = "unable to authenticate: " + why.message;
        no = es_fail(r, e);
    }
    else
    {
        no.status = why.status;
        no.body = why.json();
    }
    if (no.status != 429)
    {
        m_wrong_keys.missed(from);
        ++m_fig.keys_refused;
    }
    answer(c, no, r.origin);
    return false;
}

std::string search_run::idp_filter(const api_index& ix, const who& w)
{
    const auto quoted = [](std::string_view v) {
        std::string q = "\"";
        for (const char c : v)
        {
            if (c == '"' || c == '\\')
                q += '\\';
            q += c;
        }
        return q + "\"";
    };
    const std::string& t = ix.tenant_filter;
    std::string out;
    for (size_t i = 0; i < t.size();)
    {
        const auto put = [&](std::string_view name, const std::string& with) {
            if (t.compare(i, name.size(), name) != 0)
                return false;
            out += with;
            i += name.size();
            return true;
        };
        // The groups wait for the standing file to carry them (mesh L1b); until then an account is in none.
        if (put("{sub}", quoted(w.account.sub)) || put("{username}", quoted(w.account.username)) ||
            put("{email}", quoted(w.account.email)) || put("{groups}", "[]") ||
            put("{admin}", w.account.admin ? "true" : "false"))
            continue;
        out += t[i++];
    }
    return out;
}

bool search_run::asker_filters(const who& w, const api_index& ix, std::vector<filter_node>& out, api_error& err) const
{
    // An idp token's search is held to the index's tenantFilter, which may_index() found set.
    const schema_line* decl = declared(ix.uid);
    const bool whole = decl && (decl->access == index_access::shared || open_to_anyone(decl->access));
    if (w.idp && !(whole && ix.tenant_filter.empty()))
    {
        if (ix.tenant_filter.empty())
        {
            err = api_fail("invalid_api_key", "The index `" + ix.uid + "` has no `" + std::string(tenant_filter_setting) +
                                                  "`, so an idp token cannot search it.");
            return false;
        }
        jvalue f;
        f.k = jvalue::kind::string;
        f.s = idp_filter(ix, w);
        if (!read_filter(f, out, err, "invalid_search_filter"))
            return false;
    }
    // A tenant token's rule for this index: the exact uid, else the longest pattern.
    if (w.tenant)
    {
        const std::string& uid = ix.uid;
        const std::pair<std::string, std::string>* best = nullptr;
        for (const auto& rule : w.rules)
        {
            const bool exact = rule.first == uid;
            const bool covers = exact || rule.first == "*" ||
                                (rule.first.back() == '*' &&
                                 uid.compare(0, rule.first.size() - 1, rule.first, 0, rule.first.size() - 1) == 0);
            if (covers && (!best || exact || (best->first != uid && rule.first.size() > best->first.size())))
                best = &rule;
        }
        if (best && !best->second.empty())
        {
            jvalue f;
            // A rule that does not read is no licence to read everything.
            if (!json::json_reader(best->second, json::json_policy{64, false, false, true}).document(f))
            {
                err = api_fail("invalid_search_filter", "The tenant token's filter for `" + uid + "` is not JSON.");
                return false;
            }
            if (!read_filter(f, out, err, "invalid_search_filter"))
                return false;
        }
    }
    return true;
}

std::optional<api_error> search_run::tenant_token(std::string_view token, who& w)
{
    const auto fail = [](std::string why) {
        return api_fail("invalid_api_key", "Could not decode tenant token, " + why + ".");
    };
    const size_t d1 = token.find('.'), d2 = token.find('.', d1 + 1);
    std::string head_text, body_text, sig;
    if (!socketley::base64url::decode(token.substr(0, d1), head_text) ||
        !socketley::base64url::decode(token.substr(d1 + 1, d2 - d1 - 1), body_text) ||
        !socketley::base64url::decode(token.substr(d2 + 1), sig))
        return fail("JSON error: expected value at line 1 column 1");
    jvalue head, body;
    if (!json::json_reader(head_text, json::json_policy{8, true, false, true}).document(head) ||
        !json::json_reader(body_text, json::json_policy{16, true, false, true}).document(body))
        return fail("JSON error: expected value at line 1 column 1");
    const jvalue* alg = value_at(head, "alg");
    if (!alg || alg->k != jvalue::kind::string)
        return fail("JSON error: missing field `alg`");
    const EVP_MD* md = alg->s == "HS256" ? EVP_sha256() : alg->s == "HS384" ? EVP_sha384() : alg->s == "HS512" ? EVP_sha512() : nullptr;
    if (!md)
        return fail("InvalidAlgorithm");
    const jvalue* uid = value_at(body, "apiKeyUid");
    if (!uid)
        return fail("JSON error: missing field `apiKeyUid`");
    const jvalue* rules = value_at(body, "searchRules");
    if (!rules)
        return fail("JSON error: missing field `searchRules`");
    if (value_at(body, "aud"))
        return fail("InvalidAudience");
    const api_key* parent = nullptr;
    for (const auto& k : m_api_keys)
        if (uid->k == jvalue::kind::string && k.uid == uid->s)
            parent = &k;
    if (!parent || master_key().empty())
        return api_fail("invalid_api_key", "The provided API key is invalid.");
    const std::string mac = socketley::crypto::hmac(md, key_of(*parent), token.substr(0, d2));
    if (!socketley::crypto::secure_equal(mac, sig))
        return fail("InvalidSignature");
    if (const jvalue* exp = value_at(body, "exp"); exp && exp->k != jvalue::kind::null)
    {
        int64_t e = 0;
        if (exp->k != jvalue::kind::number || std::from_chars(exp->s.data(), exp->s.data() + exp->s.size(), e).ec != std::errc{})
            return fail("JSON error: invalid type: expected i64");
        const int64_t now = wall::now_sec();
        if (now > e)
            return api_fail("invalid_api_key", "Tenant token expired. Was valid up to `" + std::to_string(e) +
                                                   "` and we're now `" + std::to_string(now) + "`.");
    }
    if (parent->expires_s && wall::now_sec() >= parent->expires_s)
        return api_fail("invalid_api_key", "The provided API key is invalid.");
    bool search = false;
    for (const auto& a : parent->actions)
        search = search || action_covers(a, "search");
    if (!search)
        return api_fail("invalid_api_key", "The provided API key is invalid.");
    w.key = parent;
    w.tenant = true;
    if (rules->k == jvalue::kind::array)
    {
        for (const auto& r : rules->items)
            if (r.k == jvalue::kind::string)
                w.rules.push_back({r.s, std::string()});
    }
    else if (rules->k == jvalue::kind::object)
    {
        for (const auto& [pattern, rule] : rules->members)
        {
            std::string filter;
            if (const jvalue* f = rule.k == jvalue::kind::object ? value_at(rule, "filter") : nullptr)
                write_json(filter, *f);
            w.rules.push_back({pattern, filter});
        }
    }
    else
        return fail("JSON error: data did not match any variant of untagged enum SearchRules");
    return std::nullopt;
}

std::optional<api_error> search_run::may_index(const who& w, const std::string& uid, bool search)
{
    (void)search;
    if (w.anyone)
    {
        if (const schema_line* d = declared(uid); d && open_to_anyone(d->access))
            return std::nullopt;
        return w.refusal;
    }
    if (w.idp)
    {
        const api_index* ix = find_index(uid);
        const schema_line* d = declared(uid);
        if (d && (d->access == index_access::shared || open_to_anyone(d->access)))
            return std::nullopt;
        if (ix && ix->tenant_filter.empty())
            return api_fail("invalid_api_key", "The index `" + uid + "` has no `" + std::string(tenant_filter_setting) +
                                                   "`, so an idp token cannot search it.");
        return std::nullopt;
    }
    if (w.master || w.search_only || !w.key)
        return std::nullopt;
    if (w.tenant)
    {
        bool in_rules = false;
        for (const auto& [p, f] : w.rules)
            in_rules = in_rules || index_pattern_covers(p, uid);
        if (!in_rules)
        {
            std::vector<std::string> names;
            for (const auto& [p, f] : w.rules)
                names.push_back(p);
            std::sort(names.begin(), names.end());
            std::string list;
            for (size_t i = 0; i < names.size(); ++i)
                list += (i ? ", " : "") + jstr(names[i]);
            return api_fail("invalid_api_key", "The provided tenant token cannot acces the index `" + uid +
                                                   "`, allowed indexes are [" + list + "].");
        }
    }
    for (const auto& p : w.key->indexes)
        if (index_pattern_covers(p, uid))
            return std::nullopt;
    if (w.tenant)
        return api_fail("invalid_api_key", "The API key used to generate this tenant token cannot acces the index `" + uid + "`.");
    std::vector<std::string> names = w.key->indexes;
    std::sort(names.begin(), names.end());
    std::string list;
    for (size_t i = 0; i < names.size(); ++i)
        list += (i ? ", " : "") + jstr(names[i]);
    return api_fail("invalid_api_key", "The API key cannot acces the index `" + uid + "`, authorized indexes are [" + list + "].");
}

// ---- HTTP ----

const socketley::http::cors::answer& search_run::cors_for(std::string_view origin)
{
    if (!m_cors_known || m_cors_origin != origin)
    {
        m_cors_answer = socketley::http::cors::decide(m_origins, origin, false);
        m_cors_origin.assign(origin);
        m_cors_known = true;
    }
    return m_cors_answer;
}

search_run::response search_run::leader_lost(std::string_view api) const
{
    // Retry-After as when there is no leader: the write was never committed, and its uid may name another task now.
    const std::string why = "The cluster's leader changed before the write was committed; send it again.";
    response out;
    out.status = 503;
    out.extra = "Retry-After: 1\r\n";
    if (api == "elasticsearch")
        out.body = "{\"error\":{\"root_cause\":[{\"type\":\"cluster_block_exception\",\"reason\":" + jstr(why) +
                   "}],\"type\":\"cluster_block_exception\",\"reason\":" + jstr(why) + "},\"status\":503}";
    else if (api == "typesense")
        out.body = "{\"message\":" + jstr(why) + "}";
    else
    {
        api_error e = api_fail("internal", why);
        e.status = 503;
        out.body = e.json();
    }
    return out;
}

void search_run::answer(const std::shared_ptr<socketley::http::server_conn>& c, const response& r, std::string_view origin)
{
    // An answer sent by a path that did not wait for its proposals' commit leaves none for the next request.
    if (m_commit_conn == c.get())
    {
        m_commit_wait.clear();
        m_commit_conn = nullptr;
    }
    if (r.status >= 400)
        ++m_owner.m_stat_refused;
    std::string& o = c->out;
    // Appended piece by piece: a head is written for every answer, and none of it needs a string of its own.
    const auto number = [&o](uint64_t n) {
        char digits[20];
        const auto end = std::to_chars(digits, digits + sizeof digits, n).ptr;
        o.append(digits, static_cast<size_t>(end - digits));
    };
    o += "HTTP/1.1 ";
    number(static_cast<uint64_t>(r.status));
    o += ' ';
    o += socketley::http::status_text(r.status);
    o += "\r\n";
    if (!r.body.empty() && r.extra.find("Content-Type:") == std::string::npos)
        o += "Content-Type: application/json\r\n";
    // An answer goes out in the coding its client takes (meilisearch-go with WithContentEncoding reads every one in
    // it).
    const std::string_view coding = static_cast<const search_conn&>(*c).coding;
    const std::string coded = coding.empty() || r.body.empty() ? std::string() : socketley::http::encode_body(coding, r.body);
    const std::string& body = coded.empty() ? r.body : coded;
    if (!coded.empty())
    {
        o += "Content-Encoding: ";
        o += coding;
        o += "\r\n";
    }
    o += "Content-Length: ";
    number(body.size());
    o += "\r\nVary: Origin, Access-Control-Request-Method, Access-Control-Request-Headers, Accept-Encoding\r\n";
    if (!origin.empty())
        if (const auto& a = cors_for(origin); a.allowed)
            o += a.headers;
    o += r.extra;
    if (!c->keep_alive)
        o += "Connection: close\r\n";
    o += "\r\n";
    o += body;
}

void search_run::count_request(const request& r, std::string_view api, int status, int64_t started_ns)
{
    const auto& p = r.parts;
    // As figures::op_names orders them.
    enum { facet, get, multi, other, search, settings, write };
    const int op = p.empty()                                   ? other
                   : p[0] == "multi-search"                    ? multi
                   : p.size() == 3 && p[2] == "search"         ? search
                   : p.size() == 3 && p[2] == "facet-search"   ? facet
                   : p.size() >= 3 && p[2] == "settings"       ? settings
                   : r.method == "GET" || r.method == "HEAD"   ? get
                                                               : write;
    ++m_fig.ops[static_cast<size_t>(op)];
    const std::string_view said = r.trusted ? std::string_view("lua") : api;
    for (size_t i = 0; i < figures::api_names.size(); ++i)
        if (figures::api_names[i] == said)
            ++m_fig.apis[i];
    if (status >= 0 && static_cast<size_t>(status) < m_fig.codes.size())
        ++m_fig.codes[static_cast<size_t>(status)];
    if (started_ns && (op == search || op == multi || op == facet))
        m_fig.search_time.observe(static_cast<uint64_t>(started_ns), static_cast<uint64_t>(mono_ns()));
}

std::string_view search_run::api_of(const request& r, bool typesense_key)
{
    // As plan 7.5 orders it: Typesense by its header or its paths, Meilisearch by its paths, then Elasticsearch, whose
    // index names cannot begin with `_` nor be one of Meilisearch's paths.
    const std::string_view first = r.parts.empty() ? std::string_view() : std::string_view(r.parts[0]);
    if (typesense_key || first == "collections" || first == "multi_search" || first == "aliases")
        return "typesense";
    static constexpr std::string_view meili[] = {"indexes",   "multi-search", "keys",         "tasks",
                                                  "batches",   "health",       "version",      "stats",
                                                  "dumps",     "snapshots",    "swap-indexes", "experimental-features",
                                                  "metrics",   "webhooks",     "chats",        "dynamic-search-rules",
                                                  "render-template", "network"};
    for (const std::string_view m : meili)
        if (first == m)
            return "meilisearch";
    if (r.parts.empty())
        return r.method == "GET" || r.method == "HEAD" ? "elasticsearch" : "meilisearch";
    if ((!first.empty() && first.front() == '_') || (r.parts.size() > 1 && r.parts[1].starts_with('_')) ||
        (r.parts.size() == 1 && (r.method == "PUT" || r.method == "HEAD" || r.method == "DELETE")))
        return "elasticsearch";
    return "meilisearch";
}

void search_run::serve(const std::shared_ptr<socketley::http::server_conn>& c)
{
    request own;
    const bool kept = !m_request_held;
    request& r = kept ? m_request : own;
    struct holding
    {
        bool& held;
        bool mine;
        ~holding() { held = held && !mine; }
    } hold{m_request_held, kept};
    m_request_held = true;
    while (socketley::http::conn_server::takes_more(*c))
    {
        socketley::http::request_view v;
        int refusal = 400;
        r.reset();
        bool meta = false;
        bool acrm = false;
        bool typesense_key = false;
        std::string ts_key;
        std::string coding, dechunked, accepted;
        int got = socketley::http::take_request(*c, max_head, m_owner.get_max_packet(), v, refusal,
                                                      [&](std::string_view f, std::string_view value) {
            if (header_name_equals(f, "authorization", 13))
                r.authorization.assign(value);
            else if (header_name_equals(f, "content-type", 12))
                r.content_type.assign(value);
            else if (header_name_equals(f, "origin", 6))
                r.origin.assign(value);
            else if (header_name_equals(f, "meili-include-metadata", 22))
                meta = value == "true";
            else if (header_name_equals(f, "access-control-request-method", 29))
                acrm = true;
            else if (header_name_equals(f, "access-control-request-headers", 30))
                r.acrh.assign(value);
            else if (header_name_equals(f, "x-forwarded-for", 15))
                r.forwarded_for.assign(value);
            else if (header_name_equals(f, "x-typesense-api-key", 19))
            {
                typesense_key = true;
                ts_key.assign(value);
                r.typesense_key = std::string(value);
            }
            else if (header_name_equals(f, "accept", 6))
                r.accept.assign(value);
            else if (header_name_equals(f, "last-event-id", 13))
                r.last_event_id.assign(value);
            else if (header_name_equals(f, "content-encoding", 16))
                coding.append(coding.empty() ? "" : ", ").append(value);
            else if (header_name_equals(f, "accept-encoding", 15))
                accepted.append(accepted.empty() ? "" : ", ").append(value);
        }, [&] {
            r.method.assign(v.method);
            r.path.assign(v.path);
            r.query.assign(v.query);
            return admits_head(c, r, typesense_key, ts_key);
        }, &dechunked);
        if (got == 0)
            break;
        // --rate-limit and --global-rate-limit, asked of each whole request and answered 429.
        if (got > 0 && !m_owner.admit_request(c->peer))
        {
            got = -1;
            refusal = 429;
        }
        static_cast<search_conn&>(*c).coding = got > 0 ? socketley::http::answer_coding(accepted) : std::string_view();
        if (got < 0)
        {
            c->keep_alive = false;
            response bad;
            bad.status = refusal;
            if (refusal == 413)
                bad.body = api_fail("payload_too_large",
                                    "The provided payload reached the size limit. The maximum accepted payload size is " +
                                        std::to_string(m_owner.get_max_packet() / 1000000) + " MB.")
                               .json();
            else if (refusal == 429)
                bad.body = api_fail("too_many_search_requests", "Too many requests.").json();
            answer(c, bad, {});
            break;
        }
        r.method.assign(v.method);
        r.path.assign(v.path);
        r.query.assign(v.query);
        // A chunked body (reqwest's and .NET's HttpClient's way to send one) was opened by take_request.
        if (v.chunked)
            r.body = std::move(dechunked);
        else
            r.body.assign(c->in.view(v.head_len, v.body_len));
        r.include_metadata = meta;
        c->in.consume(v.head_len + v.body_len);
        c->keep_alive = !v.close;
        // A compressed body is opened before anything reads it, to no more than a body may be.
        if (!coding.empty())
        {
            std::string why;
            const auto opened = socketley::http::decode_body(coding, r.body, m_owner.get_max_packet(), why);
            if (opened != socketley::http::body_coding_status::ok)
            {
                response no;
                if (opened == socketley::http::body_coding_status::too_large)
                {
                    no.status = 413;
                    no.body = api_fail("payload_too_large",
                                       "The provided payload reached the size limit. The maximum accepted payload size is " +
                                           std::to_string(m_owner.get_max_packet() / 1000000) + " MB.")
                                  .json();
                }
                else
                {
                    no.status = opened == socketley::http::body_coding_status::unsupported ? 415 : 400;
                    no.body = api_fail(no.status == 415 ? "unsupported_media_type" : "malformed_payload",
                                       "The request body could not be opened: " + why + ".")
                                  .json();
                }
                answer(c, no, r.origin);
                continue;
            }
        }
        // A page of an origin --origins does not name is refused, its preflight as well.
        if (!r.origin.empty() && !cors_for(r.origin).allowed)
        {
            response no;
            no.status = 403;
            no.body = api_fail("invalid_request", "The origin `" + r.origin + "` may not call this server.").json();
            answer(c, no, r.origin);
            continue;
        }
        // A browser's preflight is answered before any key is asked for.
        if (r.method == "OPTIONS" && acrm)
        {
            response p;
            p.extra = "Access-Control-Allow-Methods: PUT, HEAD, PATCH, TRACE, CONNECT, DELETE, OPTIONS, POST, GET\r\n"
                      "Access-Control-Max-Age: 86400\r\n";
            if (!r.acrh.empty())
                p.extra += "Access-Control-Allow-Headers: " + r.acrh + "\r\n";
            answer(c, p, r.origin);
            continue;
        }
        // A wrong key is a guess at one of --keys, so a client that guessed too often waits before it shows another.
        const std::string from = m_owner.get_keys_path().empty() || (r.authorization.empty() && !typesense_key)
                                     ? std::string()
                                     : socketley::http::key_bar::client(c->peer, r.forwarded_for);
        if (const int64_t left = m_wrong_keys.barred_for(from))
        {
            response wait;
            wait.status = 429;
            wait.body = api_fail("too_many_requests", "Too many wrong API keys from this address.").json();
            wait.extra = "Retry-After: " + std::to_string(left) + "\r\n";
            answer(c, wait, r.origin);
            continue;
        }
        r.parts = path_parts(r.path);
        m_line_wait = false;
        // A message of another node of the cluster.
        if (m_cluster && r.method == "POST" && r.parts.size() == 1 && r.parts[0] == "~raft")
        {
            const response heard = cluster_receive(r);
            // A wrong nodes key is a guess at the cluster's root secret, counted as a wrong API key is.
            if (heard.status == 403)
            {
                m_wrong_keys.missed(from);
                ++m_fig.keys_refused;
            }
            answer(c, heard, r.origin);
            continue;
        }
        // A replica's writes are made at its source, a cluster's at its leader.
        if (auto no = replica_refusal(r, typesense_key))
        {
            answer(c, *no, r.origin);
            continue;
        }
        // An index kept in the archive alone is read back when a request names it.
        if (auto later = frozen_answer(r, typesense_key))
        {
            answer(c, *later, r.origin);
            continue;
        }
        // The stream a replica follows, to an admin key, from shard 0, which keeps the tasks.
        if (r.method == "GET" && r.parts.size() == 1 && r.parts[0] == "~replicate")
        {
            who w;
            response no;
            // Another node of the cluster copying the indexes to install a snapshot asks with the nodes' key.
            std::string_view token = r.authorization;
            if (token.rfind("Bearer ", 0) == 0)
                token.remove_prefix(7);
            const bool node = m_cluster && !token.empty() && socketley::crypto::secure_equal(m_cluster->key, token);
            if (auto e = node ? std::nullopt : authenticate_key(r, "*", w);
                !node && (e || w.search_only || w.tenant || w.idp || w.anyone))
            {
                no.status = e ? e->status : 403;
                no.body = (e ? *e : api_fail("invalid_api_key", "The provided API key is invalid.")).json();
                if (no.status == 403 || no.status == 401)
                    m_wrong_keys.missed(from);
            }
            else if (m_nshards > 1 && m_shard != 0)
            {
                no.status = 503;
                no.extra = "Retry-After: 0\r\n";
                no.body = api_fail("internal", "Shard 0 keeps the tasks; connect again.").json();
            }
            if (no.status != 200)
            {
                answer(c, no, r.origin);
                continue;
            }
            open_replica_stream(c, r, node);
            continue;
        }
        // The API the request speaks: one --apis leaves out is not found, one named but not answered yet is 501.
        if (const std::string_view api = api_of(r, typesense_key); api != "meilisearch")
        {
            // Whether --apis names it, read off the list as it is.
            const auto named = [list = m_owner.get_apis()](std::string_view name) {
                for (size_t at = 0; at <= list.size();)
                {
                    const size_t comma = std::min(list.find(',', at), list.size());
                    if (list.substr(at, comma - at) == name)
                        return true;
                    at = comma + 1;
                }
                return false;
            };
            // Typesense's clients (plan 7.3), shard 0 answering them as it answers every write.
            if (api == "typesense" && named("typesense"))
            {
                if (m_nshards > 1 && m_shard != 0)
                {
                    forward_to_leader(c, r, from);
                    continue;
                }
                const int64_t started = mono_ns();
                m_serving = c;
                // A search, and a multi-search, read an index on disk on the query pool.
                const auto& tp = r.parts;
                const bool ts_search_path = (r.method == "GET" && tp.size() == 4 && tp[0] == "collections" &&
                                             tp[2] == "documents" && tp[3] == "search") ||
                                            (r.method == "POST" && tp.size() == 1 && tp[0] == "multi_search");
                const response out =
                    ts_search_path ? pooled(r, "typesense",
                                            [this, key = std::string(ts_key)](request& rq) {
                                                return route_typesense(rq, key);
                                            })
                                   : r.method == "GET" && tp.size() == 4 && tp[0] == "collections" && tp[2] == "documents"
                                       ? fetched(r, "typesense",
                                                 [this, key = std::string(ts_key)](request& rq) {
                                                     return route_typesense(rq, key);
                                                 })
                                       : route_typesense(r, ts_key);
                m_serving.reset();
                if (out.deferred)
                {
                    c->waiting = true;
                    continue;
                }
                count_request(r, "typesense", out.status, started);
                if (out.status == 401)
                {
                    m_wrong_keys.missed(from);
                    ++m_fig.keys_refused;
                }
                if (!answer_after_line(c, out, r.origin, "typesense"))
                    answer(c, out, r.origin);
                continue;
            }
            // Elasticsearch's clients on the same port (plan 7.5); with shards, shard 0 answers them.
            if (api == "elasticsearch" && named("elasticsearch"))
            {
                // Decided by the shard that holds the connection, and sent along where shard 0 answers.
                r.local = socketley::is_entrance_hop(c->peer) && r.forwarded_for.empty();
                if (m_nshards > 1 && m_shard != 0)
                {
                    forward_to_leader(c, r, from);
                    continue;
                }
                const int64_t started = mono_ns();
                m_serving = c;
                // A document read (_doc, _source, _mget) reads its blocks on the pool.
                const auto names = [&](std::string_view x) {
                    return std::find(r.parts.begin(), r.parts.end(), x) != r.parts.end();
                };
                const bool es_reads = names("_mget") || (r.method == "GET" && (names("_doc") || names("_source")));
                const response out =
                    es_reads ? fetched(r, "elasticsearch", [this](request& rq) { return route_es(rq); }) : route_es(r);
                m_serving.reset();
                if (out.deferred)
                {
                    c->waiting = true;
                    continue;
                }
                count_request(r, "elasticsearch", out.status, started);
                if (out.status == 401)
                {
                    m_wrong_keys.missed(from);
                    ++m_fig.keys_refused;
                }
                if (!answer_after_line(c, out, r.origin, "elasticsearch"))
                    answer(c, out, r.origin);
                continue;
            }
            response other;
            other.status = !named(api) ? 404 : 501;
            if (other.status == 501)
                other.body = api_fail("not_implemented", "The " + std::string(api) +
                                                             " API is not answered by this version of socketley.")
                                 .json();
            count_request(r, api, other.status, 0);
            answer(c, other, r.origin);
            continue;
        }
        // With shards, every request but a search is shard 0's, which keeps the tasks, the keys and the indexes' list.
        if (m_nshards > 1 && m_shard != 0 && !answered_here(r))
        {
            forward_to_leader(c, r, from);
            continue;
        }
        // A stream of the tasks as they end, held open on this connection.
        if (r.method == "GET" && r.parts.size() == 2 && r.parts[0] == "tasks" && r.parts[1] == "events")
        {
            who w;
            if (auto e = authenticate(r, "tasks.get", w))
            {
                response no;
                no.status = e->status;
                no.body = e->json();
                answer(c, no, r.origin);
                continue;
            }
            open_task_stream(c, r, w);
            continue;
        }
        const int64_t started = mono_ns();
        m_serving = c;
        // A document read, or a page of them, finds out first which blocks it needs and has the pool read them.
        const bool doc_reads = r.parts.size() >= 3 && r.parts[0] == "indexes" && r.parts[2] == "documents" &&
                               (r.method == "GET" || (r.method == "POST" && r.parts.size() == 4 && r.parts[3] == "fetch"));
        const response out = doc_reads ? fetched(r, "meilisearch", [this](request& rq) { return route(rq); })
                                       : route(r);
        m_serving.reset();
        // A search on the query pool answers when it is done; nothing more is read off the connection meanwhile.
        if (out.deferred)
        {
            c->waiting = true;
            continue;
        }
        count_request(r, "meilisearch", out.status, started);
        if (out.status == 403 && out.body.find("\"invalid_api_key\"") != std::string::npos)
        {
            m_wrong_keys.missed(from);
            ++m_fig.keys_refused;
        }
        if (!answer_after_line(c, out, r.origin))
            answer(c, out, r.origin);
    }
}

// ---- socketley.search ----

void search_run::call(uint64_t ticket, std::string_view json)
{
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr)
        return;
    const auto reply = [&](int status, const std::string& body) {
        mgr->requests().complete_deferred(ticket, request_status::ok,
                                          "{\"status\":" + std::to_string(status) + ",\"body\":" +
                                              (body.empty() ? std::string("null") : body) + "}");
    };
    const auto field = [](const json::jvalue& o, std::string_view name) -> const json::jvalue* {
        for (const auto& [k, v] : o.members)
            if (k == name)
                return &v;
        return nullptr;
    };
    json::jvalue req;
    const json::jvalue* method = nullptr;
    const json::jvalue* path = nullptr;
    if (json::json_reader(json, json::json_policy{8, true, false, true}).document(req))
    {
        method = field(req, "method");
        path = field(req, "path");
    }
    if (!method || method->k != json::jvalue::kind::string || !path || path->k != json::jvalue::kind::string ||
        path->s.empty() || path->s.front() != '/')
    {
        reply(400, api_fail("bad_request", "A call names a method and a path.").json());
        return;
    }
    request r;
    r.trusted = true;
    r.method = method->s;
    const size_t q = path->s.find('?');
    r.path = path->s.substr(0, q);
    if (q != std::string::npos)
        r.query = path->s.substr(q + 1);
    if (const json::jvalue* body = field(req, "body"); body && body->k == json::jvalue::kind::string)
    {
        r.body = body->s;
        r.content_type = "application/json";
    }
    r.parts = path_parts(r.path);
    if (m_nshards > 1 && m_shard != 0 && !answered_here(r))
    {
        // A script's write goes to shard 0 as it was sent, waiting there for its task if it asked to.
        if (!m_peers)
        {
            reply(503, api_fail("internal", "The shards cannot reach each other.").json());
            return;
        }
        m_peers->call(0, std::string(call_marker) + std::string(json), [mgr, ticket](bool ok, std::string_view answer) {
            mgr->requests().complete_deferred(
                ticket, request_status::ok,
                ok ? std::string(answer)
                   : "{\"status\":503,\"body\":" + api_fail("internal", "Shard 0 did not answer.").json() + "}");
        });
        return;
    }
    const int64_t started = mono_ns();
    const response out = route(r);
    count_request(r, "lua", out.status, started);
    const json::jvalue* wait = field(req, "wait");
    if (out.status == 202 && wait && wait->k == json::jvalue::kind::boolean && wait->b)
    {
        // A write that waits is answered with its task once the task is done, or at once if it already is.
        json::jvalue enq;
        if (json::json_reader(out.body, json::json_policy{8, true, false, true}).document(enq))
            if (const json::jvalue* uid = field(enq, "taskUid"); uid && uid->k == json::jvalue::kind::number)
            {
                uint64_t n = 0;
                std::from_chars(uid->s.data(), uid->s.data() + uid->s.size(), n);
                const auto it = m_task_by_uid.find(n);
                if (it != m_task_by_uid.end() && (it->second->status == "enqueued" || it->second->status == "processing"))
                {
                    m_task_waiters[n].push_back(ticket);
                    return;
                }
                if (it != m_task_by_uid.end())
                {
                    reply(200, task_json(*it->second));
                    return;
                }
            }
    }
    reply(out.status, out.body);
}

void search_run::task_done(const task& t)
{
    es_published(t.uid);
    tell_task_streams(t);
    if (const auto hooks = m_task_hooks.find(t.uid); hooks != m_task_hooks.end())
    {
        auto list = std::move(hooks->second);
        m_task_hooks.erase(hooks);
        for (auto& fn : list)
            fn(t);
    }
    const auto it = m_task_waiters.find(t.uid);
    if (it == m_task_waiters.end())
        return;
    if (auto* mgr = m_owner.get_runtime_manager())
        for (const uint64_t ticket : it->second)
            mgr->requests().complete_deferred(ticket, request_status::ok,
                                              "{\"status\":200,\"body\":" + task_json(t) + "}");
    m_task_waiters.erase(it);
}

// ---- tasks: the log ----

std::string search_run::task_line(const task& t, bool with_work) const
{
    std::string line = "{\"task\":" + task_json(t) + ",\"enq\":\"" + std::to_string(t.enqueued_ns) + "\",\"sta\":\"" +
                       std::to_string(t.started_ns) + "\",\"fin\":\"" + std::to_string(t.finished_ns) + "\"";
    if (t.status == "enqueued" || t.status == "processing" || with_work)
    {
        line += ",\"work\":{\"body\":" + jstr(t.body) + ",\"pk\":" + (t.primary_key ? jstr(*t.primary_key) : "null") +
                ",\"received\":" + std::to_string(t.received) + "}";
    }
    return line + "}\n";
}

void search_run::persist_task(const task& t)
{
    const std::string line = task_line(t);
    ++m_log_lines;
    const int fd = m_log_fd;
    const bool sync = m_owner.fsync_mode() == socketley::persist::sync_mode::always;
    // The answer that names a task just taken waits for this line (answer_after_line).
    m_line_wait = m_line_wait || (sync && t.status == "enqueued");
    m_log_lane.submit(0, [fd, line, sync] {
        if (fd >= 0 && socketley::write_all(fd, line.data(), line.size()) && sync)
            ::fdatasync(fd);
    }, [] {});
    // An append-only log grows by two lines a task and keeps what each one sent: rewritten once it has grown by as
    // many lines as it has tasks, and once the bodies finished tasks hold pass their bound.
    if (m_log_lines > m_log_base + std::max<uint64_t>(4096, m_tasks.size()) || m_held_bytes > held_bodies_limit)
        compact_tasks(256);
}

void search_run::commit_ended(uint64_t uid, bool lost)
{
    const auto hooks = m_commit_hooks.find(uid);
    if (hooks == m_commit_hooks.end())
        return;
    auto run = std::move(hooks->second);
    m_commit_hooks.erase(hooks);
    for (auto& h : run)
        h(lost);
}

bool search_run::answer_after_line(const std::shared_ptr<socketley::http::server_conn>& c, const response& out,
                                   const std::string& origin, std::string_view api)
{
    if (m_commit_conn == c.get())
    {
        std::vector<uint64_t> uids = std::move(m_commit_wait);
        m_commit_wait.clear();
        m_commit_conn = nullptr;
        std::erase_if(uids, [&](uint64_t u) {
            const auto it = m_task_by_uid.find(u);
            return it == m_task_by_uid.end() || !it->second->held;
        });
        if (!uids.empty())
        {
            // The line and keys waits come after the commit, as the answer would have taken them now.
            const bool line = m_line_wait, keys = m_keys_wait;
            m_line_wait = m_keys_wait = false;
            c->waiting = true;
            auto left = std::make_shared<size_t>(uids.size());
            auto lost = std::make_shared<bool>(false);
            for (const uint64_t u : uids)
                m_commit_hooks[u].push_back([this, c, out, origin, api = std::string(api), line, keys, left, lost](bool l) {
                    *lost = *lost || l;
                    if (--*left)
                        return;
                    c->waiting = false;
                    if (c->dead)
                        return;
                    if (*lost)
                        answer(c, leader_lost(api), origin);
                    else
                    {
                        m_line_wait = line;
                        m_keys_wait = keys;
                        if (answer_after_line(c, out, origin, api))
                            return;
                        answer(c, out, origin);
                    }
                    m_http.resume(c);
                });
            return true;
        }
    }
    if (m_keys_wait)
    {
        m_keys_wait = false;
        // The lane writes keys.json in order: what is queued now runs once the file holds the change.
        c->waiting = true;
        m_lane.submit(0, [] {}, [this, c, out, origin] {
            c->waiting = false;
            if (c->dead)
                return;
            answer(c, out, origin);
            m_http.resume(c);
        });
        return true;
    }
    if (!m_line_wait)
        return false;
    m_line_wait = false;
    // The lane writes in order: what is queued now runs once the line and its sync are through.
    c->waiting = true;
    m_log_lane.submit(0, [] {}, [this, c, out, origin] {
        c->waiting = false;
        if (c->dead)
            return;
        answer(c, out, origin);
        m_http.resume(c);
    });
    return true;
}

void search_run::compact_tasks(size_t keep, std::function<void()> then)
{
    if (m_log_fd < 0)
    {
        if (then)
            then();
        return;
    }
    size_t kept = 0;
    uint64_t kept_bytes = 0;
    const std::unordered_set<uint64_t> held = journal_held();
    for (auto it = m_tasks.rbegin(); it != m_tasks.rend(); ++it)
    {
        task& t = **it;
        if (t.status == "enqueued" || t.status == "processing" || t.body.empty())
            continue;
        // What a journal names is the only copy of its documents until a segment file holds them.
        if (held.contains(t.uid))
            continue;
        if (kept < keep && kept_bytes + t.body.size() <= kept_bodies_bytes)
        {
            ++kept;
            kept_bytes += t.body.size();
            continue;
        }
        if (replicated_type(t))
            m_replica_floor = std::max(m_replica_floor, t.uid);
        t.body.clear();
        t.body.shrink_to_fit();
    }
    // No finished task's line keeps what it sent, so a start reads the newest of them as the replicas' floor.
    uint64_t floor = m_replica_floor;
    for (const auto& t : m_tasks)
        if (replicated_type(*t))
            floor = std::max(floor, t->uid);
    std::string all = "{\"floor\":\"" + std::to_string(floor) + "\"}\n";
    for (const auto& t : m_tasks)
        all += task_line(*t, held.contains(t->uid));
    m_log_lines = m_log_base = m_tasks.size();
    m_held_bytes = kept_bytes;
    // What the journals name stayed in the log: their indexes are written to segment files once no batch runs, and the
    // log is written again without it (schedule), so a rewrite lets go of every finished task's documents as before.
    m_release_wanted = m_release_wanted || !held.empty();
    // On the lane after every line before it: the new file put in place, then opened onto the same descriptor, so
    // lines queued after this go into it.
    const int fd = m_log_fd;
    const std::string path = m_dir + "/tasks.log";
    m_log_lane.submit(0, [fd, path, all] {
        std::string why;
        if (!replace_file(path, all, durability::data_and_dir, &why))
        {
            LOG_WARN(("search: " + path + " could not be rewritten: " + why).c_str());
            return;
        }
        const int fresh = ::open(path.c_str(), O_WRONLY | O_APPEND | O_CLOEXEC);
        if (fresh >= 0)
        {
            if (::dup3(fresh, fd, O_CLOEXEC) < 0) {}
            ::close(fresh);
        }
    }, [then = std::move(then)] {
        if (then)
            then();
    });
}

void search_run::read_tasks()
{
    if (m_tasks_read)
        return;
    m_tasks_read = true;
    std::string text;
    if (!read_whole_file(m_dir + "/tasks.log", text))
        return;
    std::map<uint64_t, std::unique_ptr<task>>& by = m_read_tasks;
    size_t at = 0;
    while (at < text.size())
    {
        size_t nl = text.find('\n', at);
        if (nl == std::string::npos)
        {
            // A line torn by a crash is no record, and is cut off: the next line appended would stick to it.
            if (::truncate((m_dir + "/tasks.log").c_str(), static_cast<off_t>(at)) < 0) {}
            break;
        }
        jvalue rec;
        if (json::json_reader(std::string_view(text).substr(at, nl - at), json::json_policy{64, true, false, false})
                .document(rec))
        {
            if (const jvalue* floor = value_at(rec, "floor"))
            {
                // Written when the log was rewritten: no task up to it kept what it sent, so a replica behind it
                // copies.
                uint64_t u = 0;
                std::from_chars(floor->s.data(), floor->s.data() + floor->s.size(), u);
                m_replica_floor = std::max(m_replica_floor, u);
            }
            else if (const jvalue* gone = value_at(rec, "deleted"))
            {
                uint64_t u = 0;
                std::from_chars(gone->s.data(), gone->s.data() + gone->s.size(), u);
                if (const auto it = by.find(u); it != by.end() && replicated_type(*it->second))
                    m_replica_floor = std::max(m_replica_floor, u);
                by.erase(u);
            }
            else if (const jvalue* tj = value_at(rec, "task"))
            {
                auto t = std::make_unique<task>();
                const auto s = [&](const char* n) {
                    const jvalue* v = value_at(*tj, n);
                    return v && v->k == jvalue::kind::string ? v->s : std::string();
                };
                const auto u = [&](const char* n) -> std::optional<uint64_t> {
                    const jvalue* v = value_at(*tj, n);
                    uint64_t x = 0;
                    if (!v || v->k != jvalue::kind::number)
                        return std::nullopt;
                    std::from_chars(v->s.data(), v->s.data() + v->s.size(), x);
                    return x;
                };
                t->uid = u("uid").value_or(0);
                t->batch = u("batchUid");
                t->index_uid = s("indexUid");
                t->status = s("status");
                t->type = s("type");
                t->canceled_by = u("canceledBy");
                if (const jvalue* d = value_at(*tj, "details"))
                    write_json(t->details, *d);
                if (const jvalue* e = value_at(*tj, "error"); e && e->k == jvalue::kind::object)
                    write_json(t->error, *e);
                if (const jvalue* m = value_at(*tj, "customMetadata"))
                {
                    t->custom_metadata = m->s;
                    t->has_metadata = true;
                }
                const auto ns = [&](const char* n) {
                    int64_t v = 0;
                    if (const jvalue* x = value_at(rec, n))
                        std::from_chars(x->s.data(), x->s.data() + x->s.size(), v);
                    return v;
                };
                t->enqueued_ns = ns("enq");
                t->started_ns = ns("sta");
                t->finished_ns = ns("fin");
                if (const jvalue* w = value_at(rec, "work"))
                {
                    if (const jvalue* b = value_at(*w, "body"))
                        t->body = b->s;
                    if (const jvalue* p = value_at(*w, "pk"); p && p->k == jvalue::kind::string)
                        t->primary_key = p->s;
                    if (const jvalue* r = value_at(*w, "received"))
                        std::from_chars(r->s.data(), r->s.data() + r->s.size(), t->received);
                }
                else if (const auto it = by.find(t->uid); it != by.end())
                {
                    t->body = std::move(it->second->body);
                    t->primary_key = it->second->primary_key;
                    t->received = it->second->received;
                }
                m_next_task = std::max(m_next_task, t->uid + 1);
                if (t->batch)
                    m_next_batch = std::max(m_next_batch, *t->batch + 1);
                by[t->uid] = std::move(t);
            }
        }
        at = nl + 1;
        ++m_log_lines;
    }
}

void search_run::load_tasks()
{
    read_tasks();
    std::map<uint64_t, std::unique_ptr<task>> by = std::move(m_read_tasks);
    m_read_tasks.clear();
    std::set<std::string> kept_editions;
    for (auto& [uid, t] : by)
    {
        // A task the last run did not finish is done again from its start.
        if (t->status == "processing")
        {
            t->status = "enqueued";
            t->batch.reset();
            t->started_ns = 0;
        }
        // But for one whose work the disk holds whole and a second run would do again: the swap swap.todo names,
        // which the start ended, and an edition its index's journal named.
        if (t->status == "enqueued")
        {
            const api_index* ix = t->type == "documentEdition" ? find_index(t->index_uid) : nullptr;
            if ((t->type == "indexSwap" && m_swap_done && t->uid == m_swap_done) || (ix && ix->applied_task >= t->uid))
            {
                t->status = "succeeded";
                t->started_ns = t->finished_ns = now_ns();
                m_start_finished.push_back(uid);
            }
        }
        // An edition of an index in partitions that had made its changes goes on with those: some partitions hold them.
        if (t->status == "enqueued" && t->type == "documentEdition")
            if (std::string kept; read_whole_file(index_dir(t->index_uid) + "/edition.todo", kept))
            {
                journal_batch b;
                if (decode_journal_batch(kept, b) && b.task == t->uid)
                {
                    auto made = std::make_shared<task::edited_docs>();
                    for (const write_op& op : b.ops)
                        ++(op.k == write_op::kind::remove ? made->deleted : made->edited);
                    made->ops = std::move(b.ops);
                    made->saved = true;
                    t->edition = std::move(made);
                    kept_editions.insert(t->index_uid);
                }
            }
        if (t->status != "enqueued")
            m_held_bytes += t->body.size();
        m_task_by_uid[uid] = t.get();
        m_tasks.push_back(std::move(t));
    }
    // One whose task has ended, or is gone, names changes nothing waits for.
    for (const auto& [name, ix] : m_indexes)
        if (!kept_editions.contains(name))
            if (const std::string path = index_dir(name) + "/edition.todo"; ::unlink(path.c_str()) < 0) {}
    tasks_moved();
}

}   // namespace socketley::search
