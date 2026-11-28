// A copy of another search runtime (--replicate, plan 8.11), as a db replica follows its database: the source streams
// at /~replicate, to an admin key, every write that succeeded in task order -- its type, index, primary key and body,
// which the replica enqueues as its own task -- and a replica it cannot bring up to date from the tasks it still holds
// (a new one, one of another source, one behind a task deletion) is first sent a copy of every index: its settings and
// its documents a page at a time.  The replica keeps the source's id and the last task it took in <dir>/replica, written
// after that task's own record, so a restart of either side goes on where it was.  It answers searches and refuses
// writes with 403 and the place to make them.  Each side indexes for itself, so a replica's embedders embed again.
#include "search_run.h"
#include "../../shared/search/block_cache.h"

#include <charconv>
#include <cstring>

#include "../../shared/http/https_client.h"
#include "../../shared/http/sse.h"
#include "../../shared/http/key_bar.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "search_cluster_entry.h"
#include "search_instance.h"
#include "search_json.h"

namespace socketley::search
{

namespace
{

constexpr size_t page_docs = 1000;
constexpr size_t page_bytes = 1u << 20;

std::string trim_line(std::string_view s)
{
    s = s.substr(0, s.find('\n'));
    while (!s.empty() && (s.back() == '\r' || s.back() == ' ' || s.back() == '\t'))
        s.remove_suffix(1);
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
        s.remove_prefix(1);
    return std::string(s);
}

}   // namespace

bool search_run::replica() const
{
    return !m_owner.get_replicate().empty();
}

bool search_run::replicated_type(const task& t)
{
    const std::string& y = t.type;
    return !t.internal && t.status == "succeeded" &&
           (y == "documentAdditionOrUpdate" || y == "documentEdition" || y == "documentDeletion" ||
            y == "settingsUpdate" || y == "indexCreation" || y == "indexDeletion" || y == "indexUpdate" ||
            y == "indexSwap");
}

// ---- the source ----

void search_run::open_replica_stream(const std::shared_ptr<socketley::http::server_conn>& c, const request& r, bool node)
{
    if (m_replica_id.empty())
    {
        std::string kept;
        if (read_whole_file(m_dir + "/replication-id", kept))
            m_replica_id = trim_line(kept);
        if (m_replica_id.empty())
        {
            m_replica_id = socketley::random_hex(16);
            m_log_lane.submit(0, [path = m_dir + "/replication-id", text = m_replica_id + "\n"] {
                replace_file(path, text, durability::data_and_dir);
            }, [] {});
        }
    }
    uint64_t since = 0, until = 0;
    std::string from;
    for (const auto& [k, v] : query_object(r.query).members)
        if (k == "since")
            std::from_chars(v.s.data(), v.s.data() + v.s.size(), since);
        else if (k == "id")
            from = v.s;
        else if (k == "until")
            std::from_chars(v.s.data(), v.s.data() + v.s.size(), until);
    // Another node of the cluster installing a snapshot (the nodes' key, `until` the snapshot's last task): its task
    // uids are this node's, whichever node it last followed, so its `since` holds without this runtime's id.
    if (!node)
        until = 0;
    c->out += socketley::http::sse::head();
    socketley::http::sse::event(c->out, {}, "hello", "{\"id\":" + jstr(m_replica_id) + "}");
    replica_stream s;
    s.conn = c;
    s.sent = since;
    s.until = until;
    // A replica of another source, a new one, one ahead of these tasks or behind what they still hold takes a copy.
    if ((!until && from != m_replica_id) || since == 0 || since >= m_next_task || since < m_replica_floor)
    {
        // Every index as it stands now, which is where `synced` says the copy stands: a task that ends while the copy
        // is sent is in none of it and follows it once, never in it and after it both (a swap, an edition).
        // The mark moved up to now first: it is moved only while streams are fed, and a copy that took an older one
        // would be sent every task since after it, the ones its indexes already hold.
        mark_replicas();
        s.copying = true;
        s.synced = m_replica_mark;
        for (const auto& [uid, ix] : m_indexes)
        {
            const auto cur = ix->current();
            replica_stream::held h;
            h.uid = uid;
            h.head = "{\"uid\":" + jstr(uid) + ",\"primaryKey\":" +
                     (cur && cur->primary_key ? jstr(*cur->primary_key) : std::string("null")) + ",\"settings\":" +
                     (ix->settings_json.empty() ? std::string("{}") : ix->settings_json) + ",\"foreignKeys\":" +
                     ix->foreign_keys + "}";
            h.views = ix->views();
            s.left.push_back(std::move(h));
        }
        socketley::http::sse::event(c->out, std::to_string(s.synced), "reset", "{}");
    }
    c->waiting = true;
    c->keep_alive = true;
    s.id = ++m_replica_next;
    m_replica_streams.push_back(std::move(s));
    feed_replicas();
    m_http.flush(c);
}

bool search_run::feed_replica(replica_stream& s, socketley::http::server_conn& c)
{
    bool wrote = false;
    while (c.out.size() < socketley::http::sse::window / 2)
    {
        // What no task carries, whole, when the stream opens and whenever any of it changed.
        if (s.meta != m_meta_seq)
        {
            socketley::http::sse::event(c.out, {}, "meta", meta_json(true));
            s.meta = m_meta_seq;
            wrote = true;
            continue;
        }
        if (s.copying)
        {
            // The next index's settings, then its documents a page at a time, then the end of the copy.
            if (s.uid.empty())
            {
                if (s.left.empty())
                {
                    socketley::http::sse::event(c.out, std::to_string(s.synced), "synced", "{}");
                    s.copying = false;
                    s.sent = s.synced;
                    wrote = true;
                    continue;
                }
                s.uid = std::move(s.left.back().uid);
                socketley::http::sse::event(c.out, {}, "index", s.left.back().head);
                s.views = std::move(s.left.back().views);
                s.left.pop_back();
                s.docs.clear();
                for (uint32_t k = 0; k < s.views.size(); ++k)
                    s.views[k]->live.each([&](uint32_t o) {
                        s.docs.push_back({k, o});
                        return true;
                    });
                s.at = 0;
                wrote = true;
                continue;
            }
            // A page read on the pool goes out before the index is found done: its last page moved `at` to the end.
            if (!s.ready.empty())
            {
                socketley::http::sse::event(c.out, {}, "docs", s.ready);
                s.ready.clear();
                wrote = true;
                continue;
            }
            if (s.at >= s.docs.size())
            {
                s.uid.clear();
                s.views.clear();
                s.docs.clear();
                continue;
            }
            if (s.reading)
                break;
            // A page of the documents, read on the query pool where they are in files: the loop sends it once read.
            struct page
            {
                std::string d;
                size_t n{0}, taken{0};
            };
            const auto build = [uid = s.uid](const std::vector<std::shared_ptr<const view>>& views,
                                             const std::vector<std::pair<uint32_t, uint32_t>>& docs, size_t at, page& pg) {
                pg.d = "{\"uid\":" + jstr(uid) + ",\"docs\":[";
                for (; at + pg.taken < docs.size() && pg.n < page_docs && pg.d.size() < page_bytes; ++pg.taken)
                {
                    const auto& [k, o] = docs[at + pg.taken];
                    const doc_text held = views[k]->doc(o);
                    if (held.text.empty() || held.text == "{\"_cut\":true}")
                        continue;
                    if (pg.n++)
                        pg.d += ',';
                    pg.d += held.text;
                }
                pg.d += "]}";
            };
            bool disk = false;
            for (const auto& v : s.views)
                for (const auto& sg : v->segs)
                    disk = disk || sg->stored != nullptr;
            if (disk && m_query_pool)
            {
                s.reading = true;
                auto pg = std::make_shared<page>();
                const size_t at = s.at;
                const size_t end = std::min(s.docs.size(), at + page_docs);
                std::vector<std::pair<uint32_t, uint32_t>> slice(s.docs.begin() + static_cast<ptrdiff_t>(at),
                                                                 s.docs.begin() + static_cast<ptrdiff_t>(end));
                m_query_pool->submit(
                    m_query_next++,
                    [views = s.views, slice = std::move(slice), pg, build] {
                        const cache_budget budget(cache_budget::query());
                        build(views, slice, 0, *pg);
                    },
                    [this, id = s.id, pg] {
                        for (replica_stream& r : m_replica_streams)
                            if (r.id == id)
                            {
                                r.reading = false;
                                r.at += pg->taken;
                                if (pg->n)
                                    r.ready = std::move(pg->d);
                            }
                        feed_replicas();
                    });
                break;
            }
            page pg;
            build(s.views, s.docs, s.at, pg);
            s.at += pg.taken;
            if (pg.n)
                socketley::http::sse::event(c.out, {}, "docs", pg.d);
            wrote = true;
            continue;
        }
        // A cluster node installing a snapshot is told where the snapshot's tasks end, the log holding what follows.
        if (s.until && s.sent >= s.until)
        {
            socketley::http::sse::event(c.out, std::to_string(s.sent), "synced", "{}");
            s.until = 0;
            wrote = true;
            continue;
        }
        if (s.sent >= m_replica_mark)
        {
            // Caught up: the live values, which no task and no copy carries, as they stand now.
            if (s.live_owed && !s.until)
            {
                s.live_owed = false;
                s.live_left = live_events();
            }
            if (s.live_left.empty())
                break;
            socketley::http::sse::event(c.out, {}, "live", s.live_left.back());
            s.live_left.pop_back();
            wrote = true;
            continue;
        }
        const uint64_t u = ++s.sent;
        const auto it = m_task_by_uid.find(u);
        if (it == m_task_by_uid.end() || !replicated_type(*it->second))
            continue;
        const task& t = *it->second;
        std::string d = "{\"type\":" + jstr(t.type) + ",\"indexUid\":" + jstr(t.index_uid) + ",\"primaryKey\":" +
                        (t.primary_key ? jstr(*t.primary_key) : std::string("null")) + ",\"received\":" +
                        std::to_string(t.received) + ",\"details\":" + (t.details.empty() ? std::string("{}") : t.details) +
                        ",\"body\":" + jstr(t.body) + "}";
        socketley::http::sse::event(c.out, std::to_string(u), "task", d);
        wrote = true;
    }
    return wrote;
}

void search_run::mark_replicas()
{
    // Where every task before has ended: the writes up to it are sent in order.
    while (m_replica_mark + 1 < m_next_task)
    {
        const auto it = m_task_by_uid.find(m_replica_mark + 1);
        if (it != m_task_by_uid.end() && (it->second->status == "enqueued" || it->second->status == "processing"))
            break;
        ++m_replica_mark;
    }
}

void search_run::feed_replicas()
{
    mark_replicas();
    std::erase_if(m_replica_streams, [&](replica_stream& s) {
        auto c = s.conn.lock();
        if (!c || c->dead)
            return true;
        // Behind a write since deleted: closed, so it asks again and is sent a copy.
        if (!s.copying && s.sent < m_replica_floor)
        {
            c->keep_alive = false;
            c->waiting = false;
            m_http.flush(c);
            return true;
        }
        if (feed_replica(s, *c))
            m_http.flush(c);
        return false;
    });
}

void search_run::ping_replicas()
{
    for (auto& s : m_replica_streams)
        if (auto c = s.conn.lock(); c && !c->dead)
        {
            socketley::http::sse::comment(c->out);
            m_http.flush(c);
        }
}

std::optional<search_run::response> search_run::replica_refusal(const request& r, bool typesense)
{
    if (!replica() && !cluster_follower())
        return std::nullopt;
    const std::string& m = r.method;
    if (m == "GET" || m == "HEAD" || m == "OPTIONS")
        return std::nullopt;
    const auto& p = r.parts;
    // Each replica keeps its own keys; a cluster's are the leader's.
    if (replica() && !p.empty() && p[0] == "keys")
        return std::nullopt;
    // A read is told by its route, never by a path's last piece, which a document's id may spell as it likes.
    const std::string_view api = api_of(r, typesense);
    const auto is = [&](size_t i, std::string_view what) { return i < p.size() && p[i] == what; };
    if (api == "elasticsearch")
    {
        // The action stands first, or behind the index it is asked of.
        const std::string_view action = p.empty() ? std::string_view()
                                        : p[0].starts_with('_') ? std::string_view(p[0])
                                        : p.size() > 1 ? std::string_view(p[1]) : std::string_view();
        static const std::set<std::string_view> reads = {"_search", "_msearch", "_count", "_mget", "_field_caps",
                                                         "_validate", "_analyze", "_pit", "_refresh", "_flush",
                                                         "_forcemerge", "_termvectors", "_mtermvectors", "_explain"};
        if (m == "POST" && reads.count(action))
            return std::nullopt;
        if (m == "DELETE" && ((is(0, "_search") && is(1, "scroll")) || (p.size() == 1 && is(0, "_pit"))))
            return std::nullopt;
    }
    else if (api == "typesense")
    {
        if (m == "POST" && p.size() == 1 && is(0, "multi_search"))
            return std::nullopt;
    }
    else if (m == "POST")
    {
        if (p.size() == 1 && (is(0, "multi-search") || is(0, "render-template")))
            return std::nullopt;
        if (p.size() == 3 && is(0, "indexes") &&
            (is(2, "search") || is(2, "facet-search") || is(2, "similar") || is(2, "fields")))
            return std::nullopt;
        if (p.size() == 4 && is(0, "indexes") && is(2, "documents") && is(3, "fetch"))
            return std::nullopt;
    }
    const bool led = !replica();
    const std::string source = led ? cluster_leader_url() : std::string(m_owner.get_replicate());
    std::string at = source;
    while (!at.empty() && at.back() == '/')
        at.pop_back();
    at += r.path + (r.query.empty() ? std::string() : "?" + r.query);
    const std::string why = led ? (source.empty() ? std::string("The cluster has no leader now; write again shortly.")
                                                  : "This node does not lead the cluster; write to " + source + ".")
                                : "This search runtime is a copy of " + source + "; write there.";
    response out;
    // A cluster's follower sends the write on to the leader as it was (307 keeps the method and body).
    out.status = led ? (source.empty() ? 503 : 307) : 403;
    if (!source.empty())
        out.extra = "Location: " + at + "\r\n";
    if (led && source.empty())
        out.extra = "Retry-After: 1\r\n";
    const bool es = !typesense && !p.empty() && api_of(r, false) == "elasticsearch";
    if (es)
        out.body = "{\"error\":{\"root_cause\":[{\"type\":\"cluster_block_exception\",\"reason\":" + jstr(why) +
                   "}],\"type\":\"cluster_block_exception\",\"reason\":" + jstr(why) +
                   "},\"status\":" + std::to_string(out.status) + "}";
    else if (typesense)
        out.body = "{\"message\":" + jstr(why) + "}";
    else
    {
        api_error e = api_fail(led ? "not_leader" : "read_only_replica", why);
        e.status = out.status;
        out.body = e.json();
    }
    ++m_owner.m_stat_refused;
    return out;
}

// ---- the replica ----

void search_run::start_replica()
{
    m_replica_url = std::string(m_owner.get_replicate());
    if (m_replica_url.empty() || m_shard != 0)
        return;
    std::string kept;
    if (read_whole_file(m_dir + "/replica", kept))
    {
        const std::string line = trim_line(kept);
        const size_t sp = line.find(' ');
        m_replica_source = line.substr(0, sp);
        uint64_t n = 0;
        if (sp != std::string::npos)
            std::from_chars(line.data() + sp + 1, line.data() + line.size(), n);
        m_replica_seq = n;
        m_replica_saved = n;
    }
    m_replica_stop = false;
    {
        std::lock_guard lk(m_replica_mu);
        m_replica_state = "connecting";
    }
    m_replica = std::thread([this, url = m_replica_url, key = std::string(m_owner.get_replicate_key())] {
        replica_main(url, key);
    });
}

void search_run::stop_replica()
{
    m_replica_stop = true;
    if (m_replica.joinable())
        m_replica.join();
    std::lock_guard lk(m_replica_mu);
    m_replica_inbox.clear();
}

void search_run::replica_main(std::string base, std::string key_path, std::string secret, uint64_t until)
{
    if (secret.empty())
        if (std::string text; read_whole_file(key_path, text))
            secret = trim_line(text);
    ::https_client::client cl;
    std::string err;
    if (secret.empty() || !cl.init(err))
    {
        std::lock_guard lk(m_replica_mu);
        m_replica_state = secret.empty() ? "the key file " + key_path + " holds no key" : err;
        return;
    }
    while (!base.empty() && base.back() == '/')
        base.pop_back();
    const int wake = m_lane.wake_fd();
    while (!m_replica_stop)
    {
        std::string source;
        {
            std::lock_guard lk(m_replica_mu);
            source = m_replica_source;
        }
        const std::string url = base + "/~replicate?since=" + std::to_string(m_replica_seq.load()) + "&id=" + source +
                                (until ? "&until=" + std::to_string(until) : std::string());
        std::string buf;
        auto last = std::chrono::steady_clock::now();
        int status = 0;
        err.clear();
        cl.stream(
            url, {{"Authorization", "Bearer " + secret}},
            [&](int st) {
                status = st;
                if (st == 200)
                {
                    std::lock_guard lk(m_replica_mu);
                    m_replica_state = "following";
                }
                return st == 200;
            },
            [&](std::string_view data) {
                if (m_replica_stop)
                    return false;
                const auto now = std::chrono::steady_clock::now();
                if (data.empty())
                    // The source sends a comment every five seconds; a minute of nothing is a dead stream.
                    return now - last < std::chrono::seconds(60);
                last = now;
                buf.append(data);
                std::deque<replica_in> got;
                socketley::http::sse::read(buf, [&](const socketley::http::sse::received& ev) {
                    replica_in e;
                    e.name = ev.name;
                    std::from_chars(ev.id.data(), ev.id.data() + ev.id.size(), e.id);
                    e.data = ev.data;
                    got.push_back(std::move(e));
                });
                if (!got.empty())
                {
                    {
                        std::lock_guard lk(m_replica_mu);
                        for (auto& e : got)
                            m_replica_inbox.push_back(std::move(e));
                    }
                    if (wake >= 0)
                        socketley::eventfd_bump(wake);
                }
                return true;
            },
            err, 1);
        {
            std::lock_guard lk(m_replica_mu);
            m_replica_state = status && status != 200 ? "refused with " + std::to_string(status)
                              : err.empty()           ? "the stream ended; connecting again"
                                                      : err;
        }
        for (int i = 0; i < 20 && !m_replica_stop; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

void search_run::save_replica_seq()
{
    // Written on the lane after the record of the task that brought it, so a crash between keeps the task and reads it
    // again rather than losing it.
    write_replica_seq(m_replica_source, m_replica_seq.load(), false);
}

void search_run::write_replica_seq(const std::string& source, uint64_t seq, bool now)
{
    m_replica_saved = seq;
    const std::string path = m_dir + "/replica";
    const std::string text = source + " " + std::to_string(seq) + "\n";
    if (now)
        replace_file(path, text, durability::data_and_dir);
    else
        m_log_lane.submit(0, [path, text] { replace_file(path, text, durability::data_and_dir); }, [] {});
}

uint64_t search_run::tasks_ended()
{
    // Where every task before has ended, as feed_replicas marks it for the streams: a task's batch is in its journal
    // once it has ended, so a sync begun after holds it.  The tasks before the oldest kept are ended, not walked.
    const uint64_t oldest = m_tasks.empty() ? m_next_task : m_tasks.front()->uid;
    if (oldest && m_replica_ended + 1 < oldest)
        m_replica_ended = oldest - 1;
    while (m_replica_ended + 1 < m_next_task)
    {
        const auto it = m_task_by_uid.find(m_replica_ended + 1);
        if (it != m_task_by_uid.end() && (it->second->status == "enqueued" || it->second->status == "processing"))
            break;
        ++m_replica_ended;
    }
    return m_replica_ended;
}

bool search_run::replica_ready()
{
    tasks_ended();
    while (!m_replica_due.empty() && m_replica_due.front().upto <= m_replica_ended)
    {
        m_replica_ready = std::move(m_replica_due.front());
        m_replica_due.pop_front();
    }
    return m_replica_ready.seq && m_replica_ready.seq != m_replica_saved;
}

void search_run::save_replica_seq_synced()
{
    // --fsync interval: the position written once every journal's sync begun after its tasks ended is in.  A tick
    // whose syncs fail writes nothing; the next one tries again.
    if (!replica() || m_cluster || !replica_ready())
        return;
    struct pending
    {
        size_t left = 1;
        bool ok = true;
    };
    auto p = std::make_shared<pending>();
    auto done = [this, p, at = m_replica_ready, alive = m_alive] {
        if (--p->left || !p->ok || !*alive || at.seq == m_replica_saved)
            return;
        write_replica_seq(at.source, at.seq, false);
    };
    for (auto& [uid, ix] : m_indexes)
        if (ix->journal)
        {
            ++p->left;
            ix->journal->when_durable([p, done](bool ok) {
                p->ok = p->ok && ok;
                done();
            });
        }
    done();
}

void search_run::save_replica_seq_at_stop()
{
    // --fsync interval and never: after the stop's own sync of every journal, the furthest position their tasks reached.
    if (!replica() || m_cluster || m_owner.fsync_mode() == socketley::persist::sync_mode::always)
        return;
    if (replica_ready())
        write_replica_seq(m_replica_ready.source, m_replica_ready.seq, true);
}

void search_run::take_replicated()
{
    std::deque<replica_in> evs;
    {
        std::lock_guard lk(m_replica_mu);
        evs.swap(m_replica_inbox);
    }
    if (evs.empty())
        return;
    // A copy's page holds its documents two deep ({"uid", "docs": [...]}), each as deep as the source took it.
    const json::json_policy policy{json::document_depth + 2, true, false, false};
    bool moved = false, took = false;
    // A cluster node installing a snapshot: what it is sent is never proposed, and it ends at the `synced` of the
    // snapshot's last task, the log bringing what follows.  Sent the writes after its last task alone, it takes each
    // under the task uid the log gave it, as the entry would have; sent a copy of every index, the copy's tasks are its
    // own, and so are the writes after the copy up to the snapshot's last task.
    const bool restoring = m_cluster && m_cluster->restoring;
    struct local_scope
    {
        bool& flag;
        bool was;
        ~local_scope() { flag = was; }
    } scope{m_cluster_local, m_cluster_local};
    if (restoring)
        m_cluster_local = true;
    for (auto& e : evs)
    {
        // What came after the snapshot's end, before the stream was let go of, is the log's.
        if (restoring && m_replica_stop)
            break;
        if (restoring && e.name == "synced")
        {
            // The end of a copy taken before the snapshot's last task: the writes up to it follow.
            if (e.id < m_cluster->restore_upto)
            {
                m_replica_seq = e.id;
                continue;
            }
            m_cluster->restore_uid = e.id;
            m_replica_stop = true;
            cluster_restored();
            break;
        }
        if (restoring && e.name == "reset")
        {
            // A stream that breaks now asks for the copy again, since what this node held goes first.
            m_cluster->restore_copy = true;
            ++m_cluster->restore_copies;
            m_replica_seq = 0;
        }
        jvalue v;
        if (e.name == "hello")
        {
            if (json::json_reader(e.data, policy).document(v))
                if (const jvalue* id = value_at(v, "id"); id && id->s != m_replica_source)
                {
                    std::lock_guard lk(m_replica_mu);
                    m_replica_source = id->s;
                }
            continue;
        }
        if (e.name == "reset")
        {
            // A copy follows: every index this one holds goes first.  The names taken before the first deletion is
            // enqueued, which can run it at once and take its index out of the map being walked.
            ++m_replica_resets;
            // The positions of the history the copy replaces are written no more.
            m_replica_due.clear();
            m_replica_ready = {};
            std::vector<std::string> held;
            held.reserve(m_indexes.size());
            for (const auto& [uid, ix] : m_indexes)
                held.push_back(uid);
            for (std::string& uid : held)
            {
                task t;
                t.type = "indexDeletion";
                t.index_uid = std::move(uid);
                t.details = "{\"deletedDocuments\":null}";
                enqueue(std::move(t));
            }
            continue;
        }
        if (e.name == "synced")
        {
            m_replica_seq = e.id;
            moved = true;
            continue;
        }
        if (e.name == "meta")
        {
            take_meta(e.data);
            continue;
        }
        if (!json::json_reader(e.data, policy).document(v))
            continue;
        if (e.name == "live")
        {
            const jvalue* uid = value_at(v, "uid");
            const jvalue* list = value_at(v, "changes");
            if (!uid || uid->k != jvalue::kind::string || !list || list->k != jvalue::kind::array)
                continue;
            std::vector<live_change> changes;
            for (const jvalue& x : list->items)
            {
                const jvalue* key = value_at(x, "key");
                const jvalue* field = value_at(x, "field");
                const jvalue* value = value_at(x, "value");
                if (!key || !field)
                    continue;
                changes.push_back({key->s, field->s,
                                   value && value->k == jvalue::kind::string ? std::optional<std::string>(value->s)
                                                                             : std::nullopt});
            }
            live_after_tasks(uid->s, std::move(changes));
            continue;
        }
        const auto text = [&](const char* k) {
            const jvalue* x = value_at(v, k);
            return x && x->k == jvalue::kind::string ? std::optional<std::string>(x->s) : std::nullopt;
        };
        if (e.name == "index")
        {
            const auto uid = text("uid");
            if (!uid)
                continue;
            task c;
            c.type = "indexCreation";
            c.index_uid = *uid;
            c.primary_key = text("primaryKey");
            c.details = "{\"primaryKey\":" + (c.primary_key ? jstr(*c.primary_key) : std::string("null")) + "}";
            enqueue(std::move(c));
            if (const jvalue* st = value_at(v, "settings"); st && st->k == jvalue::kind::object)
            {
                task s;
                s.type = "settingsUpdate";
                s.index_uid = *uid;
                s.body = "\n";
                write_json(s.body, *st);
                enqueue(std::move(s));
            }
            if (const jvalue* fk = value_at(v, "foreignKeys"); fk && fk->k == jvalue::kind::array && !fk->items.empty())
            {
                task s;
                s.type = "settingsUpdate";
                s.index_uid = *uid;
                s.body = "foreignKeys\n";
                write_json(s.body, *fk);
                enqueue(std::move(s));
            }
            continue;
        }
        if (e.name == "docs")
        {
            const auto uid = text("uid");
            const jvalue* docs = value_at(v, "docs");
            if (!uid || !docs || docs->k != jvalue::kind::array || docs->items.empty())
                continue;
            task t;
            t.type = "documentAdditionOrUpdate";
            t.index_uid = *uid;
            const api_index* ix = find_index(*uid);
            const auto cur = ix ? ix->current() : nullptr;
            if (cur && cur->primary_key)
                t.primary_key = *cur->primary_key;
            t.received = docs->items.size();
            t.body = "json , replace acl\n";
            write_json(t.body, *docs);
            t.details = "{\"receivedDocuments\":" + std::to_string(t.received) + ",\"indexedDocuments\":null}";
            enqueue(std::move(t));
            continue;
        }
        if (e.name == "task")
        {
            const auto type = text("type"), uid = text("indexUid"), body = text("body");
            if (!type || !uid || !body)
                continue;
            task t;
            if (restoring && !m_cluster->restore_copy)
                t.uid = e.id;
            t.type = *type;
            t.index_uid = *uid;
            t.primary_key = text("primaryKey");
            t.body = *body;
            if (const jvalue* n = value_at(v, "received"))
                std::from_chars(n->s.data(), n->s.data() + n->s.size(), t.received);
            if (const jvalue* d = value_at(v, "details"); d && d->k == jvalue::kind::object)
            {
                write_json(t.details, *d);
                // The counts are this replica's own once its task ends.
                for (const char* slot : {"\"indexedDocuments\":", "\"deletedDocuments\":"})
                    if (size_t at = t.details.find(slot); at != std::string::npos)
                    {
                        at += std::strlen(slot);
                        const size_t end = t.details.find_first_of(",}", at);
                        t.details.replace(at, end - at, "null");
                    }
            }
            if (t.uid)
            {
                ++m_cluster->restore_tasks;
                ++m_cluster->restore_taken;
                cluster_take(std::move(t));
                took = true;
            }
            else
                enqueue(std::move(t));
            ++m_replicated;
            m_replica_seq = e.id;
            moved = true;
        }
    }
    if (took)
        schedule();
    // A cluster node keeps where it is in the log, never a source's place.
    if (moved && !restoring)
    {
        if (m_owner.fsync_mode() == socketley::persist::sync_mode::always)
            save_replica_seq();
        else
            m_replica_due.push_back({m_replica_source, m_replica_seq.load(), m_next_task - 1});
    }
}

// ---- what no task carries: the dynamic search rules, ES aliases and templates, Typesense aliases and sets ----

std::string search_run::meta_json(bool rules) const
{
    const auto sets = [](const std::map<std::string, jvalue>& of) {
        std::string out = "{";
        for (const auto& [name, v] : of)
        {
            out += (out.size() > 1 ? "," : "") + jstr(name) + ":";
            write_json(out, v);
        }
        return out + "}";
    };
    std::string out = "{\"esAliases\":{";
    bool first = true;
    for (const auto& [alias, names] : m_es_aliases)
    {
        out += (first ? "" : ",") + jstr(alias) + ":[";
        first = false;
        bool inner = true;
        for (const std::string& ix : names)
        {
            out += (inner ? "" : ",") + jstr(ix);
            inner = false;
        }
        out += "]";
    }
    out += "},\"esTemplates\":" + sets(m_es_templates) + ",\"tsAliases\":{";
    first = true;
    for (const auto& [alias, name] : m_ts_aliases)
    {
        out += (first ? "" : ",") + jstr(alias) + ":" + jstr(name);
        first = false;
    }
    out += "},\"tsSynonymSets\":" + sets(m_ts_synonym_sets) + ",\"tsCurationSets\":" + sets(m_ts_curation_sets) +
           ",\"features\":{";
    first = true;
    for (const auto& [name, on] : m_features)
    {
        out += (first ? "" : ",") + jstr(name) + ":" + (on ? "true" : "false");
        first = false;
    }
    out += "}";
    if (rules)
        out += ",\"rules\":" + sets(m_rules);
    return out + "}";
}

void search_run::take_meta(std::string_view text)
{
    jvalue v;
    if (!json::json_reader(text, json::json_policy{64, true, false, false}).document(v) || v.k != jvalue::kind::object)
        return;
    const auto object = [&](const char* name) {
        const jvalue* x = value_at(v, name);
        return x && x->k == jvalue::kind::object ? x : nullptr;
    };
    const auto sets = [&](const char* name, std::map<std::string, jvalue>& into) {
        const jvalue* x = object(name);
        if (!x)
            return false;
        into.clear();
        for (const auto& [k, item] : x->members)
            into[k] = item;
        return true;
    };
    // Saved as the source's own change is, and told no further by this node.
    struct taking
    {
        bool& flag;
        ~taking() { flag = false; }
    } scope{m_meta_taking};
    m_meta_taking = true;
    bool es = sets("esTemplates", m_es_templates);
    if (const jvalue* a = object("esAliases"))
    {
        m_es_aliases.clear();
        for (const auto& [alias, names] : a->members)
            for (const jvalue& ix : names.items)
                m_es_aliases[alias].insert(ix.s);
        es = true;
    }
    if (es)
        save_es_meta();
    bool ts = sets("tsSynonymSets", m_ts_synonym_sets);
    ts = sets("tsCurationSets", m_ts_curation_sets) || ts;
    if (const jvalue* a = object("tsAliases"))
    {
        m_ts_aliases.clear();
        for (const auto& [alias, name] : a->members)
            m_ts_aliases[alias] = name.s;
        ts = true;
    }
    if (ts)
        save_ts_meta();
    if (sets("rules", m_rules))
        save_rules();
    // The experimental features, which a replica and a follower take no PATCH of their own for.
    if (const jvalue* f = object("features"))
    {
        m_features.clear();
        for (const auto& [name, on] : f->members)
            m_features[name] = on.k == jvalue::kind::boolean && on.b;
        save_features();
    }
}

void search_run::meta_changed()
{
    if (m_meta_taking || m_shard != 0)
        return;
    ++m_meta_seq;
    feed_replicas();
    // A cluster's nodes take it from the log, as they take the keys; the rules are tasks there already.
    if (m_cluster && !cluster_follower() && !m_cluster_local)
    {
        cluster_entry e;
        e.meta = meta_json(false);
        m_cluster->node->propose(cluster_entry_json(e));
        cluster_pump();
    }
}

namespace {

// A `live` event's data: the index and changes [from, to) of `changes`.
std::string live_event(const std::string& uid, const std::vector<live_change>& changes, size_t from, size_t to)
{
    std::string d = "{\"uid\":" + jstr(uid) + ",\"changes\":[";
    for (size_t i = from; i < to; ++i)
        d += std::string(i > from ? "," : "") + "{\"key\":" + jstr(changes[i].key) + ",\"field\":" + jstr(changes[i].field) +
             ",\"value\":" + (changes[i].value ? jstr(*changes[i].value) : std::string("null")) + "}";
    return d + "]}";
}

}   // namespace

std::vector<std::string> search_run::live_events() const
{
    // A thousand changes an event, so one index's values are no single line of any length.
    constexpr size_t each = 1000;
    std::vector<std::string> out;
    for (const auto& [uid, ix] : m_indexes)
    {
        const auto cur = ix->current();
        if (!cur || cur->settings->roles.live.empty())
            continue;
        for (const auto& part : ix->parts)
        {
            if (!part)
                continue;
            const std::vector<live_change> changes = part->live_snapshot();
            for (size_t at = 0; at < changes.size(); at += each)
                out.push_back(live_event(uid, changes, at, std::min(changes.size(), at + each)));
        }
    }
    std::reverse(out.begin(), out.end());
    return out;
}

void search_run::live_after_tasks(const std::string& uid, std::vector<live_change> changes)
{
    for (size_t at = m_tasks.size(); at > open_from(); --at)
        if (const task& t = *m_tasks[at - 1]; t.status == "enqueued" || t.status == "processing")
        {
            m_task_hooks[t.uid].push_back([this, uid, changes = std::move(changes)](const task&) { live_everywhere(uid, changes); });
            return;
        }
    live_everywhere(uid, changes);
}

void search_run::tell_replicas_live(const std::string& uid, const std::vector<live_change>& changes)
{
    if (m_replica_streams.empty() || changes.empty())
        return;
    const std::string d = live_event(uid, changes, 0, changes.size());
    for (replica_stream& s : m_replica_streams)
    {
        auto c = s.conn.lock();
        // A stream still copying or behind is sent every index's values once it has caught up (feed_replica).
        if (!c || c->dead || s.copying || s.until || s.live_owed)
            continue;
        // After the values it is still being sent, which are older than this change.
        if (!s.live_left.empty())
        {
            s.live_left.insert(s.live_left.begin(), d);
            continue;
        }
        socketley::http::sse::event(c->out, {}, "live", d);
        m_http.flush(c);
    }
}

}   // namespace socketley::search
