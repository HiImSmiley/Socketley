#include "search_run.h"
#include "../../shared/search/block_cache.h"

#include "../../shared/search/cjk_dict.h"

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

#include "search_edit.h"
#include "search_instance.h"
#include "search_json.h"
#include "../../shared/loop/blocking_write.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::search
{

bool task_documents(const task& t, std::vector<jvalue>& docs, bool& update, bool& skip, api_error& err);


api_index* search_run::make_index(const std::string& uid, std::optional<std::string> pk, std::string& why)
{
    if (!index_dir_name_ok(uid))
    {
        why = "`" + uid + "` cannot name an index's directory";
        return nullptr;
    }
    if (m_unopened.count(uid))
    {
        why = "the index `" + uid + "` did not open at start; its files are kept until it does";
        return nullptr;
    }
    // One partition, which every shard searches and shard 0 writes, since each partition walks a dictionary nearly the
    // whole index's size; a schema's partitions= or search-repartition splits a large one over the shards.
    auto a = std::make_unique<api_index>();
    a->uid = uid;
    a->partitions = 1;
    if (const schema_line* d = declared(uid); d && d->partitions)
        a->partitions = d->partitions;
    if (!open_parts(*a, pk, true, why) || !a->current() || !attach_journal(*a, why))
    {
        if (why.empty())
            why = "the index `" + uid + "` could not be made";
        return nullptr;
    }
    a->created_ns = a->updated_ns = now_ns();
    std::string text;
    write_json(text, default_settings());
    a->settings_json = text;
    api_index* out = a.get();
    m_indexes[uid] = std::move(a);
    // On the lane before the batch that made it is built, so no answer of that batch comes before indexes.json names it.
    save_meta();
    return out;
}

void search_run::drop_parsed(task& t)
{
    if (!t.parsed)
        return;
    m_parsed_bytes -= std::min<uint64_t>(m_parsed_bytes, t.body.size());
    t.parsed.reset();
}

void search_run::finish(task& t, std::string details, std::string error)
{
    drop_parsed(t);
    // The runtime's own vector write is told to no one; a failure goes to the log and the documents are asked again.
    if (t.internal)
    {
        t.finished_ns = now_ns();
        t.status = error.empty() ? "succeeded" : "failed";
        t.ops.clear();
        if (!error.empty())
            LOG_WARN(("search " + std::string(m_owner.get_name()) + ": index " + t.index_uid +
                      ": the vectors its embedders made could not be written: " + error).c_str());
        else if (api_index* ix = find_index(t.index_uid))
            ix->updated_ns = t.finished_ns;
        vector_task_done();
        return;
    }
    t.finished_ns = now_ns();
    if (!t.started_ns)
        t.started_ns = t.finished_ns;
    m_fig.task_time.observe(static_cast<uint64_t>(t.started_ns), static_cast<uint64_t>(t.finished_ns));
    t.status = error.empty() ? "succeeded" : "failed";
    if (!details.empty())
        t.details = std::move(details);
    t.error = std::move(error);
    if (!t.error.empty())
        ++m_owner.m_stat_tasks_failed;
    t.ops.clear();
    // A document task keeps what it was sent, which the task documents route reads, and every write that succeeded
    // keeps it for the replicas; the others drop their bodies.
    if (t.type != "documentAdditionOrUpdate" && !replicated_type(t))
    {
        t.body.clear();
        t.body.shrink_to_fit();
    }
    m_held_bytes += t.body.size();
    m_last_update_ns = t.finished_ns;
    if (api_index* ix = t.index_uid.empty() ? nullptr : find_index(t.index_uid))
        ix->updated_ns = t.finished_ns;
    persist_task(t);
    task_done(t);
    if (m_script.wants_task())
        m_script.task(task_json(t));
    if (m_notify)
    {
        std::string d = "\"taskUid\":" + std::to_string(t.uid) + ",\"type\":";
        json::quote_into(d, t.type);
        if (!t.error.empty())
        {
            d += ",\"error\":";
            d += t.error;
        }
        notify_event(t.error.empty() ? "task.succeeded" : "task.failed", t.index_uid, d);
    }
}

// The bytes of every file under `dir`, its directories walked too.
uint64_t file_bytes_under(const std::string& dir)
{
    DIR* d = ::opendir(dir.c_str());
    if (!d)
        return 0;
    uint64_t sum = 0;
    while (const dirent* e = ::readdir(d))
    {
        if (e->d_name[0] == '.' && (!e->d_name[1] || (e->d_name[1] == '.' && !e->d_name[2])))
            continue;
        const std::string p = dir + "/" + e->d_name;
        struct stat st{};
        if (::lstat(p.c_str(), &st) != 0)
            continue;
        if (S_ISDIR(st.st_mode))
            sum += file_bytes_under(p);
        else if (S_ISREG(st.st_mode))
            sum += static_cast<uint64_t>(st.st_size);
    }
    ::closedir(d);
    return sum;
}


uint64_t search_run::disk_bytes() const
{
    // Walked once a second at most: a batch a second apart from the last reads the files' sizes, one within it the sum
    // the last one read, so a stream of small writes costs no walk of every index's directory each.
    const int64_t now = wall::now_sec_coarse();
    if (now == m_disk_at)
        return m_disk_sum;
    uint64_t sum = 0;
    for (const auto& [uid, ix] : m_indexes)
        sum += file_bytes_under(index_dir(uid));
    m_disk_at = now;
    m_disk_sum = sum;
    return sum;
}

void search_run::notify_event(std::string_view event, const std::string& uid, std::string_view detail)
{
    if (!m_notify)
        return;
    std::string j = "{\"event\":";
    json::quote_into(j, event);
    j += ",\"search\":";
    json::quote_into(j, m_owner.get_name());
    j += ",\"indexUid\":";
    json::quote_into(j, uid);
    if (!detail.empty())
    {
        j += ',';
        j += detail;
    }
    j += '}';
    for (const auto& n : m_notify_names)
        m_notify->add(n, j, uid);
}

void search_run::finish_batch(std::vector<task*>& batch)
{
    if (batch.empty() || batch.front()->internal)
        return;
    // Documents or settings changed: the embedders that compute vectors may have documents to send.
    m_embed_due = true;
    batch_record& b = m_batches[*batch.front()->batch];
    b.finished_ns = now_ns();
    if (b.documents)
        if (const api_index* ix = find_index(batch.front()->index_uid))
            b.bytes_after = ix->documents() ? ix->memory() : 0;
    std::string merged = "{";
    for (task* t : batch)
        if (t->details.size() > 2)
            merged += std::string(merged.size() > 1 ? "," : "") + t->details.substr(1, t->details.size() - 2);
    b.details = merged + "}";
    if (m_batches.size() > 10000)
        m_batches.erase(m_batches.begin());
    save_meta();
}

void search_run::drop_tasks(const std::vector<uint64_t>& gone)
{
    if (gone.empty())
        return;
    // A task a journal names stays until its documents are in a segment file: its line is their only copy.
    const std::unordered_set<uint64_t> held = journal_held();
    for (const uint64_t u : gone)
    {
        const auto it = m_task_by_uid.find(u);
        if (it == m_task_by_uid.end() || held.contains(u))
            continue;
        // A replica that has not taken a deleted write yet is sent a copy instead.
        if (replicated_type(*it->second))
            m_replica_floor = std::max(m_replica_floor, u);
        m_held_bytes -= std::min<uint64_t>(m_held_bytes, it->second->body.size());
        m_task_by_uid.erase(it);
        const int fd = m_log_fd;
        const std::string line = "{\"deleted\":\"" + std::to_string(u) + "\"}\n";
        ++m_log_lines;
        m_log_lane.submit(0, [fd, line] {
            if (fd >= 0 && socketley::write_all(fd, line.data(), line.size())) {}
        }, [] {});
    }
    m_tasks.erase(std::remove_if(m_tasks.begin(), m_tasks.end(),
                                 [&](const std::unique_ptr<task>& o) { return !m_task_by_uid.count(o->uid); }),
                  m_tasks.end());
    tasks_moved();
    // A batch whose tasks are all deleted goes with them, as Meilisearch's does.
    for (auto it = m_batches.begin(); it != m_batches.end();)
    {
        bool any = false;
        for (const uint64_t u : it->second.tasks)
            any = any || m_task_by_uid.count(u);
        it = any ? std::next(it) : m_batches.erase(it);
    }
}

size_t search_run::open_from() const
{
    while (m_open_from < m_tasks.size() && m_tasks[m_open_from]->status != "enqueued" &&
           m_tasks[m_open_from]->status != "processing")
        ++m_open_from;
    return std::min(m_open_from, m_tasks.size());
}

void search_run::trim_tasks()
{
    // Meilisearch forgets its oldest finished tasks once it holds a million; a task here keeps more, so fewer.
    if (m_tasks.size() <= max_tasks)
        return;
    std::vector<uint64_t> gone;
    for (const auto& o : m_tasks)
    {
        if (m_tasks.size() - gone.size() <= tasks_after_trim)
            break;
        if (o->status != "enqueued" && o->status != "processing")
            gone.push_back(o->uid);
    }
    drop_tasks(gone);
}

void search_run::release_journals(std::vector<std::string> owed)
{
    if (owed.empty())
    {
        m_busy = false;
        if (m_compact_after_release)
        {
            m_compact_after_release = false;
            compact_tasks(256);
        }
        schedule();
        return;
    }
    const std::string name = std::move(owed.back());
    owed.pop_back();
    flush_index(name, true, [this, owed = std::move(owed)]() mutable { release_journals(std::move(owed)); });
}

void search_run::schedule()
{
    // Shard 0 alone runs tasks; the others hand it every write.
    if (m_busy || m_stopped || m_shard != 0)
        return;
    if (m_release_wanted)
    {
        m_release_wanted = false;
        std::vector<std::string> owed;
        for (const auto& [name, ix] : m_indexes)
            if (!ix->journal_tasks.empty())
                owed.push_back(name);
        if (!owed.empty())
        {
            m_busy = true;
            m_compact_after_release = true;
            release_journals(std::move(owed));
            return;
        }
    }
    trim_tasks();
    // Cancelations and deletions of tasks go before the rest.
    for (size_t at = open_from(); at < m_tasks.size(); ++at)
    {
        task& t = *m_tasks[at];
        if (t.status != "enqueued" || t.held || (t.type != "taskCancelation" && t.type != "taskDeletion"))
            continue;
        // A deletion of tasks first has every journal that names tasks written to a segment file, which lets them go;
        // then the tasks run on and come back to it.
        if (t.type == "taskDeletion" && !t.released)
        {
            t.released = true;
            std::vector<std::string> owed;
            for (const auto& [name, ix] : m_indexes)
                if (!ix->journal_tasks.empty())
                    owed.push_back(name);
            if (!owed.empty())
            {
                m_busy = true;
                release_journals(std::move(owed));
                return;
            }
        }
        t.batch = m_next_batch++;
        t.started_ns = now_ns();
        m_batches[*t.batch] = batch_record{*t.batch, {t.uid}, t.started_ns, 0, {}};
        // The query, and on the line after it the index patterns of the key that asked, where it was not the master.
        const size_t nl = t.body.find('\n');
        const jvalue q = query_object(t.body.substr(0, nl));
        std::vector<std::string> scope;
        for (size_t at = nl == std::string::npos ? std::string::npos : nl + 1; at != std::string::npos && at <= t.body.size();)
        {
            const size_t c = t.body.find(',', at);
            scope.push_back(t.body.substr(at, c == std::string::npos ? std::string::npos : c - at));
            at = c == std::string::npos ? std::string::npos : c + 1;
        }
        std::set<std::string> statuses, types, indexes;
        std::set<uint64_t> uids;
        for (const auto& [name, v] : q.members)
        {
            size_t at = 0;
            while (at <= v.s.size())
            {
                const size_t c = v.s.find(',', at);
                const std::string x = v.s.substr(at, c == std::string::npos ? std::string::npos : c - at);
                if (name == "statuses" && x != "*")
                    statuses.insert(x);
                if (name == "types" && x != "*")
                    types.insert(x);
                if (name == "indexUids" && x != "*")
                    indexes.insert(x);
                if (name == "uids")
                {
                    uint64_t u = 0;
                    std::from_chars(x.data(), x.data() + x.size(), u);
                    uids.insert(u);
                }
                if (c == std::string::npos)
                    break;
                at = c + 1;
            }
        }
        const auto matches = [&](const task& o) {
            const bool ours = nl == std::string::npos ||
                              (!o.index_uid.empty() && std::any_of(scope.begin(), scope.end(), [&](const std::string& p) {
                                   return index_pattern_covers(p, o.index_uid);
                               }));
            return o.uid != t.uid && ours && (statuses.empty() || statuses.count(o.status)) &&
                   (types.empty() || types.count(o.type)) && (indexes.empty() || indexes.count(o.index_uid)) &&
                   (uids.empty() || uids.count(o.uid));
        };
        uint64_t done = 0;
        const bool del = t.type == "taskDeletion";
        if (del)
        {
            const std::unordered_set<uint64_t> held = journal_held();
            std::vector<uint64_t> gone;
            for (const auto& o : m_tasks)
                if (matches(*o) && o->status != "enqueued" && o->status != "processing" && !held.contains(o->uid))
                    gone.push_back(o->uid);
            drop_tasks(gone);
            done = gone.size();
        }
        else
            for (auto& o : m_tasks)
                if (matches(*o) && o->status == "enqueued")
                {
                    o->status = "canceled";
                    o->canceled_by = t.uid;
                    o->batch = t.batch;
                    o->started_ns = t.started_ns;
                    o->finished_ns = now_ns();
                    o->ops.clear();
                    o->body.clear();
                    persist_task(*o);
                    task_done(*o);
                    ++done;
                }
        // The details as enqueued, the count of what was done put in.
        std::string d = t.details;
        const std::string slot = del ? "\"deletedTasks\":null" : "\"canceledTasks\":null";
        if (const size_t at = d.find(slot); at != std::string::npos)
            d.replace(at, slot.size(), std::string(del ? "\"deletedTasks\":" : "\"canceledTasks\":") + std::to_string(done));
        std::vector<task*> one{&t};
        finish(t, d, {});
        finish_batch(one);
        // The vector may have been changed under `t`'s iterator: start over.
        schedule();
        return;
    }
    // The vectors the embedders made go in before the next client task: each write is small and keeps the documents
    // it names from being asked for again.
    if (run_vector_writes())
        return;
    task* head = nullptr;
    size_t head_at = open_from();
    // While a snapshot comes in, a proposal of this node's waits for its entry behind the copy's tasks.
    const bool restoring = m_cluster && m_cluster->restoring;
    for (; head_at < m_tasks.size(); ++head_at)
        if (m_tasks[head_at]->status == "enqueued" && !(restoring && m_tasks[head_at]->held))
        {
            head = m_tasks[head_at].get();
            break;
        }
    // A task a cluster has not committed yet holds up those after it, which keeps the log's order.
    if (!head || head->held)
        return;
    std::vector<task*> batch{head};
    if (head->type == "documentAdditionOrUpdate")
    {
        // The next document additions of the same index join it, up to 1,000 tasks or 100 MB.
        size_t bytes = head->body.size();
        for (size_t at = head_at + 1; at < m_tasks.size(); ++at)
        {
            auto& tp = m_tasks[at];
            if (tp->status != "enqueued")
                continue;
            if (tp->held)
                break;
            if (tp->index_uid != head->index_uid)
                continue;
            if (tp->type != "documentAdditionOrUpdate" || batch.size() >= 1000 || bytes + tp->body.size() > (100u << 20))
                break;
            batch.push_back(tp.get());
            bytes += tp->body.size();
        }
    }
    const uint64_t buid = m_next_batch++;
    batch_record rec;
    rec.uid = buid;
    rec.started_ns = now_ns();
    for (task* t : batch)
    {
        t->status = "processing";
        t->batch = buid;
        t->started_ns = rec.started_ns;
        rec.tasks.push_back(t->uid);
        if (t->type.rfind("document", 0) == 0)
        {
            rec.documents = true;
            rec.sent += t->received;
        }
    }
    if (rec.documents)
        if (const api_index* ix = find_index(batch.front()->index_uid))
            rec.bytes_before = ix->documents() ? ix->memory() : 0;
    m_batches[buid] = rec;
    run_batch(std::move(batch));
}

void search_run::run_batch(std::vector<task*> batch)
{
    m_busy = true;
    task& head = *batch.front();
    // A dictionary a settings change names is read on the lane first, never on the loop.
    if (head.type == "settingsUpdate" && head.body.find("x-socketley-segmentation") != std::string::npos)
    {
        jvalue patch;
        json::json_reader(std::string_view(head.body).substr(head.body.find('\n') + 1),
                          json::json_policy{64, false, false, true})
            .document(patch);
        if (const jvalue* sg = value_at(patch, "x-socketley-segmentation"); sg && sg->k == jvalue::kind::string)
            if (const std::string path = dictionaries_dir() + "/" + sg->s; !cjk_dict_known(path))
            {
                m_lane.submit(0, [path] { cjk_dict_of(path); },
                              [this, b = std::move(batch)]() mutable {
                                  if (!m_stopped)
                                      run_batch(std::move(b));
                              });
                return;
            }
    }
    const auto done_all = [this](std::vector<task*>& b) {
        finish_batch(b);
        m_busy = false;
        schedule();
    };
    const auto fail_all = [this, done_all](std::vector<task*> b, const api_error& e) {
        for (task* t : b)
        {
            std::string d = t->details;
            for (const char* slot : {"\"indexedDocuments\":null", "\"deletedDocuments\":null", "\"editedDocuments\":null"})
                if (const size_t at = d.find(slot); at != std::string::npos)
                    d.replace(at, std::strlen(slot), std::string(slot).substr(0, std::strlen(slot) - 4) + "0");
            finish(*t, d, e.json());
        }
        done_all(b);
    };
    const std::string uid = head.index_uid;

    // --max-bytes: a write that would add to indexes already at the bound fails, as Meilisearch fails one on a full disk.
    if (const uint64_t most = m_owner.get_max_bytes();
        most && !head.internal && (head.type == "documentAdditionOrUpdate" || head.type == "settingsUpdate"))
    {
        if (const uint64_t held = disk_bytes(); held >= most)
        {
            notify_event("quota.reached", uid,
                         "\"maxBytes\":" + std::to_string(most) + ",\"bytes\":" + std::to_string(held));
            fail_all(batch, api_fail("no_space_left_on_device",
                                     "There was no space left on the device to perform the action: the indexes take " +
                                         std::to_string(held) + " bytes of --max-bytes " + std::to_string(most) + "."));
            return;
        }
    }

    // A line of --schema bounds its index: documents added once it holds max_docs or takes max_bytes fail.
    if (const schema_line* d = declared(uid); d && !head.internal && head.type == "documentAdditionOrUpdate")
        if (const api_index* ix = find_index(uid))
        {
            const uint64_t docs = ix->documents();
            // Its directory walked once a second at most, as disk_bytes() walks them all.
            uint64_t held = 0;
            if (d->max_bytes)
            {
                auto& kept = m_index_disk[uid];
                if (const int64_t now = wall::now_sec_coarse(); kept.first != now)
                    kept = {now, file_bytes_under(index_dir(uid))};
                held = kept.second;
            }
            if ((d->max_docs && docs >= d->max_docs) || (d->max_bytes && held >= d->max_bytes))
            {
                const std::string why = d->max_docs && docs >= d->max_docs
                                            ? "the index holds " + std::to_string(docs) + " documents of max_docs " +
                                                  std::to_string(d->max_docs)
                                            : "the index takes " + std::to_string(held) + " bytes of max_bytes " +
                                                  std::to_string(d->max_bytes);
                notify_event("quota.reached", uid, "\"maxDocs\":" + std::to_string(d->max_docs) +
                                                       ",\"maxBytes\":" + std::to_string(d->max_bytes));
                fail_all(batch, api_fail("no_space_left_on_device",
                                         "There was no space left on the device to perform the action: " + why +
                                             " in --schema."));
                return;
            }
        }

    if (head.type == "dumpCreation" || head.type == "snapshotCreation")
    {
        // A dump: each index's documents, settings and metadata, as the layout inside Meilisearch's v6 archive.
        const std::string dump_uid = [&] {
            char b[96];
            const time_t s = static_cast<time_t>(now_ns() / 1000000000);
            struct tm t{};
            gmtime_r(&s, &t);
            std::snprintf(b, sizeof b, "%04d%02d%02d-%02d%02d%02d%03d", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday,
                          t.tm_hour, t.tm_min, t.tm_sec, static_cast<int>((now_ns() / 1000000) % 1000));
            return std::string(b);
        }();
        // Each index's views taken here; its documents read on the lane, which writes them, not on the loop.
        struct part
        {
            std::string uid, settings, meta;
            std::vector<std::shared_ptr<const view>> views;
        };
        std::vector<part> parts;
        for (const auto& [name, ix] : m_indexes)
        {
            part p;
            p.uid = name;
            p.settings = shown_settings(ix->settings_json);
            p.views = ix->views();
            const auto v = ix->current();
            p.meta = "{\"uid\":" + jstr(name) + ",\"primaryKey\":" + (v->primary_key ? jstr(*v->primary_key) : "null") +
                     ",\"createdAt\":\"" + rfc3339(ix->created_ns) + "\",\"updatedAt\":\"" + rfc3339(ix->updated_ns) + "\"}";
            parts.push_back(std::move(p));
        }
        const std::string dir = m_dir + (head.type == "dumpCreation" ? "/dumps/" + dump_uid : "/snapshots/" + dump_uid);
        auto b = std::make_shared<std::vector<task*>>(batch);
        m_lane.submit(0, [dir, parts] {
            for (const std::string& d : {dir.substr(0, dir.rfind('/')), dir, dir + "/indexes"})
                ::mkdir(d.c_str(), 0700);
            replace_file(dir + "/metadata.json", "{\"dumpVersion\":\"V6\",\"dbVersion\":\"1.56.2\"}", durability::data);
            // Every document read once: none of it kept in the cache searches read through.
            const cache_budget keep_none(0);
            for (const auto& p : parts)
            {
                const std::string at = dir + "/indexes/" + p.uid;
                ::mkdir(at.c_str(), 0700);
                replace_file(at + "/settings.json", p.settings, durability::data);
                // Written a few MiB at a time under another name, then given its own: never the whole index in memory.
                const std::string tmp = at + "/documents.jsonl.tmp";
                const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
                std::string docs;
                bool wrote = fd >= 0;
                for (const auto& v : p.views)
                    v->live.each([&](uint32_t o) {
                        docs.append(v->doc(o));
                        docs += '\n';
                        if (docs.size() >= (4u << 20))
                        {
                            wrote = wrote && socketley::write_all(fd, docs.data(), docs.size());
                            docs.clear();
                        }
                        return wrote;
                    });
                wrote = wrote && socketley::write_all(fd, docs.data(), docs.size()) && ::fdatasync(fd) == 0;
                if (fd >= 0)
                    ::close(fd);
                if (!wrote || ::rename(tmp.c_str(), (at + "/documents.jsonl").c_str()) < 0)
                    ::unlink(tmp.c_str());
                replace_file(at + "/metadata.json", p.meta, durability::data);
            }
        }, [this, b, dump_uid, done_all]() mutable {
            for (task* t : *b)
                finish(*t, t->type == "dumpCreation" ? "{\"dumpUid\":" + jstr(dump_uid) + "}" : "", {});
            done_all(*b);
        });
        return;
    }

    if (head.type == "dsrUpdate" || head.type == "dsrClear")
    {
        std::string details = apply_rules_task(head);
        finish(head, std::move(details), {});
        done_all(batch);
        return;
    }
    if (head.type == "export")
    {
        run_export(head, [this, batch, done_all](std::string details, std::string error) mutable {
            finish(*batch.front(), std::move(details), std::move(error));
            done_all(batch);
        });
        return;
    }
    if (head.type == "indexRepartition")
    {
        repartition(std::move(batch), fail_all, done_all);
        return;
    }
    if (head.type == "indexSwap" && m_nshards > 1)
    {
        fail_all(batch, api_fail("internal", "Swapping indexes kept in partitions over shards is not done yet; run the "
                                             "runtime with one shard to swap them."));
        return;
    }
    if (head.type == "indexSwap")
    {
        bool good = false;
        jvalue swaps;
        good = json::json_reader(head.body, json::json_policy{8, false, false, true}).document(swaps);
        for (const auto& s : swaps.items)
        {
            const jvalue* names = value_at(s, "indexes");
            const jvalue* rename = value_at(s, "rename");
            if (!good || !names || names->items.size() != 2 || !index_dir_name_ok(names->items[0].s) ||
                !index_dir_name_ok(names->items[1].s))
            {
                fail_all(batch, api_fail("invalid_swap_indexes", "A swap names an index no directory can be named."));
                return;
            }
            const std::string a = names->items[0].s, b2 = names->items[1].s;
            const bool ren = rename && rename->b;
            if (!find_index(a) || (!ren && !find_index(b2)))
            {
                fail_all(batch, api_fail("index_not_found", "Index `" + (find_index(a) ? b2 : a) + "` not found."));
                return;
            }
        }
        // Each pair: the directories exchanged (or one renamed), both indexes opened again where they now are.
        std::vector<std::pair<std::string, std::pair<std::string, bool>>> todo;
        for (const auto& s : swaps.items)
        {
            const jvalue* names = value_at(s, "indexes");
            const jvalue* rename = value_at(s, "rename");
            todo.push_back({names->items[0].s, {names->items[1].s, rename && rename->b}});
        }
        // An index's creation goes with its documents, as Meilisearch swaps whole indexes: the one under a name now
        // was made when its documents' index was, a renamed one when it was first.
        std::map<std::string, int64_t> created;
        for (const auto& [a, rest] : todo)
        {
            const api_index* ia = find_index(a);
            const api_index* ib = find_index(rest.first);
            if (ia)
                created[rest.first] = ia->created_ns;
            if (ib && !rest.second)
                created[a] = ib->created_ns;
        }
        for (const auto& [a, rest] : todo)
        {
            m_indexes.erase(a);
            m_indexes.erase(rest.first);
        }
        auto b = std::make_shared<std::vector<task*>>(batch);
        std::vector<swap_pair> pairs;
        for (const auto& [a, rest] : todo)
            pairs.push_back({a, rest.first, rest.second});
        const bool sync = m_owner.fsync_mode() != socketley::persist::sync_mode::never;
        // Written down before the first directory moves, so a start after a crash ends the swap and runs it no second time.
        m_lane.submit(0, [dir = m_dir, pairs, sync, uid = head.uid] { swap_directories(dir, uid, pairs, 0, false, sync); },
                      [this, b, todo, created, done_all]() mutable {
            for (const auto& [a, rest] : todo)
                for (const std::string& n : {a, rest.first})
                {
                    index::options o;
                    o.dir = index_dir(n);
                    o.sync = m_owner.fsync_mode() != socketley::persist::sync_mode::never;
                    std::string why;
                    if (auto ix = index::open(o, why))
                    {
                        auto entry = std::make_unique<api_index>();
                        entry->uid = n;
                        entry->parts.push_back(std::move(ix));
                        entry->writes.push_back(true);
                        entry->created_ns = entry->updated_ns = now_ns();
                        if (const auto c = created.find(n); c != created.end() && c->second)
                            entry->created_ns = c->second;
                        jvalue s = default_settings();
                        jvalue parsed;
                        if (!entry->current()->settings_text.empty() &&
                            json::json_reader(entry->current()->settings_text).document(parsed))
                            s = parsed;
                        write_json(entry->settings_json, s);
                        entry->parts[0]->adopt_settings(std::make_shared<index_settings>(typed_settings(s, dictionaries_dir())));
                        // The journal moved with the directory; what it holds is made again here.
                        if (!attach_journal(*entry, why))
                            LOG_WARN(("search: index " + n + ": " + why).c_str());
                        m_indexes[n] = std::move(entry);
                    }
                }
            for (task* t : *b)
                finish(*t, {}, {});
            done_all(*b);
        });
        return;
    }

    api_index* ix = find_index(uid);
    if (head.type == "indexCreation")
    {
        if (ix)
        {
            fail_all(batch, api_fail("index_already_exists", "Index `" + uid + "` already exists."));
            return;
        }
        std::string why;
        if (!make_index(uid, head.primary_key, why))
        {
            fail_all(batch, api_fail("index_creation_failed", why));
            return;
        }
        // The other shards make their partitions with an empty share, and read the index before it is answered.
        if (m_nshards > 1)
        {
            run_partitioned(std::move(batch), {}, head.primary_key, false, nullptr, std::nullopt, {}, fail_all, done_all);
            return;
        }
        // Said done once the lane wrote indexes.json, which make_index queued.
        auto b = std::make_shared<std::vector<task*>>(batch);
        m_lane.submit(0, [] {}, [this, b, done_all]() mutable {
            finish(*b->front(), {}, {});
            done_all(*b);
        });
        return;
    }
    if (head.type == "indexDeletion")
    {
        if (!ix)
        {
            fail_all(batch, api_fail("index_not_found", "Index `" + uid + "` not found."));
            return;
        }
        if (!index_dir_name_ok(uid))
        {
            fail_all(batch, api_fail("invalid_index_uid", "`" + uid + "` cannot name an index's directory."));
            return;
        }
        const uint64_t n = ix->documents();
        m_indexes.erase(uid);
        const std::string dir = index_dir(uid);
        auto b = std::make_shared<std::vector<task*>>(batch);
        // Every shard lets the index go before its files do.
        refresh_everywhere(uid, [this, b, n, dir, done_all]() {
            m_lane.submit(0, [dir] { remove_tree(dir); }, [this, b, n, done_all]() mutable {
                for (task* t : *b)
                    finish(*t, "{\"deletedDocuments\":" + std::to_string(n) + "}", {});
                done_all(*b);
            });
        });
        return;
    }
    // Every other task writes to an index, made first where a document or setting names one not there; a compaction
    // names one to compact, and makes none.
    if (!ix && head.type != "indexUpdate" && head.type != "documentDeletion" && head.type != "documentEdition" &&
        head.type != "indexCompaction")
    {
        std::string why;
        ix = make_index(uid, std::nullopt, why);
        if (!ix)
        {
            fail_all(batch, api_fail("index_creation_failed", why));
            return;
        }
    }
    if (!ix)
    {
        fail_all(batch, api_fail("index_not_found", "Index `" + uid + "` not found."));
        return;
    }
    if (head.type == "indexCompaction")
    {
        // A compaction (`search repair`) leaves no deleted document's bytes on disk (plan 9.1): the RAM segments
        // flushed and the journal before them dropped, every partition this shard writes merged into one segment,
        // and the task log rewritten without what finished writes sent.
        const std::string pre = std::to_string(ix->memory()) + " B";
        auto b = std::make_shared<std::vector<task*>>(batch);
        flush_index(uid, true, [this, uid, b, pre, done_all]() mutable {
            api_index* now = find_index(uid);
            std::vector<index*> libs;
            for (size_t k = 0; now && k < now->parts.size(); ++k)
                if (now->parts[k] && now->writes[k])
                    libs.push_back(now->parts[k].get());
            auto merged = std::make_shared<std::vector<std::optional<built_batch>>>(libs.size());
            m_lane.submit(0, [libs, merged] {
                for (size_t k = 0; k < libs.size(); ++k)
                    (*merged)[k] = libs[k]->plan_merge(true, true);
            }, [this, uid, b, pre, libs, merged, done_all]() mutable {
                api_index* still = find_index(uid);
                std::string error;
                for (size_t k = 0; k < libs.size(); ++k)
                {
                    const bool same = still && std::any_of(still->parts.begin(), still->parts.end(),
                                                           [&](const auto& x) { return x.get() == libs[k]; });
                    if (!same)
                        continue;
                    if ((*merged)[k] && !(*merged)[k]->ok)
                        error = (*merged)[k]->error;
                    else if ((*merged)[k] && libs[k]->publish_merge(*(*merged)[k]))
                        ++m_fig.merges;
                    // The merge holds its sources, whose files go only once nothing holds them.
                    (*merged)[k].reset();
                    libs[k]->collect();
                }
                // The task ends once the rewritten log is in place: "succeeded" says no file holds what was erased.
                const std::string post = std::to_string(still ? still->memory() : 0) + " B";
                compact_tasks(0, [this, b, pre, post, error, done_all]() mutable {
                    for (task* t : *b)
                        finish(*t, "{\"preCompactionSize\":" + jstr(pre) + ",\"postCompactionSize\":" + jstr(post) + "}",
                               error.empty() ? std::string() : api_fail("internal", error).json());
                    done_all(*b);
                });
            });
        });
        return;
    }
    if (head.type == "settingsUpdate" && head.body.rfind("foreignKeys\n", 0) == 0)
    {
        ix->foreign_keys = head.body.substr(12);
        finish(head, {}, {});
        done_all(batch);
        return;
    }
    std::vector<write_op> ops;
    std::optional<std::string> pk_hint;
    std::shared_ptr<const index_settings> settings;
    std::optional<std::string> settings_text;
    jvalue new_settings;
    // A deletion by filter's filter as it came, for the shards that apply it to their partitions.
    std::string filter_text;
    std::string rename_to;
    uint64_t indexed = 0;
    // The batch is the documents of its tasks as tasks.log holds them, so the journal names the tasks and does not hold
    // the documents a second time: where a task's line is on the disk before its run (--fsync always) and no script
    // changed a document on its way in.
    bool by_tasks = false;
    if (head.internal)
    {
        ops = std::move(head.ops);
        indexed = ops.size();
    }
    else if (head.type == "documentAdditionOrUpdate")
    {
        const bool scripted = m_script.wants_index();
        by_tasks = !scripted && m_owner.fsync_mode() == socketley::persist::sync_mode::always;
        // The tasks from `n` on go back to the queue, and the batch is the ones before.
        const auto shorten = [&](size_t n) {
            for (size_t k = n; k < batch.size(); ++k)
            {
                batch[k]->status = "enqueued";
                batch[k]->batch.reset();
                batch[k]->started_ns = 0;
            }
            batch.resize(n);
            m_batches[*head.batch].tasks.resize(n);
        };
        // One task's fault fails that task alone: the ones before it run again as a batch of their own, the rest wait.
        const auto fails_alone = [&](size_t i, const api_error& err) {
            if (i > 0)
            {
                shorten(i);
                run_batch(std::move(batch));
                return;
            }
            shorten(1);
            fail_all(batch, err);
        };
        for (size_t i = 0; i < batch.size(); ++i)
        {
            task* t = batch[i];
            std::vector<jvalue> docs;
            bool update = false, skip = false;
            api_error err;
            if (t->parsed)
            {
                docs = std::move(*t->parsed);
                drop_parsed(*t);
                const std::string_view head = std::string_view(t->body).substr(0, t->body.find('\n'));
                update = head.find(" update") != std::string_view::npos;
                skip = head.find(" skip") != std::string_view::npos;
            }
            else if (!task_documents(*t, docs, update, skip, err))
            {
                fails_alone(i, err);
                return;
            }
            if (t->primary_key)
            {
                // A task of another primary key starts a batch of its own, rather than its documents being dropped.
                if (pk_hint && *pk_hint != *t->primary_key)
                {
                    shorten(i);
                    break;
                }
                pk_hint = t->primary_key;
            }
            const bool may_acl = t->body.substr(0, t->body.find('\n')).find(" acl") != std::string::npos;
            // A vector of another length than its embedder's fails the task, as Meilisearch fails it.
            if (const api_index* at = find_index(uid); at && at->current() && at->current()->settings)
                for (const auto& d : docs)
                    for (const embedder_role& e : at->current()->settings->roles.embedders)
                    {
                        const jvalue* all = value_at(d, "_vectors");
                        const jvalue* mine = e.dims && e.field.empty() && all ? value_at(*all, e.name) : nullptr;
                        if (mine && mine->k == jvalue::kind::object)
                            mine = value_at(*mine, "embeddings");
                        if (!mine || mine->k != jvalue::kind::array || mine->items.empty())
                            continue;
                        size_t found = 0;
                        if (mine->items.front().k == jvalue::kind::array)
                        {
                            for (const jvalue& one : mine->items)
                                if (one.items.size() != e.dims)
                                    found = one.items.size();
                        }
                        else if (mine->items.size() != e.dims)
                            found = mine->items.size();
                        if (found)
                        {
                            fails_alone(i, api_fail("invalid_vector_dimensions",
                                                    "Index `" + uid + "`: Invalid vector dimensions: expected: `" +
                                                        std::to_string(e.dims) + "`, found: `" + std::to_string(found) + "`."));
                            return;
                        }
                    }
            for (auto& d : docs)
            {
                // `_acl` from a writer without the master key is dropped, the index's default standing for it.
                if (!may_acl)
                    std::erase_if(d.members, [](const auto& m) { return m.first == "_acl"; });
                // on_index changes a document or drops it before it is analysed; one that raised fails the batch.
                if (scripted)
                {
                    std::string why;
                    const auto v = m_script.index_doc(uid, d, why);
                    if (v == search_lua::verdict::failed)
                    {
                        fail_all(batch, api_fail("internal", why));
                        return;
                    }
                    if (v == search_lua::verdict::drop)
                        continue;
                }
                write_op op;
                op.k = update ? write_op::kind::update : write_op::kind::replace;
                op.only_existing = skip;
                op.doc = std::move(d);
                ops.push_back(std::move(op));
                ++indexed;
            }
        }
    }
    else if (head.type == "documentDeletion")
    {
        const std::string kind = head.body.substr(0, head.body.find('\n'));
        const std::string rest = head.body.substr(head.body.find('\n') + 1);
        if (kind == "ids")
        {
            jvalue ids;
            json::json_reader(rest, json::json_policy{4, false, false, true}).document(ids);
            for (const auto& id : ids.items)
            {
                write_op op;
                op.k = write_op::kind::remove;
                op.key = id.s;
                ops.push_back(std::move(op));
            }
        }
        else if (kind == "clear")
        {
            write_op op;
            op.k = write_op::kind::clear;
            ops.push_back(std::move(op));
        }
        else
        {
            filter_text = rest;
            jvalue f;
            json::json_reader(rest, json::json_policy{32, false, false, true}).document(f);
            std::vector<filter_node> fs;
            api_error err;
            if (!read_filter(f, fs, err, "invalid_document_filter"))
            {
                fail_all(batch, err);
                return;
            }
            const auto& s = *ix->current()->settings;
            for (const auto& node : fs)
            {
                std::vector<const filter_node*> leaves;
                filter_fields(node, leaves);
                for (const filter_node* l : leaves)
                {
                    bool fine = false;
                    for (const auto& r : s.filterable)
                        fine = fine || pattern_matches(r.pattern, l->field);
                    if (!fine)
                    {
                        std::string list;
                        for (const auto& r : s.filterable)
                            list += (list.empty() ? "`" : ", `") + r.pattern + "`";
                        fail_all(batch, api_fail("invalid_document_filter",
                                                 "Index `" + uid + "`: Attribute `" + l->field + "` is not filterable. " +
                                                     (list.empty() ? std::string("This index does not have configured filterable attributes.")
                                                                   : "Available filterable attribute patterns are: " + list + ".")));
                        return;
                    }
                }
                write_op op;
                op.k = write_op::kind::remove_filter;
                op.filter = node;
                ops.push_back(std::move(op));
            }
        }
    }
    else if (head.type == "documentEdition")
    {
        // The function run over each document the filter leaves, here on the loop as the documents stand once every
        // task before it is done: an edited one replaced, one it set to () deleted.
        jvalue spec;
        json::json_reader(std::string_view(head.body).substr(head.body.find('\n') + 1),
                          json::json_policy{64, false, false, true})
            .document(spec);
        const jvalue* fn = value_at(spec, "function");
        const jvalue* f = value_at(spec, "filter");
        const jvalue* ctx = value_at(spec, "context");
        const jvalue none;
        doc_function edit;
        std::string why;
        if (!fn || fn->k != jvalue::kind::string || !edit.compile(fn->s, why))
        {
            fail_all(batch, api_fail("edit_documents_by_function_error", "Error while compiling the function: " + why + "."));
            return;
        }
        std::vector<filter_node> fs;
        if (f && f->k != jvalue::kind::null)
        {
            api_error err;
            if (!read_filter(*f, fs, err, "invalid_document_filter"))
            {
                fail_all(batch, err);
                return;
            }
            const auto& s = *ix->current()->settings;
            for (const auto& node : fs)
            {
                std::vector<const filter_node*> leaves;
                filter_fields(node, leaves);
                for (const filter_node* l : leaves)
                {
                    bool fine = false;
                    for (const auto& r : s.filterable)
                        fine = fine || pattern_matches(r.pattern, l->field);
                    if (!fine)
                    {
                        fail_all(batch, api_fail("invalid_document_filter", "Index `" + uid + "`: Attribute `" + l->field +
                                                                                "` is not filterable."));
                        return;
                    }
                }
            }
        }
        const std::optional<std::string> pk = ix->current()->primary_key;
        if (!head.edition)
        {
            // The `_acl` tokens of an asker that is not the master key: it edits what they open, and no `_acl`.
            std::optional<std::vector<std::string>> held;
            if (const jvalue* acl = value_at(spec, "acl"); acl && acl->k == jvalue::kind::array)
            {
                held.emplace();
                for (const jvalue& x : acl->items)
                    held->push_back(x.s);
            }
            // The documents the filter and the rights leave, as they stand now; the function runs over them off the
            // loop -- they may be the whole index -- and this run goes on with what it made.
            struct part_docs
            {
                std::shared_ptr<const view> v;
                bitmap docs;
            };
            auto work = std::make_shared<std::vector<part_docs>>();
            for (const auto& part : ix->parts)
            {
                if (!part)
                    continue;
                const auto v = part->current();
                bitmap docs = v->live;
                for (const auto& node : fs)
                    docs &= v->filtered(node, m_features["containsFilter"]);
                if (held)
                    docs &= acl_visible(*v, *held);
                work->push_back({v, std::move(docs)});
            }
            auto fn_held = std::make_shared<doc_function>(std::move(edit));
            auto context = std::make_shared<jvalue>(ctx && ctx->k == jvalue::kind::object ? *ctx : none);
            auto made = std::make_shared<task::edited_docs>();
            const bool guarded = held.has_value();
            const auto compute = [work, fn_held, context, made, pk, guarded] {
                const cache_budget budget(cache_budget::query());
                std::string why;
                for (const part_docs& pd : *work)
                {
                    if (!made->error.empty())
                        break;
                    const auto& v = pd.v;
                    pd.docs.each([&](uint32_t o) {
                        jvalue d;
                        if (!json::json_reader(v->doc(o), json::json_policy{json::document_depth, true, false, false}).document(d))
                            return true;
                        const jvalue* id = pk ? value_at(d, *pk) : nullptr;
                        const std::string key = id ? key_text(*id) : std::string();
                        std::optional<jvalue> acl_before;
                        if (guarded)
                            if (const jvalue* a = value_at(d, "_acl"))
                                acl_before = *a;
                        switch (fn_held->run(d, *context, why))
                        {
                        case doc_function::outcome::kept: break;
                        case doc_function::outcome::failed:
                            made->error = "Error while executing the function on the document `" + key + "`: " + why + ".";
                            return false;
                        case doc_function::outcome::deleted:
                        {
                            write_op op;
                            op.k = write_op::kind::remove;
                            op.key = key;
                            made->ops.push_back(std::move(op));
                            ++made->deleted;
                            break;
                        }
                        case doc_function::outcome::edited:
                        {
                            const jvalue* now = pk ? value_at(d, *pk) : nullptr;
                            if (!now || key_text(*now) != key)
                            {
                                made->error = "The function changed the primary key of the document `" + key +
                                              "`; a document edition cannot modify the primary key.";
                                return false;
                            }
                            if (guarded)
                            {
                                std::erase_if(d.members, [](const auto& m) { return m.first == "_acl"; });
                                if (acl_before)
                                    d.members.emplace_back("_acl", std::move(*acl_before));
                            }
                            write_op op;
                            op.k = write_op::kind::replace;
                            op.doc = std::move(d);
                            made->ops.push_back(std::move(op));
                            ++made->edited;
                            break;
                        }
                        }
                        return true;
                    });
                }
            };
            auto again = [this, made, b = std::move(batch)]() mutable {
                if (m_stopped)
                    return;
                b.front()->edition = std::move(made);
                run_batch(std::move(b));
            };
            if (m_query_pool)
                m_query_pool->submit(m_query_next++, compute, std::move(again));
            else
                m_lane.submit(0, compute, std::move(again));
            return;
        }
        // An index in partitions has no journal to name the task in, and each partition takes its share on its own
        // shard: the changes are kept whole first, so a run after a crash goes on with them and not with the function.
        if (head.edition->error.empty() && !head.edition->saved && !ix->journal)
        {
            auto record = std::make_shared<std::string>();
            if (!encode_journal_ops(pk, false, head.edition->ops, *record, why, head.uid))
            {
                head.edition.reset();
                fail_all(batch, api_fail("payload_too_large", "The edition makes " + why + ", which an index keeps no record of."));
                return;
            }
            auto good = std::make_shared<bool>(false);
            const std::string path = index_dir(uid) + "/edition.todo";
            m_lane.submit(0, [path, record, good] { *good = replace_file(path, *record, durability::data_and_dir); },
                          [this, good, fail_all, b = std::move(batch)]() mutable {
                if (m_stopped)
                    return;
                if (!*good)
                {
                    b.front()->edition.reset();
                    fail_all(b, api_fail("io_error", "the edition's changes could not be kept before they were made"));
                    return;
                }
                b.front()->edition->saved = true;
                run_batch(std::move(b));
            });
            return;
        }
        const auto made = std::move(head.edition);
        head.edition.reset();
        if (!made->error.empty())
        {
            fail_all(batch, api_fail("edit_documents_by_function_error", made->error));
            return;
        }
        ops = std::move(made->ops);
        const uint64_t edited = made->edited, deleted = made->deleted;
        pk_hint = pk;
        // Known now, so written now: the pipeline below fills no slot of this type.
        for (const auto& [slot, n] : {std::pair<std::string_view, uint64_t>{"\"editedDocuments\":null", edited},
                                      {"\"deletedDocuments\":null", deleted}})
            if (const size_t at = head.details.find(slot); at != std::string::npos)
                head.details.replace(at, slot.size(), std::string(slot.substr(0, slot.size() - 4)) + std::to_string(n));
        indexed = edited + deleted;
    }
    else if (head.type == "settingsUpdate")
    {
        const std::string key = head.body.substr(0, head.body.find('\n'));
        jvalue patch;
        json::json_reader(std::string_view(head.body).substr(key.size() + 1), json::json_policy{64, false, false, true})
            .document(patch);
        json::json_reader(ix->settings_json, json::json_policy{64, true, false, false}).document(new_settings);
        api_error err;
        if (!merge_settings(new_settings, patch, key, err))
        {
            fail_all(batch, err);
            return;
        }
        std::string text;
        write_json(text, new_settings);
        settings = std::make_shared<index_settings>(typed_settings(new_settings, dictionaries_dir()));
        settings_text = text;
    }
    else if (head.type == "indexUpdate")
    {
        jvalue body;
        json::json_reader(head.body, json::json_policy{8, true, false, true}).document(body);
        const auto v = ix->current();
        if (head.primary_key)
        {
            if (v->primary_key && *v->primary_key != *head.primary_key && ix->documents() > 0)
            {
                fail_all(batch, api_fail("index_primary_key_already_exists", "Index `" + uid + "`: Index already has a primary key: `" +
                                                                               *v->primary_key + "`."));
                return;
            }
        }
        if (const jvalue* r = value_at(body, "uid"); r && r->k == jvalue::kind::string && r->s != uid)
        {
            if (find_index(r->s))
            {
                fail_all(batch, api_fail("index_already_exists", "Index `" + r->s + "` already exists."));
                return;
            }
            rename_to = r->s;
        }
    }
    // With shards, the index is in partitions: each written by its own shard, and the task answered once all are.
    if (m_nshards > 1)
    {
        if (!rename_to.empty())
        {
            fail_all(batch, api_fail("internal", "Renaming an index kept in partitions over shards is not done yet; "
                                                 "run the runtime with one shard to rename it."));
            return;
        }
        const bool new_pk = head.type == "indexUpdate" && head.primary_key;
        run_partitioned(std::move(batch), std::move(ops), new_pk ? head.primary_key : pk_hint, new_pk, settings,
                        settings_text, std::move(filter_text), fail_all, done_all);
        return;
    }
    // With one shard, documents are answered once their journal record is synced, held in a RAM segment until a
    // flush writes the segment file (8.3.3).
    if (ix->journal && (head.type == "documentAdditionOrUpdate" || head.type == "documentDeletion" ||
                        head.type == "documentEdition"))
    {
        // The ops are journaled as they are, a deletion by filter carrying its filter's text for the replay.
        bool first_filter = true;
        for (write_op& op : ops)
            if (op.k == write_op::kind::remove_filter)
            {
                op.filter_text = first_filter ? filter_text : std::string();
                first_filter = false;
            }
        // Encoded before stage() takes the documents, journaled once it staged, so a batch that fails leaves no record
        // a start would apply.
        std::string record, why;
        // An edition's record names its task: run again after a crash it would edit what it already edited.
        const uint64_t names_task = head.type == "documentEdition" ? head.uid : 0;
        std::vector<uint64_t> named;
        // What the journal refuses to hold, a primary key or a document past its bounds, it refuses here as before: a
        // task sent no more than a document may be holds no document that is more.
        by_tasks = by_tasks && (!pk_hint || pk_hint->size() <= journal_max_pk);
        for (const task* t : batch)
            by_tasks = by_tasks && !t->internal && !t->body.empty() && t->body.size() <= journal_max_text &&
                       t->type == "documentAdditionOrUpdate";
        if (by_tasks)
        {
            for (const task* t : batch)
                named.push_back(t->uid);
            record = encode_journal_tasks(pk_hint, false, named);
        }
        const bool too_large = !by_tasks && !encode_journal_ops(pk_hint, false, ops, record, why, names_task);
        if (too_large)
        {
            fail_all(batch, api_fail("payload_too_large", "The batch holds " + why + ", which an index keeps no record of."));
            return;
        }
        auto staged = std::make_shared<staged_batch>(ix->parts[0]->stage(ops, pk_hint, settings, settings_text));
        if (!staged->error.empty())
        {
            if (batch.size() > 1)
            {
                // One task's fault fails only that task: the batch is tried again a task at a time.
                for (size_t i = 1; i < batch.size(); ++i)
                {
                    batch[i]->status = "enqueued";
                    batch[i]->batch.reset();
                    batch[i]->started_ns = 0;
                }
                batch.resize(1);
                m_batches[*head.batch].tasks.resize(1);
                run_batch(std::move(batch));
                return;
            }
            fail_all(batch, api_fail(staged->error_code, staged->error));
            return;
        }
        if (!ix->journal->append_record(std::move(record), why))
        {
            fail_all(batch, api_fail("io_error", why));
            return;
        }
        ix->applied_task = std::max(ix->applied_task, names_task);
        if (!named.empty())
        {
            auto& held = ix->journal_tasks[ix->journal->generation()];
            held.insert(held.end(), named.begin(), named.end());
        }
        index* lib = ix->parts[0].get();
        auto built = std::make_shared<built_batch>();
        auto b = std::make_shared<std::vector<task*>>(batch);
        m_lane.submit(0, [lib, staged, built, lanes = m_cut_lanes.get()] { *built = lib->build(*staged, true, lanes); },
                      [this, b, staged, built, uid, lib, done_all, fail_all]() mutable {
            api_index* ix = find_index(uid);
            if (!ix || ix->parts.empty() || ix->parts[0].get() != lib || !ix->journal)
            {
                fail_all(*b, api_fail("index_not_found", "Index `" + uid + "` not found."));
                return;
            }
            if (!built->ok)
            {
                fail_all(*b, api_fail("io_error", built->error));
                return;
            }
            // Seen by searches once durable, so nothing a crash would lose is ever found; with --fsync interval or
            // never once written, as the answer is.
            std::function<void(bool)> publish = [this, b, staged, built, uid, lib, done_all, fail_all](bool ok) mutable {
                api_index* ix = find_index(uid);
                if (!ix || ix->parts.empty() || ix->parts[0].get() != lib)
                {
                    fail_all(*b, api_fail("index_not_found", "Index `" + uid + "` not found."));
                    return;
                }
                if (!ok)
                {
                    fail_all(*b, api_fail("io_error", "the index's journal could not be synced"));
                    return;
                }
                lib->publish(*staged, *built);
                ix->last_write_ns = now_ns();
                for (task* t : *b)
                {
                    std::string d = t->details;
                    if (t->type == "documentAdditionOrUpdate")
                    {
                        const std::string slot = "\"indexedDocuments\":null";
                        if (const size_t at = d.find(slot); at != std::string::npos)
                            d.replace(at, slot.size(), "\"indexedDocuments\":" + std::to_string(t->received));
                    }
                    else if (t->type == "documentDeletion")
                    {
                        const std::string slot = "\"deletedDocuments\":null";
                        if (const size_t at = d.find(slot); at != std::string::npos)
                            d.replace(at, slot.size(), "\"deletedDocuments\":" + std::to_string(staged->deleted));
                    }
                    finish(*t, d, {});
                }
                flush_index(uid, false, [b, done_all]() mutable { done_all(*b); });
            };
            if (m_owner.fsync_mode() == socketley::persist::sync_mode::always)
                ix->journal->when_durable(std::move(publish));
            else
                publish(true);
        });
        return;
    }
    // Staged on the loop, built on the lane, published here.
    auto staged = std::make_shared<staged_batch>(ix->parts[0]->stage(ops, pk_hint, settings, settings_text));
    // An index with no document takes a new primary key; one with documents was refused above.
    if (head.type == "indexUpdate" && head.primary_key)
        staged->primary_key = head.primary_key;
    if (!staged->error.empty())
    {
        if (batch.size() > 1)
        {
            // One task's fault fails only that task: the batch is tried again a task at a time.
            for (size_t i = 1; i < batch.size(); ++i)
            {
                batch[i]->status = "enqueued";
                batch[i]->batch.reset();
                batch[i]->started_ns = 0;
            }
            batch.resize(1);
            m_batches[*head.batch].tasks.resize(1);
            run_batch(std::move(batch));
            return;
        }
        fail_all(batch, api_fail(staged->error_code, staged->error));
        return;
    }
    auto built = std::make_shared<built_batch>();
    auto merge = std::make_shared<std::optional<built_batch>>();
    index* lib = ix->parts[0].get();
    auto b = std::make_shared<std::vector<task*>>(batch);
    m_lane.submit(0, [lib, staged, built, lanes = m_cut_lanes.get()] { *built = lib->build(*staged, false, lanes); },
                  [this, b, staged, built, merge, uid, indexed, settings, new_settings, rename_to, lib, done_all, fail_all]() mutable {
        api_index* ix = find_index(uid);
        if (!ix || ix->parts.empty() || ix->parts[0].get() != lib)
        {
            fail_all(*b, api_fail("index_not_found", "Index `" + uid + "` not found."));
            return;
        }
        if (!built->ok)
        {
            fail_all(*b, api_fail("io_error", built->error));
            return;
        }
        lib->publish(*staged, *built);
        if (settings)
        {
            write_json(ix->settings_json = std::string(), new_settings);
            const jvalue* t = value_at(new_settings, "x-socketley-tenantFilter");
            ix->tenant_filter = t && t->k == jvalue::kind::string ? t->s : std::string();
        }
        for (task* t : *b)
        {
            std::string d = t->details;
            if (t->type == "documentAdditionOrUpdate")
            {
                const std::string slot = "\"indexedDocuments\":null";
                if (const size_t at = d.find(slot); at != std::string::npos)
                    d.replace(at, slot.size(), "\"indexedDocuments\":" + std::to_string(t->received));
            }
            else if (t->type == "documentDeletion")
            {
                const std::string slot = "\"deletedDocuments\":null";
                if (const size_t at = d.find(slot); at != std::string::npos)
                    d.replace(at, slot.size(), "\"deletedDocuments\":" + std::to_string(staged->deleted));
            }
            finish(*t, d, {});
        }
        (void)indexed;
        if (!rename_to.empty())
        {
            // A rename: the index's directory moved and opened again under its new name.
            auto moved = std::move(m_indexes[uid]);
            m_indexes.erase(uid);
            const std::string from = index_dir(uid), to = index_dir(rename_to);
            const int64_t created = moved->created_ns;
            moved.reset();
            m_lane.submit(0, [from, to] { ::rename(from.c_str(), to.c_str()); },
                          [this, b, rename_to, created, done_all]() mutable {
                index::options o;
                o.dir = index_dir(rename_to);
                o.sync = m_owner.fsync_mode() != socketley::persist::sync_mode::never;
                std::string why;
                if (auto ix2 = index::open(o, why))
                {
                    auto entry = std::make_unique<api_index>();
                    entry->uid = rename_to;
                    entry->parts.push_back(std::move(ix2));
                    entry->writes.push_back(true);
                    entry->created_ns = created;
                    entry->updated_ns = now_ns();
                    jvalue s = default_settings();
                    jvalue parsed;
                    if (!entry->current()->settings_text.empty() &&
                        json::json_reader(entry->current()->settings_text).document(parsed))
                        s = parsed;
                    write_json(entry->settings_json, s);
                    entry->parts[0]->adopt_settings(std::make_shared<index_settings>(typed_settings(s, dictionaries_dir())));
                    if (!attach_journal(*entry, why))
                        LOG_WARN(("search: index " + rename_to + ": " + why).c_str());
                    m_indexes[rename_to] = std::move(entry);
                }
                done_all(*b);
            });
            return;
        }
        // The tasks are answered (finish() above); too many segments are merged before the next batch starts, which
        // keeps every change to the index's segments on the loop in the order the lane made them.
        m_lane.submit(0, [lib, merge] { *merge = lib->plan_merge(); }, [this, b, merge, lib, uid, done_all]() mutable {
            api_index* still = find_index(uid);
            const bool same = still && !still->parts.empty() && still->parts[0].get() == lib;
            if (same && *merge && (*merge)->ok && lib->publish_merge(**merge))
            {
                // What the merge wrote: the new segment and its documents' file.
                ++m_fig.merges;
                const std::string seg = index_dir(uid) + "/seg-" + std::to_string((*merge)->seg_id);
                for (const std::string& f : {seg, seg + ".d"})
                    if (struct stat st{}; ::stat(f.c_str(), &st) == 0)
                        m_fig.merge_bytes += static_cast<uint64_t>(st.st_size);
            }
            if (same)
                lib->collect();
            done_all(*b);
        });
    });
}

}   // namespace socketley::search
