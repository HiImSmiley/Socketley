// An index following a db collection (--schema `source=db://<runtime>/<collection>`, plan 6.12): shard 0 asks the db
// by name for its changes, as stream's CDC topics do, a page at a time; each page becomes the index's tasks in order,
// and where the index stands is saved once they are done, so a start goes on from there.  A db that no longer holds the
// changes after that point sends its whole collection again (a reset): what the copy did not bring is deleted at its
// end, so the index holds the collection as it is.
#include "search_run.h"

#include <cctype>
#include <charconv>

#include "../../shared/ipc/call_markers.h"
#include "../../shared/ipc/shard_target.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/util/logging.h"
#include "search_instance.h"
#include "search_json.h"
#include "search_source_reply.h"

namespace socketley::search
{

namespace
{

int64_t wall_now_ms()
{
    return now_ns() / 1'000'000;
}

}   // namespace

std::string_view search_run::request_from() const
{
    return m_owner.get_name();
}

void search_run::pump_sources()
{
    const int64_t now = wall_now_ms();
    // The sources the lines declare: one an index, or one a shard of the runtime where each shard keeps its own.
    std::set<std::string> wanted;
    for (const auto& [uid, line] : m_declared)
    {
        if (line.source_runtime.empty() || line.source_stream)
            continue;
        const uint32_t shards = line.source_sharded ? std::max<uint32_t>(1, m_source_shards[uid]) : 1;
        for (uint32_t j = 0; j < shards; ++j)
        {
            const std::string key = j ? uid + "#" + std::to_string(j) : uid;
            const std::string target = j ? shard_target(line.source_runtime, j) : line.source_runtime;
            wanted.insert(key);
            auto it = m_sources.find(key);
            if (it != m_sources.end() && (it->second.runtime != line.source_runtime ||
                                          it->second.collection != line.source_collection ||
                                          it->second.table != line.source_table ||
                                          it->second.sharded != line.source_sharded))
            {
                m_sources.erase(it);
                it = m_sources.end();
            }
            if (it != m_sources.end())
                continue;
            db_source s;
            s.runtime = line.source_runtime;
            s.collection = line.source_collection;
            s.table = line.source_table;
            s.index_uid = uid;
            s.target = target;
            s.shard = j;
            s.sharded = line.source_sharded;
            s.live = line.settings.find("x-socketley-live") != std::string::npos;
            s.created_ms = now;
            // Where the index stood, else a copy of the whole collection first.
            // A sql table's place is "<since> <skip>".
            std::optional<uint64_t> since;
            std::string saved;
            if (socketley::read_file(m_dir + "/sources/" + key, saved))
            {
                uint64_t n = 0;
                const auto r = std::from_chars(saved.data(), saved.data() + saved.size(), n);
                if (r.ec == std::errc{})
                {
                    since = n;
                    s.applied = n;
                    if (r.ptr < saved.data() + saved.size() && *r.ptr == ' ')
                        std::from_chars(r.ptr + 1, saved.data() + saved.size(), s.applied_skip);
                }
            }
            if (!s.table.empty())
                s.sql = std::make_unique<socketley::stream::sql_cdc_reader>(
                    since ? std::optional<std::pair<uint64_t, uint32_t>>({*since, s.applied_skip}) : std::nullopt, true);
            else
                s.reader = std::make_unique<socketley::stream::cdc_reader>(s.collection, since);
            m_sources.emplace(key, std::move(s));
        }
    }
    std::erase_if(m_sources, [&](const auto& kv) { return !wanted.count(kv.first); });
    for (auto& [key, s] : m_sources)
    {
        if (!s.pending.empty() && !m_busy && find_index(s.index_uid))
            apply_source(key, s);
        if (!s.asking && s.pending.empty() && now >= s.ask_at_ms)
            ask_source(key, s);
    }
    // Searches that waited past live_wait_ms for a source's live values go on without them.
    for (auto it = m_live_waiters.begin(); it != m_live_waiters.end();)
    {
        const std::string uid = (it++)->first;
        live_came(uid);
    }
    pump_stream_sources();
}

void search_run::ask_source(const std::string& uid, db_source& s)
{
    std::string q = std::string(socketley::db::call_marker);
    if (s.sql)
    {
        q += s.sql->query(s.collection, s.table);
        auto* mgr = m_owner.get_runtime_manager();
        const uint64_t cookie = m_next_cookie++;
        if (!mgr || !mgr->requests().post(this, cookie, s.target, q, request_class::background))
        {
            s.state = "no runtime called " + s.target + " answers";
            s.ask_at_ms = wall_now_ms() + 1000;
            return;
        }
        s.asking = true;
        m_source_asks.emplace(cookie, uid);
        return;
    }
    q += "{\"cdc\":{\"collection\":";
    json::quote_into(q, s.collection);
    if (!s.after.empty())
    {
        q += ",\"after\":";
        json::quote_into(q, s.after);
        q += ",\"at\":" + std::to_string(s.at);
    }
    else
        q += ",\"since\":\"" + s.reader->since_query() + "\"";
    // The first call after a start, or after one that failed, asks for every live value first.
    s.live_asking = s.live && !s.live_synced;
    if (s.live_asking)
        q += ",\"live\":true";
    q += ",\"limit\":1000}}";
    auto* mgr = m_owner.get_runtime_manager();
    const uint64_t cookie = m_next_cookie++;
    if (!mgr || !mgr->requests().post(this, cookie, s.target, q, request_class::background))
    {
        s.state = "no runtime called " + s.target + " answers";
        s.ask_at_ms = wall_now_ms() + 1000;
        return;
    }
    s.asking = true;
    m_source_asks.emplace(cookie, uid);
}

void search_run::on_request_reply(uint64_t cookie, request_status st, std::string_view reply)
{
    if (const auto sa = m_stream_asks.find(cookie); sa != m_stream_asks.end())
    {
        const auto [uid, part] = sa->second;
        m_stream_asks.erase(sa);
        if (!m_stopped)
            took_stream(uid, part, st, reply);
        return;
    }
    if (const auto sa = m_storage_asks.find(cookie); sa != m_storage_asks.end())
    {
        auto then = std::move(sa->second);
        m_storage_asks.erase(sa);
        if (!m_stopped)
            then(st, reply);
        return;
    }
    const auto it = m_source_asks.find(cookie);
    if (it == m_source_asks.end())
        return;
    const std::string uid = std::move(it->second);
    m_source_asks.erase(it);
    if (!m_stopped)
        took_source(uid, st, reply);
}

void search_run::took_source(const std::string& uid, request_status st, std::string_view reply)
{
    auto it = m_sources.find(uid);
    if (it == m_sources.end())
        return;
    db_source& s = it->second;
    s.asking = false;
    const int64_t now = wall_now_ms();
    s.ask_at_ms = now + 1000;
    if (st != request_status::ok)
    {
        s.state = st == request_status::no_target ? "no runtime called " + s.target + " is running"
                                                  : s.target + " did not answer";
        // Come back, it is asked for every live value again.
        s.live_synced = false;
        return;
    }
    if (s.sql)
        return took_sql_source(uid, s, reply);
    source_reply page;
    read_source_reply(reply, page);
    if (page.k == source_reply::kind::not_json)
    {
        s.state = s.runtime + " is neither a db nor an idp";
        return;
    }
    if (page.k == source_reply::kind::refused)
    {
        s.state = s.runtime + " refused: " + (!page.message.empty() ? page.message : "status " + page.status);
        return;
    }
    // A runtime whose shards each keep their own says how many it has; each is then followed on its own.
    if (s.sharded && s.shard == 0 && page.shards)
        m_source_shards[s.index_uid] = *page.shards;
    std::vector<live_change> live;
    size_t changes = 0;
    for (const source_event& e : page.events)
    {
        // A reset begins a copy of the whole collection.
        if (e.ev.name == "reset")
        {
            s.copying = true;
            s.seen.clear();
        }
        // A live field's value (x-socketley-live) flipped at once, beside the documents' tasks: {"id", "field",
        // "value"}, a string, a boolean or null.
        if (e.live)
        {
            // A snapshot speaks for every live value as of its number; a change of the history before it is old.
            if (e.snapshot && e.every)
                s.live_at = e.at;
            if (!e.snapshot && e.at <= s.live_at)
                continue;
            if (e.usable)
                live.push_back(live_change{e.id, e.field, e.value});
            continue;
        }
        std::vector<socketley::stream::db_change> got;
        s.reader->take(e.ev, got);
        for (auto& c : got)
        {
            changes += c.synced ? 0 : 1;
            s.pending.push_back(std::move(c));
        }
    }
    if (!live.empty())
        live_everywhere(s.index_uid, live);
    // The live values asked for came with this answer: the searches waiting for them go on.
    if (s.live_asking)
    {
        s.live_asking = false;
        s.live_synced = true;
        live_came(s.index_uid);
    }
    s.after = page.after;
    s.at = page.at;
    const bool more = page.more;
    s.state = s.reader->in_snapshot() ? "copying " + s.runtime + "/" + s.collection
                                      : "following " + s.runtime + "/" + s.collection;
    s.changes += changes;
    // More is asked for at once; a quiet db a quarter of a second later.
    s.ask_at_ms = changes || !s.after.empty() || more ? now : now + 250;
    if (!m_busy && find_index(s.index_uid))
        apply_source(uid, s);
}

void search_run::took_sql_source(const std::string& uid, db_source& s, std::string_view reply)
{
    const int64_t now = wall_now_ms();
    json::jvalue v;
    const json::jvalue* body = nullptr;
    const std::string where = s.runtime + "/" + s.collection + "/" + s.table;
    if (!json::json_reader(reply).document(v) || !(body = json::member(v, "body")))
    {
        s.state = s.runtime + " is not a sql runtime";
        return;
    }
    if (json::int_of(v, "status") != 200)
    {
        const std::string_view msg = json::string_of(*body, "message");
        s.state = s.runtime + " refused: " + (msg.empty() ? "status " + std::to_string(json::int_of(v, "status")) : std::string(msg));
        return;
    }
    std::vector<socketley::stream::db_change> got;
    std::string why;
    s.sql->take(*body, {}, false, 0, got, why);
    // A copy begins: what it does not bring is deleted at its end.
    if (s.sql->reset_seen())
    {
        s.copying = true;
        s.seen.clear();
    }
    size_t changes = 0;
    for (auto& c : got)
    {
        changes += c.synced ? 0 : 1;
        s.pending.push_back(std::move(c));
    }
    s.state = !why.empty() ? "a change of " + where + " not read: " + why
              : s.sql->in_snapshot() ? "copying " + where : "following " + where;
    s.changes += changes;
    s.ask_at_ms = changes || s.sql->more() ? now : now + 250;
    if (!m_busy && find_index(s.index_uid))
        apply_source(uid, s);
}

void search_run::apply_source(const std::string& key, db_source& s)
{
    const std::string& uid = s.index_uid;
    const schema_line* line = declared(uid);
    if (!line || s.pending.empty())
        return;
    const std::string pk = line->pk.empty() ? std::string("id") : line->pk;
    const bool owned = line->access == index_access::owner;
    std::vector<uint64_t> tasks;
    std::string docs;
    size_t ndocs = 0;
    std::vector<std::string> gone;
    uint64_t last = s.applied;
    uint32_t last_skip = s.applied_skip;
    bool copy_done = false;
    const auto flush_docs = [&] {
        if (!ndocs)
            return;
        task t;
        t.index_uid = uid;
        t.type = "documentAdditionOrUpdate";
        t.primary_key = pk;
        t.received = ndocs;
        t.body = "json , replace acl\n[" + docs + "]";
        t.details = "{\"receivedDocuments\":" + std::to_string(ndocs) + ",\"indexedDocuments\":null}";
        enqueue(std::move(t));
        tasks.push_back(m_next_task - 1);
        docs.clear();
        ndocs = 0;
    };
    const auto flush_gone = [&] {
        if (gone.empty())
            return;
        task t;
        t.index_uid = uid;
        t.type = "documentDeletion";
        std::string ids = "[";
        for (size_t i = 0; i < gone.size(); ++i)
            ids += (i ? "," : "") + jstr(gone[i]);
        t.body = "ids\n" + ids + "]";
        t.received = gone.size();
        t.details = "{\"providedIds\":" + std::to_string(gone.size()) + ",\"deletedDocuments\":null,\"originalFilter\":null}";
        enqueue(std::move(t));
        tasks.push_back(m_next_task - 1);
        gone.clear();
    };
    for (auto& c : s.pending)
    {
        if (c.synced)
        {
            // A sql table's place is the marker's (since, skip), each further on than the one before.
            if (s.sql)
            {
                last = c.seq;
                last_skip = c.skip;
            }
            else
                last = std::max(last, c.seq);
            if (s.copying)
                copy_done = true;
            continue;
        }
        last = std::max(last, c.seq);
        if (c.truncate)
        {
            // Every row gone: the index emptied where the truncate stands among the changes.
            flush_docs();
            flush_gone();
            task t;
            t.index_uid = uid;
            t.type = "documentDeletion";
            t.body = "clear\n";
            t.details = "{\"deletedDocuments\":null}";
            enqueue(std::move(t));
            tasks.push_back(m_next_task - 1);
            continue;
        }
        if (c.del)
        {
            flush_docs();
            gone.push_back(c.id);
            continue;
        }
        flush_gone();
        json::jvalue d;
        if (!json::json_reader(c.doc, json::json_policy{json::document_depth, true, false, false}).document(d) ||
            d.k != json::jvalue::kind::object)
            continue;
        // The db's id is the document's key where the document does not carry it; an owner's document is found by
        // its owner alone in an index of owner access.
        if (!value_at(d, pk))
        {
            json::jvalue id;
            id.k = json::jvalue::kind::string;
            id.s = c.id;
            d.members.emplace_back(pk, std::move(id));
        }
        if (owned && !c.owner.empty())
        {
            std::erase_if(d.members, [](const auto& m) { return m.first == "_acl"; });
            json::jvalue acl;
            acl.k = json::jvalue::kind::array;
            json::jvalue tok;
            tok.k = json::jvalue::kind::string;
            tok.s = "u:" + c.owner;
            acl.items.push_back(std::move(tok));
            d.members.emplace_back("_acl", std::move(acl));
        }
        if (s.copying)
            s.seen.insert(c.id);
        if (ndocs)
            docs += ',';
        write_json(docs, d);
        ++ndocs;
    }
    flush_docs();
    flush_gone();
    s.pending.clear();
    // The copy's end: what it did not bring is no longer the collection's.
    if (copy_done)
    {
        // By the keys every segment holds in memory, no document read from its file, a shard's copy speaking for its
        // own documents alone (whose ids begin with its number).
        const std::string mine = s.sharded ? std::to_string(s.shard) + "-" : std::string();
        std::vector<std::string> stale;
        if (const api_index* ix = find_index(uid))
            for (const auto& v : ix->views())
                v->live.each([&](uint32_t o) {
                    size_t sg = 0, l = 0;
                    if (v->locate(o, sg, l) && v->segs[sg]->keys[l].starts_with(mine) && !s.seen.count(v->segs[sg]->keys[l]))
                        stale.push_back(v->segs[sg]->keys[l]);
                    return true;
                });
        gone = std::move(stale);
        flush_gone();
        s.copying = false;
        s.seen.clear();
    }
    if (tasks.empty() && last == s.applied && last_skip == s.applied_skip)
        return;
    // Where the index stands is written once its tasks are done, so a crash between reads the changes again.
    const bool sql = s.sql != nullptr;
    const auto save = [this, key, last, last_skip, sql] {
        auto it = m_sources.find(key);
        if (it != m_sources.end() && sql)
        {
            it->second.applied = last;
            it->second.applied_skip = last_skip;
        }
        else if (it != m_sources.end())
            it->second.applied = std::max(it->second.applied, last);
        const std::string dir = m_dir + "/sources";
        const std::string path = dir + "/" + key;
        const std::string text = std::to_string(last) + (sql ? " " + std::to_string(last_skip) : std::string());
        m_lane.submit(0, [dir, path, text] {
            ::mkdir(dir.c_str(), 0700);
            replace_file(path, text, durability::data_and_dir);
        }, [] {});
    };
    if (tasks.empty())
    {
        save();
        return;
    }
    auto left = std::make_shared<size_t>(tasks.size());
    for (const uint64_t u : tasks)
        m_task_hooks[u].push_back([left, save](const task&) {
            if (--*left == 0)
                save();
        });
}

// ---- source=stream:// ----

void search_run::pump_stream_sources()
{
    const int64_t now = wall_now_ms();
    for (const auto& [uid, line] : m_declared)
    {
        if (!line.source_stream || line.source_runtime.empty())
        {
            m_stream_sources.erase(uid);
            continue;
        }
        auto it = m_stream_sources.find(uid);
        if (it != m_stream_sources.end() &&
            (it->second.runtime != line.source_runtime || it->second.topic != line.source_collection))
        {
            m_stream_sources.erase(it);
            it = m_stream_sources.end();
        }
        if (it == m_stream_sources.end())
        {
            stream_source s;
            s.runtime = line.source_runtime;
            s.topic = line.source_collection;
            // Where each partition stood, `<partition> <offset>` a line; the topic from its start otherwise.
            std::string saved;
            if (socketley::read_file(m_dir + "/sources/" + uid + ".stream", saved))
                for (size_t at = 0; at < saved.size();)
                {
                    const size_t nl = std::min(saved.find('\n', at), saved.size());
                    const std::string_view l = std::string_view(saved).substr(at, nl - at);
                    const size_t sp = l.find(' ');
                    uint32_t p = 0;
                    int64_t off = 0;
                    if (sp != std::string_view::npos &&
                        std::from_chars(l.data(), l.data() + sp, p).ec == std::errc{} &&
                        std::from_chars(l.data() + sp + 1, l.data() + l.size(), off).ec == std::errc{})
                        s.next[p] = off;
                    at = nl + 1;
                }
            it = m_stream_sources.emplace(uid, std::move(s)).first;
        }
    }
    std::erase_if(m_stream_sources, [&](const auto& kv) { return !m_declared.count(kv.first); });
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr)
        return;
    for (auto& [uid, s] : m_stream_sources)
    {
        if (!find_index(uid) || now < s.ask_at_ms)
            continue;
        // The topic's partitions first.
        if (!s.partitions)
        {
            if (s.showing)
                continue;
            socketley::bytes::writer w(socketley::stream::command_prefix);
            w.u8(static_cast<uint8_t>(socketley::stream::verb::topic_show));
            w.bytes(s.topic);
            const uint64_t cookie = m_next_cookie++;
            if (!mgr->requests().post(this, cookie, s.runtime, w.take(), request_class::background))
            {
                s.state = "no runtime called " + s.runtime + " answers";
                s.ask_at_ms = now + 1000;
                continue;
            }
            s.showing = true;
            m_stream_asks.emplace(cookie, std::make_pair(uid, int64_t{-1}));
            continue;
        }
        // A page of each partition not waiting on one, held up to two seconds at its end for what comes next.
        for (uint32_t p = 0; p < s.partitions; ++p)
        {
            if (s.busy.count(p))
                continue;
            const auto at = s.next.find(p);
            socketley::bytes::writer w(socketley::stream::command_prefix);
            w.u8(static_cast<uint8_t>(socketley::stream::verb::consume));
            w.bytes(s.topic);
            w.u32(p);
            w.bytes(at == s.next.end() ? std::string("earliest") : std::to_string(at->second));
            w.u32(500);
            w.u32(2000);
            const uint64_t cookie = m_next_cookie++;
            if (!mgr->requests().post(this, cookie, s.runtime, w.take(), request_class::background))
            {
                s.state = "no runtime called " + s.runtime + " answers";
                s.ask_at_ms = now + 1000;
                break;
            }
            s.busy.insert(p);
            m_stream_asks.emplace(cookie, std::make_pair(uid, int64_t{p}));
        }
    }
}

void search_run::took_stream(const std::string& uid, int64_t part, request_status st, std::string_view reply)
{
    auto it = m_stream_sources.find(uid);
    if (it == m_stream_sources.end())
        return;
    stream_source& s = it->second;
    const int64_t now = wall_now_ms();
    const auto later = [&](std::string why) {
        s.state = std::move(why);
        s.ask_at_ms = now + 1000;
        if (part >= 0)
            s.busy.erase(static_cast<uint32_t>(part));
        else
            s.showing = false;
    };
    if (st != request_status::ok)
        return later(st == request_status::no_target ? "no runtime called " + s.runtime + " is running"
                                                     : "the stream " + s.runtime + " did not answer");
    if (reply.starts_with("error"))
        return later(s.runtime + ": " + std::string(reply.substr(0, reply.find('\n'))));
    if (part < 0)
    {
        // "topic <name> id <id> partitions <n>" first.
        const size_t at = reply.find(" partitions ");
        uint32_t n = 0;
        if (at == std::string_view::npos ||
            std::from_chars(reply.data() + at + 12, reply.data() + reply.size(), n).ec != std::errc{} || !n)
            return later(s.runtime + " did not say how many partitions " + s.topic + " has");
        s.partitions = n;
        s.showing = false;
        s.state = "following " + s.runtime + "/" + s.topic;
        return;
    }
    const uint32_t p = static_cast<uint32_t>(part);
    socketley::bytes::reader r(reply);
    uint32_t n = 0;
    uint64_t next = 0;
    if (!r.u32(n) || !r.u64(next))
        return later(s.runtime + " is not a stream");
    const schema_line* line = declared(uid);
    const std::string pk = line && !line->pk.empty() ? line->pk : std::string("id");
    std::string docs;
    size_t ndocs = 0;
    std::vector<std::string> gone;
    for (uint32_t i = 0; i < n; ++i)
    {
        uint64_t off = 0, ts = 0;
        std::string key, value;
        if (!r.u64(off) || !r.u64(ts) || !r.bytes(key, 1u << 20) || !r.bytes(value, 64u << 20))
            break;
        // An empty value is a tombstone: the document of its key goes.
        if (value.empty())
        {
            if (!key.empty())
                gone.push_back(key);
            continue;
        }
        json::jvalue d;
        if (!json::json_reader(value, json::json_policy{json::document_depth, true, false, false}).document(d) ||
            d.k != json::jvalue::kind::object)
        {
            json::jvalue text;
            text.k = json::jvalue::kind::string;
            text.s = value;
            d = json::jvalue{};
            d.k = json::jvalue::kind::object;
            d.members.emplace_back("value", std::move(text));
        }
        // The record's key is the document's where it carries none, its place in the topic where it has no key.
        if (!value_at(d, pk))
        {
            json::jvalue id;
            id.k = json::jvalue::kind::string;
            id.s = key.empty() ? s.topic + "-" + std::to_string(p) + "-" + std::to_string(off) : key;
            for (char& c : id.s)
                if (!std::isalnum(static_cast<unsigned char>(c)) && c != '-' && c != '_')
                    c = '_';
            d.members.emplace_back(pk, std::move(id));
        }
        if (ndocs++)
            docs += ',';
        write_json(docs, d);
    }
    s.records += n;
    std::vector<uint64_t> tasks;
    if (ndocs)
    {
        task t;
        t.index_uid = uid;
        t.type = "documentAdditionOrUpdate";
        t.primary_key = pk;
        t.received = ndocs;
        t.body = "json , replace acl\n[" + docs + "]";
        t.details = "{\"receivedDocuments\":" + std::to_string(ndocs) + ",\"indexedDocuments\":null}";
        enqueue(std::move(t));
        tasks.push_back(m_next_task - 1);
    }
    if (!gone.empty())
    {
        task t;
        t.index_uid = uid;
        t.type = "documentDeletion";
        std::string ids = "[";
        for (size_t i = 0; i < gone.size(); ++i)
            ids += (i ? "," : "") + jstr(gone[i]);
        t.body = "ids\n" + ids + "]";
        t.received = gone.size();
        t.details = "{\"providedIds\":" + std::to_string(gone.size()) + ",\"deletedDocuments\":null,\"originalFilter\":null}";
        enqueue(std::move(t));
        tasks.push_back(m_next_task - 1);
    }
    s.state = "following " + s.runtime + "/" + s.topic;
    const auto advance = [this, uid, p, next = static_cast<int64_t>(next)] {
        auto at = m_stream_sources.find(uid);
        if (at == m_stream_sources.end())
            return;
        at->second.next[p] = next;
        at->second.busy.erase(p);
        save_stream_offsets(uid);
    };
    if (tasks.empty())
    {
        if (next != static_cast<uint64_t>(s.next.count(p) ? s.next[p] : -1))
            advance();
        else
            s.busy.erase(p);
        return;
    }
    // The page's offset is kept once its tasks are done, so a crash reads it again rather than losing it.
    auto left = std::make_shared<size_t>(tasks.size());
    for (const uint64_t u : tasks)
        m_task_hooks[u].push_back([left, advance](const task&) {
            if (--*left == 0)
                advance();
        });
}

void search_run::save_stream_offsets(const std::string& uid)
{
    const auto it = m_stream_sources.find(uid);
    if (it == m_stream_sources.end())
        return;
    std::string text;
    for (const auto& [p, off] : it->second.next)
        text += std::to_string(p) + " " + std::to_string(off) + "\n";
    const std::string dir = m_dir + "/sources";
    const std::string path = dir + "/" + uid + ".stream";
    m_lane.submit(0, [dir, path, text] {
        ::mkdir(dir.c_str(), 0700);
        replace_file(path, text, durability::data_and_dir);
    }, [] {});
}

// ---- a storage's rights over an index following it (source=storage://, 8.4.3) ----

namespace
{

constexpr int64_t storage_kept_ms = 5000;

}   // namespace

const schema_line* search_run::storage_line(const std::string& uid) const
{
    const schema_line* l = declared(uid);
    return l && l->source_sharded ? l : nullptr;
}

void search_run::storage_tokens(const std::string& uid, std::vector<std::string>& tokens) const
{
    const schema_line* l = storage_line(uid);
    if (!l || !m_storage_check.on)
        return;
    const auto it = m_storage_rights.find(l->source_runtime + "\n" + m_storage_check.username);
    if (it == m_storage_rights.end() || it->second.until_ms < wall_now_ms())
        return;
    tokens.insert(tokens.end(), it->second.tokens.begin(), it->second.tokens.end());
}

bool search_run::storage_keeps(const std::string& uid, std::string_view doc)
{
    // A mail runtime's tokens are its rights whole (each folder its own); a storage's are checked per hit after.
    const schema_line* l = storage_line(uid);
    if (!l || !m_storage_check.on || l->source_kind != "storage")
        return true;
    json::jvalue d;
    if (!json::json_reader(doc, json::json_policy{json::document_depth, true, false, false}).document(d))
        return false;
    const json::jvalue* key = value_at(d, "key");
    if (!key || key->k != json::jvalue::kind::string)
        return false;
    const auto it = m_storage_verdicts.find(l->source_runtime + "\n" + m_storage_check.username + "\n" +
                                            l->source_collection + "\n" + key->s);
    if (it == m_storage_verdicts.end() || it->second.second < wall_now_ms())
    {
        m_storage_check.unchecked.emplace_back(l->source_collection, key->s);
        return false;
    }
    return it->second.first;
}

bool search_run::storage_wait(const request& r, const std::string& uid, bool verdicts)
{
    const schema_line* l = storage_line(uid);
    auto* mgr = m_owner.get_runtime_manager();
    if (!l || !m_storage_check.on || m_storage_rounds >= 2 || !m_serving || !mgr)
        return false;
    const int64_t now = wall_now_ms();
    const std::string who = l->source_runtime + "\n" + m_storage_check.username;
    std::string q = std::string(socketley::db::call_marker);
    std::vector<std::pair<std::string, std::string>> asked;
    if (!verdicts)
    {
        if (const auto it = m_storage_rights.find(who); it != m_storage_rights.end() && it->second.until_ms >= now)
            return false;
        q += "{\"rights\":{\"username\":";
        json::quote_into(q, m_storage_check.username);
        q += ",\"idp\":";
        json::quote_into(q, m_owner.get_idp());
        q += "}}";
    }
    else
    {
        if (m_storage_check.unchecked.empty())
            return false;
        asked = std::move(m_storage_check.unchecked);
        m_storage_check.unchecked.clear();
        std::sort(asked.begin(), asked.end());
        asked.erase(std::unique(asked.begin(), asked.end()), asked.end());
        if (asked.size() > 1000)
            asked.resize(1000);
        q += "{\"check\":{\"username\":";
        json::quote_into(q, m_storage_check.username);
        q += ",\"idp\":";
        json::quote_into(q, m_owner.get_idp());
        q += ",\"bucket\":";
        json::quote_into(q, l->source_collection);
        q += ",\"keys\":[";
        for (size_t i = 0; i < asked.size(); ++i)
        {
            if (i)
                q += ',';
            json::quote_into(q, asked[i].second);
        }
        q += "]}}";
    }
    // Pruned now and then, so the kept answers stay as many as the askers of the last seconds.
    if (m_storage_verdicts.size() > 100000 || m_storage_rights.size() > 10000)
    {
        std::erase_if(m_storage_verdicts, [&](const auto& kv) { return kv.second.second < now; });
        std::erase_if(m_storage_rights, [&](const auto& kv) { return kv.second.until_ms < now; });
    }
    const uint64_t cookie = m_next_cookie++;
    if (!mgr->requests().post(this, cookie, l->source_runtime, q, request_class::client))
        return false;
    auto c = m_serving;
    auto again = std::make_shared<request>(r);
    const int64_t started = mono_ns();
    const std::string storage = l->source_runtime;
    const int round = m_storage_rounds + 1;
    m_storage_asks.emplace(cookie, [this, c, again, started, who, storage, verdicts, round,
                                    asked = std::move(asked)](request_status st, std::string_view reply) {
        const int64_t until = wall_now_ms() + storage_kept_ms;
        json::jvalue v;
        const json::jvalue* body = nullptr;
        const bool read = st == request_status::ok &&
                          json::json_reader(reply, json::json_policy{64, true, false, false}).document(v) &&
                          (body = value_at(v, "body"));
        if (!verdicts)
        {
            // What did not come is no bucket at all: the account then finds none of the index's documents.
            kept_rights& k = m_storage_rights[who];
            k.tokens.clear();
            k.until_ms = until;
            if (const json::jvalue* b = read ? value_at(*body, "buckets") : nullptr; b && b->k == json::jvalue::kind::array)
                for (const auto& n : b->items)
                    if (n.k == json::jvalue::kind::string)
                        k.tokens.push_back("b:" + storage + "/" + n.s);
            // A mail runtime names the tokens themselves, its mailbox's and its shared folders'.
            if (const json::jvalue* t = read ? value_at(*body, "tokens") : nullptr; t && t->k == json::jvalue::kind::array)
                for (const auto& n : t->items)
                    if (n.k == json::jvalue::kind::string)
                        k.tokens.push_back(n.s);
        }
        else
        {
            std::set<std::string> yes;
            if (const json::jvalue* ks = read ? value_at(*body, "keys") : nullptr; ks && ks->k == json::jvalue::kind::array)
                for (const auto& n : ks->items)
                    if (n.k == json::jvalue::kind::string)
                        yes.insert(n.s);
            for (const auto& [b, key] : asked)
                m_storage_verdicts[who + "\n" + b + "\n" + key] = {yes.count(key) > 0, until};
        }
        if (c->dead)
        {
            c->waiting = false;
            return;
        }
        // Run again with what came; past the second round a key still without a verdict is left out, not asked about.
        m_serving = c;
        m_storage_rounds = round;
        const response out = route(*again);
        m_storage_rounds = 0;
        m_serving.reset();
        if (out.deferred)
            return;
        count_request(*again, "meilisearch", out.status, started);
        c->waiting = false;
        answer(c, out, again->origin);
        m_http.resume(c);
    });
    return true;
}

bool search_run::live_wait(const request& r, const std::string& uid)
{
    if (m_live_retry || !m_serving)
        return false;
    const int64_t now = wall_now_ms();
    bool waiting = false;
    for (const auto& [key, src] : m_sources)
        if (src.index_uid == uid && src.live && !src.live_synced && now - src.created_ms < live_wait_ms)
            waiting = true;
    if (!waiting)
        return false;
    auto c = m_serving;
    auto again = std::make_shared<request>(r);
    const int64_t started = mono_ns();
    m_live_waiters[uid].push_back([this, c, again, started] {
        if (c->dead)
        {
            c->waiting = false;
            return;
        }
        m_serving = c;
        m_live_retry = true;
        const response out = route(*again);
        m_live_retry = false;
        m_serving.reset();
        if (out.deferred)
            return;
        count_request(*again, "meilisearch", out.status, started);
        c->waiting = false;
        answer(c, out, again->origin);
        m_http.resume(c);
    });
    return true;
}

void search_run::live_came(const std::string& uid)
{
    // Every source of the index has its live values, or none waits any more.
    const int64_t now = wall_now_ms();
    for (const auto& [key, src] : m_sources)
        if (src.index_uid == uid && src.live && !src.live_synced && now - src.created_ms < live_wait_ms)
            return;
    const auto it = m_live_waiters.find(uid);
    if (it == m_live_waiters.end())
        return;
    auto waiting = std::move(it->second);
    m_live_waiters.erase(it);
    for (auto& go : waiting)
        go();
}

}   // namespace socketley::search
