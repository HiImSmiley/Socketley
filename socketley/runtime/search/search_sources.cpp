// An index following a db collection (--schema `source=db://<runtime>/<collection>`, plan 6.12): shard 0 asks the db
// by name for its changes, as stream's CDC topics do, a page at a time; each page becomes the index's tasks in order,
// and where the index stands is saved once they are done, so a start goes on from there.  A db that no longer holds the
// changes after that point sends its whole collection again (a reset): what the copy did not bring is deleted at its
// end, so the index holds the collection as it is.
#include "search_run.h"

#include <charconv>

#include "../../shared/ipc/call_markers.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/util/logging.h"
#include "search_instance.h"
#include "search_json.h"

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
    for (const auto& [uid, line] : m_declared)
    {
        if (line.source_runtime.empty())
        {
            m_sources.erase(uid);
            continue;
        }
        auto it = m_sources.find(uid);
        if (it != m_sources.end() && (it->second.runtime != line.source_runtime || it->second.collection != line.source_collection))
        {
            m_sources.erase(it);
            it = m_sources.end();
        }
        if (it == m_sources.end())
        {
            db_source s;
            s.runtime = line.source_runtime;
            s.collection = line.source_collection;
            // Where the index stood, else a copy of the whole collection first.
            std::optional<uint64_t> since;
            std::string saved;
            if (socketley::read_file(m_dir + "/sources/" + uid, saved))
            {
                uint64_t n = 0;
                if (std::from_chars(saved.data(), saved.data() + saved.size(), n).ec == std::errc{})
                {
                    since = n;
                    s.applied = n;
                }
            }
            s.reader = std::make_unique<socketley::stream::cdc_reader>(s.collection, since);
            it = m_sources.emplace(uid, std::move(s)).first;
        }
    }
    std::erase_if(m_sources, [&](const auto& kv) { return !m_declared.count(kv.first); });
    for (auto& [uid, s] : m_sources)
    {
        if (!s.pending.empty() && !m_busy && find_index(uid))
            apply_source(uid, s);
        if (!s.asking && s.pending.empty() && now >= s.ask_at_ms)
            ask_source(uid, s);
    }
}

void search_run::ask_source(const std::string& uid, db_source& s)
{
    std::string q = std::string(socketley::db::call_marker) + "{\"cdc\":{\"collection\":";
    json::quote_into(q, s.collection);
    if (!s.after.empty())
    {
        q += ",\"after\":";
        json::quote_into(q, s.after);
        q += ",\"at\":" + std::to_string(s.at);
    }
    else
        q += ",\"since\":\"" + s.reader->since_query() + "\"";
    q += ",\"limit\":1000}}";
    auto* mgr = m_owner.get_runtime_manager();
    const uint64_t cookie = m_next_cookie++;
    if (!mgr || !mgr->requests().post(this, cookie, s.runtime, q, request_class::background))
    {
        s.state = "no runtime called " + s.runtime + " answers";
        s.ask_at_ms = wall_now_ms() + 1000;
        return;
    }
    s.asking = true;
    m_source_asks.emplace(cookie, uid);
}

void search_run::on_request_reply(uint64_t cookie, request_status st, std::string_view reply)
{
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
        s.state = st == request_status::no_target ? "no runtime called " + s.runtime + " is running"
                                                  : "the db " + s.runtime + " did not answer";
        return;
    }
    json::jvalue v;
    const json::jvalue* body = nullptr;
    if (!json::json_reader(reply, json::json_policy{64, true, false, false}).document(v) ||
        !(body = value_at(v, "body")))
    {
        s.state = s.runtime + " is not a db";
        return;
    }
    if (const json::jvalue* status = value_at(v, "status"); !status || status->s != "200")
    {
        const json::jvalue* msg = value_at(*body, "message");
        s.state = s.runtime + " refused: " + (msg ? msg->s : std::string("status ") + (status ? status->s : "?"));
        return;
    }
    const json::jvalue* events = value_at(*body, "events");
    const json::jvalue* next = value_at(*body, "next");
    size_t changes = 0;
    if (events && events->k == json::jvalue::kind::array)
        for (const auto& e : events->items)
        {
            socketley::http::sse::received ev;
            if (const json::jvalue* id = value_at(e, "id"))
                ev.id = id->s;
            if (const json::jvalue* name = value_at(e, "event"))
                ev.name = name->s;
            // A reset begins a copy of the whole collection.
            if (ev.name == "reset")
            {
                s.copying = true;
                s.seen.clear();
            }
            if (const json::jvalue* d = value_at(e, "data"))
                write_json(ev.data, *d);
            std::vector<socketley::stream::db_change> got;
            s.reader->take(ev, got);
            for (auto& c : got)
            {
                changes += c.synced ? 0 : 1;
                s.pending.push_back(std::move(c));
            }
        }
    s.after.clear();
    s.at = 0;
    bool more = false;
    if (next)
    {
        if (const json::jvalue* a = value_at(*next, "after"))
            s.after = a->s;
        if (const json::jvalue* at = value_at(*next, "at"))
            std::from_chars(at->s.data(), at->s.data() + at->s.size(), s.at);
        if (const json::jvalue* m = value_at(*next, "more"))
            more = m->k == json::jvalue::kind::boolean && m->b;
    }
    s.state = s.reader->in_snapshot() ? "copying " + s.runtime + "/" + s.collection
                                      : "following " + s.runtime + "/" + s.collection;
    s.changes += changes;
    // More is asked for at once; a quiet db a quarter of a second later.
    s.ask_at_ms = changes || !s.after.empty() || more ? now : now + 250;
    if (!m_busy && find_index(uid))
        apply_source(uid, s);
}

void search_run::apply_source(const std::string& uid, db_source& s)
{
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
            last = std::max(last, c.seq);
            if (s.copying)
                copy_done = true;
            continue;
        }
        last = std::max(last, c.seq);
        if (c.del)
        {
            flush_docs();
            gone.push_back(c.id);
            continue;
        }
        flush_gone();
        json::jvalue d;
        if (!json::json_reader(c.doc, json::json_policy{64, true, false, false}).document(d) ||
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
        std::vector<std::string> stale;
        if (const api_index* ix = find_index(uid))
            for (const auto& v : ix->views())
                v->live.each([&](uint32_t o) {
                    json::jvalue d;
                    if (json::json_reader(v->doc(o).text, json::json_policy{64, true, false, false}).document(d))
                        if (const json::jvalue* k = value_at(d, pk); k && !s.seen.count(key_text(*k)))
                            stale.push_back(key_text(*k));
                    return true;
                });
        gone = std::move(stale);
        flush_gone();
        s.copying = false;
        s.seen.clear();
    }
    if (tasks.empty() && last == s.applied)
        return;
    // Where the index stands is written once its tasks are done, so a crash between reads the changes again.
    const auto save = [this, uid, last] {
        auto it = m_sources.find(uid);
        if (it != m_sources.end())
            it->second.applied = std::max(it->second.applied, last);
        const std::string dir = m_dir + "/sources";
        const std::string path = dir + "/" + uid;
        const std::string text = std::to_string(last);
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

}   // namespace socketley::search
