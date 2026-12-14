#include "sql_changes.h"

#include <charconv>

#include "sql_instance.h"
#include "sql_run.h"
#include "../../shared/crypto/service_keys.h"
#include "../../shared/ipc/call_markers.h"
#include "../../shared/ipc/shard_call.h"
#include "../../shared/http/http_framing.h"
#include "../../shared/http/request_head.h"
#include "../../shared/http/sse.h"
#include "../../shared/http/status.h"
#include "../../shared/http/url.h"
#include "../../shared/net/address_key.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/text_list.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::sql
{

namespace js = socketley::json;

namespace
{

bool u64_of(std::string_view s, uint64_t& out)
{
    const auto r = std::from_chars(s.data(), s.data() + s.size(), out);
    return !s.empty() && r.ec == std::errc() && r.ptr == s.data() + s.size();
}

// The tables of a "table" member: one name or a comma list, as /_changes' ?tables= takes them.
bool tables_of(std::string_view list, db::feed_query& q, std::string& why)
{
    return list.empty() || socketley::sql::feed_tables_of(list, q.tables, why);
}

}   // namespace

bool feed_query_of(const js::jvalue& q, std::string& db, db::feed_query& out, std::string& why)
{
    out = db::feed_query{};
    db = std::string(js::string_of(q, "db"));
    if (db.empty())
        db = "postgres";
    if (!tables_of(js::string_of(q, "table"), out, why))
        return false;
    const js::jvalue* before = js::member(q, "before");
    out.full_before = before && before->k == js::jvalue::kind::boolean && before->b;
    out.limit = static_cast<size_t>(std::clamp<int64_t>(js::int_of(q, "limit", 500), 1, 5000));
    if (const js::jvalue* after = js::member(q, "after"); after && after->k == js::jvalue::kind::string)
    {
        out.after = after->s;
        out.at = static_cast<uint64_t>(std::max<int64_t>(0, js::int_of(q, "at")));
        return true;
    }
    const std::string_view since = js::string_of(q, "since");
    // No place, or one no database reaches: a copy first; "now": from the newest commit on.
    if (since == "now")
        out.now = true;
    else if (since.empty() || since == "18446744073709551615" || !u64_of(since, out.since))
        out.fresh = true;
    out.skip = static_cast<uint32_t>(std::clamp<int64_t>(js::int_of(q, "skip"), 0, UINT32_MAX));
    return true;
}

std::string feed_query_json(std::string_view db, const db::feed_query& q)
{
    std::string out = "{\"cdc\":{\"db\":";
    js::quote_into(out, db);
    if (!q.tables.empty())
    {
        std::string list;
        for (const auto& [schema, table] : q.tables)
            list += (list.empty() ? "" : ",") + schema + "." + table;
        out += ",\"table\":";
        js::quote_into(out, list);
    }
    if (!q.after.empty())
    {
        out += ",\"after\":";
        js::quote_into(out, q.after);
        out += ",\"at\":" + std::to_string(q.at);
    }
    else if (q.now)
        out += ",\"since\":\"now\"";
    else if (!q.fresh)
        out += ",\"since\":\"" + std::to_string(q.since) + "\",\"skip\":" + std::to_string(q.skip);
    if (q.full_before)
        out += ",\"before\":true";
    out += ",\"limit\":" + std::to_string(q.limit) + "}}";
    return out;
}

std::string feed_page_json(const db::feed_page& p)
{
    if (!p.error.empty())
    {
        std::string out = "{\"status\":409,\"body\":{\"error\":\"feed\",\"message\":";
        js::quote_into(out, p.error);
        return out + "}}";
    }
    std::string out = "{\"status\":200,\"body\":{\"events\":[";
    for (size_t i = 0; i < p.events.size(); ++i)
    {
        const db::feed_event& e = p.events[i];
        out += i ? ",{\"id\":\"" : "{\"id\":\"";
        out += std::to_string(e.id);
        out += "\",\"event\":";
        js::quote_into(out, e.name);
        out += ",\"data\":";
        out += e.data;
        if (e.ends_txn)
            out += ",\"last\":true";
        out += '}';
    }
    out += "],\"next\":{";
    if (p.copying)
    {
        out += "\"after\":";
        js::quote_into(out, p.after);
        out += ",\"at\":" + std::to_string(p.at);
    }
    else
        out += "\"since\":\"" + std::to_string(p.since) + "\",\"skip\":" + std::to_string(p.skip);
    if (p.more)
        out += ",\"more\":true";
    return out + "}}}";
}

bool feed_page_of(std::string_view reply, db::feed_page& out, std::string& why)
{
    out = db::feed_page{};
    js::jvalue v;
    const js::jvalue* body = nullptr;
    if (!js::json_reader(reply).document(v) || !(body = js::member(v, "body")))
        return why = "the answer is no page", false;
    if (js::int_of(v, "status") != 200)
    {
        out.error = std::string(js::string_of(*body, "message"));
        if (out.error.empty())
            out.error = "status " + std::to_string(js::int_of(v, "status"));
        return true;
    }
    if (const js::jvalue* events = js::member(*body, "events"); events && events->k == js::jvalue::kind::array)
        for (const js::jvalue& e : events->items)
        {
            db::feed_event ev;
            u64_of(js::string_of(e, "id"), ev.id);
            ev.name = std::string(js::string_of(e, "event"));
            if (const js::jvalue* d = js::member(e, "data"))
                js::write_into(ev.data, *d);
            const js::jvalue* last = js::member(e, "last");
            ev.ends_txn = last && last->k == js::jvalue::kind::boolean && last->b;
            out.events.push_back(std::move(ev));
        }
    const js::jvalue* next = js::member(*body, "next");
    if (!next)
        return why = "the page says no next place", false;
    if (const js::jvalue* after = js::member(*next, "after"); after && after->k == js::jvalue::kind::string)
    {
        out.copying = true;
        out.after = after->s;
        out.at = static_cast<uint64_t>(js::int_of(*next, "at"));
    }
    else
    {
        u64_of(js::string_of(*next, "since"), out.since);
        out.skip = static_cast<uint32_t>(js::int_of(*next, "skip"));
    }
    const js::jvalue* more = js::member(*next, "more");
    out.more = more && more->k == js::jvalue::kind::boolean && more->b;
    return true;
}

changes_front::changes_front(sql_run& run)
    : m_run(run), m_studio(run), m_http(run.m_loop, &run, run.m_owner, *this, 4096)
{
}

changes_front::~changes_front()
{
    *m_alive = false;
}

bool changes_front::start(uint16_t port, bool shared, std::string& why)
{
    // A client barred for wrong keys is told to the runtime's --shield.
    m_bar.reports_to(m_run.owner().shield_link());
    m_http.bound_requests();
    // HTTP on 127.0.0.1 behind the entrance, as stream's and mail's --web.
    if (!m_http.listen_tcp(std::string_view(), port, shared, true, why))
        return false;
    m_http.start_accepting();
    return true;
}

void changes_front::stop()
{
    m_studio.stop();
    m_http.for_each([this](const std::shared_ptr<socketley::http::server_conn>& sc) {
        auto c = std::static_pointer_cast<feed_conn>(sc);
        if (c->listener)
            m_run.unlisten_feed(c->db, c->listener);
        c->listener = 0;
    });
    m_http.stop();
}

void changes_front::answer(const std::shared_ptr<feed_conn>& c, int status, std::string_view body, std::string_view extra)
{
    std::string out = "HTTP/1.1 " + std::to_string(status) + " " + std::string(socketley::http::status_text(status)) +
                      "\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
    out.append(extra);
    out += c->keep_alive ? "\r\n" : "Connection: close\r\n\r\n";
    out.append(body);
    c->queue_out(std::move(out));
    m_http.flush(c);
}

void changes_front::answer_studio(const std::shared_ptr<feed_conn>& c, const studio::reply& r)
{
    std::string out = "HTTP/1.1 " + std::to_string(r.status) + " " + std::string(socketley::http::status_text(r.status)) +
                      "\r\nContent-Type: " + r.type + "\r\nContent-Length: " + std::to_string(r.body.size()) + "\r\n";
    out.append(r.extra);
    out += c->keep_alive ? "\r\n" : "Connection: close\r\n\r\n";
    out.append(r.body);
    c->queue_out(std::move(out));
    m_http.flush(c);
}

void changes_front::serve(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<feed_conn>(sc);
    while (!c->feeding && socketley::http::conn_server::takes_more(*c))
    {
        socketley::http::request_view v;
        int refusal = 400;
        std::string authorization, last_event_id, forwarded_for;
        studio::request sr;
        const int r = socketley::http::take_request(
            *c, max_head, studio::max_body, v, refusal,
            [&](std::string_view line, std::string_view value) {
                if (header_name_equals(line, "authorization", 13))
                    authorization.assign(value);
                else if (header_name_equals(line, "last-event-id", 13))
                    last_event_id.assign(value);
                else if (header_name_equals(line, "x-forwarded-for", 15))
                    forwarded_for.assign(value);
                else if (header_name_equals(line, "cookie", 6))
                    sr.cookie.assign(value);
                else if (header_name_equals(line, "origin", 6))
                    sr.origin.assign(value);
                else if (header_name_equals(line, "host", 4))
                    sr.host.assign(value);
                else if (header_name_equals(line, "x-forwarded-proto", 17))
                    sr.forwarded_proto.assign(value);
                else if (header_name_equals(line, "x-studio", 8))
                    sr.studio_header.assign(value);
                else if (header_name_equals(line, "accept-encoding", 15))
                    sr.accept_encoding.assign(value);
                else if (header_name_equals(line, "if-none-match", 13))
                    sr.if_none_match.assign(value);
            },
            // Only the studio's calls carry a body; /_changes is a GET.
            [&] { return studio::owns(v.path) || v.body_len == 0; });
        if (r == 0)
            break;
        if (r < 0)
        {
            c->keep_alive = false;
            answer(c, refusal, R"({"error":"bad_request"})");
            break;
        }
        const std::string method(v.method), path(v.path), query(v.query);
        if (studio::owns(path))
        {
            sr.method = method;
            sr.path = path;
            sr.body.assign(c->in.view().substr(v.head_len, v.body_len));
            sr.forwarded_for = forwarded_for;
            sr.peer = c->peer;
            c->in.consume(v.head_len + v.body_len);
            c->keep_alive = !v.close;
            // A call answers on a later turn, and nothing more is read off the connection meanwhile.
            auto in_line = std::make_shared<bool>(true);
            std::weak_ptr<socketley::http::server_conn> weak = c;
            c->waiting = true;
            m_studio.handle(std::move(sr), [this, weak, in_line](studio::reply rep) {
                auto cc = std::static_pointer_cast<feed_conn>(weak.lock());
                if (!cc || cc->dead)
                    return;
                cc->waiting = false;
                answer_studio(cc, rep);
                if (!*in_line)
                    m_http.resume(cc);
            });
            *in_line = false;
            continue;
        }
        c->in.consume(v.head_len + v.body_len);
        c->keep_alive = !v.close;
        if (path != "/_changes")
        {
            answer(c, 404, R"({"error":"not_found","message":"this port answers the studio at / and /_changes"})");
            continue;
        }
        if (method != "GET")
        {
            answer(c, 405, R"({"error":"method_not_allowed"})", "Allow: GET\r\n");
            continue;
        }
        // A key of --keys as Bearer; without --keys, --anonymous lets this machine's callers in.
        c->client = socketley::http::key_bar::client(c->peer, forwarded_for);
        if (const int64_t left = m_bar.barred_for(c->client))
        {
            answer(c, 429, R"({"error":"too_many_wrong_keys"})", "Retry-After: " + std::to_string(left) + "\r\n");
            continue;
        }
        std::string_view token;
        const auto& keys = m_run.feed_keys();
        if (!authorization.empty())
        {
            if (!http_auth_credentials(authorization, "bearer", token) || !socketley::find_key_by_secret(keys, token))
            {
                m_bar.missed(c->client);
                answer(c, 401, R"({"error":"unauthorized","message":"the bearer token is no key of --keys"})",
                       "WWW-Authenticate: Bearer realm=\"sql\"\r\n");
                continue;
            }
        }
        else if (!(keys.empty() && m_run.m_owner.get_anonymous()))
        {
            answer(c, 401, R"({"error":"unauthorized","message":"a key of --keys is asked for as Bearer"})",
                   "WWW-Authenticate: Bearer realm=\"sql\"\r\n");
            continue;
        }
        size_t from_here = 0;
        m_http.for_each([&](const std::shared_ptr<socketley::http::server_conn>& o) {
            const auto& f = static_cast<const feed_conn&>(*o);
            from_here += f.feeding && !f.dead && f.client == c->client;
        });
        if (!c->client.empty() && from_here >= socketley::http::sse::max_per_client)
        {
            answer(c, 429, R"({"error":"too_many_streams"})");
            continue;
        }
        open(c, query, last_event_id);
        break;
    }
}

void changes_front::open(const std::shared_ptr<feed_conn>& c, std::string_view query, std::string_view last_event_id)
{
    std::string db = "postgres", tables, since(last_event_id), why;
    bool before = false;
    for (std::string_view q = query; !q.empty();)
    {
        const std::string_view kv = socketley::take_item(q, '&');
        const size_t eq = kv.find('=');
        const std::string_view k = kv.substr(0, eq);
        std::string val;
        if (eq != std::string_view::npos && !socketley::http::percent_decode(kv.substr(eq + 1), val, true))
            return answer(c, 400, R"({"error":"bad_query","message":"a value is not percent-encoded"})");
        if (k == "db")
            db = val;
        else if (k == "tables" || k == "table")
            tables = val;
        else if (k == "since" && last_event_id.empty())
            since = val;
        else if (k == "before")
            before = val == "1" || val == "true" || eq == std::string_view::npos;
    }
    db::feed_query fq;
    if (!tables_of(tables, fq, why))
    {
        std::string body = R"({"error":"bad_query","message":)";
        js::quote_into(body, why);
        return answer(c, 400, body + "}");
    }
    fq.full_before = before;
    // No place: from now on, as the db's /_feed starts; a place: after it, or a copy when it is no longer kept.
    if (since.empty())
        fq.now = true;
    else if (!u64_of(since, fq.since))
        fq.fresh = true;
    std::string refusal;
    if (!m_run.feed_known(db, refusal))
    {
        std::string body = R"({"error":"not_found","message":)";
        js::quote_into(body, refusal);
        return answer(c, 404, body + "}");
    }
    c->feeding = true;
    c->keep_alive = false;
    c->db = db;
    c->q = std::move(fq);
    c->q.told = &c->told;
    c->quiet_since_s = socketley::wall::now_sec_coarse();
    ++m_streams;
    c->out += socketley::http::sse::head();
    // A stream on a database of this shard comes back for more at each commit; another shard's is asked on the tick.
    std::weak_ptr<feed_conn> weak = c;
    c->listener = m_run.listen_feed(db, [this, weak] {
        if (auto cc = weak.lock(); cc && !cc->dead)
            pump(cc);
    });
    if (!c->listener)
        c->q.told = nullptr;
    m_http.flush(c);
    pump(c);
}

void changes_front::pump(const std::shared_ptr<feed_conn>& c)
{
    if (c->asking || c->dead || c->unsent() >= socketley::http::sse::window)
        return;
    c->asking = true;
    c->caught_up = false;
    std::weak_ptr<feed_conn> weak = c;
    m_run.fetch_page(c->db, c->q, [this, weak, alive = m_alive](db::feed_page p) {
        if (!*alive)
            return;
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        took(cc, std::move(p));
    });
}

void changes_front::took(const std::shared_ptr<feed_conn>& c, db::feed_page p)
{
    c->asking = false;
    if (!p.error.empty())
    {
        std::string data = "{\"message\":";
        js::quote_into(data, p.error);
        socketley::http::sse::event(c->out, {}, "error", data + "}");
        m_http.flush(c);
        m_http.close_conn(c);
        return;
    }
    for (const db::feed_event& e : p.events)
    {
        // A transaction's place goes with its last change, so a reader cut inside it reads it again; a copy's rows and
        // its reset carry none, so a reader cut inside the copy is copied again.
        const bool place = e.name == "synced" || (e.ends_txn && e.name != "reset" && e.name != "r");
        socketley::http::sse::event(c->out, place ? std::to_string(e.id) : std::string(), e.name, e.data);
        if (place)
            c->last_id = e.id;
    }
    if (!p.events.empty())
        c->quiet_since_s = socketley::wall::now_sec_coarse();
    c->q.fresh = false;
    c->q.now = false;
    if (p.copying)
    {
        c->q.after = std::move(p.after);
        c->q.at = p.at;
    }
    else
    {
        c->q.after.clear();
        c->q.since = p.since;
        c->q.skip = p.skip;
    }
    m_http.flush(c);
    if (p.more)
        pump(c);
    else
        c->caught_up = true;
}

bool changes_front::written(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<feed_conn>(sc);
    if (c->feeding && !c->caught_up)
        pump(c);
    return false;
}

void changes_front::closing(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<feed_conn>(sc);
    if (!c->feeding)
        return;
    c->feeding = false;
    --m_streams;
    if (c->listener)
        m_run.unlisten_feed(c->db, c->listener);
    c->listener = 0;
}

void changes_front::tick(int64_t now_ms)
{
    m_studio.tick(now_ms);
    const int64_t now_s = now_ms / 1000;
    std::vector<std::shared_ptr<feed_conn>> poll;
    m_http.for_each([&](const std::shared_ptr<socketley::http::server_conn>& sc) {
        auto c = std::static_pointer_cast<feed_conn>(sc);
        if (!c->feeding || c->dead)
            return;
        // Another shard's database tells no commit here: its stream asks again while it is caught up.
        if (!c->listener && c->caught_up && now_ms - c->polled_ms >= poll_ms)
        {
            c->polled_ms = now_ms;
            poll.push_back(c);
        }
        if (now_s - c->quiet_since_s < socketley::http::sse::keepalive_secs)
            return;
        c->quiet_since_s = now_s;
        // A quiet stream is told where it stands when commits it does not read moved it on.
        if (c->q.after.empty() && c->q.skip == 0 && c->q.since > c->last_id)
        {
            socketley::http::sse::event(c->out, std::to_string(c->q.since), "synced", "{}");
            c->last_id = c->q.since;
        }
        else
            socketley::http::sse::comment(c->out);
        m_http.flush(c);
    });
    for (auto& c : poll)
        pump(c);
}

}   // namespace socketley::sql

// ── the runtime's side ──────────────────────────────────────────────────────

namespace socketley::sql
{

void sql_run::refresh_keys(std::string* why)
{
    std::string w;
    if (!m_keys.refresh([](std::vector<socketley::service_key>& k, std::string_view text,
                           std::string& e) { return socketley::parse_service_keys(text, 16, k, e); },
                        w))
    {
        if (why)
            *why = "--keys: " + w;
        else
            LOG_WARN(("sql " + std::string(m_owner.get_name()) + ": --keys kept as they were: " + w).c_str());
        m_keys_error = w;
    }
    else if (m_keys.just_read())
        m_keys_error.clear();
}

bool sql_run::feed_known(const std::string& db, std::string& why) const
{
    const auto g = global_view();
    const db::database_desc* d = g ? g->database(db) : nullptr;
    if (d && !db::row_only(*d))
        return true;
    why = "database \"" + db + "\" does not exist";
    return false;
}

uint64_t sql_run::listen_feed(const std::string& db, std::function<void()> f)
{
    const auto it = m_dbs.find(db);
    if (it == m_dbs.end())
        return 0;
    it->second->changes().enable(db);
    return it->second->changes().listen(std::move(f));
}

void sql_run::unlisten_feed(const std::string& db, uint64_t id)
{
    if (const auto it = m_dbs.find(db); it != m_dbs.end())
        it->second->changes().unlisten(id);
}

void sql_run::fetch_page(const std::string& db, db::feed_query q, std::function<void(db::feed_page)> done)
{
    if (const auto it = m_dbs.find(db); it != m_dbs.end())
    {
        // The engine is held while its page is read, as a session holds it.
        auto e = it->second;
        auto go = [e, db, q = std::move(q), done = std::move(done)]() mutable {
            e->changes().enable(db);
            e->changes().page(std::move(q), std::move(done));
        };
        if (e->ready())
            go();
        else
            e->when_ready(std::move(go));
        return;
    }
    const auto g = global_view();
    const db::database_desc* d = g ? g->database(db) : nullptr;
    if (d && !db::row_only(*d) && sharded() && m_peers && owner_of(*d) != m_shard)
    {
        q.told = nullptr;
        m_peers->call(owner_of(*d), std::string(socketley::db::call_marker) + feed_query_json(db, q),
                      [alive = m_alive, done = std::move(done)](bool ok, std::string_view reply) {
                          if (!*alive)
                              return;
                          db::feed_page p;
                          std::string why;
                          if (!ok)
                              p.error = "the database's shard did not answer";
                          else if (!feed_page_of(reply, p, why))
                              p.error = why;
                          done(std::move(p));
                      });
        return;
    }
    db::feed_page p;
    p.error = "database \"" + db + "\" does not exist";
    done(std::move(p));
}

void sql_run::cdc_call(uint64_t ticket, std::string_view payload)
{
    js::jvalue doc;
    const js::jvalue* q = nullptr;
    std::string db, why;
    db::feed_query fq;
    if (!js::json_reader(payload).document(doc) || !(q = js::member(doc, "cdc")) || q->k != js::jvalue::kind::object)
        return answer_ticket(ticket, R"({"status":400,"body":{"error":"bad_call","message":"a sql runtime answers {\"cdc\":{...}} on this marker"}})");
    if (!feed_query_of(*q, db, fq, why))
    {
        std::string out = R"({"status":400,"body":{"error":"bad_call","message":)";
        js::quote_into(out, why);
        return answer_ticket(ticket, out + "}}");
    }
    if (!feed_known(db, why))
    {
        std::string out = R"({"status":404,"body":{"error":"not_found","message":)";
        js::quote_into(out, why);
        return answer_ticket(ticket, out + "}}");
    }
    ++m_c.cdc_calls;
    fetch_page(db, std::move(fq), [this, alive = m_alive, ticket](db::feed_page p) {
        if (*alive)
            answer_ticket(ticket, feed_page_json(p));
    });
}

}   // namespace socketley::sql
