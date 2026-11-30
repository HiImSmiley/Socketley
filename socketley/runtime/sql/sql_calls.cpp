// socketley.sql's calls (plan 8.13): a statement or a batch of a script of any runtime, run on this runtime's pool
// and answered as JSON on the request channel.
#include "sql_run.h"

#include "sql_instance.h"
#include "../../shared/ipc/call_markers.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/runtime/runtime_manager.h"

namespace socketley::sql
{

namespace
{

// Rows and bytes one answer may carry (plan 8.13).
constexpr size_t most_rows = 10000;
constexpr size_t most_bytes = 16u << 20;

const socketley::json::jvalue* field_of(const socketley::json::jvalue& o, std::string_view k)
{
    for (const auto& [name, v] : o.members)
        if (name == k)
            return &v;
    return nullptr;
}

std::string text_of(const socketley::json::jvalue* v)
{
    return v && v->k == socketley::json::jvalue::kind::string ? v->s : std::string();
}

bool params_of(const socketley::json::jvalue* v, core_call::stmt& st)
{
    if (!v)
        return true;
    if (v->k != socketley::json::jvalue::kind::array || v->items.size() > 65535)
        return false;
    for (const auto& x : v->items)
    {
        const bool null = x.k == socketley::json::jvalue::kind::null;
        if (!null && x.k != socketley::json::jvalue::kind::string)
            return false;
        st.params.push_back(null ? std::string() : x.s);
        st.nulls.push_back(null);
    }
    return true;
}

}   // namespace

void core_call::columns(const std::string_view* n, const uint32_t* t, size_t k)
{
    names.assign(n, n + k);
    types.assign(t, t + k);
}

void core_call::row(const std::string_view* values, const bool* nulls, size_t k)
{
    if (!rows_wanted || failed)
        return;
    if (row_count >= max_rows || rows.size() > most_bytes)
    {
        failed = true;
        code = "54000";
        message = "the answer holds more than max_rows rows or 16 MiB";
        return;
    }
    rows += row_count ? ",{" : "{";
    for (size_t i = 0; i < k && i < names.size(); ++i)
    {
        if (i)
            rows += ',';
        socketley::json::quote_into(rows, names[i]);
        rows += ':';
        if (nulls[i])
            rows += "null";
        else
            run.m_adapter->value_json(types[i], values[i], rows);
    }
    rows += '}';
    ++row_count;
}

void core_call::done(bool ok, std::string_view t, uint64_t n, std::string_view c, std::string_view m)
{
    if (!ok && !failed)
    {
        failed = true;
        code.assign(c.empty() ? std::string_view("XX000") : c);
        message.assign(m);
    }
    if (ok && phase == 1)
    {
        tag.assign(t);
        count += n;
    }
}

bool sql_run::serve_deferred(uint64_t ticket, std::string_view, std::string_view payload)
{
    if (!payload.starts_with(socketley::sql::call_marker))
        return false;
    namespace js = socketley::json;
    js::jvalue doc;
    auto c = std::make_unique<core_call>(*this);
    c->ticket = ticket;
    const auto refuse = [&](std::string_view code, std::string_view why) {
        answer_call(*c, std::string("{\"ok\":false,\"code\":\"") + std::string(code) + "\",\"message\":" +
                            [&] {
                                std::string q;
                                js::quote_into(q, why);
                                return q;
                            }() + "}");
        return true;
    };
    if (!js::json_reader(payload.substr(socketley::sql::call_marker.size())).document(doc))
        return refuse("08P01", "the call is no JSON object");
    const std::string op = text_of(field_of(doc, "op"));
    if (op == "query" || op == "exec")
    {
        core_call::stmt st;
        st.sql = text_of(field_of(doc, "sql"));
        if (st.sql.empty() || !params_of(field_of(doc, "params"), st))
            return refuse("08P01", "a call takes sql and its params as strings or null");
        c->rows_wanted = op == "query";
        c->stmts.push_back(std::move(st));
    }
    else if (op == "batch")
    {
        const js::jvalue* list = field_of(doc, "stmts");
        if (!list || list->k != js::jvalue::kind::array || list->items.empty() || list->items.size() > 1000)
            return refuse("08P01", "a batch holds 1 to 1000 statements");
        for (const auto& x : list->items)
        {
            core_call::stmt st;
            st.sql = text_of(field_of(x, "sql"));
            if (st.sql.empty() || !params_of(field_of(x, "params"), st))
                return refuse("08P01", "each statement of a batch is { sql, params }");
            c->stmts.push_back(std::move(st));
        }
        c->batch = true;
        c->rows_wanted = false;
    }
    else if (op == "notify")
    {
        const std::string_view sql = m_adapter->notify_sql();
        if (sql.empty())
            return refuse("0A000", std::string(m_adapter->name()) + " has no notifications");
        core_call::stmt st;
        st.sql.assign(sql);
        st.params = {text_of(field_of(doc, "channel")), text_of(field_of(doc, "payload"))};
        st.nulls = {0, 0};
        c->rows_wanted = false;
        c->stmts.push_back(std::move(st));
    }
    else
        return refuse("08P01", "op is query, exec, batch or notify");
    // Who runs it: the user the options name, else the first of --credentials; the database alike, else the user's.
    std::string user = text_of(field_of(doc, "user"));
    if (user.empty())
        user = m_first_user;
    if (user.empty() || password_for(user).empty())
        return refuse("28000", "no --credentials line for the user socketley.sql runs as");
    std::string db = text_of(field_of(doc, "db"));
    if (db.empty())
        db = user;
    const database_entry* e = m_databases.configured() ? m_databases.value().find(db) : nullptr;
    if (m_databases.configured() && !e)
        return refuse("3D000", "no such database: " + db);
    if (const js::jvalue* mr = field_of(doc, "max_rows"); mr && mr->k == js::jvalue::kind::number)
        c->max_rows = static_cast<uint32_t>(std::min<double>(most_rows, std::max(0.0, std::stod(mr->s))));
    uint64_t timeout_ms = uint64_t(m_owner.get_query_timeout()) * 1000;
    if (const js::jvalue* t = field_of(doc, "timeout_ms"); t && t->k == js::jvalue::kind::number)
        timeout_ms = static_cast<uint64_t>(std::max(0.0, std::stod(t->s)));
    c->since = clock::now();
    c->deadline = timeout_ms ? c->since + std::chrono::milliseconds(timeout_ms) : clock::time_point::max();
    pool& p = pool_of(db, user, {}, e);
    c->p = &p;
    core_call* raw = c.get();
    m_calls.emplace(raw, std::move(c));
    p.calls.push_back(raw);
    // A free connection now, else one more while the budget allows; server_free hands it on otherwise.
    while (!paused(p) && !p.idle.empty())
    {
        server_link* s = p.idle.back();
        p.idle.pop_back();
        if (s->dead)
            continue;
        p.calls.pop_front();
        start_call(*s, *raw);
        return true;
    }
    if (!paused(p) && p.open < p.budget)
        open_server(p);
    return true;
}

void sql_run::start_call(server_link& s, core_call& c)
{
    s.st = server_link::state::busy;
    s.call = &c;
    c.s = &s;
    c.at = 0;
    if (c.batch)
    {
        c.phase = 0;
        s.core_query = true;
        s.s->query("BEGIN", nullptr, 0, c);
        return;
    }
    c.phase = 1;
    run_stmt(c);
}

void sql_run::run_stmt(core_call& c)
{
    const core_call::stmt& st = c.stmts[c.at];
    std::vector<query_param> ps(st.params.size());
    for (size_t i = 0; i < ps.size(); ++i)
        ps[i] = query_param{st.params[i], st.nulls[i] != 0};
    c.s->core_query = true;
    c.s->s->query(st.sql, ps.data(), ps.size(), c);
}

void sql_run::call_next(core_call& c)
{
    server_link* s = c.s;
    if (!s || s->dead)
        return finish_call(c);
    if (c.phase == 0)
    {
        if (c.failed)
            return finish_call(c);
        c.phase = 1;
        return run_stmt(c);
    }
    if (c.phase == 1)
    {
        if (!c.failed && c.at + 1 < c.stmts.size())
        {
            ++c.at;
            return run_stmt(c);
        }
        if (c.batch)
        {
            c.phase = 2;
            s->core_query = true;
            return s->s->query(c.failed ? "ROLLBACK" : "COMMIT", nullptr, 0, c);
        }
    }
    finish_call(c);
}

void sql_run::finish_call(core_call& c)
{
    namespace js = socketley::json;
    std::string reply;
    if (c.failed)
    {
        reply = "{\"ok\":false,\"code\":";
        js::quote_into(reply, c.code);
        reply += ",\"message\":";
        js::quote_into(reply, c.message);
        reply += '}';
    }
    else
    {
        reply = "{\"ok\":true,\"result\":{\"count\":" + std::to_string(c.count) + ",\"command\":";
        js::quote_into(reply, c.tag.substr(0, c.tag.find(' ')));
        if (c.rows_wanted)
        {
            reply += ",\"columns\":[";
            for (size_t i = 0; i < c.names.size(); ++i)
            {
                reply += i ? ",{\"name\":" : "{\"name\":";
                js::quote_into(reply, c.names[i]);
                reply += ",\"type\":";
                js::quote_into(reply, m_adapter->type_name(c.types[i]));
                reply += '}';
            }
            reply += "],\"rows\":[" + c.rows + "]";
            reply += ",\"count\":" + std::to_string(c.row_count);
        }
        reply += "}}";
    }
    server_link* s = c.s;
    answer_call(c, std::move(reply));
    if (s && !s->dead)
    {
        s->call = nullptr;
        s->core_query = false;
        s->st = server_link::state::busy;
        server_free(*s);
    }
}

void sql_run::answer_call(core_call& c, std::string reply)
{
    if (auto* mgr = m_owner.get_runtime_manager())
        mgr->requests().complete_deferred(c.ticket, request_status::ok, reply);
    if (c.p)
        std::erase(c.p->calls, &c);
    m_calls.erase(&c);
}

}   // namespace socketley::sql
