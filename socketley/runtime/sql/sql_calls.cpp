// socketley.sql's calls (plan sqldb_P61 8.12): a statement or a batch of a script of any runtime, run in a session
// of this runtime's own and answered as JSON on the request channel.
#include "sql_calls.h"

#include "sql_instance.h"
#include "sql_run.h"
#include "../../shared/ipc/call_markers.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/ipc/shard_call.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/sql/pg_types.h"

namespace socketley::sql
{

namespace
{

// Rows and bytes one answer may carry.
constexpr size_t most_rows = 10000;
constexpr size_t most_bytes = 16u << 20;
// The account a call runs as when it names none: the runtime's own, which may do anything an admin may.
constexpr std::string_view runtime_user = "socketley";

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

}   // namespace

static bool params_of(const socketley::json::jvalue* v, core_call::stmt& st)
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

void core_call::copy_in(uint16_t, bool)
{
    error(pg::sql_error{"0A000", "COPY is not taken through socketley.sql", {}, {}, 0});
    session->copy_done(true, "socketley.sql sends no COPY data");
}

// A value as a script reads it: an int8 past 2^53 as its exact digits, a timestamp as Postgres' to_json writes it.
static void lua_value_into(uint32_t type_oid, std::string_view text, std::string& out)
{
    namespace oid = pg::oid;
    if (type_oid == oid::int8)
    {
        const std::string_view digits = !text.empty() && text[0] == '-' ? text.substr(1) : text;
        if (digits.size() > 16 || (digits.size() == 16 && digits > "9007199254740992"))
            return socketley::json::quote_into(out, text);
    }
    if ((type_oid == oid::timestamp || type_oid == oid::timestamptz) && text.size() >= 19 && text[10] == ' ')
    {
        std::string iso(text);
        iso[10] = 'T';
        // timestamptz's offset in whole hours (+00) as +00:00.
        if (type_oid == oid::timestamptz && iso.size() >= 3 && (iso[iso.size() - 3] == '+' || iso[iso.size() - 3] == '-'))
            iso += ":00";
        return socketley::json::quote_into(out, iso);
    }
    pg::to_json(type_oid, text, out);
}

void core_call::row(std::span<const pg::text_value> values)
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
    for (size_t i = 0; i < values.size() && i < cols.size(); ++i)
    {
        if (i)
            rows += ',';
        socketley::json::quote_into(rows, cols[i].name);
        rows += ':';
        if (values[i].null)
            rows += "null";
        else
            lua_value_into(cols[i].type_oid, values[i].text, rows);
    }
    rows += '}';
    ++row_count;
}

void core_call::complete(std::string_view t)
{
    if (phase != 1)
        return;
    tag.assign(t);
    // A tag's last word is the rows it touched (INSERT 0 3, UPDATE 2), none for one without.
    const size_t sp = t.rfind(' ');
    if (sp != std::string_view::npos)
        count += std::strtoull(std::string(t.substr(sp + 1)).c_str(), nullptr, 10);
}

void core_call::finished()
{
    // The next step runs on a later turn, so a session that answered inside the call is not entered again.
    run.m_loop.after_batch([&r = run, self = this, alive = std::weak_ptr<bool>(run.m_alive)] {
        if (alive.lock() && r.m_calls.contains(self))
            r.next_call_step(*self);
    });
}

bool sql_run::serve_deferred(uint64_t ticket, std::string_view, std::string_view payload)
{
    if (payload.starts_with(socketley::sql::shard_marker))
    {
        shard_call(ticket, payload);
        return true;
    }
    // stream's and search's sql:// sources ask on the db's call, as they ask a db, idp, mail or storage.
    if (payload.starts_with(socketley::db::call_marker))
    {
        if (!m_accepting && !m_stopped && m_early_calls.size() < 1024)
            m_early_calls.emplace_back(ticket, std::string(payload));
        else
            cdc_call(ticket, payload.substr(socketley::db::call_marker.size()));
        return true;
    }
    if (!payload.starts_with(socketley::sql::call_marker))
        return false;
    // A call right after `create -s` waits for the databases to open, as a client's connection waits in the backlog.
    if (!m_accepting && !m_stopped && m_early_calls.size() < 1024)
    {
        m_early_calls.emplace_back(ticket, std::string(payload));
        return true;
    }
    namespace js = socketley::json;
    js::jvalue doc;
    auto c = std::make_unique<core_call>(*this);
    c->ticket = ticket;
    const auto refuse = [&](std::string_view code, std::string_view why) {
        std::string q;
        js::quote_into(q, why);
        answer_call(*c, std::string("{\"ok\":false,\"code\":\"") + std::string(code) + "\",\"message\":" + q + "}");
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
        core_call::stmt st;
        st.sql = "SELECT pg_notify($1, $2)";
        st.params = {text_of(field_of(doc, "channel")), text_of(field_of(doc, "payload"))};
        st.nulls = {0, 0};
        c->rows_wanted = false;
        c->stmts.push_back(std::move(st));
    }
    else
        return refuse("08P01", "op is query, exec, batch or notify");
    session_who who;
    who.user = text_of(field_of(doc, "user"));
    const auto known = [&] { return m_users.hash_of(who.user) || m_users.scram_of(who.user, false); };
    if (who.user.empty())
        who.user = runtime_user;
    else if (!known())
    {
        refresh_users();
        if (!known())
            return refuse("28000", "role \"" + who.user + "\" does not exist");
    }
    who.admin = who.user == runtime_user || m_users.is_admin(who.user);
    who.database = text_of(field_of(doc, "db"));
    if (who.database.empty())
        who.database = "postgres";
    who.application = "socketley.sql";
    who.local = true;
    who.client = "local";
    if (const js::jvalue* mr = field_of(doc, "max_rows"); mr && mr->k == js::jvalue::kind::number)
        c->max_rows = static_cast<uint32_t>(std::min<double>(most_rows, std::max(0.0, std::stod(mr->s))));
    // A database of another shard is that shard's to run the call on, and its answer this one's.
    if (const auto g = global_view(); sharded() && m_peers && g)
        if (const db::database_desc* d = g->database(who.database); d && !db::row_only(*d) && owner_of(*d) != m_shard)
        {
            m_peers->call(owner_of(*d), std::string(payload),
                          [this, alive = m_alive, ticket](bool ok, std::string_view reply) {
                              if (!*alive)
                                  return;
                              answer_ticket(ticket, ok ? std::string(reply)
                                                       : std::string("{\"ok\":false,\"code\":\"57P03\",\"message\":"
                                                                     "\"the database's shard did not answer\"}"));
                          });
            return true;
        }
    pg::sql_error closed;
    auto engine = engine_of(who.database, who.admin, closed);
    if (!engine)
        return refuse(closed.sqlstate, closed.message);
    const bool ready = engine->ready();
    auto& waits_on = *engine;
    c->session = std::make_unique<sql_session>(*this, std::move(who), std::move(engine));
    ++m_c.calls;
    core_call* raw = c.get();
    m_calls.emplace(raw, std::move(c));
    // A database still reading its catalog at start: the call's statements are prepared once it has, with their columns.
    if (!ready)
        waits_on.when_ready([this, raw, alive = std::weak_ptr<bool>(m_alive)] {
            if (alive.lock() && m_calls.contains(raw))
                start_call(*raw);
        });
    else
        start_call(*raw);
    return true;
}

void sql_run::start_call(core_call& c)
{
    if (c.batch)
    {
        c.phase = 0;
        c.session->run("BEGIN", c);
        return;
    }
    // Without a batch the first statement is the step after "one before it": at wraps to 0.
    c.phase = 1;
    c.at = SIZE_MAX;
    next_call_step(c);
}

// Where a call goes when its step has finished: the next statement, the batch's end, or the answer.
void sql_run::next_call_step(core_call& c)
{
    namespace js = socketley::json;
    // A statement is parsed, bound and executed unnamed, its parameters as text; false when it failed before running.
    const auto start = [&](const core_call::stmt& st) {
        std::vector<uint32_t> types(st.params.size(), 0);
        pg::statement_shape shape;
        pg::sql_error err;
        std::vector<pg::text_value> ps(st.params.size());
        for (size_t i = 0; i < ps.size(); ++i)
            ps[i] = {st.nulls[i] != 0, st.params[i]};
        if (!c.session->prepare("", st.sql, types, shape, err) || !c.session->bind("", "", ps, err))
        {
            c.error(err);
            return false;
        }
        c.cols = shape.columns;
        c.session->execute("", 0, c);
        return true;
    };
    for (;;)
    {
        if (c.phase == 0 && !c.failed)
        {
            c.phase = 1;
            c.at = 0;
            if (start(c.stmts[0]))
                return;
            continue;
        }
        if (c.phase == 1 && !c.failed && c.at + 1 < c.stmts.size())
        {
            ++c.at;
            if (start(c.stmts[c.at]))
                return;
            continue;
        }
        if (c.phase == 1 && c.batch)
        {
            c.phase = 2;
            c.session->sync();
            c.session->run(c.failed ? "ROLLBACK" : "COMMIT", c);
            return;
        }
        break;
    }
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
        // count is the rows answered where rows are wanted, else the rows the command touched; named once, as a strict
        // reader (the daemon's `query` verb) refuses a member named twice.
        reply = "{\"ok\":true,\"result\":{\"count\":" + std::to_string(c.rows_wanted ? c.row_count : c.count) +
                ",\"command\":";
        js::quote_into(reply, c.tag.substr(0, c.tag.find(' ')));
        if (c.rows_wanted)
        {
            reply += ",\"columns\":[";
            for (size_t i = 0; i < c.cols.size(); ++i)
            {
                reply += i ? ",{\"name\":" : "{\"name\":";
                js::quote_into(reply, c.cols[i].name);
                reply += ",\"type\":";
                js::quote_into(reply, pg::type_name(c.cols[i].type_oid));
                reply += '}';
            }
            reply += "],\"rows\":[" + c.rows + "]";
        }
        reply += "}}";
    }
    answer_call(c, std::move(reply));
}

void sql_run::answer_call(core_call& c, std::string reply)
{
    if (auto* mgr = m_owner.get_runtime_manager())
        mgr->requests().complete_deferred(c.ticket, request_status::ok, reply);
    m_calls.erase(&c);
}

}   // namespace socketley::sql
