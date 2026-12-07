#include "sql_session.h"

#include "sql_instance.h"
#include "sql_run.h"
#include "../../shared/sql/sql_lex.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::sql
{

namespace
{

uint64_t us_since(clock::time_point t)
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(clock::now() - t).count());
}

}   // namespace

sql_session::sql_session(sql_run& run, session_who who, std::shared_ptr<db::db_engine> engine)
    : m_run(run), m_who(std::move(who)), m_engine(std::move(engine))
{
    m_measure.s = this;
    // An admin account of --users is the database's superuser, as the cluster's owner is in Postgres.
    m_db = std::make_unique<db::db_session>(*m_engine, m_who.user, m_who.database, m_who.admin);
    m_db->set_cluster(&run);
    m_db->set_connection(m_who.id);
    // A setting the startup names that does not take is left at its default, as libpq's options often carry others'.
    for (const auto& [k, v] : m_who.settings)
        if (!m_db->set_guc(k, v).sqlstate.empty())
            continue;
    m_db->keep_as_reset();
}

sql_session::~sql_session()
{
    *m_alive = false;
    m_sender.reset();
    if (m_who.replication && m_engine)
        m_engine->logical().session_ended(m_who.id);
}

bool sql_session::judged(std::string_view text, pg::sql_error& why, bool keyed)
{
    statement_info info;
    const dialect d = m_my.on ? dialect::mysql : dialect::postgres;
    std::string normalized;
    analyze(text, d, info, &normalized, keyed ? &m_plan : nullptr);
    // Only a query that reads or changes rows has a plan worth keeping.
    if (keyed && info.first != kind::select && info.first != kind::insert && info.first != kind::update &&
        info.first != kind::remove)
        m_plan.usable = false;
    m_fingerprint = info.fingerprint;
    m_normalized = std::make_shared<const std::string>(info.unanalysed ? std::string(text.substr(0, 1024))
                                                                     : std::move(normalized));
    std::string tables;
    for (size_t i = 0; i < info.table_count; ++i)
    {
        if (!tables.empty())
            tables += ',';
        if (!info.tables[i].schema.empty())
        {
            tables.append(info.tables[i].schema);
            tables += '.';
        }
        tables.append(info.tables[i].name);
    }
    rule_input in;
    in.fingerprint = info.fingerprint;
    in.text = text;
    in.normalized = *m_normalized;
    in.tables = tables;
    in.user = m_who.user;
    in.database = m_who.database;
    in.application = m_who.application;
    in.kind = static_cast<uint8_t>(info.first);
    in.statements = info.statements;
    if (m_who.peer.ss_family == AF_INET || m_who.peer.ss_family == AF_INET6)
        in.client = reinterpret_cast<const sockaddr*>(&m_who.peer);
    verdict v = m_run.current_rules().judge(in);
    // The script's on_query decides what no rule refused; a field it leaves unset keeps the rule's.
    if (!v.refuse && m_run.lua().wants_query())
    {
        query_ask q;
        q.fingerprint = info.fingerprint;
        q.text = text;
        q.normalized = *m_normalized;
        q.kind = kind_name(info.first);
        q.tables = tables;
        q.user = m_who.user;
        q.database = m_who.database;
        q.application = m_who.application;
        q.client = m_who.client;
        q.hint = info.hint;
        q.in_tx = tx_status() != 'I';
        const verdict h = m_run.lua().query(q, m_run.current_rules().hook_error_refuses());
        if (h.refuse)
        {
            v.refuse = true;
            v.text = h.text.empty() ? std::string("refused by on_query") : h.text;
        }
        if (h.timeout_ms)
            v.timeout_ms = h.timeout_ms;
        if (h.log != log_level::slow)
            v.log = h.log;
    }
    m_timeout_ms = v.timeout_ms;
    m_log = static_cast<uint8_t>(v.log);
    if (!v.refuse)
        return true;
    ++m_run.counts().rule_refusals;
    why = pg::sql_error{};
    why.sqlstate = "42501";
    why.message = v.text.empty() ? std::string("refused by rule on line ") + std::to_string(v.rule) : v.text;
    if (m_run.audits(true))
        m_run.audit(m_who, m_fingerprint, *m_normalized, "42501", 0, 0);
    return false;
}

pg::result_sink& sql_session::begin(std::string_view, pg::result_sink& sink)
{
    ++m_run.counts().queries;
    m_measure.to = &sink;
    m_measure.since = clock::now();
    m_measure.rows = 0;
    m_measure.tagged = 0;
    m_measure.failed = false;
    m_measure.sqlstate.clear();
    return m_measure;
}

void sql_session::measure::row(std::span<const pg::text_value> values)
{
    ++rows;
    to->row(values);
}

void sql_session::measure::complete(std::string_view tag)
{
    size_t at = tag.size();
    while (at > 0 && tag[at - 1] >= '0' && tag[at - 1] <= '9')
        --at;
    uint64_t n = 0;
    for (size_t i = at; i < tag.size() && n < UINT64_MAX / 10 - 1; ++i)
        n = n * 10 + static_cast<uint64_t>(tag[i] - '0');
    tagged += n;
    to->complete(tag);
}

void sql_session::measure::error(const pg::sql_error& e)
{
    failed = true;
    if (sqlstate.empty())
        sqlstate = e.sqlstate;
    to->error(e);
}

void sql_session::measure::finished()
{
    pg::result_sink* t = to;
    to = nullptr;
    const uint64_t took = us_since(since);
    if (static_cast<log_level>(s->m_log) != log_level::none)
    {
        s->m_run.statements().record(*s->m_normalized, s->m_fingerprint, took, rows, failed);
        const uint32_t slow_ms = s->m_run.owner().get_slow_ms();
        const bool all = static_cast<log_level>(s->m_log) == log_level::all ||
                         static_cast<log_level>(s->m_log) == log_level::full;
        if (all || (slow_ms && took >= uint64_t(slow_ms) * 1000))
        {
            ++s->m_run.counts().slow;
            slow_entry e;
            e.at_ms = wall::now_ms_coarse();
            e.took_us = took;
            e.rows = rows;
            e.fingerprint = s->m_fingerprint;
            e.text = *s->m_normalized;
            e.user = s->m_who.user;
            e.database = s->m_who.database;
            e.application = s->m_who.application;
            e.client = s->m_who.client;
            s->m_run.statements().slow(std::move(e));
        }
    }
    if (s->m_run.audits(false))
        s->m_run.audit(s->m_who, s->m_fingerprint, *s->m_normalized, failed ? std::string_view(sqlstate) : "ok",
                       std::max(rows, tagged), took);
    t->finished();
}

void sql_session::run(std::string_view sql, pg::result_sink& sink)
{
    if (m_my.on)
        return my_run(sql, sink);
    if (m_who.replication && repl_run(sql, sink))
        return;
    pg::sql_error why;
    if (!judged(sql, why, true))
    {
        sink.error(why);
        sink.finished();
        return;
    }
    m_engine->mirror_refresh();
    m_db->run(sql, begin(sql, sink), m_plan.usable ? &m_plan : nullptr);
}

bool sql_session::prepare(std::string_view name, std::string_view sql, std::span<const uint32_t> types,
                          pg::statement_shape& out, pg::sql_error& err)
{
    if (!judged(sql, err))
        return false;
    m_engine->mirror_refresh();
    if (m_my.on ? !my_prepare(name, sql, types, out, err) : !m_db->prepare(name, sql, types, out, err))
        return false;
    // A name SQL's DEALLOCATE dropped leaves its entry here: past 1024, those whose statement is gone go.
    if (m_prepared.size() >= 1024)
    {
        pg::statement_shape shape;
        std::erase_if(m_prepared, [&](const auto& kv) { return !m_db->statement(kv.first, shape); });
    }
    m_prepared[std::string(name)] = verdict_of{m_timeout_ms, m_log, m_fingerprint, m_normalized};
    return true;
}

bool sql_session::statement(std::string_view name, pg::statement_shape& out)
{
    return m_db->statement(name, out);
}

bool sql_session::bind(std::string_view portal, std::string_view statement, std::span<const pg::text_value> params,
                       pg::sql_error& err)
{
    if (m_my.on)
    {
        // MySQL's zero date is the day before every other, as '-infinity' sorts and compares.
        m_my_params.assign(params.begin(), params.end());
        for (auto& v : m_my_params)
            if (!v.null && v.text.starts_with("0000-00-00"))
                v.text = "-infinity";
        params = m_my_params;
        m_my.portals[std::string(portal)] = std::string(statement);
    }
    if (!m_db->bind(portal, statement, params, err))
        return false;
    if (const auto it = m_prepared.find(std::string(statement)); it != m_prepared.end())
        m_portals[std::string(portal)] = it->second;
    else
        m_portals.erase(std::string(portal));
    return true;
}

bool sql_session::portal(std::string_view name, pg::statement_shape& out)
{
    return m_db->portal(name, out);
}

void sql_session::execute(std::string_view portal, uint32_t max_rows, pg::result_sink& sink)
{
    m_engine->mirror_refresh();
    // The statement's own verdict: the last text judged may be another's, as a BEGIN between Parse and Execute.
    if (const auto it = m_portals.find(std::string(portal)); it != m_portals.end())
    {
        m_timeout_ms = it->second.timeout_ms;
        m_log = it->second.log;
        m_fingerprint = it->second.fingerprint;
        m_normalized = it->second.normalized;
    }
    if (m_my.on)
        return my_execute(portal, sink);
    m_db->execute(portal, max_rows, begin({}, sink));
}

void sql_session::close(char kind, std::string_view name)
{
    m_db->close(kind, name);
    (kind == 'S' ? m_prepared : m_portals).erase(std::string(name));
    if (m_my.on && kind == 'S')
        m_my.prepared.erase(std::string(name));
    else if (m_my.on)
        m_my.portals.erase(std::string(name));
}

void sql_session::sync()
{
    // Named portals end with their transaction; the unnamed one's entry stays for the next Bind to overwrite.
    if (m_db->tx_status() == 'I' && (m_portals.size() > 1 || (m_portals.size() == 1 && !m_portals.begin()->first.empty())))
        std::erase_if(m_portals, [](const auto& kv) { return !kv.first.empty(); });
    m_db->sync();
}

void sql_session::copy_data(std::string_view bytes)
{
    if (m_sender)
        return m_sender->feedback(bytes);
    m_db->copy_data(bytes);
}

bool sql_session::copy_full() const
{
    return !m_sender && m_db && m_db->copy_full();
}

void sql_session::copy_done(bool fail, std::string_view message)
{
    if (m_sender && m_sender_sink)
        return repl_end(*m_sender_sink, {});
    m_db->copy_done(fail, message);
}

void sql_session::cancel()
{
    m_db->cancel();
}

void sql_session::time_out()
{
    m_db->cancel(true);
}

}   // namespace socketley::sql
