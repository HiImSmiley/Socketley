#include "sql_session.h"

#include "sql_instance.h"
#include "sql_run.h"
#include "../../shared/sql/sql_lex.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::sql
{

namespace
{

pg::sql_error not_yet()
{
    pg::sql_error e;
    e.sqlstate = "0A000";
    e.message = "this sql runtime holds no tables yet";
    return e;
}

uint64_t us_since(clock::time_point t)
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(clock::now() - t).count());
}

}   // namespace

sql_session::sql_session(sql_run& run, session_who who) : m_run(run), m_who(std::move(who))
{
    m_measure.s = this;
}

sql_session::~sql_session()
{
    *m_alive = false;
}

bool sql_session::judged(std::string_view text, pg::sql_error& why)
{
    statement_info info;
    analyze(text, dialect::postgres, info);
    m_fingerprint = info.fingerprint;
    m_normalized = info.unanalysed ? std::string(text.substr(0, 1024)) : normalize(text, dialect::postgres);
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
    in.normalized = m_normalized;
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
        q.normalized = m_normalized;
        q.kind = kind_name(info.first);
        q.tables = tables;
        q.user = m_who.user;
        q.database = m_who.database;
        q.application = m_who.application;
        q.client = m_who.client;
        q.hint = info.hint;
        q.in_tx = m_tx != 'I';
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
    return false;
}

pg::result_sink& sql_session::begin(std::string_view, pg::result_sink& sink)
{
    ++m_run.counts().queries;
    m_measure.to = &sink;
    m_measure.since = clock::now();
    m_measure.rows = 0;
    m_measure.failed = false;
    return m_measure;
}

void sql_session::measure::row(std::span<const pg::text_value> values)
{
    ++rows;
    to->row(values);
}

void sql_session::measure::error(const pg::sql_error& e)
{
    failed = true;
    to->error(e);
}

void sql_session::measure::finished()
{
    pg::result_sink* t = to;
    to = nullptr;
    const uint64_t took = us_since(since);
    if (static_cast<log_level>(s->m_log) != log_level::none)
    {
        s->m_run.statements().record(s->m_normalized, s->m_fingerprint, took, rows, failed);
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
            e.text = s->m_normalized;
            e.user = s->m_who.user;
            e.database = s->m_who.database;
            e.application = s->m_who.application;
            e.client = s->m_who.client;
            s->m_run.statements().slow(std::move(e));
        }
    }
    t->finished();
}

void sql_session::run(std::string_view sql, pg::result_sink& sink)
{
    pg::sql_error why;
    if (!judged(sql, why))
    {
        sink.error(why);
        sink.finished();
        return;
    }
    pg::result_sink& out = begin(sql, sink);
    statement_info info;
    analyze(sql, dialect::postgres, info);
    if (info.first == kind::empty)
        out.empty();
    else
        out.error(not_yet());
    out.finished();
}

bool sql_session::prepare(std::string_view, std::string_view sql, std::span<const uint32_t>, pg::statement_shape&,
                          pg::sql_error& err)
{
    if (!judged(sql, err))
        return false;
    err = not_yet();
    return false;
}

bool sql_session::statement(std::string_view, pg::statement_shape&)
{
    return false;
}

bool sql_session::bind(std::string_view, std::string_view, std::span<const pg::text_value>, pg::sql_error& err)
{
    err = not_yet();
    return false;
}

bool sql_session::portal(std::string_view, std::vector<pg::column>&)
{
    return false;
}

void sql_session::execute(std::string_view, uint32_t, pg::result_sink& sink)
{
    pg::result_sink& out = begin({}, sink);
    out.error(not_yet());
    out.finished();
}

void sql_session::close(char, std::string_view) {}

void sql_session::sync() {}

void sql_session::copy_data(std::string_view) {}

void sql_session::copy_done(bool, std::string_view)
{
    if (m_measure.to)
        m_measure.finished();
}

void sql_session::cancel()
{
    // Nothing runs past its turn yet; the executor of S3 stops its plan here and answers 57014.
}

}   // namespace socketley::sql
