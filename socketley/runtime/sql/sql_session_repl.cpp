// A replication connection's walsender commands (plan sqldb_P61 P3, pgoutput): what a Postgres subscriber, Debezium
// or pg_recvlogical sends on replication=database besides SQL.
#include "sql_session.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include "sql_run.h"
#include "../../shared/sql/pg_repl.h"

namespace socketley::sql
{

namespace
{

pg::sql_error to_pg(const db::db_error& e)
{
    pg::sql_error out;
    out.sqlstate = e.sqlstate;
    out.message = e.message;
    out.detail = e.detail;
    return out;
}

pg::column text_column(const char* name, uint32_t oid = 25)
{
    pg::column c;
    c.name = name;
    c.type_oid = oid;
    c.type_len = oid == 23 ? 4 : -1;
    return c;
}

void answer_row(pg::result_sink& sink, std::span<const pg::column> cols, std::span<const pg::text_value> row,
                std::string_view tag)
{
    sink.columns(cols);
    sink.row(row);
    sink.complete(tag);
    sink.finished();
}

void refuse(pg::result_sink& sink, std::string sqlstate, std::string message)
{
    sink.error(pg::sql_error{std::move(sqlstate), std::move(message), "", "", 0});
    sink.finished();
}

}   // namespace

bool sql_session::repl_run(std::string_view sql, pg::result_sink& sink)
{
    pg::repl_command c;
    std::string why;
    if (!pg::read_repl_command(sql, c, why))
    {
        refuse(sink, "42601", why);
        return true;
    }
    using kind = pg::repl_command::kind;
    db::logical_log& log = m_engine->logical();
    switch (c.k)
    {
    case kind::none:
        return false;
    case kind::identify_system:
    {
        // The system's identifier: Postgres' comes from initdb, this one from the database's directory, as stable.
        uint64_t id = 1469598103934665603ull;
        for (const char ch : m_engine->options().dir)
            id = (id ^ static_cast<unsigned char>(ch)) * 1099511628211ull;
        const std::string sys = std::to_string(id >> 1), pos = pg::format_lsn(log.wal_end());
        const pg::column cols[] = {text_column("systemid"), text_column("timeline", 23), text_column("xlogpos"),
                                   text_column("dbname")};
        const pg::text_value row[] = {{false, sys}, {false, "1"}, {false, pos}, {false, m_who.database}};
        answer_row(sink, cols, row, "IDENTIFY_SYSTEM");
        return true;
    }
    case kind::create_slot:
        repl_create(c, sink);
        return true;
    case kind::drop_slot:
    {
        if (const db::db_error e = log.drop(c.slot); !e.sqlstate.empty())
        {
            sink.error(to_pg(e));
            sink.finished();
            return true;
        }
        sink.complete("DROP_REPLICATION_SLOT");
        sink.finished();
        return true;
    }
    case kind::alter_slot:
    {
        db::replication_slot* s = log.slot(c.slot);
        if (!s)
        {
            refuse(sink, "42704", "replication slot \"" + c.slot + "\" does not exist");
            return true;
        }
        if (const std::string* v = c.option("failover"))
            s->failover = v->empty() || *v == "true" || *v == "on" || *v == "1";
        if (const std::string* v = c.option("two_phase"))
            s->two_phase = v->empty() || *v == "true" || *v == "on" || *v == "1";
        sink.complete("ALTER_REPLICATION_SLOT");
        sink.finished();
        return true;
    }
    case kind::read_slot:
    {
        if (log.slot(c.slot))
        {
            refuse(sink, "0A000", "cannot use READ_REPLICATION_SLOT with a logical replication slot");
            return true;
        }
        const pg::column cols[] = {text_column("slot_type"), text_column("restart_lsn"),
                                   text_column("restart_tli", 20)};
        const pg::text_value row[] = {{}, {}, {}};
        answer_row(sink, cols, row, "READ_REPLICATION_SLOT");
        return true;
    }
    case kind::start_logical:
        repl_start(c, sink);
        return true;
    case kind::start_physical:
    case kind::timeline_history:
    case kind::base_backup:
    case kind::upload_manifest:
        refuse(sink, "0A000", "physical replication is not served: logical replication with pgoutput is");
        return true;
    }
    return false;
}

void sql_session::repl_create(const pg::repl_command& c, pg::result_sink& sink)
{
    if (!c.logical)
        return refuse(sink, "0A000", "physical replication slots are not served: logical ones with pgoutput are");
    const std::string* snap = c.option("snapshot");
    const std::string mode = snap ? *snap : "nothing";
    if (mode != "nothing" && mode != "use" && mode != "export")
        return refuse(sink, "22023", "unrecognized value for CREATE_REPLICATION_SLOT option \"snapshot\": \"" + mode + "\"");
    if (mode == "export")
        return refuse(sink, "0A000", "an exported snapshot is not served: SNAPSHOT 'use' inside a transaction is");
    if (mode == "use" && m_db->tx_status() != 'T')
        return refuse(sink, "25001", "CREATE_REPLICATION_SLOT ... (SNAPSHOT 'use') must be called inside a transaction");
    db::replication_slot s;
    s.name = c.slot;
    s.plugin = c.plugin;
    s.temporary = c.temporary;
    s.owner_pid = c.temporary ? m_who.id : 0;
    s.two_phase = c.option("two_phase") != nullptr;
    s.failover = c.option("failover") != nullptr && *c.option("failover") != "false";
    std::weak_ptr<bool> alive = m_alive;
    m_engine->logical().create(s, [this, alive, &sink, mode, name = c.slot, plugin = c.plugin](db::db_error e,
                                                                                               uint64_t at) {
        if (alive.expired())
            return;
        // The transaction's snapshot is the slot's consistent point: taken now, before any other commit lands.
        if (e.sqlstate.empty() && mode == "use" && !m_db->pin_snapshot(e))
            m_engine->logical().drop(name);
        if (!e.sqlstate.empty())
        {
            sink.error(to_pg(e));
            sink.finished();
            return;
        }
        const std::string pos = pg::format_lsn(at);
        const pg::column cols[] = {text_column("slot_name"), text_column("consistent_point"),
                                   text_column("snapshot_name"), text_column("output_plugin")};
        const pg::text_value row[] = {{false, name}, {false, pos}, {}, {false, plugin}};
        answer_row(sink, cols, row, "CREATE_REPLICATION_SLOT");
    });
}

void sql_session::repl_start(const pg::repl_command& c, pg::result_sink& sink)
{
    db::walsender::options o;
    o.slot = c.slot;
    o.from = c.lsn;
    o.pid = m_who.id;
    o.user = m_who.user;
    o.application = m_who.application;
    if (!m_who.local)
    {
        o.client = m_who.client;
        o.port = ntohs(m_who.peer.ss_family == AF_INET ? reinterpret_cast<const sockaddr_in&>(m_who.peer).sin_port
                                                       : reinterpret_cast<const sockaddr_in6&>(m_who.peer).sin6_port);
    }
    for (const auto& [k, v] : c.options)
    {
        if (k == "proto_version")
        {
            o.proto = std::atoi(v.c_str());
            if (o.proto < 1 || o.proto > 4)
                return refuse(sink, "0A000", "client sent proto_version=" + v + " but server only supports protocol 4 or lower");
        }
        else if (k == "publication_names")
        {
            // A comma list of identifiers, each perhaps quoted.
            std::string cur;
            bool quoted = false;
            for (size_t i = 0; i <= v.size(); ++i)
            {
                const char ch = i < v.size() ? v[i] : ',';
                if (ch == '"')
                {
                    if (quoted && i + 1 < v.size() && v[i + 1] == '"')
                    {
                        cur += '"';
                        ++i;
                    }
                    else
                        quoted = !quoted;
                }
                else if (ch == ',' && !quoted)
                {
                    if (!cur.empty())
                        o.publications.push_back(cur);
                    cur.clear();
                }
                else if (quoted || (ch != ' '))
                    cur += quoted ? ch : static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            }
        }
        else if (k == "messages")
            o.messages = v.empty() || v == "true" || v == "on" || v == "1";
        else if (k == "binary" && (v == "true" || v == "on" || v == "1"))
            return refuse(sink, "0A000", "binary transfer of logical replication is not served: subscribe with binary = false");
        else if (k == "streaming" && v != "off" && v != "false" && v != "0")
            o.streaming = true;
        // origin, two_phase: none is kept apart here.
    }
    if (o.streaming && o.proto < 2)
        return refuse(sink, "0A000", "requested proto_version=" + std::to_string(o.proto) +
                                         " does not support streaming, need 2 or higher");
    if (o.publications.empty())
        return refuse(sink, "22023", "publication_names parameter missing");
    std::weak_ptr<bool> alive = m_alive;
    auto w = std::make_unique<db::walsender>(
        *m_engine, std::move(o), [&sink](std::string_view body) { sink.copy_data(body); },
        [this] { return m_run.client_room(m_who.id); },
        [this, alive, &sink](db::db_error e) {
            if (!alive.expired())
                repl_end(sink, e);
        });
    if (const db::db_error e = w->check(); !e.sqlstate.empty())
    {
        sink.error(to_pg(e));
        sink.finished();
        return;
    }
    m_sender = std::move(w);
    m_sender_sink = &sink;
    sink.copy_both();
    m_sender->start();
}

void sql_session::repl_written()
{
    if (m_sender)
        m_sender->pump();
}

void sql_session::repl_end(pg::result_sink& sink, const db::db_error& e)
{
    auto w = std::move(m_sender);
    m_sender_sink = nullptr;
    if (w)
        w->stop();
    if (!e.sqlstate.empty())
        sink.error(to_pg(e));
    else
    {
        // Postgres ends the copy (CopyDone, COPY 0) and then the command.
        sink.complete("COPY 0");
        sink.complete("START_REPLICATION");
    }
    sink.finished();
    // The walsender may be the caller: it goes once this turn is over.
    m_engine->later([w = std::shared_ptr<db::walsender>(std::move(w))] {});
}

}   // namespace socketley::sql
