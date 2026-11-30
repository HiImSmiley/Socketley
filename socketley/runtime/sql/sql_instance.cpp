#include "sql_instance.h"

#include "sql_adapter.h"
#include "sql_run.h"
#include "../../shared/ipc/worker_protocol.h"
#include "../../shared/net/service_mesh_defaults.h"

sql_instance::sql_instance(std::string_view name) : runtime_instance(runtime_sql, name)
{
    m_backend_timeout_s = socketley::service_mesh_defaults::backend_timeout;
    m_health_interval_s = socketley::service_mesh_defaults::health_interval;
    m_health_threshold = socketley::service_mesh_defaults::health_threshold;
}

sql_instance::~sql_instance() = default;

bool sql_instance::protocol_of(std::string_view s, protocol& out)
{
    if (s == "postgres")
        out = protocol::postgres;
    else if (s == "mysql")
        out = protocol::mysql;
    else
        return false;
    return true;
}

const char* sql_instance::pool_name(pool_mode m)
{
    switch (m)
    {
        case pool_mode::session:     return "session";
        case pool_mode::transaction: return "transaction";
        case pool_mode::statement:   return "statement";
    }
    return "session";
}

bool sql_instance::pool_of(std::string_view s, pool_mode& out)
{
    if (s == "session")
        out = pool_mode::session;
    else if (s == "transaction")
        out = pool_mode::transaction;
    else if (s == "statement")
        out = pool_mode::statement;
    else
        return false;
    return true;
}

std::string sql_instance::config_refusal() const
{
    if (m_backends.empty())
        return "sql: give --backend, the database servers it pools: host:port, unix:/path, a runtime or @group\n";
    for (const std::string* p : {&m_users, &m_credentials, &m_databases, &m_rules})
        if (!p->empty() && p->front() != '/')
            return "sql: --users, --credentials, --databases and --rules require absolute paths\n";
    if (!m_idp.empty() && m_idp_audience.empty())
        return "sql: --idp requires --idp-audience, the idp's clients whose tokens it takes\n";
    if (m_pool_size == 0)
        return "sql: --pool-size requires at least 1\n";
    if (!socketley::sql::make_adapter(protocol_name(m_protocol)))
        return std::string("sql: --protocol ") + protocol_name(m_protocol) + " is not served by this build\n";
    return {};
}

bool sql_instance::serve_deferred(uint64_t ticket, std::string_view target, std::string_view payload)
{
    return m_run && m_run->serve_deferred(ticket, target, payload);
}

bool sql_instance::run_verb(uint64_t ticket, const worker_proto::verb_call& call)
{
    if (call.words.empty() || !socketley::sql::sql_run::is_verb(call.words.front()))
        return false;
    const std::string_view verb = call.words.front();
    const std::string head = socketley::sql::sql_run::verb_header(verb);
    if (call.pass == worker_proto::verb_pass::join)
    {
        // A refusal is the same on every shard and said by the first; the rows are each shard's, under one header.
        const std::string rows = worker_proto::join_parts(call);
        answer_verb(ticket, rows.starts_with("error") ? rows : head + rows);
        return true;
    }
    std::string text = m_run ? m_run->verb(call.words) : std::string("error: the runtime is not running\n");
    if (call.pass == worker_proto::verb_pass::whole && !text.starts_with("error"))
        text = head + text;
    answer_verb(ticket, text);
    return true;
}

void sql_instance::on_cqe(struct io_uring_cqe*)
{
    // Every completion belongs to the run, which is its own owner; nothing lands here.
}

bool sql_instance::setup(event_loop& loop)
{
    return m_run.setup("sql", *this, loop);
}

void sql_instance::teardown(event_loop&)
{
    m_run.teardown();
}

bool sql_instance::runs_drained()
{
    return m_run.drained();
}

void sql_instance::on_loop_turn()
{
    m_run.on_loop_turn();
}

size_t sql_instance::get_connection_count() const
{
    return m_run ? m_run->conn_count() : 0;
}

std::string sql_instance::stats_lines() const
{
    return m_run ? m_run->stats() : std::string();
}

void sql_instance::listen_addresses(std::vector<std::string>& out) const
{
    out.push_back("tcp:" + std::to_string(effective_port()));
    if (!get_listen_path().empty())
        out.push_back("unix:" + std::string(get_listen_path()));
}

uint16_t sql_instance::effective_port() const
{
    if (get_port())
        return get_port();
    return m_protocol == protocol::mysql ? 6033 : 6432;
}
