// The admin console (plan 6.11): the virtual database the adapter names (socketley, pgbouncer), answered by the core
// with the columns of PgBouncer 1.26's SHOW commands, so pgbouncer_exporter and existing scripts read it unchanged.
#include "sql_run.h"

#include <array>
#include <cctype>

#include "sql_instance.h"
#include "../../shared/util/version.h"

namespace socketley::sql
{

namespace
{

struct table
{
    std::vector<std::string_view> names;
    std::vector<std::string> cells;   // row by row
    void row(std::initializer_list<std::string> values)
    {
        for (auto& v : values)
            cells.push_back(v);
    }
};

std::string upper(std::string_view s)
{
    std::string o(s);
    for (char& c : o)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return o;
}

std::string n(uint64_t v)
{
    return std::to_string(v);
}

}   // namespace

bool sql_run::console(client_link& c, std::string_view text)
{
    // One command, its words split on blanks, a trailing ';' dropped.
    while (!text.empty() && (std::isspace(static_cast<unsigned char>(text.back())) || text.back() == ';'))
        text.remove_suffix(1);
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front())))
        text.remove_prefix(1);
    std::vector<std::string> w;
    for (size_t i = 0; i < text.size();)
    {
        while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i])))
            ++i;
        size_t j = i;
        while (j < text.size() && !std::isspace(static_cast<unsigned char>(text[j])))
            ++j;
        if (j > i)
            w.emplace_back(text.substr(i, j - i));
        i = j;
    }
    if (w.empty())
    {
        c.s->answer_rows(nullptr, 0, nullptr, 0, "");
        return true;
    }
    const std::string cmd = upper(w[0]);
    const std::string what = w.size() > 1 ? upper(w[1]) : std::string();
    const std::string arg = w.size() > 1 ? w[1] : std::string();
    table t;
    std::string tag;
    const auto answer = [&](std::string_view tg) {
        const size_t cols = t.names.size();
        std::vector<std::string_view> cells(t.cells.begin(), t.cells.end());
        c.s->answer_rows(t.names.data(), cols, cells.data(), cols ? cells.size() / cols : 0, tg);
        return true;
    };
    const auto control = [&](std::string_view verb_word, std::string_view tg) {
        verb({std::string(verb_word), w.size() > 1 ? w[1] : std::string()});
        return answer(tg);
    };
    if (cmd == "PAUSE")
        return control("pause", "PAUSE");
    if (cmd == "RESUME")
        return control("resume", "RESUME");
    if (cmd == "RECONNECT")
        return control("reconnect", "RECONNECT");
    if (cmd == "KILL_CLIENT")
        return control("kill-client", "KILL_CLIENT");
    if (cmd == "KILL")
    {
        // KILL db: its clients and servers end at once, as PgBouncer's does.
        std::vector<client_link*> doomed;
        for (auto& [num, x] : m_clients)
            if (x.get() != &c && x->p && (arg.empty() || x->who.database == arg))
                doomed.push_back(x.get());
        for (client_link* x : doomed)
        {
            x->s->fail(failure::shutting_down, "killed by the administrator", true);
            close_client(*x);
        }
        return control("reconnect", "KILL");
    }
    if (cmd == "RELOAD")
    {
        refresh_files();
        return answer("RELOAD");
    }
    if (cmd != "SHOW")
    {
        c.s->fail(failure::not_supported, "the console takes SHOW, PAUSE, RESUME, RECONNECT, KILL, KILL_CLIENT and "
                                          "RELOAD", false);
        return true;
    }
    if (what == "POOLS")
    {
        t.names = {"database", "user", "cl_active", "cl_waiting", "cl_active_cancel_req", "cl_waiting_cancel_req",
                   "sv_active", "sv_active_cancel", "sv_being_canceled", "sv_idle", "sv_used", "sv_tested",
                   "sv_login", "maxwait", "maxwait_us", "pool_mode", "load_balance_hosts"};
        for (const auto& [k, p] : m_pools)
        {
            if (p->probe)
                continue;
            uint32_t active = 0, sv_active = 0, sv_login = 0;
            for (const auto& [num, x] : m_clients)
                if (x->p == p.get() && x->srv)
                    ++active;
            for (const auto& [ptr, s] : m_servers)
                if (s->p == p.get())
                {
                    sv_active += s->client != nullptr;
                    sv_login += s->st == server_link::state::connecting || s->st == server_link::state::signing_in;
                }
            uint64_t oldest = 0;
            const auto now = clock::now();
            for (client_link* x : p->waiters)
                oldest = std::max<uint64_t>(oldest, std::chrono::duration_cast<std::chrono::microseconds>(
                                                        now - x->wait_since).count());
            t.row({p->alias, p->user, n(active), n(p->waiters.size()), "0", "0", n(sv_active), "0", "0",
                   n(p->idle.size()), "0", "0", n(sv_login), n(oldest / 1000000), n(oldest % 1000000),
                   sql_instance::pool_name(static_cast<sql_instance::pool_mode>(p->mode)), ""});
        }
        return answer("SHOW");
    }
    if (what == "STATS" || what == "STATS_TOTALS" || what == "STATS_AVERAGES")
    {
        t.names = {"database", "total_server_assignment_count", "total_xact_count", "total_query_count",
                   "total_received", "total_sent", "total_xact_time", "total_query_time", "total_wait_time"};
        std::unordered_map<std::string, std::array<uint64_t, 5>> per_db;
        for (const auto& [k, p] : m_pools)
        {
            if (p->probe)
                continue;
            auto& d = per_db[p->alias];
            d[0] += p->waits + p->transactions;
            d[1] += p->transactions;
            d[2] += p->queries;
            d[4] += p->wait_us;
        }
        for (const auto& [db, d] : per_db)
            t.row({db, n(d[0]), n(d[1]), n(d[2]), "0", "0", "0", "0", n(d[4])});
        return answer("SHOW");
    }
    if (what == "CLIENTS" || what == "SERVERS")
    {
        t.names = {"type", "user", "database", "replication", "state", "addr", "port", "local_addr", "local_port",
                   "connect_time", "request_time", "wait", "wait_us", "close_needed", "ptr", "link", "remote_pid",
                   "tls", "application_name", "prepared_statements", "id"};
        if (what == "CLIENTS")
            for (const auto& [num, x] : m_clients)
                t.row({"C", x->who.user, x->who.database, x->who.replication ? "physical" : "none",
                       !x->signed_in_ok ? "login" : x->queued ? "waiting" : x->srv ? "active" : "idle",
                       x->net.empty() ? "unix" : x->net, "0", "", "0", "", "", "0", "0", "0", n(num),
                       x->srv ? n(x->srv->sid) : "", "0", x->is_tls() ? "TLSv1.3" : "", x->who.application, "0",
                       n(num)});
        else
            for (const auto& [ptr, s] : m_servers)
                t.row({"S", s->p ? s->p->user : "", s->p ? s->p->database : "", "none",
                       s->client ? "active" : s->st == server_link::state::idle ? "idle" : "used",
                       m_backends[s->backend].spec, "0", "", "0", "", "", "0", "0", "0", n(s->sid),
                       s->client ? n(s->client->number) : "", "0", "", "", "0", n(s->sid)});
        return answer("SHOW");
    }
    if (what == "DATABASES")
    {
        t.names = {"name", "host", "port", "database", "force_user", "pool_size", "min_pool_size", "reserve_pool_size",
                   "server_lifetime", "pool_mode", "load_balance_hosts", "max_connections", "current_connections",
                   "max_client_connections", "current_client_connections", "paused", "disabled"};
        for (const auto& [k, p] : m_pools)
            if (!p->probe)
                t.row({p->alias, m_backends.empty() ? "" : m_backends[m_primary].spec, "0", p->database, p->user,
                       n(p->budget), "0", "0", "3600", sql_instance::pool_name(static_cast<sql_instance::pool_mode>(p->mode)),
                       "", "0", n(p->open), "0", n(p->active_clients), paused(*p) ? "1" : "0", "0"});
        return answer("SHOW");
    }
    if (what == "LISTS")
    {
        t.names = {"list", "items"};
        uint64_t idle = 0, used = 0;
        for (const auto& [ptr, s] : m_servers)
            (s->client ? used : idle) += 1;
        t.row({"databases", n(m_pools.size())});
        t.row({"pools", n(m_pools.size())});
        t.row({"used_clients", n(m_clients.size())});
        t.row({"free_servers", n(idle)});
        t.row({"used_servers", n(used)});
        return answer("SHOW");
    }
    if (what == "VERSION")
    {
        t.names = {"version"};
        t.row({std::string("socketley sql ") + SOCKETLEY_VERSION});
        return answer("SHOW");
    }
    if (what == "CONFIG")
    {
        t.names = {"key", "value", "default", "changeable"};
        t.row({"pool_mode", sql_instance::pool_name(m_owner.get_pool()), "session", "no"});
        t.row({"default_pool_size", n(m_owner.get_pool_size()), "20", "no"});
        t.row({"query_timeout", n(m_owner.get_query_timeout()), "0", "no"});
        t.row({"max_client_conn", n(m_owner.get_max_connections()), "0", "no"});
        return answer("SHOW");
    }
    if (what == "STATEMENTS" || what == "SLOW")
    {
        if (what == "STATEMENTS")
        {
            t.names = {"fingerprint", "calls", "total_ms", "mean_us", "p99_us", "max_us", "rows", "errors", "statement"};
            for (const auto& [txt, f] : m_stmts.top(stmt_stats::order::time, 200))
            {
                char fp[17];
                std::snprintf(fp, sizeof fp, "%016llx", static_cast<unsigned long long>(f->fingerprint));
                t.row({fp, n(f->calls), n(f->total_us / 1000), n(f->calls ? f->total_us / f->calls : 0), n(f->p99_us()),
                       n(f->max_us), n(f->rows), n(f->errors), *txt});
            }
        }
        else
        {
            t.names = {"at", "took_ms", "rows", "user", "database", "application", "statement"};
            for (const slow_entry& e : m_stmts.slow_log())
                t.row({n(static_cast<uint64_t>(e.at_ms)), n(e.took_us / 1000), n(e.rows), e.user, e.database,
                       e.application, e.text});
        }
        return answer("SHOW");
    }
    if (what == "PINNED")
    {
        t.names = {"id", "user", "database", "reason"};
        for (const auto& [num, x] : m_clients)
            if (x->pinned)
                t.row({n(num), x->who.user, x->who.database, session_change_name(x->pin_reason)});
        return answer("SHOW");
    }
    if (what == "STATE")
    {
        t.names = {"key", "value"};
        t.row({"active", m_paused.empty() ? "yes" : "no"});
        t.row({"paused", m_paused.empty() ? "no" : "yes"});
        return answer("SHOW");
    }
    c.s->fail(failure::not_supported, "SHOW takes POOLS, STATS, CLIENTS, SERVERS, DATABASES, LISTS, VERSION, CONFIG, "
                                      "STATE, STATEMENTS, SLOW, PINNED", false);
    return true;
}

}   // namespace socketley::sql
