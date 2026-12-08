#include "metrics_sql.h"

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <chrono>
#include <cmath>
#include <optional>
#include <span>
#include <tuple>
#include <unordered_map>

namespace socketley::metrics
{

namespace
{
using clock = std::chrono::steady_clock;

// The families of a round in the order first met, each written once with its HELP and TYPE.
class exposition
{
public:
    void add(std::string_view name, std::string_view type, std::string_view help, const std::string& labels, double v)
    {
        auto it = m_f.find(std::string(name));
        if (it == m_f.end())
        {
            m_order.emplace_back(name);
            it = m_f.emplace(std::string(name), family{std::string(help), std::string(type), {}}).first;
        }
        it->second.samples.push_back({labels, v});
    }

    std::string text() const
    {
        std::string out;
        out.reserve(m_order.size() * 160);
        char num[64];
        for (const auto& name : m_order)
        {
            const family& f = m_f.at(name);
            out += "# HELP " + name + ' ';
            for (const char c : f.help)
                out += c == '\n' ? std::string("\\n") : c == '\\' ? std::string("\\\\") : std::string(1, c);
            out += "\n# TYPE " + name + ' ' + f.type + '\n';
            for (const auto& s : f.samples)
            {
                out += name;
                if (!s.labels.empty())
                    out += '{' + s.labels + '}';
                out += ' ';
                if (std::isnan(s.value))
                    out += "NaN";
                else if (std::isinf(s.value))
                    out += s.value > 0 ? "+Inf" : "-Inf";
                else
                {
                    const auto r = std::to_chars(num, num + sizeof num, s.value);
                    out.append(num, r.ptr);
                }
                out += '\n';
            }
        }
        return out;
    }

private:
    struct sample
    {
        std::string labels;
        double value;
    };
    struct family
    {
        std::string help, type;
        std::vector<sample> samples;
    };
    std::vector<std::string> m_order;
    std::unordered_map<std::string, family> m_f;
};

void put_label(std::string& out, std::string_view name, std::string_view value)
{
    if (!out.empty())
        out += ',';
    out += name;
    out += "=\"";
    for (const char c : value)
    {
        if (c == '\\' || c == '"')
            out += '\\';
        if (c == '\n')
        {
            out += "\\n";
            continue;
        }
        out += c;
    }
    out += '"';
}

// A name as the exporters write one: lower case, anything outside [a-z0-9_] an underscore.
std::string metric_name(std::string_view s)
{
    std::string out(s);
    for (char& c : out)
    {
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
        else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'))
            c = '_';
    }
    return out;
}

bool plain_number(std::string_view v, double& out)
{
    if (v.empty())
        return false;
    if (v.front() == '+')
        v.remove_prefix(1);
    const auto r = std::from_chars(v.data(), v.data() + v.size(), out);
    return r.ec == std::errc() && r.ptr == v.data() + v.size();
}

// A Postgres value of a numeric or boolean column.
bool pg_number(std::string_view v, double& out)
{
    if (v == "t" || v == "on" || v == "true")
        return out = 1, true;
    if (v == "f" || v == "off" || v == "false")
        return out = 0, true;
    return plain_number(v, out);
}

// A MySQL status or variable value as mysqld_exporter reads one, binary log names by their number.
bool my_number(std::string_view v, double& out)
{
    if (v == "Yes" || v == "ON" || v == "Primary")
        return out = 1, true;
    if (v == "No" || v == "OFF" || v == "Connecting" || v == "non-Primary" || v == "Disconnected")
        return out = 0, true;
    if (plain_number(v, out))
        return true;
    const size_t dot = v.rfind('.');
    return dot != std::string_view::npos && dot + 1 < v.size() && dot > 0 &&
           v.find_first_not_of("0123456789", dot + 1) == std::string_view::npos && plain_number(v.substr(dot + 1), out);
}

bool numeric_oid(uint32_t oid)
{
    switch (oid)
    {
    case 16: case 20: case 21: case 23: case 26: case 700: case 701: case 1700:
        return true;
    default:
        return false;
    }
}

// A query's answer kept whole until it ends.
struct table
{
    std::vector<std::string> cols;
    std::vector<uint32_t> oids;
    std::vector<std::vector<std::optional<std::string>>> rows;

    int col(std::string_view name) const
    {
        for (size_t i = 0; i < cols.size(); ++i)
            if (cols[i] == name)
                return static_cast<int>(i);
        return -1;
    }
    const std::optional<std::string>& at(const std::vector<std::optional<std::string>>& row, std::string_view name) const
    {
        static const std::optional<std::string> none;
        const int i = col(name);
        return i < 0 ? none : row[static_cast<size_t>(i)];
    }
};

struct metric_col
{
    std::string_view column;   // the column read
    std::string_view name;     // the metric written
    std::string_view type;
    std::string_view help;
    double scale{1};
    bool null_zero{false};     // a NULL written as 0, as the exporter does for that column
};

// Each row's `labels` as labels and each of `cols` present in the answer as its metric.
void emit(exposition& x, const table& t, std::initializer_list<std::string_view> labels,
          std::initializer_list<metric_col> cols, std::string_view extra_label = {}, std::string_view extra_value = {})
{
    for (const auto& row : t.rows)
    {
        std::string ls;
        for (const auto l : labels)
        {
            const auto& v = t.at(row, l);
            put_label(ls, l, v ? std::string_view(*v) : std::string_view());
        }
        if (!extra_label.empty())
            put_label(ls, extra_label, extra_value);
        for (const auto& m : cols)
        {
            const int i = t.col(m.column);
            if (i < 0)
                continue;
            const auto& v = row[static_cast<size_t>(i)];
            double d = 0;
            if (!v ? !m.null_zero : !pg_number(*v, d))
                continue;
            x.add(m.name, m.type, m.help, ls, d * m.scale);
        }
    }
}

// The rows of a query= line: numeric columns gauges named <query>_<column>, the others labels.
void emit_own(exposition& x, std::string_view query, const table& t, bool mysql)
{
    std::vector<size_t> nums, texts;
    for (size_t i = 0; i < t.cols.size(); ++i)
        (numeric_oid(t.oids[i]) ? nums : texts).push_back(i);
    for (const auto& row : t.rows)
    {
        std::string ls;
        for (const size_t i : texts)
            put_label(ls, metric_name(t.cols[i]), row[i] ? std::string_view(*row[i]) : std::string_view());
        for (const size_t i : nums)
        {
            double d = 0;
            if (row[i] && (mysql ? my_number(*row[i], d) : pg_number(*row[i], d)))
                x.add(metric_name(std::string(query) + "_" + t.cols[i]), "gauge",
                      "Column " + t.cols[i] + " of the query " + std::string(query) + ".", ls, d);
        }
    }
}

// ── postgres_exporter's collectors ──────────────────────────────────────────

constexpr std::string_view locks_sql =
    "SELECT pg_database.datname AS datname, tmp.mode AS mode, COALESCE(count, 0) AS count FROM (VALUES "
    "('accesssharelock'), ('rowsharelock'), ('rowexclusivelock'), ('shareupdateexclusivelock'), ('sharelock'), "
    "('sharerowexclusivelock'), ('exclusivelock'), ('accessexclusivelock'), ('sireadlock')) AS tmp(mode) "
    "CROSS JOIN pg_database LEFT JOIN (SELECT database, lower(mode) AS mode, count(*) AS count FROM pg_locks "
    "WHERE database IS NOT NULL GROUP BY database, lower(mode)) AS tmp2 ON tmp.mode = tmp2.mode AND "
    "pg_database.oid = tmp2.database ORDER BY 1";

constexpr std::string_view activity_sql =
    "SELECT pg_database.datname, tmp.state, tmp2.usename, tmp2.application_name, tmp2.backend_type, "
    "tmp2.wait_event_type, tmp2.wait_event, COALESCE(count, 0) AS count, COALESCE(max_tx_duration, 0) AS "
    "max_tx_duration FROM (VALUES ('active'), ('idle'), ('idle in transaction'), ('idle in transaction (aborted)'), "
    "('fastpath function call'), ('disabled')) AS tmp(state) CROSS JOIN pg_database LEFT JOIN (SELECT datname, state, "
    "usename, application_name, backend_type, wait_event_type, wait_event, count(*) AS count, "
    "MAX(EXTRACT(EPOCH FROM now() - xact_start))::float AS max_tx_duration FROM pg_stat_activity GROUP BY datname, "
    "state, usename, application_name, backend_type, wait_event_type, wait_event) AS tmp2 ON tmp.state = tmp2.state "
    "AND pg_database.datname = tmp2.datname";

constexpr std::string_view replication_sql =
    "SELECT CASE WHEN NOT pg_is_in_recovery() THEN 0 WHEN pg_last_wal_receive_lsn() = pg_last_wal_replay_lsn() "
    "THEN 0 ELSE GREATEST(0, EXTRACT(EPOCH FROM (now() - pg_last_xact_replay_timestamp()))) END AS lag, "
    "CASE WHEN pg_is_in_recovery() THEN 1 ELSE 0 END AS is_replica, "
    "GREATEST(0, EXTRACT(EPOCH FROM (now() - pg_last_xact_replay_timestamp()))) AS last_replay";

constexpr std::string_view slots_sql =
    "SELECT slot_name, slot_type, CASE WHEN pg_is_in_recovery() THEN pg_last_wal_receive_lsn() - '0/0' ELSE "
    "pg_current_wal_lsn() - '0/0' END AS current_wal_lsn, COALESCE(confirmed_flush_lsn, '0/0') - '0/0' AS "
    "confirmed_flush_lsn, active, safe_wal_size, wal_status FROM pg_replication_slots";

constexpr std::string_view stat_replication_sql =
    "SELECT application_name, client_addr::text AS client_addr, state, sync_state, "
    "(CASE pg_is_in_recovery() WHEN 't' THEN pg_wal_lsn_diff(pg_last_wal_receive_lsn(), pg_lsn('0/0'))::float ELSE "
    "pg_wal_lsn_diff(pg_current_wal_lsn(), pg_lsn('0/0'))::float END) AS pg_current_wal_lsn_bytes, "
    "(CASE pg_is_in_recovery() WHEN 't' THEN pg_wal_lsn_diff(pg_last_wal_receive_lsn(), replay_lsn)::float ELSE "
    "pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn)::float END) AS pg_wal_lsn_diff FROM pg_stat_replication";

constexpr std::string_view user_tables_sql =
    "SELECT current_database() AS datname, schemaname, relname, seq_scan, seq_tup_read, idx_scan, idx_tup_fetch, "
    "n_tup_ins, n_tup_upd, n_tup_del, n_tup_hot_upd, n_live_tup, n_dead_tup, n_mod_since_analyze, "
    "EXTRACT(EPOCH FROM COALESCE(last_vacuum, 'epoch')) AS last_vacuum, "
    "EXTRACT(EPOCH FROM COALESCE(last_autovacuum, 'epoch')) AS last_autovacuum, "
    "EXTRACT(EPOCH FROM COALESCE(last_analyze, 'epoch')) AS last_analyze, "
    "EXTRACT(EPOCH FROM COALESCE(last_autoanalyze, 'epoch')) AS last_autoanalyze, vacuum_count, autovacuum_count, "
    "analyze_count, autoanalyze_count, pg_indexes_size(relid) AS index_size, pg_table_size(relid) AS table_size "
    "FROM pg_stat_user_tables";

constexpr std::string_view statio_sql =
    "SELECT current_database() AS datname, schemaname, relname, heap_blks_read, heap_blks_hit, idx_blks_read, "
    "idx_blks_hit, toast_blks_read, toast_blks_hit, tidx_blks_read, tidx_blks_hit FROM pg_statio_user_tables";

constexpr std::string_view vacuum_sql =
    "SELECT d.datname, p.relid::regclass::text AS relname, p.heap_blks_total, p.heap_blks_scanned, "
    "p.heap_blks_vacuumed, p.index_vacuum_count FROM pg_stat_progress_vacuum p JOIN pg_database d ON d.oid = p.datid";

constexpr std::string_view settings_sql =
    "SELECT name, setting, COALESCE(unit, ''), short_desc, vartype FROM pg_settings WHERE vartype IN "
    "('bool', 'integer', 'real') AND name != 'sync_commit_cancel_wait'";

// A setting in seconds or bytes as postgres_exporter converts it; false for a unit it does not know.
bool setting_unit(std::string_view unit, std::string_view& suffix, double& factor)
{
    struct u
    {
        std::string_view unit, suffix;
        double factor;
    };
    static constexpr u units[] = {
        {"ms", "seconds", 1e-3}, {"s", "seconds", 1}, {"min", "seconds", 60}, {"h", "seconds", 3600},
        {"d", "seconds", 86400}, {"B", "bytes", 1}, {"kB", "bytes", 1024.0}, {"MB", "bytes", 1048576.0},
        {"GB", "bytes", 1073741824.0}, {"TB", "bytes", 1099511627776.0}, {"1kB", "bytes", 1024.0},
        {"2kB", "bytes", 2048.0}, {"4kB", "bytes", 4096.0}, {"8kB", "bytes", 8192.0}, {"16kB", "bytes", 16384.0},
        {"32kB", "bytes", 32768.0}, {"64kB", "bytes", 65536.0}, {"16MB", "bytes", 16777216.0},
        {"32MB", "bytes", 33554432.0}, {"64MB", "bytes", 67108864.0},
    };
    if (unit.empty())
    {
        suffix = {};
        factor = 1;
        return true;
    }
    for (const auto& x : units)
        if (x.unit == unit)
        {
            suffix = x.suffix;
            factor = x.factor;
            return true;
        }
    return false;
}

void pg_settings(exposition& x, const table& t)
{
    for (const auto& row : t.rows)
    {
        if (row.size() < 5 || !row[0] || !row[1])
            continue;
        std::string_view suffix;
        double factor = 1, v = 0;
        if (!setting_unit(row[2] ? std::string_view(*row[2]) : std::string_view(), suffix, factor) ||
            !pg_number(*row[1], v))
            continue;
        // -1 means off or unbounded and is kept as it is.
        if (v != -1)
            v *= factor;
        std::string name = "pg_settings_" + metric_name(*row[0]);
        std::string help = "Server Parameter: " + *row[0];
        if (!suffix.empty())
        {
            name += "_" + std::string(suffix);
            help += " [Units converted to " + std::string(suffix) + ".]";
        }
        x.add(name, "gauge", help, {}, v);
    }
}

// ── mysqld_exporter's collectors ────────────────────────────────────────────

void my_global_status(exposition& x, const table& t)
{
    for (const auto& row : t.rows)
    {
        if (row.size() < 2 || !row[0] || !row[1])
            continue;
        double v = 0;
        if (!my_number(*row[1], v))
            continue;
        const std::string key = metric_name(*row[0]);
        std::string ls;
        const auto split = [&](std::string_view prefix, std::string_view label) {
            if (!key.starts_with(prefix) || key.size() == prefix.size())
                return false;
            put_label(ls, label, std::string_view(key).substr(prefix.size()));
            return true;
        };
        if (split("com_", "command"))
            x.add("mysql_global_status_commands_total", "counter", "Total number of executed MySQL commands.", ls, v);
        else if (split("handler_", "handler"))
            x.add("mysql_global_status_handlers_total", "counter", "Total number of executed MySQL handlers.", ls, v);
        else if (split("connection_errors_", "error"))
            x.add("mysql_global_status_connection_errors_total", "counter", "Total number of MySQL connection errors.",
                  ls, v);
        else if (key.starts_with("innodb_buffer_pool_pages_"))
        {
            const std::string_view what = std::string_view(key).substr(25);
            if (what == "data" || what == "free" || what == "misc" || what == "old")
            {
                put_label(ls, "state", what);
                x.add("mysql_global_status_buffer_pool_pages", "gauge", "Innodb buffer pool pages by state.", ls, v);
            }
            else if (what == "dirty")
                x.add("mysql_global_status_buffer_pool_dirty_pages", "gauge", "Innodb buffer pool dirty pages.", ls, v);
            else if (what != "total")
            {
                put_label(ls, "operation", what);
                x.add("mysql_global_status_buffer_pool_page_changes_total", "counter",
                      "Innodb buffer pool page state changes.", ls, v);
            }
        }
        else if (split("innodb_rows_", "operation"))
            x.add("mysql_global_status_innodb_row_ops_total", "counter",
                  "Total number of MySQL InnoDB row operations.", ls, v);
        else if (split("performance_schema_", "instrumentation"))
            x.add("mysql_global_status_performance_schema_lost_total", "counter",
                  "Total number of MySQL instrumentations that could not be loaded or created due to memory "
                  "constraints.", ls, v);
        else
            x.add("mysql_global_status_" + key, "untyped", "Generic metric from SHOW GLOBAL STATUS.", {}, v);
    }
}

void my_global_variables(exposition& x, const table& t)
{
    std::string version, comment, innodb, isolation;
    for (const auto& row : t.rows)
    {
        if (row.size() < 2 || !row[0] || !row[1])
            continue;
        const std::string key = metric_name(*row[0]);
        if (key == "version")
            version = *row[1];
        else if (key == "version_comment")
            comment = *row[1];
        else if (key == "innodb_version")
            innodb = *row[1];
        else if (key == "transaction_isolation" || (key == "tx_isolation" && isolation.empty()))
            isolation = *row[1];
        double v = 0;
        if (my_number(*row[1], v))
            x.add("mysql_global_variables_" + key, "gauge", "Generic gauge metric from SHOW GLOBAL VARIABLES.", {}, v);
    }
    std::string ls;
    put_label(ls, "innodb_version", innodb);
    put_label(ls, "version", version);
    put_label(ls, "version_comment", comment);
    x.add("mysql_version_info", "gauge", "MySQL version and distribution.", ls, 1);
    if (!isolation.empty())
    {
        std::string il;
        put_label(il, "level", isolation);
        x.add("mysql_transaction_isolation", "gauge", "MySQL transaction isolation.", il, 1);
    }
}

void my_slave_status(exposition& x, const table& t)
{
    const auto first = [&](const auto& row, std::initializer_list<std::string_view> names) {
        for (const auto n : names)
            if (const auto& v = t.at(row, n))
                return std::string_view(*v);
        return std::string_view();
    };
    for (const auto& row : t.rows)
    {
        std::string ls;
        put_label(ls, "channel_name", first(row, {"Channel_Name", "Channel_name"}));
        put_label(ls, "connection_name", first(row, {"Connection_name"}));
        put_label(ls, "master_host", first(row, {"Master_Host", "Source_Host"}));
        put_label(ls, "master_uuid", first(row, {"Master_UUID", "Source_UUID"}));
        for (size_t i = 0; i < t.cols.size(); ++i)
        {
            double v = 0;
            if (row[i] && my_number(*row[i], v))
                x.add("mysql_slave_status_" + metric_name(t.cols[i]), "untyped", "Generic metric from SHOW SLAVE STATUS.",
                      ls, v);
        }
    }
}

bool connection_lost(const sql::result& r)
{
    return r.sqlstate.starts_with("08") || r.sqlstate.starts_with("28") || r.sqlstate == "57014" ||
           r.sqlstate == "3D000";
}

}   // namespace

// ── a round ─────────────────────────────────────────────────────────────────

struct db_scrape::round
{
    db_done done;
    bool over{false};
    size_t pending{0};
    exposition x;
    bool answered{false};
    std::string why;
    clock::time_point began{clock::now()}, last{began};
    // Each collector's name, how long it took and whether it answered.
    std::vector<std::tuple<std::string, double, bool>> collectors;
};

void db_scrape::run(uint32_t timeout_ms, db_done done)
{
    end_round();
    if (!m_client || m_drop || !m_client->connected())
    {
        m_client = std::make_unique<sql::sql_client>(m_loop, m_t.server);
        m_drop = false;
    }
    ++m_rounds;
    auto r = std::make_shared<round>();
    r->done = std::move(done);
    m_round = r;
    const bool mysql = m_t.server.p == sql::proto::mysql;
    sql::sql_client* c = m_client.get();
    const uint64_t rounds = m_rounds;
    const std::string address = m_t.address;

    // Written once every query has ended: the server's up, each collector's time and success, the round's own.
    const auto finish = [this, r, mysql, rounds] {
        if (r->over)
            return;
        r->over = true;
        bool failed = !r->answered;
        const double total = std::chrono::duration<double>(clock::now() - r->began).count();
        exposition& x = r->x;
        for (const auto& [name, secs, ok] : r->collectors)
        {
            failed |= !ok;
            std::string ls;
            if (mysql)
            {
                put_label(ls, "collector", "collect." + name);
                x.add("mysql_exporter_collector_duration_seconds", "gauge",
                      "Collector time duration.", ls, secs);
            }
            else
            {
                put_label(ls, "collector", name);
                x.add("pg_scrape_collector_duration_seconds", "gauge", "postgres_exporter: Duration of a collector scrape.",
                      ls, secs);
                x.add("pg_scrape_collector_success", "gauge", "postgres_exporter: Whether a collector succeeded.", ls,
                      ok ? 1 : 0);
            }
        }
        const std::string_view sys = mysql ? "MySQL" : "PostgreSQL";
        const std::string pre = mysql ? "mysql_exporter_" : "pg_exporter_";
        if (!mysql)
            x.add(pre + "last_scrape_duration_seconds", "gauge", "Duration of the last scrape of metrics from PostgreSQL.",
                  {}, total);
        x.add(pre + "last_scrape_error", "gauge",
              "Whether the last scrape of metrics from " + std::string(sys) +
                  " resulted in an error (1 for error, 0 for success).", {}, failed ? 1 : 0);
        x.add(pre + "scrapes_total", "counter", "Total number of times " + std::string(sys) + " was scraped for metrics.",
              {}, static_cast<double>(rounds));
        if (mysql)
            x.add("mysql_up", "gauge", "Whether the MySQL server is up.", {}, r->answered ? 1 : 0);
        else
            x.add("pg_up", "gauge",
                  "Whether the last scrape of metrics from PostgreSQL was able to connect to the server (1 for yes, 0 "
                  "for no).", {}, r->answered ? 1 : 0);
        // Dropped at the next round, never inside the client's own call.
        if (!r->why.empty())
            m_drop = true;
        db_done d = std::move(r->done);
        if (m_round == r)
            m_round.reset();
        d(x.text(), r->answered ? std::string() : r->why);
    };

    using handler = std::function<void(round&, const table&)>;
    // One query; `collector` empty for the series the exporter writes outside its collectors.
    const auto step = [r, c, timeout_ms, finish](std::string collector, std::string sql, handler h) {
        auto t = std::make_shared<table>();
        ++r->pending;
        c->query(
            sql, {},
            [t](std::span<const sql::column_desc> cols) {
                t->cols.clear();
                t->oids.clear();
                for (const auto& d : cols)
                {
                    t->cols.emplace_back(d.name);
                    t->oids.push_back(d.type_oid);
                }
            },
            [t](const sql::row_view& row) {
                auto& out = t->rows.emplace_back(row.count);
                for (size_t i = 0; i < row.count; ++i)
                    if (!row.nulls[i])
                        out[i].emplace(row.values[i]);
            },
            [r, t, collector = std::move(collector), h = std::move(h), finish](const sql::result& res) {
                if (r->over)
                    return;
                const auto now = clock::now();
                if (res.ok)
                {
                    r->answered = true;
                    h(*r, *t);
                }
                else if (connection_lost(res) && r->why.empty())
                    r->why = res.message.empty() ? res.sqlstate : res.message;
                if (!collector.empty())
                    r->collectors.emplace_back(collector, std::chrono::duration<double>(now - r->last).count(), res.ok);
                r->last = now;
                if (--r->pending == 0)
                    finish();
            },
            timeout_ms);
    };

    if (!mysql)
    {
        step("", "SELECT version(), current_setting('server_version')", [address](round& rd, const table& t) {
            if (t.rows.empty() || !t.rows[0][0] || !t.rows[0][1])
                return;
            // server_version 18.1 (Ubuntu ...) as postgres_exporter's semver: 18.1.0.
            std::string sv = *t.rows[0][1];
            sv = sv.substr(0, sv.find(' '));
            if (std::count(sv.begin(), sv.end(), '.') == 1)
                sv += ".0";
            std::string ls;
            put_label(ls, "server", address);
            put_label(ls, "short_version", sv);
            put_label(ls, "version", *t.rows[0][0]);
            rd.x.add("pg_static", "untyped", "Version string as reported by postgres", ls, 1);
        });
        step("database",
             "SELECT datname, datconnlimit, CASE WHEN has_database_privilege(datname, 'CONNECT') THEN "
             "pg_database_size(datname) END AS size FROM pg_database",
             [](round& rd, const table& t) {
                 emit(rd.x, t, {"datname"},
                      {{"datconnlimit", "pg_database_connection_limit", "gauge", "Connection limit set for the database"},
                       {"size", "pg_database_size_bytes", "gauge", "Disk space used by the database"}});
             });
        step("locks", std::string(locks_sql), [](round& rd, const table& t) {
            emit(rd.x, t, {"datname", "mode"}, {{"count", "pg_locks_count", "gauge", "Number of locks"}});
        });
        step("replication", std::string(replication_sql), [](round& rd, const table& t) {
            emit(rd.x, t, {},
                 {{"lag", "pg_replication_lag_seconds", "gauge", "Replication lag behind master in seconds", 1, true},
                  {"is_replica", "pg_replication_is_replica", "gauge", "Indicates if the server is a replica"},
                  {"last_replay", "pg_replication_last_replay_seconds", "gauge", "Age of last replay in seconds", 1,
                   true}});
        });
        step("replication_slots", std::string(slots_sql), [](round& rd, const table& t) {
            emit(rd.x, t, {"slot_name", "slot_type"},
                 {{"current_wal_lsn", "pg_replication_slot_slot_current_wal_lsn", "gauge", "current wal lsn value"},
                  {"confirmed_flush_lsn", "pg_replication_slot_slot_confirmed_flush_lsn", "gauge",
                   "last lsn confirmed flushed to the replication slot"},
                  {"active", "pg_replication_slot_slot_is_active", "gauge", "whether the replication slot is active"},
                  {"safe_wal_size", "pg_replication_slot_safe_wal_size_bytes", "gauge",
                   "number of bytes that can be written to WAL such that this slot is not in danger of getting in "
                   "state lost"}});
            for (const auto& row : t.rows)
            {
                std::string ls;
                for (const auto l : {"slot_name", "slot_type", "wal_status"})
                    if (const auto& v = t.at(row, l))
                        put_label(ls, l, *v);
                rd.x.add("pg_replication_slot_wal_status", "gauge",
                         "availability of WAL files claimed by this slot", ls, 1);
            }
        });
        step("roles", "SELECT rolname, rolconnlimit FROM pg_roles", [](round& rd, const table& t) {
            emit(rd.x, t, {"rolname"},
                 {{"rolconnlimit", "pg_roles_connection_limit", "gauge", "Connection limit set for the role"}});
        });
        step("settings", std::string(settings_sql), [](round& rd, const table& t) { pg_settings(rd.x, t); });
        step("stat_activity", std::string(activity_sql), [](round& rd, const table& t) {
            emit(rd.x, t, {"application_name", "backend_type", "datname", "state", "usename", "wait_event",
                           "wait_event_type"},
                 {{"count", "pg_stat_activity_count", "gauge", "number of connections in this state"},
                  {"max_tx_duration", "pg_stat_activity_max_tx_duration", "gauge",
                   "max duration in seconds any active transaction has been running"}});
        });
        step("stat_archiver",
             "SELECT archived_count, failed_count, EXTRACT(EPOCH FROM now() - last_archived_time) AS last_archive_age "
             "FROM pg_stat_archiver",
             [](round& rd, const table& t) {
                 emit(rd.x, t, {},
                      {{"archived_count", "pg_stat_archiver_archived_count", "counter",
                        "Number of WAL files that have been successfully archived"},
                       {"failed_count", "pg_stat_archiver_failed_count", "counter",
                        "Number of failed attempts for archiving WAL files"},
                       {"last_archive_age", "pg_stat_archiver_last_archive_age", "gauge",
                        "Time in seconds since last WAL segment was successfully archived"}});
             });
        step("stat_bgwriter", "SELECT *, EXTRACT(EPOCH FROM stats_reset) AS stats_reset_epoch FROM pg_stat_bgwriter",
             [](round& rd, const table& t) {
                 emit(rd.x, t, {},
                      {{"checkpoints_timed", "pg_stat_bgwriter_checkpoints_timed_total", "counter",
                        "Number of scheduled checkpoints that have been performed"},
                       {"checkpoints_req", "pg_stat_bgwriter_checkpoints_req_total", "counter",
                        "Number of requested checkpoints that have been performed"},
                       {"checkpoint_write_time", "pg_stat_bgwriter_checkpoint_write_time_total", "counter",
                        "Total amount of time that has been spent in the portion of checkpoint processing where files "
                        "are written to disk, in milliseconds"},
                       {"checkpoint_sync_time", "pg_stat_bgwriter_checkpoint_sync_time_total", "counter",
                        "Total amount of time that has been spent in the portion of checkpoint processing where files "
                        "are synchronized to disk, in milliseconds"},
                       {"buffers_checkpoint", "pg_stat_bgwriter_buffers_checkpoint_total", "counter",
                        "Number of buffers written during checkpoints"},
                       {"buffers_clean", "pg_stat_bgwriter_buffers_clean_total", "counter",
                        "Number of buffers written by the background writer"},
                       {"maxwritten_clean", "pg_stat_bgwriter_maxwritten_clean_total", "counter",
                        "Number of times the background writer stopped a cleaning scan because it had written too "
                        "many buffers"},
                       {"buffers_backend", "pg_stat_bgwriter_buffers_backend_total", "counter",
                        "Number of buffers written directly by a backend"},
                       {"buffers_backend_fsync", "pg_stat_bgwriter_buffers_backend_fsync_total", "counter",
                        "Number of times a backend had to execute its own fsync call (normally the background writer "
                        "handles those even when the backend does its own write)"},
                       {"buffers_alloc", "pg_stat_bgwriter_buffers_alloc_total", "counter", "Number of buffers allocated"},
                       {"stats_reset_epoch", "pg_stat_bgwriter_stats_reset_total", "counter",
                        "Time at which these statistics were last reset", 1, true}});
             });
        step("stat_database",
             "SELECT *, EXTRACT(EPOCH FROM stats_reset) AS stats_reset_epoch FROM pg_stat_database WHERE datname IS "
             "NOT NULL",
             [](round& rd, const table& t) {
                 emit(rd.x, t, {"datid", "datname"},
                      {{"numbackends", "pg_stat_database_numbackends", "gauge",
                        "Number of backends currently connected to this database. This is the only column in this "
                        "view that returns a value reflecting current state; all other columns return the accumulated "
                        "values since the last reset."},
                       {"xact_commit", "pg_stat_database_xact_commit", "counter",
                        "Number of transactions in this database that have been committed"},
                       {"xact_rollback", "pg_stat_database_xact_rollback", "counter",
                        "Number of transactions in this database that have been rolled back"},
                       {"blks_read", "pg_stat_database_blks_read", "counter", "Number of disk blocks read in this database"},
                       {"blks_hit", "pg_stat_database_blks_hit", "counter",
                        "Number of times disk blocks were found already in the buffer cache, so that a read was not "
                        "necessary (this only includes hits in the PostgreSQL buffer cache, not the operating "
                        "system's file system cache)"},
                       {"tup_returned", "pg_stat_database_tup_returned", "counter",
                        "Number of rows returned by queries in this database"},
                       {"tup_fetched", "pg_stat_database_tup_fetched", "counter",
                        "Number of rows fetched by queries in this database"},
                       {"tup_inserted", "pg_stat_database_tup_inserted", "counter",
                        "Number of rows inserted by queries in this database"},
                       {"tup_updated", "pg_stat_database_tup_updated", "counter",
                        "Number of rows updated by queries in this database"},
                       {"tup_deleted", "pg_stat_database_tup_deleted", "counter",
                        "Number of rows deleted by queries in this database"},
                       {"conflicts", "pg_stat_database_conflicts", "counter",
                        "Number of queries canceled due to conflicts with recovery in this database. (Conflicts occur "
                        "only on standby servers; see pg_stat_database_conflicts for details.)"},
                       {"temp_files", "pg_stat_database_temp_files", "counter",
                        "Number of temporary files created by queries in this database. All temporary files are "
                        "counted, regardless of why the temporary file was created (e.g., sorting or hashing), and "
                        "regardless of the log_temp_files setting."},
                       {"temp_bytes", "pg_stat_database_temp_bytes", "counter",
                        "Total amount of data written to temporary files by queries in this database. All temporary "
                        "files are counted, regardless of why the temporary file was created, and regardless of the "
                        "log_temp_files setting."},
                       {"deadlocks", "pg_stat_database_deadlocks", "counter",
                        "Number of deadlocks detected in this database"},
                       {"blk_read_time", "pg_stat_database_blk_read_time", "counter",
                        "Time spent reading data file blocks by backends in this database, in milliseconds"},
                       {"blk_write_time", "pg_stat_database_blk_write_time", "counter",
                        "Time spent writing data file blocks by backends in this database, in milliseconds"},
                       {"stats_reset_epoch", "pg_stat_database_stats_reset", "counter",
                        "Time at which these statistics were last reset", 1, true},
                       {"active_time", "pg_stat_database_active_time_seconds_total", "counter",
                        "Time spent executing SQL statements in this database, in seconds", 1e-3}});
             });
        step("", "SELECT * FROM pg_stat_database_conflicts WHERE datname IS NOT NULL",
             [address](round& rd, const table& t) {
                 static constexpr std::pair<std::string_view, std::string_view> known[] = {
                     {"confl_tablespace", "Number of queries in this database that have been canceled due to dropped tablespaces"},
                     {"confl_lock", "Number of queries in this database that have been canceled due to lock timeouts"},
                     {"confl_snapshot", "Number of queries in this database that have been canceled due to old snapshots"},
                     {"confl_bufferpin", "Number of queries in this database that have been canceled due to pinned buffers"},
                     {"confl_deadlock", "Number of queries in this database that have been canceled due to deadlocks"},
                 };
                 for (const auto& row : t.rows)
                 {
                     std::string ls;
                     put_label(ls, "datid", t.at(row, "datid").value_or(""));
                     put_label(ls, "datname", t.at(row, "datname").value_or(""));
                     put_label(ls, "server", address);
                     for (size_t i = 0; i < t.cols.size(); ++i)
                     {
                         double v = 0;
                         if (!t.cols[i].starts_with("confl_") || !row[i] || !pg_number(*row[i], v))
                             continue;
                         std::string_view help = "Unknown metric from pg_stat_database_conflicts", type = "untyped";
                         for (const auto& [col, h] : known)
                             if (col == t.cols[i])
                             {
                                 help = h;
                                 type = "counter";
                             }
                         rd.x.add("pg_stat_database_conflicts_" + t.cols[i], type, help, ls, v);
                     }
                 }
             });
        step("stat_progress_vacuum", std::string(vacuum_sql), [](round& rd, const table& t) {
            emit(rd.x, t, {"datname", "relname"},
                 {{"heap_blks_total", "pg_stat_progress_vacuum_heap_blks", "gauge", "Total number of heap blocks in the table."},
                  {"heap_blks_scanned", "pg_stat_progress_vacuum_heap_blks_scanned", "gauge",
                   "Number of heap blocks scanned."},
                  {"heap_blks_vacuumed", "pg_stat_progress_vacuum_heap_blks_vacuumed", "gauge",
                   "Number of heap blocks vacuumed."},
                  {"index_vacuum_count", "pg_stat_progress_vacuum_index_vacuums", "gauge",
                   "Number of completed index vacuum cycles."}});
        });
        step("stat_replication", std::string(stat_replication_sql), [address](round& rd, const table& t) {
            emit(rd.x, t, {"application_name", "client_addr", "state", "sync_state"},
                 {{"pg_current_wal_lsn_bytes", "pg_stat_replication_pg_current_wal_lsn_bytes", "gauge",
                   "WAL position in bytes"},
                  {"pg_wal_lsn_diff", "pg_stat_replication_pg_wal_lsn_diff", "gauge",
                   "Lag in bytes between master and slave"}},
                 "server", address);
        });
        step("stat_user_tables", std::string(user_tables_sql), [](round& rd, const table& t) {
            emit(rd.x, t, {"datname", "schemaname", "relname"},
                 {{"seq_scan", "pg_stat_user_tables_seq_scan", "counter", "Number of sequential scans initiated on this table"},
                  {"seq_tup_read", "pg_stat_user_tables_seq_tup_read", "counter",
                   "Number of live rows fetched by sequential scans"},
                  {"idx_scan", "pg_stat_user_tables_idx_scan", "counter", "Number of index scans initiated on this table"},
                  {"idx_tup_fetch", "pg_stat_user_tables_idx_tup_fetch", "counter",
                   "Number of live rows fetched by index scans"},
                  {"n_tup_ins", "pg_stat_user_tables_n_tup_ins", "counter", "Number of rows inserted"},
                  {"n_tup_upd", "pg_stat_user_tables_n_tup_upd", "counter", "Number of rows updated"},
                  {"n_tup_del", "pg_stat_user_tables_n_tup_del", "counter", "Number of rows deleted"},
                  {"n_tup_hot_upd", "pg_stat_user_tables_n_tup_hot_upd", "counter",
                   "Number of rows HOT updated (i.e., with no separate index update required)"},
                  {"n_live_tup", "pg_stat_user_tables_n_live_tup", "gauge", "Estimated number of live rows"},
                  {"n_dead_tup", "pg_stat_user_tables_n_dead_tup", "gauge", "Estimated number of dead rows"},
                  {"n_mod_since_analyze", "pg_stat_user_tables_n_mod_since_analyze", "gauge",
                   "Estimated number of rows changed since last analyze"},
                  {"last_vacuum", "pg_stat_user_tables_last_vacuum", "gauge",
                   "Last time at which this table was manually vacuumed (not counting VACUUM FULL)"},
                  {"last_autovacuum", "pg_stat_user_tables_last_autovacuum", "gauge",
                   "Last time at which this table was vacuumed by the autovacuum daemon"},
                  {"last_analyze", "pg_stat_user_tables_last_analyze", "gauge",
                   "Last time at which this table was manually analyzed"},
                  {"last_autoanalyze", "pg_stat_user_tables_last_autoanalyze", "gauge",
                   "Last time at which this table was analyzed by the autovacuum daemon"},
                  {"vacuum_count", "pg_stat_user_tables_vacuum_count", "counter",
                   "Number of times this table has been manually vacuumed (not counting VACUUM FULL)"},
                  {"autovacuum_count", "pg_stat_user_tables_autovacuum_count", "counter",
                   "Number of times this table has been vacuumed by the autovacuum daemon"},
                  {"analyze_count", "pg_stat_user_tables_analyze_count", "counter",
                   "Number of times this table has been manually analyzed"},
                  {"autoanalyze_count", "pg_stat_user_tables_autoanalyze_count", "counter",
                   "Number of times this table has been analyzed by the autovacuum daemon"},
                  {"index_size", "pg_stat_user_tables_index_size_bytes", "gauge", "Total disk space used by this index, in bytes"},
                  {"table_size", "pg_stat_user_tables_table_size_bytes", "gauge", "Total disk space used by this table, in bytes"}});
        });
        step("statio_user_tables", std::string(statio_sql), [](round& rd, const table& t) {
            emit(rd.x, t, {"datname", "schemaname", "relname"},
                 {{"heap_blks_read", "pg_statio_user_tables_heap_blocks_read", "counter",
                   "Number of disk blocks read from this table"},
                  {"heap_blks_hit", "pg_statio_user_tables_heap_blocks_hit", "counter",
                   "Number of buffer hits in this table"},
                  {"idx_blks_read", "pg_statio_user_tables_idx_blocks_read", "counter",
                   "Number of disk blocks read from all indexes on this table"},
                  {"idx_blks_hit", "pg_statio_user_tables_idx_blocks_hit", "counter",
                   "Number of buffer hits in all indexes on this table"},
                  {"toast_blks_read", "pg_statio_user_tables_toast_blocks_read", "counter",
                   "Number of disk blocks read from this table's TOAST table (if any)"},
                  {"toast_blks_hit", "pg_statio_user_tables_toast_blocks_hit", "counter",
                   "Number of buffer hits in this table's TOAST table (if any)"},
                  {"tidx_blks_read", "pg_statio_user_tables_tidx_blocks_read", "counter",
                   "Number of disk blocks read from this table's TOAST table indexes (if any)"},
                  {"tidx_blks_hit", "pg_statio_user_tables_tidx_blocks_hit", "counter",
                   "Number of buffer hits in this table's TOAST table indexes (if any)"}});
        });
        step("wal",
             "SELECT COUNT(*) AS segments, COALESCE(SUM(size), 0) AS size FROM pg_ls_waldir() WHERE name ~ "
             "'^[0-9A-F]{24}$'",
             [](round& rd, const table& t) {
                 emit(rd.x, t, {},
                      {{"segments", "pg_wal_segments", "gauge", "Number of WAL segments"},
                       {"size", "pg_wal_size_bytes", "gauge", "Total size of WAL segments"}});
             });
    }
    else
    {
        step("global_status", "SHOW GLOBAL STATUS", [](round& rd, const table& t) { my_global_status(rd.x, t); });
        step("global_variables", "SHOW GLOBAL VARIABLES",
             [](round& rd, const table& t) { my_global_variables(rd.x, t); });
        // MariaDB names every connection's status; MySQL from 8.0.22 says SHOW REPLICA STATUS, 8.4 knows only that.
        const std::string_view sv = c->server_param("server_version");
        unsigned major = 0, minor = 0, patch = 0;
        std::sscanf(std::string(sv).c_str(), "%u.%u.%u", &major, &minor, &patch);
        const bool replica = major > 8 || (major == 8 && (minor > 0 || patch >= 22));
        const char* status = sv.find("MariaDB") != std::string_view::npos ? "SHOW ALL SLAVES STATUS"
                             : replica || sv.empty()                       ? "SHOW REPLICA STATUS"
                                                                           : "SHOW SLAVE STATUS";
        step("slave_status", status,
             [](round& rd, const table& t) { my_slave_status(rd.x, t); });
        step("info_schema.innodb_cmp",
             "SELECT page_size, compress_ops, compress_ops_ok, compress_time, uncompress_ops, uncompress_time FROM "
             "information_schema.innodb_cmp",
             [](round& rd, const table& t) {
                 emit(rd.x, t, {"page_size"},
                      {{"compress_ops", "mysql_info_schema_innodb_cmp_compress_ops_total", "counter",
                        "Number of times a B-tree page of the size PAGE_SIZE has been compressed."},
                       {"compress_ops_ok", "mysql_info_schema_innodb_cmp_compress_ops_ok_total", "counter",
                        "Number of times a B-tree page of the size PAGE_SIZE has been successfully compressed."},
                       {"compress_time", "mysql_info_schema_innodb_cmp_compress_time_seconds_total", "counter",
                        "Total time in seconds spent in attempts to compress B-tree pages."},
                       {"uncompress_ops", "mysql_info_schema_innodb_cmp_uncompress_ops_total", "counter",
                        "Number of times a B-tree page of the size PAGE_SIZE has been uncompressed."},
                       {"uncompress_time", "mysql_info_schema_innodb_cmp_uncompress_time_seconds_total", "counter",
                        "Total time in seconds spent in uncompressing B-tree pages."}});
             });
        step("info_schema.innodb_cmpmem",
             "SELECT page_size, buffer_pool_instance AS buffer_pool, pages_used, pages_free, relocation_ops, "
             "relocation_time FROM information_schema.innodb_cmpmem",
             [](round& rd, const table& t) {
                 emit(rd.x, t, {"page_size", "buffer_pool"},
                      {{"pages_used", "mysql_info_schema_innodb_cmpmem_pages_used_total", "counter",
                        "Number of blocks of the size PAGE_SIZE that are currently in use."},
                       {"pages_free", "mysql_info_schema_innodb_cmpmem_pages_free_total", "counter",
                        "Number of blocks of the size PAGE_SIZE that are currently available for allocation."},
                       {"relocation_ops", "mysql_info_schema_innodb_cmpmem_relocation_ops_total", "counter",
                        "Number of times a block of the size PAGE_SIZE has been relocated."},
                       {"relocation_time", "mysql_info_schema_innodb_cmpmem_relocation_time_seconds_total", "counter",
                        "Total time in seconds spent in relocating blocks.", 1e-6}});
             });
    }
    for (const auto& [name, sql] : m_t.queries)
        step("", sql, [name, mysql](round& rd, const table& t) { emit_own(rd.x, name, t, mysql); });
}

db_scrape::db_scrape(event_loop& loop, db_target t) : m_loop(loop), m_t(std::move(t)) {}

db_scrape::~db_scrape()
{
    stop();
}

void db_scrape::stop()
{
    end_round();
    // The run is freed only after the connection, so the worker never ends with its reads still in the ring.
    if (m_client)
    {
        m_ending = m_client->lifetime();
        m_client.reset();
    }
}

void db_scrape::end_round()
{
    if (m_round)
    {
        m_round->over = true;
        m_round.reset();
        // Answers still owed to the round end the connection: the next round starts on a fresh one.
        m_drop = true;
    }
}

// ── the line ────────────────────────────────────────────────────────────────

bool parse_db_url(std::string_view url, db_target& out, std::string& why)
{
    out = db_target{};
    std::string_view rest;
    if (url.starts_with("postgres://") || url.starts_with("postgresql://"))
    {
        out.server.p = sql::proto::postgres;
        out.server.port = 5432;
        rest = url.substr(url.find("//") + 2);
    }
    else if (url.starts_with("mysql://"))
    {
        out.server.p = sql::proto::mysql;
        out.server.port = 3306;
        rest = url.substr(8);
    }
    else
        return why = "a database is postgres://... or mysql://...", false;
    std::string_view query;
    if (const size_t q = rest.find('?'); q != std::string_view::npos)
    {
        query = rest.substr(q + 1);
        rest = rest.substr(0, q);
    }
    if (const size_t slash = rest.find('/'); slash != std::string_view::npos)
    {
        out.server.db.assign(rest.substr(slash + 1));
        rest = rest.substr(0, slash);
    }
    const size_t at = rest.rfind('@');
    if (at == std::string_view::npos || at == 0)
        return why = "a database url names its user: postgres://user@host", false;
    const std::string_view user = rest.substr(0, at);
    if (user.find(':') != std::string_view::npos)
        return why = "the password goes in credentials=<file>, not in the url", false;
    out.server.user.assign(user);
    std::string_view host = rest.substr(at + 1);
    // [v6]:port, host:port or host
    if (host.starts_with('['))
    {
        const size_t close = host.find(']');
        if (close == std::string_view::npos)
            return why = "an IPv6 address is written [address]", false;
        out.server.host_or_path.assign(host.substr(1, close - 1));
        host = host.substr(close + 1);
        if (!host.empty() && host[0] != ':')
            return why = "a port follows ]:", false;
        if (!host.empty())
            host = host.substr(1);
        else
            host = {};
        if (!host.empty())
        {
            uint32_t p = 0;
            if (std::from_chars(host.data(), host.data() + host.size(), p).ptr != host.data() + host.size() || !p ||
                p > 65535)
                return why = "the port is a number from 1 to 65535", false;
            out.server.port = static_cast<uint16_t>(p);
        }
    }
    else
    {
        const size_t colon = host.rfind(':');
        if (colon != std::string_view::npos)
        {
            uint32_t p = 0;
            const std::string_view ps = host.substr(colon + 1);
            if (std::from_chars(ps.data(), ps.data() + ps.size(), p).ptr != ps.data() + ps.size() || !p || p > 65535)
                return why = "the port is a number from 1 to 65535", false;
            out.server.port = static_cast<uint16_t>(p);
            host = host.substr(0, colon);
        }
        out.server.host_or_path.assign(host);
    }
    out.server.tls = sql::tls_mode::prefer;
    while (!query.empty())
    {
        const size_t amp = query.find('&');
        const std::string_view kv = query.substr(0, amp);
        query = amp == std::string_view::npos ? std::string_view() : query.substr(amp + 1);
        const size_t eq = kv.find('=');
        const std::string_view k = kv.substr(0, eq), v = eq == std::string_view::npos ? std::string_view() : kv.substr(eq + 1);
        if (k == "sslmode")
        {
            if (v == "disable")
                out.server.tls = sql::tls_mode::off;
            else if (v == "prefer" || v == "allow")
                out.server.tls = sql::tls_mode::prefer;
            else if (v == "require")
                out.server.tls = sql::tls_mode::require;
            else if (v == "verify-full" || v == "verify-ca")
                out.server.tls = sql::tls_mode::verify;
            else
                return why = "sslmode is disable, prefer, require or verify-full", false;
        }
        else if (k == "host" && v.starts_with('/'))
            out.server.host_or_path.assign(v);
        else
            return why = std::string(k) + " is no option of a database url (sslmode, host)", false;
    }
    if (out.server.host_or_path.empty())
        return why = "a database url names its host, or ?host=/socket/directory", false;
    out.address = out.server.host_or_path[0] == '/' ? out.server.host_or_path
                                                    : (out.server.host_or_path.find(':') != std::string::npos
                                                           ? "[" + out.server.host_or_path + "]"
                                                           : out.server.host_or_path) +
                                                          ":" + std::to_string(out.server.port);
    // None, as postgres_exporter sends none, so pg_stat_activity_count's labels are its.
    out.server.application_name.clear();
    return true;
}

bool parse_db_queries(std::string_view text, std::vector<std::pair<std::string, std::string>>& out, std::string& why)
{
    out.clear();
    size_t line_no = 0;
    while (!text.empty())
    {
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view() : text.substr(nl + 1);
        ++line_no;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
            line.remove_suffix(1);
        while (!line.empty() && (line.front() == ' ' || line.front() == '\t'))
            line.remove_prefix(1);
        if (line.empty() || line.front() == '#')
            continue;
        const size_t sp = line.find_first_of(" \t");
        if (sp == std::string_view::npos)
            return why = "line " + std::to_string(line_no) + ": a query is `name SQL`", false;
        const std::string_view name = line.substr(0, sp);
        for (const char c : name)
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'))
                return why = "line " + std::to_string(line_no) + ": a query's name is a-z, 0-9 and _", false;
        std::string_view sql = line.substr(sp + 1);
        while (!sql.empty() && (sql.front() == ' ' || sql.front() == '\t'))
            sql.remove_prefix(1);
        for (const auto& [n, s] : out)
            if (n == name)
                return why = "line " + std::to_string(line_no) + ": the query " + std::string(name) + " is named twice",
                       false;
        out.emplace_back(std::string(name), std::string(sql));
    }
    return true;
}

}   // namespace socketley::metrics
