#pragma once
// A stand-in for the sql runtime's engine behind pg::server_session: fixed answers to a few statements, a transaction
// that BEGIN, COMMIT and ROLLBACK move, COPY both ways, and a statement that finishes only when the test says.
// Shared by test_sql_pg_server and the live server real clients are run against.
#include <algorithm>
#include <functional>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "shared/sql/pg_server.h"

namespace pg_test
{

namespace pg = socketley::sql::pg;

inline std::string lower(std::string_view s)
{
    std::string o(s);
    for (auto& c : o)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    return o;
}

inline std::string_view trim(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\n' || s.front() == '\t' || s.front() == ';'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\n' || s.back() == '\t' || s.back() == ';'))
        s.remove_suffix(1);
    return s;
}

// One column of the `types` table: its name, type and the one value it holds.
struct typed
{
    const char* name;
    uint32_t oid;
    const char* value;
};
inline const std::vector<typed>& types_row()
{
    static const std::vector<typed> t = {
        {"b", 16, "t"},
        {"i2", 21, "-7"},
        {"i4", 23, "42"},
        {"i8", 20, "9007199254740993"},
        {"f4", 700, "1.5"},
        {"f8", 701, "-2.25"},
        {"n", 1700, "12345.678900"},
        {"t", 25, "héllo"},
        {"vc", 1043, "varchar"},
        {"by", 17, "\\x00ff10"},
        {"d", 1082, "2026-11-30"},
        {"tm", 1083, "13:45:07.25"},
        {"ts", 1114, "2026-11-30 13:45:07.123456"},
        {"tz", 1184, "2026-11-30 12:45:07.5+00"},
        {"iv", 1186, "1 year 2 mons 3 days 04:05:06.5"},
        {"u", 2950, "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"},
        {"j", 114, "{\"a\": 1}"},
        {"jb", 3802, "{\"a\": 1}"},
        {"ia", 1007, "{1,2,NULL}"},
        {"ta", 1009, "{\"a b\",c,\"\"}"},
    };
    return t;
}

class engine final : public pg::executor
{
public:
    char status{'I'};
    std::vector<std::string> ran;                    // every statement run, as given
    std::vector<std::vector<std::string>> params;    // the parameters of each, NULL as "<null>"
    std::string copied;                              // what a COPY FROM STDIN received
    pg::result_sink* held{nullptr};                  // a SLOW statement waiting to be finished
    bool canceled{false};
    std::vector<std::pair<std::string, std::string>> reports;   // what reported() gives, as SET left it
    int syncs{0};
    std::vector<std::string> closed;                 // "S name" / "P name", in order

    // The statements and portals are the engine's, as the executor's contract says.
    struct statement_t
    {
        std::string sql;
        pg::statement_shape shape;
    };
    struct portal_t
    {
        std::string sql;
        std::vector<std::string> values;
        std::vector<bool> nulls;
        pg::statement_shape shape;
        size_t sent{0};   // rows of generate_series already sent, for Execute with a row limit
    };
    std::map<std::string, statement_t> statements;
    std::map<std::string, portal_t> portals;
    std::map<std::string, std::vector<pg::column>> cursors;   // DECLAREd ones, portals of the same name

    void run(std::string_view sql, pg::result_sink& sink) override
    {
        ran.emplace_back(sql);
        params.emplace_back();
        statements.erase("");
        portals.erase("");
        // A simple query may hold several statements; each is answered in turn.
        std::string_view rest = sql;
        bool any = false;
        while (true)
        {
            const size_t semi = rest.find(';');
            const std::string_view one = trim(rest.substr(0, semi));
            if (!one.empty() || !any)
            {
                any = true;
                if (!one_statement(one, {}, sink, 0, nullptr))
                    return;
            }
            if (semi == std::string_view::npos)
                break;
            rest = rest.substr(semi + 1);
            if (trim(rest).empty())
                break;
        }
        sink.finished();
    }

    bool prepare(std::string_view name, std::string_view sql, std::span<const uint32_t> types, pg::statement_shape& out,
                 pg::sql_error& err) override
    {
        if (!name.empty() && statements.contains(std::string(name)))
        {
            err.sqlstate = "42P05";
            err.message = "prepared statement \"" + std::string(name) + "\" already exists";
            return false;
        }
        const std::string q = lower(trim(sql));
        out = {};
        if (q.find("nope") != std::string::npos)
        {
            err.sqlstate = "42P01";
            err.message = "relation \"nope\" does not exist";
            err.position = static_cast<uint32_t>(q.find("nope") + 1);
            return false;
        }
        // $n parameters, typed as the client said or as text.
        size_t n = 0;
        for (size_t i = 0; i + 1 < q.size(); ++i)
            if (q[i] == '$' && q[i + 1] >= '1' && q[i + 1] <= '9')
                n = std::max(n, static_cast<size_t>(q[i + 1] - '0'));
        // A parameter cast to int4 is inferred int4, as Postgres infers it.
        for (size_t i = 0; i < n; ++i)
        {
            const bool int4 = q.find("$" + std::to_string(i + 1) + "::int4") != std::string::npos;
            out.param_types.push_back(i < types.size() && types[i] ? types[i] : int4 ? 23 : 25);
        }
        shape_of(q, out);
        statements[std::string(name)] = {std::string(sql), out};
        return true;
    }

    bool statement(std::string_view name, pg::statement_shape& out) override
    {
        const auto it = statements.find(std::string(name));
        if (it == statements.end())
            return false;
        out = it->second.shape;
        return true;
    }

    bool bind(std::string_view portal, std::string_view statement, std::span<const pg::text_value> ps,
              pg::sql_error& err) override
    {
        const auto it = statements.find(std::string(statement));
        if (it == statements.end())
        {
            err.sqlstate = "26000";
            err.message = "prepared statement \"" + std::string(statement) + "\" does not exist";
            return false;
        }
        portal_t p;
        p.sql = it->second.sql;
        p.shape = it->second.shape;
        for (const auto& v : ps)
        {
            p.values.emplace_back(v.null ? std::string() : std::string(v.text));
            p.nulls.push_back(v.null);
        }
        portals[std::string(portal)] = std::move(p);
        return true;
    }

    bool portal(std::string_view name, pg::statement_shape& out) override
    {
        const auto it = portals.find(std::string(name));
        if (it == portals.end())
        {
            const auto c = cursors.find(std::string(name));
            if (c == cursors.end())
                return false;
            out.columns = c->second;
            out.rows = true;
            return true;
        }
        out = it->second.shape;
        return true;
    }

    void execute(std::string_view name, uint32_t max_rows, pg::result_sink& sink) override
    {
        const auto it = portals.find(std::string(name));
        if (it == portals.end())
        {
            pg::sql_error e;
            e.sqlstate = "34000";
            e.message = "portal \"" + std::string(name) + "\" does not exist";
            sink.error(e);
            sink.finished();
            return;
        }
        portal_t& p = it->second;
        ran.push_back(p.sql);
        std::vector<std::string> shown;
        std::vector<pg::text_value> vals;
        for (size_t i = 0; i < p.values.size(); ++i)
        {
            shown.push_back(p.nulls[i] ? "<null>" : p.values[i]);
            vals.push_back({p.nulls[i], p.values[i]});
        }
        params.push_back(shown);
        if (one_statement(lower(trim(p.sql)), vals, sink, max_rows, &p.sent, &p.shape))
            sink.finished();
    }

    void close(char kind, std::string_view name) override
    {
        closed.push_back(std::string(1, kind) + " " + std::string(name));
        if (kind == 'S')
            statements.erase(std::string(name));
        else
            portals.erase(std::string(name));
    }

    void sync() override
    {
        ++syncs;
        portals.erase("");
    }

    void copy_data(std::string_view bytes) override { copied.append(bytes); }

    void copy_done(bool fail, std::string_view message) override
    {
        if (fail)
        {
            pg::sql_error e;
            e.sqlstate = "57014";
            e.message = "COPY from stdin failed: " + std::string(message);
            m_copy_sink->error(e);
        }
        else
        {
            size_t lines = 0;
            for (const char c : copied)
                lines += c == '\n';
            m_copy_sink->complete("COPY " + std::to_string(lines));
        }
        m_copy_sink->finished();
    }

    char tx_status() const override { return status; }
    void reported(std::vector<std::pair<std::string_view, std::string_view>>& out) const override
    {
        for (const auto& [name, value] : reports)
            out.emplace_back(name, value);
    }
    void cancel() override
    {
        canceled = true;
        if (held)
        {
            pg::sql_error e;
            e.sqlstate = "57014";
            e.message = "canceling statement due to user request";
            pg::result_sink* s = held;
            held = nullptr;
            s->error(e);
            if (status == 'T')
                status = 'E';
            s->finished();
        }
    }

    // Ends the SLOW statement as the test says.
    void finish_held()
    {
        pg::result_sink* s = held;
        held = nullptr;
        s->complete("SELECT 0");
        s->finished();
    }

private:
    pg::result_sink* m_copy_sink{nullptr};

    static void shape_of(const std::string& q, pg::statement_shape& out)
    {
        const auto col = [&](const char* name, uint32_t oid) {
            pg::column c;
            c.name = name;
            c.type_oid = oid;
            c.type_len = oid == 23 ? 4 : oid == 20 ? 8 : oid == 16 ? 1 : -1;
            out.columns.push_back(c);
        };
        if (q == "select 1" || q.starts_with("select 1 ") || q == "select 2")
            col("?column?", 23);
        else if (q.starts_with("select $1"))
            col("?column?", out.param_types.empty() ? 25 : out.param_types[0]);
        else if (q.starts_with("select * from types"))
            for (const auto& t : types_row())
                col(t.name, t.oid);
        else if (q.starts_with("select * from scalars"))
        {
            for (const auto& t : types_row())
                if (t.oid != 1007 && t.oid != 1009)
                    col(t.name, t.oid);
        }
        else if (q.find("current_setting('jit')") != std::string::npos)
        {
            col("cur", 25);
            col("new", 25);
        }
        else if (q.starts_with("select generate_series"))
            col("generate_series", 23);
        else if (q.starts_with("select version()"))
            col("version", 25);
        else if (q.starts_with("select current_user") || q.starts_with("show "))
            col("current_user", 25);
    }

    bool fail(pg::result_sink& sink, std::string sqlstate, std::string message)
    {
        pg::sql_error e;
        e.sqlstate = std::move(sqlstate);
        e.message = std::move(message);
        if (status == 'T')
            status = 'E';
        sink.error(e);
        sink.finished();
        return false;
    }

    // One statement; false when it ended the query (an error, a statement left running, a COPY waiting for data).
    // `sent` is a portal's progress for a row limit, null for a simple query.
    bool one_statement(std::string_view text, std::span<const pg::text_value> ps, pg::result_sink& sink,
                       uint32_t max_rows, size_t* sent, const pg::statement_shape* prepared = nullptr)
    {
        const std::string q = lower(text);
        // A portal's shape is its statement's, with the parameter types Parse settled; a simple query's is made here.
        pg::statement_shape shape;
        if (prepared)
            shape = *prepared;
        else
            shape_of(q, shape);
        if (status == 'E' && q != "rollback" && q != "commit" && q != "abort")
            return fail(sink, "25P02", "current transaction is aborted, commands ignored until end of transaction block");
        if (q.empty())
        {
            sink.empty();
            return true;
        }
        if (q == "begin" || q == "start transaction")
        {
            if (status == 'T')
            {
                pg::sql_error n;
                n.sqlstate = "25001";
                n.message = "there is already a transaction in progress";
                sink.notice(n);
            }
            status = 'T';
            sink.complete("BEGIN");
            return true;
        }
        if (q == "commit" || q == "end")
        {
            sink.complete(status == 'E' ? "ROLLBACK" : "COMMIT");
            status = 'I';
            return true;
        }
        if (q == "rollback" || q == "abort")
        {
            status = 'I';
            sink.complete("ROLLBACK");
            return true;
        }
        if (q.find("nope") != std::string::npos)
            return fail(sink, "42P01", "relation \"nope\" does not exist");
        if (q.starts_with("set ") || q.starts_with("discard") || q.starts_with("deallocate"))
        {
            sink.complete(q.starts_with("set") ? "SET" : q.starts_with("discard") ? "DISCARD ALL" : "DEALLOCATE");
            return true;
        }
        if (q == "slow")
        {
            held = &sink;
            return false;
        }
        if (q.starts_with("copy") && q.find("from stdin") != std::string::npos)
        {
            m_copy_sink = &sink;
            copied.clear();
            sink.copy_in(2, false);
            return false;
        }
        if (q.starts_with("copy") && q.find("to stdout") != std::string::npos)
        {
            sink.copy_out(2, false);
            sink.copy_data("1\tone\n");
            sink.copy_data("2\ttwo\n");
            sink.complete("COPY 2");
            return true;
        }
        if (shape.columns.empty())
        {
            if (q.starts_with("insert"))
                sink.complete("INSERT 0 1");
            else if (q.starts_with("create") || q.starts_with("drop"))
                sink.complete(q.starts_with("create") ? "CREATE TABLE" : "DROP TABLE");
            else
                return fail(sink, "42601", "syntax error at or near \"" + std::string(text.substr(0, text.find(' '))) + "\"");
            return true;
        }
        sink.columns(shape.columns);
        if (q.starts_with("select * from types") || q.starts_with("select * from scalars"))
        {
            // scalars is the row without its arrays, whose types a driver like asyncpg looks up in the catalog.
            const bool arrays = q.starts_with("select * from types");
            std::vector<pg::text_value> v;
            for (const auto& t : types_row())
                if (arrays || (t.oid != 1007 && t.oid != 1009))
                    v.push_back({false, t.value});
            sink.row(v);
            sink.complete("SELECT 1");
        }
        else if (q.find("current_setting('jit')") != std::string::npos)
        {
            const pg::text_value v[2] = {{false, "off"}, {false, "off"}};
            sink.row(std::span<const pg::text_value>(v, 2));
            sink.complete("SELECT 1");
        }
        else if (q.starts_with("select generate_series"))
        {
            static const char* n[] = {"1", "2", "3", "4", "5"};
            size_t at = sent ? *sent : 0;
            const size_t stop = max_rows ? std::min<size_t>(5, at + max_rows) : 5;
            for (; at < stop; ++at)
            {
                const pg::text_value v{false, n[at]};
                sink.row(std::span<const pg::text_value>(&v, 1));
            }
            if (sent)
                *sent = at;
            if (at < 5)
                sink.suspended();
            else
                sink.complete("SELECT 5");
        }
        else if (q.starts_with("select $1"))
        {
            const pg::text_value v = ps.empty() ? pg::text_value{} : ps[0];
            sink.row(std::span<const pg::text_value>(&v, 1));
            sink.complete("SELECT 1");
        }
        else if (q.starts_with("select version()"))
        {
            const pg::text_value v{false, "PostgreSQL 18.0 (socketley sql test engine)"};
            sink.row(std::span<const pg::text_value>(&v, 1));
            sink.complete("SELECT 1");
        }
        else if (q.starts_with("select current_user") || q.starts_with("show "))
        {
            const pg::text_value v{false, "app"};
            sink.row(std::span<const pg::text_value>(&v, 1));
            sink.complete(q.starts_with("show") ? "SHOW" : "SELECT 1");
        }
        else
        {
            const pg::text_value v{false, q == "select 2" ? "2" : "1"};
            sink.row(std::span<const pg::text_value>(&v, 1));
            sink.complete("SELECT 1");
        }
        return true;
    }
};

}   // namespace pg_test
