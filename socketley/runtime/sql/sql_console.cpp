// The console (plan sqldb_P61 8.12): the database named socketley, whose statements are the runtime's own SHOW and
// control commands, answered as rows of text for psql and for scripts.
#include <cctype>
#include <cstdio>

#include "sql_instance.h"
#include "sql_run.h"
#include "../../shared/util/version.h"

namespace socketley::sql
{

namespace
{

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

pg::sql_error error_of(std::string_view sqlstate, std::string message)
{
    pg::sql_error e;
    e.sqlstate = std::string(sqlstate);
    e.message = std::move(message);
    return e;
}

}   // namespace

class console_session final : public pg::executor
{
public:
    explicit console_session(sql_run& run) : m_run(run) {}

    void run(std::string_view text, pg::result_sink& sink) override;
    bool prepare(std::string_view, std::string_view, std::span<const uint32_t>, pg::statement_shape&,
                 pg::sql_error& err) override
    {
        err = error_of("0A000", "the console takes simple queries only");
        return false;
    }
    bool statement(std::string_view, pg::statement_shape&) override { return false; }
    bool bind(std::string_view, std::string_view, std::span<const pg::text_value>, pg::sql_error& err) override
    {
        err = error_of("0A000", "the console takes simple queries only");
        return false;
    }
    bool portal(std::string_view, pg::statement_shape&) override { return false; }
    void execute(std::string_view, uint32_t, pg::result_sink& sink) override
    {
        sink.error(error_of("0A000", "the console takes simple queries only"));
        sink.finished();
    }
    void close(char, std::string_view) override {}
    void sync() override {}
    void copy_data(std::string_view) override {}
    void copy_done(bool, std::string_view) override {}
    char tx_status() const override { return 'I'; }
    void cancel() override {}

private:
    struct table
    {
        std::vector<pg::column> cols;
        std::vector<std::string> cells;   // row by row
        void names(std::initializer_list<const char*> ns)
        {
            for (const char* x : ns)
            {
                pg::column c;
                c.name = x;
                cols.push_back(std::move(c));
            }
        }
        void row(std::initializer_list<std::string> values)
        {
            for (auto& v : values)
                cells.push_back(v);
        }
    };
    static void answer(const table& t, std::string_view tag, pg::result_sink& sink);
    sql_run& m_run;
};

std::unique_ptr<pg::executor> make_console(sql_run& run, client_link&)
{
    return std::make_unique<console_session>(run);
}

void console_session::answer(const table& t, std::string_view tag, pg::result_sink& sink)
{
    const size_t k = t.cols.size();
    if (k)
    {
        sink.columns(t.cols);
        std::vector<pg::text_value> vals(k);
        for (size_t r = 0; r * k < t.cells.size(); ++r)
        {
            for (size_t i = 0; i < k; ++i)
                vals[i] = {false, t.cells[r * k + i]};
            sink.row(vals);
        }
    }
    sink.complete(k && tag == "SHOW" ? std::string("SHOW ") + n(t.cells.size() / k) : std::string(tag));
    sink.finished();
}

void console_session::run(std::string_view text, pg::result_sink& sink)
{
    // One command, its words split on blanks, a trailing ';' dropped.
    while (!text.empty() && (std::isspace(static_cast<unsigned char>(text.back())) || text.back() == ';'))
        text.remove_suffix(1);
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
        sink.empty();
        sink.finished();
        return;
    }
    const std::string cmd = upper(w[0]);
    const std::string what = w.size() > 1 ? upper(w[1]) : std::string();
    table t;
    if (cmd == "KILL_SESSION")
    {
        const std::string out = m_run.verb({"kill-session", w.size() > 1 ? w[1] : std::string()});
        if (out.starts_with("error: "))
        {
            sink.error(error_of("22023", out.substr(7, out.size() - 8)));
            sink.finished();
            return;
        }
        return answer(t, "KILL_SESSION", sink);
    }
    if (cmd == "RELOAD")
    {
        m_run.refresh_files();
        return answer(t, "RELOAD", sink);
    }
    if (cmd != "SHOW")
    {
        sink.error(error_of("42601", "the console takes SHOW, KILL_SESSION and RELOAD"));
        sink.finished();
        return;
    }
    if (what == "SESSIONS")
    {
        t.names({"id", "user", "database", "application", "state", "address", "tls", "age_s"});
        const auto now = clock::now();
        for (const auto& [id, c] : m_run.m_clients)
            t.row({n(id), c->user, c->database, c->exec ? c->exec->who().application : std::string(),
                   !c->signed_in_ok ? "login" : c->session_busy() ? "active" : "idle",
                   c->addr, c->is_tls() ? "tls" : "-",
                   n(static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(now - c->since).count()))});
        return answer(t, "SHOW", sink);
    }
    if (what == "STATS")
    {
        t.names({"key", "value"});
        const std::string held = m_run.stats();
        std::string_view all = held;
        while (!all.empty())
        {
            const size_t nl = all.find('\n');
            const std::string_view line = all.substr(0, nl);
            all = nl == std::string_view::npos ? std::string_view{} : all.substr(nl + 1);
            const size_t colon = line.find(':');
            if (colon != std::string_view::npos)
                t.row({std::string(line.substr(0, colon)), std::string(line.substr(colon + 1))});
        }
        return answer(t, "SHOW", sink);
    }
    if (what == "STATEMENTS")
    {
        t.names({"fingerprint", "calls", "total_ms", "mean_us", "p99_us", "max_us", "rows", "errors", "statement"});
        for (const auto& [txt, f] : m_run.m_stmts.top(stmt_stats::order::time, 200))
        {
            char fp[17];
            std::snprintf(fp, sizeof fp, "%016llx", static_cast<unsigned long long>(f->fingerprint));
            t.row({fp, n(f->calls), n(f->total_us / 1000), n(f->calls ? f->total_us / f->calls : 0), n(f->p99_us()),
                   n(f->max_us), n(f->rows), n(f->errors), *txt});
        }
        return answer(t, "SHOW", sink);
    }
    if (what == "SLOW")
    {
        t.names({"at", "took_ms", "rows", "user", "database", "application", "statement"});
        for (const slow_entry& e : m_run.m_stmts.slow_log())
            t.row({n(static_cast<uint64_t>(e.at_ms)), n(e.took_us / 1000), n(e.rows), e.user, e.database,
                   e.application, e.text});
        return answer(t, "SHOW", sink);
    }
    if (what == "VERSION")
    {
        t.names({"version"});
        t.row({std::string("socketley sql ") + SOCKETLEY_VERSION});
        return answer(t, "SHOW", sink);
    }
    if (what == "CONFIG")
    {
        t.names({"key", "value"});
        const sql_instance& o = m_run.m_owner;
        t.row({"query_timeout_s", n(o.get_query_timeout())});
        t.row({"slow_ms", n(o.get_slow_ms())});
        t.row({"max_connections", n(o.get_max_connections())});
        t.row({"idle_timeout_s", n(o.get_idle_timeout())});
        t.row({"users", std::string(o.get_users_path())});
        t.row({"rules", std::string(o.get_rules_path())});
        return answer(t, "SHOW", sink);
    }
    sink.error(error_of("42601", "SHOW takes SESSIONS, STATS, STATEMENTS, SLOW, VERSION or CONFIG"));
    sink.finished();
}

}   // namespace socketley::sql
