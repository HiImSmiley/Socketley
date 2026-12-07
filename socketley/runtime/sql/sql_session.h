#pragma once
// One signed-in session's engine side (plan sqldb_P61 8.13): what shared/sql/pg_server hands every statement to.  It
// judges each by --rules and on_query, measures it for top and the slow log, and hands it to the database's
// db_session.
#include <sys/socket.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

#include "db_session.h"
#include "../../shared/sql/my_dialect.h"
#include "../../shared/sql/my_server.h"
#include "../../shared/sql/pg_repl.h"
#include "../../shared/sql/pg_server.h"

namespace socketley::sql
{

class sql_run;
using clock = std::chrono::steady_clock;

// Who a session is, as the console, the rules and the slow log name it.
struct session_who
{
    std::string user, database, application;
    std::string client;   // the peer's address as text, "local" for the unix socket
    sockaddr_storage peer{};
    bool local{false};
    bool admin{false};
    uint32_t id{0};       // the connection's number, 0 for a socketley.sql call
    // The startup's settings (DateStyle, TimeZone, options' -c name=value), applied as SET applies them.
    std::vector<std::pair<std::string, std::string>> settings;
    bool replication{false};   // replication=database: a walsender's commands too
};

// A transaction block's snapshot on a mirror, pinned again so the owner can take it over when the session moves.
struct carried_snapshot
{
    std::shared_ptr<db::db_engine> engine;   // declared first, so the pin goes before its store
    db::snapshot pin;
    db::root at{};
    uint64_t version{0}, gen{0};
    bool serializable{false};
    bool lost{false};   // the block holds a snapshot this mirror could no longer pin: it cannot go on elsewhere
};

class sql_session final : public my::executor
{
public:
    // The client took what was sent: a walsender that stopped on a full socket sends on.
    void repl_written();
    // A session on database `engine` (sql_run::engine_of), which it keeps open while it lives.
    sql_session(sql_run& run, session_who who, std::shared_ptr<db::db_engine> engine);
    ~sql_session() override;

    void run(std::string_view sql, pg::result_sink& sink) override;
    bool prepare(std::string_view name, std::string_view sql, std::span<const uint32_t> param_types,
                 pg::statement_shape& out, pg::sql_error& err) override;
    bool statement(std::string_view name, pg::statement_shape& out) override;
    bool bind(std::string_view portal, std::string_view statement, std::span<const pg::text_value> params,
              pg::sql_error& err) override;
    bool portal(std::string_view name, pg::statement_shape& out) override;
    void execute(std::string_view portal, uint32_t max_rows, pg::result_sink& sink) override;
    void close(char kind, std::string_view name) override;
    void sync() override;
    void copy_data(std::string_view bytes) override;
    void copy_done(bool fail, std::string_view message) override;
    bool copy_full() const override;
    char tx_status() const override { return m_db ? m_db->tx_status() : 'I'; }
    void reported(std::vector<std::pair<std::string_view, std::string_view>>& out) const override
    {
        if (m_db)
            m_db->reported(out);
    }
    bool take_report_pending() override { return m_db && m_db->take_report_pending(); }
    void cancel() override;
    void time_out();   // the runtime's deadline passed
    bool text_binary(uint32_t type_oid, uint32_t& element) override
    {
        return m_db && m_db->text_binary(type_oid, element);
    }

    // my::executor: the MySQL front's session (sql_session_my.cpp).
    void mysql(bool on);
    uint64_t insert_id() const override;
    uint16_t warning_count() const override { return 0; }
    std::string_view info() const override;
    bool autocommit() const override { return m_my.autocommit; }
    std::string_view schema() const override { return m_my.schema; }
    bool use(std::string_view schema, pg::sql_error& err) override;
    void reset() override;
    void describe(const pg::column& c, my::column_def& out, std::string& names) override;
    void found_rows(bool on) override { m_my.client_found_rows = on; }
    std::string move_state() const override;
    bool resume(std::string_view state) override;

    const session_who& who() const { return m_who; }
    // Reading on another shard's mirror of the database (plan 13.x), and what replays this session on its owner.
    bool on_mirror() const { return m_engine->mirror(); }
    db::db_engine& engine() { return *m_engine; }
    std::vector<std::string> replay_state(char tx_at_start) const { return m_db->replay_state(tx_at_start); }
    // The open block's snapshot pinned once more; false where it holds none.
    bool carry(carried_snapshot& out)
    {
        db::isolation level{};
        if (!m_db || !m_db->held_state(out.at, out.version, out.gen, level))
            return false;
        out.serializable = level == db::isolation::serializable;
        out.pin = m_engine->store().taken_at(out.at, out.version);
        out.engine = m_engine;
        out.lost = !out.pin.valid();
        return true;
    }
    // socketley.debug_move as the move reads it: reads_stale names the owner a state it freed long ago, reads_lost
    // a snapshot this mirror could not pin.
    void debug_carry(carried_snapshot& c) const
    {
        const std::string& v = m_db->setting("socketley.debug_move");
        if (v == "reads_stale")
            c.version = 1;
        c.lost = c.lost || v == "reads_lost";
    }
    db::db_session& database() { return *m_db; }
    // A statement is running: since when, and the deadline a rule gave it (0 for --query-timeout).
    bool running() const { return m_measure.to != nullptr; }
    clock::time_point running_since() const { return m_measure.since; }
    uint32_t timeout_ms() const { return m_timeout_ms; }

private:
    // Between the engine and the session: counts the rows, notes an error, and records the statement once finished.
    struct measure final : pg::result_sink
    {
        sql_session* s{nullptr};
        pg::result_sink* to{nullptr};
        clock::time_point since{};
        uint64_t rows{0}, tagged{0};   // rows sent, and the count its command tag ends with
        bool failed{false};
        std::string sqlstate;
        void columns(std::span<const pg::column> cols) override { to->columns(cols); }
        void row(std::span<const pg::text_value> values) override;
        void complete(std::string_view tag) override;
        void suspended() override { to->suspended(); }
        void empty() override { to->empty(); }
        void notice(const pg::sql_error& n) override { to->notice(n); }
        void error(const pg::sql_error& e) override;
        void copy_in(uint16_t columns, bool binary) override { to->copy_in(columns, binary); }
        void copy_out(uint16_t columns, bool binary) override { to->copy_out(columns, binary); }
        void copy_data(std::string_view bytes) override { to->copy_data(bytes); }
        void copy_drained() override { to->copy_drained(); }
        void finished() override;
    };

    // The rules' and on_query's word on `text`; false with the refusal (42501) for one refused.  `keyed`: a simple
    // query's, whose plan key is made in the same pass (m_plan).
    bool judged(std::string_view text, pg::sql_error& refusal, bool keyed = false);
    pg::result_sink& begin(std::string_view text, pg::result_sink& sink);

    // What judged() decided for a statement's text, kept with each prepared statement and portal made from it.
    struct verdict_of
    {
        uint32_t timeout_ms{0};
        uint8_t log{0};
        uint64_t fingerprint{0};
        std::shared_ptr<const std::string> normalized;
    };

    // What the MySQL front keeps beside the database's session: its variables and the values its functions answer.
    struct my_state
    {
        bool on{false};
        std::string schema;
        bool autocommit{true};
        bool client_found_rows{false};
        uint64_t last_insert_id{0};
        uint64_t statement_insert_id{0};   // the OK packet's: the last statement's first generated value
        std::string info;
        uint64_t found_rows{0};
        int64_t row_count{-1};
        std::string sql_mode{"ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,"
                             "ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"};
        std::unordered_map<std::string, my::var_value> user_vars, sys_vars;
        bool fk_checks{true};       // foreign_key_checks
        bool ci_literals{true};     // collation_connection is a _ci one
        // Foreign keys made while foreign_key_checks was off whose referenced table did not exist (or was dropped):
        // their ALTER TABLE, run again after each CREATE TABLE and when the checks come back on.
        std::vector<std::string> pending_fks;
        // A prepared statement's translation and text, which its errors' positions map back to; portals by statement.
        struct prepared_of
        {
            my::translated piece;
            std::string text;
        };
        std::unordered_map<std::string, prepared_of> prepared;
        std::unordered_map<std::string, std::string> portals;
    };
    struct my_chain;
    struct my_chain_free
    {
        void operator()(my_chain* c) const;
    };
    my::dialect_context my_context();
    void my_run(std::string_view sql, pg::result_sink& sink);
    bool my_prepare(std::string_view name, std::string_view sql, std::span<const uint32_t> types, pg::statement_shape& out,
                    pg::sql_error& err);
    void my_execute(std::string_view portal, pg::result_sink& sink);
    void my_start(pg::result_sink& sink, std::string text, std::vector<my::translated> pieces,
                  std::optional<pg::sql_error> pending);
    void my_plan(const my::translated& t);
    void my_done(my_chain& c, std::string_view tag);
    std::string my_completed(std::string_view tag, uint64_t rows);
    void my_retry_fks();
    void my_keep_fks(const std::vector<std::pair<std::string, std::string>>& tables);
    // ALTER TABLE ADD FOREIGN KEY: an unnamed one's name in `sql`, and the CREATE INDEX InnoDB's own index is, if any.
    void my_foreign_key(const my::translated& t, std::string& sql, std::string& index_sql);
    void my_error_text(pg::sql_error& e);
    bool my_set_sys(const std::string& name, const my::var_value& v, pg::sql_error& err);
    my::var_value my_sys_var(std::string_view scope, std::string_view name) const;
    bool my_show_sql(const my::show_what& w, std::string& sql, pg::sql_error& err);

    sql_run& m_run;
    session_who m_who;
    my_state m_my;
    std::unique_ptr<my_chain, my_chain_free> m_chain;
    bool m_chain_done{true};
    std::vector<pg::text_value> m_my_params;
    uint32_t m_timeout_ms{0};
    uint8_t m_log{0};
    uint64_t m_fingerprint{0};
    // Shared with the prepared statements and portals made from it, so a Bind or an Execute copies no text.
    std::shared_ptr<const std::string> m_normalized{std::make_shared<const std::string>()};
    plan_text m_plan;   // the last simple query's plan key
    std::unordered_map<std::string, verdict_of> m_prepared;
    std::unordered_map<std::string, verdict_of> m_portals;
    measure m_measure;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    std::shared_ptr<db::db_engine> m_engine;
    std::unique_ptr<db::db_session> m_db;

    // A replication connection's walsender commands (sql_session_repl.cpp); false for a text that is none.
    bool repl_run(std::string_view sql, pg::result_sink& sink);
    void repl_create(const pg::repl_command& c, pg::result_sink& sink);
    void repl_start(const pg::repl_command& c, pg::result_sink& sink);
    void repl_end(pg::result_sink& sink, const db::db_error& e);
    std::unique_ptr<db::walsender> m_sender;
    pg::result_sink* m_sender_sink{nullptr};
};

}   // namespace socketley::sql
