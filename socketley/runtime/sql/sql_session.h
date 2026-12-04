#pragma once
// One signed-in session's engine side (plan sqldb_P61 8.13): what shared/sql/pg_server hands every statement to.  It
// judges each by --rules and on_query, measures it for top and the slow log, and hands it to the database's
// db_session.
#include <sys/socket.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>

#include "db_session.h"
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
};

class sql_session final : public pg::executor
{
public:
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

    const session_who& who() const { return m_who; }
    // Reading on another shard's mirror of the database (plan 13.x), and what replays this session on its owner.
    bool on_mirror() const { return m_engine->mirror(); }
    std::vector<std::string> replay_state(char tx_at_start) const { return m_db->replay_state(tx_at_start); }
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
        uint64_t rows{0};
        bool failed{false};
        void columns(std::span<const pg::column> cols) override { to->columns(cols); }
        void row(std::span<const pg::text_value> values) override;
        void complete(std::string_view tag) override { to->complete(tag); }
        void suspended() override { to->suspended(); }
        void empty() override { to->empty(); }
        void notice(const pg::sql_error& n) override { to->notice(n); }
        void error(const pg::sql_error& e) override;
        void copy_in(uint16_t columns, bool binary) override { to->copy_in(columns, binary); }
        void copy_out(uint16_t columns, bool binary) override { to->copy_out(columns, binary); }
        void copy_data(std::string_view bytes) override { to->copy_data(bytes); }
        void finished() override;
    };

    // The rules' and on_query's word on `text`; false with the refusal (42501) for one refused.
    bool judged(std::string_view text, pg::sql_error& refusal);
    pg::result_sink& begin(std::string_view text, pg::result_sink& sink);

    // What judged() decided for a statement's text, kept with each prepared statement and portal made from it.
    struct verdict_of
    {
        uint32_t timeout_ms{0};
        uint8_t log{0};
        uint64_t fingerprint{0};
        std::shared_ptr<const std::string> normalized;
    };

    sql_run& m_run;
    session_who m_who;
    uint32_t m_timeout_ms{0};
    uint8_t m_log{0};
    uint64_t m_fingerprint{0};
    // Shared with the prepared statements and portals made from it, so a Bind or an Execute copies no text.
    std::shared_ptr<const std::string> m_normalized{std::make_shared<const std::string>()};
    std::unordered_map<std::string, verdict_of> m_prepared;
    std::unordered_map<std::string, verdict_of> m_portals;
    measure m_measure;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    std::shared_ptr<db::db_engine> m_engine;
    std::unique_ptr<db::db_session> m_db;
};

}   // namespace socketley::sql
