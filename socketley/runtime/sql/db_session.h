#pragma once
// One session's database side (plan sqldb_P61 8.13): its settings, its transaction, its prepared statements and
// portals, and each statement through parse, bind, plan and db_exec -- or through db_ddl, the transaction commands,
// SET/SHOW, EXPLAIN -- with its rows and tags reported as Postgres reports them.
#include <chrono>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <unordered_map>
#include <string_view>
#include <vector>

#include "db_ddl.h"
#include "db_engine.h"
#include "db_exec.h"
#include "db_pgcatalog.h"
#include "db_plan.h"
#include "../../shared/sql/pg_server.h"
#include "../../shared/sql/sql_lex.h"

namespace socketley::bytes
{
class writer;
class reader;
}

namespace socketley::sql::db
{

// The temporary schemas `names` dropped with everything in them, by a session of the engine's own that goes when done.
void drop_temp_schemas(db_engine& e, std::vector<std::string> names);
// Those left by the sessions of an earlier run (a crash, a kill), once the catalog is read.
void drop_leftover_temp_schemas(db_engine& e);
// The catalog's legacy row types made the database's own (catalog::own_row_types), written once at open.
void own_row_types(db_engine& e, oid db);
// ANALYZE of the tables db_engine::due_analyses names, each by a session of the engine's own.
void run_due_analyses(db_engine& e, std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());

struct fragment_ask;

// The runtime's databases as a session reaches them (sql_run, which owns their engines): socketley_global's view,
// and what CREATE and DROP DATABASE ask of the runtime.
class cluster_host
{
public:
    virtual ~cluster_host() = default;
    virtual std::shared_ptr<const catalog_view> global_view() const = 0;
    // A copy of database `from` (a checkpoint of it, while nobody else uses it), or an empty one when it is empty.
    virtual void create_database(database_desc d, const std::string& from, uint32_t pid,
                                 std::function<void(db_error)> done) = 0;
    // The session `pid` asks; it is not one of those using the database.
    virtual void drop_database(const std::string& name, bool force, uint32_t pid,
                               std::function<void(db_error)> done) = 0;
    // Rows of socketley_global a statement changes (roles, a database's ACL or owner), committed on their own.
    virtual void write_global(std::vector<catalog_change> changes, std::function<void(db_error)> done) = 0;
    // Database `database`'s count of what each role holds there recorded in socketley_global as its catalog now says,
    // `done` once it is, so a DROP ROLE after the DDL's answer sees it.
    virtual void refs_changed(const std::string& database, std::function<void()> done) = 0;
    // This shard's signed-in sessions, for pg_stat_activity.
    virtual std::vector<backend_activity> backends() const = 0;
    // This shard's databases' counters (pg_stat_database) and their locks with their sessions' numbers (pg_locks).
    virtual std::vector<database_activity> database_stats() const = 0;
    virtual std::vector<system_row> lock_rows() const = 0;
    // A cancel or an end of session `pid` asked by `user`: 1 done, 0 no such session, -1 not allowed.
    virtual int signal_backend(uint32_t pid, bool terminate, const std::string& user, bool superuser) = 0;
    // The other shards a split of a query on `database` may run its ranges on (0: none).
    virtual uint32_t split_shards(const std::string& /*database*/) const { return 0; }
    // A range of a split to the `nth` of them: `done` with its rows, or false when it was not run there; the id
    // given back cancels it.
    virtual uint64_t split_range(const fragment_ask& /*ask*/, uint32_t /*nth*/,
                                 std::function<void(bool, std::string)> done)
    {
        done(false, {});
        return 0;
    }
    virtual void split_cancel(uint64_t /*id*/) {}
    // --shards (plan P3): the slots a partitioned table's leaves spread over (1: all stay in the database) and the
    // database's own one, whose leaves it holds itself.
    virtual uint32_t part_slots() const { return 1; }
    virtual uint32_t home_slot(const std::string& /*database*/) const { return 0; }
    // `ask.sql` run in session `key`'s participant of `database` at `slot`, made on first use, in a session there that
    // lasts until part_end(key); `copy` is the data of the COPY FROM STDIN it holds, if any.
    // `fresh`: the participant's held snapshot taken anew for this statement.
    virtual void part_run(const std::string& database, uint32_t slot, uint64_t key, const std::string& user,
                          std::string sql, std::string copy, bool fresh,
                          std::function<void(db_error, routine_answer)> done)
    {
        (void)database, (void)slot, (void)key, (void)user, (void)sql, (void)copy, (void)fresh;
        done({"0A000", "this database has no participants"}, {});
    }
    // Session `key`'s participant sessions ended, their open transactions rolled back.
    virtual void part_end(uint64_t /*key*/) {}
    // A key no other session of the runtime has, for a session's participants.
    virtual uint64_t part_key() { return 0; }
    // This shard process's start, so a commit's gid is not one a participant still in doubt from before has.
    virtual uint64_t part_boot() { return 0; }
    // --nodes: `database`'s commits over several shards held on the node that leads it, as part_read_begin holds them
    // on one node; `held` with the call that lets them go on.
    virtual void part_hold_leader(const std::string& /*database*/, std::function<void(db_error, std::function<void()>)> held)
    {
        held({}, {});
    }
};

// A range of another shard's split (exec_options::fragment): the statement as that shard's session runs it, read at its
// snapshot.
struct fragment_ask
{
    std::string database, user;
    bool superuser{false};
    std::vector<std::string> groups;
    std::vector<std::pair<std::string, std::string>> gucs;   // those that differ from a new session's
    std::string sql;
    std::vector<uint32_t> param_types;
    std::vector<std::optional<std::string>> params;          // their text
    root at{};
    uint64_t version{0}, gen{0};
    uint32_t top{0};
    uint64_t print{0};
    std::string lo, hi;
};

struct pl_stmt;
struct pl_block;
struct pl_shown;
struct trigger_event;

// The rows a command tag counts: its last number.
uint64_t tag_rows(std::string_view tag);

// Whether an encoding's name is UTF8, as pg_char_to_encoding reads it (case and anything not alphanumeric ignored).
bool utf8_encoding(std::string_view name);

class db_session final : public session_host
{
public:
    db_session(db_engine& e, std::string user, std::string database, bool superuser);
    ~db_session();
    // The engine's number for the session, which its locks are held under.
    uint64_t id() const { return m_id; }
    // The idp groups of the account signed in, roles it is a member of while it is the session's user.
    void set_groups(std::vector<std::string> g)
    {
        m_groups = g.empty() ? nullptr : std::make_shared<const std::vector<std::string>>(std::move(g));
    }
    // The database's own ANALYZE runs, counted as autoanalyze's.
    void act_as_autovacuum() { m_autovacuum = true; }
    // A shard's participant in another shard's transaction: its PREPARE TRANSACTION, COMMIT and ROLLBACK PREPARED use
    // the participants' own gids, which max_prepared_transactions does not bound and pg_prepared_xacts does not list.
    void participant(bool on) { m_participant = on; }
    db_session(const db_session&) = delete;
    db_session& operator=(const db_session&) = delete;

    // pg::executor's calls, the rules already judged by sql_session.  `lifted`: the simple query's plan key, with its
    // values lifted out (sql_lex.h), which finds the plan of a statement that differs from one before in them alone.
    void run(std::string_view sql, pg::result_sink& out, const plan_text* lifted = nullptr);
    bool prepare(std::string_view name, std::string_view sql, std::span<const uint32_t> param_types,
                 pg::statement_shape& out, pg::sql_error& err);
    bool statement(std::string_view name, pg::statement_shape& out);
    bool bind(std::string_view portal, std::string_view statement, std::span<const pg::text_value> params,
              pg::sql_error& err);
    bool portal(std::string_view name, pg::statement_shape& out);
    void execute(std::string_view portal, uint32_t max_rows, pg::result_sink& out);
    void close(char kind, std::string_view name);
    void sync();
    // COPY FROM STDIN's data as the client sends it, then its end (`fail` for CopyFail).
    void copy_data(std::string_view bytes);
    void copy_done(bool fail, std::string_view message);
    bool copy_full() const;
    char tx_status() const;
    // The open transaction block's snapshot taken now, for a replication slot made inside it; false with `e`.
    bool pin_snapshot(db_error& e);
    // MySQL's front: the catalog its translation and SHOW read, and the first sequence value a statement took, which
    // its OK packet and LAST_INSERT_ID() report.
    std::shared_ptr<const catalog_view> my_catalog() { return catalog_for_statement(); }
    void my_statement() { m_my_insert_id = 0; }
    // SAVEPOINT and RELEASE SAVEPOINT without a statement to run, as MySQL's front rolls a statement back alone.
    db_error savepoint(std::string name);
    db_error release(std::string_view name);
    // A MySQL session's foreign_key_checks and whether its collation_connection ignores case.
    void set_mysql_checks(bool fk_checks, bool ci_literals)
    {
        m_fk_checks = fk_checks;
        m_ci_literals = ci_literals;
    }
    // MySQL's EXPLAIN table of a plan, made by the MySQL front: its columns' names and its rows.
    using my_explain_fn = std::function<void(const plan&, const catalog_view&, std::vector<std::string>&,
                                             std::vector<std::vector<std::optional<std::string>>>&)>;
    void set_mysql_explain(my_explain_fn f) { m_my_explain = std::move(f); }
    void set_mysql(bool on, bool full_group_by = false)
    {
        m_mysql = on;
        m_mysql_full_group_by = full_group_by;
        m_zone.mysql_floats = on;
    }
    int64_t my_insert_id() const { return m_my_insert_id; }
    // The last statement's affected rows as MySQL counts them (statement_run::changed).
    uint64_t my_changed() const { return m_my_changed; }
    // What pg_stat_activity shows of this session beside what the runtime knows: its query, its times, its
    // application_name.
    backend_activity activity() const;
    // The prepared point reads answered without the executor so far.
    uint64_t point_reads() const { return m_point_reads; }
    // A client's cancel, or with `deadline` the runtime's timeout, which Postgres words as statement_timeout.
    void cancel(bool deadline = false);
    // A fragment_ask run in this new session: `done` with the split top's rows (put_rows) or the error.
    void fragment(const fragment_ask& ask, std::function<void(db_error, std::string)> done);
    db_error cancelled() const;

    // A setting as SHOW gives it; empty for one that does not exist.
    std::string setting(std::string_view name) const;
    // A setting by its lowercase key, without a copy: an empty string for one that does not exist.
    const std::string& guc(std::string_view key) const;
    // The settings the protocol reports as they change, under the names ParameterStatus gives them.
    void reported(std::vector<std::pair<std::string_view, std::string_view>>& out) const;
    // Whether a reported setting may have changed since the last call (a SET, a RESET, a role, standby or not).
    bool take_report_pending();
    // A setting as SET gives it (the startup's parameters too): checked, applied, and shown by SHOW; empty for done.
    db_error set_guc(const std::string& name, std::string value);
    void sync_track_counts();
    // The settings as they are now are what RESET goes back to (called once the startup's are applied).
    void keep_as_reset() { m_reset = m_gucs; }
    const std::map<std::string, std::string, std::less<>>& reset_gucs() const { return m_reset; }
    const std::map<std::string, std::string, std::less<>>& gucs() const { return m_gucs; }
    // Where CREATE and DROP DATABASE go and pg_database reads from; without one only the session's database is shown.
    void set_cluster(cluster_host* c) { m_cluster = c; }
    // The statements that make a fresh session on the owner this one as its pipeline began (plan 13.x): its settings
    // and, when the pipeline began inside a transaction block (`tx_at_start` 'T'), that block's BEGIN and the settings
    // changed in it.  Settings come first, outside the block, where a refused one ends nothing.
    std::vector<std::string> replay_state(char tx_at_start) const;
    // The same for a MySQL session, whose state moves as bytes rather than statements: its settings, and its open
    // block's options with the settings before it and those SET LOCAL replaced; read_moved() opens that block again.
    void write_moved(socketley::bytes::writer& w) const;
    bool read_moved(socketley::bytes::reader& r);
    // A REPEATABLE READ or SERIALIZABLE block's snapshot as another shard takes it (txn::shared_state); false for none.
    bool held_state(root& r, uint64_t& version, uint64_t& gen, isolation& level) const;
    // The answer to a statement in a failed block: 25P02, or the error that ended it (txn::end_with).
    db_error failed_block() const;
    // A session moved from a mirror: the replayed BEGIN of its REPEATABLE READ block reads on at `version`, the state its
    // earlier statements read there, or its next statement answers 40001 where that state is gone.
    void adopt_snapshot(const root& r, uint64_t version, uint64_t gen) { m_adopt = adopted{r, version, gen}; }
    // The block just begun (a replayed BEGIN, a MySQL block read_moved opened) takes the adopted snapshot.
    void adopt_now();
    // The settings back to `to`, what they drive (the zone, the styles) with them.
    void restore_gucs(const std::map<std::string, std::string, std::less<>>& to);

    // session_host: the sequences and settings the functions of a statement ask for.
    answer nextval(uint32_t seq, int64_t& out, db_error& err, std::function<void()> ready) override;
    answer setval(uint32_t seq, int64_t v, bool is_called, db_error& err, std::function<void()> ready) override;
    // pg_get_expr and pg_get_constraintdef of a DEFAULT or CHECK as ruleutils prints them; false to leave the call to
    // the catalog's stored text.
    // transaction_isolation and transaction_read_only as the transaction (or the next one) has them, for SHOW.
    void sync_access();
    // Whether this session's database follows on a node of a cluster (--nodes): its reads alone are served.
    bool standby() const
    {
        const replicated_log* r = m_engine.options().replicated;
        return r && !r->leads();
    }
    // An enum's OID (element 0) or its array's (element the enum): their binary form is their text, as Postgres'.
    bool text_binary(uint32_t type_oid, uint32_t& element);
    // pg_get_viewdef: the view's query with its tables named against the session's search path.
    std::optional<std::string> view_definition(oid id, const catalog_view& cat);
    bool rule_call(std::string_view name, std::span<const std::optional<std::string>> args,
                   const std::shared_ptr<const catalog_view>& cat, std::optional<std::string>& out, db_error& err);
    // `sql` stored for `rel` (a column default when `want` is given), bound again and printed as ruleutils does.
    std::optional<std::string> rule_of(const std::shared_ptr<const relation_desc>& rel, const std::string& sql,
                                       std::optional<type_ref> want, bool pretty, bool domain_value,
                                       const std::shared_ptr<const catalog_view>& cat) const;
    answer relation_bytes(uint32_t rel, int form, uint64_t& bytes, db_error& err, std::function<void()> ready) override;
    answer sequence_data(uint32_t seq, std::optional<int64_t>& last, bool& called, db_error& err,
                         std::function<void()> ready) override;
    bool currval(uint32_t seq, int64_t& out, db_error& err) override;
    bool call_routine(const function_desc& f, eval_context& cx, std::span<const datum> args,
                      std::span<const bool> nulls, datum& out, bool& out_null, db_error& err) override;
    bool call_routine_batch(const function_desc& f, eval_context& cx, std::span<const datum* const> args,
                            std::span<const uint64_t* const> nulls, std::span<const uint16_t> at, datum* out,
                            uint64_t* out_nulls, size_t& done, db_error& err) override;
    bool call_trigger(const function_desc& f, eval_context& cx, const trigger_args& t, std::vector<datum>& row,
                      std::vector<bool>& nulls, bool& skip, db_error& err) override;
    bool call_routine_rows(const function_desc& f, eval_context& cx, std::span<const datum> args,
                           std::span<const bool> nulls, std::span<const std::string> names,
                           std::span<const type_ref> cols, std::vector<datum>& values, std::vector<bool>& out_nulls,
                           db_error& err) override;
    bool lastval(int64_t& out, db_error& err) override;
    answer next_row_id(uint32_t rowid_state, int64_t& out, db_error& err, std::function<void()> ready) override;
    bool setting(std::string_view name, std::string& out) override;
    uint64_t* prng() override { return m_prng; }
    bool set_setting(std::string_view name, std::optional<std::string_view> value, bool local, std::string& out,
                     db_error& err) override;
    bool notify(std::string_view channel, std::string_view payload, db_error& err) override;
    answer sleep(double seconds, std::function<void()> ready) override;
    answer advisory_lock(uint32_t form, std::string_view key, bool shared, bool session, bool wait, bool& got,
                         db_error& err, std::function<void()> ready, uint64_t wait_ms = 0) override;
    std::map<std::string, int, std::less<>>* user_locks() override { return &m_user_locks; }
    bool lock_holder(uint32_t form, std::string_view key, uint32_t& connection) override;
    // The client connection this session serves, as the engine names it to IS_USED_LOCK.
    void set_connection(uint32_t c) { m_engine.set_connection(m_id, c); }
    bool advisory_unlock(uint32_t form, std::string_view key, bool shared, bool all, bool& got, db_error& err) override;
    std::vector<std::string> listening_channels() override;
    void notice(const db_error& n) override;
    // A notice or warning to the client unless client_min_messages keeps it back.
    void say(const pg::sql_error& n);
    answer system_ready(uint32_t relation, db_error& err, std::function<void()> ready) override;
    bool system_rows(uint32_t relation, std::vector<std::vector<std::optional<std::string>>>& out,
                     db_error& err) override;
    bool catalog_call(std::string_view name, std::span<const std::optional<std::string>> args,
                      std::optional<std::string>& out, db_error& err) override;
    bool publication_tables(const std::vector<std::string>& names,
                            std::vector<std::vector<std::optional<std::string>>>& out, db_error& err) override;
    bool catalog_rows(std::string_view name, std::span<const std::optional<std::string>> args,
                      std::vector<std::vector<std::optional<std::string>>>& out, db_error& err) override;
    void part_call(uint32_t slot, std::string sql, std::string copy, bool write,
                   std::function<void(db_error, routine_answer)> done) override;
    void part_statement(std::span<const uint32_t> slots, std::function<void(db_error)> go) override;
    bool part_pending() override;
    // This session serves another session's statements on a partition of its database (plan P3): its READ COMMITTED
    // snapshot is held from one statement to the next until part_fresh() asks for a new one.
    void be_participant()
    {
        m_part_held = true;
        m_participant = true;
    }
    void part_fresh()
    {
        if (m_txn)
            m_txn->fresh_snapshot();
    }

    // Where this session's notifications go (the protocol's NotificationResponse), as backend `pid`.
    void listen_through(uint32_t pid, notify_hub::deliver d);

    struct prepared;
    struct portal_state;
    struct work;
    struct fragment_run;
    struct pl_run;

private:
    // SET socketley.read = 'leader' on a node of a cluster: a reading statement runs once this node has published
    // every commit the leader answered before it (ReadIndex), so it reads what the leader would. True when `go` waits
    // for that (called with the refusal if the leader cannot be asked), false when the statement runs now.
    bool read_through_leader(ast::stmt_kind kind, std::function<void(db_error)> go);
    bool m_leader_read{false};   // the read round for the statement at hand is done
    // The statements of a simple query, one after the other; each ends with next().
    void next();
    void finish_query();
    void drop_portals();   // every portal, each parked run first
    void statement_done(const db_error& e, std::string tag);
    void run_statement(const ast::statement& s, std::function<void(db_error, std::string)> done);
    // A statement's parameters from their text, made the types it takes.
    bool param_values(const prepared& p, std::span<const pg::text_value> params, arena& args,
                      std::vector<std::pair<datum, bool>>& out, pg::sql_error& err);
    void run_sql_prepare(const ast::statement& st, std::function<void(db_error, std::string)> done);
    void run_create_database(const ast::statement& st, std::function<void(db_error, std::string)> done);
    void run_drop_database(const ast::statement& st, std::function<void(db_error, std::string)> done);
    void run_sql_execute(const ast::statement& st, std::function<void(db_error, std::string)> done);
    // DECLARE, FETCH/MOVE and CLOSE: a cursor's rows are read at DECLARE, as Postgres' snapshot of it, and kept here.
    void run_declare(const ast::statement& st, std::function<void(db_error, std::string)> done);
    // DO: its block run by the PL/pgSQL interpreter below, each statement on a turn of its own, in the session's
    // transaction; AFTER and statement-level triggers run their functions through it too.
    void run_do(const ast::statement& st, std::function<void(db_error, std::string)> done);
    // A body's steps from `i` on; `returned` once a RETURN ended it.
    void pl_steps(std::shared_ptr<pl_run> r, const std::vector<pl_stmt>* steps, size_t i,
                  std::function<void(db_error, bool returned)> done);
    // A body's steps with its caller's `done` held once for all of them.
    struct pl_seq;
    void pl_seq_run(std::shared_ptr<pl_run> r, std::shared_ptr<pl_seq> q, size_t i);
    void pl_step(std::shared_ptr<pl_run> r, const pl_stmt& st, std::function<void(db_error, bool returned)> done);
    void pl_if(std::shared_ptr<pl_run> r, const pl_stmt* st, size_t branch, std::function<void(db_error, bool)> done);
    void pl_raise(std::shared_ptr<pl_run> r, const pl_stmt* st, std::function<void(db_error, bool)> done);
    // The declared variables' initial values, in order.
    void pl_init(std::shared_ptr<pl_run> r, size_t i, std::function<void(db_error)> done);
    // Slot `at` set to the value of `expr` cast to its type, as an assignment casts.
    // `lead` is an assignment's text before its value ("x := "), empty for a declaration's initial value.
    void pl_assign(std::shared_ptr<pl_run> r, size_t at, const std::string& expr, std::string_view lead,
                   std::function<void(db_error)> done);
    void pl_set(std::shared_ptr<pl_run> r, size_t at, std::optional<std::string> v, db_error& err);
    // One statement with the frame's values as its parameters: its tag, its rows and the first of them; `command`
    // refuses rows, as a statement without INTO does.
    // `shown` names an expression whose error while planned Postgres reports as the expression's.
    // `all` keeps every row in the run's `rows`, with its columns in `cols` (a FOR over a query's rows, EXECUTE).
    void pl_query(std::shared_ptr<pl_run> r, const std::string& sql, bool command,
                  std::function<void(db_error, std::string, uint64_t, std::vector<std::optional<std::string>>)> done,
                  const pl_shown* shown = nullptr, bool all = false, const void* site = nullptr);
    // pl_query of a plan that is one expression over the frame: computed here, on this turn, without a statement run.
    void pl_simple(pl_run& r, const prepared& p,
                   const std::function<void(db_error, std::string, uint64_t, std::vector<std::optional<std::string>>)>& done);
    // A frame's text of type `t` read back as a value: a reg* name as a statement writes it made its OID again.
    bool pl_from_text(type_ref t, const std::string& text, arena& a, datum& d, db_error& err);
    // The one expression's value of a plan pl_simple runs: false with `err`.
    bool pl_eval(pl_run& r, const prepared& p, db_error& err, std::optional<std::string>& value);
    // The plan an expression at `site` (its text in the body) had at this frame shape and catalog, when pl_eval runs it.
    const prepared* pl_simple_at(pl_run& r, const void* site);
    // A condition at `site` computed by pl_eval: false when it has no such plan yet; else `truth`, or `err`.
    bool pl_test(pl_run& r, const void* site, bool& truth, db_error& err);
    // An assignment whose expression pl_eval runs, done in place: false to take the statement's way (an error too).
    bool pl_assign_now(pl_run& r, const pl_stmt& st);
    // The loops: LOOP, WHILE, FOR over integers, a query's rows or EXECUTE's, FOREACH; each turn of the body on a later
    // turn of the engine, until it ends, an EXIT or CONTINUE of an outer one passes, or a RETURN.
    struct pl_loop_state;
    void pl_loop(std::shared_ptr<pl_run> r, const pl_stmt* st, std::function<void(db_error, bool)> done);
    // Whether the run is cancelled, or its statement_timeout passed (which cancels it).
    bool pl_late(pl_run& r);
    // `done` given on the first turn only: the loop holds it for all of them.
    void pl_turn(std::shared_ptr<pl_run> r, std::shared_ptr<pl_loop_state> l, std::function<void(db_error, bool)> done);
    void pl_body(std::shared_ptr<pl_run> r, std::shared_ptr<pl_loop_state> l);
    // A loop whose body only assigns, tests, exits and continues over expressions pl_eval runs, after its first turn
    // planned them: its turns run here over the frame as typed values, written back as text when it ends.
    struct pl_fast;
    bool pl_fast_start(pl_run& r, pl_loop_state& l);
    bool pl_fast_ops(pl_run& r, const pl_loop_state& l, const std::vector<pl_stmt>& steps, pl_fast& f);
    void pl_fast_run(std::shared_ptr<pl_run> r, std::shared_ptr<pl_loop_state> l);
    // The loop's end: its variable hidden again, FOUND set by a FOR, its caller told.
    static void pl_end(pl_run& r, pl_loop_state& l, db_error e, bool returned);
    // EXECUTE's command string and USING values, then the statement run with them as $1 ...: its rows in a run of its
    // own, `then` called with that run.
    void pl_dynamic(std::shared_ptr<pl_run> r, const pl_stmt* st, bool rows,
                    std::function<void(db_error, std::shared_ptr<pl_run>)> then);
    void pl_execute(std::shared_ptr<pl_run> r, const pl_stmt* st, std::function<void(db_error, bool)> done);
    // LANGUAGE lua's runs that may ask (DO, procedures, AFTER and statement triggers): the context its resumes read,
    // then the run on, each statement it asks for run in the session's transaction, until it ends with `done`.
    struct lua_run;
    std::shared_ptr<lua_run> lua_start();
    void lua_drive(std::shared_ptr<lua_run> r, std::shared_ptr<routine_answer> answer, std::function<void(db_error)> done);
    // One statement a Lua run asked for, its parameters' types inferred from their text, answered with all its rows.
    void routine_query(const routine_ask& ask, std::function<void(db_error, routine_answer)> done);
    // CALL: the procedure the binder picks, its arguments evaluated in one query, its body run by its language and
    // its OUT and INOUT values answered as a row; a SELECT runs_as_call takes the same way, its value the one row.
    void run_call(const ast::statement& s, std::function<void(db_error, std::string)> done);
    // COMMIT or ROLLBACK [AND CHAIN] that a procedure or DO block runs: its transaction ends and the next statement of
    // the body begins another, where Postgres 18 allows it (a CALL or DO at the top level, outside a block); 2D000
    // where it does not.
    void routine_tx(const ast::statement& s, std::function<void(db_error, std::string)> done);
    // Whether the CALL or DO starting now may end its transactions: one at the top level outside a block and not one
    // of several statements of a query string, or one called from such a one; `sql` for a LANGUAGE sql procedure.
    bool tx_control_allowed(bool sql) const
    {
        return !sql && (m_atomic.empty() ? !m_explicit && !in_string() : !m_atomic.back());
    }
    std::vector<bool> m_atomic;          // per CALL or DO running, inside each other: COMMIT and ROLLBACK refused
    // A top-level SELECT f(args) of a LANGUAGE sql function whose body a query cannot inline (a change, several
    // statements), which runs as CALL runs a procedure: in the session's transaction, its last statement's value.
    bool runs_as_call(const ast::statement& s);
    // CALL's procedure and its arguments' SQL, its $n typed as `types` (Parse's), the error pointing into `text`.
    bool call_resolve(const ast::statement& s, const std::string& text, std::span<const type_oid> types,
                      routine_pick& pick, db_error& err);
    // Parse of a CALL: its parameters' types from its arguments' query and its OUT and INOUT parameters as columns.
    bool call_shape(prepared& p, pg::sql_error& err);
    void call_body(const function_desc& f, std::vector<std::optional<std::string>> args,
                   std::function<void(db_error, std::vector<std::optional<std::string>>)> done);
    // Statement-level and queued AFTER ROW triggers one after the other, each its function's run.
    void fire_triggers(std::shared_ptr<std::vector<trigger_event>> evs, size_t i, std::function<void(db_error)> done);
    void fire_trigger(const trigger_event& ev, std::function<void(db_error)> done);
    // After a statement's BEFORE STATEMENT triggers: the statement, or their error as its.
    void finish_before(const db_error& e, std::shared_ptr<prepared> p,
                       std::shared_ptr<std::vector<std::pair<datum, bool>>> params, pg::result_sink* out,
                       bool send_columns, uint32_t max_rows, std::function<void(db_error, std::string)> done,
                       std::function<void()> parked, std::function<void(work&)> prepare);
    void run_fetch(const ast::statement& st, std::function<void(db_error, std::string)> done);
    void run_close(const ast::statement& st, std::function<void(db_error, std::string)> done);
    // A transaction ended: cursors without HOLD go, and with a rollback those it declared.
    void end_cursors(bool committed);
    // A prepared statement's query bound and planned against the catalog this statement sees.
    bool plan_prepared(prepared& p, pg::sql_error& err);
    // Parse and Bind themselves; an error of theirs fails an explicit transaction, as any error in Postgres does.
    bool prepare_statement(std::string_view name, std::string_view sql, std::span<const uint32_t> param_types,
                           pg::statement_shape& out, pg::sql_error& err);
    bool bind_portal(std::string_view portal, std::string_view statement, std::span<const pg::text_value> params,
                     pg::sql_error& err);
    // A portal of a planned statement from its first Execute on: the point paths or the executor; `columns`: its
    // RowDescription goes first, as a simple query's does.
    template <class Finish, class Parked>
    void run_plan_portal(std::shared_ptr<portal_state> ps, uint32_t max_rows, pg::result_sink& out,
                         const std::weak_ptr<bool>& alive, Finish finish, Parked parked, bool columns);
    // A simple query run by its lifted plan (run's `lifted`): true when it was, false when it goes the usual way --
    // its key seen for the first time, its plan not made yet or refused, a value that does not read as its type.
    bool run_lifted(const plan_text& pt);
    void lifted_go();
    // The second sighting's plan with parameters, kept for the key when it is the plan `literal` (the same text with
    // its values) got: the same nodes over the same trees and indexes, the same columns.  Refused for good otherwise.
    void lift_compare(const prepared& literal);
    // A prepared point read run without the executor, once its table lock answered `e`.
    void point_select(std::shared_ptr<portal_state> ps, db_error e, pg::result_sink& out,
                      std::function<void(db_error, std::string)> finish, std::function<void()> parked, bool columns);
    // A prepared point UPDATE, FOR UPDATE or INSERT run without the executor, once its table lock answered `e`.
    void point_change(std::shared_ptr<portal_state> ps, db_error e, pg::result_sink& out,
                      std::function<void(db_error, std::string)> finish, std::function<void()> parked, bool columns);
    // A point statement whose table lock waited while a DDL changed the catalog: run by the executor, bound again.
    void point_rebound(std::shared_ptr<portal_state> ps, pg::result_sink& out,
                       std::function<void(db_error, std::string)> finish, std::function<void()> parked, bool columns);
    void run_query(std::shared_ptr<prepared> p, std::vector<std::pair<datum, bool>> params, pg::result_sink& out,
                   bool send_columns, uint32_t max_rows, std::function<void(db_error, std::string)> done,
                   std::function<void()> parked = {}, std::function<void(work&)> prepare = {});
    void run_ddl(const ast::statement& s, std::function<void(db_error, std::string)> done);
    // A DDL statement's effect on the transaction after it was decided: locks, rows, fills and checks.
    // `again` decides the statement anew when the catalog it was decided at is not the one once its locks are held.
    void ddl_effects(std::shared_ptr<const catalog_view> before, std::shared_ptr<ddl_effect> eff,
                     std::function<void(db_error, std::string)> done, std::function<void()> again);
    void run_transaction(const ast::statement& s, std::function<void(db_error, std::string)> done);
    // PREPARE TRANSACTION: the block ends here as at COMMIT, its transaction kept under `gid` (txn_manager::prepare).
    void prepare_txn(const std::string& gid, std::function<void(db_error, std::string)> done);
    // COMMIT or ROLLBACK PREPARED.
    void finish_prepared(const std::string& gid, bool commit, std::function<void(db_error, std::string)> done);
    void run_set(const ast::statement& s, std::function<void(db_error, std::string)> done);
    void run_show(const ast::statement& s, std::function<void(db_error, std::string)> done);
    void run_explain(const ast::statement& s, std::function<void(db_error, std::string)> done);
    // A plan's EXPLAIN as rows of `cols`: one per line of text, or the whole document in a structured format.
    void send_explain(const plan& pl, const explain_options& eo, const std::vector<pg::column>& cols,
                      const std::function<void(db_error, std::string)>& done);
    void run_vacuum(const ast::statement& s, std::function<void(db_error, std::string)> done, bool rebuilt = false);
    // The tables VACUUM or ANALYZE names, or every one of the database but the catalog's.
    db_error vacuum_tables(const ast::vacuum_statement& s, std::vector<std::shared_ptr<const relation_desc>>& out);
    db_error count_vacuum(const ast::vacuum_statement& s, uint64_t began_us);
    void count_index_builds(const catalog_view& before);
    void run_lock(const ast::statement& s, std::function<void(db_error, std::string)> done);
    void run_wait(const ast::wait_statement& s, std::function<void(db_error, std::string)> done);
    void wait_status(const char* status, std::function<void(db_error, std::string)> done);
    void wait_lsn(uint64_t lsn, std::string mode, uint64_t deadline_us, bool raise,
                  std::function<void(db_error, std::string)> done);
    void run_copy(const ast::statement& s, std::function<void(db_error, std::string)> done);
    void run_set_constraints(const ast::statement& s, std::function<void(db_error, std::string)> done);
    void fill_index(std::shared_ptr<const relation_desc> table, oid index, std::function<void(db_error)> done);
    void convert_table(const ddl_effect::conversion& cv, std::function<void(db_error)> done);
    void rewrite_table(std::shared_ptr<const relation_desc> table, tree_id from, bool same_key,
                       std::function<void(db_error)> done);
    // Every row of `from` into the load of `to`, this transaction's new tree, under the key it had.
    void copy_tree(tree_id from, tree_id to, std::function<void(db_error)> done);
    // VACUUM FULL: each table rebuilt in a transaction of its own, then the page file cut to what is in use.
    void vacuum_full(const ast::vacuum_statement& s, std::function<void(db_error, std::string)> done);
    void run_repack(const ast::vacuum_statement& s, std::function<void(db_error, std::string)> done);
    void run_reindex(const ast::vacuum_statement& s, std::function<void(db_error, std::string)> done);
    void validate(const ddl_effect::validation& v, std::function<void(db_error)> done);
    // A statement of ours over the transaction (a constraint's check): `found` when it gives a row.
    void run_internal(const std::string& sql, std::function<void(db_error, bool found)> done);
    // The same with its rows counted and its command tag, as the session's user unless `superuser`.
    void run_internal_tag(const std::string& sql, bool superuser, std::function<void(db_error, uint64_t, std::string)> done,
                          std::shared_ptr<std::vector<std::optional<std::string>>> first = nullptr,
                          bool fill_view = false);
    // A materialized view's rows, by an INSERT of its query (CREATE MATERIALIZED VIEW, REFRESH); `done` with their count.
    void fill_view(const ddl_effect::view_fill& f, std::function<void(db_error, uint64_t)> done);
    // CREATE TABLE ... AS SELECT: the table made from the query's columns, then filled by it.
    void run_ctas(const ast::create_table_statement& s, std::function<void(db_error, std::string)> done);
    // 53100 when the database's files are past --max-bytes, for a statement that would add to them.
    db_error room_to_write() const;
    // The plan cache's key of the query string being run (db_engine::cached_plan), or of `text`.
    std::string plan_key(const bind_context& cx) const { return plan_key(cx, m_query_text); }
    std::string plan_key(const bind_context& cx, std::string_view text) const;

    // The transaction a statement runs in: the open one, or one begun for it (implicit).
    db_error ensure_txn();
    // The end of the implicit transaction: committed when it went well, rolled back when not.
    // A statement of a query string of several, which run in one implicit transaction.
    bool in_string() const { return m_at < m_stmts.size() && m_stmts.size() > 1; }
    void end_implicit(bool ok, std::function<void(db_error)> done);
    void commit_txn(std::function<void(db_error, bool rolled_back)> done);
    // The commit itself, the ON COMMIT actions done.
    void commit_now(std::function<void(db_error, bool rolled_back)> done);
    void drop_txn();
    // The enums as the catalog changes before `keep` leave them, registered again when a later change rolls back.
    void enums_back(size_t keep);
    void labels_settle(size_t keep);
    // The catalog this statement sees: the last committed one with the transaction's own DDL on it.
    std::shared_ptr<const catalog_view> catalog_for_statement();
    // A query's catalog: catalog_for_statement(), with the trees a REPEATABLE READ snapshot older than a rewrite of a
    // relation reads it from (Postgres' VACUUM FULL, CLUSTER and REINDEX keep each row's visibility).
    std::shared_ptr<const catalog_view> catalog_for_reading();
    // Whether that catalog is still to be read from the transaction's snapshot, which read_snapshot_catalog does.
    bool snapshot_catalog_owed();
    void read_snapshot_catalog(std::function<void()> then);
    bind_context binding(const catalog_view& cat, std::vector<type_oid> params = {}) const;
    // search_path as set: $user and pg_temp named, schemas that do not exist kept (they are skipped when searched).
    std::vector<std::string> path_as_set() const;
    system_context system() const;
    // ON COMMIT DROP and DELETE ROWS of the session's temporary tables, run in the transaction before it commits.
    void on_commit_actions(std::function<void(db_error)> done);
    // DDL given as text, run in the transaction as a statement of the session's own.
    void run_ddl_text(const std::string& sql, std::function<void(db_error)> done);
    plan_options planning(const bind_context& cx) const;
    bool parse_one(std::string_view sql, std::vector<ast::statement_ptr>& out, pg::sql_error& err);
    bool shape_of(prepared& p, pg::sql_error& err);
    // The statement bound and planned again over `cat`, its shape left as it was.
    db_error replan(prepared& p, std::shared_ptr<const catalog_view> cat);
    // The same for this run alone, `p` made a new statement, as a cached one is other sessions' too; 0A000 when its rows
    // would not read as the columns `shown` already.
    db_error replanned(std::shared_ptr<prepared>& p, std::shared_ptr<const catalog_view> cat, bool shown);
    static pg::sql_error to_pg(const db_error& e);
    static pg::sql_error to_pg(const bind_error& e);

    db_engine& m_engine;
    std::string m_user, m_database;
    bool m_superuser{false};
    bool m_participant{false};
    std::string m_role;                   // SET ROLE, empty for NONE
    std::string m_auth;                   // SET SESSION AUTHORIZATION, empty for who signed in
    std::shared_ptr<const std::vector<std::string>> m_groups;
    // The groups while the role is still the one signed in, null after SET ROLE or SET SESSION AUTHORIZATION.
    const std::vector<std::string>* own_groups() const
    {
        return m_groups && m_auth.empty() && m_role.empty() ? m_groups.get() : nullptr;
    }
    const std::string& session_user() const { return m_auth.empty() ? m_user : m_auth; }
    const std::string& current_user() const { return m_role.empty() ? session_user() : m_role; }
    // The principal statements run as over `cat`: the current role and what it inherits.
    principal who(const catalog_view& cat) const;
    // Whether the current role holds any of `any_of` on sequence `r`; false with 42501.
    bool sequence_right(const catalog_view& cat, const relation_desc& r, uint32_t any_of, db_error& err) const;
    bool sequence_writable(const relation_desc& r, const char* what, db_error& err) const;
    // The settings ALTER ROLE ... SET gave who signed in, once, before its first statement.
    void apply_role_settings();
    bool m_role_settings_done{false};
    // SET ROLE and SET SESSION AUTHORIZATION, checked against the catalog.
    db_error set_role(bool authorization, std::string value);
    uint64_t m_id{0};
    uint64_t m_prng[2]{0, 0};   // random()'s state, seeded from the kernel on first use or by setseed

    std::shared_ptr<txn> m_txn;
    bool m_explicit{false};              // inside BEGIN ... COMMIT
    bool m_pl_command{false};            // a command a PL/pgSQL body runs, which is no top-level statement
    // EXPLAIN ANALYZE of CREATE TABLE AS or MATERIALIZED VIEW: the INSERT that fills it runs instrumented, kept here.
    bool m_explain_fill{false};
    std::shared_ptr<prepared> m_explain_fill_plan;
    bool m_failed{false};                // a statement failed in the block: 25P02 until ROLLBACK
    std::vector<catalog_change> m_cat_changes;   // the transaction's own DDL
    // Labels ADD VALUE gave an enum older than the transaction, with m_cat_changes' size before each: input refuses them.
    std::vector<std::tuple<oid, std::string, size_t>> m_new_labels;
    bool m_cat_written{false};
    std::vector<tree_id> m_seq_written;   // sequence states the transaction set, their blocks forgotten at commit
    std::vector<ddl_effect::sequence_rebase> m_seq_rebased;   // sequences it altered, with the increment before
    session_sequences m_seqs;
    notify_pending m_notes;               // the transaction's LISTEN, UNLISTEN and NOTIFY until its commit
    uint64_t m_hub{0};
    uint32_t m_pid{0};                    // the backend pid clients see (the connection's number)
    cluster_host* m_cluster{nullptr};
    struct adopted
    {
        root at{};
        uint64_t version{0}, gen{0};
    };
    std::optional<adopted> m_adopt;
    std::unique_ptr<fragment_run> m_fragment;   // this session runs a range of another shard's split
    // The planner's rows of a scan below which a split's ranges are not worth another shard's round.
    static constexpr double far_split_rows = 50000;
    // A split's ranges to the other shards (exec_options::remote), where this statement allows it.
    void split_far(const work& w, const std::vector<std::pair<datum, bool>>& params, exec_options& o);
    // The temporary schema, named at the session's first DDL and dropped with all in it when the session ends.
    std::string m_temp_name;
    std::vector<ddl_effect::on_commit> m_on_commit;
    std::shared_ptr<std::vector<ddl_effect::on_commit>> m_on_commit_running;
    // pg_sleep's timer: armed by the first ask, fired when its time is up.
    // An advisory lock the statement waits for, its answer once the lock manager gave one.
    struct advisory_wait
    {
        bool done{false}, got{false};
        db_error err;
    };
    std::shared_ptr<advisory_wait> m_advisory;
    std::map<std::string, int, std::less<>> m_user_locks;   // MySQL's GET_LOCK names held, with their counts
    bool m_sleeping{false};
    std::shared_ptr<bool> m_slept;
    struct savepoint_mark
    {
        std::string name;
        size_t cat_changes;
    };
    std::vector<savepoint_mark> m_savepoints;
    // ── partitions on other shards (plan P3, db_parts.cpp) ──
    struct part_use
    {
        uint32_t slot{0};
        bool wrote{false};
    };
    std::vector<part_use> m_parts;        // the open transaction's participants, each begun with its first call
    uint64_t m_part_key{0};               // this session's participant sessions, named on first use
    uint64_t m_part_txns{0};              // the transactions it prepared, for their gids
    bool m_part_held{false};
    bool m_part_snapped{false};           // REPEATABLE READ: every participant's snapshot taken
    void part_send(uint32_t slot, std::string sql, std::string copy, bool write, bool fresh,
                   std::function<void(db_error, routine_answer)> done);
    // The snapshots of `want` taken while no commit over several shards is under way, then `go` (its own taken).
    void part_hold(std::vector<uint32_t> want, std::function<void(db_error)> go, int tries);
    // The commit of `t`, prepared on each participant that wrote, then `answer` once every one has its outcome.
    void part_commit(std::shared_ptr<txn> t, std::function<void(db_error, uint64_t)> answer);
    // `sql` to every participant begun, nobody waiting for the answer (they come in the order sent).
    void part_forward(const std::string& sql);
    // The participants' transactions rolled back, as the transaction here is.
    void part_abort();
    // SAVEPOINT, RELEASE SAVEPOINT or ROLLBACK TO SAVEPOINT `name` on every participant begun.
    void part_savepoint(const char* verb, std::string_view name);
    // DDL's changes of tables on other shards, run in their participants: their CREATE, ALTER, TRUNCATE and DROP.
    void part_ddl(const catalog_view& before, const catalog_view& after, std::span<const tree_id> truncated,
                  std::function<void(db_error)> done);
    std::shared_ptr<const catalog_view> m_cat_base, m_cat_view;
    // catalog_for_reading's: the snapshot's catalog reader, and the view it made for transaction m_snap_txid over m_snap_cur.
    std::unique_ptr<catalog> m_snap_reader;
    std::shared_ptr<const catalog_view> m_snap_cur, m_snap_view;
    uint64_t m_snap_txid{0};
    txn_options m_next_txn;              // SET TRANSACTION / BEGIN's options for the next one
    txn_options m_default_txn;           // default_transaction_isolation and read_only

    // Settings by lower-case name; the session's, and those the open transaction changed (rolled back with it).
    std::map<std::string, std::string, std::less<>> m_gucs, m_reset;
    // Set by each change of m_gucs but the per-transaction isolation and read-only ones, which Postgres does not report.
    bool m_report_dirty{true}, m_reported_standby{false};
    // Counts the same changes, and the temporary schema's start: what plan_key and path_as_set keep is good while it holds.
    uint64_t m_guc_epoch{0};
    void gucs_changed() { m_report_dirty = true, ++m_guc_epoch; }
    mutable std::string m_key_gucs;   // plan_key's part of the settings
    mutable uint64_t m_key_gucs_at{~0ull};
    mutable std::vector<std::string> m_path_set;   // path_as_set's answer, for the role it was made as
    mutable std::string m_path_role;
    mutable uint64_t m_path_at{~0ull};
    // The settings as the transaction found them, taken at its first change of one (a rollback puts them back).
    std::optional<std::map<std::string, std::string, std::less<>>> m_gucs_at_begin;
    void keep_gucs_at_begin()
    {
        if (m_txn && !m_gucs_at_begin)
            m_gucs_at_begin = m_gucs;
    }
    void restore_gucs_at_begin()
    {
        if (m_gucs_at_begin)
            restore_gucs(*m_gucs_at_begin);
    }
    std::map<std::string, std::string, std::less<>> m_local_saved;   // SET LOCAL: the values before, back at the end
    zone m_zone;
    ast::parse_options m_parse;   // standard_conforming_strings and escape_string_warning, as the scanner reads them
    std::vector<std::string> m_search_path{"public"};
    int64_t m_my_insert_id{0};
    uint64_t m_my_changed{0};
    bool m_mysql{false}, m_mysql_full_group_by{false};
    bool m_fk_checks{true}, m_ci_literals{true};
    my_explain_fn m_my_explain;

    std::map<std::string, std::shared_ptr<prepared>, std::less<>> m_prepared;
    std::map<std::string, std::shared_ptr<portal_state>, std::less<>> m_portals;
    struct cursor
    {
        std::string statement;            // the text that declared it, as pg_cursors shows it
        std::vector<pg::column> cols;
        std::vector<std::string> cells;   // row after row, cols.size() each
        std::vector<uint8_t> nulls;
        size_t rows{0}, pos{0};           // pos 0 is before the first row, rows + 1 after the last
        size_t bytes{0};
        bool hold{false}, scroll{true}, this_txn{true};
        int64_t created{0};
    };
    std::map<std::string, cursor, std::less<>> m_cursors;
    size_t m_cursor_bytes{0};
    // What a session's cursors may hold together; Postgres spills to disk, this runtime keeps them in memory.
    static constexpr size_t cursor_bytes_max = size_t{256} << 20;

    // The simple query running.
    std::vector<ast::statement_ptr> m_stmts;
    std::string m_query_text;                 // the simple query's text, the plan cache's key
    struct lifted_plan;
    std::shared_ptr<lifted_plan> m_lift_seen;            // the key seen once before, its plan made beside this one's
    const plan_text* m_lift_text{nullptr};
    bool m_lift_keeps_text{true};                        // the plan by the full text is kept too (no lifted key)
    std::shared_ptr<portal_state> m_lift_portal;         // the unnamed portal a lifted plan runs in
    std::vector<pg::text_value> m_lift_values;
    // A point read's row, kept across statements so its strings and vectors are allocated once per session.
    std::vector<std::string> m_point_text;
    std::vector<bool> m_point_null;
    std::vector<pg::text_value> m_point_row;
    std::shared_ptr<portal_state> m_stmt_portal;   // the portal a command runs from, whose Bind values DECLARE takes
    size_t m_at{0};
    pg::result_sink* m_out{nullptr};
    std::unique_ptr<work> m_work;        // the statement running now: its run, its sink, its arena
    bool m_cancel{false};
    bool m_cancel_deadline{false};   // the cancel was the runtime's deadline
    uint64_t m_point_reads{0};
    std::string m_query;                  // the last statement's text, for pg_stat_activity
    int64_t m_query_start{0}, m_xact_start{0};
    bool m_autovacuum{false};
    bool m_track_counts{true};   // track_counts: the scans and writes add to pg_stat's counters
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    // COPY FROM's data that came while its BEFORE STATEMENT triggers ran.
    struct copy_held
    {
        bool on{false};
        std::string bytes;
        bool ended{false};
        std::optional<std::string> failed;
    } m_copy_hold;
    uint32_t m_trigger_depth{0};             // trigger functions running inside each other
    const plan* m_before_fired{nullptr};     // the plan whose BEFORE STATEMENT triggers just ran
    bool m_truncate_fired{false};            // the TRUNCATE about to run has had its BEFORE triggers
    // Trigger functions' bodies read once, by function and text.
    std::unordered_map<oid, std::pair<std::string, std::shared_ptr<const pl_block>>> m_pl_cache;
};

}   // namespace socketley::sql::db
